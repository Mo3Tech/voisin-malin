import http.client
import json
import os
import random
import struct
import tempfile
import threading
import time
import unittest

from voisin import demo as d
from voisin.app import App, judge
from voisin.capture import CaptureError, read_file, write_pcap
from voisin.discover import targets
from voisin.engine import Engine
from voisin.filters import FilterError, compile_filter
from voisin.packets import decode, dns_name
from voisin.report import devices_csv, html_report
from voisin.server import Server

ME, GW, OUT = "192.168.1.20", "192.168.1.1", "203.0.113.10"


class Decoding(unittest.TestCase):
    def test_arp(self):
        p = decode(d.arp(2, d.MACS[GW], GW, ME, d.MACS[ME]))
        self.assertEqual((p.proto, p.src, p.meta["arp"]["mac"]), ("ARP", GW, d.MACS[GW]))

    def test_dns_answer(self):
        p = decode(d.udp(GW, 53, ME, 5000, d.dns("www.example.com", OUT)))
        self.assertEqual(p.proto, "DNS")
        self.assertEqual(p.meta["dns"]["answers"][0][:3], ("www.example.com", 1, OUT))

    def test_tls_name_and_version(self):
        self.assertEqual(decode(d.tcp(ME, 5000, OUT, 443, data=d.client_hello("www.example.com"))).meta["host"], "www.example.com")
        self.assertEqual(decode(d.tcp(OUT, 443, ME, 5000, data=d.server_hello())).meta["tls"], "TLS 1.3")
        self.assertEqual(decode(d.tcp(OUT, 443, ME, 5000, data=d.server_hello(0x301))).meta["tls"], "TLS 1.0")

    def test_http_secret_is_masked(self):
        p = decode(d.tcp(ME, 5000, OUT, 80, data=b"GET / HTTP/1.1\r\nHost: a.example\r\nAuthorization: Basic c2VjcmV0\r\n\r\n"))
        self.assertEqual(p.meta["cleartext"], "HTTP Basic")
        self.assertNotIn("c2VjcmV0", str(p.layers))

    def test_ftp_password_is_masked(self):
        self.assertEqual(decode(d.tcp(ME, 5000, OUT, 21, data=b"PASS secret\r\n")).info, "PASS [masqué]")

    def test_ipv6_with_extension(self):
        body = struct.pack("!HHHH", 5000, 53, 8 + 33, 0) + d.dns("www.example.com")
        ext = bytes([17, 0]) + bytes(6)
        raw = d.eth(d.MACS[ME], d.MACS[GW], 0x86DD, struct.pack("!IHBB", 6 << 28, len(ext + body), 0, 64) +
                    bytes(15) + b"\1" + bytes(15) + b"\2" + ext + body)
        p = decode(raw)
        self.assertEqual((p.src, p.dst, p.proto), ("::1", "::2", "DNS"))

    def test_dns_pointer_loop(self):
        with self.assertRaises(ValueError):
            dns_name(b"\0" * 12 + b"\xc0\x0c", 12)

    def test_garbage_never_raises(self):
        rng = random.Random(1)
        frames = [x for x, _ in zip(d.traffic(random.Random(2)), range(300))]
        frames.append(d.udp(GW, 67, ME, 68, d.dhcp(5, GW, d.MACS[ME], ME)))
        for _ in range(30000):
            raw = bytearray(rng.choice(frames))
            for _ in range(rng.randint(1, 6)):
                raw[rng.randrange(len(raw))] = rng.randrange(256)
            decode(bytes(raw[:rng.randint(0, len(raw))]), rng.choice((0, 1, 1, 1, 101, 113, 276)))


class Filters(unittest.TestCase):
    def check(self, text, want):
        p = decode(d.tcp(ME, 5000, OUT, 443, data=d.client_hello("www.example.com")))
        self.assertEqual(compile_filter(text)(p), want, text)

    def test_matches(self):
        for text in ("", "tls", "tcp", "ip == 192.168.1.0/24", "port == 443 et taille > 50", "non dns",
                     "(dns ou tls) and src=192.168.1.20", 'host contient "example"', '"client hello"',
                     "ip != 10.0.0.1", "mac == " + d.MACS[ME].replace(":", "-")):
            self.check(text, True)
        for text in ("dns", "port != 443", "ip == 10.0.0.0/8", "non (tls ou dns)"):
            self.check(text, False)

    def test_errors(self):
        for text in ("port ==", "(tcp", "port == abc", "zzz == 1", "tcp udp", "ip == 1.2", "ip > 3", "et", "(" * 499, ")"):
            with self.assertRaises(FilterError, msg=text):
                compile_filter(text)


class Files(unittest.TestCase):
    def test_pcap_round_trip(self):
        packets = [decode(d.tcp(ME, 1, OUT, 2, data=b"abc"), ts=1000.25), decode(d.arp(1, d.MACS[ME], ME, GW), ts=1001.5)]
        back = list(read_file(write_pcap(packets)))
        self.assertEqual([x[1] for x in back], [p.raw for p in packets])
        self.assertAlmostEqual(back[0][0], 1000.25, places=5)

    def test_pcapng(self):
        raw = d.arp(1, d.MACS[ME], ME, GW)

        def block(kind, body):
            body += bytes(-len(body) % 4)
            return struct.pack("<II", kind, len(body) + 12) + body + struct.pack("<I", len(body) + 12)
        ts = 1_700_000_000_000_000
        data = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)) + block(1, struct.pack("<HHI", 1, 0, 0)) + \
            block(6, struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, len(raw), len(raw)) + raw)
        got = list(read_file(data))
        self.assertEqual(got[0][1], raw)
        self.assertAlmostEqual(got[0][0], 1.7e9)

    def test_damaged(self):
        with self.assertRaises(CaptureError):
            list(read_file(b"bonjour"))
        good = write_pcap([decode(d.arp(1, d.MACS[ME], ME, GW))])
        for i in range(24, len(good)):
            list(read_file(good[:i]))


class Memory(unittest.TestCase):
    def setUp(self):
        self.e = Engine()
        self.e.local_ips, self.e.gateway = {ME}, GW

    def feed(self, *frames, step=0.01):
        for i, raw in enumerate(frames):
            self.e.add(1000 + i * step, raw, 1)

    def titles(self):
        return [a["title"] for a in self.e.alerts.values()]

    def test_flow_and_stream(self):
        self.feed(d.tcp(ME, 5000, OUT, 80, 2, seq=10), d.tcp(OUT, 80, ME, 5000, 0x12, seq=90),
                  d.tcp(ME, 5000, OUT, 80, data=b"BONJOUR", seq=11),
                  d.tcp(OUT, 80, ME, 5000, data=b"MONDE", seq=95), d.tcp(OUT, 80, ME, 5000, data=b"ALLO", seq=91),
                  d.tcp(ME, 5000, OUT, 80, data=b"BONJOUR", seq=11))
        f = self.e.list_flows()[0]
        self.assertEqual((f["a"], f["b"], f["retrans"]), (ME, OUT, 2))
        self.assertAlmostEqual(f["rtt"], 10, places=3)
        self.assertEqual(self.e.stream(3), [(ME + ":5000", b"BONJOUR"), (OUT + ":80", b"ALLOMONDE")])

    def test_stream_across_sequence_wrap(self):
        self.feed(d.tcp(ME, 5000, OUT, 80, data=b"AAAA", seq=0xFFFFFFFE), d.tcp(ME, 5000, OUT, 80, data=b"BB", seq=2))
        self.assertEqual(self.e.stream(1), [(ME + ":5000", b"AAAABB")])
        self.assertEqual(self.e.list_flows()[0]["retrans"], 0)

    def test_gateway_change(self):
        self.feed(d.arp(2, d.MACS[GW], GW, ME), d.arp(2, "02:00:00:00:00:66", GW, ME))
        self.assertIn("La passerelle a changé d'adresse MAC", self.titles())

    def test_port_scan(self):
        self.feed(*[d.tcp("192.168.1.77", 4000, ME, port, 2) for port in range(1, 30)])
        self.assertTrue(any("teste les ports" in t for t in self.titles()))

    def test_normal_traffic_has_no_scan_alert(self):
        self.feed(*[d.tcp(ME, 4000 + i, OUT, 443, 2) for i in range(60)])
        self.assertEqual(self.titles(), [])

    def test_second_dhcp_server(self):
        self.feed(*[d.udp(s, 67, ME, 68, d.dhcp(5, s, d.MACS[ME], ME)) for s in (GW, "192.168.1.66")])
        self.assertIn("Plusieurs serveurs DHCP répondent", self.titles())

    def test_packet_lookup_after_eviction(self):
        from voisin import engine
        old, engine.MAX_PACKETS = engine.MAX_PACKETS, 10
        try:
            self.feed(*[d.tcp(ME, 1, OUT, i, 2) for i in range(1, 31)])
        finally:
            engine.MAX_PACKETS = old
        self.assertIsNone(self.e.get(20))
        self.assertEqual(self.e.get(21).dport, 21)


class Extras(unittest.TestCase):
    def test_http_files(self):
        import gzip
        from voisin.files import http_files
        e, zipped = Engine(), gzip.compress(b"texte")
        ask = b"GET /a/page.txt HTTP/1.1\r\nHost: x\r\n\r\nGET /../b.bin?x=1 HTTP/1.1\r\nHost: x\r\n\r\n"
        ans = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n" % len(zipped)
               + zipped + b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n")
        e.add(1, d.tcp(ME, 5000, OUT, 80, data=ask, seq=1), 1)
        for i in range(0, len(ans), 50):
            e.add(2, d.tcp(OUT, 80, ME, 5000, data=ans[i:i + 50], seq=1 + i), 1)
        self.assertEqual([(f["name"], f["body"]) for f in http_files(e)], [("page.txt", b"texte"), ("b.bin", b"abcde")])

    def test_refused_and_dns_time(self):
        e = Engine()
        e.add(1, d.tcp(ME, 5000, OUT, 80, 2, seq=5), 1)
        e.add(1.1, d.tcp(OUT, 80, ME, 5000, 0x14, seq=0), 1)
        e.add(2, d.udp(ME, 5001, GW, 53, d.dns("a.example")), 1)
        e.add(2.03, d.udp(GW, 53, ME, 5001, d.dns("a.example", code=3)), 1)
        s = e.summary()
        self.assertEqual(s["diag"], {"connexion refusée": 1, "échec DNS": 1})
        self.assertAlmostEqual(s["dns_ms"], 30, places=1)

    def test_program_found_after_the_last_packet(self):
        # Une connexion courte est souvent finie quand Windows donne la liste des programmes.
        e = Engine()
        e.local_ips = {ME}
        e.add(1, d.tcp(ME, 5000, OUT, 443, 2), 1)
        e.learn_programs({("TCP", 5000): "navigateur.exe"})
        self.assertEqual(e.list_flows()[0]["program"], "navigateur.exe")
        e.learn_programs({})
        self.assertEqual(e.list_flows()[0]["program"], "navigateur.exe")

    def test_program_of_a_short_connection(self):
        # Réel : une connexion ouverte et fermée en 0,3 seconde garde le nom de son programme.
        import socket
        from voisin.programs import owners
        with socket.create_server(("127.0.0.1", 0)) as s, socket.create_connection(s.getsockname()) as c:
            start = time.time()
            got = owners()
            if os.name == "nt":
                self.assertLess(time.time() - start, 0.3)
            self.assertIn("python", got.get(("TCP", c.getsockname()[1]), "").lower())

    def test_windows_programs(self):
        from voisin.programs import parse_lsof, parse_windows
        net = "\n  TCP    192.168.1.20:5000   1.2.3.4:443   ESTABLISHED   77\n  UDP    [::]:5353   *:*    88\n"
        self.assertEqual(parse_windows(net, '"navigateur.exe","77","Console","1","9 K"\n"svc.exe","88","S","0","1 K"'),
                         {("TCP", 5000): "navigateur.exe", ("UDP", 5353): "svc.exe"})
        self.assertEqual(parse_lsof("p1\ncSafari\nf3\nPTCP\nn1.1.1.1:50->2.2.2.2:443"), {("TCP", 50): "Safari"})

    def test_rotation(self):
        from voisin.capture import PcapFile
        with tempfile.TemporaryDirectory() as t:
            f = PcapFile(os.path.join(t, "x.pcap"), 1, 1000, 2)
            for i in range(50):
                f.add(i, bytes(100), 100)
            f.close()
            self.assertEqual(len(os.listdir(t)), 2)
            with open(f.made[-1], "rb") as g:
                self.assertTrue(list(read_file(g.read())))


class Application(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def app(self):
        a = App(self.dir.name)
        a.net = dict(d.NET)
        a.refresh_network = lambda: a.net
        return a

    def test_new_device_alert_only_after_baseline(self):
        a = self.app()
        a.seen(ME, d.MACS[ME])
        self.assertFalse(a.engine.alerts)
        a.save()
        b = self.app()
        b.seen(ME, d.MACS[ME])
        self.assertFalse(b.engine.alerts)
        x = b.seen("192.168.1.99", d.MACS["192.168.1.99"])
        self.assertFalse(x["trusted"])
        self.assertEqual(len(b.engine.alerts), 1)
        b.edit_device(x["key"], trusted=True)
        self.assertFalse(b.engine.alerts)

    def test_damaged_file_is_kept_aside(self):
        path = os.path.join(self.dir.name, "appareils.json")
        with open(path, "w") as f:
            f.write("{oups")
        self.assertEqual(self.app().devices, {})
        self.assertTrue(os.path.exists(os.path.join(self.dir.name, "appareils.abime")))

    def test_verdicts(self):
        self.assertIn("chez vous", judge(None, None, None)[0])
        self.assertIn("fournisseur", judge(2, None, None)[0])
        self.assertIn("DNS", judge(2, 20, None)[0])
        self.assertEqual(judge(None, 20, 9)[1], "bon")
        self.assertIn("vient du PC", judge(None, None, None, False)[0])

    def test_maker(self):
        from voisin.discover import maker
        self.assertIn("Microsoft", maker("00:15:5d:01:02:03"))
        self.assertEqual([maker("da:a1:19:00:00:3c"), maker("")], ["", ""])      # MAC aléatoire, MAC inconnue

    def test_public_range_is_refused(self):
        with self.assertRaises(ValueError):
            targets("8.8.8.0/24", "8.8.8.1")
        hosts, _ = targets("10.0.0.0/8", "10.1.2.3")
        self.assertLessEqual(len(hosts), 1024)

    def test_exports_are_safe(self):
        a = self.app()
        a.seen("192.168.1.99", d.MACS["192.168.1.99"], "=CMD()")
        a.seen("192.168.1.98", d.MACS["192.168.1.98"], "<script>x</script>")
        self.assertIn(b"'=CMD()", devices_csv(a.list_devices()))
        self.assertNotIn(b"<script>", html_report(a))


class Web(unittest.TestCase):
    def setUp(self):
        self.app = App(demo=True)
        d.fill(self.app)
        self.s = Server(self.app, 0)
        threading.Thread(target=self.s.serve_forever, daemon=True).start()
        self.addCleanup(self.s.server_close)
        self.addCleanup(self.s.shutdown)

    def ask(self, method, path, body=None, token=None, host=None):
        c = http.client.HTTPConnection("127.0.0.1", self.s.server_port, timeout=10)
        c.request(method, path, body, {"X-Jeton": self.s.token if token is None else token,
                                       "Host": host or "127.0.0.1:%d" % self.s.server_port})
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, data

    def test_quits_with_window(self):
        from voisin.windows import quit_with_window
        s = Server(self.app, 0)
        self.addCleanup(s.server_close)
        t = threading.Thread(target=s.serve_forever, daemon=True)
        t.start()
        quit_with_window(s, grace=2)
        self.s, first = s, self.s
        self.ask("POST", "/api/bye", b"{}")
        self.ask("GET", "/api/state")                 # simple rechargement : on reste ouvert
        t.join(4)
        self.assertTrue(t.is_alive())
        self.ask("POST", "/api/bye", b"{}")
        t.join(6)
        self.assertFalse(t.is_alive())
        self.s = first

    def test_one_way_capture(self):
        import socket
        from unittest import mock
        frames = [d.tcp(ME, 5000, OUT, 443)[14:]] * 25
        def read():
            return (time.time(), frames.pop()) if frames else time.sleep(0.01)
        app = App(folder=tempfile.mkdtemp())
        app.refresh_network = lambda: app.net.update(ip=ME, iface="x", subnet="192.168.1.0/24")
        with mock.patch("voisin.app.capture.open_live", return_value=(101, read, lambda: None)):
            app.start_capture()
            for _ in range(200):
                if app.capture_state["one_way"]:
                    break
                time.sleep(0.02)
            self.assertTrue(app.capture_state["one_way"])
            frames.append(d.tcp(OUT, 443, ME, 5000)[14:])
            time.sleep(0.3)
            self.assertFalse(app.capture_state["one_way"])
            app.end_capture()

    def test_protection(self):
        self.assertEqual(self.ask("GET", "/api/state", token="non")[0], 401)
        self.assertEqual(self.ask("GET", "/api/state", host="mechant.example")[0], 403)
        self.assertEqual(self.ask("GET", "/../app.py")[0], 404)
        self.assertEqual(self.ask("GET", "/api/packets?filtre=port+==")[0], 400)
        self.app.saved["consent"] = False
        self.assertEqual(self.ask("POST", "/api/capture", b'{"on":true}')[0], 400)

    def test_everything_answers(self):
        frames = [decode(x) for x, _ in zip(d.traffic(random.Random(1)), range(400))]
        self.assertEqual(self.ask("POST", "/api/open?nom=a.pcap", write_pcap(frames))[0], 200)
        for path in ("state", "devices", "packets?filtre=tls", "packet?n=5", "flows", "stream?n=5", "pcap", "csv", "report", "files", "interfaces"):
            self.assertEqual(self.ask("GET", "/api/" + path)[0], 200, path)
        self.assertEqual(json.loads(self.ask("GET", "/api/state")[1])["traffic"]["packets"], 400)
        self.assertEqual(self.ask("POST", "/api/open", b"nul")[0], 400)


if __name__ == "__main__":
    unittest.main()
