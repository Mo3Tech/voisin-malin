"""Réseau fictif : essayer Voisin Malin sans droits, et fabriquer des trames pour les tests."""
import random
import struct
import time

from .packets import LINK_ETHERNET

NET = {"iface": "demo", "ip": "192.168.1.20", "prefix": 24, "gateway": "192.168.1.1",
       "dns": ["192.168.1.1"], "subnet": "192.168.1.0/24"}
MACS = {"192.168.1.%d" % i: "00:00:5e:00:53:%02x" % i for i in range(1, 255)}      # MAC réservées aux exemples
MAKERS = {1: "Example Routers", 10: "Example Storage", 20: "Example Laptops", 31: "Example Office",
          32: "Example Office", 45: "Example Laptops", 62: "Example Tablets", 90: "Example Printing",
          120: "Example Cameras", 121: "Example Cameras", 150: "Example Home", 200: "Example Displays"}
SITES = [("www.example.com", "203.0.113.10"), ("mail.example.net", "203.0.113.25"),
         ("video.example.org", "198.51.100.7"), ("files.example.com", "198.51.100.42")]


def m(s):
    return bytes.fromhex(s.replace(":", ""))


def a(ip):
    return bytes(int(x) for x in ip.split("."))


def eth(src, dst, kind, body):
    return m(dst) + m(src) + struct.pack("!H", kind) + body


def ipv4(src, dst, num, body, ttl=64):
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 1, 0, ttl, num, 0, a(src), a(dst)) + body


def frame(src, dst, num, body):
    gate = MACS["192.168.1.1"]
    return eth(MACS.get(src, gate), MACS.get(dst, gate), 0x0800, ipv4(src, dst, num, body))


def tcp(src, sport, dst, dport, flags=0x18, data=b"", seq=1, ack=1):
    return frame(src, dst, 6, struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack, 0x50, flags, 64240, 0, 0) + data)


def udp(src, sport, dst, dport, data):
    return frame(src, dst, 17, struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data)


def arp(op, smac, sip, tip, tmac="00:00:00:00:00:00"):
    return eth(smac, "ff:ff:ff:ff:ff:ff" if op == 1 else tmac, 0x0806,
               struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + m(smac) + a(sip) + m(tmac) + a(tip))


def qname(name):
    return b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0"


def dns(name, ip=None, code=0, ident=7):
    reply = ip is not None or code
    out = struct.pack("!6H", ident, (0x8180 | code) if reply else 0x0100, 1, 1 if ip else 0, 0, 0)
    out += qname(name) + struct.pack("!HH", 1, 1)
    if ip:
        out += struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + a(ip)
    return out


def client_hello(host):
    name = host.encode()
    sni = struct.pack("!HBH", len(name) + 3, 0, len(name)) + name
    ext = struct.pack("!HH", 0, len(sni)) + sni
    body = b"\x03\x03" + bytes(32) + b"\0" + b"\0\x02\x13\x01" + b"\x01\0" + struct.pack("!H", len(ext)) + ext
    return b"\x16\x03\x01" + struct.pack("!H", len(body) + 4) + b"\x01" + len(body).to_bytes(3, "big") + body


def server_hello(version=0x0304):
    ext = struct.pack("!HHH", 43, 2, version) if version > 0x0303 else b""
    body = struct.pack("!H", min(version, 0x0303)) + bytes(32) + b"\0\x13\x01\0" + struct.pack("!H", len(ext)) + ext
    return b"\x16\x03\x03" + struct.pack("!H", len(body) + 4) + b"\x02" + len(body).to_bytes(3, "big") + body


def dhcp(kind, server, client_mac, offered, name="workstation"):
    opts = bytes([53, 1, kind, 54, 4]) + a(server) + bytes([12, len(name)]) + name.encode() + b"\xff"
    return struct.pack("!4B", 2, 1, 6, 0) + bytes(12) + a(offered) + bytes(8) + m(client_mac) + bytes(202) + \
        b"\x63\x82\x53\x63" + opts


def session(rng, src, host, dst):
    """Une visite de site complète : DNS, ouverture TCP, TLS, données."""
    port, s, c = rng.randint(49152, 65000), rng.getrandbits(31), rng.getrandbits(31)
    yield udp(src, port, "192.168.1.1", 53, dns(host))
    yield udp("192.168.1.1", 53, src, port, dns(host, dst))
    yield tcp(src, port, dst, 443, 2, seq=c)
    yield tcp(dst, 443, src, port, 0x12, seq=s, ack=c + 1)
    yield tcp(src, port, dst, 443, 0x10, seq=c + 1)
    hello, back = client_hello(host), server_hello()
    yield tcp(src, port, dst, 443, data=hello, seq=c + 1)
    yield tcp(dst, 443, src, port, data=back, seq=s + 1)
    s, c = s + 1 + len(back), c + 1 + len(hello)
    for _ in range(rng.randint(3, 40)):
        if rng.random() < 0.75:
            n = rng.randint(400, 1400)
            pkt = tcp(dst, 443, src, port, data=b"\x17\x03\x03" + struct.pack("!H", n) + bytes(n), seq=s)
            yield pkt
            if rng.random() < 0.02:
                yield pkt
            s += n + 5
        else:
            n = rng.randint(40, 500)
            yield tcp(src, port, dst, 443, data=b"\x17\x03\x03" + struct.pack("!H", n) + bytes(n), seq=c)
            c += n + 5
    yield tcp(src, port, dst, 443, 0x11, seq=c)


def traffic(rng):
    clients = ["192.168.1.%d" % i for i in (20, 20, 20, 31, 32, 45, 60)]
    yield arp(2, MACS["192.168.1.1"], "192.168.1.1", "192.168.1.20", MACS["192.168.1.20"])
    turn = 0
    while True:
        turn += 1
        yield from session(rng, rng.choice(clients), *rng.choice(SITES))
        me = "192.168.1.20"
        if turn == 3:
            yield tcp(me, 50500, "192.168.1.90", 80, data=b"GET /etat HTTP/1.1\r\nHost: imprimante.example\r\n"
                      b"Authorization: Basic ZGVtbzpkZW1v\r\n\r\n", seq=1)
            yield tcp("192.168.1.90", 80, me, 50500, data=b"HTTP/1.1 200 OK\r\nServer: demo\r\n\r\nPapier: 80 %\n", seq=1)
        if turn == 6:
            for port in range(1, 24):
                yield tcp("192.168.1.77", 40000 + port, "192.168.1.10", port, 2, seq=1)
        if turn % 5 == 0:
            yield arp(1, MACS["192.168.1.31"], "192.168.1.31", "192.168.1.10")
        if turn % 7 == 0:
            yield udp("192.168.1.45", 5353, "224.0.0.251", 5353, dns("printer.local"))


def live(net):
    rng = random.Random(4)
    frames, burst, clock = traffic(rng), [0], [0.0]

    def read():
        burst[0] += 1
        if burst[0] % 12 == 0:
            time.sleep(rng.choice((0.02, 0.05, 0.12, 0.3)))
        clock[0] = max(clock[0] + rng.uniform(0.001, 0.009), time.time() - 0.2)
        return clock[0], next(frames)
    return LINK_ETHERNET, read, lambda: None


PROGRAMS = "browser.exe", "browser.exe", "mail.exe", "cloud-sync.exe", "updater.exe"
_ticks = [0]


def health():
    """Une panne du fournisseur revient de temps en temps : la section Santé montre alors où le chemin casse."""
    _ticks[0] += 1
    n = _ticks[0]
    return 2 + random.random() * 3, None if 30 <= n % 36 < 34 else 14 + random.random() * 9, 9 + random.random() * 6


def fill(app):
    """Appareils fictifs, avec quelques défauts à montrer."""
    from .discover import PORTS
    now = time.time()
    app.net = dict(NET)
    app.refresh_network()

    def ports(*nums):
        return [dict(zip(("service", "level", "why", "todo"), PORTS[n]), port=n, banner="") for n in nums]
    rows = [(1, "router", (53, 80, 443)), (10, "file-server", (22, 139, 445)), (20, "my-pc", ()),
            (31, "front-desk", (135, 445)), (32, "accounting", (135, 445, 3389)), (45, "meeting-laptop", ()),
            (60, "phone-1", ()), (61, "phone-2", ()), (62, "tablet", ()), (90, "printer", (80, 631, 9100)),
            (120, "entrance-camera", (23, 80, 554)), (121, "yard-camera", (80, 554)), (150, "thermostat", (80,)),
            (200, "wifi-access-point", (22, 443))]
    for host, name, opened in rows:
        ip = "192.168.1.%d" % host
        if host in (60, 61):
            MACS[ip] = "da:a1:19:00:00:%02x" % host
        d = app.seen(ip, MACS[ip], name)
        d["first"], d["ports"] = now - 86400 * (host % 40 + 2), ports(*opened)
        if host == 120:
            app.check_ports(d["key"])
    app.baseline = True
    app.seen("192.168.1.77", MACS["192.168.1.77"])
    app.saved["consent"] = True
    app.scan_state["last"] = now
    for i in range(60):
        app.record(now - (60 - i) * 60, *health())
