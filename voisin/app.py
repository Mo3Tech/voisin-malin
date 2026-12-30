"""Relie le moteur, la découverte, la surveillance et ce qui est gardé sur le disque."""
import ipaddress
import json
import os
import socket
import sys
import threading
import time
from collections import Counter, deque
from pathlib import Path

from . import capture, discover, programs, windows
from .engine import Engine
from .packets import LINK_RAW, decode


def data_dir():
    if os.environ.get("VOISIN_DOSSIER"):
        return Path(os.environ["VOISIN_DOSSIER"])
    if sys.platform == "win32":
        return Path(os.environ.get("LOCALAPPDATA", Path.home())) / "VoisinMalin"
    return Path.home() / ".voisin-malin"


class App:
    def __init__(self, folder=None, demo=False):
        self.file = Path(folder or data_dir()) / "appareils.json"
        self.demo = demo
        self.engine = Engine(self.seen)
        self.lock = self.engine.lock      # un seul verrou : capture et analyse se croisent
        self.saved = self._load()
        self.devices = self.saved["devices"]            # clé : MAC, ou IP à défaut
        self.baseline = bool(self.devices)
        self.net, self.prefer, self.from_file, self.place = {}, "", False, ""
        self.capture_state = {"on": False, "source": "", "error": "", "since": None, "lost": 0, "one_way": False, "limit": ""}
        self.stop_capture, self.inbound_allowed = threading.Event(), False
        self.scan_state = {"on": False, "text": "", "done": 0, "total": 0, "last": None, "error": ""}
        self.monitor_state = {"on": False, "verdict": "", "level": "", "history": deque(maxlen=720), "outages": []}
        self.stop_monitor = threading.Event()
        self.route_ip, self.reread, self.routers_seen = "", 0, set()
        self.auto_scan = False
        threading.Thread(target=self._auto, daemon=True).start()

    # ---- disque ----
    def _load(self):
        base = {"consent": False, "devices": {}}
        if self.demo:
            return base
        try:
            got = json.loads(self.file.read_text("utf-8"))
            if isinstance(got.get("devices"), dict):
                base.update(got)
                for d in base["devices"].values():      # textes gardés par une version précédente
                    for p in d.get("ports") or []:
                        p.update(discover.port_text(p["port"]))
        except FileNotFoundError:
            pass
        except (OSError, ValueError, AttributeError):
            try:                          # fichier abîmé : on le met de côté, on ne l'écrase pas
                self.file.replace(self.file.with_suffix(".abime"))
            except OSError:
                pass
        return base

    def save(self):
        if self.demo:
            return
        with self.lock:
            body = json.dumps(self.saved, ensure_ascii=False, indent=1)
            try:
                self.file.parent.mkdir(parents=True, exist_ok=True)
                tmp = self.file.with_suffix(".tmp")
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with open(fd, "w", encoding="utf-8") as f:
                    f.write(body)
                tmp.replace(self.file)
            except OSError as e:
                self.scan_state["error"] = "Couldn't save the devices: %s" % e

    def consent(self):
        self.saved["consent"] = True
        self.save()

    def refresh_network(self):
        if not self.demo:
            old, self.route_ip = self.net, discover.local_ip()
            self.net = discover.network_info(self.prefer)
            if any(old.get(k) != self.net[k] for k in ("iface", "subnet", "gateway")):
                self.engine.forget_neighbors()         # autre réseau : la même IP y désigne un autre appareil
                self._recognise_network()
        self.engine.local_ips = {self.net["ip"], *self.net.get("ips6", ())}
        self.engine.quiet_sources = set(self.engine.local_ips)
        self.engine.gateway = self.net["gateway"]
        return self.net

    def _recognise_network(self):
        """Sur un réseau jamais analysé, tout est nouveau : sa première analyse sert de référence, sans alerte."""
        gateway = self.net["gateway"]
        self.place = (discover.mac_of(gateway) if gateway else None) or self.net["subnet"]
        places = self.saved.get("networks")            # absent d'un fichier de la version 0.2.0
        self.baseline = self.place in (self.devices if places is None else places)

    # ---- appareils ----
    def seen(self, ip, mac, name=""):
        """Appelé pour chaque appareil observé, par l'analyse ou par la capture."""
        if ":" in ip or not self._inside(ip):
            return None
        now = time.time()
        with self.lock:
            key = mac or ip
            d = self.devices.get(key)
            if d is None:
                if len(self.devices) >= 5000:
                    return None
                d = self.devices[key] = {"key": key, "mac": mac, "first": now, "name": "", "label": "",
                                         "trusted": not self.baseline, "ports": None}
                if self.baseline:
                    self.engine.alert(("nouveau", key), "moyen", "New device: %s" % (name or ip),
                                      "This device had never been seen on this network." +
                                      (" Its MAC address is random: it is often a phone you already know "
                                       "that changed its address." if discover.private_mac(mac) else ""),
                                      "If you recognise it, mark it as known. If not, change the Wi-Fi "
                                      "password.", "%s, MAC %s" % (ip, mac or "unknown"))
            d["ip"], d["last"] = ip, now
            if name:
                d["name"] = name
            return d

    def _inside(self, ip):
        if not self.net:
            return False
        return ipaddress.ip_address(ip) in ipaddress.ip_network(self.net["subnet"])

    def _maker(self, d):
        if self.demo:                     # noms inventés : la démo ne vise aucune marque
            from . import demo
            return demo.MAKERS.get(int(d["ip"].rpartition(".")[2]), "")
        return discover.maker(d["mac"])

    def list_devices(self):
        with self.lock:
            rows = []
            for d in self.devices.values():
                if not self._inside(d.get("ip", "0.0.0.0")):
                    continue
                rows.append(dict(d, private=discover.private_mac(d["mac"]),
                                 maker=self._maker(d),
                                 me=d["ip"] == self.net["ip"], gateway=d["ip"] == self.net["gateway"],
                                 online=time.time() - d["last"] < 900,
                                 kind=guess_kind(d, self.net),
                                 traffic=self.engine.talkers.get(d["ip"], 0)))
        return sorted(rows, key=lambda d: tuple(int(x) for x in d["ip"].split(".")))

    def edit_device(self, key, label=None, trusted=None):
        with self.lock:
            d = self.devices[key]
            if label is not None:
                d["label"] = str(label)[:80]
            if trusted is not None:
                d["trusted"] = bool(trusted)
                if trusted:
                    with self.engine.lock:
                        self.engine.alerts.pop(("nouveau", key), None)
        self.save()

    def scan(self, wait=False):
        with self.lock:
            if self.scan_state["on"]:
                return
            self.scan_state.update(on=True, error="", text="Looking for devices", done=0, total=0)
        t = threading.Thread(target=self._scan, daemon=True)
        t.start()
        if wait:
            t.join()

    def _auto(self):
        """Une analyse toutes les 10 minutes, si l'usager l'a demandé."""
        while True:
            time.sleep(5)
            if self.auto_scan and time.time() - (self.scan_state["last"] or 0) > 600:
                self.scan()

    def _scan(self):
        st = self.scan_state
        try:
            self.refresh_network()
            if self.demo:
                time.sleep(1.5)
                return
            hosts, _ = discover.targets(self.net["subnet"], self.net["ip"])
            found = discover.sweep(hosts, lambda a, b: st.update(done=a, total=b))
            st["text"] = "Looking up names"
            known = discover.names(list(found))
            self.seen(self.net["ip"], own_mac(self.net), socket.gethostname())
            for ip, hw in found.items():
                if hw:
                    self.engine.neighbor(ip, hw, known.get(ip, ""))
                else:
                    self.seen(ip, "", known.get(ip, ""))
            self.baseline = True
            places = self.saved.setdefault("networks", [])
            if self.place not in places:
                places.append(self.place)
            self.save()
        except (ValueError, OSError) as e:
            st["error"] = str(e)
        finally:
            st.update(on=False, last=time.time(), text="")

    def check_ports(self, key):
        d = self.devices[key]
        found = (d["ports"] or []) if self.demo else discover.scan_ports(d["ip"])
        d["ports"] = found
        if found or discover.ping(d["ip"]) is not None:        # appareil éteint : on ne sait pas, l'alerte reste
            still = {p["port"] for p in found}
            with self.lock:
                for k in [k for k in self.engine.alerts if k[:2] == ("port", key) and k[2] not in still]:
                    del self.engine.alerts[k]
        for p in found:
            if p["level"] == "grave":
                self.engine.alert(("port", key, p["port"]), "grave",
                                  "%s open on %s" % (p["service"], d["label"] or d["name"] or d["ip"]),
                                  p["why"], p["todo"], "%s, port %d" % (d["ip"], p["port"]))
        self.save()
        return found

    # ---- capture ----
    def start_capture(self):
        with self.lock:
            if self.capture_state["on"]:
                return
            self.refresh_network()
            if self.demo:
                from . import demo
                link, read, close = demo.live(self.net)
            else:
                link, read, close = capture.open_live(self.net["iface"], self.net["ip"], self.net.get("guid", ""))
            if self.from_file:
                self.engine.clear()
                self.from_file = False
            self.stop_capture = stop = threading.Event()
            self.capture_state.update(on=True, error="", lost=0, one_way=False, since=time.time(),
                                      source=self.net["iface"] or self.net["ip"],
                                      limit=capture.limit(link))
            balance = capture.Balance(self.net["ip"])

        def loop():
            check = 0
            try:
                while not stop.is_set():
                    got = read()
                    if hasattr(read, "lost") and time.time() > check:
                        self.capture_state["lost"], check = read.lost(), time.time() + 1
                    if got:
                        self.engine.add(got[0], got[1], link)
                        if link == LINK_RAW:
                            self.capture_state["one_way"] = balance.one_way(got[1])
            except OSError as e:
                self.capture_state["error"] = "The capture stopped: %s" % e
            finally:
                try:
                    close()
                except OSError:
                    pass
                self.end_capture()                      # même après une erreur : l'exception du pare-feu est retirée
                self.capture_state["on"] = self.capture_state["one_way"] = False
        threading.Thread(target=loop, daemon=True).start()
        if self.demo:
            self.engine.learn_programs({("TCP", p): demo.PROGRAMS[p % len(demo.PROGRAMS)] for p in range(49152, 65001)})
        else:
            threading.Thread(target=self._watch, args=(stop, link), daemon=True).start()

    def _watch(self, stop, link):
        """Programmes, dès qu'une connexion apparaît. Sans Npcap, table ARP du système toutes les 5 secondes."""
        arp, me, started = time.time(), self.net["ip"], time.time()
        while not stop.is_set():
            if time.time() - started > 5 and not discover.has_address(me):
                self.capture_state["error"] = "The network adapter changed address. Start the capture again."
                return self.end_capture()
            self.engine.need_program.clear()
            found = programs.owners()
            if stop.is_set():                           # un fichier a peut-être été ouvert entre-temps
                return
            self.engine.learn_programs(found)
            if link == LINK_RAW and time.time() >= arp:
                for ip, hw in discover.arp_table().items():
                    self.engine.neighbor(ip, hw)
                arp = time.time() + 5
            stop.wait(programs.PAUSE)
            self.engine.need_program.wait(1)

    def allow_inbound(self):
        if not self.demo and not windows.allow_inbound():
            raise capture.CaptureError("Windows refused the exception. The firewall may be managed by an organisation.")
        self.inbound_allowed = True

    def end_capture(self):
        self.stop_capture.set()
        if self.inbound_allowed:              # l'exception ne survit pas à la capture
            windows.close_inbound()
            self.inbound_allowed = False

    def open_file(self, data, name):
        self.end_capture()
        packets = list(capture.read_file(data))
        if not packets:
            raise capture.CaptureError("This file contains no packets.")
        deadline = time.time() + 3
        while self.capture_state["on"] and time.time() < deadline:
            time.sleep(0.05)
        self.engine.clear()
        self.engine.local_ips, self.from_file, self.engine.programs = main_host(packets), True, {}
        # un fichier vient souvent d'un autre réseau : il ne modifie pas la liste d'appareils
        keep, self.engine.on_neighbor = self.engine.on_neighbor, lambda *a: None
        try:
            for ts, raw, full, link in packets:
                self.engine.add(ts, raw, link, full)
        finally:
            self.engine.on_neighbor = keep
        self.capture_state.update(source=name, error="", since=None, lost=0)

    # ---- santé de la connexion ----
    def start_monitor(self, every=5):
        if self.monitor_state["on"] and not self.stop_monitor.is_set():
            return
        self.refresh_network()
        self.stop_monitor = stop = threading.Event()
        self.monitor_state["on"] = True

        def loop():
            try:
                while not stop.is_set():
                    self.measure()
                    stop.wait(every)
            finally:
                if self.stop_monitor is stop:           # sinon, une autre surveillance a déjà pris la suite
                    self.monitor_state["on"] = False
        threading.Thread(target=loop, daemon=True).start()

    def measure(self):
        if self.demo:
            from . import demo
            return self.record(time.time(), *demo.health())
        here = discover.local_ip()
        if discover.offline(here):
            return self.record(time.time(), None, None, None, False)
        if here != self.route_ip:
            self.refresh_network()
        found = self._probe()
        if judge(*found)[1] == "panne" and time.time() > self.reread:        # avant d'accuser quelqu'un : la passerelle ou le DNS ont pu changer
            before = self.net
            self.refresh_network()
            self.reread = time.time() + 30
            if self.net != before:
                found = self._probe()
        self.record(time.time(), *found)

    def _probe(self):
        """Délais du routeur, d'Internet et du DNS en millisecondes, ou None."""
        gw = self.net["gateway"]
        gate = discover.ping(gw) if gw else None
        if gate is None and gw:          # certains routeurs ignorent le ping
            gate = discover.tcp_probe(gw, 80, 1) or discover.tcp_probe(gw, 53, 1)
        if gate is not None:
            self.routers_seen.add(gw)
        net = discover.tcp_probe("1.1.1.1", 443) or discover.tcp_probe("8.8.8.8", 443)
        servers = self.net["dns"][:2]
        dns = (next((ms for ms in map(discover.dns_probe, servers) if ms is not None), None) if servers
               else discover.system_dns_probe())
        return gate, net, dns

    def record(self, now, gate, net, dns, connected=True):
        st = self.monitor_state
        verdict, level = judge(gate, net, dns, connected, self.net["gateway"] in self.routers_seen)
        st["history"].append([now, gate, net, dns])
        old = st["level"]
        st["verdict"], st["level"] = verdict, level
        if level == "panne":
            if old != "panne":
                st["outages"].append({"start": now, "end": None, "cause": verdict})
                del st["outages"][:-100]
        elif st["outages"] and st["outages"][-1]["end"] is None:
            st["outages"][-1]["end"] = now


def judge(gate, net, dns, connected=True, router_known=True):
    """D'où vient le problème ? L'ordre compte : du plus proche au plus loin."""
    if not connected:
        return ("This computer has no network address. The problem is on the PC: Wi-Fi off, cable unplugged "
                "or adapter disabled.", "panne")
    if net is None and gate is None and not router_known:
        return ("Neither the router nor the Internet responds. This router never answered our tests, so the fault may be "
                "the router or the provider. Restart the router first.", "panne")
    if net is None and gate is None:
        return "The router isn't responding. The problem is on your side: Wi-Fi, cable or router.", "panne"
    if net is None:
        return "The router responds, but the Internet doesn't. The problem is the provider or the modem.", "panne"
    if dns is None:
        return "The Internet responds, but the DNS server doesn't. Sites won't open by name.", "panne"
    if gate is not None and gate > 100:
        return "The router is slow to respond. Check the Wi-Fi, or a device using all the bandwidth.", "lent"
    if net > 250:
        return "The Internet is slow to respond, but the local network is fine.", "lent"
    return "Everything is responding normally.", "bon"


def guess_kind(d, net):
    """Type probable d'après les ports et le nom. Une supposition, jamais une certitude."""
    opened = {p["port"] for p in d["ports"] or []}
    name = (d["label"] or d["name"]).lower()
    if d["ip"] == net["gateway"]:
        return "Router"
    if d["ip"] == net["ip"]:
        return "This computer"
    if opened & {9100, 515, 631}:
        return "Printer"
    if 554 in opened:
        return "Camera"
    if 88 in opened and 389 in opened:
        return "Domain controller"
    if opened & {1433, 3306, 5432, 2049, 27017}:
        return "Server"
    for words, kind in ((("iphone", "ipad", "android", "phone", "galaxy", "pixel"), "Mobile"),
                        (("print", "imprim"), "Printer"), (("cam",), "Camera"), (("nas", "serv"), "Server"),
                        (("tv", "roku", "chromecast"), "TV")):
        if any(w in name for w in words):
            return kind
    if 135 in opened or 3389 in opened:
        return "Windows computer"
    return "Mobile or virtual machine" if discover.private_mac(d["mac"]) and not opened else ""


def main_host(packets):
    """L'appareil au centre d'une capture : l'adresse privée la plus présente."""
    seen = Counter()
    for ts, raw, full, link in packets[:3000]:
        p = decode(raw, link)
        if p.sport is not None:
            seen.update((p.src, p.dst))
    for ip, _ in seen.most_common():
        addr = ipaddress.ip_address(ip)
        if addr.is_private and not addr.is_multicast and not ip.endswith(".255"):
            return {ip}
    return set()


def own_mac(net):
    if net.get("mac"):
        return net["mac"]
    if sys.platform.startswith("linux"):
        try:
            return Path("/sys/class/net/%s/address" % net["iface"]).read_text().strip()
        except OSError:
            return ""
    import uuid
    node = uuid.getnode()
    if node >> 40 & 1:                   # valeur au hasard : la vraie MAC est introuvable
        return ""
    return ":".join("%02x" % (node >> s & 255) for s in range(40, -8, -8))
