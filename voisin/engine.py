"""Mémoire de la capture : paquets, conversations, statistiques et alertes."""
import itertools
import threading
import time
from collections import Counter, OrderedDict, defaultdict, deque

from .packets import decode

MAX_PACKETS, MAX_BYTES, MAX_FLOWS = 50_000, 256 << 20, 5_000
HISTORY = 300  # secondes de graphique


def bounded(d, limit):
    """Un réseau hostile ne doit pas pouvoir remplir la mémoire."""
    while len(d) > limit:
        d.pop(next(iter(d)))


class Flow:
    __slots__ = ("id", "a", "b", "proto", "transport", "host", "pa", "pb", "ba", "bb",
                 "first", "last", "retrans", "rtt", "syn", "high", "closed", "program", "n")

    def __init__(self, ident, p):
        self.id = ident
        self.a, self.b = (p.src, p.sport), (p.dst, p.dport)
        self.proto, self.transport, self.host = p.proto, p.transport, ""
        self.pa = self.pb = self.ba = self.bb = self.retrans = 0
        self.first = self.last = p.ts
        self.rtt, self.syn, self.high, self.closed = None, None, {}, False
        self.program, self.n = "", p.n

    def view(self, names):
        return {"id": self.id, "a": self.a[0], "aport": self.a[1], "b": self.b[0], "bport": self.b[1],
                "proto": self.proto, "transport": self.transport,
                "host": self.host or names.get(self.b[0]) or names.get(self.a[0]) or "",
                "sent": self.ba, "received": self.bb, "packets": self.pa + self.pb,
                "first": self.first, "last": self.last, "retrans": self.retrans,
                "rtt": self.rtt, "closed": self.closed,
                "program": self.program, "n": self.n}


class Engine:
    def __init__(self, on_neighbor=None):
        self.lock = threading.RLock()
        self.local_ips, self.gateway = set(), ""
        self.on_neighbor = on_neighbor or (lambda ip, mac, name: None)
        self.quiet_sources = set()       # nos propres analyses ne sont pas des attaques
        self.alerts = OrderedDict()
        self.programs = {}
        self.need_program = threading.Event()      # une connexion attend le nom de son programme
        self.clear()

    def clear(self):
        with self.lock:
            self.packets, self.bytes, self.count, self.total = deque(), 0, 0, 0
            self.flows, self.flow_seq = OrderedDict(), 0
            self.names, self.protos, self.talkers = OrderedDict(), Counter(), Counter()
            self.series = OrderedDict()
            self.arp, self.dhcp_servers = OrderedDict(), {}
            self.syns = OrderedDict()
            self.nx = OrderedDict()
            self.diag, self.dns_wait, self.dns_times = Counter(), OrderedDict(), deque(maxlen=200)
            for key in [k for k in self.alerts if k[0] not in ("nouveau", "port")]:
                del self.alerts[key]     # ces deux alertes viennent de l'inventaire, pas de la capture

    def forget_neighbors(self):
        with self.lock:
            self.arp.clear()

    # ---- entrée des paquets ----
    def add(self, ts, raw, link, length=None):
        p = decode(raw, link, ts, length)
        p.layers = []                    # recalculées à la demande, pour la mémoire
        with self.lock:
            self.count += 1
            p.n = self.count
            self.total += p.length
            self.packets.append(p)
            self.bytes += len(raw)
            while len(self.packets) > MAX_PACKETS or self.bytes > MAX_BYTES:
                self.bytes -= len(self.packets.popleft().raw)
            self.protos[p.proto] += p.length
            self._series(p)
            if p.sport is not None:
                self._flow(p)
            self._detect(p)
            if "note" in p.meta:
                self.diag[p.meta["note"]] += 1
                p.info += " [%s]" % p.meta["note"]
        return p

    def _series(self, p):
        slot = self.series.setdefault(int(p.ts), [0, 0])
        slot[1 if p.src in self.local_ips else 0] += p.length
        bounded(self.series, HISTORY * 2)
        self.talkers[p.src] += p.length
        if len(self.talkers) > 4000:
            self.talkers = Counter(dict(self.talkers.most_common(2000)))

    def _name_program(self, f):
        for ip, port in (f.a, f.b):
            if ip in self.local_ips and not f.program:
                f.program = self.programs.get((f.transport, port), "")

    def learn_programs(self, found):
        """Reçoit {(transport, port local): programme} et complète les conversations récentes."""
        with self.lock:
            self.programs = found
            for f in itertools.islice(reversed(self.flows.values()), 300):
                if not f.program:
                    self._name_program(f)

    def _flow(self, p):
        ends = (p.src, p.sport), (p.dst, p.dport)
        key = (p.transport,) + (ends if ends[0] <= ends[1] else ends[::-1])
        f = self.flows.get(key)
        if f is None or (f.closed and p.flags & 0x12 == 2):
            self.flow_seq += 1
            f = self.flows[key] = Flow(self.flow_seq, p)
            # capture commencée en cours de route : le client est le port le plus haut
            if p.flags & 0x12 == 0x12 or (p.flags & 2 == 0 and p.sport < 1024 <= p.dport):
                f.a, f.b = f.b, f.a
        self.flows.move_to_end(key)
        bounded(self.flows, MAX_FLOWS)
        f.last, f.n = p.ts, p.n
        if not f.program:
            self._name_program(f)
            if not f.program and f.pa + f.pb == 0:
                self.need_program.set()
        if ends[0] == f.a:
            f.pa, f.ba = f.pa + 1, f.ba + p.length
        else:
            f.pb, f.bb = f.pb + 1, f.bb + p.length
        if p.proto != p.transport:
            f.proto = p.proto
        if p.meta.get("host"):
            f.host = p.meta["host"]
        if p.transport != "TCP":
            return
        if p.flags & 0x12 == 2:
            f.syn = p.ts
        elif p.flags & 0x12 == 0x12 and f.syn and f.rtt is None:
            f.rtt = max(0.0, p.ts - f.syn) * 1000
        if p.flags & 4 and f.syn and f.rtt is None and ends[0] == f.b:
            p.meta["note"] = "connexion refusée"
        if p.flags & 5:
            f.closed = True
        size = p.payload[1] - p.payload[0]
        if size:
            end, high = (p.seq + size) & 0xFFFFFFFF, f.high.get(ends[0])
            if high is None or 0 < ((end - high) & 0xFFFFFFFF) < 0x80000000:
                f.high[ends[0]] = end
            elif size > 1:               # un octet seul est un simple maintien de connexion
                f.retrans += 1
                p.meta["note"] = "retransmission"

    # ---- alertes ----
    def alert(self, key, level, title, why, todo, evidence="", ts=None):
        with self.lock:
            ts = ts or time.time()
            a = self.alerts.get(key)
            if a:
                a["count"] += 1
                a["last"] = ts
                a["evidence"] = evidence or a["evidence"]
                return
            self.alerts[key] = {"key": key, "level": level, "title": title, "why": why,
                                "todo": todo, "evidence": evidence, "count": 1, "first": ts, "last": ts}
            bounded(self.alerts, 500)

    def neighbor(self, ip, mac, name="", ts=None):
        """Observe un couple IP et MAC ; sert aussi à la découverte."""
        if ip in ("0.0.0.0", "", "::") or mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            return
        with self.lock:
            old = self.arp.get(ip)
            self.arp[ip] = mac
            bounded(self.arp, 5000)
            twin = "" if ip != self.gateway or old == mac else next(
                (x for x, hw in self.arp.items() if hw == mac and x != ip and ":" not in x), "")
        if twin:
            self.alert(("jumeau", ip), "moyen", "La passerelle et %s ont la même adresse MAC" % twin,
                       "Un appareil se fait peut-être passer pour la passerelle afin de lire le trafic. Un routeur "
                       "à plusieurs adresses ou un répéteur Wi-Fi donne le même signe.",
                       "Comparez la MAC avec l'étiquette du routeur. Si elle ne correspond pas, débranchez l'appareil "
                       "%s et avertissez le responsable du réseau." % twin, "%s et %s : %s" % (ip, twin, mac), ts)
        if old and old != mac:
            gate = ip == self.gateway
            self.alert(("arp", ip), "grave" if gate else "moyen",
                       "La passerelle a changé d'adresse MAC" if gate else "Deux appareils utilisent %s" % ip,
                       "Quelqu'un peut se faire passer pour cet appareil et lire le trafic. "
                       "Un remplacement de matériel ou un conflit d'adresse donne le même signe.",
                       "Comparez la MAC avec l'étiquette du routeur ou de l'appareil. Si elle ne "
                       "correspond pas, débranchez l'appareil inconnu et avertissez le responsable du réseau.",
                       "%s : %s, puis %s" % (ip, old, mac), ts)
        self.on_neighbor(ip, mac, name)

    def _detect(self, p):
        m = p.meta
        if "arp" in m:
            self.neighbor(m["arp"]["ip"], m["arp"]["mac"], ts=p.ts)
        elif "ndp" in m:
            self.neighbor(m["ndp"]["ip"], m["ndp"]["mac"], ts=p.ts)
        elif "dns" in m:
            self._detect_dns(p, m["dns"])
        elif "dhcp" in m:
            d = m["dhcp"]
            if d.get("name") and d.get("type") == "Request":
                self.names[p.src if p.src != "0.0.0.0" else d["mac"]] = d["name"]
            if d.get("server") and d.get("type") in ("Offer", "ACK"):
                self.dhcp_servers[d["server"]] = p.ts
                if len(self.dhcp_servers) > 1:
                    self.alert(("dhcp",), "grave", "Plusieurs serveurs DHCP répondent",
                               "Un second serveur DHCP distribue des adresses. C'est souvent un routeur "
                               "personnel branché par erreur, parfois une attaque.",
                               "Repérez l'appareil qui n'est pas votre routeur et débranchez-le.",
                               ", ".join(sorted(self.dhcp_servers)[:8]), p.ts)
        if m.get("cleartext"):
            self.alert(("clair", m["cleartext"], p.dst), "grave", "Connexion en clair avec %s" % m["cleartext"],
                       "Le nom d'usager et le mot de passe passent sans chiffrement. Toute personne "
                       "sur le trajet peut les lire. Voisin Malin ne les affiche pas dans ce résumé.",
                       "Passez à une version chiffrée (SSH, FTPS, HTTPS), puis changez le mot de passe.",
                       "%s vers %s" % (p.src, p.dst), p.ts)
        if m.get("smb1"):
            self.alert(("smb1", p.dst), "grave", "Partage de fichiers SMB version 1",
                       "Cette ancienne version a des failles connues, utilisées par des rançongiciels.",
                       "Désactivez SMB 1 sur l'appareil, ou remplacez-le s'il ne connaît rien d'autre.",
                       "%s vers %s" % (p.src, p.dst), p.ts)
        if m.get("tls") in ("SSL 3.0", "TLS 1.0", "TLS 1.1"):
            self.alert(("tls", p.src), "moyen", "Chiffrement dépassé (%s)" % m["tls"],
                       "Ce serveur accepte une version de TLS retirée des bonnes pratiques.",
                       "Activez TLS 1.2 ou 1.3 sur le serveur, ou mettez-le à jour.",
                       "Serveur %s" % p.src, p.ts)
        if p.transport == "TCP" and p.flags & 0x12 == 2 and p.src not in self.quiet_sources:
            seen = self.syns.setdefault((p.src, p.dst), {})
            seen[p.dport] = p.ts
            bounded(self.syns, 5000)
            if len(seen) >= 20:
                seen = {k: t for k, t in seen.items() if p.ts - t < 15}
                self.syns[(p.src, p.dst)] = seen
                if len(seen) >= 20:
                    self.alert(("scan", p.src, p.dst), "moyen", "%s teste les ports de %s" % (p.src, p.dst),
                               "Au moins 20 ports différents en 15 secondes. C'est un outil d'inventaire, "
                               "ou un appareil infecté qui cherche une cible.",
                               "Demandez à qui appartient cet appareil. Si personne ne sait, isolez-le "
                               "du réseau et lancez un antivirus.", "%d ports" % len(seen), p.ts)
                    self.syns[(p.src, p.dst)] = {}

    def _detect_dns(self, p, d):
        key = (p.src, p.sport, d["id"]) if not d["reply"] else (p.dst, p.dport, d["id"])
        if not d["reply"]:
            self.dns_wait[key] = p.ts
            bounded(self.dns_wait, 2000)
            name = d["questions"][0][0] if d["questions"] else ""
            if len(name) > 100 and p.proto == "DNS":
                self.alert(("tunnel", p.src), "moyen", "Noms DNS anormalement longs",
                           "Des données peuvent être cachées dans les questions DNS. Certains antivirus "
                           "et réseaux de diffusion font pareil sans danger.",
                           "Vérifiez le domaine demandé et les programmes ouverts sur l'appareil.",
                           "%s demande %s…" % (p.src, name[:80]), p.ts)
            return
        if key in self.dns_wait and p.proto == "DNS":
            self.dns_times.append(max(0.0, p.ts - self.dns_wait.pop(key)) * 1000)
        if d["code"] and p.proto == "DNS":
            p.meta["note"] = "échec DNS"
        for name, kind, value, _ in d["answers"]:
            if kind in (1, 28):
                self.names[value] = d["questions"][0][0] if d["questions"] else name
        bounded(self.names, 10_000)
        if d["code"] == 3 and p.proto == "DNS":
            times = self.nx.setdefault(p.dst, deque(maxlen=50))
            bounded(self.nx, 2000)
            times.append(p.ts)
            if len(times) == 50 and p.ts - times[0] < 60:
                self.alert(("nx", p.dst), "moyen", "Beaucoup de noms inexistants",
                           "Cet appareil a demandé 50 noms introuvables en une minute. Cela arrive avec "
                           "une mauvaise configuration DNS et avec certains logiciels malveillants.",
                           "Vérifiez le suffixe DNS de l'appareil, puis lancez un antivirus.", p.dst, p.ts)

    # ---- lecture ----
    def list_packets(self, after=0, test=None, limit=500):
        """Avec after=0, les plus récents ; sinon ce qui suit ce numéro."""
        with self.lock:
            snapshot = list(self.packets)
        out = []
        for p in reversed(snapshot):
            if p.n <= after or len(out) >= limit:
                break
            if test is None or test(p):
                out.append(p)
        return out[::-1]

    def get(self, n):
        with self.lock:
            i = n - self.packets[0].n if self.packets else -1
            return self.packets[i] if 0 <= i < len(self.packets) else None

    def list_flows(self, limit=300):
        with self.lock:
            flows = sorted(self.flows.values(), key=lambda f: -(f.ba + f.bb))[:limit]
            return [f.view(self.names) for f in flows]

    def http_flows(self, limit=50):
        with self.lock:
            return [f.n for f in reversed(self.flows.values()) if f.proto == "HTTP"][:limit]

    def stream(self, n, limit=200_000):
        """Contenu d'une conversation, remis dans l'ordre et sans doublon."""
        first = self.get(n)
        if not first or not first.transport or first.sport is None:
            return []
        ends = {(first.src, first.sport), (first.dst, first.dport)}
        with self.lock:
            mine = [p for p in self.packets if p.transport == first.transport
                    and {(p.src, p.sport), (p.dst, p.dport)} == ends]
        out, size, nxt, waiting = [], 0, {}, defaultdict(list)

        def push(side, chunk):
            nonlocal size
            chunk = chunk[:max(0, limit - size)]
            size += len(chunk)
            if out and out[-1][0] == side:
                out[-1][1].extend(chunk)
            elif chunk:
                out.append((side, bytearray(chunk)))

        def tcp(side, seq, data):
            want = nxt.setdefault(side, seq)
            gap = (seq - want) & 0xFFFFFFFF
            if gap >= 0x80000000:        # déjà reçu, en tout ou en partie
                data = data[0x100000000 - gap:]
                gap = 0
            if gap:
                waiting[side].append((seq, data))
                return False
            if data:
                push(side, data)
                nxt[side] = (want + len(data)) & 0xFFFFFFFF
            return bool(data)

        for p in mine:
            side = (p.src, p.sport)
            if p.transport != "TCP":
                push(side, p.data)
                continue
            if p.flags & 2:
                nxt[side] = (p.seq + 1) & 0xFFFFFFFF
                continue
            if p.data and tcp(side, p.seq, p.data):
                moved = True
                while moved and waiting[side]:
                    held, waiting[side] = waiting[side], []
                    moved = any([tcp(side, s, d) for s, d in held])
        for side, held in waiting.items():   # trous jamais comblés : on montre quand même
            for _, data in sorted(held):
                push(side, data)
        return [("%s:%s" % side, bytes(chunk)) for side, chunk in out if chunk]

    def summary(self):
        with self.lock:
            last = max(self.series, default=0)
            return {
                "packets": self.count, "kept": len(self.packets), "bytes": self.total,
                "series": [[t] + self.series.get(t, [0, 0]) for t in range(last - 119, last + 1)] if last else [],
                "protos": self.protos.most_common(10),
                "talkers": [{"ip": ip, "bytes": b, "name": self.names.get(ip, "")}
                            for ip, b in self.talkers.most_common(8)],
                "diag": dict(self.diag),
                "dns_ms": sum(self.dns_times) / len(self.dns_times) if self.dns_times else None,
            }
