"""Décodage des paquets, écrit à partir des spécifications publiques (RFC, IEEE).

decode(raw, linktype) renvoie un Packet. Les octets viennent du réseau et ne
sont donc jamais fiables : une trame tronquée ou absurde ne doit rien casser.
"""
import ipaddress
import struct

LINK_NULL, LINK_ETHERNET, LINK_RAW, LINK_SLL, LINK_SLL2 = 0, 1, 101, 113, 276

SERVICES = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP", 53: "DNS",
    67: "DHCP", 68: "DHCP", 69: "TFTP", 80: "HTTP", 88: "KERBEROS", 110: "POP3",
    123: "NTP", 135: "RPC", 137: "NBNS", 138: "NETBIOS", 139: "SMB", 143: "IMAP",
    161: "SNMP", 162: "SNMP", 389: "LDAP", 443: "TLS", 445: "SMB", 465: "SMTPS",
    514: "SYSLOG", 546: "DHCPv6", 547: "DHCPv6", 554: "RTSP", 587: "SMTP", 631: "IPP", 636: "LDAPS",
    853: "DNS-TLS", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1883: "MQTT",
    1900: "SSDP", 3306: "MYSQL", 3389: "RDP", 5060: "SIP", 5353: "MDNS",
    5355: "LLMNR", 5432: "POSTGRES", 5900: "VNC", 5985: "WINRM", 6379: "REDIS",
    8080: "HTTP", 8443: "TLS", 9100: "PRINT", 51820: "WIREGUARD",
}
DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT",
             28: "AAAA", 33: "SRV", 47: "NSEC", 64: "SVCB", 65: "HTTPS", 255: "ANY"}
DNS_CODES = {0: "success", 1: "bad format", 2: "server failure",
             3: "name doesn't exist", 4: "not supported", 5: "refused"}
DHCP_TYPES = {1: "Discover", 2: "Offer", 3: "Request", 4: "Decline", 5: "ACK",
              6: "NAK", 7: "Release", 8: "Inform"}
ICMP_TYPES = {0: "ping reply", 3: "destination unreachable", 5: "redirect",
              8: "ping request", 11: "time to live expired"}
ICMP6_TYPES = {1: "destination unreachable", 2: "packet too big", 3: "time expired",
               128: "ping request", 129: "ping reply", 133: "router solicitation",
               134: "router advertisement", 135: "neighbor solicitation", 136: "neighbor advertisement",
               143: "multicast report"}
TLS_VERSIONS = {0x300: "SSL 3.0", 0x301: "TLS 1.0", 0x302: "TLS 1.1",
                0x303: "TLS 1.2", 0x304: "TLS 1.3"}
HTTP_STARTS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ",
               b"PATCH ", b"CONNECT ", b"HTTP/1.")


class Packet:
    __slots__ = ("n", "ts", "raw", "link", "length", "src", "dst", "sport", "dport",
                 "smac", "dmac", "proto", "transport", "info", "layers", "meta",
                 "payload", "seq", "ack", "flags", "ttl")

    def __init__(self, raw, link, ts=0.0, length=None):
        self.n = 0
        self.ts, self.raw, self.link = ts, raw, link
        self.length = len(raw) if length is None else length
        self.src = self.dst = self.smac = self.dmac = ""
        self.sport = self.dport = self.seq = self.ack = self.ttl = None
        self.proto, self.transport, self.info, self.flags = "?", "", "", 0
        self.layers, self.meta, self.payload = [], {}, (0, 0)

    @property
    def data(self):
        return self.raw[self.payload[0]:self.payload[1]]

    def layer(self, name, *fields):
        """Chaque champ : (étiquette, valeur, position, taille)."""
        self.layers.append((name, fields))


def mac(b):
    return ":".join("%02x" % x for x in b)


def ip4(b):
    return "%d.%d.%d.%d" % tuple(b)


def ip6(b):
    return str(ipaddress.IPv6Address(bytes(b)))


def text(b):
    """Octets du réseau vers texte affichable, sans caractère de contrôle."""
    return "".join(c if c.isprintable() else "." for c in b.decode("utf-8", "replace"))


def decode(raw, link=LINK_ETHERNET, ts=0.0, length=None):
    p = Packet(raw, link, ts, length)
    try:
        _link(p)
    except (struct.error, IndexError, ValueError, TypeError):
        p.info = (p.info + " [incomplete frame]").strip()
    return p


def _link(p):
    r = p.raw
    if p.link == LINK_ETHERNET:
        p.dmac, p.smac = mac(r[:6]), mac(r[6:12])
        kind, = struct.unpack_from("!H", r, 12)
        off = 14
        p.layer("Ethernet", ("Destination", p.dmac, 0, 6), ("Source", p.smac, 6, 6),
                ("Type", "0x%04x" % kind, 12, 2))
        while kind in (0x8100, 0x88A8):
            tag, kind = struct.unpack_from("!HH", r, off)
            p.meta["vlan"] = tag & 0xFFF
            p.layer("VLAN 802.1Q", ("Identifier", tag & 0xFFF, off, 2),
                    ("Priority", tag >> 13, off, 1))
            off += 4
    elif p.link == LINK_RAW:
        off, kind = 0, 0x86DD if r[0] >> 4 == 6 else 0x0800
    elif p.link == LINK_NULL:
        off, kind = 4, 0x86DD if r[4] >> 4 == 6 else 0x0800
    elif p.link == LINK_SLL:
        kind, = struct.unpack_from("!H", r, 14)
        p.smac, off = mac(r[6:12]), 16
    elif p.link == LINK_SLL2:
        kind, = struct.unpack_from("!H", r, 0)
        p.smac, off = mac(r[12:18]), 20
    else:
        p.info = "Link type %d is not supported" % p.link
        return
    p.src, p.dst = p.smac, p.dmac
    if kind == 0x0800:
        _ipv4(p, off)
    elif kind == 0x86DD:
        _ipv6(p, off)
    elif kind == 0x0806:
        _arp(p, off)
    elif kind == 0x88CC:
        _lldp(p, off)
    elif kind < 0x0600:
        p.proto = "STP" if r[off:off + 3] == b"\x42\x42\x03" else "LLC"
        p.info = "Spanning tree (switch)" if p.proto == "STP" else "802.3 frame"
    else:
        p.proto, p.info = "ETH", "Type 0x%04x" % kind


def _arp(p, o):
    r = p.raw
    p.proto = "ARP"
    op, = struct.unpack_from("!H", r, o + 6)
    if len(r) < o + 28:
        raise ValueError
    smac, sip, tmac, tip = mac(r[o+8:o+14]), ip4(r[o+14:o+18]), mac(r[o+18:o+24]), ip4(r[o+24:o+28])
    p.src, p.dst = sip, tip
    p.meta["arp"] = {"op": op, "mac": smac, "ip": sip}
    p.info = "Who has %s? Tell %s" % (tip, sip) if op == 1 else "%s is at %s" % (sip, smac)
    p.layer("ARP", ("Operation", "request" if op == 1 else "reply", o + 6, 2),
            ("Source MAC", smac, o + 8, 6), ("Source IP", sip, o + 14, 4),
            ("Target MAC", tmac, o + 18, 6), ("Target IP", tip, o + 24, 4))


def _lldp(p, o):
    p.proto, r, fields = "LLDP", p.raw, []
    while o + 2 <= len(r):
        head, = struct.unpack_from("!H", r, o)
        kind, size = head >> 9, head & 0x1FF
        if kind == 0:
            break
        if kind in (4, 5, 6):
            label = {4: "Port", 5: "Name", 6: "Description"}[kind]
            fields.append((label, text(r[o+2:o+2+size]), o + 2, size))
        o += 2 + size
    p.layer("LLDP", *fields)
    p.info = "Switch: " + ", ".join(str(f[1]) for f in fields)


def _ipv4(p, o):
    r = p.raw
    ihl = (r[o] & 15) * 4
    if r[o] >> 4 != 4 or ihl < 20:
        raise ValueError
    total, ident, frag = struct.unpack_from("!HHH", r, o + 2)
    p.ttl, num = r[o + 8], r[o + 9]
    p.src, p.dst = ip4(r[o+12:o+16]), ip4(r[o+16:o+20])
    # total vaut 0 quand la carte réseau segmente elle-même (TSO)
    end = min(len(r), o + total) if total else len(r)
    p.layer("IPv4", ("Source", p.src, o + 12, 4), ("Destination", p.dst, o + 16, 4),
            ("Time to live (TTL)", p.ttl, o + 8, 1), ("Length", total, o + 2, 2),
            ("Identifier", ident, o + 4, 2), ("Protocol", num, o + 9, 1))
    if frag & 0x1FFF:
        p.proto, p.info = "IPv4", "Fragment, offset %d" % ((frag & 0x1FFF) * 8)
        return
    _transport(p, num, o + ihl, end)


def _ipv6(p, o):
    r = p.raw
    size, num, p.ttl = struct.unpack_from("!HBB", r, o + 4)
    if len(r) < o + 40:
        raise ValueError
    p.src, p.dst = ip6(r[o+8:o+24]), ip6(r[o+24:o+40])
    p.layer("IPv6", ("Source", p.src, o + 8, 16), ("Destination", p.dst, o + 24, 16),
            ("Hop limit", p.ttl, o + 7, 1), ("Length", size, o + 4, 2))
    end = min(len(r), o + 40 + size) if size else len(r)
    o += 40
    while num in (0, 43, 44, 60):
        if num == 44 and struct.unpack_from("!H", r, o + 2)[0] >> 3:
            p.proto, p.info = "IPv6", "Fragment"
            return
        num, o = r[o], o + (8 if num == 44 else (r[o + 1] + 1) * 8)
    _transport(p, num, o, end)


def _transport(p, num, o, end):
    r = p.raw
    if num == 6:
        p.transport = p.proto = "TCP"
        p.sport, p.dport, p.seq, p.ack, off, p.flags, win = struct.unpack_from("!HHIIBBH", r, o)
        head = (off >> 4) * 4
        if head < 20:
            raise ValueError
        names = " ".join(n for b, n in ((2, "SYN"), (16, "ACK"), (8, "PSH"), (1, "FIN"),
                                        (4, "RST"), (32, "URG")) if p.flags & b)
        p.payload = (min(o + head, end), end)
        p.layer("TCP", ("Source port", p.sport, o, 2), ("Destination port", p.dport, o + 2, 2),
                ("Sequence", p.seq, o + 4, 4), ("Acknowledgment", p.ack, o + 8, 4),
                ("Flags", names, o + 13, 1), ("Window", win, o + 14, 2))
        size = p.payload[1] - p.payload[0]
        if win == 0 and not p.flags & 7:
            p.meta["note"] = "window full"
        p.info = "%d to %d [%s] %d bytes" % (p.sport, p.dport, names, size)
        if size:
            _tcp_app(p)
    elif num == 17:
        p.transport = p.proto = "UDP"
        p.sport, p.dport, size = struct.unpack_from("!HHH", r, o)
        p.payload = (o + 8, end)
        p.layer("UDP", ("Source port", p.sport, o, 2), ("Destination port", p.dport, o + 2, 2),
                ("Length", size, o + 4, 2))
        p.info = "%d to %d, %d bytes" % (p.sport, p.dport, max(0, end - o - 8))
        _udp_app(p)
    elif num in (1, 58):
        p.proto = p.transport = "ICMP" if num == 1 else "ICMPv6"
        kind, code = r[o], r[o + 1]
        p.info = (ICMP_TYPES if num == 1 else ICMP6_TYPES).get(kind, "type %d" % kind)
        p.info = p.info[0].upper() + p.info[1:]
        if num == 58 and kind == 136 and end >= o + 32 and r[o + 24] == 2:
            p.meta["ndp"] = {"ip": ip6(r[o+8:o+24]), "mac": mac(r[o+26:o+32])}
        p.layer(p.proto, ("Type", "%d, %s" % (kind, p.info), o, 1), ("Code", code, o + 1, 1))
    else:
        p.proto = {2: "IGMP", 47: "GRE", 50: "ESP", 51: "AH", 89: "OSPF", 132: "SCTP"}.get(num, "IP")
        p.info = "IP protocol %d" % num


def _service(p):
    return SERVICES.get(p.dport) or SERVICES.get(p.sport)


def _tcp_app(p):
    d, base = p.data, p.payload[0]
    svc = _service(p)
    if d.startswith(HTTP_STARTS):
        _http(p, d, base)
    elif len(d) > 5 and d[0] in (20, 21, 22, 23) and d[1] == 3 and d[2] <= 4:
        _tls(p, d, base)
    elif d.startswith(b"SSH-"):
        p.proto, p.info = "SSH", text(d.split(b"\n")[0].strip())
    elif svc == "DNS" and len(d) > 14:
        _dns(p, d[2:], base + 2, "DNS")
    elif svc in ("FTP", "SMTP", "POP3", "IMAP"):
        p.proto = svc
        p.info = mask_line(text(d.split(b"\r\n")[0][:120]))
        first = d[:40].upper()
        if first.startswith((b"PASS ", b"AUTH PLAIN", b"AUTH LOGIN")) or b" LOGIN " in first:
            p.meta["cleartext"] = svc
    elif svc == "TELNET":
        p.proto, p.info, p.meta["cleartext"] = "TELNET", "Telnet session", "Telnet"
    elif d[4:8] in (b"\xffSMB", b"\xfeSMB"):
        p.proto = "SMB"
        p.info = "SMB version 1 (obsolete)" if d[4] == 0xFF else "SMB version 2 or 3"
        if d[4] == 0xFF:
            p.meta["smb1"] = True
    elif svc and svc not in ("TLS", "HTTP"):
        p.proto = svc


def mask_line(line):
    up = line.upper()
    for word in ("PASS ", "AUTH PLAIN ", "AUTH LOGIN "):
        if up.startswith(word):
            return line[:len(word)] + "[hidden]"
    if " LOGIN " in up:
        return line[:up.index(" LOGIN ") + 7] + "[hidden]"
    return line


def _http(p, d, base):
    p.proto = "HTTP"
    head = d.split(b"\r\n\r\n")[0].split(b"\r\n")
    p.info = text(head[0])[:200]
    fields, pos = [("Line", p.info, base, len(head[0]))], base + len(head[0]) + 2
    for line in head[1:40]:
        name, _, value = line.partition(b":")
        low, value = name.strip().lower(), text(value.strip())[:300]
        if low == b"host":
            p.meta["host"] = value.split(":")[0]
        if low == b"authorization" and value.lower().startswith("basic"):
            p.meta["cleartext"] = "HTTP Basic"
        if low in (b"authorization", b"cookie", b"set-cookie", b"proxy-authorization"):
            value = "[hidden]"
        fields.append((text(name), value, pos, len(line)))
        pos += len(line) + 2
    p.layer("HTTP", *fields)


def _tls(p, d, base):
    p.proto = "TLS"
    kind, ver = d[0], struct.unpack_from("!H", d, 1)[0]
    p.info = {20: "Key change", 21: "TLS alert", 22: "Handshake",
              23: "Encrypted data"}[kind]
    fields = [("Content", p.info, base, 1)]
    if kind == 22 and len(d) > 43 and d[5] in (1, 2):
        client = d[5] == 1
        ver, = struct.unpack_from("!H", d, 9)
        o = 43 + 1 + d[43]
        if client:
            o += 2 + struct.unpack_from("!H", d, o)[0]
            o += 1 + d[o]
        else:
            fields.append(("Cipher suite", "0x%04x" % struct.unpack_from("!H", d, o)[0], base + o, 2))
            o += 3
        p.info = "Client Hello" if client else "Server Hello"
        stop = min(len(d), o + 2 + (struct.unpack_from("!H", d, o)[0] if o + 2 <= len(d) else 0))
        o += 2
        while o + 4 <= stop:
            ext, size = struct.unpack_from("!HH", d, o)
            if o + 4 + size > len(d):        # la suite est dans le paquet suivant
                break
            if client and ext == 0 and size > 5:
                n, = struct.unpack_from("!H", d, o + 7)
                p.meta["host"] = text(d[o + 9:o + 9 + n])
                fields.append(("Requested site (SNI)", p.meta["host"], base + o + 9, n))
                p.info += ", " + p.meta["host"]
            elif not client and ext == 43 and size == 2:
                ver, = struct.unpack_from("!H", d, o + 4)
            o += 4 + size
        if not client:
            p.meta["tls"] = TLS_VERSIONS.get(ver, "0x%04x" % ver)
            p.info += ", " + p.meta["tls"]
    fields.append(("Version", TLS_VERSIONS.get(ver, "0x%04x" % ver), base + 1, 2))
    p.layer("TLS", *fields)


def hello_part(data):
    """Début d'un Client Hello : (site demandé, message complet ?)."""
    p = Packet(data, 0)
    try:
        _tls(p, data, 0)
    except (struct.error, IndexError, ValueError):
        pass
    return p.meta.get("host", ""), len(data) >= 5 + struct.unpack_from("!H", data, 3)[0]


def _udp_app(p):
    d, base, svc = p.data, p.payload[0], _service(p)
    if svc in ("DNS", "MDNS", "LLMNR"):
        _dns(p, d, base, svc)
    elif svc == "NBNS":
        p.proto, p.info = "NBNS", "NetBIOS name " + (nb_name(d[12:46]) if len(d) >= 46 else "")
    elif svc == "DHCP":
        _dhcp(p, d, base)
    elif svc == "SSDP" and d:
        p.proto, p.info = "SSDP", text(d.split(b"\r\n")[0])[:120]
    elif svc == "NTP" and len(d) >= 48:
        p.proto = "NTP"
        p.info = {3: "Time request", 4: "Time reply"}.get(d[0] & 7, "Time sync")
    elif 443 in (p.sport, p.dport) and d and d[0] & 0x40:
        p.proto, p.info = "QUIC", "Encrypted HTTP/3, %d bytes" % len(d)
    elif svc:
        p.proto = svc


def nb_name(b):
    chars = bytes(((b[i] - 65) << 4 | (b[i + 1] - 65)) & 255 for i in range(1, 31, 2))
    return text(chars).strip()


def dns_name(d, o):
    """Lit un nom compressé. Les pointeurs ne peuvent que reculer : pas de boucle."""
    parts, end, limit = [], None, o
    while True:
        size = d[o]
        if size == 0:
            o += 1
            break
        if size >= 0xC0:
            target = struct.unpack_from("!H", d, o)[0] & 0x3FFF
            end = end or o + 2
            if target >= limit:
                raise ValueError
            o = limit = target
            continue
        if size > 63 or o + 1 + size > len(d):
            raise ValueError
        parts.append(text(d[o + 1:o + 1 + size]))
        o += 1 + size
        if len(parts) > 128:
            raise ValueError
    return ".".join(parts) or ".", end or o


def parse_dns(d):
    ident, flags, qd, an = struct.unpack_from("!HHHH", d, 0)
    out = {"id": ident, "reply": bool(flags & 0x8000), "code": flags & 15,
           "questions": [], "answers": []}
    o = 12
    for _ in range(min(qd, 20)):
        name, o = dns_name(d, o)
        out["questions"].append((name, struct.unpack_from("!H", d, o)[0]))
        o += 4
    for _ in range(min(an, 100)):
        name, o = dns_name(d, o)
        kind, _c, ttl, size = struct.unpack_from("!HHIH", d, o)
        o += 10
        body = d[o:o + size]
        if kind == 1 and size == 4:
            value = ip4(body)
        elif kind == 28 and size == 16:
            value = ip6(body)
        elif kind in (2, 5, 12):
            value = dns_name(d, o)[0]
        elif kind == 33:
            value = dns_name(d, o + 6)[0]
        else:
            value = text(body[:80])
        out["answers"].append((name, kind, value, ttl))
        o += size
    return out


def _dns(p, d, base, svc):
    p.proto = svc
    m = p.meta["dns"] = parse_dns(d)
    q = m["questions"][0] if m["questions"] else (m["answers"][0][:2] if m["answers"] else ("", 0))
    kind = DNS_TYPES.get(q[1], str(q[1]))
    fields = [("Identifier", "0x%04x" % m["id"], base, 2),
              ("Result", DNS_CODES.get(m["code"], m["code"]) if m["reply"] else "query", base + 2, 2)]
    fields += [("Query", "%s %s" % (n, DNS_TYPES.get(t, t)), base + 12, len(n) + 2) for n, t in m["questions"]]
    fields += [("Answer", "%s %s %s" % (n, DNS_TYPES.get(t, t), v), base, 0) for n, t, v, _ in m["answers"]]
    p.layer(svc, *fields)
    if m["reply"]:
        got = ", ".join(a[2] for a in m["answers"][:3]) if m["code"] == 0 else DNS_CODES.get(m["code"], "error")
        p.info = "Reply %s %s: %s" % (kind, q[0], got or "empty")
    else:
        p.info = "Query %s %s" % (kind, q[0])


def _dhcp(p, d, base):
    p.proto = "DHCP"
    if d[236:240] != b"\x63\x82\x53\x63":
        return
    info = {"mac": mac(d[28:34]), "ip": ip4(d[16:20])}
    fields, o = [("Client MAC", info["mac"], base + 28, 6), ("Offered address", info["ip"], base + 16, 4)], 240
    while o + 1 < len(d) and d[o] != 255:
        if d[o] == 0:
            o += 1
            continue
        opt, size = d[o], d[o + 1]
        v = d[o + 2:o + 2 + size]
        if opt == 53 and size == 1:
            info["type"] = DHCP_TYPES.get(v[0], str(v[0]))
            fields.append(("Message", info["type"], base + o, 3))
        elif opt == 12:
            info["name"] = text(v)
            fields.append(("Device name", info["name"], base + o + 2, size))
        elif opt == 54 and size == 4:
            info["server"] = ip4(v)
            fields.append(("DHCP server", info["server"], base + o + 2, 4))
        elif opt == 3 and size >= 4:
            fields.append(("Gateway", ip4(v[:4]), base + o + 2, 4))
        elif opt == 6 and size >= 4:
            fields.append(("DNS server", ip4(v[:4]), base + o + 2, 4))
        o += 2 + size
    p.meta["dhcp"] = info
    p.info = "DHCP %s, %s" % (info.get("type", "?"), info.get("name") or info["mac"])
    p.layer("DHCP", *fields)
