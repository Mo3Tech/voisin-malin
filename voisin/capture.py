"""Sources de paquets : carte réseau en direct, et fichiers pcap ou pcapng."""
import ctypes
import ctypes
import io
import os
import socket
import struct
import sys
import time

from .packets import LINK_ETHERNET, LINK_NULL, LINK_RAW

SNAPLEN = 65535


class CaptureError(Exception):
    pass


def open_live(iface, local_ip, guid=""):
    """Renvoie (type de lien, lire, fermer). lire() donne (heure, octets) ou None.

    lire.lost(), quand il existe, donne les paquets perdus depuis le début.
    """
    try:
        if sys.platform == "win32":
            lib = load_pcap()
            if lib and guid:              # Npcap, s'il est déjà installé, montre aussi ARP et IPv6
                return open_pcap(lib, "\\Device\\NPF_" + guid)
            return _open_windows(local_ip)
        if sys.platform.startswith("linux"):
            return _open_linux(iface)
        return _open_bpf(iface)
    except PermissionError:
        raise CaptureError(
            "La capture demande des droits d'administrateur. " +
            ("Fermez Voisin Malin, puis rouvrez-le par clic droit, « Exécuter en tant qu'administrateur »."
             if sys.platform == "win32" else "Relancez Voisin Malin avec sudo.")) from None
    except OSError as e:
        raise CaptureError("Impossible d'ouvrir la carte réseau : %s" % e) from None


class _Header(ctypes.Structure):
    # « long » fait 4 octets sous Windows et 8 ailleurs : ctypes suit la plateforme
    _fields_ = [("sec", ctypes.c_long), ("usec", ctypes.c_long),
                ("cap", ctypes.c_uint32), ("full", ctypes.c_uint32)]


def load_pcap():
    """Bibliothèque pcap de Npcap, si elle est déjà installée. Sinon None."""
    try:
        folder = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "Npcap")
        if not os.path.isdir(folder):
            return None
        os.add_dll_directory(folder)
        return ctypes.CDLL(os.path.join(folder, "wpcap.dll"))
    except OSError:
        return None


def limit(link):
    """Ce que la capture ne voit pas, faute de Npcap."""
    return ("Npcap n'est pas installé : IPv4 seulement, sans ARP ni IPv6"
            if sys.platform == "win32" and link == LINK_RAW else "")


class Balance:
    """Repère une capture IPv4 qui voit les paquets envoyés, mais aucun reçu : le pare-feu les cache."""
    def __init__(self, ip):
        self.me, self.sent, self.received = socket.inet_aton(ip or "0.0.0.0"), 0, 0

    def one_way(self, raw):
        if not self.received:
            self.sent += raw[12:16] == self.me
            self.received += raw[16:20] == self.me
        return self.sent >= 20 and not self.received


def open_pcap(lib, device):
    err = ctypes.create_string_buffer(256)
    lib.pcap_open_live.restype = ctypes.c_void_p
    lib.pcap_open_live.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_char_p]
    lib.pcap_datalink.argtypes = lib.pcap_close.argtypes = [ctypes.c_void_p]
    lib.pcap_next_ex.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.POINTER(_Header)),
                                 ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte))]
    handle = lib.pcap_open_live(device.encode(), SNAPLEN, 1, 200, err)
    if not handle:
        raise CaptureError("La capture n'a pas pu démarrer : %s" % err.value.decode("utf-8", "replace"))
    # Sans blocage : selon le système, le délai demandé plus haut n'est pas garanti.
    lib.pcap_setnonblock.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p]
    lib.pcap_setnonblock(handle, 1, err)
    head, data = ctypes.POINTER(_Header)(), ctypes.POINTER(ctypes.c_ubyte)()

    def read():
        got = lib.pcap_next_ex(handle, ctypes.byref(head), ctypes.byref(data))
        if got < 0:
            raise OSError("la carte réseau ne répond plus")
        if got == 0:
            time.sleep(0.02)
            return None
        h = head.contents
        return h.sec + h.usec / 1e6, ctypes.string_at(data, h.cap)

    def lost():
        stats = (ctypes.c_uint32 * 16)()
        return stats[1] if lib.pcap_stats(handle, stats) == 0 else 0
    lib.pcap_stats.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    read.lost = lost
    return lib.pcap_datalink(handle), read, lambda: lib.pcap_close(handle)


def _open_linux(iface):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
    try:
        s.bind((iface, 0))
        s.settimeout(0.5)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
        except OSError:
            pass
    except OSError:
        s.close()
        raise

    def read():
        try:
            return time.time(), s.recv(SNAPLEN)
        except socket.timeout:
            return None
    total = [0]

    def lost():                          # PACKET_STATISTICS se remet à zéro à chaque lecture
        total[0] += struct.unpack("II", s.getsockopt(263, 6, 8))[1]
        return total[0]
    read.lost = lost
    return LINK_ETHERNET, read, s.close


def _open_windows(local_ip):
    # Windows livre ici les paquets IPv4 sans en-tête Ethernet : ARP est invisible.
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
    try:
        s.bind((local_ip, 0))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        s.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        s.settimeout(0.5)
    except OSError:
        s.close()
        raise

    def read():
        try:
            return time.time(), s.recv(SNAPLEN)
        except socket.timeout:
            return None

    def close():
        try:
            s.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
        finally:
            s.close()
    return LINK_RAW, read, close


def _open_bpf(iface):
    import fcntl
    import select
    fd = None
    for i in range(256):
        try:
            fd = os.open("/dev/bpf%d" % i, os.O_RDONLY)
            break
        except PermissionError:
            raise
        except OSError:
            continue
    if fd is None:
        raise CaptureError("Aucun périphérique de capture libre.")
    try:
        size = struct.unpack("I", fcntl.ioctl(fd, 0x40044266, b"\0" * 4))[0]      # BIOCGBLEN
        fcntl.ioctl(fd, 0x8020426C, struct.pack("16s16x", iface.encode()))         # BIOCSETIF
        fcntl.ioctl(fd, 0x80044270, struct.pack("I", 1))                           # BIOCIMMEDIATE
        dlt = struct.unpack("I", fcntl.ioctl(fd, 0x4004426A, b"\0" * 4))[0]        # BIOCGDLT
    except OSError:
        os.close(fd)
        raise
    queue = []

    def read():
        if not queue:
            if not select.select([fd], [], [], 0.5)[0]:
                return None
            buf, o = os.read(fd, size), 0
            while o + 18 <= len(buf):
                sec, usec, cap, _full, head = struct.unpack_from("=IIIIH", buf, o)
                queue.append((sec + usec / 1e6, buf[o + head:o + head + cap]))
                o += (head + cap + 3) & ~3
            queue.reverse()
        return queue.pop() if queue else None
    return {1: LINK_ETHERNET, 0: LINK_NULL}.get(dlt, dlt), read, lambda: os.close(fd)


def read_file(data):
    """Lit un fichier pcap ou pcapng ; donne (heure, octets, longueur, type de lien)."""
    magic = data[:4]
    if magic == b"\x0a\x0d\x0d\x0a":
        yield from _read_pcapng(data)
        return
    kinds = {b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6),
             b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9)}
    if magic not in kinds or len(data) < 24:
        raise CaptureError("Ce fichier n'est pas une capture pcap ou pcapng.")
    order, unit = kinds[magic]
    link = struct.unpack_from(order + "I", data, 20)[0] & 0xFFFF
    o = 24
    while o + 16 <= len(data):
        sec, frac, cap, full = struct.unpack_from(order + "IIII", data, o)
        o += 16
        if cap > len(data) - o:
            break
        yield sec + frac / unit, data[o:o + cap], full, link
        o += cap


def _read_pcapng(data):
    o, order, links = 0, "<", []
    while o + 12 <= len(data):
        if data[o:o + 4] == b"\x0a\x0d\x0d\x0a":
            order, links = ("<" if data[o + 8:o + 12] == b"\x4d\x3c\x2b\x1a" else ">"), []
        kind, size = struct.unpack_from(order + "II", data, o)
        if size < 12 or size % 4 or o + size > len(data):
            break
        body = data[o + 8:o + size - 4]
        if kind == 1 and len(body) >= 8:
            links.append((struct.unpack_from(order + "H", body)[0], _resolution(body, order)))
        elif kind == 6 and len(body) >= 20:
            idx, hi, lo, cap, full = struct.unpack_from(order + "IIIII", body)
            if idx < len(links):
                yield ((hi << 32) | lo) * links[idx][1], body[20:20 + cap], full, links[idx][0]
        elif kind == 3 and links and len(body) >= 4:
            full, = struct.unpack_from(order + "I", body)
            yield 0.0, body[4:4 + full], full, links[0][0]
        o += size


def _resolution(body, order):
    o = 8
    while o + 4 <= len(body):
        code, size = struct.unpack_from(order + "HH", body, o)
        if code == 0:
            break
        if code == 9 and size == 1:
            v = body[o + 4]
            return 2.0 ** -(v & 127) if v & 128 else 10.0 ** -v
        o += 4 + ((size + 3) & ~3)
    return 1e-6


class PcapFile:
    """Écrit au fur et à mesure, avec rotation : une longue capture ne remplit ni la mémoire ni le disque."""

    def __init__(self, path, link, max_bytes=0, keep=0):
        self.path, self.link, self.max, self.keep = path, link, max_bytes, keep
        self.index, self.made, self.f = 0, [], None
        self._next()

    def _next(self):
        if self.f:
            self.f.close()
        stem, ext = os.path.splitext(self.path)
        name = "%s-%04d%s" % (stem, self.index, ext) if self.max else self.path
        self.index += 1
        self.f = open(name, "wb")
        self.f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, SNAPLEN, self.link))
        self.made.append(name)
        while self.keep and len(self.made) > self.keep:
            os.remove(self.made.pop(0))

    def add(self, ts, raw, full):
        if self.max and self.f.tell() > self.max:
            self._next()
        self.f.write(struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(raw), full) + raw)

    def close(self):
        self.f.close()


def write_pcap(packets):
    """Un pcap n'a qu'un type de lien : on garde celui du premier paquet."""
    packets = list(packets)
    link = packets[0].link if packets else LINK_ETHERNET
    out = io.BytesIO()
    out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, SNAPLEN, link))
    for p in packets:
        if p.link == link:
            sec = int(p.ts)
            out.write(struct.pack("<IIII", sec, min(999999, int((p.ts - sec) * 1e6)), len(p.raw), p.length))
            out.write(p.raw)
    return out.getvalue()
