"""Découverte des appareils et des ports ouverts. Lecture seule, réseau local seulement."""
import concurrent.futures as cf
import ctypes
import functools
import ipaddress
import json
import lzma
import pkgutil
import random
import re
import socket
import struct
import subprocess
import sys
import time

from .packets import mac as fmt_mac, parse_dns, text

WINDOWS = sys.platform == "win32"
MAX_HOSTS = 1024
NO_WINDOW = {"creationflags": 0x08000000} if WINDOWS else {}

# port : (service, niveau, explication, correction)
PORTS = {
    21: ("FTP", "moyen", "Transfert de fichiers sans chiffrement.", "Utilisez SFTP ou FTPS, ou fermez le service."),
    22: ("SSH", "info", "Administration à distance chiffrée.", "Gardez-le à jour et préférez les clés aux mots de passe."),
    23: ("Telnet", "grave", "Administration à distance sans chiffrement.", "Désactivez Telnet et passez à SSH."),
    25: ("SMTP", "info", "Serveur de courriel.", "Normal seulement sur un serveur de courriel."),
    53: ("DNS", "info", "Serveur de noms.", "Normal sur un routeur."),
    80: ("HTTP", "info", "Page web sans chiffrement.", "Si c'est une page d'administration, utilisez HTTPS."),
    88: ("Kerberos", "info", "Contrôleur de domaine.", "Normal sur un contrôleur de domaine."),
    110: ("POP3", "moyen", "Courriel sans chiffrement.", "Utilisez POP3S (port 995)."),
    111: ("RPC", "info", "Services Unix.", "Fermez-le si NFS ne sert pas."),
    135: ("RPC Windows", "info", "Service Windows.", "Normal en local, à ne jamais exposer à Internet."),
    139: ("NetBIOS", "moyen", "Ancien partage Windows.", "Désactivez NetBIOS si aucun vieil appareil n'en dépend."),
    143: ("IMAP", "moyen", "Courriel sans chiffrement.", "Utilisez IMAPS (port 993)."),
    389: ("LDAP", "info", "Annuaire.", "Préférez LDAPS (port 636)."),
    443: ("HTTPS", "info", "Page web chiffrée.", "Rien à faire."),
    445: ("SMB", "info", "Partage de fichiers.", "Vérifiez que SMB 1 est désactivé et que les partages demandent un compte."),
    515: ("LPD", "info", "Impression.", "Normal sur une imprimante."),
    548: ("AFP", "moyen", "Ancien partage Apple.", "Passez à SMB."),
    554: ("RTSP", "moyen", "Flux de caméra.", "Vérifiez que la caméra demande un mot de passe."),
    631: ("IPP", "info", "Impression.", "Normal sur une imprimante."),
    1433: ("SQL Server", "moyen", "Base de données visible sur le réseau.", "Limitez l'accès aux serveurs qui en ont besoin."),
    1883: ("MQTT", "moyen", "Messages d'objets connectés, sans chiffrement.", "Exigez un compte et activez TLS."),
    2049: ("NFS", "moyen", "Partage de fichiers Unix.", "Limitez les adresses autorisées."),
    2375: ("Docker", "grave", "Contrôle total de la machine, sans mot de passe.", "Fermez ce port tout de suite."),
    3306: ("MySQL", "moyen", "Base de données visible sur le réseau.", "Limitez l'accès aux serveurs qui en ont besoin."),
    3389: ("Bureau à distance", "moyen", "Prise de contrôle à distance de Windows.", "Exigez NLA et l'authentification multifacteur, et n'ouvrez jamais ce port vers Internet."),
    5000: ("UPnP ou web", "info", "Service web ou UPnP.", "Vérifiez à quoi il sert."),
    5432: ("PostgreSQL", "moyen", "Base de données visible sur le réseau.", "Limitez l'accès aux serveurs qui en ont besoin."),
    5900: ("VNC", "grave", "Prise de contrôle à distance, souvent peu protégée.", "Désactivez VNC ou faites-le passer par un VPN."),
    5985: ("WinRM", "moyen", "Administration Windows à distance.", "Limitez-le aux postes d'administration."),
    6379: ("Redis", "grave", "Base de données souvent sans mot de passe.", "Limitez-la à la machine locale."),
    7547: ("TR-069", "moyen", "Gestion à distance par le fournisseur Internet.", "Demandez au fournisseur si elle est nécessaire."),
    8000: ("HTTP", "info", "Page web.", "Vérifiez à quoi elle sert."),
    8080: ("HTTP", "info", "Page web, souvent d'administration.", "Vérifiez qu'elle demande un mot de passe."),
    8443: ("HTTPS", "info", "Page web chiffrée.", "Vérifiez à quoi elle sert."),
    9100: ("Impression", "info", "Impression directe.", "Normal sur une imprimante."),
    9200: ("Elasticsearch", "grave", "Données souvent lisibles sans mot de passe.", "Activez l'authentification."),
    27017: ("MongoDB", "grave", "Base de données souvent sans mot de passe.", "Activez l'authentification et limitez l'accès."),
}


def run(cmd, timeout=15):
    try:
        done = subprocess.run(cmd, capture_output=True, timeout=timeout, **NO_WINDOW)
        return done.stdout.decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        return ""


def local_ip():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("192.0.2.1", 9))   # aucun paquet n'est envoyé : simple choix de route
            return s.getsockname()[0]
        except OSError:
            return "127.0.0.1"


def offline(ip):
    """Aucune adresse utilisable : le PC n'est relié à aucun réseau."""
    return ip.startswith(("127.", "169.254.", "0."))


def has_address(ip):
    """Vrai si ce PC possède encore cette adresse."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.bind((ip, 0))
            return True
        except OSError:
            return False


def interfaces():
    """Cartes utilisables : [(nom, adresse IPv4)]."""
    if WINDOWS:
        out = run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                   "[Console]::OutputEncoding=[Text.Encoding]::UTF8;Get-NetIPAddress -AddressFamily IPv4 "
                   "-AddressState Preferred|ForEach-Object{$_.IPAddress+'|'+$_.InterfaceAlias}"], 30)
        pairs = [line.partition("|") for line in out.splitlines() if "|" in line]
        return [(name.strip(), ip.strip()) for ip, _, name in pairs if not ip.startswith("127.")]
    if sys.platform.startswith("linux"):
        out = []
        for _, name in socket.if_nameindex():
            ip = _linux_ask(0x8915, name)
            if ip and name != "lo":
                out.append((name, ip))
        return out
    return [(m[1], m[2]) for m in re.finditer(r"^(\w+):(?:(?!^\w).)*?inet ([\d.]+)", run(["ifconfig"]), re.M | re.S)
            if m[1] != "lo0"]


def network_info(prefer=""):
    """Carte, adresse, masque, passerelle et DNS de la carte choisie, sinon de la principale."""
    chosen = next((ip for name, ip in interfaces() if name == prefer), None) if prefer else None
    ip = chosen or local_ip()
    info = {"iface": prefer if chosen else "", "ip": ip, "prefix": 24, "gateway": "", "dns": [], "guid": "", "mac": "",
            "ips6": []}
    try:
        (_windows_info if WINDOWS else _linux_info if sys.platform.startswith("linux") else _mac_info)(info)
    except (OSError, ValueError, KeyError, IndexError):
        pass
    info["subnet"] = str(ipaddress.ip_network("%s/%d" % (info["ip"], info["prefix"]), strict=False))
    return info


def _windows_info(info):
    script = ("[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
              "$a=Get-NetIPAddress -AddressFamily IPv4 -IPAddress '%s';"
              "$r=Get-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceIndex $a.InterfaceIndex -ea 0|"
              "Sort-Object RouteMetric|Select-Object -First 1;"
              "$d=(Get-DnsClientServerAddress -InterfaceIndex $a.InterfaceIndex -AddressFamily IPv4).ServerAddresses;"
              "$n=Get-NetAdapter -InterfaceIndex $a.InterfaceIndex -IncludeHidden -ea 0;"
              "$v=(Get-NetIPAddress -AddressFamily IPv6 -InterfaceIndex $a.InterfaceIndex -ea 0).IPAddress;"
              "@{ips6=@($v);guid=[string]$n.InterfaceGuid;mac=[string]$n.MacAddress;"
              "iface=$a.InterfaceAlias;prefix=$a.PrefixLength;gateway=[string]$r.NextHop;dns=@($d)}|"
              "ConvertTo-Json -Compress" % info["ip"])
    got = json.loads(run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], 30))
    info.update(iface=got["iface"], prefix=int(got["prefix"]), gateway=got["gateway"] or "",
                guid=got["guid"] or "", mac=(got["mac"] or "").replace("-", ":").lower(),
                dns=[d for d in got["dns"] if d], ips6=_ipv6(got["ips6"]))


def _ipv6(found):
    return [str(ipaddress.ip_address(x.partition("%")[0])) for x in found if x]


def _linux_ask(code, name):
    """0x8915 : adresse de la carte ; 0x891B : masque."""
    import fcntl
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            return socket.inet_ntoa(fcntl.ioctl(s, code, struct.pack("256s", name.encode()[:15]))[20:24])
        except OSError:
            return ""


def _linux_info(info):
    with open("/proc/net/route") as f:
        for line in f.readlines()[1:]:
            c = line.split()
            if c[1] == "00000000" and int(c[3], 16) & 2 and info["iface"] in ("", c[0]):
                info["iface"] = c[0]
                info["gateway"] = socket.inet_ntoa(struct.pack("=I", int(c[2], 16)))
                break
    for name in [info["iface"]] if info["iface"] else [n for _, n in socket.if_nameindex() if n != "lo"]:
        ip, mask = _linux_ask(0x8915, name), _linux_ask(0x891B, name)
        if ip and mask:
            info.update(iface=name, ip=ip, prefix=ipaddress.ip_network("0.0.0.0/" + mask).prefixlen)
            break
    info["dns"] = _resolv()
    with open("/proc/net/if_inet6") as f:
        rows = [line.split() for line in f]
    info["ips6"] = [str(ipaddress.ip_address(bytes.fromhex(r[0]))) for r in rows if r[5] == info["iface"]]


def _resolv():
    try:
        with open("/etc/resolv.conf") as f:
            return re.findall(r"^nameserver\s+([\d.]+)", f.read(), re.M)
    except OSError:
        return []


def _mac_info(info):
    out = run(["route", "-n", "get", "default"])
    main = re.search(r"interface: (\S+)", out)[1] if "interface:" in out else "en0"
    info["iface"] = info["iface"] or main
    gate = re.search(r"gateway: ([\d.]+)", out) if info["iface"] == main else None
    info["gateway"] = gate[1] if gate else ""
    card = run(["ifconfig", info["iface"]])
    info["ips6"] = _ipv6(re.findall(r"inet6 (\S+)", card))
    m = re.search(r"inet ([\d.]+) netmask 0x([0-9a-f]{8})", card)
    if m:
        info["ip"], info["prefix"] = m[1], bin(int(m[2], 16)).count("1")
    info["dns"] = _resolv()


def targets(subnet, me):
    """Adresses à tester. Les grands réseaux sont limités aux voisins proches."""
    if offline(me):
        raise ValueError("Cet ordinateur n'est relié à aucun réseau. Vérifiez le Wi-Fi ou le câble.")
    net = ipaddress.ip_network(subnet, strict=False)
    if not net.is_private:
        raise ValueError("Voisin Malin analyse seulement les réseaux privés.")
    if net.num_addresses > MAX_HOSTS + 2:
        net = ipaddress.ip_network("%s/22" % me, strict=False)
    return [str(h) for h in net.hosts() if str(h) != me], str(net)


def arp_table():
    if sys.platform.startswith("linux"):
        try:
            with open("/proc/net/arp") as f:
                rows = [line.split() for line in f.readlines()[1:]]
            return {r[0]: r[3] for r in rows if int(r[2], 16) & 2 and r[3] != "00:00:00:00:00:00"}
        except OSError:
            return {}
    found = {}
    for ip, hw in re.findall(r"(\d+\.\d+\.\d+\.\d+)\)?\s+(?:at\s+)?((?:[0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2})",
                             run(["arp", "-a"] if WINDOWS else ["arp", "-an"])):
        hw = ":".join(x.zfill(2) for x in re.split("[:-]", hw.lower()))
        if hw != "ff:ff:ff:ff:ff:ff" and not ipaddress.ip_address(ip).is_multicast:
            found[ip] = hw
    return found


def send_arp(ip):
    """Windows résout l'adresse MAC par ARP sans droits d'administrateur."""
    buf, size = ctypes.create_string_buffer(8), ctypes.c_ulong(8)
    dest = struct.unpack("=I", socket.inet_aton(ip))[0]
    if ctypes.windll.iphlpapi.SendARP(ctypes.c_uint32(dest), 0, buf, ctypes.byref(size)) == 0 and size.value >= 6:
        return fmt_mac(buf.raw[:6])
    return None


def ping(ip, timeout=1.0):
    """Renvoie le délai en ms, ou None."""
    ms = str(int(timeout * 1000))
    cmd = (["ping", "-n", "1", "-w", ms, ip] if WINDOWS else
           ["ping", "-c", "1", "-W", ms if sys.platform == "darwin" else str(max(1, int(timeout))), ip])
    out = run(cmd, timeout + 2)
    # « TTL » n'est jamais traduit, contrairement au reste du message
    if not re.search(r"ttl[=:]", out, re.I):
        return None
    m = re.search(r"[=<]\s*([\d.,]+)\s*ms", out)
    return float(m[1].replace(",", ".")) if m else 0.0


def sweep(hosts, progress=lambda done, total: None):
    """Trouve les appareils : {ip: mac}. ARP d'abord, ping en secours."""
    if WINDOWS:
        found = {}
        with cf.ThreadPoolExecutor(128) as pool:
            for i, (ip, hw) in enumerate(zip(hosts, pool.map(send_arp, hosts))):
                if hw:
                    found[ip] = hw
                progress(i + 1, len(hosts))
        if found:
            return found
    else:
        # Un datagramme vide oblige le système à résoudre chaque MAC, sans droits spéciaux.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setblocking(False)
            for turn in range(2):
                for i, ip in enumerate(hosts):
                    try:
                        s.sendto(b"", (ip, 9))
                    except OSError:
                        pass
                    if i % 32 == 31:
                        time.sleep(0.02)
                    progress(turn * len(hosts) + i + 1, 2 * len(hosts))
                time.sleep(1.2)
    wanted = set(hosts)
    found = {ip: hw for ip, hw in arp_table().items() if ip in wanted}
    if not found:
        with cf.ThreadPoolExecutor(64) as pool:
            for i, (ip, ms) in enumerate(zip(hosts, pool.map(ping, hosts))):
                if ms is not None:
                    found[ip] = ""
                progress(i + 1, len(hosts))
        found.update({ip: hw for ip, hw in arp_table().items() if ip in found})
    return found


def _ask(ip, port, query, timeout=0.8):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(query, (ip, port))
        data, sender = s.recvfrom(4096)
        return data if sender[0] == ip else b""


def netbios_name(ip):
    try:
        d = _ask(ip, 137, struct.pack("!6H", random.getrandbits(16), 0, 1, 0, 0, 0) +
                 b"\x20CK" + b"A" * 30 + b"\0\0\x21\0\x01")
        for i in range(d[56]):
            row = d[57 + i * 18:75 + i * 18]
            if row[15] == 0 and not row[16] & 0x80:
                return text(row[:15]).strip()
    except (OSError, IndexError):
        pass
    return ""


def mdns_name(ip):
    labels = ip.split(".")[::-1] + ["in-addr", "arpa"]
    question = b"".join(bytes([len(x)]) + x.encode() for x in labels) + b"\0\0\x0c\x80\x01"
    try:
        for _, kind, value, _ in parse_dns(_ask(ip, 5353, struct.pack("!6H", 0, 0, 1, 0, 0, 0) + question))["answers"]:
            if kind == 12:
                return value
    except (OSError, struct.error, IndexError, ValueError):
        pass
    return ""


def reverse_name(ip):
    try:
        name = socket.gethostbyaddr(ip)[0]
        return "" if name == ip else name
    except OSError:
        return ""


def names(ips, budget=12):
    """Cherche le nom de chaque appareil, sans jamais dépasser le temps prévu."""
    pool = cf.ThreadPoolExecutor(64)
    jobs = {(ip, rank): pool.submit(fn, ip) for ip in ips
            for rank, fn in enumerate((reverse_name, mdns_name, netbios_name))}
    cf.wait(jobs.values(), timeout=budget)
    pool.shutdown(wait=False, cancel_futures=True)
    out = {}
    for ip in ips:
        for rank in range(3):
            job = jobs[(ip, rank)]
            if job.done() and not job.cancelled() and not job.exception() and job.result():
                out[ip] = job.result()
                break
    return out


def private_mac(hw):
    """Vrai si la MAC est choisie par l'appareil (téléphone en mode privé, machine virtuelle)."""
    return bool(hw) and bool(int(hw[:2], 16) & 2)


@functools.lru_cache(None)
def _makers():
    lines = lzma.decompress(pkgutil.get_data("voisin", "fabricants.xz")).decode().split("\n")
    return {codes[i:i + 6]: name for name, _, codes in (line.partition("\t") for line in lines)
            for i in range(0, len(codes), 6)}


def maker(hw):
    """Fabricant de la carte réseau, d'après le registre public de l'IEEE. Vide si la MAC est aléatoire."""
    return "" if not hw or private_mac(hw) else _makers().get(hw.replace(":", "")[:6], "")


def scan_ports(ip, timeout=0.8):
    if not ipaddress.ip_address(ip).is_private:
        raise ValueError("Voisin Malin teste seulement les adresses privées.")

    def probe(port):
        try:
            with socket.create_connection((ip, port), timeout) as s:
                banner = ""
                if port in (21, 22, 23, 25, 110, 143):
                    try:
                        banner = text(s.recv(120)).strip(" .")
                    except OSError:
                        pass
                return port, banner
        except OSError:
            return None
    with cf.ThreadPoolExecutor(20) as pool:
        opened = [r for r in pool.map(probe, PORTS) if r]
    return [dict(zip(("service", "level", "why", "todo"), PORTS[port]), port=port, banner=banner)
            for port, banner in opened]


def system_dns_probe(name="example.com"):
    """Sans serveur connu pour cette carte : la recherche habituelle du système."""
    start = time.perf_counter()
    try:
        socket.getaddrinfo(name, 80, socket.AF_INET)
        return (time.perf_counter() - start) * 1000
    except OSError:
        return None


def dns_probe(server, name="example.com", timeout=2.0):
    """Interroge un serveur DNS sans passer par le cache du système. Délai en ms ou None."""
    ident = random.getrandbits(16)
    q = struct.pack("!6H", ident, 0x100, 1, 0, 0, 0)
    q += b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0\0\x01\0\x01"
    start = time.perf_counter()
    try:
        d = _ask(server, 53, q, timeout)
        if len(d) > 11 and d[:2] == q[:2] and d[3] & 15 in (0, 3):
            return (time.perf_counter() - start) * 1000
    except OSError:
        pass
    return None


def tcp_probe(host, port, timeout=2.0):
    start = time.perf_counter()
    try:
        socket.create_connection((host, port), timeout).close()
    except ConnectionRefusedError:
        pass                             # refus reçu : la machine répond
    except OSError:
        return None
    return (time.perf_counter() - start) * 1000


def public_ip():
    import urllib.request
    try:
        with urllib.request.urlopen("https://api.ipify.org", timeout=4) as r:
            return str(ipaddress.ip_address(r.read(64).decode().strip()))
    except (OSError, ValueError):
        return ""
