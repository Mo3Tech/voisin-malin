"""Essai réel, avec droits d'administrateur : python tests/essai_reel.py

Capture seulement la connexion que ce script ouvre lui-même. N'analyse aucun autre appareil.
"""
import os
import socket
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from voisin import capture, discover, programs, windows
from voisin.packets import decode

failed = []


def check(name, ok, detail=""):
    print("%-5s %s %s" % ("OK" if ok else "ÉCHEC", name, detail), flush=True)
    if not ok:
        failed.append(name)


if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
net = discover.network_info()
for key in ("ip", "subnet", "gateway", "iface"):
    check("carte réseau : " + key, bool(net.get(key)))

if sys.platform == "win32":          # le pare-feu cache sinon les paquets reçus
    check("exception du pare-feu", windows.allow_inbound())
link, read, close = capture.open_live(net["iface"], net["ip"], net["guid"])
sent = received = 0
owner = ""
with_program = {}
try:
    s = socket.create_connection(("example.com", 80), 10)
    port = s.getsockname()[1]
    s.sendall(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
    with_program = programs.owners()
    owner = with_program.get(("TCP", port), "")
    while s.recv(65536):
        pass
    s.close()
    end = time.time() + 8
    while time.time() < end and not (sent and received):
        got = read()
        if got:
            p = decode(got[1], link, got[0])
            sent += p.sport == port
            received += p.dport == port
finally:
    close()
    if sys.platform == "win32":
        windows.close_inbound()
check("capture : paquets envoyés", sent > 0, sent)
check("capture : paquets reçus", received > 0, received)
check("programme de la connexion", "python" in owner.lower(), "%r, %d connexions" % (owner, len(with_program)))
sys.stdout.flush()
os._exit(bool(failed))
