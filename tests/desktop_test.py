"""Real test on a desktop edition of Windows, through the executable itself.

    python tests/desktop_test.py dist/voisin-malin.exe

It captures only this computer's own traffic and scans no network: device discovery is tested in
essai_windows.py, on an isolated network that this kind of machine can't create. Run it as administrator.
"""
import json
import os
import platform
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

EXE = str(Path(sys.argv[1]).resolve())
results = []
sys.stdout.reconfigure(encoding="utf-8")


def check(name, ok, detail=""):
    results.append(bool(ok))
    print("%-5s %s  %s" % ("OK" if ok else "ECHEC", name, str(detail)[:300]), flush=True)


edition = subprocess.run(["powershell", "-NoProfile", "-Command", "(Get-CimInstance Win32_OperatingSystem).Caption"],
                         capture_output=True, text=True).stdout.strip()
print("INFO ", edition, platform.version(), platform.machine(), flush=True)
check("this is a desktop edition of Windows", "Server" not in edition and "Windows" in edition, edition)

env = {k: v for k, v in os.environ.items() if not k.upper().startswith("PYTHON")}
env.update(PATH=r"C:\Windows\System32;C:\Windows;C:\Windows\System32\WindowsPowerShell\v1.0", VOISIN_DOSSIER=tempfile.mkdtemp())
app = subprocess.Popen([EXE, "--no-browser", "--port", "8798"], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
token = re.search(rb"#(\S+)", app.stdout.readline())[1].decode()
threading.Thread(target=lambda: [print("INFO  app:", x.decode("utf-8", "replace").rstrip()) for x in app.stdout], daemon=True).start()


def api(path, body=None):
    r = urllib.request.Request("http://127.0.0.1:8798/api/" + path, None if body is None else json.dumps(body).encode(), {"X-Jeton": token})
    try:
        with urllib.request.urlopen(r, timeout=60) as got:
            data = got.read()
            return json.loads(data) if "json" in got.headers["Content-Type"] else data
    except urllib.error.HTTPError as e:
        return {"error": json.loads(e.read())["error"]}


def until(test, seconds=20):
    end = time.time() + seconds
    while time.time() < end:
        got = test()
        if got:
            return got
        time.sleep(0.5)
    return test()


def count(text):
    return len(api("packets?filtre=" + urllib.parse.quote(text))["rows"])


def visit():
    """A connection opened by this script, kept for half a second."""
    with socket.create_connection(("example.com", 80), 10) as c:
        c.sendall(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
        time.sleep(0.5)
        while c.recv(65536):
            pass
        return c.getpeername()[0]


try:
    check("consent asked before any capture", "right" in api("capture", {"on": True}).get("error", ""))
    api("consent", {})
    net = api("state")["net"]
    check("network adapter found", net["iface"] and net["gateway"] and net["mac"], {k: bool(net[k]) for k in ("iface", "gateway", "mac", "dns")})
    check("capture starts", "error" not in api("capture", {"on": True}), api("state")["capture"]["error"])
    check("firewall exception accepted", "error" not in api("inbound", {}))
    time.sleep(1)
    site = visit()
    check("packets sent", until(lambda: count("dst == " + site)), count("dst == " + site))
    check("packets received", until(lambda: count("src == " + site)), count("src == " + site))
    check("filters by IP, port and protocol", all(count(f) for f in ("ip == " + site, "port == 80", "http")) and not count("ip == 203.0.113.9"))
    mine = until(lambda: [f for f in api("flows") if site in (f["a"], f["b"]) and f["program"]])
    check("program behind the connection", mine and mine[0]["program"].lower() == "python.exe", mine[:1] and mine[0]["program"])
    check("site behind the connection", mine and mine[0]["host"] == "example.com", mine[:1] and mine[0]["host"])
    pcap = api("pcap?filtre=" + urllib.parse.quote("ip == " + site))
    path = Path(tempfile.mkdtemp()) / "test.pcap"
    path.write_bytes(pcap)
    out = subprocess.run([EXE, "read", str(path), "--filter", "http"], capture_output=True, timeout=60).stdout.decode("utf-8", "replace")
    check("pcap saved and read back", "GET / HTTP/1.1" in out, out[:120])
    api("capture", {"on": False})
    until(lambda: not api("state")["capture"]["on"], 5)
    rule = subprocess.run(["netsh", "advfirewall", "firewall", "show", "rule", "name=Voisin Malin (capture)"], capture_output=True)
    check("firewall exception removed", rule.returncode != 0)
    api("monitor", {"on": True})
    health = until(lambda: api("state")["monitor"]["verdict"], 30)
    check("health monitoring gives a verdict", "respond" in health, health)
    check("report", b"Network report" in api("report"))
finally:
    subprocess.run(["taskkill", "/F", "/T", "/PID", str(app.pid)], capture_output=True)
print("%d passed out of %d" % (sum(results), len(results)), flush=True)
os._exit(not all(results))
