"""Real test of every feature on Windows, through the executable itself.

    python tests/essai_windows.py dist/voisin-malin.exe

The script creates an isolated private network (10.77.0.0/24) on this machine, with containers that
play the router and a device. It analyses no other network. Run it as administrator.
"""
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

EXE, NET, ROUTER, DEVICE = str(Path(sys.argv[1]).resolve()), "voisin-essai", "10.77.0.50", "10.77.0.60"
IMAGE = "mcr.microsoft.com/windows/nanoserver:ltsc" + ("2025" if sys.getwindowsversion().build >= 26100 else "2022")
SERVE = ("import socket,threading\n"
         "def f(p):\n s=socket.create_server(('0.0.0.0',p))\n while 1:\n  c=s.accept()[0]\n"
         "  c.settimeout(3)\n  try:\n   d=c.recv(9999)\n"
         "   c.sendall(b'HTTP/1.1 200 OK\\r\\nContent-Type: text/plain\\r\\nContent-Length: 20000\\r\\nConnection: close\\r\\n\\r\\n'+b'v'*20000)\n"
         "  except OSError: pass\n  c.close()\n"
         "for p in (23,80): threading.Thread(target=f,args=(p,)).start()\n")
results = []
sys.stdout.reconfigure(encoding="utf-8")


def check(name, ok, detail=""):
    results.append(bool(ok))
    print("%-5s %s  %s" % ("OK" if ok else "FAIL", name, str(detail)[:300]), flush=True)


def sh(*cmd, timeout=600):
    r = subprocess.run(cmd, capture_output=True, timeout=timeout)
    return r.returncode, (r.stdout + r.stderr).decode("utf-8", "replace").strip()


def ps(script):
    return sh("powershell", "-NoProfile", "-NonInteractive", "-Command", script)


def container(name, ip):
    code, out = sh("docker", "run", "-d", "--name", name, "--network", NET, "--ip", ip, "--user", "ContainerAdministrator",
                   "-v", os.path.dirname(sys.executable) + ":C:\\py:ro", IMAGE, "C:\\py\\python.exe", "-c", SERVE)
    print("INFO  container", name, code, out[-300:], flush=True)
    return code == 0


def block(name, *rule):
    return sh("netsh", "advfirewall", "firewall", "add", "rule", "name=" + name, "dir=out", "action=block", *rule)[0] == 0


def until(test, seconds=30, step=0.5):
    end = time.time() + seconds
    while time.time() < end:
        got = test()
        if got:
            return got
        time.sleep(step)
    return test()


# ---- isolated test network ----
print("INFO  docker", ps("Start-Service docker -ea 0; (Get-Service docker -ea 0).Status"))
sh("docker", "pull", "-q", IMAGE)
print("INFO  network", sh("docker", "network", "create", "-d", "nat", "--subnet", "10.77.0.0/24", "--gateway", "10.77.0.1", NET))
container("routeur", ROUTER)
_, alias = ps("(Get-NetIPAddress -IPAddress 10.77.0.1).InterfaceAlias")
# The container becomes this adapter's gateway, with a priority so low that it is never used.
print("INFO  adapter", alias, ps("New-NetRoute -DestinationPrefix 0.0.0.0/0 -InterfaceAlias '%s' -NextHop %s -RouteMetric 9000 "
                               "-PolicyStore ActiveStore | Out-Null; Set-DnsClientServerAddress -InterfaceAlias '%s' "
                               "-ServerAddresses 8.8.8.8" % (alias, ROUTER, alias)))

# ---- the executable, without Python on its path ----
env = {k: v for k, v in os.environ.items() if not k.upper().startswith("PYTHON")}
env.update(PATH=r"C:\Windows\System32;C:\Windows;C:\Windows\System32\WindowsPowerShell\v1.0",
           VOISIN_DOSSIER=tempfile.mkdtemp())
app = subprocess.Popen([EXE, "--no-browser", "--port", "8799"], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
token = re.search(rb"#(\S+)", app.stdout.readline())[1].decode()
threading.Thread(target=lambda: [print("INFO  app:", x.decode("utf-8", "replace").rstrip()) for x in app.stdout], daemon=True).start()


def api(path, body=None):
    r = urllib.request.Request("http://127.0.0.1:8799/api/" + path, None if body is None else json.dumps(body).encode(),
                               {"X-Jeton": token})
    try:
        with urllib.request.urlopen(r, timeout=60) as got:
            data = got.read()
            return json.loads(data) if "json" in got.headers["Content-Type"] else data
    except urllib.error.HTTPError as e:
        return {"error": json.loads(e.read())["error"]}


def state():
    return api("state")


def alert(word):
    return next((a for a in state()["alerts"] if word in a["title"]), None)


def scan():
    api("scan", {})
    until(lambda: not state()["scan"]["on"], 90)
    return {d["ip"]: d for d in api("devices")}


def opened(ip, port):
    try:
        socket.create_connection((ip, port), 1).close()
        return True
    except OSError:
        return False


def visit(ip, times=1):
    for _ in range(times):
        try:
            urllib.request.urlopen("http://%s/page.txt" % ip, timeout=5).read()
        except OSError as e:
            print("INFO  visit", ip, e, flush=True)


try:
    check("consent asked before any analysis", "right" in api("scan", {}).get("error", "") and
          "right" in api("capture", {"on": True}).get("error", ""))
    api("consent", {})
    check("choice of network adapter", "error" not in api("interface", {"name": alias}), state()["net"])

    # 1. Devices
    found = scan()
    r = found.get(ROUTER, {})
    check("devices: the test router is found", r, sorted(found))
    check("devices: MAC address", re.fullmatch("([0-9a-f]{2}:){5}[0-9a-f]{2}", r.get("mac", "")), r.get("mac"))
    check("devices: manufacturer", "Microsoft" in r.get("maker", ""), r.get("maker"))
    check("devices: first appearance", abs(r.get("first", 0) - time.time()) < 200)
    me = found.get("10.77.0.1", {})
    check("devices: name of this PC", me.get("name", "").lower() == os.environ["COMPUTERNAME"].lower(), me.get("name"))
    container("appareil", DEVICE)
    found = scan()
    check("devices: alert for a new device", DEVICE in found and alert("New device"), alert("New device"))

    # 2 and 3. Capture and programs
    check("capture: starts", "error" not in api("capture", {"on": True}))
    until(lambda: state()["capture"]["on"], 10)
    st = until(lambda: visit(ROUTER, 4) or (state()["capture"]["one_way"] and state()), 20)
    print("INFO  blocking firewall detected:", bool(st), "|", state()["capture"], flush=True)
    check("capture: the firewall block is reported, then lifted", "error" not in api("inbound", {}) and st)
    time.sleep(1)
    visit(ROUTER, 4)
    hold = urllib.request.urlopen("http://%s/page.txt" % ROUTER, timeout=5)      # open connection: its program is visible

    def count(text):
        return len(api("packets?filtre=" + urllib.request.quote(text))["rows"])
    sent, received = count("src == 10.77.0.1 et dst == " + ROUTER), until(lambda: count("src == " + ROUTER), 10)
    check("capture: packets sent", sent, sent)
    check("capture: packets received", received, received)
    check("capture: the firewall message disappears", until(lambda: not state()["capture"]["one_way"], 5))
    total = count("")
    for text in ("ip == " + ROUTER, "port == 80", "http"):
        check("filter: " + text, 0 < count(text) <= total, "%d of %d" % (count(text), total))
    check("filter without a match", count("ip == 10.77.0.99") == 0)
    pcap = api("pcap")
    check("pcap: saved", isinstance(pcap, bytes) and pcap[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"), len(pcap))
    path = Path(tempfile.mkdtemp()) / "essai.pcap"
    path.write_bytes(pcap)
    code, out = sh(EXE, "read", str(path), "--filter", "http")
    check("pcap: read back", code == 0 and "page.txt" in out, out[:120])

    for stay in (0.3, 0):                             # seconds that each connection stays open
        before = max([f["id"] for f in api("flows")] or [0])
        for _ in range(5):
            with socket.create_connection((ROUTER, 80), 5) as c:
                c.sendall(b"GET / HTTP/1.0\r\n\r\n")
                time.sleep(stay)
        time.sleep(1.5)
        mine = [f["program"] for f in api("flows") if f["id"] > before and ROUTER in (f["a"], f["b"]) and 80 in (f["aport"], f["bport"])]
        if stay:
            check("program behind each 0.3 second connection", len(mine) >= 5 and set(mine) == {"python.exe"}, mine)
        else:                                         # known limit: shorter than one reading of the Windows list
            print("INFO  near-instant connections named: %d of %d" % (sum(map(bool, mine)), len(mine)))
            check("unknown program: never a wrong name", len(mine) >= 5 and set(mine) <= {"python.exe", ""}, mine)
    hold.close()
    check("HTTP file rebuilt", until(lambda: [f for f in api("files") if f.get("size") == 20000], 5), api("files")[:1])

    # 5. Security
    ports = api("ports", {"key": r.get("key")})
    telnet = next((p for p in ports if isinstance(p, dict) and p.get("port") == 23), {})
    check("risky port: found, severity and fix", telnet.get("level") == "grave" and telnet.get("todo") and alert("Telnet"), telnet)
    # Compared with connections opened by this script, without the app
    really = {p for p in (21, 22, 23, 25, 53, 80, 135, 139, 443, 445, 2375, 3389, 5900, 8080) if opened(ROUTER, p)}
    said = {p["port"] for p in ports}
    check("ports: none missed, no false positive", {23, 80} <= said and all(opened(ROUTER, p) for p in said) and
          really <= said, "%s, checked %s" % (sorted(said), sorted(really)))
    sh("docker", "rm", "-f", "routeur")
    container("imposteur", ROUTER)                    # same IP address, other adapter: like a fake gateway
    ps("Remove-NetNeighbor -IPAddress %s -Confirm:$false -ea 0" % ROUTER)
    until(lambda: visit(ROUTER) or alert("gateway's MAC address changed"), 40, 1)
    a = alert("gateway's MAC address changed")
    check("fake gateway: serious alert with fix", a and a["level"] == "grave" and a["todo"], a)
    api("capture", {"on": False})
    until(lambda: not state()["capture"]["on"], 5)
    check("firewall: the exception is removed", sh("netsh", "advfirewall", "firewall", "show", "rule", "name=Voisin Malin (capture)")[0] != 0)

    # 4. Health
    def verdict(word, seconds=40):
        got = until(lambda: word in state()["monitor"]["verdict"], seconds)
        return got, state()["monitor"]["verdict"]
    api("monitor", {"on": True})
    check("health: everything is fine", *verdict("normally"))
    block("voisin-dns", "protocol=UDP", "remoteport=53", "program=" + EXE)
    check("health: DNS outage", *verdict("DNS server"))
    block("voisin-net", "remoteip=1.1.1.1,8.8.8.8", "program=" + EXE)
    check("health: provider outage", *verdict("provider or the modem"))
    sh("docker", "rm", "-f", "imposteur")
    check("health: router outage", *verdict("The router isn't responding"))
    check("health: outages recorded", len(state()["monitor"]["outages"]) >= 1, state()["monitor"]["outages"])
    # PC outage: no route at all for a few seconds, like an unplugged cable
    route = "$r = Get-NetRoute -DestinationPrefix 0.0.0.0/0 -ea 0; "
    cut = threading.Thread(target=ps, args=(route + "$r | Remove-NetRoute -Confirm:$false; Start-Sleep 15; $r | Where-Object NextHop -ne '%s' | "
                                      "ForEach-Object { New-NetRoute -DestinationPrefix 0.0.0.0/0 -InterfaceIndex $_.ifIndex "
                                      "-NextHop $_.NextHop -RouteMetric $_.RouteMetric -PolicyStore ActiveStore }" % ROUTER,))
    cut.start()
    check("health: PC outage", *verdict("on the PC", 18))
    cut.join(60)                                      # the test machine gets its route back

    # Reports and saved data
    check("HTML report and CSV", b"Network report" in api("report") and ROUTER.encode() in api("csv"))
    saved = json.loads((Path(env["VOISIN_DOSSIER"]) / "appareils.json").read_text("utf-8"))
    check("devices saved on this PC", saved["consent"] and len(saved["devices"]) >= 3, len(saved["devices"]))
finally:
    sh("taskkill", "/F", "/T", "/PID", str(app.pid))
    for name in ("voisin-dns", "voisin-net", "Voisin Malin (capture)"):
        sh("netsh", "advfirewall", "firewall", "delete", "rule", "name=" + name)
    for name in ("routeur", "imposteur", "appareil"):
        sh("docker", "rm", "-f", name)
    sh("docker", "network", "rm", NET)
print("%d passed out of %d" % (sum(results), len(results)), flush=True)
os._exit(not all(results))
