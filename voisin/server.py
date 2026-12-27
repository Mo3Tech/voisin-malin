"""Serveur web local de l'interface.

Il montre du trafic réseau : il n'écoute que sur 127.0.0.1, exige un jeton
secret et refuse tout autre nom d'hôte (protection contre le « DNS rebinding »).
"""
import hmac
import json
import pkgutil
import secrets
import socket
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from . import __version__, discover, files, report
from .capture import CaptureError, write_pcap
from .filters import FilterError, compile_filter
from .packets import decode

STATIC = {"/": ("index.html", "text/html"), "/app.css": ("app.css", "text/css"),
          "/app.js": ("app.js", "text/javascript")}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
       "img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
MAX_UPLOAD = 300 << 20


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = sys.platform != "win32"      # Windows laisserait un autre programme prendre le même port
    allow_reuse_port = False

    def __init__(self, app, port):
        super().__init__(("127.0.0.1", port), Handler)
        self.app, self.token = app, secrets.token_urlsafe(24)
        self.requests, self.window_closed = 0, False
        self.hosts = {"127.0.0.1:%d" % self.server_port, "localhost:%d" % self.server_port}
        self.url = "http://127.0.0.1:%d/#%s" % (self.server_port, self.token)

    def server_bind(self):
        if sys.platform == "win32":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], ConnectionError):      # page fermée pendant une réponse
            super().handle_error(request, client_address)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 60

    def log_message(self, *args):
        pass

    def reply(self, code, body, kind="application/json", name=None):
        if not isinstance(body, bytes):
            body = json.dumps(body, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        if name:
            self.send_header("Content-Disposition", 'attachment; filename="%s"' % name)
        self.end_headers()
        self.wfile.write(body)

    def fail(self, code, message):
        self.close_connection = True      # le corps de la demande n'a peut-être pas été lu
        self.reply(code, {"error": message})

    def handle_any(self, method):
        if self.headers.get("Host") not in self.server.hosts:
            return self.fail(403, "Hôte refusé.")
        url = urlsplit(self.path)
        if method == "GET" and url.path in STATIC:
            name, kind = STATIC[url.path]
            return self.reply(200, pkgutil.get_data("voisin", "web/" + name), kind)
        sent = self.headers.get("X-Jeton", "").encode("utf-8", "replace")
        if not hmac.compare_digest(sent, self.server.token.encode()):
            return self.fail(401, "Jeton absent ou périmé. Rouvrez l'adresse affichée dans le terminal.")
        self.server.requests += 1
        self.server.window_closed = url.path == "/api/bye"
        action = getattr(self, "%s_%s" % (method.lower(), url.path.rpartition("/")[2]), None)
        if not url.path.startswith("/api/") or action is None:
            return self.fail(404, "Adresse inconnue.")
        self.q = {k: v[0] for k, v in parse_qs(url.query).items()}
        try:
            action(self.server.app)
        except (CaptureError, FilterError) as e:
            self.fail(400, str(e))
        except (KeyError, ValueError, TypeError, IndexError):
            self.fail(400, "Demande invalide.")

    def do_GET(self):
        self.handle_any("GET")

    def do_POST(self):
        self.handle_any("POST")

    def body(self, limit=1 << 16):
        size = int(self.headers.get("Content-Length", 0))
        if not 0 <= size <= limit:
            raise CaptureError("Fichier trop gros (300 Mo au maximum).")
        return self.rfile.read(size)

    def json(self):
        got = json.loads(self.body() or b"{}")
        if not isinstance(got, dict):
            raise ValueError
        return got

    # ---- lecture ----
    def get_state(self, app):
        with app.lock:
            mon = app.monitor_state
            self.reply(200, {
                "version": __version__, "demo": app.demo, "consent": app.saved["consent"], "net": app.net,
                "capture": app.capture_state, "scan": dict(app.scan_state, auto=app.auto_scan), "traffic": app.engine.summary(),
                "alerts": sorted(({k: v for k, v in a.items() if k != "key"} for a in app.engine.alerts.values()),
                                 key=lambda a: (a["level"] != "grave", -a["last"])),
                "monitor": dict(mon, history=list(mon["history"])[-120:])})

    def get_devices(self, app):
        self.reply(200, app.list_devices())

    def get_packets(self, app):
        test = compile_filter(self.q.get("filtre", ""))
        newest = app.engine.count
        rows = app.engine.list_packets(int(self.q.get("apres", 0)), test, 500)
        self.reply(200, {"last": newest, "rows": [
            [p.n, p.ts, p.src, p.dst, p.proto, p.length, p.info, p.meta.get("note", "")] for p in rows]})

    def get_packet(self, app):
        p = app.engine.get(int(self.q["n"]))
        if not p:
            return self.fail(404, "Ce paquet n'est plus en mémoire.")
        full = decode(p.raw, p.link, p.ts, p.length)
        self.reply(200, {"n": p.n, "ts": p.ts, "length": p.length, "hex": p.raw.hex(),
                         "stream": p.sport is not None,
                         "layers": [[name, [list(f) for f in fields]] for name, fields in full.layers]})

    def get_flows(self, app):
        self.reply(200, app.engine.list_flows())

    def get_stream(self, app):
        parts = app.engine.stream(int(self.q["n"]))
        self.reply(200, [[side, chunk.decode("utf-8", "replace")] for side, chunk in parts])

    def get_pcap(self, app):
        test = compile_filter(self.q.get("filtre", ""))
        packets = app.engine.list_packets(0, test, 1 << 30)
        self.reply(200, write_pcap(packets), "application/vnd.tcpdump.pcap", "voisin-malin.pcap")

    def get_files(self, app):
        self.reply(200, [{k: v for k, v in f.items() if k != "body"} for f in files.http_files(app.engine)])

    def get_file(self, app):
        got = files.http_files(app.engine)[int(self.q["i"])]
        self.reply(200, got["body"], "application/octet-stream", got["name"])

    def get_interfaces(self, app):
        self.reply(200, [] if app.demo else discover.interfaces())

    def post_interface(self, app):
        if app.capture_state["on"]:
            raise CaptureError("Arrêtez la capture avant de changer de carte.")
        app.prefer = str(self.json()["name"])
        app.refresh_network()
        self.reply(200, {})

    def get_csv(self, app):
        self.reply(200, report.devices_csv(app.list_devices()), "text/csv", "appareils.csv")

    def get_report(self, app):
        self.reply(200, report.html_report(app), "text/html", "rapport-%s.html" % time.strftime("%Y-%m-%d"))

    # ---- actions ----
    def need_consent(self, app):
        if not app.saved["consent"]:
            raise CaptureError("Confirmez d'abord que vous avez le droit d'analyser ce réseau.")

    def post_consent(self, app):
        app.consent()
        self.reply(200, {})

    def post_scan(self, app):
        self.need_consent(app)
        app.scan()
        self.reply(200, {})

    def post_auto(self, app):
        self.need_consent(app)
        app.auto_scan = bool(self.json().get("on"))
        self.reply(200, {})

    def post_ports(self, app):
        self.need_consent(app)
        self.reply(200, app.check_ports(self.json()["key"]))

    def post_device(self, app):
        got = self.json()
        app.edit_device(got["key"], got.get("label"), got.get("trusted"))
        self.reply(200, {})

    def post_capture(self, app):
        if self.json().get("on"):
            self.need_consent(app)
            app.start_capture()
        else:
            app.end_capture()
        self.reply(200, {})

    def post_inbound(self, app):
        self.need_consent(app)
        app.allow_inbound()
        self.reply(200, {})

    def post_bye(self, app):
        self.reply(200, {})

    def post_clear(self, app):
        app.engine.clear()
        self.reply(200, {})

    def post_open(self, app):
        app.open_file(self.body(MAX_UPLOAD), self.q.get("nom", "fichier")[:120])
        self.reply(200, {})

    def post_monitor(self, app):
        if self.json().get("on"):
            self.need_consent(app)
            app.start_monitor()
        else:
            app.stop_monitor.set()
        self.reply(200, {})
