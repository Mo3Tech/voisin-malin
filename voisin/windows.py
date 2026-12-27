"""Propre à Windows : fenêtre de l'application, droits d'administrateur, pare-feu."""
import ctypes
import os
import subprocess
import sys
import threading
import time
import webbrowser

RULE = "Voisin Malin (capture)"
NO_WINDOW = {"creationflags": 0x08000000} if sys.platform == "win32" else {}


def _netsh(*args):
    try:
        return subprocess.run(["netsh", "advfirewall", "firewall", *args], capture_output=True,
                              timeout=15, **NO_WINDOW).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def allow_inbound():
    """Le pare-feu cache les paquets reçus à la capture intégrée. Exception pour ce programme seulement."""
    close_inbound()
    return _netsh("add", "rule", "name=" + RULE, "dir=in", "action=allow", "program=" + sys.executable)


def close_inbound():
    _netsh("delete", "rule", "name=" + RULE)


def is_admin():
    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def restart_as_admin():
    """Demande les droits. Faux si la personne refuse : l'application s'ouvre alors sans capture."""
    os.environ["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
    ask = ctypes.windll.shell32.ShellExecuteW
    ask.restype = ctypes.c_void_p
    return (ask(None, "runas", sys.executable, "", None, 1) or 0) > 32


def error_box(text):
    ctypes.windll.user32.MessageBoxW(None, text, "Voisin Malin", 0x10)


def open_window(url, folder):
    """Fenêtre Edge sans barre d'adresse, avec son propre profil ; sinon le navigateur habituel."""
    for base in ("ProgramFiles(x86)", "ProgramFiles"):
        edge = os.path.join(os.environ.get(base, ""), "Microsoft", "Edge", "Application", "msedge.exe")
        if os.path.isfile(edge):
            return subprocess.Popen([edge, "--app=" + url, "--user-data-dir=" + os.path.join(str(folder), "fenetre"),
                              "--no-first-run", "--no-default-browser-check", "--disable-sync",
                              "--disable-background-networking", "--disable-component-update", "--window-size=1440,900"])
    webbrowser.open(url)
    return None


def quit_with_window(server, window, grace=4, silence=180, young=15):
    """Ferme l'application quand sa fenêtre se ferme. Réduite, elle continue de travailler.

    window : le processus de la fenêtre, s'il est connu. Quand Edge est déjà ouvert avec ce profil,
    ce processus lui passe la main et finit aussitôt : seules les demandes de la page comptent alors.
    """
    start = time.monotonic()

    def watch():
        quiet, process = 0, window    # compté en tours : une mise en veille ne ferme pas l'application
        while True:
            seen = server.requests
            time.sleep(1)
            quiet = quiet + 1 if server.requests == seen else 0
            if process and process.poll() is not None:
                if time.monotonic() - start > young:
                    return server.shutdown()
                process = None
            if quiet >= (grace if server.window_closed else silence) and (server.window_closed or not process):
                return server.shutdown()
    threading.Thread(target=watch, daemon=True).start()
