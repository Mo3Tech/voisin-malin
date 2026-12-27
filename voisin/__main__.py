"""Ligne de commande de Voisin Malin."""
import argparse
import json
import os
import socket
import sys
import time

from . import __version__, capture, discover, windows
from .app import App, data_dir, own_mac
from .filters import FilterError, compile_filter
from .packets import LINK_RAW, decode

WINDOW = sys.platform == "win32" and getattr(sys, "frozen", False)      # voisin-malin.exe


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):       # terminal Windows : accents sans plantage
            stream.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(prog="voisin", description="Analyseur de réseau local, gratuit et open source.")
    ap.add_argument("--version", action="version", version="Voisin Malin " + __version__)
    sub = ap.add_subparsers(dest="cmd")
    ui = sub.add_parser("interface", help="ouvrir l'interface (par défaut)")
    for p in (ap, ui):
        p.add_argument("--port", type=int, default=argparse.SUPPRESS, help="port local, 8765 par défaut")
        p.add_argument("--demo", action="store_true", default=argparse.SUPPRESS, help="réseau fictif, sans droits spéciaux")
        p.add_argument("--no-browser", action="store_true", default=argparse.SUPPRESS, help="ne pas ouvrir le navigateur")
    sc = sub.add_parser("scan", help="lister les appareils dans le terminal")
    sc.add_argument("--public-ip", action="store_true", help="demander aussi l'IP publique à api.ipify.org")
    sc.add_argument("--json", action="store_true", help="sortie JSON")
    sc.add_argument("--output", metavar="FICHIER", help="enregistrer le résultat")
    cp = sub.add_parser("capture", help="capturer dans le terminal")
    cp.add_argument("--filter", default="", help="exemple : \"dns ou port == 443\"")
    cp.add_argument("--count", type=int, default=0, help="arrêter après ce nombre de paquets")
    cp.add_argument("--write", metavar="FICHIER", help="enregistrer en pcap au fur et à mesure")
    cp.add_argument("--rotate", metavar="MO", type=int, default=0, help="nouveau fichier à chaque tranche de MO mégaoctets")
    cp.add_argument("--keep", metavar="N", type=int, default=0, help="avec --rotate, garder seulement les N derniers fichiers")
    for p in (sc, cp):
        p.add_argument("--autorise", action="store_true", help="je confirme avoir le droit d'analyser ce réseau")
        p.add_argument("--interface", metavar="NOM", default="", help="carte réseau à utiliser")
    rd = sub.add_parser("read", help="lire un fichier pcap ou pcapng")
    rd.add_argument("file")
    rd.add_argument("--filter", default="")
    args = ap.parse_args(argv)
    if WINDOW and not args.cmd and not hasattr(args, "demo") and not windows.is_admin() and windows.restart_as_admin():
        return 0
    try:
        if args.cmd in ("scan", "capture") and not args.autorise:
            ask_consent()
        return {"scan": scan, "capture": live, "read": read}.get(args.cmd, interface)(args)
    except (capture.CaptureError, FilterError, OSError, ValueError) as e:
        print("Erreur : %s" % e, file=sys.stderr)
        if WINDOW and args.cmd in (None, "interface"):
            windows.error_box(str(e))
        return 1
    except KeyboardInterrupt:
        return 0


def ask_consent():
    app = App()
    if app.saved["consent"]:
        return
    if not sys.stdin or not sys.stdin.isatty():
        raise ValueError("Confirmez que vous avez le droit d'analyser ce réseau : ajoutez --autorise.")
    print("Utilisez Voisin Malin seulement sur un réseau qui vous appartient, ou avec l'accord écrit de son propriétaire.")
    print("Les données restent sur ce PC. Pour trouver le nom des appareils, il interroge votre serveur DNS habituel.")
    if input("Avez-vous ce droit ? (oui/non) ").strip().lower() not in ("o", "oui"):
        raise ValueError("Analyse annulée.")
    app.consent()


def interface(args):
    import webbrowser
    from .server import Server
    demo = getattr(args, "demo", False)
    app = App(demo=demo)
    if demo:
        from . import demo as fake
        fake.fill(app)
    else:
        app.refresh_network()
    alone = True
    try:
        server = Server(app, getattr(args, "port", 8765))
    except OSError:
        if hasattr(args, "port"):
            raise
        server, alone = Server(app, 0), False    # 8765 déjà pris : port libre au hasard
    print("Voisin Malin est ouvert ici : %s\nGardez cette fenêtre ouverte. Ctrl+C pour arrêter." % server.url, flush=True)
    if not getattr(args, "no_browser", False):
        if WINDOW:
            if alone:                            # sinon, l'exception sert peut-être à l'autre fenêtre
                windows.close_inbound()          # reste possible d'un arrêt brutal
            windows.quit_with_window(server, windows.open_window(server.url, data_dir()))
        else:
            webbrowser.open(server.url)
    try:
        server.serve_forever()
    finally:
        app.end_capture()
        app.stop_monitor.set()


def scan(args):
    net = discover.network_info(args.interface)
    hosts, subnet = discover.targets(net["subnet"], net["ip"])
    public = (discover.public_ip() or "indisponible") if args.public_ip else None
    found = discover.sweep(hosts)
    known = discover.names(list(found))
    found[net["ip"]], known[net["ip"]] = own_mac(net), socket.gethostname()
    rows = [{"ip": ip, "nom": known.get(ip, "inconnu"), "mac": found[ip] or "inconnue",
             "passerelle": net["gateway"] or "inconnue"}
            for ip in sorted(found, key=lambda x: tuple(map(int, x.split("."))))]
    if args.json:
        head = {"ip_locale": net["ip"], "passerelle": net["gateway"], "reseau": subnet}
        if public:
            head["ip_publique"] = public
        text = json.dumps(dict(head, total=len(rows), appareils=rows), ensure_ascii=False, indent=2)
    else:
        lines = ["IP publique  %s" % public] if public else []
        lines += ["IP locale    %s" % net["ip"], "Passerelle   %s" % (net["gateway"] or "inconnue"),
                  "Réseau       %s" % subnet, ""]
        table = [("Adresse IP", "Nom", "Adresse MAC", "Passerelle")] + [
            (r["ip"], r["nom"], r["mac"], r["passerelle"]) for r in rows]
        wide = [max(len(r[i]) for r in table) for i in range(4)]
        lines += ["  ".join(c.ljust(w) for c, w in zip(r, wide)).rstrip() for r in table]
        lines += ["", "Total : %d appareils" % len(rows)]
        text = "\n".join(lines)
    print(text)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(text + "\n")
    sys.stdout.flush()
    os._exit(0)          # des recherches de noms lentes bloqueraient sinon la sortie


def show(n, p):
    try:
        clock = time.strftime("%H:%M:%S", time.localtime(p.ts))
    except (OverflowError, OSError, ValueError):    # date absurde dans un fichier abîmé
        clock = "--:--:--"
    print("%6d  %s  %-39s %-39s %-8s %5d  %s" % (
        n, clock, p.src, p.dst, p.proto, p.length, p.info), flush=True)


def live(args):
    test, net, n = compile_filter(args.filter), discover.network_info(args.interface), 0
    link, get, close = capture.open_live(net["iface"], net["ip"], net["guid"])
    out = capture.PcapFile(args.write, link, args.rotate << 20, args.keep) if args.write else None
    balance, warned = capture.Balance(net["ip"]), False
    if capture.limit(link):
        print(capture.limit(link) + ".", file=sys.stderr)
    try:
        while not args.count or n < args.count:
            got = get()
            if not got:
                continue
            if link == LINK_RAW and balance.one_way(got[1]) and not warned:
                warned = True
                print("Attention : seulement des paquets envoyés. Le pare-feu cache sans doute les paquets reçus. "
                      "L'interface de Voisin Malin propose une exception temporaire.", file=sys.stderr, flush=True)
            p = decode(got[1], link, got[0])
            if test(p):
                n += 1
                show(n, p)
                if out:
                    out.add(p.ts, p.raw, p.length)
    except KeyboardInterrupt:
        pass
    finally:
        close()
        if out:
            out.close()
            print("%d paquets enregistrés dans %s" % (n, ", ".join(out.made)))


def read(args):
    test = compile_filter(args.filter)
    with open(args.file, "rb") as f:
        data = f.read()
    for n, (ts, raw, full, link) in enumerate(capture.read_file(data), 1):
        p = decode(raw, link, ts, full)
        if test(p):
            show(n, p)


if __name__ == "__main__":
    sys.exit(main())
