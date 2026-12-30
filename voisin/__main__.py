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
    ap = argparse.ArgumentParser(prog="voisin", description="Free, open source local network analyser.")
    ap.add_argument("--version", action="version", version="Voisin Malin " + __version__)
    sub = ap.add_subparsers(dest="cmd")
    ui = sub.add_parser("interface", help="open the interface (default)")
    for p in (ap, ui):
        p.add_argument("--port", type=int, default=argparse.SUPPRESS, help="local port, 8765 by default")
        p.add_argument("--demo", action="store_true", default=argparse.SUPPRESS, help="fictional network, no special rights needed")
        p.add_argument("--no-browser", action="store_true", default=argparse.SUPPRESS, help="don't open the browser")
    sc = sub.add_parser("scan", help="list the devices in the terminal")
    sc.add_argument("--public-ip", action="store_true", help="also ask api.ipify.org for the public IP")
    sc.add_argument("--json", action="store_true", help="JSON output")
    sc.add_argument("--output", metavar="FILE", help="save the result")
    cp = sub.add_parser("capture", help="capture in the terminal")
    cp.add_argument("--filter", default="", help="example: \"dns or port == 443\"")
    cp.add_argument("--count", type=int, default=0, help="stop after this many packets")
    cp.add_argument("--write", metavar="FILE", help="save to pcap as packets arrive")
    cp.add_argument("--rotate", metavar="MB", type=int, default=0, help="start a new file every MB megabytes")
    cp.add_argument("--keep", metavar="N", type=int, default=0, help="with --rotate, keep only the last N files")
    for p in (sc, cp):
        p.add_argument("--authorized", "--autorise", action="store_true", help="I confirm that I have the right to analyse this network")
        p.add_argument("--interface", metavar="NAME", default="", help="network adapter to use")
    rd = sub.add_parser("read", help="read a pcap or pcapng file")
    rd.add_argument("file")
    rd.add_argument("--filter", default="")
    args = ap.parse_args(argv)
    if WINDOW and not args.cmd and not hasattr(args, "demo") and not windows.is_admin() and windows.restart_as_admin():
        return 0
    try:
        if args.cmd in ("scan", "capture") and not args.authorized:
            ask_consent()
        return {"scan": scan, "capture": live, "read": read}.get(args.cmd, interface)(args)
    except (capture.CaptureError, FilterError, OSError, ValueError) as e:
        print("Error: %s" % e, file=sys.stderr)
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
        raise ValueError("Confirm that you have the right to analyse this network: add --authorized.")
    print("Only use Voisin Malin on a network that you own, or with its owner's written permission.")
    print("Your data stays on this PC. To find device names, it asks your usual DNS server.")
    if input("Do you have this right? (yes/no) ").strip().lower() not in ("y", "yes"):
        raise ValueError("Analysis cancelled.")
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
    print("Voisin Malin is open here: %s\nKeep this window open. Press Ctrl+C to stop." % server.url, flush=True)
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
    public = (discover.public_ip() or "unavailable") if args.public_ip else None
    found = discover.sweep(hosts)
    known = discover.names(list(found))
    found[net["ip"]], known[net["ip"]] = own_mac(net), socket.gethostname()
    rows = [{"ip": ip, "name": known.get(ip, "unknown"), "mac": found[ip] or "unknown",
             "gateway": net["gateway"] or "unknown"}
            for ip in sorted(found, key=lambda x: tuple(map(int, x.split("."))))]
    if args.json:
        head = {"local_ip": net["ip"], "gateway": net["gateway"], "network": subnet}
        if public:
            head["public_ip"] = public
        text = json.dumps(dict(head, total=len(rows), devices=rows), ensure_ascii=False, indent=2)
    else:
        lines = ["Public IP    %s" % public] if public else []
        lines += ["Local IP     %s" % net["ip"], "Gateway      %s" % (net["gateway"] or "unknown"),
                  "Network      %s" % subnet, ""]
        table = [("IP address", "Name", "MAC address", "Gateway")] + [
            (r["ip"], r["name"], r["mac"], r["gateway"]) for r in rows]
        wide = [max(len(r[i]) for r in table) for i in range(4)]
        lines += ["  ".join(c.ljust(w) for c, w in zip(r, wide)).rstrip() for r in table]
        lines += ["", "Total: %d devices" % len(rows)]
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
                print("Warning: only sent packets. The firewall is probably hiding received packets. "
                      "The Voisin Malin interface offers a temporary exception.", file=sys.stderr, flush=True)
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
            print("%d packets saved in %s" % (n, ", ".join(out.made)))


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
