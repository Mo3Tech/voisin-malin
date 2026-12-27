"""Quel programme de cet ordinateur utilise quelle connexion."""
import csv
import os
import re
import sys

from .discover import run


def owners():
    """{(transport, port local): nom du programme}"""
    try:
        if sys.platform == "win32":
            return parse_windows(run(["netstat", "-ano"]), run(["tasklist", "/fo", "csv", "/nh"]))
        if sys.platform.startswith("linux"):
            return _linux()
        return parse_lsof(run(["lsof", "-nP", "-i", "-FcPn"]))
    except (OSError, ValueError, IndexError):
        return {}


def parse_windows(netstat, tasklist):
    names = {row[1]: row[0] for row in csv.reader(tasklist.splitlines()) if len(row) > 1}
    out = {}
    for line in netstat.splitlines():
        c = line.split()
        if len(c) >= 4 and c[0] in ("TCP", "UDP") and c[-1] in names:
            out[(c[0], int(c[1].rpartition(":")[2]))] = names[c[-1]]
    return out


def parse_lsof(text):
    out, name, proto = {}, "", ""
    for line in text.splitlines():
        kind, value = line[:1], line[1:]
        if kind == "c":
            name = value
        elif kind == "P":
            proto = value
        elif kind == "n":
            m = re.search(r":(\d+)$", value.split("->")[0])
            if m:
                out[(proto, int(m[1]))] = name
    return out


def _linux():
    inodes = {}
    for proto in ("tcp", "tcp6", "udp", "udp6"):
        try:
            with open("/proc/net/" + proto) as f:
                for line in f.readlines()[1:]:
                    c = line.split()
                    inodes["socket:[%s]" % c[9]] = (proto[:3].upper(), int(c[1].rpartition(":")[2], 16))
        except OSError:
            pass
    out = {}
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            for fd in os.listdir("/proc/%s/fd" % pid):
                key = inodes.get(os.readlink("/proc/%s/fd/%s" % (pid, fd)))
                if key:
                    with open("/proc/%s/comm" % pid) as f:
                        out[key] = f.read().strip()
        except OSError:                  # programme terminé, ou d'un autre usager
            continue
    return out
