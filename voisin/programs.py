"""Quel programme de cet ordinateur utilise quelle connexion."""
import csv
import ctypes
import os
import re
import socket
import struct
import sys
import time

from .discover import run


# Pause minimale entre deux lectures : quelques millisecondes de travail sous Windows, plus ailleurs.
PAUSE = 0.05 if sys.platform == "win32" else 1.0


def owners():
    """{(transport, port local): nom du programme}"""
    try:
        if sys.platform == "win32":
            return _windows() or parse_windows(run(["netstat", "-ano"]), run(["tasklist", "/fo", "csv", "/nh"]))
        if sys.platform.startswith("linux"):
            return _linux()
        return parse_lsof(run(["lsof", "-nP", "-i", "-FcPn"]))
    except (OSError, ValueError, IndexError):
        return {}


_names = {}


def _process_name(pid):
    """Nom du fichier du programme. Gardé une minute, car Windows réutilise les numéros."""
    if pid == 4:
        return "Système Windows"
    name, until = _names.get(pid, ("", 0))
    if time.time() < until:
        return name
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.OpenProcess.restype = ctypes.c_void_p
    handle = k.OpenProcess(0x1000, False, pid)              # PROCESS_QUERY_LIMITED_INFORMATION
    if handle:
        buf, size = ctypes.create_unicode_buffer(1024), ctypes.c_ulong(1024)
        handle = ctypes.c_void_p(handle)
        name = os.path.basename(buf.value) if k.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)) else ""
        k.CloseHandle(handle)
    else:
        name = ""
    if len(_names) > 5000:
        _names.clear()
    _names[pid] = name, time.time() + 60
    return name


def share(out, key, name):
    """Un port UDP peut servir à plusieurs programmes : on les nomme tous, sans en choisir un au hasard."""
    known = out.get(key, "")
    if name and name not in known.split(" ou "):
        out[key] = known + " ou " + name if known else name


def _windows():
    """Tables TCP et UDP du système. Beaucoup plus rapide que netstat : une connexion courte est vue."""
    api, out = ctypes.WinDLL("iphlpapi"), {}
    # table, famille, catégorie, taille d'une ligne, position du port local, position du numéro de processus
    for proto, family, kind, row, port_at, pid_at in (
            ("TCP", socket.AF_INET, 5, 24, 8, 20), ("TCP", socket.AF_INET6, 5, 56, 20, 52),
            ("UDP", socket.AF_INET, 1, 12, 4, 8), ("UDP", socket.AF_INET6, 1, 28, 20, 24)):
        ask = api.GetExtendedTcpTable if proto == "TCP" else api.GetExtendedUdpTable
        size = ctypes.c_ulong(1 << 16)
        for _ in range(4):
            buf = ctypes.create_string_buffer(size.value)
            code = ask(buf, ctypes.byref(size), False, int(family), kind, 0)
            if code != 122:                                 # ERROR_INSUFFICIENT_BUFFER : la table a grandi
                break
        if code:
            continue
        data = buf.raw
        for i in range(struct.unpack_from("<I", data)[0]):
            at = 4 + i * row
            pid = struct.unpack_from("<I", data, at + pid_at)[0]
            if pid:                                         # 0 : connexion déjà fermée
                name = _process_name(pid)
                share(out, (proto, struct.unpack_from(">H", data, at + port_at)[0]), name)
    return out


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
