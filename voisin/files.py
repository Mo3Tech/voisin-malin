"""Fichiers transportés par HTTP sans chiffrement, reconstruits depuis la capture."""
import re
import zlib

MAX_FILE = 20 << 20


def http_files(engine):
    out = []
    for n in engine.http_flows():
        by_side = {}
        for side, chunk in engine.stream(n, MAX_FILE):
            by_side.setdefault(side, bytearray()).extend(chunk)
        paths, answers = [], []
        for data in by_side.values():
            data = bytes(data)
            if data.startswith(b"HTTP/1."):
                answers = list(_answers(data))
            else:
                paths = re.findall(rb"(?:^|\n)(?:GET|POST|PUT) (\S+) HTTP/1", data)
        for i, (kind, body) in enumerate(answers):
            path = paths[i].decode("utf-8", "replace") if i < len(paths) else ""
            if body:
                out.append({"name": safe_name(path, i), "type": kind, "size": len(body), "body": body})
    return out


def safe_name(path, i):
    name = re.sub(r"[^\w.\-]", "_", path.split("?")[0].rpartition("/")[2], flags=re.A).strip(".")[-80:]
    return name or "fichier-%d" % (i + 1)


def _answers(data):
    o = 0
    while data[o:o + 7] == b"HTTP/1.":
        end = data.find(b"\r\n\r\n", o)
        if end < 0:
            return
        head = {k.strip().lower(): v.strip() for k, _, v in
                (line.partition(b":") for line in data[o:end].split(b"\r\n")[1:])}
        status, o = data[o + 9:o + 12], end + 4
        if status[:1] == b"1" or status in (b"204", b"304"):
            body = b""
        elif b"chunked" in head.get(b"transfer-encoding", b""):
            body, o = _chunked(data, o)
        else:
            size = head.get(b"content-length", b"")
            stop = o + int(size) if size.isdigit() else len(data)
            body, o = data[o:stop], stop
        try:
            if head.get(b"content-encoding") == b"gzip":
                body = zlib.decompressobj(31).decompress(body, MAX_FILE)
        except zlib.error:
            pass                         # fichier incomplet : on garde les octets reçus
        yield head.get(b"content-type", b"").decode("latin-1").split(";")[0][:60], body


def _chunked(data, o):
    parts = []
    while True:
        end = data.find(b"\r\n", o)
        try:
            size = int(data[o:end].split(b";")[0], 16) if end > 0 else 0
        except ValueError:
            size = 0
        if size <= 0:
            return b"".join(parts), (end + 4 if end > 0 else len(data))
        parts.append(data[end + 2:end + 2 + size])
        o = end + 4 + size
