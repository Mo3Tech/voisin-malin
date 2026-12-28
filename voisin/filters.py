"""Petit langage de filtre, en français ou en anglais.

  dns                         protocole
  ip == 192.168.1.0/24        source ou destination
  port == 443 et taille > 500
  non (arp ou mdns)
  info contient "exemple"     ou simplement "exemple"
  note contient refusée       problèmes repérés par Voisin Malin
"""
import ipaddress
import re

TOKEN = re.compile(r'\s*(?:(\(|\))|(==|!=|>=|<=|=|>|<)|"([^"]*)"|([^\s()=!<>"]+))')
AND, OR, NOT = {"et", "and", "&&"}, {"ou", "or", "||"}, {"non", "not"}
ALIAS = {"taille": "len", "longueur": "len", "length": "len", "hote": "host", "hôte": "host",
         "site": "host", "texte": "info", "protocole": "proto"}
FIELDS = {"ip", "src", "dst", "port", "sport", "dport", "proto", "len", "mac", "host", "info", "vlan", "ttl", "note"}
NUMERIC = {"port", "sport", "dport", "len", "vlan", "ttl"}


class FilterError(ValueError):
    pass


def compile_filter(source):
    tokens, pos = [], 0
    source = source.strip()
    if not source:
        return lambda p: True
    if len(source) > 500:
        raise FilterError("Filtre trop long.")
    while pos < len(source):
        m = TOKEN.match(source, pos)
        if not m:
            raise FilterError("Caractère inattendu : « %s »" % source[pos:pos + 1])
        paren, op, quoted, word = m.groups()
        tokens.append(("(", paren) if paren else ("op", op) if op else
                      ("str", quoted) if quoted is not None else ("word", word))
        pos = m.end()
    parser = _Parser(tokens)
    try:
        test = parser.either()
    except RecursionError:
        raise FilterError("Trop de parenthèses.") from None
    if parser.i < len(tokens):
        raise FilterError("Il manque « et » ou « ou » avant « %s »" % tokens[parser.i][1])
    return test


class _Parser:
    def __init__(self, tokens):
        self.t, self.i = tokens, 0

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else (None, None)

    def take(self):
        tok = self.peek()
        self.i += 1
        return tok

    def is_word(self, words):
        kind, value = self.peek()
        return kind == "word" and value.lower() in words

    def either(self):
        left = self.both()
        while self.is_word(OR):
            self.take()
            left = (lambda a, b: lambda p: a(p) or b(p))(left, self.both())
        return left

    def both(self):
        left = self.unary()
        while self.is_word(AND):
            self.take()
            left = (lambda a, b: lambda p: a(p) and b(p))(left, self.unary())
        return left

    def unary(self):
        if self.is_word(NOT):
            self.take()
            inner = self.unary()
            return lambda p: not inner(p)
        kind, value = self.take()
        if kind is None:
            raise FilterError("Le filtre est incomplet.")
        if value == "(" and kind == "(":
            inner = self.either()
            if self.take() != ("(", ")"):
                raise FilterError("Il manque une parenthèse fermante.")
            return inner
        if kind == "str":
            return _contains("info", value)
        if kind != "word":
            raise FilterError("« %s » n'est pas à sa place." % value)
        if value.lower() in AND | OR:
            raise FilterError("« %s » n'est pas à sa place." % value)
        name = ALIAS.get(value.lower(), value.lower())
        nxt = self.peek()
        if name in FIELDS and (nxt[0] == "op" or self.is_word({"contient", "contains"})):
            op = self.take()[1].lower()
            vkind, wanted = self.take()
            if vkind not in ("word", "str"):
                raise FilterError("Il manque une valeur après « %s »." % value)
            return _contains(name, wanted) if op in ("contient", "contains") else _compare(name, op, wanted)
        if nxt[0] == "op":
            raise FilterError("Champ inconnu : « %s ». Champs possibles : %s" % (value, ", ".join(sorted(FIELDS))))
        wanted = value.upper()
        return lambda p: wanted in (p.proto.upper(), p.transport.upper())


def _values(p, name):
    if name == "ip":
        return p.src, p.dst
    if name == "port":
        return p.sport, p.dport
    if name == "mac":
        return p.smac, p.dmac
    if name == "len":
        return (p.length,)
    if name in ("host", "vlan", "note"):
        return (p.meta.get(name),)
    if name == "proto":
        return p.proto, p.transport
    return (getattr(p, name),)


def _contains(name, wanted):
    low = wanted.lower()
    return lambda p: any(low in str(v).lower() for v in _values(p, name) if v is not None)


def _compare(name, op, wanted):
    if name in NUMERIC:
        try:
            num = int(wanted)
        except ValueError:
            raise FilterError("« %s » attend un nombre." % name) from None
        tests = {"==": lambda v: v == num, "=": lambda v: v == num, ">": lambda v: v > num,
                 "<": lambda v: v < num, ">=": lambda v: v >= num, "<=": lambda v: v <= num}
        if op == "!=":
            return lambda p: num not in _values(p, name)
        test = tests[op]
        return lambda p: any(v is not None and test(v) for v in _values(p, name))
    if op not in ("==", "=", "!="):
        raise FilterError("« %s » accepte seulement == , != et contient." % name)
    if name in ("ip", "src", "dst"):
        try:
            net = ipaddress.ip_network(wanted, strict=False)
        except ValueError:
            raise FilterError("Adresse invalide : « %s »" % wanted) from None
        single = str(net.network_address) if net.num_addresses == 1 else None

        def match(p):
            for v in _values(p, name):
                if single:
                    if v == single:
                        return True
                    continue
                try:
                    if ipaddress.ip_address(v) in net:
                        return True
                except ValueError:
                    pass
            return False
    else:
        low = wanted.lower().replace("-", ":") if name == "mac" else wanted.lower()

        def match(p):
            return any(v is not None and str(v).lower() == low for v in _values(p, name))
    return (lambda p: not match(p)) if op == "!=" else match
