"""Canonical entity keys: the same thing is one node in every case (and later in the shared graph)."""
import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

KINDS = ("ip", "cidr", "host", "account", "email", "domain", "url", "hash", "process", "file")
_NAME = re.compile(r"^[^\s/\\]+$")
_HASH = re.compile(r"^[0-9a-f]+$")
HASH_LENGTHS = (32, 40, 64, 128)


def canonical(kind, value):
    """The canonical key of `value` as a `kind`, or None when it isn't a valid value of that kind."""
    if kind not in KINDS:
        raise ValueError(f"unknown entity kind: {kind}")
    v = str(value).strip()
    if not v:
        return None
    if kind == "ip":
        try:
            return str(ipaddress.ip_address(v))
        except ValueError:          # also refuses leading zeros (010.1.2.3), which tools read differently
            return None
    if kind == "cidr":
        try:
            return str(ipaddress.ip_network(v, strict=False))
        except ValueError:
            return None
    if kind in ("domain", "host"):
        v = v.rstrip(".").lower()
        return v if v and _NAME.match(v) else None
    if kind in ("account", "email", "process", "file"):
        v = v.lower()               # Windows accounts and paths are case-insensitive
        return v if kind != "email" or ("@" in v and " " not in v) else None
    if kind == "url":
        try:
            u = urlsplit(v)
        except ValueError:
            return None
        if not u.scheme or not u.netloc or " " in v:
            return None
        return urlunsplit((u.scheme.lower(), u.netloc.lower(), u.path, u.query, u.fragment))
    v = v.lower()                   # hash
    return v if len(v) in HASH_LENGTHS and _HASH.match(v) else None
