"""Q2: what a log line looks like, without what it says.

`token` maps any value to one token of a fixed vocabulary (`TOKENS`); `detect_format` and `fields` split a raw
event into key/value pairs; `Profile` accumulates, per sourcetype, formats, keys with their token counts, length,
line and timestamp statistics. Keys are still the real ones here: `anonymise` decides which may leave.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import random
import re
import xml.etree.ElementTree as ET
from collections import Counter

TOKENS = frozenset({
    r"<empty>", r"<ipv4>", r"<ipv6>", r"<int:\d{1,4}>", r"<float>", r"<hex:\d{1,5}>", r"<uuid>",
    r"<ts:(iso8601|syslog|epoch)>", r"<email>", r"<url>", r"<domain>", r"<path:(win|unix)>",
    r"<word>", r"<Word>", r"<WORD>", r"<words:\d{1,5}>", r"<text:(1-8|9-32|33-128|129\+)>",
})

_IPV4 = re.compile(r"(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}")
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_ISO = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?")
_SYSLOG_TS = re.compile(r"[A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}")
_INT = re.compile(r"-?\d+")
_FLOAT = re.compile(r"-?\d+\.\d+")
_HEX = re.compile(r"(0x)?[0-9a-fA-F]+")
_EMAIL = re.compile(r"[^@\s]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+")
_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://\S+")
_DOMAIN = re.compile(r"([A-Za-z0-9-]+\.)+[A-Za-z]{2,}")
_WIN_PATH = re.compile(r"([A-Za-z]:\\|\\\\)\S.*")
_UNIX_PATH = re.compile(r"/[^\s]*")
_EPOCH_MIN, _EPOCH_MAX = 978307200, 4102444800          # 2001-01-01 .. 2100-01-01


def _epoch(v: str) -> bool:
    whole = v.split(".", 1)[0]
    if len(whole) == 13:                                   # milliseconds
        whole = whole[:10]
    return len(whole) == 10 and whole.isdigit() and _EPOCH_MIN <= int(whole) < _EPOCH_MAX


def _text(n: int) -> str:
    return "<text:%s>" % ("1-8" if n <= 8 else "9-32" if n <= 32 else "33-128" if n <= 128 else "129+")


def token(value: str) -> str:
    v = value.strip()
    if not v:
        return "<empty>"
    if _IPV4.fullmatch(v):
        return "<ipv4>"
    if ":" in v and "/" not in v:
        try:
            ipaddress.IPv6Address(v)
            return "<ipv6>"
        except ValueError:
            pass
    if _UUID.fullmatch(v):
        return "<uuid>"
    if _ISO.fullmatch(v):
        return "<ts:iso8601>"
    if _SYSLOG_TS.fullmatch(v):
        return "<ts:syslog>"
    if (_INT.fullmatch(v) or _FLOAT.fullmatch(v)) and _epoch(v):
        return "<ts:epoch>"
    if _INT.fullmatch(v):
        return "<int:%d>" % len(v.lstrip("-"))
    if _FLOAT.fullmatch(v):
        return "<float>"
    if _HEX.fullmatch(v):
        digits = v[2:] if v.lower().startswith("0x") else v
        if len(digits) >= 16 or (len(digits) >= 8 and any(c.isdigit() for c in digits)) or v.lower().startswith("0x"):
            return "<hex:%d>" % len(digits)
    if _EMAIL.fullmatch(v):
        return "<email>"
    if _URL.fullmatch(v):
        return "<url>"
    if _WIN_PATH.fullmatch(v):
        return "<path:win>"
    if _UNIX_PATH.fullmatch(v):
        return "<path:unix>"
    if _DOMAIN.fullmatch(v):
        return "<domain>"
    if v.isalpha() and v.isascii():
        if v.islower():
            return "<word>"
        if v.isupper():
            return "<WORD>"
        if v[0].isupper() and v[1:].islower():
            return "<Word>"
    parts = v.split()
    if len(parts) > 1 and all(p.isalpha() and p.isascii() for p in parts):
        return "<words:%d>" % len(parts)
    return _text(len(v))


_KV = re.compile(r'(\w[\w.\-]*)=("[^"]*"|\S*)')
_SYSLOG = re.compile(r"(<\d{1,3}>)?(?:\d+ )?([A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)"
                     r"\s+(\S+)\s+([^:\s]+?)(\[\d+\])?:\s?(.*)", re.S)


def detect_format(raw: str) -> str:
    s = raw.strip()
    if s[:1] in "{[":
        try:
            json.loads(s)
            return "json"
        except ValueError:
            pass
    if s[:1] == "<" and s[1:2].isalpha():
        return "xml"
    if _SYSLOG.match(s):
        return "syslog"
    if len(_KV.findall(s)) >= 2:
        return "kv"
    if s.count(",") >= 3 and s.count(",") >= s.count(" "):
        return "csv"
    return "text"


def _scalar(v) -> str:
    return v if isinstance(v, str) else json.dumps(v)


def _flatten(obj, path, out):
    if isinstance(obj, dict):
        for k, v in obj.items():
            _flatten(v, f"{path}.{k}" if path else str(k), out)
    elif isinstance(obj, list):
        for v in obj:
            _flatten(v, path + "[]", out)
    else:
        out.append((path, _scalar(obj)))


def _xml(el, path, out):
    tag = el.tag.split("}", 1)[-1]
    path = f"{path}.{tag}" if path else tag
    name = el.attrib.get("Name")
    text = (el.text or "").strip()
    for a, v in el.attrib.items():
        if a == "Name" and text:
            continue
        out.append((f"{path}@{a.split('}', 1)[-1]}", v))
    if text:
        out.append((f"{path}[{name}]" if name else path, text))
    for child in el:
        _xml(child, path, out)


def fields(raw: str, fmt: str) -> list[tuple[str, str]]:
    s = raw.strip()
    out: list[tuple[str, str]] = []
    if fmt == "json":
        try:
            _flatten(json.loads(s), "", out)
        except ValueError:
            pass
    elif fmt == "kv":
        out = [(k, v[1:-1] if v.startswith('"') and v.endswith('"') and len(v) > 1 else v) for k, v in _KV.findall(s)]
    elif fmt == "csv":
        try:                                          # the first record; a quoted line break stays data
            row = next(csv.reader(io.StringIO(s, newline="")), [])
        except csv.Error:
            row = []
        out = [(f"col{i + 1}", v) for i, v in enumerate(row)]
    elif fmt == "xml":
        try:
            _xml(ET.fromstring(s), "", out)
        except ET.ParseError:
            pass
    elif fmt == "syslog":
        m = _SYSLOG.match(s)
        if m:
            out = [("syslog.host", m.group(3)), ("syslog.program", m.group(4))]
            out += fields(m.group(6), "kv") if _KV.search(m.group(6)) else []
    return out


class Profile:
    """Running shape statistics for one sourcetype. Memory: at most MAX_KEYS key counters, a 10,000-length reservoir."""

    _RESERVOIR = 10_000
    MAX_KEYS = 500                                    # keys that are data (one per address or user) stop here

    def __init__(self):
        self.events = 0
        self.formats: Counter = Counter()
        self.keys: dict[str, list] = {}               # key -> [n, Counter(tokens)]
        self.other_keys = 0                           # occurrences of keys past MAX_KEYS (not kept)
        self.timestamps: Counter = Counter()
        self.len_min = self.len_max = None
        self.lines_min = self.lines_max = None
        self._lengths: list[int] = []
        self._rng = random.Random(0)

    def add(self, event: dict) -> list[tuple[str, str]]:
        """Account one event; returns its (key, value) pairs so callers can keep values for the leak check."""
        raw = event.get("_raw") or ""
        fmt = detect_format(raw)
        self.events += 1
        self.formats[fmt] += 1
        pairs = fields(raw, fmt)
        for k, v in pairs:
            slot = self.keys.get(k)
            if slot is None:
                if len(self.keys) >= self.MAX_KEYS:
                    self.other_keys += 1
                    continue
                slot = self.keys[k] = [0, Counter()]
            slot[0] += 1
            slot[1][token(v)] += 1
        if event.get("_time"):
            self.timestamps[token(str(event["_time"]))] += 1
        n, lines = len(raw), raw.count("\n") + 1
        self.len_min = n if self.len_min is None else min(self.len_min, n)
        self.len_max = n if self.len_max is None else max(self.len_max, n)
        self.lines_min = lines if self.lines_min is None else min(self.lines_min, lines)
        self.lines_max = lines if self.lines_max is None else max(self.lines_max, lines)
        if len(self._lengths) < self._RESERVOIR:
            self._lengths.append(n)
        else:
            j = self._rng.randrange(self.events)
            if j < self._RESERVOIR:
                self._lengths[j] = n
        return pairs

    def to_dict(self) -> dict:
        ls = sorted(self._lengths)
        pct = (lambda q: ls[min(len(ls) - 1, int(q * len(ls)))]) if ls else (lambda q: 0)
        return {
            "events": self.events,
            "formats": dict(self.formats),
            "keys": {k: {"n": n, "tokens": dict(c)} for k, (n, c) in self.keys.items()},
            "other_keys": self.other_keys,
            "length": {"min": self.len_min or 0, "p50": pct(0.5), "p95": pct(0.95), "max": self.len_max or 0},
            "timestamps": dict(self.timestamps),
            "lines": {"min": self.lines_min or 0, "max": self.lines_max or 0},
        }
