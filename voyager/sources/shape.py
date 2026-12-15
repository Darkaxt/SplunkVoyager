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
from functools import lru_cache
from pathlib import Path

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
_KV_START = re.compile(r'(\w[\w.\-]*)=')
_KV_BOUNDARY = re.compile(r'(?:\s+\w[\w.\-]*=|\s*[,;\]]|\s*(?:\r?\n|$))')
_SYSLOG = re.compile(r"(<\d{1,3}>)?(?:\d+ )?([A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)"
                     r"\s+(\S+)\s+([^:\s]+?)(\[\d+\])?:\s?(.*)", re.S)


def _kv_spans(s: str) -> list[tuple[int, int, str, str]]:
    """Linear-time key=value scanner supporting double-quoted, single-quoted
    (including embedded quotes such as flattened Windows CommandLine='...'),
    and bare values."""
    spans: list[tuple[int, int, str, str]] = []
    n = len(s)
    pos = 0
    while pos < n:
        m = _KV_START.search(s, pos)
        if not m:
            break
        k = m.group(1)
        v_start = m.end()
        if v_start < n and s[v_start] == '"':
            end_q = s.find('"', v_start + 1)
            if end_q != -1:
                spans.append((m.start(), end_q + 1, k, s[v_start + 1:end_q]))
                pos = end_q + 1
                continue
        elif v_start < n and s[v_start] == "'":
            line_end = s.find("\n", v_start + 1)
            limit = n if line_end == -1 else line_end
            first_q = s.find("'", v_start + 1, limit)
            if first_q != -1:
                chosen = -1
                q = first_q
                while q != -1:
                    if q + 1 < limit and s[q + 1] == "'":
                        q = s.find("'", q + 2, limit)
                        continue
                    if _KV_BOUNDARY.match(s, q + 1):
                        chosen = q
                        break
                    q = s.find("'", q + 1, limit)
                if chosen == -1:
                    chosen = first_q
                spans.append((m.start(), chosen + 1, k, s[v_start + 1:chosen]))
                pos = chosen + 1
                continue
        v_end = v_start
        while v_end < n and not s[v_end].isspace():
            v_end += 1
        spans.append((m.start(), v_end, k, s[v_start:v_end]))
        pos = v_end
    return spans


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
    if (s[:1] == "<" or s[:1].isalpha() or (len(s) > 4 and s[4] == "-")) and _SYSLOG.match(s):
        return "syslog"
    if "=" in s and len(_KV.findall(s)) >= 2:
        return "kv"
    if s.count(",") >= 3 and s.count(",") >= s.count(" ") and s.count(",") >= s.count("|"):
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
        if "='" in s:
            out = [(k, v) for _, _, k, v in _kv_spans(s)]
        else:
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


@lru_cache(maxsize=1)
def keywords() -> frozenset:
    """Generic field-name words (keywords.txt): the vocabulary a key or a kept sample word may be made of."""
    words = set()
    for line in (Path(__file__).with_name("keywords.txt")).read_text(encoding="utf-8").splitlines():
        if not line.startswith("#"):
            words.update(w.lower() for w in line.split())
    return frozenset(words)


# English function words: kept in samples and templates (K3), never data on their own.
STOPWORDS = frozenset("a an the of for from to by on in at with as is was were be been not no and or but if then "
                      "than via into over per".split())

_KEY_RE = re.compile(r"[A-Za-z_@][A-Za-z0-9_.\-@\[\]]*")
_CAMEL1 = re.compile(r"([a-z0-9])([A-Z])")
_CAMEL2 = re.compile(r"([A-Z]+)([A-Z][a-z])")


def segments(key: str) -> list[str]:
    s = _CAMEL2.sub(r"\1 \2", _CAMEL1.sub(r"\1 \2", key))
    return [p.lower() for p in re.split(r"[\s_.\-\[\]@]+|(?<=[A-Za-z])(?=\d)|(?<=\d)(?=[A-Za-z])", s) if p]


@lru_cache(maxsize=1)
def _vocab() -> frozenset:
    return keywords() | STOPWORDS


@lru_cache(maxsize=4096)
def generic_word(w: str) -> bool:
    """Made only of generic vocabulary (key words and function words), in the key charset, without digits (a
    word with digits is often a host name: web01)."""
    if not (1 <= len(w) <= 40) or not _KEY_RE.fullmatch(w) or any(c.isdigit() for c in w):
        return False
    vocab = _vocab()
    segs = segments(w)
    return bool(segs) and all(s in vocab or s.isdigit() for s in segs)


# K3: a raw event as pieces [kind, text]. "p" punctuation or whitespace, "w" a generic word (kept), "k" a key, "t" a
# shape token. Values and other words never become pieces as themselves: only generic words, keys and tokens do.
_PIECE = re.compile(r'(?P<kv>(?P<k>[A-Za-z_@][\w.\-@]*)=(?P<v>"[^"]*"|\'(?:\'\'|[^\'])*\'|[^\s,;|&"]*))'
                    r'|(?P<qk>"(?:[^"\\]|\\.)*")(?=\s*:)'
                    r'|(?P<q>"(?:[^"\\]|\\.)*")'
                    r'|(?P<sp>\s+)'
                    r'|(?P<run>[^\s\[\](){}<>"\',;=|&]+)'
                    r'|(?P<p>.)', re.S)


def _word(x: str) -> list:
    return [["w", x]] if generic_word(x) else [["t", token(x)]]


def _key(x: str) -> list:
    return [["k", x]] if 1 <= len(x) <= 200 and _KEY_RE.fullmatch(x) else [["t", token(x)]]


def _quoted(q: str, inner) -> list:
    quote = q[0]
    body = q[1:-1]
    return [["p", quote], *(inner(body) if body else []), ["p", quote]]


KEEP_OPEN, KEEP_CLOSE = "\ue000", "\ue001"     # around the index of a `keep` placeholder in the raw text
_KEPT = re.compile(KEEP_OPEN + r"(\d+)" + KEEP_CLOSE)


def _kept_word(x: str, keep: list) -> list:
    """F1: a word holding placeholders: each written as itself, the text around it pieced as usual."""
    if KEEP_OPEN not in x:
        return _word(x)
    out: list = []
    for i, part in enumerate(_KEPT.split(x)):
        if i % 2:
            out.append(["p", keep[int(part)]] if int(part) < len(keep) else ["t", token(part)])
        elif part:
            out += pieces(part)
    return out


def pieces(raw: str, xml: bool = False, keep: list | None = None) -> list:
    """The event as [kind, text] pieces, values masked. `keep`: placeholders written in the raw text as
    KEEP_OPEN index KEEP_CLOSE, shown as themselves where they stand (quoted or not)."""
    _word_ = (lambda x: _kept_word(x, keep)) if keep else _word
    out: list = []
    for m in _PIECE.finditer(raw.replace("\r\n", "\n")):
        if m.group("kv"):
            v = m.group("v")
            out += [["k", m.group("k")], ["p", "="]]
            if v and v[0] in ('"', "'") and v[-1] == v[0] and len(v) > 1:
                out += _quoted(v, _word_)
            else:
                out += _word_(v) if v else []
        elif m.group("qk"):
            out += _quoted(m.group("qk"), _key)
        elif m.group("q"):
            out += _quoted(m.group("q"), _word_)
        elif m.group("sp"):
            out.append(["p", m.group("sp")])
        elif m.group("run"):
            run = m.group("run")
            tag = xml and bool(out) and out[-1] == ["p", "<"]   # an XML element name is a key
            core = run.rstrip(".:")
            lead = "/" if core.startswith("/") and "/" not in core[1:] and len(core) > 1 else ""
            core = core[len(lead):]
            if lead:
                out.append(["p", lead])
            if core:
                out += _key(core) if tag else _word_(core)
            if run[len(lead) + len(core):]:
                out.append(["p", run[len(lead) + len(core):]])
        else:
            out.append(["p", m.group("p")])
    return out


_LENGTHS = re.compile(r"<(int|hex|words):\d+>|<(text):[^>]+>")
_WORDS = {"<word>", "<Word>", "<WORD>", "<words>"}


def _joinable(out: list) -> bool:
    """`out` ends with a masked word run, one space after it, and the run is not a key=value value."""
    return (len(out) >= 2 and out[-1] == ["p", " "] and out[-2][0] == "t"
            and (out[-2][1] in _WORDS or out[-2][1].startswith("<words:"))
            and (len(out) < 3 or out[-3] != ["p", "="]))


def collapse(ps: list) -> list:
    """K3: runs of masked words in a sample as one `<words:N>` (a value after `=` stays apart)."""
    out: list = []
    for kind, x in ps:
        if kind == "t" and x in _WORDS:
            if _joinable(out):
                out.pop()
                n = int(out[-1][1][7:-1]) if out[-1][1].startswith("<words:") else 1
                out[-1] = ["t", f"<words:{n + 1}>"]
                continue
        out.append([kind, x])
    return out


def normalize(ps: list) -> list:
    """K4: a template's pieces: lengths dropped, whitespace one space, runs of masked words one `<words>`."""
    out: list = []
    for kind, x in ps:
        if kind == "p" and x.isspace():
            x = " "
        elif kind == "t":
            x = _LENGTHS.sub(lambda m: f"<{m.group(1) or m.group(2)}>", x)
            if x in _WORDS:
                x = "<words>"
                if _joinable(out):
                    out.pop()
                    continue
        out.append([kind, x])
    return out


def template(s: str, fmt: str) -> list:
    """The first line of a key=value, syslog or free-text event as normalized pieces."""
    head: list = []
    if fmt == "syslog":
        m = _SYSLOG.match(s)
        if m:
            s, head = m.group(6), [["t", "<syslog header>"], ["p", " "]]
    return normalize(head + pieces(s.split("\n", 1)[0].strip()))


PARSE_STATES = ("whole", "with text outside key=value", "template only", "not parsed")


def _parse_state(s: str, fmt: str) -> str:
    """K5: whether the raw parser read the event whole (xml is decided where it is parsed)."""
    if fmt in ("json", "csv"):
        return "whole"
    if fmt == "syslog":
        m = _SYSLOG.match(s)
        s = m.group(6) if m else ""
        if not _KV.search(s):
            return "template only"
    elif fmt != "kv":
        return "template only"
    if "='" in s:
        spans = _kv_spans(s)
        chunks, last = [], 0
        for a, b, _, _ in spans:
            chunks.append(s[last:a])
            last = b
        chunks.append(s[last:])
        rem = "".join(chunks)
    else:
        rem = _KV.sub("", s)
    return "whole" if not any(c.isalnum() for c in rem) else "with text outside key=value"


class Profile:
    """Running shape statistics for one sourcetype. Memory: at most MAX_KEYS key counters, a 10,000-length
    reservoir, SAMPLES masked events and MAX_TEMPLATES line templates."""

    _RESERVOIR = 10_000
    MAX_KEYS = 500                                    # keys that are data (one per address or user) stop here
    SAMPLES = 5
    MAX_TEMPLATES = 500
    VERSION = 4                                       # K7 (2), V11 (3), container inner templates (4): earlier profiles are made again

    def __init__(self):
        self.samples: list = []
        self.templates: Counter = Counter()           # json of a template's pieces -> events
        self.other_templates = 0                      # events whose template came past MAX_TEMPLATES distinct ones
        self.parse: Counter = Counter()               # "format:state" -> events
        self.events = 0
        self.formats: Counter = Counter()
        self.keys: dict[str, list] = {}               # key -> [n, Counter(tokens), events with the key]
        self.other_keys = 0                           # occurrences of keys past MAX_KEYS (not kept)
        self.timestamps: Counter = Counter()
        self.len_min = self.len_max = None
        self.lines_min = self.lines_max = None
        self._lengths: list[int] = []
        self._rng = random.Random(0)
        self._sampler = None                          # L1-L3: the family parsers, over the first MAX_EVENTS

    def add(self, event: dict) -> list[tuple[str, str]]:
        """Account one event; returns its (key, value) pairs so callers can keep values for the leak check."""
        raw = event.get("_raw") or ""
        fmt = detect_format(raw)
        self.events += 1
        self.formats[fmt] += 1
        s = raw.strip()
        if fmt == "xml":                              # parsed once: the pairs and whether it parsed
            pairs: list = []
            try:
                _xml(ET.fromstring(s), "", pairs)
                state = "whole"
            except ET.ParseError:
                state = "not parsed"
        else:
            pairs, state = fields(raw, fmt), _parse_state(s, fmt)
        self.parse[f"{fmt}:{state}"] += 1
        from voyager import families
        tmpl = families.lazy_template(s, fmt)         # V9: one template per event, for the profile and the families
        if self.events <= families.MAX_EVENTS:
            if self._sampler is None:
                self._sampler = families.Sampler()
            self._sampler.add(s, fmt, pairs, tmpl)
        if len(self.samples) < self.SAMPLES:
            self.samples.append(pieces(s, fmt == "xml"))
        if fmt in ("kv", "syslog", "text") or (fmt == "json" and '"log"' in s):
            t = tmpl()
            if t is not None:
                if t in self.templates or len(self.templates) < self.MAX_TEMPLATES:
                    self.templates[t] += 1
                else:
                    self.other_templates += 1
        leak_pairs = pairs
        if fmt == "json" and '"log"' in s:
            from voyager.families.envelope import envelope
            payload, head = envelope(s)
            if head is not None and payload:
                inner_pairs = fields(payload, detect_format(payload))
                if inner_pairs:
                    leak_pairs = list(pairs) + list(inner_pairs)
        seen = set()
        for k, v in pairs:
            slot = self.keys.get(k)
            if slot is None:
                if len(self.keys) >= self.MAX_KEYS:
                    self.other_keys += 1
                    continue
                slot = self.keys[k] = [0, Counter(), 0]
            slot[0] += 1
            slot[1][token(v)] += 1
            if k not in seen:
                seen.add(k)
                slot[2] += 1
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
        return leak_pairs

    def to_dict(self) -> dict:
        ls = sorted(self._lengths)
        pct = (lambda q: ls[min(len(ls) - 1, int(q * len(ls)))]) if ls else (lambda q: 0)
        return {
            "v": self.VERSION,
            "parse": dict(self.parse),
            "samples": self.samples,
            "templates": [[json.loads(t), n] for t, n in sorted(self.templates.items(), key=lambda kv: (-kv[1], kv[0]))],
            "other_templates": self.other_templates,
            "events": self.events,
            "formats": dict(self.formats),
            "keys": {k: {"n": n, "tokens": dict(c), "events": e} for k, (n, c, e) in self.keys.items()},
            "other_keys": self.other_keys,
            "length": {"min": self.len_min or 0, "p50": pct(0.5), "p95": pct(0.95), "max": self.len_max or 0},
            "timestamps": dict(self.timestamps),
            "lines": {"min": self.lines_min or 0, "max": self.lines_max or 0},
            "families": self._sampler.to_dict() if self._sampler else {},
        }
