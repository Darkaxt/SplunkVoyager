"""L1-L3: a source family (http, windows, network) reads an event into canonical fields, says whether it recognised
it, and its Metrics say how well it read a sample: the feedback that goes into the source's shapes issue.

A family is told from what its parser reads, not from Splunk's fields: the share of a sample's events whose core
fields the parser fills. One family can be written in very different ways (key=value with any of many key names,
JSON, XML, a request line, an IIS line, classic multi-line Windows text): the alias lists and text readers cover
the renderings, and the metrics say per field which key or text reading filled it, so a variant the parser misses
shows in the issue as unmapped keys, empty fields and templates of the events not read.
"""
from __future__ import annotations

import contextvars
import json
import re
import time
from collections import Counter

from functools import lru_cache
from urllib.parse import unquote

from voyager.families.envelope import envelope
from voyager.sources.shape import detect_format, fields as shape_fields, template, token

_NON_ALNUM = re.compile(r"[^0-9a-zA-Z]+")
_BRACKET = re.compile(r"\[([^\]]+)\]$")
SKIP = {"", "-", "--", "n/a", "null", "none"}
MAX_UNMAPPED = 500                       # distinct unmapped key names kept per family (more are counted)
MAX_MEMO = 4096                          # key names remembered per family (V9 cost)
MAX_TEMPLATES = 200                      # distinct templates of events not read (more are counted)


@lru_cache(maxsize=4096)                 # V9: key names repeat across events and families
def norm(key: str) -> str:
    """`Data[TargetUserName]` -> `targetusername`, `cs-uri-stem` -> `cs_uri_stem`, `http.request.method` ->
    `http_request_method`."""
    m = _BRACKET.search(key)
    k = m.group(1) if m else key
    return _NON_ALNUM.sub("_", k).strip("_").lower()


def clean(v) -> str:
    v = str(v).strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        v = v[1:-1].strip()
    if v.endswith("]") and "[" not in v:        # the last key=value of a bracketed context: `[... user=x]`
        v = v[:-1].rstrip()
    return v


class Family:
    name = ""
    version = 1
    fields: tuple = ()                   # canonical field names, in report order
    identity_fields: tuple = ()          # canonical fields that name an entity (user, IP, host, account)
    identity_field_event_types: dict = {}  # optional canonical field -> frozenset of event types carrying it
    aliases: dict = {}                   # canonical -> key names (normalised by norm)
    text_labels: frozenset = frozenset()  # the labels text_fields may give (code constants)
    signature: tuple = ()                # V11: regular expressions (PCRE and Python) selecting the events read
    envelope_fields: dict = {"time": "time"}   # V1: canonical -> syslog header part, filled when the payload has none
    explicit_json_paths = False                 # opt out of inferring flattened JSON field names
    analyzer_status: str = "required"           # "required" | "not_yet" (enforced by tests/test_family_analyzer_ledger.py)
    analyzer_note: str = ""                     # required when analyzer_status == "not_yet"

    def __init__(self):
        self.text_labels = frozenset(self.text_labels | {"envelope"})
        self._map = {}
        self._names = set()
        self._memo: dict = {}
        self._plans: dict = {}
        for canon, names in self.aliases.items():
            for n in names:
                self._map.setdefault(norm(n), canon)
                self._names.add(n.lower())

    def alias(self, key: str) -> bool:
        """The key is one of the parser's alias names as written (any case): public code, shown by name."""
        return key.lower() in self._names

    def reading_kind(self, label: str) -> str:
        """The kind of text reading a label belongs to (one line of "Readings")."""
        return label

    def map_key(self, key: str):
        memo = self._memo
        if key in memo:
            return memo[key]
        n = norm(key)
        canon = self._map.get(n)
        if canon is None and "." in key and "[" not in key:
            canon = self._map.get(norm(key.rsplit(".", 1)[1]))
        if len(memo) >= MAX_MEMO:                    # V9: bounded; a source with ever-new key names starts over
            memo.clear()
        memo[key] = canon
        return canon

    def _plan(self, pairs, fmt):
        """V9: ((position, canonical, key) of the mapped keys, unmapped keys) of an event's key layout. Events of one
        source repeat the same layout, so each family maps it once."""
        global _keys
        last = _keys
        if last[0] is pairs:
            keys = last[1]
        else:
            keys = tuple([k for k, _ in pairs])
            _keys = (pairs, keys)
        explicit = self.explicit_json_paths and fmt == "json"
        plan_key = (keys, explicit)
        plan = self._plans.get(plan_key)
        if plan is None:
            mapped, unmapped = [], []
            for i, k in enumerate(keys):
                canon = None if explicit and ("." in k or "[" in k) and not self.alias(k) else self.map_key(k)
                if canon is None:
                    unmapped.append(k)
                else:
                    mapped.append((i, canon, k))
            plan = (tuple(mapped), tuple(dict.fromkeys(unmapped)))     # each unmapped key once
            if len(self._plans) >= MAX_MEMO:             # bounded, as the key memo
                self._plans.clear()
            self._plans[plan_key] = plan
        return plan

    def extra_pairs(self, raw: str, fmt: str):
        """(key, value) pairs of the payload the shared key=value reader cannot see (key syntax of one family)."""
        return ()

    def text_fields(self, raw: str, fmt: str):
        """(label, canonical, value) read from the text of the event, for renderings without keys."""
        return ()

    def parse(self, raw: str, fmt: str, pairs) -> tuple[dict, dict, tuple]:
        """fields {canonical: value}, src {canonical: source key or "text: label"}, unmapped (keys, each once). An
        event in a syslog envelope (V1) is read from its payload, and the header fills `envelope_fields` the payload
        lacks."""
        raw, fmt, pairs, head = unwrap(raw, fmt, pairs)
        if extra := self.extra_pairs(raw, fmt):
            pairs = (*pairs, *extra)
        f, src = {}, {}
        mapped, unmapped = self._plan(pairs, fmt)
        for i, canon, k in mapped:
            if canon not in f:
                v = clean(pairs[i][1])
                if v.lower() not in SKIP:
                    f[canon], src[canon] = v, k
        for label, canon, v in self.text_fields(raw, fmt):
            if canon in f:
                continue
            v = clean(v)
            if v.lower() not in SKIP:
                f[canon], src[canon] = v, "text: " + label
        if head:
            for canon, part in self.envelope_fields.items():
                if canon in f or canon not in self.fields:
                    continue
                v = clean(head.get(part) or "")
                if v.lower() not in SKIP:
                    f[canon], src[canon] = v, "text: envelope"
        return f, src, unmapped

    def recognised(self, f: dict) -> bool:
        raise NotImplementedError

    def event_type(self, f: dict):
        return None

    def facts(self, f: dict) -> list:
        """L2: (kind, value, relation, kind, value) facts of one event, for the graph (wired in Stage 11)."""
        return []


@lru_cache(maxsize=16)
def _payload(payload: str):
    fmt = detect_format(payload)
    return fmt, tuple(shape_fields(payload, fmt))


_last = (None, None, None)              # V9: every family unwraps the same event in turn; keep the last answer


def unwrap(raw: str, fmt: str, pairs):
    """V1: (raw, fmt, pairs, header) of the event's payload when it has a syslog envelope, else as given."""
    global _last
    last = _last
    if last[0] is raw and last[1] is pairs:
        return last[2]
    payload, head = envelope(raw)
    if head is None:
        out = (raw, fmt, pairs, None)
    else:
        pfmt, ppairs = _payload(payload)
        out = (payload, pfmt, ppairs, head)
    _last = (raw, pairs, out)
    return out


_QUOTED_RECORD = re.compile(r"[A-Za-z0-9._~-]*(?:%[0-9A-Fa-f]{2}[A-Za-z0-9._~-]*)+")


# 4i (#41): None, a family decodes a record itself as before; a list, the shared reader's plain pass runs: no
# family decodes, and one that would have notes it there (the reader then knows the reading came from a decoded form)
_PLAIN_PASS = contextvars.ContextVar("families_plain_pass", default=None)


def plain_pass(noted):
    """Run family parsers with their own decoding off; `noted` gets an entry each time one would have decoded."""
    return _PLAIN_PASS.set(noted)


def end_plain_pass(token):
    _PLAIN_PASS.reset(token)


def may_decode(raw: str) -> bool:
    """Whether the shared decoder could give the record an alternate view (its one cheap gate): a record that fails
    it is read only as it is written."""
    return "%" in raw or raw.lstrip()[:1] in ("&", "b", "B", "d", "D")


def decoded_records(raw: str):
    """Alternate views of a whole record, never decoded fragments of its fields."""
    if not may_decode(raw):
        return
    noted = _PLAIN_PASS.get()
    if noted is not None:
        noted.append(True)
        return
    yield from shared_views(raw)


def shared_views(raw: str):
    """decoded_records, whatever pass runs: the shared reader's own alternate views."""
    if not may_decode(raw):
        return
    from voyager.analyzers.anomalies import encoded

    if len(raw) <= encoded.MAX_TEXT:
        yield from _decoded_records(raw)
    else:
        from .stream_record import record
        view, _ = record(raw)
        if view:
            yield view


@lru_cache(maxsize=1)  # Share actual decoding with legacy family-specific direct readers.
def _decoded_records(raw):
    start = raw.lstrip()[:1]
    from voyager.analyzers.anomalies import encoded

    # quote(..., safe='') leaves unreserved characters literal, but no raw delimiters. A URL view exists only when the
    # whole decode is valid: every escape two hex digits (the pattern) and the bytes they spell UTF-8 (#61).
    if "%" in raw and _QUOTED_RECORD.fullmatch(text := raw.strip()):
        try:
            unquote(text, errors="strict")
        except UnicodeDecodeError:
            return ()
        if start != "%":
            return (unquote(text),)
    elif start == "%":
        return ()
    views = encoded.views(raw, records_only=True)
    next(views)
    return tuple(views)


def alternate_records(raw):
    """Prepare distinct alternate views once for all families of this event."""
    return tuple((view, *_payload(view)) for view in shared_views(raw))


def parse_record(fam, raw, fmt, pairs, alternates):
    """Prefer the original reading. An alternate can replace it, never add a second hit."""
    original = fam.parse(raw, fmt, pairs)
    if fam.recognised(original[0]):
        return original, True
    for view, view_fmt, view_pairs in alternates:
        parsed = fam.parse(view, view_fmt, view_pairs)
        if fam.recognised(parsed[0]):
            return parsed, True
    return original, False


def reading(src: dict, fam=None) -> str:
    """How an event was read: `keys`, or the kinds of text reading that filled fields (`keys + text: request
    line`), as the family names them."""
    kind = fam.reading_kind if fam is not None else (lambda label: label)
    texts = sorted({"text: " + kind(s[6:]) for s in src.values() if s.startswith("text: ")})
    keys = any(not s.startswith("text: ") for s in src.values())
    return " + ".join((["keys"] if keys else []) + texts) or "nothing"


cached_token = lru_cache(maxsize=4096)(token)
_keys = (None, ())                      # V9: the key layout of the last event, shared by every family  # V9: the same value is shaped once for every family


TIME_EVERY = 16                         # V9: the parse time is an estimate; two clock reads per event cost more


class Metrics:
    """One family's reading of one sample: counts, value shapes and key names only (no values)."""

    def __init__(self, family: Family):
        self.fam = family
        self.events = self.recognised = self.partly = 0
        self.cells: dict = {}                # V9: (canonical, value shape, source) -> events; fill, shapes, src in to_dict
        self._readings: dict = {}            # sources of the fields -> the reading they make
        self.readings: Counter = Counter()
        self.unmapped: Counter = Counter()
        self.other_unmapped = 0
        self.types: Counter = Counter()
        self.templates: Counter = Counter()
        self.other_templates = 0
        self.seconds = 0.0                   # V9: parse time of every TIME_EVERY-th event, scaled in to_dict
        self.timed = 0

    def add(self, raw: str, fmt: str, pairs, tmpl, alternates=()):
        t = time.perf_counter() if not self.events % TIME_EVERY else None
        try:
            if alternates:
                (f, src, unmapped), ok = parse_record(self.fam, raw, fmt, pairs, alternates)
            else:
                f, src, unmapped = self.fam.parse(raw, fmt, pairs)
                ok = self.fam.recognised(f)
        except Exception:                        # one family's error never loses the profile: the event is not read
            f, src, unmapped, ok = {}, {}, (), False
        self.events += 1
        if ok:
            self.recognised += 1
            sk = tuple(src.values())
            r = self._readings.get(sk)
            if r is None:
                if len(self._readings) >= MAX_MEMO:
                    self._readings.clear()
                r = self._readings[sk] = reading(src, self.fam)
            self.readings[r if envelope(raw)[1] is None else "envelope + " + r] += 1
            et = self.fam.event_type(f)
            if et is not None:
                self.types[et] += 1
            for k in unmapped:
                if k in self.unmapped or len(self.unmapped) < MAX_UNMAPPED:
                    self.unmapped[k] += 1
                else:
                    self.other_unmapped += 1
        else:
            if len(f) > ("time" in f):               # a timestamp alone says nothing about the family
                self.partly += 1
            t_ = tmpl()
            if t_ is not None:
                if t_ in self.templates or len(self.templates) < MAX_TEMPLATES:
                    self.templates[t_] += 1
                else:
                    self.other_templates += 1
        cells = self.cells
        for canon, v in f.items():
            c = (canon, cached_token(v if isinstance(v, str) else str(v)), src[canon])
            cells[c] = cells.get(c, 0) + 1
        if t is not None:
            self.seconds += time.perf_counter() - t
            self.timed += 1
        return ok

    def to_dict(self) -> dict:
        fill, shapes, srcs = Counter(), {}, {}
        for (canon, shape, s), n in self.cells.items():
            fill[canon] += n
            shapes.setdefault(canon, Counter())[shape] += n
            srcs.setdefault(canon, Counter())[s] += n
        return {"version": self.fam.version, "events": self.events, "recognised": self.recognised,
                "partly": self.partly, "fill": dict(fill),
                "shapes": {k: dict(v) for k, v in shapes.items()},
                "src": {k: dict(v) for k, v in srcs.items()}, "readings": dict(self.readings),
                "unmapped": dict(self.unmapped), "other_unmapped": self.other_unmapped,
                "types": dict(self.types),
                "templates": [[json.loads(t), n] for t, n in
                              sorted(self.templates.items(), key=lambda kv: (-kv[1], kv[0]))],
                "other_templates": self.other_templates, "seconds": round(self.seconds * self.events / max(self.timed, 1), 6)}


def lazy_template(s: str, fmt: str):
    """The event's template as json, computed once and only if a family did not read the event
    (or when profiling top-level lines and unwrapped container log payloads)."""
    memo = []

    def get():
        if not memo:
            t, f = s, fmt
            unwrapped = False
            if fmt == "json":                        # a container record: the template of the event it carries
                payload, head = envelope(s)
                if head is not None:
                    t, f, unwrapped = payload, detect_format(payload), True
            ok = f in ("kv", "syslog", "text") or (unwrapped and f == "json")
            memo.append(json.dumps(template(t, f)) if ok else None)
        return memo[0]
    return get
