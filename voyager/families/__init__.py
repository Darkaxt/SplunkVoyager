"""Stage 10 (L1-L5): source families. `Sampler` runs every family's parser on a profile's events (the first
MAX_EVENTS) and `bind` chooses the source's family: the owner's binding, else the family that recognised at least
THRESHOLD of the events, else none (with every family's score)."""
from __future__ import annotations

import re

from voyager.common import spl_quote

from voyager.families.base import Family, Metrics, alternate_records, lazy_template, norm, parse_record  # noqa: F401
from voyager.families.app import App
from voyager.families.directory import Directory
from voyager.families.http import Http
from voyager.families.mail import Mail
from voyager.families.network import Network
from voyager.families.unix import Unix
from voyager.families.windows import Windows
from voyager.sources.shape import detect_format, fields

FAMILIES: tuple[Family, ...] = (Http(), Directory(), Windows(), Mail(), Network(), Unix(), App())   # V6: app is last; V5: directory before windows (1644)
THRESHOLD = 0.5
MAX_EVENTS = 10_000                      # events per profile the parsers read (C: cost at scale), stated in reports
_ORDER = {f.name: i for i, f in enumerate(FAMILIES)}   # a tie goes to the family listed first
SIGNATURE_EARLIEST = "-24h"               # V11: the window the signature search counts over
SIGNATURE_EVENTS = 100000                 # Release 10.2: the newest events of the window, so Splunk stops early
SIGNATURE_WINDOW = f"newest {SIGNATURE_EVENTS:,} events of the last 24 hours"
_BINDING = re.compile(r"^(st-[0-9a-f]{10})=([a-z]+)$")


def get(name: str):
    return next((f for f in FAMILIES if f.name == name), None)


def versions() -> dict:
    return {f.name: f.version for f in FAMILIES}


def parse_bindings(text: str) -> dict:
    """The `source_families` setting: `st-0123456789=http st-...=windows`; anything else is ignored."""
    out = {}
    for tok in (text or "").split():
        m = _BINDING.match(tok.strip())
        if m and get(m.group(2)):
            out[m.group(1)] = m.group(2)
    return out


class Sampler:
    def __init__(self):
        self.metrics = {f.name: Metrics(f) for f in FAMILIES}

    def add(self, raw: str, fmt: str, pairs, tmpl=None):
        tmpl = tmpl or lazy_template(raw, fmt)
        alternates = alternate_records(raw)
        for m in self.metrics.values():
            m.add(raw, fmt, pairs, tmpl, alternates)

    def to_dict(self) -> dict:
        return {name: m.to_dict() for name, m in self.metrics.items()}


def choose(fams: dict, bound=None) -> dict:
    scores = sorted(([n, round(d["recognised"] / d["events"], 4) if d.get("events") else 0.0]
                     for n, d in (fams or {}).items()), key=lambda s: (-s[1], _ORDER.get(s[0], len(_ORDER)), s[0]))
    if bound and get(bound):
        name, by = bound, True
    elif scores and scores[0][1] >= THRESHOLD:
        name, by = scores[0][0], False
    else:
        name, by = None, False
    return {"name": name, "bound": by, "version": get(name).version if name else None, "versions": versions(),
            "scores": scores}


def bind(profile: dict, bound=None) -> dict:
    """Sets the profile's `family` (L1) and returns the profile."""
    profile["family"] = choose(profile.get("families") or {}, bound)
    return profile


def read(event: dict, family: str | None = None):
    """L5/V8: (family, fields) of the first family parser that recognises this event (only `family` when given),
    else (None, None)."""
    raw = str(event.get("_raw") or "").strip()
    if not raw:
        return None, None
    fmt = detect_format(raw)
    pairs = fields(raw, fmt)
    alternates = alternate_records(raw)
    for f in FAMILIES if family is None else [get(family)]:
        if f is None:
            continue
        (got, _, _), ok = parse_record(f, raw, fmt, pairs, alternates)
        if ok:
            return f, got
    return None, None


def recognises(event: dict, family: str | None = None):
    """L5: the name of the family parser that recognises this event (only `family` when given), else None."""
    f = read(event, family)[0]
    return f.name if f is not None else None


def signature_spl(sourcetype) -> str:
    """V11: one stats-only search over the window: the source's events and, per family, how many its signature
    selects. Nothing but one row of counts comes back, so the search disk stays small. Release 10.2: over the
    newest SIGNATURE_EVENTS events only, so Splunk stops early on big sources (the whole day ran for hours)."""
    evals = ", ".join(f"sig_{f.name}=if(" + " OR ".join(f"match(_raw, {spl_quote(r)})" for r in f.signature)
                      + ", 1, 0)" for f in FAMILIES)
    sums = ", ".join(f"sum(sig_{f.name}) AS {f.name}" for f in FAMILIES)
    return (f"index=* sourcetype={spl_quote(sourcetype)} earliest={SIGNATURE_EARLIEST} latest=now "
            f"| head {SIGNATURE_EVENTS} | eval {evals} "
            f"| stats count AS events, {sums}")


def signature_counts(rows):
    """The signature search's row as {window, events, families: {name: matched}}; None without a row."""
    if not rows:
        return None
    r = rows[0]

    def num(v):
        try:
            return int(float(v or 0))
        except (TypeError, ValueError):
            return 0
    return {"window": SIGNATURE_WINDOW, "events": num(r.get("events")),
            "families": {f.name: num(r.get(f.name)) for f in FAMILIES}}
