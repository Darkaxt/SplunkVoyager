"""
Facts from one raw event with the generic extractor (`pivot_graph.extract`).

Splunk's own fields are not trusted (P5): only `_raw` is read, plus `host`, `index` and `sourcetype` to say where a
fact came from. Generic extraction counts as unparsed for coverage: only stage 6 parsers make an event parsed.
"""
import json
from collections import Counter
from urllib.parse import urlsplit

from voyager import pivot_graph
from voyager.graph.entities import canonical
from voyager.graph.store import Fact

PARSER, PARSER_VERSION = "generic", "1"
EXCERPT = 240


def _entities(raw, host):
    out = set()
    for kind, value in pivot_graph.extract(raw, host):
        key = canonical(kind, value)
        if key is not None:
            out.add((kind, key))
    return out


def _structural(ents):
    """Relations the values themselves prove: a URL is on its host, an e-mail address is in its domain."""
    for kind, key in ents:
        if kind == "url":
            h = urlsplit(key).hostname
            if not h:
                continue
            for k in ("ip", "domain", "host"):
                ck = canonical(k, h)
                if ck is not None and (k != "domain" or "." in h) and (k != "host" or "." not in h):
                    yield (kind, key), "on-host", (k, ck)
                    break
        elif kind == "email":
            d = canonical("domain", key.rsplit("@", 1)[1])
            if d:
                yield (kind, key), "in-domain", ("domain", d)


def facts_from_event(event, seeds, known=False):
    """Facts of one event: `seen-with` from each seed present in it to every other entity, plus structural ones.
    known: the search matched the seeds in this event (a pull of their own), so they count as present even where
    the generic extractor doesn't recognise them (a bare account name).
    An event read before from another pull (Release 1 import) carries `_voyager_seen` (its structural facts are in)
    and `_voyager_prior`, the seeds that pull was for: their own pairs are in, and so is a pair with a seed here
    that the extractor reads in the event (the earlier pull saw it too)."""
    raw = event.get("_raw") or ""
    if not isinstance(raw, str):
        raw = json.dumps(raw)
    red = pivot_graph.redact(raw)
    found = _entities(red, event.get("host"))
    ents = found | set(seeds) if known else found
    prior = event.get("_voyager_prior") or ()
    t = pivot_graph.to_epoch(event.get("_time"))
    common = dict(count=1, first=t, last=t, index=event.get("index") or "", sourcetype=event.get("sourcetype") or "",
                  parser=PARSER, parser_version=PARSER_VERSION, excerpt=red[:EXCERPT])
    facts, pairs = [], set()
    for s in seeds:
        if s in ents and s not in prior:
            for e in ents:
                p = frozenset((s, e))
                if e != s and p not in pairs and not (e in prior and s in found):   # each pair once
                    pairs.add(p)
                    facts.append(Fact(src=s, dst=e, rel="seen-with", **common))
    for src, rel, dst in (() if event.get("_voyager_seen") else _structural(ents)):   # once per event
        facts.append(Fact(src=src, dst=dst, rel=rel, **common))
    return facts


def fold(events, seeds, default_t=None, known=False):
    """Facts of many events folded to one per relation and source (memory: one row per relation, never per event),
    and the event count per sourcetype. Each keeps its count, first/last time and the newest event's excerpt.
    seeds: a list, or a function of the event giving its seeds (a pull shared by several values)."""
    agg, per_st = {}, Counter()
    fold_into(agg, per_st, events, seeds, default_t, known)
    return folded(agg), per_st


def fold_into(agg, per_st, events, seeds, default_t=None, known=False):
    """fold(), adding to `agg` and `per_st`: a window's pages are folded as they arrive."""
    for ev in events:
        per_st[str(ev.get("sourcetype") or "")] += 1
        for f in facts_from_event(ev, seeds(ev) if callable(seeds) else seeds, known):
            t = f.first if f.first is not None else default_t
            k = (f.src, f.dst, f.rel, f.index, f.sourcetype, f.parser, f.parser_version)
            r = agg.get(k)
            if r is None:
                agg[k] = [1, t, t, f.excerpt]
            else:
                r[0] += 1
                if t is not None and (r[1] is None or t < r[1]):
                    r[1] = t
                if t is not None and (r[2] is None or t > r[2]):
                    r[2], r[3] = t, f.excerpt


def folded(agg):
    """The facts of a fold_into() aggregate."""
    return [Fact(src=s, dst=d, rel=rel, count=c, first=a, last=b, index=i, sourcetype=st, parser=p,
                  parser_version=pv, excerpt=x)
            for (s, d, rel, i, st, p, pv), (c, a, b, x) in agg.items()]


def summarize(events_by_sourcetype, parsed, parsed_by_sourcetype=None):
    """A window's summary: events per sourcetype and how many a real parser understood (generic doesn't count),
    with the parsed events per sourcetype when known (the coverage page ranks unparsed sourcetypes by them)."""
    total = sum(events_by_sourcetype.values())
    s = {"events": total, "parsed": parsed, "unparsed": total - parsed, "sourcetypes": dict(events_by_sourcetype)}
    if parsed_by_sourcetype:
        s["parsed_sourcetypes"] = dict(parsed_by_sourcetype)
    return s
