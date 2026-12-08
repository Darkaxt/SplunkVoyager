"""
Facts from one raw event with the generic extractor (`pivot_graph.extract`).

Splunk's own fields are not trusted (P5): only `_raw` is read, plus `host`, `index` and `sourcetype` to say where a
fact came from. Generic extraction counts as unparsed for coverage: only stage 6 parsers make an event parsed.
"""
from urllib.parse import urlsplit

import pivot_graph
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


def facts_from_event(event, seeds):
    """Facts of one event: `seen-with` from each seed present in it to every other entity, plus structural ones."""
    raw = event.get("_raw") or ""
    red = pivot_graph.redact(raw)
    ents = _entities(red, event.get("host"))
    t = pivot_graph.to_epoch(event.get("_time"))
    common = dict(count=1, first=t, last=t, index=event.get("index") or "", sourcetype=event.get("sourcetype") or "",
                  parser=PARSER, parser_version=PARSER_VERSION, excerpt=red[:EXCERPT])
    facts = []
    for s in seeds:
        if s in ents:
            facts += [Fact(src=s, dst=e, rel="seen-with", **common) for e in ents if e != s]
    for src, rel, dst in _structural(ents):
        facts.append(Fact(src=src, dst=dst, rel=rel, **common))
    return facts


def summarize(events_by_sourcetype, parsed):
    """A window's summary: events per sourcetype and how many a real parser understood (generic doesn't count)."""
    total = sum(events_by_sourcetype.values())
    return {"events": total, "parsed": parsed, "unparsed": total - parsed, "sourcetypes": dict(events_by_sourcetype)}
