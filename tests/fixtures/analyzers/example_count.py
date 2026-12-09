"""Example analyzer: counts the web events it kept, per host."""
import html
from collections import Counter
from pathlib import Path

from voyager.analyzers.base import Analyzer
from voyager.analyzers.facts import write_facts


class ExampleCount(Analyzer):
    name = "example_count"
    title = "Example: events per host"
    description = "Counts the kept web events per host"
    sourcetypes = ("acme:web",)                   # lower-case parts of the sourcetypes it keeps
    patterns = ()                                 # or regexes over _raw, for events of other sourcetypes
    outputs = ("example_count.html", "example_count_facts.json")

    def analyze(self, events, out_dir, options):
        pairs, first, last = Counter(), {}, {}
        for e in events:                          # one at a time, in time order: never all in memory
            k, t = (e["host"] or "(no host)", e["sourcetype"]), e["_time"]
            pairs[k] += 1
            if t is not None:
                first[k] = min(first.get(k, t), t)
                last[k] = max(last.get(k, t), t)
        hosts = Counter()
        for (h, _), n in pairs.items():
            hosts[h] += n
        rows = "".join(f"<tr><td>{html.escape(h)}</td><td>{n}</td></tr>" for h, n in hosts.most_common())
        title = html.escape(options.get("title") or self.title)
        Path(out_dir, "example_count.html").write_text(
            f"<!doctype html><meta charset=utf-8><title>{title}</title><h1>{title}</h1>"
            f"<table><tr><th>Host</th><th>Events</th></tr>{rows}</table>", encoding="utf-8")
        entities = [{"kind": "host", "id": h, "attributes": {"events": n}} for h, n in hosts.items()]
        entities += [{"kind": "sourcetype", "id": st, "attributes": {}} for st in sorted({st for _, st in pairs})]
        relations = [{"source": f"host:{h}", "target": f"sourcetype:{st}", "kind": "logs to", "count": n,
                      "first": first.get((h, st)), "last": last.get((h, st)), "evidence": "example_count.html"}
                     for (h, st), n in pairs.items()]
        write_facts(out_dir, self.name, entities, relations)
        return {"hosts": len(hosts), "events": sum(hosts.values())}


ANALYZER = ExampleCount()
