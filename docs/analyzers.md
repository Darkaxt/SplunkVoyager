# Writing an analyzer

An analyzer keeps the raw events it wants while the entity mapper pulls (raw events are not kept after a pull), and
later turns them into a report and a facts file. The authentication analysis (`voyager/analyzers/auth/`) is the
built-in one. In-house analyzers are plain Python files; nothing has to be installed or compiled, so they run where
only Python may run.

## Where it goes

Put the file in a folder of your own and enter that folder under *Settings > Analyzers* (the `analyzer_path`
setting). Every `*.py` file there that defines `ANALYZER` is loaded next to the built-in ones; keep it out of the
app's folder, so updates leave it alone. A file that fails to import, or defines no `ANALYZER`, is listed on the
investigation page as "*name*: cannot load" with its error; the other analyzers still work.

## The interface

Subclass `voyager.analyzers.base.Analyzer` and set:

| Attribute | Meaning |
| --- | --- |
| `name` | unique id: the command line, the `an_event` rows and the facts file use it |
| `title` | the button and the default report title |
| `description` | one line shown next to the button |
| `sourcetypes` | lower-case substrings: an event whose sourcetype contains one is kept |
| `patterns` | regular expressions (case-insensitive) searched in `_raw`, for events the sourcetypes don't select |
| `outputs` | the file names `analyze()` writes; the investigation page links each one that exists |
| `labels` | optional `{file: link text}` for those links |

and implement `analyze(events, out_dir, options)`. `events` yields the kept events one at a time in time order, each
`{"_time": epoch seconds or None, "sourcetype", "host", "_raw", "run"}`; read them as a stream and keep only
counters or small summaries, so a large pull does not fill memory. `options` holds `title` and `entities_dir`.
Return a short summary (a dict) for the command line.

The default pull-time hooks keep every selected event whole in the `an_event` table of the investigation's
`mapper.db` (its time, sourcetype, host and `_raw`); `events()` reads an event that several pulls kept (two
mapped values found in the same lines) once. An analyzer that needs more (other fields, its own tables, parsing
while pulling) overrides `open`, `ingest`, `begin`, `commit`, `close` and `drop`, as the authentication analysis
does. An exception in a pull-time hook is reported, and that analyzer keeps nothing of that pull; a failing `drop`
stops the removal it was part of, with nothing removed. `parses(event)` tells the Coverage page whether one of the
analyzer's parsers understands an event; the default says no.

## Which fields an analyzer sees

Splunk's extracted fields are only trusted for the main sources. While pulling, an analyzer gets an event's
extracted fields only when its sourcetype is listed under *Settings > Analyzers* (the `field_sourcetypes` setting:
exact names, any case); otherwise it sees `_raw`, `_time`, `host`, `index`, `source` and `sourcetype`. Parse
`_raw` yourself. This is what `ingest` receives; the default store keeps only the fields listed above.

## The facts file

Besides its report, an analyzer writes `<name>_facts.json` with `voyager.analyzers.facts.write_facts(out_dir,
name, entities, relations)`, which checks the shape before writing:

- `version`: 1; `analyzer`: the name;
- `entities`: `{"kind", "id", "attributes": {...}}`;
- `relations`: `{"source", "target", "kind", "count", "first", "last", "evidence"}`, where `source` and `target` are
  `kind:id` of entities, `first`/`last` are epoch seconds or null and `evidence` names the output that shows it.

## An example

This analyzer counts the web events it kept, per host (it is `tests/fixtures/analyzers/example_count.py`, which the
tests run):

```python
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
```

## Running it

The investigation page's entity mapper section shows a button per analyzer; it runs
`python -m voyager.analyzers.run <name> <investigation folder>` as a job and links the outputs when it finishes.
The same command works by hand (`-o OUT_DIR` writes elsewhere, `--title` sets the report title).
