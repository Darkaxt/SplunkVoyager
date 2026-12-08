"""
Release 1 entity-mapper cases on the graph page (U1).

    python voyager/graph/legacy.py --inv DIR

The case's raw pulls (entities/seeds/*/raw, entities/groups/*/raw) are read where they are and ingested into the
investigation's graph.db as one run, `legacy-<date>`, one window per pull. Nothing of the case is changed or
deleted: its files stay until the owner removes them. Release 1 values carry no kind: a value is the kind the
generic extractor reads in it, or an account when it reads none (a bare user name). A pull holds its values'
own events, so each value counts as present in them even where the extractor doesn't see it. An event pulled
by several values gives its structural facts (URL on host, e-mail in domain) once.
"""
import argparse
import hashlib
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import json  # noqa: E402

import pivot_graph  # noqa: E402
from voyager.graph import store as gstore  # noqa: E402
from voyager.graph.entities import canonical  # noqa: E402
from voyager.graph.extract import _entities, fold, summarize  # noqa: E402

PREFIX = "legacy-"


def _seeds(inv_dir):
    cdir = Path(inv_dir) / "entities"
    if not (cdir / "case.json").is_file():
        return cdir, []
    try:
        case = pivot_graph.case_load(cdir)
    except (OSError, ValueError):
        return cdir, []
    return cdir, [sd for sd in case.get("seeds", []) if isinstance(sd, dict) and sd.get("value") and sd.get("slug")]


def pulls(inv_dir):
    """[(seed, node.json path, tag)] of every raw pull of the case (cheap: globs, reads no events)."""
    cdir, seeds = _seeds(inv_dir)
    return [(sd, meta, tag) for sd in seeds for meta, tag in pivot_graph.seed_raw(cdir, sd)]


def imported(st):
    return st is not None and st.db.execute("SELECT 1 FROM runs WHERE id LIKE ? LIMIT 1", (PREFIX + "%",)).fetchone() \
        is not None


def importable(inv_dir, st):
    """The case has Release 1 pulls and they aren't in graph.db yet."""
    return not imported(st) and bool(pulls(inv_dir))


def seed_key(value):
    v = str(value).strip()
    for kind, key in sorted(_entities(v, None)):
        if key == canonical(kind, v):
            return kind, key
    return "account", canonical("account", v)


def import_entity_case(inv_dir, st, log=print):
    """Ingest every raw pull of the case as run legacy-<date>. Returns {run, sources, events, facts}."""
    todo = pulls(inv_dir)
    if not todo:
        raise ValueError("this investigation has no entity-mapper searches to import")
    if imported(st):
        raise FileExistsError("the entity-mapper searches are already in the graph")
    run = f"{PREFIX}{datetime.now():%Y%m%d-%H%M%S}"
    values = sorted({sd["value"] for sd, _, _ in todo})
    st.set_run_meta(run, {"run": run, "legacy": True, "values": values})
    # sources pulled by more than one value: only there can an event repeat (hashes kept for those alone)
    by_src = {}
    for sd, meta, _ in todo:
        by_src.setdefault(Path(meta).parent.name, set()).add(sd["value"])
    seen = {}
    events_all = facts_all = 0
    for n, (sd, meta, tag) in enumerate(todo, 1):
        m = json.loads(Path(meta).read_text(encoding="utf-8"))
        src = Path(meta).parent.name
        shared = len(by_src[src]) > 1
        span = [None, None]

        def events():
            for _, _, ev in pivot_graph.read_parts_ref(Path(meta).parent):
                if isinstance(ev.get("result"), dict):
                    ev = ev["result"]                     # the exporter's json wrapping
                if tag is not None and tag not in pivot_graph.ev_tags(ev):
                    continue                              # pulled with other values; not this one's event
                ev.setdefault("index", m.get("index") or "")
                ev.setdefault("sourcetype", m.get("sourcetype") or "")
                t = pivot_graph.to_epoch(ev.get("_time"))
                if t is not None:
                    span[0] = t if span[0] is None else min(span[0], t)
                    span[1] = t if span[1] is None else max(span[1], t)
                if shared:
                    h = hashlib.blake2b(f"{ev.get('_time')}\x00{ev.get('_raw')}".encode("utf-8", "replace"),
                                        digest_size=12).digest()
                    s = seen.setdefault(src, set())
                    ev["_voyager_seen"] = h in s
                    s.add(h)
                yield ev

        facts, per_st = fold(events(), [seed_key(sd["value"])], known=True)
        st.ingest_window(run, {"n": n, "earliest": span[0], "latest": span[1]}, "", facts, summarize(per_st, 0))
        k = sum(per_st.values())
        events_all += k
        facts_all += len(facts)
        log(f"  {sd['value']} / {m.get('index', '?')} / {m.get('sourcetype', '?')}: {k:,} events -> {len(facts):,} facts")
    res = {"run": run, "sources": len(todo), "events": events_all, "facts": facts_all}
    st.set_run_meta(run, {"run": run, "legacy": True, "values": values, **res})
    return res


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--inv", required=True, help="investigation folder")
    a = p.parse_args(argv)
    st = gstore.open_store(Path(a.inv) / "graph.db")
    try:
        r = import_entity_case(a.inv, st, log=lambda s: print(s, flush=True))
    except (ValueError, FileExistsError) as e:
        print(e, flush=True)
        return 1
    finally:
        st.close()
    print(f"Imported {r['events']:,} events from {r['sources']} pull(s): {r['facts']:,} facts (run {r['run']})", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
