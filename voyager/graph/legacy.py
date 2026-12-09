"""
Release 1 entity-mapper cases on the graph page (U1).

    python voyager/graph/legacy.py --inv DIR

The case's raw pulls (entities/seeds/*/raw/*, entities/groups/*/raw/*) are read where they are and ingested into
the investigation's graph.db as one run, `legacy-<date>`, one window per pull folder. Nothing of the case is changed
or deleted: its files stay until the owner removes them. Release 1 values carry no kind: a value is the kind the
generic extractor reads in it, or an account when it reads none (a bare user name). A pull holds its values' own
events, so each value counts as present in them even where the extractor doesn't see it.

Each folder is read once: a pull shared by values searched together gives each event to the values it is tagged
with. Values searched alone can pull the same event into folders of the same source; those events are recognised
by a hash kept in a SQLite TEMP table (on disk past a few MB, never a Python set), so their structural facts and
seed pairs count once. The run is complete only when its meta says so: an interrupted import stays importable and
the next one continues the same run, skipping the folders graph.db already has.
"""
import argparse
import hashlib
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(ROOT))   # U1: a Release 4 jobrun starts this by path; remove after Release 4.1

import json  # noqa: E402

from voyager import exportfiles  # noqa: E402
from voyager import pivot_graph  # noqa: E402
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
    """[(seed, node.json path, tag)] of every raw pull of the case that kept its events in part files (cheap: globs,
    reads no events). A Stage 4.3 pull keeps no events (only what the graph needs, in mapper.db): nothing to import."""
    cdir, seeds = _seeds(inv_dir)
    return [(sd, meta, tag) for sd in seeds for meta, tag in pivot_graph.seed_raw(cdir, sd)
            if exportfiles.parts(Path(meta).parent, "jsonl")]


def folders(inv_dir):
    """[(node.json path, {tag: seed key})] in a fixed order (case.json's seeds, sorted globs); tag None: every
    event of the folder is that one seed's."""
    out = {}
    for sd, meta, tag in pulls(inv_dir):
        out.setdefault(meta, {})[tag] = seed_key(sd["value"])
    return list(out.items())


def _runs(st):
    if st is None:
        return []
    out = []
    for r in st.db.execute("SELECT id, meta FROM runs WHERE id LIKE ? ORDER BY created", (PREFIX + "%",)):
        try:
            out.append((r[0], json.loads(r[1] or "{}")))
        except ValueError:
            out.append((r[0], {}))
    return out


def imported(st):
    return any(m.get("complete") for _, m in _runs(st))


def importable(inv_dir, st):
    """The case has Release 1 pulls and they aren't all in graph.db yet."""
    return not imported(st) and bool(pulls(inv_dir))


def seed_key(value):
    v = str(value).strip()
    for kind, key in sorted(_entities(v, None)):
        if key == canonical(kind, v):
            return kind, key
    return "account", canonical("account", v)


def _seen(db, src, ev, keys):
    """Mark an event of a same-named source pulled by several values: the seeds that had it before (None: new)."""
    h = hashlib.blake2b(f"{ev.get('_time')}\x00{ev.get('_raw')}".encode("utf-8", "replace"), digest_size=12).digest()
    row = db.execute("SELECT seeds FROM temp.legacy_seen WHERE src=? AND h=?", (src, h)).fetchone()
    if row is None:
        db.execute("INSERT INTO temp.legacy_seen VALUES (?, ?, ?)", (src, h, json.dumps(sorted(keys))))
        return None
    prior = {tuple(k) for k in json.loads(row[0])}
    db.execute("UPDATE temp.legacy_seen SET seeds=? WHERE src=? AND h=?",
               (json.dumps(sorted(prior | {tuple(k) for k in keys})), src, h))
    return prior


def import_entity_case(inv_dir, st, log=print):
    """Ingest every raw pull of the case as run legacy-<date>. Returns {run, sources, events, facts}."""
    todo = folders(inv_dir)
    if not todo:
        raise ValueError("this investigation has no entity-mapper searches to import")
    if imported(st):
        raise FileExistsError("the entity-mapper searches are already in the graph")
    open_runs = _runs(st)
    run = open_runs[0][0] if open_runs else f"{PREFIX}{datetime.now():%Y%m%d-%H%M%S}"
    values = sorted({sd["value"] for sd, _, _ in pulls(inv_dir)})
    st.set_run_meta(run, {"run": run, "legacy": True, "values": values})
    names = {}
    for meta, _ in todo:
        names[Path(meta).parent.name] = names.get(Path(meta).parent.name, 0) + 1
    db = st.db
    db.execute("CREATE TEMP TABLE IF NOT EXISTS legacy_seen (src TEXT NOT NULL, h BLOB NOT NULL, seeds TEXT NOT NULL, "
               "PRIMARY KEY (src, h)) WITHOUT ROWID")
    db.execute("DELETE FROM temp.legacy_seen")

    for n, (meta, tags) in enumerate(todo, 1):
        m = json.loads(Path(meta).read_text(encoding="utf-8"))
        folder = Path(meta).parent
        src, shared = folder.name, names[folder.name] > 1
        done = st.window_done(run, n)
        if done and not shared:
            continue                                      # in graph.db from the interrupted import
        span = [None, None]

        def events():
            for _, _, ev in pivot_graph.read_parts_ref(folder):
                if isinstance(ev.get("result"), dict):
                    ev = ev["result"]                     # the exporter's json wrapping
                keys = [tags[None]] if None in tags else [tags[t] for t in pivot_graph.ev_tags(ev) if t in tags]
                if not keys:
                    continue                              # pulled for values of another group
                ev["_voyager_seeds"] = keys
                ev.setdefault("index", m.get("index") or "")
                ev.setdefault("sourcetype", m.get("sourcetype") or "")
                t = pivot_graph.to_epoch(ev.get("_time"))
                if t is not None:
                    span[0] = t if span[0] is None else min(span[0], t)
                    span[1] = t if span[1] is None else max(span[1], t)
                if shared:
                    prior = _seen(db, src, ev, keys)
                    if prior is not None:
                        ev["_voyager_seen"], ev["_voyager_prior"] = True, prior
                yield ev

        if shared:
            db.execute("BEGIN")                           # the hash inserts in one transaction
        try:
            if done:
                for _ in events():                        # already ingested: only its hashes are needed again
                    pass
                continue
            facts, per_st = fold(events(), lambda ev: ev["_voyager_seeds"], known=True)
        finally:
            if shared:
                db.execute("COMMIT")
        st.ingest_window(run, {"n": n, "earliest": span[0], "latest": span[1]}, "", facts, summarize(per_st, 0))
        k = sum(per_st.values())
        log(f"  {', '.join(sorted(str(v[1]) for v in tags.values()))} / {m.get('index', '?')} / "
            f"{m.get('sourcetype', '?')}: {k:,} events -> {len(facts):,} facts")
    done_meta = st.runs()
    w = next((r["windows"] for r in done_meta if r["id"] == run), [])
    res = {"run": run, "sources": len(todo), "events": sum(x["summary"].get("events", 0) for x in w),
           "facts": db.execute("SELECT COUNT(*) FROM provenance WHERE run=?", (run,)).fetchone()[0]}
    st.set_run_meta(run, {"run": run, "legacy": True, "values": values, "complete": True, **res})
    db.execute("DELETE FROM temp.legacy_seen")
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
