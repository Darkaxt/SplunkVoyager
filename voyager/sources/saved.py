"""Q7: the raw events an investigation already holds.

Only entity-mapper pulls keep raw events (`entities/seeds/*/raw/*`, `entities/groups/*/raw/*`, each a folder
with node.json). An earlier version's pull kept every event in the exporter's part files; a Stage 4.3 pull keeps
none, and its folder's events here are the raw events its windows kept of each shape (`entities/mapper.db`,
auth_sample: up to 10 per sourcetype, kind and shape), which is what a structure profile needs. Network analysis jobs keep Splunk `stats` rows (no `_raw`), so
they are reported as skipped. Nothing here writes to the investigation.
"""
from __future__ import annotations

import glob
import json
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pivot_graph  # noqa: E402
from voyager import mapper_store  # noqa: E402


def raw_folders(inv_dir) -> list[Path]:
    e = Path(inv_dir) / "entities"
    metas = sorted(glob.glob(str(e / "seeds" / "*" / "raw" / "*" / "node.json")))
    metas += sorted(glob.glob(str(e / "groups" / "*" / "raw" / "*" / "node.json")))
    return [Path(m).parent for m in metas]


def saved_events(inv_dir, errors=None, per_shape=None):
    """Every saved raw event (streamed), with index and sourcetype filled from its folder's node.json when the
    event lacks them: an earlier version's part files, then the events Stage 4.3 pulls kept of each shape. A folder
    that cannot be read is skipped and named in `errors` when a list is given; the sourcetypes of events that are
    such per-shape samples are added to `per_shape` when a set is given."""
    ed = Path(inv_dir) / "entities"
    kept = {}
    for folder in raw_folders(inv_dir):
        try:
            meta = json.loads((folder / "node.json").read_text(encoding="utf-8"))
            if not mapper_store.legacy_parts(folder):
                kept[mapper_store.run_of(ed, folder)] = meta
                continue
            for _, _, ev in pivot_graph.read_parts_ref(folder):
                if isinstance(ev.get("result"), dict):
                    ev = ev["result"]                         # the exporter's json wrapping
                ev.setdefault("index", meta.get("index") or "")
                ev.setdefault("sourcetype", meta.get("sourcetype") or "")
                yield ev
        except (OSError, ValueError) as e:
            if errors is not None:
                errors.append((folder.name, type(e).__name__))
    if kept:
        for ev in _kept(ed, kept, errors):
            if per_shape is not None:
                per_shape.add(str(ev.get("sourcetype") or "unknown"))
            yield ev


def _kept(ed, kept, errors):
    con = mapper_store.connect(ed)
    if con is None:
        return
    try:
        runs = sorted(kept)
        for i in range(0, len(runs), 500):
            chunk = runs[i:i + 500]
            for run, st, host, t, raw in con.execute(
                    f"SELECT run, st, host, t, raw FROM auth_sample WHERE run IN ({','.join('?' * len(chunk))}) "
                    "ORDER BY run, id", chunk):
                meta = kept[run]
                yield {"_raw": raw, "_time": t, "host": host, "index": meta.get("index") or "",
                       "sourcetype": st or meta.get("sourcetype") or ""}
    except sqlite3.Error as e:
        if errors is not None:
            errors.append((mapper_store.DB, type(e).__name__))
    finally:
        con.close()


def skipped_jobs(inv_dir) -> list[str]:
    """Network analysis job folders: aggregated rows, no raw events to profile."""
    nd = Path(inv_dir) / "network"
    return sorted(p.name for p in nd.iterdir() if p.is_dir()) if nd.is_dir() else []
