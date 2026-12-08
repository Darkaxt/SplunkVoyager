"""Q6: how much of what Voyager reads a real parser understands, from the window summaries in every
investigation's graph.db: per transform run and rolling over the last runs, weighted by events (a small fully
parsed run must not hide a big unparsed one), and the sourcetypes with the most unparsed events.

The generic extractor does not count as a parser. A window summary may carry `parsed_sourcetypes` (parsed events
per sourcetype); windows without it share their unparsed events out by sourcetype size.
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path


def _runs(db: Path):
    """[(run, created, [summary, ...])] of one graph.db, read-only; [] when it cannot be read."""
    try:
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        try:
            created = dict(con.execute("SELECT id, created FROM runs"))
            per: dict = {}
            for run, summary in con.execute("SELECT run, summary FROM windows ORDER BY run, n"):
                try:
                    per.setdefault(run, []).append(json.loads(summary or "{}"))
                except ValueError:
                    continue
        finally:
            con.close()
    except sqlite3.Error:
        return []
    return [(run, float(created.get(run) or 0), ws) for run, ws in per.items()]


def _share(parsed, events):
    return round(parsed / events, 4) if events else None


def _unparsed_by_sourcetype(s: dict) -> dict:
    sts = {str(k): int(v or 0) for k, v in (s.get("sourcetypes") or {}).items()}
    unparsed = int(s.get("unparsed") or 0)
    if unparsed <= 0:
        return {}
    if isinstance(s.get("parsed_sourcetypes"), dict):
        ps = s["parsed_sourcetypes"]
        return {st: n - int(ps.get(st) or 0) for st, n in sts.items() if n - int(ps.get(st) or 0) > 0}
    total = sum(sts.values())
    return {st: unparsed * n / total for st, n in sts.items() if n} if total else {}


def coverage(inv_root, last_n: int = 20, target: int = 70, pseudonyms: dict | None = None) -> dict:
    runs = []
    root = Path(inv_root) if inv_root else None
    for db in sorted(root.glob("*/graph.db")) if root and root.is_dir() else []:
        for run, created, ws in _runs(db):
            runs.append((created, db.parent.name, run, ws))
    runs.sort(key=lambda r: (-r[0], r[1], r[2]))
    out, tot_e, tot_p, unparsed = [], 0, 0, {}
    for created, inv, run, ws in runs[:max(1, int(last_n))]:
        e = sum(int(s.get("events") or 0) for s in ws)
        p = sum(int(s.get("parsed") or 0) for s in ws)
        out.append({"inv": inv, "run": run, "created": created, "events": e, "parsed": p, "share": _share(p, e)})
        tot_e, tot_p = tot_e + e, tot_p + p
        for s in ws:
            for st, n in _unparsed_by_sourcetype(s).items():
                unparsed[st] = unparsed.get(st, 0) + n
    names = pseudonyms or {}
    ranked = sorted(((st, round(n)) for st, n in unparsed.items() if round(n) > 0), key=lambda x: (-x[1], x[0]))
    return {"runs": out, "rolling": {"events": tot_e, "parsed": tot_p, "share": _share(tot_p, tot_e)},
            "unparsed": [{"sourcetype": st, "events": n, "pseudonym": names.get(st)} for st, n in ranked],
            "target": target}
