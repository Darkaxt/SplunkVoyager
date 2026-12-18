"""Q6: how much of what Voyager reads a real parser understands, per run and rolling over the last runs, weighted
by events (a small fully parsed run must not hide a big unparsed one), and the sourcetypes with the most unparsed
events. Read from every investigation's entities/mapper.db (spec R13: the kinds of the events the entity mapper
pulled, each read by a family or not; one run per investigation) and from the window summaries an older
investigation's graph.db keeps (its transform runs; nothing new writes graph.db).

The generic extractor does not count as a parser. A window summary may carry `parsed_sourcetypes` (parsed events
per sourcetype); windows without it share their unparsed events out by sourcetype size.
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path


_CACHE: dict = {}    # (path_str, mtime_ns, size) -> result list


def _runs(db: Path):
    """[(run, created, [summary, ...])] of one graph.db, read-only; [] when it cannot be read."""
    db = Path(db)
    if not db.is_file():
        return []
    try:
        st_info = db.stat()
        ck = ("graph", str(db), st_info.st_mtime_ns, st_info.st_size)
        if ck in _CACHE:
            return _CACHE[ck]
    except OSError:
        return []
    try:
        con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True, timeout=1.0)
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
    res = [(run, float(created.get(run) or 0), ws) for run, ws in per.items()]
    _CACHE[ck] = res
    return res


def mapper_runs(db: Path):
    """[("mapper", modified, [summary])] of one investigation's mapper.db, read-only: its pulls' events per
    sourcetype (the kinds counted) and those a family reads (kind_fam). [] when it cannot be read or has no kinds."""
    db = Path(db)
    if not db.is_file():
        return []
    try:
        st_info = db.stat()
        ck = ("mapper", str(db), st_info.st_mtime_ns, st_info.st_size)
        if ck in _CACHE:
            return _CACHE[ck]
    except OSError:
        return []
    sts: dict = {}
    parsed: dict = {}
    try:
        con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True, timeout=1.0)
        try:
            have = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
            if "kind" not in have:
                _CACHE[ck] = []
                return []
            src = {}
            if "anom_run" in have:
                src = {run: st for run, _, st in con.execute("SELECT run, idx, st FROM anom_run")}
            totals = dict(con.execute("SELECT run, sum(n) FROM kind GROUP BY run").fetchall())
            parsed_by_run = {}
            if "kind_fam" in have and totals:
                parsed_by_run = dict(con.execute(
                    "SELECT f.run, sum(k.n) FROM kind_fam f "
                    "JOIN kind k ON k.run = f.run AND k.tag = f.tag AND k.sig = f.sig "
                    "GROUP BY f.run"
                ).fetchall())
        finally:
            con.close()
    except sqlite3.Error:
        return []
    for run, n in totals.items():
        p = parsed_by_run.get(run, 0)
        st = src.get(run)
        if st is None:
            try:
                st = json.loads((db.parent / run / "node.json").read_text(encoding="utf-8")).get("sourcetype")
            except (OSError, ValueError):
                st = None
        st = str(st or "unknown")
        sts[st] = sts.get(st, 0) + int(n or 0)
        if p:
            parsed[st] = parsed.get(st, 0) + int(p)
    if not sts:
        _CACHE[ck] = []
        return []
    e, p = sum(sts.values()), sum(parsed.values())
    res = [("mapper", st_info.st_mtime, [{"events": e, "parsed": p, "unparsed": e - p, "sourcetypes": sts,
                                          "parsed_sourcetypes": parsed}])]
    _CACHE[ck] = res
    return res


def mapper_sources(db):
    """Beacon membership only. Seek to each next run in the kind key, never sum or join its families."""
    if not db.is_file():
        return set()
    used = set()
    try:
        con = sqlite3.connect(db.resolve().as_uri() + '?mode=ro', uri=True, timeout=1.0)
        try:
            have = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if 'kind' not in have:
                return used
            source = dict(con.execute('SELECT run, st FROM anom_run')) if 'anom_run' in have else {}
            # Counts are nonnegative. One positive kind proves membership even if other tags are empty.
            for run, in con.execute('''WITH RECURSIVE runs(r) AS (
                    SELECT min(run) FROM kind UNION ALL
                    SELECT (SELECT min(run) FROM kind WHERE run > r) FROM runs WHERE r IS NOT NULL)
                    SELECT r FROM runs WHERE EXISTS (SELECT 1 FROM kind WHERE run = r AND n > 0)'''):
                st = source.get(run)
                if st is None:
                    try:
                        st = json.loads((db.parent / run / 'node.json').read_text(encoding='utf-8')).get('sourcetype')
                    except (OSError, ValueError, AttributeError):
                        continue
                if st and st != 'unknown':
                    used.add(str(st))
        finally:
            con.close()
    except sqlite3.Error:
        return set()
    return used


def all_runs(root):
    """[(created, investigation, run, [summary])] of every investigation under root: its mapper.db and its graph.db."""
    runs = []
    for d in sorted(p for p in root.iterdir() if p.is_dir()) if root and root.is_dir() else []:
        for run, created, ws in mapper_runs(d / "entities" / "mapper.db") + _runs(d / "graph.db"):
            runs.append((created, d.name, run, ws))
    return runs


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
    runs = all_runs(Path(inv_root) if inv_root else None)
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
