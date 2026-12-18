"""Legacy (pre-4.3) part-file ingestion for voyager.mapper_store."""
import json
import os
import sys
import time
from pathlib import Path

from . import exportfiles, pivot_graph as pg, progress


def legacy_part_paths(folder) -> list[Path]:
    """Actual on-disk part files and part archives of a pre-4.3 pull folder."""
    seen: dict[str, Path] = {}
    for ext in ("jsonl", "csv"):
        for part in exportfiles.parts(folder, ext):
            p = part._path or part._zip
            if p and os.path.isfile(p):
                seen[p] = Path(p)
    return [seen[k] for k in sorted(seen)]


def parts_signature(folder) -> list:
    """Stable [[name, size, mtime_ns], ...] fingerprint of a legacy folder's part files."""
    out = []
    for p in legacy_part_paths(folder):
        try:
            st = p.stat()
            out.append([p.name, st.st_size, st.st_mtime_ns])
        except OSError:
            continue
    return out


_LAST_PART_COUNTS: dict = {"good": 0, "bad": 0}


def _part_rows(folder):
    counts = {"good": 0, "bad": 0}
    _LAST_PART_COUNTS.clear()
    _LAST_PART_COUNTS.update(counts)
    for part in exportfiles.parts(folder, "jsonl"):
        with part.open() as fh:
            for line in fh:
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                except ValueError:
                    counts["bad"] += 1
                    _LAST_PART_COUNTS["bad"] = counts["bad"]
                    continue
                counts["good"] += 1
                _LAST_PART_COUNTS["good"] = counts["good"]
                yield row


def _already_streamed(sink, folder):
    """A complete file-less export matches the ledger: leftover parts are not another copy to ingest."""
    held = {n: (e, lt, r) for n, e, lt, r in sink.con.execute(
        'SELECT n, earliest, latest, records FROM pull_window WHERE run=?', (sink.run,))}
    if not held or min(held) <= 0:
        return False
    try:
        windows = json.loads((folder / 'manifest.json').read_text(encoding='utf-8'))['windows']
        done = {w['n']: (w['earliest'], w['latest'], w['records']) for w in windows
                if w['state'] == 'done' and w['file'] is None}
        return len(windows) == len(done) and done == held
    except (OSError, KeyError, TypeError, ValueError):
        return False


def ingest_legacy(cdir, log=None, *, after_import=None):
    """Pre-4.3 raw pulls (part files) go through the same sink once, in windows of LEGACY_CHUNK events (n -1, -2,
    ... in part order, so a read stopped part way resumes after the windows it committed), then an empty window 0
    that marks the folder read only when zero malformed lines occurred. Their files are read where they are and
    never changed. Returns the number of folders read now."""
    from . import mapper_store as _ms

    cdir = Path(cdir)
    todo = [f for f in _ms.raw_folders(cdir) if _ms.legacy_parts(f)]
    if not todo:
        return _ingest_legacy_stage1(cdir, log=log, after_import=after_import)
    case = pg.case_load(cdir) if (cdir / "case.json").is_file() else {"seeds": []}
    n = 0
    for at, f in enumerate(todo):
        meta = {}
        progress.stage("Reading earlier pulls into the store", at, len(todo))
        if (f / "node.json").is_file():
            try:
                meta = json.loads((f / "node.json").read_text(encoding="utf-8"))
            except (OSError, ValueError):
                meta = {}
        sig_json = json.dumps(parts_signature(f))
        _LAST_PART_COUNTS.clear()
        _LAST_PART_COUNTS.update({"good": 0, "bad": 0})
        sink = _ms.RawSink(cdir, f, meta, case)
        try:
            if sink.done(0) or _already_streamed(sink, f):
                continue
            if log:
                log(f"Reading the earlier version's pull {sink.run}")
            w, rec, batch, k = None, 0, [], 0
            try:
                good_seen = 0
                for i, r in enumerate(_ms._part_rows(f)):
                    good_seen += 1
                    if i % _ms.LEGACY_CHUNK == 0:
                        if w is not None:
                            sink.rows(batch)
                            sink.commit(w, rec + len(batch))
                        k, w, rec, batch = k + 1, None, 0, []
                        if not sink.done(-k):
                            w = {"n": -k, "earliest": None, "latest": None}
                            sink.begin(w)
                    if w is None:
                        continue                  # committed by a read that stopped later
                    batch.append(r)
                    if len(batch) >= 5000:
                        sink.rows(batch)
                        rec, batch = rec + len(batch), []
                if w is not None:
                    sink.rows(batch)
                    sink.commit(w, rec + len(batch))
                bad_cnt = int(_LAST_PART_COUNTS.get("bad", 0))
                sink.con.execute(
                    "INSERT OR REPLACE INTO legacy_import (run, good, bad, parts_sig, imported_at) VALUES (?,?,?,?,?)",
                    (sink.run, good_seen, bad_cnt, sig_json, time.time()),
                )
                sink.con.commit()
                if bad_cnt > 0:
                    msg = (f"WARNING {sink.run}: skipped {bad_cnt:,} malformed JSONL line(s) "
                           f"({good_seen:,} valid); folder not marked fully consumed")
                    if log:
                        log(msg)
                    else:
                        print(msg, file=sys.stderr)
                else:
                    w = {"n": 0, "earliest": None, "latest": None}
                    sink.begin(w)
                    sink.commit(w, 0)
            except BaseException:
                if w is not None:
                    sink.abort(w)
                raise
            n += 1
        finally:
            sink.close()
        if after_import is not None and not after_import():
            return n
    n += _ingest_legacy_stage1(cdir, log=log, after_import=after_import)
    return n


def _ingest_legacy_stage1(cdir, log=None, *, after_import=None):
    """Populate s1 in mapper.db from pre-4.3 stage1 part files (JSONL or CSV) once, leaving legacy files untouched."""
    from . import mapper_store as _ms

    cdir = Path(cdir)
    todo = [f for f in _ms.stage1_folders(cdir) if _ms.legacy_parts(f)]
    if not todo:
        return 0
    n = 0
    for f in todo:
        sig_json = json.dumps(parts_signature(f))
        _LAST_PART_COUNTS.clear()
        _LAST_PART_COUNTS.update({"good": 0, "bad": 0})
        sink = _ms.Stage1Sink(cdir, f)
        try:
            if sink.done(0):
                continue
            if log:
                log(f"Reading the earlier version's stage-1 counts {sink.run}")
            fmt = "jsonl" if exportfiles.parts(f, "jsonl") else "csv"
            rows_it = _ms._part_rows(f) if fmt == "jsonl" else pg.read_parts(f, fmt)
            w, rec, batch, k = None, 0, [], 0
            try:
                good_seen = 0
                for i, r in enumerate(rows_it):
                    good_seen += 1
                    if i % _ms.LEGACY_CHUNK == 0:
                        if w is not None:
                            sink.rows(batch)
                            sink.commit(w, rec + len(batch))
                        k, w, rec, batch = k + 1, None, 0, []
                        if not sink.done(-k):
                            w = {"n": -k, "earliest": None, "latest": None}
                            sink.begin(w)
                    if w is None:
                        continue
                    batch.append(r)
                    if len(batch) >= 5000:
                        sink.rows(batch)
                        rec, batch = rec + len(batch), []
                if w is not None:
                    sink.rows(batch)
                    sink.commit(w, rec + len(batch))
                bad_cnt = int(_LAST_PART_COUNTS.get("bad", 0)) if fmt == "jsonl" else 0
                sink.con.execute(
                    "INSERT OR REPLACE INTO legacy_import (run, good, bad, parts_sig, imported_at) VALUES (?,?,?,?,?)",
                    (sink.run, good_seen, bad_cnt, sig_json, time.time()),
                )
                sink.con.commit()
                if bad_cnt > 0:
                    msg = (f"WARNING {sink.run}: skipped {bad_cnt:,} malformed stage-1 JSONL line(s); "
                           "folder not marked fully consumed")
                    if log:
                        log(msg)
                    else:
                        print(msg, file=sys.stderr)
                else:
                    w = {"n": 0, "earliest": None, "latest": None}
                    sink.begin(w)
                    sink.commit(w, 0)
            except BaseException:
                if w is not None:
                    sink.abort(w)
                raise
            n += 1
        finally:
            sink.close()
        if after_import is not None and not after_import():
            return n
    return n
