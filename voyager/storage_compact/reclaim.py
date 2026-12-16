"""Giving space back: legacy pre-4.3 entity part files, and the freed pages of mapper.db (incremental vacuum, or
a one-time crash-safe rewrite to incremental mode when the disk has room)."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from pathlib import Path

from voyager.storage_compact.common import BUSY_TIMEOUT_S, FREE_RESERVE
from voyager.storage_compact import common, locking, parity, recovery


_SWAP_LOCK = threading.Lock()


def compact_legacy_entity_parts(ed: Path, log=None, *, after_unit=None) -> dict:
    """Ingest any remaining pre-4.3 entity part files into mapper.db, verify window 0 committed,
    then delete the raw part files while keeping manifest.json and node.json."""
    log = log or (lambda _m: None)
    ed = Path(ed)
    if not ed.is_dir():
        return {"ingested": 0, "removed_files": 0, "reclaimed_bytes": 0}
    lock = locking._InvCompactLock(locking._lock_path_for(ed))
    if not lock.acquire():
        return {"ingested": 0, "removed_files": 0, "reclaimed_bytes": 0,
                "aborted": True, "failed": True, "busy": True,
                "reason": "compaction already running on this investigation"}
    try:
        rec_pending, rec_reason = recovery._recovery_status(ed)
        if rec_pending:
            return {"ingested": 0, "removed_files": 0, "reclaimed_bytes": 0,
                    "aborted": True, "failed": True, "recovery_pending": True,
                    "reason": rec_reason}
        return _compact_legacy_entity_parts_locked(ed, log=log, after_unit=after_unit)
    finally:
        lock.release()


def _compact_legacy_entity_parts_locked(ed: Path, log=None, *, after_unit=None) -> dict:
    log = log or (lambda _m: None)
    ed = Path(ed)
    from voyager import mapper_store as ms
    if not ed.is_dir():
        return {"ingested": 0, "removed_files": 0, "reclaimed_bytes": 0}
    raw_dirs = [f for f in ms.raw_folders(ed) if ms.legacy_parts(f)]
    s1_dirs = [f for f in ms.stage1_folders(ed) if ms.legacy_parts(f)]
    if not raw_dirs and not s1_dirs:
        return {"ingested": 0, "removed_files": 0, "reclaimed_bytes": 0}

    stopped = False

    def imported():
        nonlocal stopped
        stopped = not after_unit()
        return not stopped

    ingested = ms.ingest_legacy(ed, log=log, after_import=imported if after_unit is not None else None)
    db = ms.path(ed)
    if stopped or not db.is_file():
        return {"ingested": ingested, "removed_files": 0, "reclaimed_bytes": 0}

    done_runs: set[str] = set()
    imports: dict[str, tuple[int, int, str]] = {}
    con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True, timeout=30)
    try:
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "pull_window" in tables:
            done_runs = {r[0] for r in con.execute("SELECT DISTINCT run FROM pull_window WHERE n = 0")}
        if "legacy_import" in tables:
            for r, good, bad, psig in con.execute("SELECT run, good, bad, parts_sig FROM legacy_import"):
                imports[str(r)] = (int(good), int(bad), str(psig))
    finally:
        con.close()

    removed = 0
    reclaimed = 0
    for f in raw_dirs + s1_dirs:
        if stopped:
            break
        run = ms.run_of(ed, f)
        if run not in done_runs:
            continue
        if f in raw_dirs and not (f / "node.json").is_file():
            continue
        # Require verified zero-error import matching the exact current part files' fingerprints.
        imp = imports.get(run)
        if imp is None or imp[1] > 0 or imp[2] != json.dumps(ms.parts_signature(f)):
            continue
        for part in ms.legacy_part_paths(f):
            try:
                sz = part.stat().st_size
                part.unlink()
                removed += 1
                reclaimed += sz
            except OSError:
                continue
            if after_unit is not None and not after_unit():
                stopped = True
                break
    if removed:
        log(f"Removed {removed} ingested legacy entity part file(s): reclaimed {reclaimed / 2**20:,.1f} MB")
    return {"ingested": ingested, "removed_files": removed, "reclaimed_bytes": reclaimed}


def _checkpoint(con: sqlite3.Connection) -> tuple[int, int, int]:
    """PRAGMA wal_checkpoint(TRUNCATE): (busy, log frames, checkpointed frames)."""
    row = con.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
    return (int(row[0]), int(row[1]), int(row[2])) if row else (1, -1, -1)


def _copy_back(src: sqlite3.Connection, dst: sqlite3.Connection) -> int:
    """Copy the converted file over the store through SQLite (the store's rollback journal makes it crash safe).
    Returns the largest journal size seen."""
    jp = Path(dst.execute("PRAGMA database_list").fetchone()[2] + "-journal")
    peak = [0]

    def progress(_status, _remaining, _total):
        peak[0] = max(peak[0], common._fsize(jp))
    src.backup(dst, pages=4096, progress=progress)
    return max(peak[0], common._fsize(jp))


def _return_space(db_path: Path, budget: int, *, pre_swap_check=None, swap_lock=None, log=None) -> dict:
    """Give the pages pruning freed back to the disk:
    - incremental stores: PRAGMA incremental_vacuum in chunks of at most `budget`, checkpointed in between, no copy;
    - older stores: converted once to incremental mode (_rewrite_incremental: VACUUM INTO a checked copy of the
      live data, then a journalled copy-back) only when the disk has room for twice the remaining data plus
      FREE_RESERVE; otherwise the freed pages stay inside the file for new pulls to reuse.
    Plain VACUUM is never used."""
    log = log or (lambda _m: None)
    db_path = Path(db_path)
    out = {"method": "none", "shrunk": False, "reusable_bytes": 0, "peak_extra_bytes": 0, "aborted": False}
    con = sqlite3.connect(str(db_path), isolation_level=None, timeout=BUSY_TIMEOUT_S)
    try:
        con.execute(f"PRAGMA busy_timeout={BUSY_TIMEOUT_S * 1000}")
        page = int(con.execute("PRAGMA page_size").fetchone()[0] or 4096)
        av = int(con.execute("PRAGMA auto_vacuum").fetchone()[0] or 0)
        free_pages = int(con.execute("PRAGMA freelist_count").fetchone()[0] or 0)
        pages = int(con.execute("PRAGMA page_count").fetchone()[0] or 0)
        if pre_swap_check is not None and not pre_swap_check():
            out.update(aborted=True, reusable_bytes=free_pages * page)
            return out
        if not free_pages:
            return out
        if av == 2:
            before = common._fsize(db_path)
            wal = Path(str(db_path) + "-wal")
            chunk = max(1, int(budget) // page)
            while True:
                n = int(con.execute("PRAGMA freelist_count").fetchone()[0] or 0)
                if not n:
                    break
                if pre_swap_check is not None and not pre_swap_check():
                    out["aborted"] = True
                    break
                # executescript runs the pragma to completion; execute() would step it once, freeing one page
                con.executescript(f"PRAGMA incremental_vacuum({int(min(n, chunk))});")
                out["peak_extra_bytes"] = max(out["peak_extra_bytes"], common._fsize(wal))
                busy, frames, done = _checkpoint(con)
                if busy or frames != done:
                    log("Returning space paused: the database is in use; the rest is returned next time")
                    break
            out.update(method="incremental", shrunk=common._fsize(db_path) < before,
                       reusable_bytes=int(con.execute("PRAGMA freelist_count").fetchone()[0] or 0) * page)
            return out
        live = (pages - free_pages) * page
        out["reusable_bytes"] = free_pages * page
        if av == 0 and common._free_bytes(db_path.parent) >= 2 * live + FREE_RESERVE:
            con.close()
            con = None
            out.update(_rewrite_incremental(db_path, pre_swap_check=pre_swap_check, swap_lock=swap_lock, log=log))
            if out["method"] == "rewrite":
                out["reusable_bytes"] = 0
            return out
        log(f"{db_path.name}: {free_pages * page / 2**20:,.1f} MB freed inside the file, kept for new pulls to reuse "
            "(the disk has no room to rewrite it; its size on disk is unchanged)")
        return out
    finally:
        if con is not None:
            con.close()


def _rewrite_incremental(db_path: Path, *, pre_swap_check=None, swap_lock=None, log=None) -> dict:
    """Convert an older store to incremental auto-vacuum once, crash safe: under an exclusive lock held by one
    connection in rollback-journal mode, VACUUM INTO a checked copy, then copy it back through SQLite (a crash
    rolls the store back from its journal); other writers wait on the lock and commit afterwards."""
    log = log or (lambda _m: None)
    ed = db_path.parent
    out = {"method": "none", "shrunk": False, "peak_extra_bytes": 0, "aborted": False}
    lock = swap_lock if swap_lock is not None else _SWAP_LOCK
    with lock:
        for stale in ed.glob(".mapper.convert.*.tmp*"):
            stale.unlink(missing_ok=True)
        if pre_swap_check is not None and not pre_swap_check():
            log(f"Returning space of {db_path.name} deferred: app or investigation became busy")
            out["aborted"] = True
            return out
        tmp = ed / f".mapper.convert.{os.getpid()}.tmp"
        before = common._fsize(db_path)
        con = sqlite3.connect(str(db_path), isolation_level=None, timeout=BUSY_TIMEOUT_S)
        switched = False
        try:
            con.execute("PRAGMA busy_timeout=2000")
            try:
                mode = str(con.execute("PRAGMA journal_mode=DELETE").fetchone()[0]).lower()
            except sqlite3.OperationalError:
                mode = ""
            if mode != "delete":
                log(f"Returning space of {db_path.name} deferred: other connections have it open")
                return out
            switched = True
            con.execute(f"PRAGMA busy_timeout={BUSY_TIMEOUT_S * 1000}")
            con.execute("PRAGMA locking_mode=EXCLUSIVE")
            con.execute("BEGIN EXCLUSIVE")
            con.execute("COMMIT")                       # the exclusive lock stays with this connection
            # what the copy and the store must hold afterwards: the original's counts, read under the same lock
            tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            with locking.reversible_sql(con, pre_swap_check):
                counts = parity._invariant_counts(con, tables)
                con.execute("PRAGMA auto_vacuum=INCREMENTAL")
                con.execute("VACUUM INTO ?", (str(tmp),))
            src = sqlite3.connect(str(tmp), isolation_level=None)
            try:
                with locking.reversible_sql(src, pre_swap_check):
                    if (str(src.execute("PRAGMA quick_check").fetchone()[0]).lower() != "ok"
                            or int(src.execute("PRAGMA auto_vacuum").fetchone()[0]) != 2
                            or parity._invariant_counts(src, tables) != counts):
                        raise sqlite3.DatabaseError("the converted copy failed its check")
                journal_peak = _copy_back(src, con)
            finally:
                src.close()
            out["peak_extra_bytes"] = common._fsize(tmp) + journal_peak
            if (str(con.execute("PRAGMA quick_check").fetchone()[0]).lower() != "ok"
                    or parity._invariant_counts(con, tables) != counts):
                raise sqlite3.DatabaseError("the rewritten store failed its check")
            out.update(method="rewrite", shrunk=common._fsize(db_path) < before)
        except locking.StopRequested:
            out["aborted"] = True
        except sqlite3.Error as e:
            log(f"Returning space of {db_path.name} failed ({e})")
            if con.in_transaction:
                con.execute("ROLLBACK")
        finally:
            if switched:
                try:
                    con.execute("PRAGMA locking_mode=NORMAL")
                    con.execute("PRAGMA journal_mode=WAL").fetchall()
                except sqlite3.Error as e:
                    log(f"{db_path.name} stays in rollback-journal mode until the next pull opens it ({e})")
            con.close()
            for p in (tmp, Path(str(tmp) + "-journal")):
                p.unlink(missing_ok=True)
    return out
