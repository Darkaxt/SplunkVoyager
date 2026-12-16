"""Undo and recovery: the per-round undo file, applying it back, an interrupted job round, and the owner's
Keep/Restore of a kept undo or a legacy mapper.backup.db."""
from __future__ import annotations

import hashlib
import os
import sqlite3
import uuid
from pathlib import Path

from voyager import jobrun, progress
from voyager.storage_compact.common import BUSY_TIMEOUT_S
from voyager.storage_compact import common, locking


UNDO_NAME = "mapper.undo.db"
UNDO_REASON = "mapper.undo.reason.txt"


UNDO_JOB = "mapper.undo.job.json"


def _recovery_status(ed: Path) -> tuple[bool, str]:
    """Return (recovery_pending, reason) when a kept undo (or a legacy mapper.backup.db) awaits owner review."""
    undo = Path(ed) / UNDO_NAME
    if undo.is_file():
        detail = ""
        try:
            detail = (Path(ed) / UNDO_REASON).read_text(encoding="utf-8").strip()
        except OSError:
            pass
        base = f"compaction recovery copy pending owner review ({UNDO_NAME} holds the removed rows)"
        return True, f"{base}: {detail}" if detail else base
    backup_path = Path(ed) / "mapper.backup.db"
    if not backup_path.is_file():
        return False, ""
    reason_path = Path(ed) / "mapper.backup.reason.txt"
    detail = ""
    if reason_path.is_file():
        try:
            detail = reason_path.read_text(encoding="utf-8").strip()
        except OSError:
            detail = ""
    base = "recovery copy pending owner review (mapper.backup.db exists)"
    return True, f"{base}: {detail}" if detail else base


def _ensure_db_id(con: sqlite3.Connection) -> str:
    """A persistent identity for this database, so an undo file can never be applied to another one."""
    con.execute("CREATE TABLE IF NOT EXISTS mapper_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    have = common._mapper_meta_get(con, "db_id")
    if have:
        return have
    con.execute("BEGIN IMMEDIATE")
    try:
        have = common._mapper_meta_get(con, "db_id")
        if not have:
            have = uuid.uuid4().hex
            common._mapper_meta_set(con, "db_id", have)
        con.execute("COMMIT")
    except BaseException:
        con.execute("ROLLBACK")
        raise
    return have


class _UndoConflict(RuntimeError):
    """The undo file does not match the database as it is now; nothing was applied."""


class _Undo:
    """The rows one pruning round removes or rewrites, kept in a small rollback-journalled SQLite file next to the
    store (never a copy of the store). Its whole content is one transaction: it exists, committed, before the
    store's own COMMIT, so a crash at any point leaves either nothing to undo or a complete undo."""

    def __init__(self, path: Path, src: sqlite3.Connection, db_id: str, round_id: str):
        self.path = Path(path)
        fd = os.open(str(self.path), os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)   # never clobbers another undo
        os.close(fd)
        self._src = src
        self._cols: dict[str, list[str]] = {}
        self.n: dict[str, int] = {}                 # rows kept per table, to check the round removed nothing else
        self.con = sqlite3.connect(str(self.path), isolation_level=None, timeout=BUSY_TIMEOUT_S)
        try:
            self.con.execute("PRAGMA journal_mode=DELETE")
            self.con.execute("PRAGMA synchronous=FULL")
            self.con.execute("PRAGMA cache_size=-1024")
            self.con.execute("BEGIN")
            self.con.execute("CREATE TABLE u_meta_info (k TEXT PRIMARY KEY, v TEXT)")
            self.con.executemany("INSERT INTO u_meta_info VALUES (?, ?)", (("db_id", db_id), ("round", round_id)))
            self.con.execute("CREATE TABLE u_auth_post (id INTEGER PRIMARY KEY, sha TEXT)")
            self.con.execute("CREATE TABLE u_meta (key TEXT PRIMARY KEY, existed INTEGER, old TEXT, new TEXT)")
        except BaseException:
            self.remove()
            raise

    def rows(self, tbl: str, rows) -> None:
        cols = self._cols.get(tbl)
        if cols is None:
            cols = self._cols[tbl] = [r[1] for r in self._src.execute(f"PRAGMA main.table_info({tbl})")]
            self.con.execute(f"CREATE TABLE u_{tbl} ({', '.join(chr(34) + c + chr(34) for c in cols)})")
        rows = list(rows)
        self.con.executemany(f"INSERT INTO u_{tbl} VALUES ({', '.join('?' * len(cols))})", rows)
        self.n[tbl] = self.n.get(tbl, 0) + len(rows)

    def auth_post(self, bid: int, sha: str) -> None:
        self.con.execute("INSERT OR REPLACE INTO u_auth_post VALUES (?, ?)", (bid, sha))

    def meta(self, key: str, old: str | None, new: str) -> None:
        self.con.execute("INSERT OR REPLACE INTO u_meta VALUES (?, ?, ?, ?)", (key, int(old is not None), old, new))

    def size(self) -> int:
        return common._fsize(self.path) + common._fsize(Path(str(self.path) + "-journal"))

    def commit(self) -> None:
        self.con.execute("COMMIT")

    def close(self) -> None:
        if self.con is not None:
            try:
                if self.con.in_transaction:
                    self.con.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            self.con.close()
            self.con = None

    def remove(self) -> None:
        self.close()
        _remove_undo(self.path.parent)


def _remove_undo(ed: Path) -> None:
    for name in (UNDO_NAME, UNDO_NAME + "-journal", UNDO_REASON, UNDO_JOB):
        (Path(ed) / name).unlink(missing_ok=True)


def _set_meta_with_undo(con: sqlite3.Connection, undo: _Undo, key: str, value: str) -> None:
    undo.meta(key, common._mapper_meta_get(con, key), str(value))
    common._mapper_meta_set(con, key, str(value))


def _undo_info(undo_path: Path) -> tuple[set, dict]:
    """Table names and u_meta_info of an undo file; opening it rolls a torn undo back."""
    u = sqlite3.connect(str(undo_path), isolation_level=None, timeout=BUSY_TIMEOUT_S)
    try:
        names = {r[0] for r in u.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        info = dict(u.execute("SELECT k, v FROM u_meta_info").fetchall()) if "u_meta_info" in names else {}
    finally:
        u.close()
    return names, info


def _drop_uncommitted_undo(ed: Path, db_path: Path, log) -> None:
    """An undo whose round never committed (a crash before the store's COMMIT) holds nothing the store lacks:
    remove it so it does not wait for the owner. An undo of a committed round, or of another database, stays."""
    undo_path = ed / UNDO_NAME
    if not undo_path.is_file() or not db_path.is_file():
        return
    try:
        _names, info = _undo_info(undo_path)
        if info:
            con = sqlite3.connect(str(db_path), timeout=BUSY_TIMEOUT_S)
            try:
                if info.get("db_id") != common._mapper_meta_get(con, "db_id"):
                    return
                if common._mapper_meta_get(con, "compact_round") == info.get("round"):
                    return
            finally:
                con.close()
    except sqlite3.Error:
        return
    _remove_undo(ed)
    log("An interrupted compaction round never committed; its undo file was removed (nothing had changed)")


def _apply_undo(con: sqlite3.Connection, undo_path: Path) -> str:
    """Put a round's removed rows back, in one transaction, only when the store is exactly as that round left it.
    Returns "applied", or "discarded" when the round never committed (an incomplete undo, or the store does not
    carry the round's marker). Raises _UndoConflict, applying nothing, when the undo belongs to another database or
    another writer changed any row the undo would restore."""
    undo_path = Path(undo_path)
    names, info = _undo_info(undo_path)
    if not info:
        return "discarded"
    if info.get("db_id") != common._mapper_meta_get(con, "db_id"):
        raise _UndoConflict("the undo file belongs to a different database")
    if common._mapper_meta_get(con, "compact_round") != info.get("round"):
        return "discarded"
    con.execute("ATTACH DATABASE ? AS u", (str(undo_path),))
    try:
        con.execute("BEGIN IMMEDIATE")
        try:
            if common._mapper_meta_get(con, "compact_round") != info.get("round"):
                con.execute("ROLLBACK")
                return "discarded"
            conflicts = []
            if "u_kind_ex" in names:
                n = con.execute("SELECT count(*) FROM u.u_kind_ex x JOIN main.kind_ex k "
                                "ON k.run = x.run AND k.tag = x.tag AND k.sig = x.sig AND k.hr = x.hr").fetchone()[0]
                if n:
                    conflicts.append(f"{n} removed example(s) were written again")
            if "u_sample_ev" in names:
                n = con.execute("SELECT count(*) FROM u.u_sample_ev x WHERE EXISTS "
                                "(SELECT 1 FROM main.sample_ev e WHERE e.id = x.id OR e.h = x.h)").fetchone()[0]
                if n:
                    conflicts.append(f"{n} removed event(s) were stored again")
            if "u_auth_block" in names:
                n = 0
                for bid, sha in con.execute("SELECT id, sha FROM u.u_auth_post").fetchall():
                    row = con.execute("SELECT data FROM main.auth_block WHERE id = ?", (bid,)).fetchone()
                    if row is None or hashlib.sha256(row[0]).hexdigest() != sha:
                        n += 1
                if n:
                    conflicts.append(f"{n} authentication block(s) changed")
            for key, _existed, _old, new in con.execute("SELECT key, existed, old, new FROM u.u_meta").fetchall():
                if common._mapper_meta_get(con, key) != new:
                    conflicts.append(f"marker {key} changed")
            if conflicts:
                con.execute("ROLLBACK")
                raise _UndoConflict("the database changed since the round (" + "; ".join(conflicts) + ")")
            restore = [t for t in ("kind_ex", "sample_ev") if f"u_{t}" in names]
            for t in restore:
                con.execute(f"INSERT INTO main.{t} SELECT * FROM u.u_{t}")
            if "u_auth_block" in names:
                con.execute("INSERT OR REPLACE INTO main.auth_block SELECT * FROM u.u_auth_block")
                restore.append("auth_block")
            for key, existed, old, _new in con.execute("SELECT key, existed, old, new FROM u.u_meta").fetchall():
                if existed:
                    common._mapper_meta_set(con, key, old)
                else:
                    con.execute("DELETE FROM main.mapper_meta WHERE key = ?", (key,))
            for t in restore:
                if con.execute(f"SELECT 1 FROM (SELECT * FROM u.u_{t} EXCEPT SELECT * FROM main.{t}) LIMIT 1").fetchone():
                    raise sqlite3.DatabaseError(f"undo verification failed for {t}")
            con.execute("COMMIT")
        except BaseException:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
    finally:
        con.execute("DETACH DATABASE u")
    return "applied"


def unproven_job_undo(ed: Path) -> bool:
    """The job created this undo before its report proof; no owner Keep is safe yet."""
    return (ed / UNDO_NAME).is_file() and (ed / UNDO_JOB).exists() and not (ed / UNDO_REASON).exists()


def pending_undo_owner(inv: Path) -> Path | None:
    """The job record bound to an existing undo, regardless of liveness, outcome, or conflict."""
    ed = inv / "entities"
    if not (ed / UNDO_NAME).is_file():
        return None
    owner = jobrun.optional(ed / UNDO_JOB).get("job")
    if not isinstance(owner, str) or not owner.startswith("compact-") or Path(owner).name != owner:
        return None
    return inv / "jobs" / owner


def interrupted_undo(inv: Path, current: Path | None = None):
    """Only a job-owned in-flight undo (not an owner-held copy) is eligible."""
    if not unproven_job_undo(inv / "entities"):
        return None
    jd = pending_undo_owner(inv)
    if jd is None:
        return None
    job = jobrun.optional(jd / "job.json")
    if job.get("kind") == "compact" and (jd == current or not jobrun.active(job, jd.name)):
        return jd
    return None


def _recover_interrupted_undo(ed, jd, log):
    progress.stage("recovering interrupted round")
    try:
        con = sqlite3.connect((ed / "mapper.db").resolve().as_uri() + "?mode=rw", uri=True,
                              isolation_level=None, timeout=BUSY_TIMEOUT_S)
        try:
            outcome = _apply_undo(con, ed / UNDO_NAME)
        finally:
            con.close()
    except (sqlite3.Error, OSError, _UndoConflict) as e:
        reason = f"Interrupted round could not be recovered ({e}); the undo file was kept"
        (ed / UNDO_REASON).write_text(reason + "\n", encoding="utf-8")
        log(reason)
        return False
    _remove_undo(ed)
    jobrun.write(jd / "recovered.json", {"outcome": outcome})
    log(f"Interrupted compaction round recovered ({outcome})")
    return True


def resolve_recovery(inv_dir, action: str) -> dict:
    """Owner-initiated way out of a kept undo (`entities/mapper.undo.db`) or a legacy recovery copy
    (`entities/mapper.backup.db`):
    - "keep": keep the compacted mapper.db and delete the undo or copy (and its reason file);
    - "restore": put the round's rows back (undo: only when nothing changed them since, otherwise RuntimeError
      and the undo is kept; legacy copy: copied back in place with SQLite's backup API), then delete it.
    Runs under the per-investigation lock; raises RuntimeError when compaction holds it, ValueError for an
    unknown action or when nothing is kept."""
    if action not in ("keep", "restore"):
        raise ValueError("action must be keep or restore")
    inv = Path(inv_dir)
    ed = inv / "entities"
    db_path = ed / "mapper.db"
    backup_path = ed / "mapper.backup.db"
    lock = locking._InvCompactLock(locking._lock_path_for(inv))
    if not lock.acquire():
        raise RuntimeError("Compaction is running on this investigation; try again when it finishes.")
    try:
        if unproven_job_undo(ed):
            raise RuntimeError("An interrupted compaction round must be recovered before its undo can be removed.")
        if (ed / UNDO_NAME).is_file():
            outcome = "kept"
            if action == "restore":
                con = sqlite3.connect(str(db_path), isolation_level=None, timeout=BUSY_TIMEOUT_S)
                try:
                    con.execute(f"PRAGMA busy_timeout={BUSY_TIMEOUT_S * 1000}")
                    outcome = _apply_undo(con, ed / UNDO_NAME)
                except _UndoConflict as e:
                    raise RuntimeError(f"The removed rows cannot be put back: {e}; the undo file was kept.") from e
                finally:
                    con.close()
            _remove_undo(ed)
            return {"action": action, "outcome": outcome, "bytes": common._dir_size(db_path) if db_path.is_file() else 0}
        if not backup_path.is_file():
            raise ValueError("No recovery copy is kept for this investigation.")
        if action == "restore":
            src = sqlite3.connect(f"file:{backup_path.as_posix()}?mode=ro", uri=True, timeout=BUSY_TIMEOUT_S)
            dst = sqlite3.connect(str(db_path), timeout=BUSY_TIMEOUT_S)
            try:
                src.backup(dst)
                chk = dst.execute("PRAGMA quick_check").fetchone()
                if not chk or str(chk[0]).lower() != "ok":
                    raise RuntimeError("The restored database failed its check; the recovery copy was kept.")
            finally:
                dst.close()
                src.close()
        backup_path.unlink()
        (ed / "mapper.backup.reason.txt").unlink(missing_ok=True)
        return {"action": action, "outcome": action, "bytes": common._dir_size(db_path) if db_path.is_file() else 0}
    finally:
        lock.release()
