"""Who may compact an investigation: the per-investigation OS lock and the cooperative stop check a compaction
job reads at its safe points."""
from __future__ import annotations

import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from voyager import jobrun, progress


_INV_LOCKS_GUARD = threading.Lock()
_INV_HELD_BY_THREAD: dict[str, int] = {}
_INV_HELD_DEPTH: dict[str, int] = {}


class _InvCompactLock:
    """Per-investigation exclusive non-blocking OS lock (`entities/compact.lock`).
    - Held across the whole compaction call; the OS automatically releases the lock if the process dies.
    - Non-blocking: another thread or another process holding the lock returns False immediately
      (no waiting, no stealing).
    - Reentrant within the same thread (e.g., `compact_investigation` calling `compact_mapper_db`)."""

    def __init__(self, lock_path: Path):
        self.path = Path(lock_path)
        self._key = ""
        self._fd: int | None = None
        self._acquired = False
        self._reentrant = False

    def acquire(self, *, probe=False, strict=False) -> bool:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._key = str(self.path.resolve())
        tid = threading.get_ident()
        with _INV_LOCKS_GUARD:
            owner = _INV_HELD_BY_THREAD.get(self._key)
            if owner == tid:
                _INV_HELD_DEPTH[self._key] = _INV_HELD_DEPTH.get(self._key, 0) + 1
                self._acquired = True
                self._reentrant = True
                return True
            if owner is not None:
                return False
            _INV_HELD_BY_THREAD[self._key] = tid
            _INV_HELD_DEPTH[self._key] = 1

        fd = None
        try:
            fd = os.open(str(self.path), os.O_CREAT | os.O_RDWR, 0o600)
            if not jobrun._try_lock(fd, offset=0):
                raise jobrun.LockBusy("compaction lock is held")
            self._fd = fd
            self._acquired = True
            if not probe and (self.path.parent / ".rebuild.json").exists():
                self.release()
                return False
            return True
        except OSError as e:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            with _INV_LOCKS_GUARD:
                if _INV_HELD_BY_THREAD.get(self._key) == tid:
                    _INV_HELD_BY_THREAD.pop(self._key, None)
                    _INV_HELD_DEPTH.pop(self._key, None)
            if strict and not isinstance(e, jobrun.LockBusy):
                raise
            return False

    def release(self):
        if not self._acquired:
            return
        self._acquired = False
        tid = threading.get_ident()
        if self._reentrant:
            self._reentrant = False
            with _INV_LOCKS_GUARD:
                if _INV_HELD_BY_THREAD.get(self._key) == tid:
                    d = _INV_HELD_DEPTH.get(self._key, 1) - 1
                    if d > 0:
                        _INV_HELD_DEPTH[self._key] = d
                    else:
                        _INV_HELD_DEPTH.pop(self._key, None)
                        _INV_HELD_BY_THREAD.pop(self._key, None)
            return
        fd = self._fd
        self._fd = None
        if fd is not None:
            try:
                if os.name == "nt":
                    import msvcrt
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            finally:
                try:
                    os.close(fd)
                except OSError:
                    pass
        with _INV_LOCKS_GUARD:
            if _INV_HELD_BY_THREAD.get(self._key) == tid:
                _INV_HELD_DEPTH.pop(self._key, None)
                _INV_HELD_BY_THREAD.pop(self._key, None)

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.release()


def _lock_path_for(path: Path) -> Path:
    """Resolve the single per-investigation lock file `<inv>/compact.lock` from any investigation
    folder, `entities/` folder, or `network/<run>` folder — never creates `entities/`."""
    p = Path(path)
    if p.name == "entities":
        return p.parent / "compact.lock"
    if p.parent.name == "network":
        return p.parent.parent / "compact.lock"
    return p / "compact.lock"


def is_compaction_locked_in_process(path: Path) -> bool:
    """Read-only probe (never acquires the OS lock) for whether a thread in this process holds
    `<inv>/compact.lock`."""
    lp = _lock_path_for(path)
    if not lp.parent.is_dir():
        return False
    key = str(lp.resolve())
    with _INV_LOCKS_GUARD:
        return key in _INV_HELD_BY_THREAD


def is_compaction_locked(path: Path) -> bool:
    """Non-blocking probe: returns True if another thread or process holds `<inv>/compact.lock`."""
    if is_compaction_locked_in_process(path):
        return True
    lp = _lock_path_for(path)
    if not lp.parent.is_dir():
        return False
    lock = _InvCompactLock(lp)
    if not lock.acquire(probe=True):
        return True
    lock.release()
    return False


UPDATE_YIELD_REASON = "an update is waiting"
SLOT_YIELD_REASON = "a user job is waiting for the heavy slot"


class StopRequested(Exception):
    """Cancel reversible work only. Never interrupt a commit, undo or post-commit proof."""


@contextmanager
def reversible_sql(con, check):
    if not isinstance(check, JobCheck):
        yield
        return
    check.check_stop(force=True)
    con.set_progress_handler(check.stop_pending, 10000)
    try:
        yield
    except sqlite3.OperationalError as exc:
        if getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_INTERRUPT and check.reason:
            raise StopRequested from exc
        raise
    finally:
        con.set_progress_handler(None, 0)
    check.check_stop(force=True)


class JobCheck:
    """Cooperative stop requests are only read at compaction's safe points."""

    def __init__(self, jd: Path):
        self.jd = jd
        self.reason = ""
        self.competing = False
        self.unit_done = False
        self._next_probe = 0.0

    def stop_pending(self, *, force=False):
        # Poll only the tiny request/queue files, not the case's job history, in hot loops.
        now = time.monotonic()
        if not self.reason and (force or now >= self._next_probe):
            self._next_probe = now + 0.2
            reason = jobrun.optional(self.jd / "yield.json").get("reason")
            if reason and reason != UPDATE_YIELD_REASON:
                self.reason = reason
            elif self.unit_done:
                from voyager import workslot
                if workslot.user_waiting(workslot.infer_slot_dir(self.jd)):
                    self.competing = True
                    self.reason = SLOT_YIELD_REASON
        return bool(self.reason)

    def check_stop(self, *, force=False):
        if self.stop_pending(force=force):
            raise StopRequested

    def completed_unit(self):
        self.unit_done = True
        return self()

    def __call__(self):
        if self.reason:
            return False
        request = jobrun.optional(self.jd / "yield.json").get("reason", "")
        if request != UPDATE_YIELD_REASON or self.unit_done:
            self.reason = request
        if not self.reason:
            for other in self.jd.parent.iterdir():
                if other == self.jd or not other.is_dir():
                    continue
                job = jobrun.optional(other / "job.json")
                if jobrun.active(job, other.name):
                    self.competing = True
                    self.reason = f"another job is waiting or working on this investigation ({job.get('title') or other.name})"
                    break
        if not self.reason and self.unit_done:
            from voyager import workslot
            if workslot.user_waiting(workslot.infer_slot_dir(self.jd)):
                self.competing = True
                self.reason = SLOT_YIELD_REASON
        if self.reason:
            progress.stage("stopping at a safe point")
        return not self.reason


def _stop_reason(check, rounds):
    why = getattr(check, "reason", "") or "another job needs this investigation"
    return f"stopped at a safe point after {rounds} round(s): {why}; what was done so far is kept"
