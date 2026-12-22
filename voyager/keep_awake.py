"""Keep the host awake and display on while any Voyager job is running.

Uses the standard Windows power-management API (`SetThreadExecutionState` with
`ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED`) so long-running pulls,
analyses, reports, and profilers are not interrupted by system sleep or idle display-off.

Note: `SetThreadExecutionState` prevents sleep and standard idle display/screensaver lock
without injecting fake keyboard/mouse input. On managed corporate devices with an enforced
Group Policy machine inactivity lock (`InactivityTimeoutSecs`), OS security policy still
governs screen locking.
"""
from __future__ import annotations

import contextlib
import ctypes
import json
import sqlite3
import sys
import threading
from pathlib import Path

from voyager import jobrun, voyager_settings

ES_CONTINUOUS = 0x80000000
ES_SYSTEM_REQUIRED = 0x00000001
ES_DISPLAY_REQUIRED = 0x00000002

ACTIVE_FLAGS = ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED
SYSTEM_ONLY_FLAGS = ES_CONTINUOUS | ES_SYSTEM_REQUIRED
IDLE_FLAGS = ES_CONTINUOUS

_ACTIVE_STATES = frozenset(("running", "waiting", "queued"))

_tasks_lock = threading.Lock()
_active_tasks: dict[str, int] = {}
_tls = threading.local()


def _depth() -> int:
    return int(getattr(_tls, "depth", 0))


def is_supported() -> bool:
    """True on Windows where kernel32.SetThreadExecutionState is available."""
    return sys.platform == "win32"


def set_execution_state(flags: int) -> bool:
    """Apply a Win32 SetThreadExecutionState bitmask on the calling thread.

    Returns True when the OS accepted the call, False on non-Windows or error.
    Windows binds ES_CONTINUOUS state to the calling thread and automatically clears
    it if that thread or process exits.
    """
    if not is_supported():
        return False
    try:
        res = ctypes.windll.kernel32.SetThreadExecutionState(ctypes.c_uint(flags))
        return bool(res)
    except Exception:
        return False


def acquire(display: bool = True) -> bool:
    """Assert awake state on the calling thread (refcounted per thread so nested holds stay active)."""
    depth = _depth()
    ok = set_execution_state(ACTIVE_FLAGS if display else SYSTEM_ONLY_FLAGS)
    _tls.depth = depth + 1
    return ok


def release(force: bool = False) -> bool:
    """Release one awake hold on the calling thread; clears OS state when depth reaches 0 (or force=True)."""
    depth = _depth()
    if force or depth <= 1:
        _tls.depth = 0
        return set_execution_state(IDLE_FLAGS)
    _tls.depth = depth - 1
    return True


def is_enabled() -> bool:
    """Whether the user setting `keep_awake` is enabled (defaults to True)."""
    try:
        return bool(voyager_settings.load().get("keep_awake", True))
    except Exception:
        return True


@contextlib.contextmanager
def hold(display: bool = True, enabled: bool | None = None):
    """Hold the host awake for the duration of a block on the calling thread.

    Safe to call on every platform; releases automatically on normal exit or exception.
    """
    want = is_enabled() if enabled is None else bool(enabled)
    entered = False
    held = False
    if want:
        held = acquire(display=display)
        entered = True
    try:
        yield held
    finally:
        if entered:
            release()


@contextlib.contextmanager
def track_task(name: str):
    """Mark an in-process background task (e.g. report refresh) as active work."""
    key = str(name or "task")
    with _tasks_lock:
        _active_tasks[key] = _active_tasks.get(key, 0) + 1
    try:
        yield
    finally:
        with _tasks_lock:
            n = _active_tasks.get(key, 0) - 1
            if n <= 0:
                _active_tasks.pop(key, None)
            else:
                _active_tasks[key] = n


def in_process_count() -> int:
    with _tasks_lock:
        return sum(_active_tasks.values())


def _is_live_job(job_json: Path, jid: str) -> bool:
    try:
        d = json.loads(job_json.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    status = str(d.get("status") or "").lower()
    if status not in _ACTIVE_STATES:
        return False
    pid = d.get("pid")
    if pid:
        return bool(jobrun.job_process(pid, jid))
    return status == "queued"


def _count_jobs_in_dir(jobs_dir: Path) -> int:
    if not jobs_dir.is_dir():
        return 0
    count = 0
    try:
        entries = list(jobs_dir.iterdir())
    except OSError:
        return 0
    for entry in entries:
        if not entry.is_dir():
            continue
        jf = entry / "job.json"
        if jf.is_file() and _is_live_job(jf, entry.name):
            count += 1
    return count


def _count_active_queries(db_path: Path | None) -> int:
    if not db_path:
        return 0
    p = Path(db_path)
    if not p.is_file():
        return 0
    conn = None
    try:
        uri = f"file:{p.resolve().as_posix()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=1.0)
        row = conn.execute(
            "SELECT COUNT(*) FROM query_executions WHERE status IN ('running', 'pending')"
        ).fetchone()
        return int(row[0]) if row else 0
    except sqlite3.Error:
        return 0
    finally:
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass


def count_active_jobs(
    inv_root: Path | None = None,
    sources_dir: Path | None = None,
    db_path: Path | None = None,
) -> dict:
    """Count all live running/waiting/queued Voyager jobs, profiler jobs, queries, and in-process tasks."""
    inv_jobs = 0
    if inv_root is not None:
        root = Path(inv_root)
        if root.is_dir():
            try:
                for inv in root.iterdir():
                    if inv.is_dir():
                        inv_jobs += _count_jobs_in_dir(inv / "jobs")
            except OSError:
                pass
    profiler_jobs = _count_jobs_in_dir(Path(sources_dir) / "jobs") if sources_dir is not None else 0
    queries = _count_active_queries(db_path)
    in_proc = in_process_count()
    return {
        "jobs": inv_jobs,
        "profiler": profiler_jobs,
        "queries": queries,
        "in_process": in_proc,
        "total": inv_jobs + profiler_jobs + queries + in_proc,
    }


class KeepAwakeMonitor:
    """Long-lived thread monitor that keeps Windows awake while any Voyager job is active.

    Must run on one dedicated thread because Win32 `SetThreadExecutionState(ES_CONTINUOUS | ...)`
    is scoped to the calling thread.
    """

    def __init__(
        self,
        inv_root: Path | None = None,
        sources_dir: Path | None = None,
        db_path: Path | None = None,
        interval: float = 10.0,
        log=None,
        health_tracker=None,
        running=None,
    ):
        self._list_fault = None
        self.running = running                      # lists the live jobs, shown on the console and counted here
        self.inv_root = inv_root
        self.sources_dir = sources_dir
        self.db_path = db_path
        self.interval = max(1.0, float(interval))
        self.log = log
        self.health_tracker = health_tracker
        self.active = False

    def _jobs(self):
        """The live jobs, handed to the console; None when they cannot be listed: they are then counted as before, so
        a fault of the list never lets the laptop sleep."""
        if self.running is None:
            return None
        try:
            rows = self.running()
        except Exception as e:
            if self.log and type(e) is not self._list_fault:        # once per kind, not at every pass
                self.log(f"Listing the running jobs failed: {type(e).__name__}")
            self._list_fault = type(e)
            if self.health_tracker is not None:
                self.health_tracker.record_jobs(None)               # never the rows of an earlier pass
            return None
        self._list_fault = None
        if self.health_tracker is not None:
            self.health_tracker.record_jobs(rows)
        return rows

    def poll_once(self) -> dict:
        enabled = is_enabled()
        supported = is_supported()
        rows = self._jobs()
        if rows is None:
            counts = count_active_jobs(self.inv_root, self.sources_dir, self.db_path)
        else:
            counts = count_active_jobs(None, None, self.db_path)
            counts["profiler"] = sum(1 for r in rows if r["profiler"])
            counts["jobs"] = len(rows) - counts["profiler"]
            counts["total"] += len(rows)
        want = enabled and counts["total"] > 0

        if want:
            ok = set_execution_state(ACTIVE_FLAGS)
            if not self.active:
                self.active = True
                if self.log:
                    self.log(
                        f"Keep-awake ON ({counts['total']} active job(s): "
                        f"inv={counts['jobs']}, profiler={counts['profiler']}, "
                        f"queries={counts['queries']}, tasks={counts['in_process']})"
                        + ("" if ok or not supported else " [OS call returned 0]")
                    )
        else:
            if self.active:
                set_execution_state(IDLE_FLAGS)
                self.active = False
                if self.log:
                    why = "disabled in settings" if not enabled else "no active jobs"
                    self.log(f"Keep-awake OFF ({why})")

        state = {
            "enabled": enabled,
            "supported": supported,
            "active": self.active and (supported or want),
            "holding": self.active and supported,
            "total": counts["total"],
            "jobs": counts["jobs"] + counts["profiler"],
            "queries": counts["queries"],
            "in_process": counts["in_process"],
        }
        if self.health_tracker is not None:
            self.health_tracker.record_keep_awake(state)
        return state

    def run(self, stop_event: threading.Event):
        try:
            while not stop_event.is_set():
                try:
                    self.poll_once()
                except Exception as e:
                    if self.log:
                        self.log(f"Keep-awake check error: {type(e).__name__}: {e}")
                if stop_event.wait(self.interval):
                    break
        finally:
            if self.active:
                set_execution_state(IDLE_FLAGS)
                self.active = False
                if self.health_tracker is not None:
                    self.health_tracker.record_keep_awake({
                        "enabled": is_enabled(),
                        "supported": is_supported(),
                        "active": False,
                        "holding": False,
                        "total": 0,
                        "jobs": 0,
                        "queries": 0,
                        "in_process": 0,
                    })
