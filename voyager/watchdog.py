"""Supervisor-side hang and memory watchdog for the SplunkVoyager web server process.

Watches the child server process from `run.py`'s supervisor loop without touching detached job runners:
- Memory ceiling: reuses `voyager.memguard.default_limit_mb()` (including `VOYAGER_MEMORY_LIMIT_MB`),
  measuring only the server process's own RSS for consecutive samples.
- Unresponsive server: probes `GET /api/health` on the local loopback address (bypassing system
  proxies; any HTTP status response, including 401/403, proves the server is alive). Counts only
  completed failed probes after the server has answered at least once, so slow responses and
  laptop suspend/resume cycles do not trip a false restart.
- Records only fixed-word state (`reason`, UTC `at`, integer `count`) for the status issue.
"""
from __future__ import annotations

import http.client
import json
import subprocess
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import psutil

from voyager import common, memguard, voyager_settings

REASONS = frozenset({"memory", "unresponsive"})
POLL_INTERVAL_S = 15.0
PROBE_TIMEOUT_S = 5.0
MEMORY_CONSECUTIVE = 4
UNRESPONSIVE_WINDOW_S = 600.0
UNRESPONSIVE_FAILURES = max(1, int(UNRESPONSIVE_WINDOW_S // POLL_INTERVAL_S))
INTERRUPT_GRACE_S = 30.0
RAPID_WINDOW_S = 1800.0
BACKOFF_BASE_S = 5.0
BACKOFF_MAX_S = 300.0
STATE_FILENAME = "watchdog_state.json"


def state_path() -> Path:
    return voyager_settings.SETTINGS_PATH.parent / STATE_FILENAME


def memory_limit_mb() -> int:
    """Server RSS ceiling in MiB: fixed share of physical RAM (ignoring transient free RAM) and env override."""
    return memguard.default_limit_mb(respect_available=False)


def _utc(value) -> str:
    try:
        stamp = (
            datetime.fromtimestamp(value, timezone.utc)
            if type(value) in (int, float)
            else datetime.fromisoformat(value)
        )
        return stamp.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    except (TypeError, ValueError, OverflowError, OSError):
        return "unknown"


def _server_process(pid: int) -> psutil.Process | None:
    """Resolve the actual server Process for `pid`, following a Windows venv redirector if present."""
    try:
        proc = psutil.Process(int(pid))
    except psutil.Error:
        return None
    for _ in range(2):
        try:
            parent_args = proc.cmdline()[1:]
            children = proc.children()
        except psutil.Error:
            return proc
        matched = None
        for child in children:
            try:
                if child.cmdline()[1:] == parent_args:
                    if matched is not None:
                        return proc
                    matched = child
            except psutil.Error:
                continue
        if matched is None:
            return proc
        proc = matched
    return proc


def process_rss_mb(pid: int) -> int | None:
    """Own memory footprint of the server process in MiB (max of RSS and private bytes, never children)."""
    proc = _server_process(pid)
    if proc is None:
        return None
    try:
        info = proc.memory_info()
        used = max(int(info.rss), int(getattr(info, "private", 0) or 0))
        return int(used // 1048576)
    except psutil.Error:
        return None


def probe_health(host: str, port: int, timeout: float = PROBE_TIMEOUT_S) -> bool:
    """Return True if the local server answers HTTP on `/api/health` (including 401/403)."""
    if not port:
        return False
    url = f"http://{host}:{port}/api/health"
    req = urllib.request.Request(url, method="GET")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            resp.read(64)
        return True
    except urllib.error.HTTPError as err:
        try:
            err.read(64)
            err.close()
        except Exception:
            pass
        return True
    except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException):
        return False


def terminate_server_only(proc_handle, *, grace_s: float = 5.0) -> None:
    """End only the server process (never its detached children or process group)."""
    target = _server_process(proc_handle.pid)
    if target is not None and target.pid != proc_handle.pid:
        try:
            target.terminate()
        except psutil.NoSuchProcess:
            pass
        except psutil.Error:
            pass
        try:
            target.wait(timeout=grace_s)
        except psutil.TimeoutExpired:
            try:
                target.kill()
                target.wait(timeout=3.0)
            except psutil.Error:
                pass
        except psutil.Error:
            pass
        try:
            proc_handle.wait(timeout=grace_s)
            return
        except subprocess.TimeoutExpired:
            pass
    try:
        proc_handle.terminate()
    except OSError:
        pass
    try:
        proc_handle.wait(timeout=grace_s)
    except subprocess.TimeoutExpired:
        try:
            proc_handle.kill()
            proc_handle.wait(timeout=5.0)
        except OSError:
            pass


def _finish_terminate(terminate_fn, proc_handle) -> bool:
    """Run `terminate_fn(proc_handle)` to completion even if Ctrl+C arrives mid-call."""
    got_interrupt = False
    while True:
        try:
            terminate_fn(proc_handle)
            return got_interrupt
        except KeyboardInterrupt:
            got_interrupt = True


def wait_or_trip(
    proc_handle,
    *,
    host: str,
    port: int,
    poll_interval_s: float = POLL_INTERVAL_S,
    probe_timeout_s: float = PROBE_TIMEOUT_S,
    memory_consecutive: int = MEMORY_CONSECUTIVE,
    unresponsive_failures: int = UNRESPONSIVE_FAILURES,
    interrupt_grace_s: float = INTERRUPT_GRACE_S,
    rss_fn=process_rss_mb,
    probe_fn=probe_health,
    terminate_fn=terminate_server_only,
    monotonic_fn=time.monotonic,
) -> tuple[int | None, str | None]:
    """Wait for `proc_handle` while watching its own memory and `/api/health` liveness.

    Returns `(returncode, reason)` where `reason` is `'memory'`, `'unresponsive'`, or `None`
    when the child exited on its own or was closed after Ctrl+C.
    """
    mem_hits = 0
    ever_answered = False
    probe_fails = 0
    interrupted = False
    interrupt_deadline: float | None = None
    next_wait = max(0.0, float(poll_interval_s))

    while True:
        try:
            if interrupted:
                remaining = max(0.0, (interrupt_deadline or 0.0) - monotonic_fn())
                if remaining <= 0.0:
                    print("[watchdog] closing unresponsive server after Ctrl+C", flush=True)
                    _finish_terminate(terminate_fn, proc_handle)
                    return 0, None
                try:
                    proc_handle.wait(timeout=min(1.0, remaining))
                    return 0, None
                except subprocess.TimeoutExpired:
                    continue

            try:
                rc = proc_handle.wait(timeout=next_wait)
                return rc, None
            except subprocess.TimeoutExpired:
                pass

            t0 = monotonic_fn()
            limit_mb = memory_limit_mb()
            if limit_mb > 0:
                rss = rss_fn(proc_handle.pid)
                if rss is not None and rss > limit_mb:
                    mem_hits += 1
                    if mem_hits >= memory_consecutive:
                        got_int = _finish_terminate(terminate_fn, proc_handle)
                        return (0, None) if got_int else (proc_handle.returncode, "memory")
                else:
                    mem_hits = 0

            if probe_fn(host, port, probe_timeout_s):
                ever_answered = True
                probe_fails = 0
            elif ever_answered:
                probe_fails += 1
                if probe_fails >= unresponsive_failures:
                    got_int = _finish_terminate(terminate_fn, proc_handle)
                    return (0, None) if got_int else (proc_handle.returncode, "unresponsive")

            elapsed = max(0.0, monotonic_fn() - t0)
            next_wait = max(0.0, float(poll_interval_s) - elapsed)
        except KeyboardInterrupt:
            if not interrupted:
                interrupted = True
                interrupt_deadline = monotonic_fn() + max(0.0, float(interrupt_grace_s))
            else:
                print("[watchdog] closing server after second Ctrl+C", flush=True)
                _finish_terminate(terminate_fn, proc_handle)
                return 0, None


class RestartBackoff:
    """Growing delay when watchdog restarts happen repeatedly within `rapid_window_s`."""

    def __init__(
        self,
        *,
        rapid_window_s: float = RAPID_WINDOW_S,
        base_s: float = BACKOFF_BASE_S,
        max_s: float = BACKOFF_MAX_S,
        monotonic_fn=time.monotonic,
    ):
        self.rapid_window_s = float(rapid_window_s)
        self.base_s = float(base_s)
        self.max_s = float(max_s)
        self._monotonic = monotonic_fn
        self._last_at: float | None = None
        self._streak = 0

    def next_delay(self) -> float:
        now = self._monotonic()
        if self._last_at is not None and (now - self._last_at) <= self.rapid_window_s:
            self._streak += 1
            delay = min(self.max_s, self.base_s * (2 ** (self._streak - 2)))
        else:
            self._streak = 1
            delay = 0.0
        self._last_at = now
        return delay


def sleep_interruptible(seconds: float) -> None:
    if seconds > 0:
        time.sleep(seconds)


def record_restart(reason: str, *, path: Path | None = None, now: float | None = None) -> dict:
    """Persist the last watchdog restart with fixed-word reason, UTC timestamp, and total count."""
    if reason not in REASONS:
        raise ValueError(f"invalid watchdog reason: {reason!r}")
    p = state_path() if path is None else Path(path)
    prev_count = 0
    try:
        existing = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(existing, dict) and type(existing.get("count")) is int and existing["count"] > 0:
            prev_count = existing["count"]
    except (OSError, ValueError):
        pass
    data = {
        "reason": reason,
        "at": _utc(time.time() if now is None else now),
        "count": prev_count + 1,
    }
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        common.write_json_atomic(p, data)
    except OSError:
        pass
    return data


def status_line(path: Path | None = None) -> str:
    """One allowlisted fixed-word line for the status issue, or '' when no valid restart is recorded."""
    p = state_path() if path is None else Path(path)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ""
    if not isinstance(data, dict):
        return ""
    reason = data.get("reason")
    count = data.get("count")
    if reason not in REASONS or type(count) is not int or count <= 0:
        return ""
    return f"Watchdog: last restart {reason}; at {_utc(data.get('at'))}; count {count}"
