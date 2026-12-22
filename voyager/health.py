"""Lightweight in-process server stability and health tracker.

Records HTTP latency/5xx spikes, active Waitress worker saturation, SQLite lock/busy
events, background thread errors, and periodic local self-probe results so both
`monitors/terminal_ui.py` (the main console panel in `run.py`) and `/api/health`
can report stability issues immediately without touching any database.
"""
from __future__ import annotations

import threading
import time
from collections import deque
from datetime import datetime

SLOW_REQUEST_S = 3.0
MAX_ISSUES = 20
RECENT_WINDOW_S = 900.0  # 15 minutes: issues older than this decay from DEGRADED back to HEALTHY


class HealthTracker:
    """Thread-safe ring buffer and counters for local server stability telemetry."""

    def __init__(self, max_threads: int = 24):
        self._lock = threading.Lock()
        self.max_threads = max(1, int(max_threads))
        self.started_at = time.time()
        self.in_flight = 0
        self.peak_in_flight = 0
        self.total_requests = 0
        self.slow_requests = 0
        self.http_5xx = 0
        self.db_locks = 0
        self.probe_ok: bool | None = None
        self.probe_ms: float | None = None
        self.probe_at: float | None = None
        self.probe_failures = 0
        self.probe_error: str = ""
        self.web_thread_alive: bool = True
        self.keep_awake: dict = {"enabled": True, "supported": False, "active": False, "holding": False, "total": 0}
        # The jobs of every investigation with their names: for this console only, never part of snapshot(),
        # which the health page and the beacon read.
        self.jobs: list[dict] | None = None
        self._issues: deque[dict] = deque(maxlen=MAX_ISSUES)
        self._last_high_load_at = 0.0

    def reset(self, max_threads: int | None = None):
        with self._lock:
            if max_threads is not None:
                self.max_threads = max(1, int(max_threads))
            self.started_at = time.time()
            self.in_flight = 0
            self.peak_in_flight = 0
            self.total_requests = 0
            self.slow_requests = 0
            self.http_5xx = 0
            self.db_locks = 0
            self.probe_ok = None
            self.probe_ms = None
            self.probe_at = None
            self.probe_failures = 0
            self.probe_error = ""
            self.web_thread_alive = True
            self.keep_awake = {"enabled": True, "supported": False, "active": False, "holding": False, "total": 0}
            self._issues.clear()
            self._last_high_load_at = 0.0

    def set_max_threads(self, n: int):
        with self._lock:
            self.max_threads = max(1, int(n))

    def _add_issue_locked(self, severity: str, category: str, message: str):
        now = time.time()
        self._issues.appendleft({
            "at": now,
            "time": datetime.fromtimestamp(now).strftime("%H:%M:%S"),
            "severity": severity,   # "warn" | "error"
            "category": category,
            "message": str(message)[:140],
        })

    def record_issue(self, category: str, message: str, severity: str = "warn"):
        with self._lock:
            self._add_issue_locked(severity, category, message)

    def record_db_lock(self, db_name: str, detail: str = ""):
        msg = f"SQLite busy on {db_name}" + (f" ({detail})" if detail else "")
        with self._lock:
            self.db_locks += 1
            self._add_issue_locked("warn", "db_lock", msg)

    def request_start(self) -> float:
        t0 = time.monotonic()
        with self._lock:
            self.in_flight += 1
            if self.in_flight > self.peak_in_flight:
                self.peak_in_flight = self.in_flight
            thresh = max(2, int(self.max_threads * 0.75))
            now = time.time()
            if self.in_flight >= thresh and now - self._last_high_load_at >= 10.0:
                self._last_high_load_at = now
                self._add_issue_locked(
                    "warn", "threads",
                    f"High worker load: {self.in_flight}/{self.max_threads} active requests",
                )
        return t0

    def request_end(self, t0: float, path: str, status_code: int | None):
        dt = max(0.0, time.monotonic() - t0)
        clean_path = str(path or "/").split("?", 1)[0][:80]
        with self._lock:
            self.in_flight = max(0, self.in_flight - 1)
            self.total_requests += 1
            if status_code is not None and int(status_code) >= 500:
                self.http_5xx += 1
                self._add_issue_locked("error", "http_5xx", f"HTTP {int(status_code)} on {clean_path}")
            if dt >= SLOW_REQUEST_S:
                self.slow_requests += 1
                self._add_issue_locked("warn", "slow_req", f"Slow request ({dt:.1f}s): {clean_path}")

    def record_jobs(self, rows: list[dict] | None):
        self.jobs = None if rows is None else list(rows)

    def record_keep_awake(self, state: dict):
        with self._lock:
            self.keep_awake = dict(state or {})

    def record_probe(self, ok: bool, latency_ms: float | None = None, error: str = "", web_alive: bool = True):
        now = time.time()
        with self._lock:
            self.probe_at = now
            self.probe_ok = bool(ok)
            self.probe_ms = round(float(latency_ms), 1) if latency_ms is not None else None
            self.web_thread_alive = bool(web_alive)
            if ok:
                if self.probe_failures > 0:
                    self._add_issue_locked(
                        "warn", "probe",
                        f"Local web server recovered after {self.probe_failures} failed probe(s)",
                    )
                self.probe_failures = 0
                self.probe_error = ""
                if latency_ms is not None and latency_ms >= 2000.0:
                    self._add_issue_locked("warn", "probe", f"Local web probe slow ({latency_ms:.0f}ms)")
            else:
                self.probe_failures += 1
                self.probe_error = str(error or "unreachable")[:100]
                sev = "error" if self.probe_failures >= 2 or not web_alive else "warn"
                self._add_issue_locked("error" if sev == "error" else "warn", "probe",
                                       f"Local web probe failed: {self.probe_error}")

    def snapshot(self) -> dict:
        now = time.time()
        with self._lock:
            issues = list(self._issues)
            recent = [x for x in issues if now - x["at"] <= RECENT_WINDOW_S]
            recent_errors = sum(1 for x in recent if x["severity"] == "error")
            recent_warns = sum(1 for x in recent if x["severity"] != "error")
            if not self.web_thread_alive or (self.probe_ok is False and self.probe_failures >= 2):
                status = "UNSTABLE"
            elif self.probe_ok is False or recent_errors > 0 or self.in_flight >= max(2, int(self.max_threads * 0.75)):
                status = "DEGRADED"
            elif recent_warns > 0:
                status = "DEGRADED"
            else:
                status = "HEALTHY"
            return {
                "status": status,
                "web_thread_alive": self.web_thread_alive,
                "probe_ok": self.probe_ok,
                "probe_ms": self.probe_ms,
                "probe_at": self.probe_at,
                "probe_failures": self.probe_failures,
                "probe_error": self.probe_error,
                "in_flight": self.in_flight,
                "peak_in_flight": self.peak_in_flight,
                "max_threads": self.max_threads,
                "total_requests": self.total_requests,
                "slow_requests": self.slow_requests,
                "http_5xx": self.http_5xx,
                "db_locks": self.db_locks,
                "keep_awake": dict(self.keep_awake),
                "recent_issues": len(recent),
                "issues": issues[:10],
            }


tracker = HealthTracker()
