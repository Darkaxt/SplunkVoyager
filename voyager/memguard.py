"""Process memory safety net for analyzer, top-up, and report worker processes.

Uses Python standard library only (`ctypes` on Windows, `/proc` or `resource` on POSIX) to:
- Size a self-imposed memory ceiling from the machine's physical RAM (with a floor and cap).
- Track peak process RSS per (phase, analyzer) scope.
- Stop a runaway job cleanly with `MemoryLimit` (and record fixed phase/analyzer words, never
  paths or values) before it can exhaust host memory.
"""
from __future__ import annotations

import ast
import ctypes
import functools
import gc
import json
import os
import re
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path

LIMIT_ENV = "VOYAGER_MEMORY_LIMIT_MB"
FLOOR_MB = 1024
CAP_MB = 6144
RAM_FRACTION = 0.35
DEFAULT_POLL_S = 0.5
HARD_GRACE_S = 10.0

ALLOWED_PHASES = frozenset({
    "init", "export", "unit", "local report",
    "anomalies", "auth", "kerberos", "modules",
    "model", "windows", "episodes", "render", "workbook", "analyze", "snapshot",
})
_ANALYZER_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
_OWN_ROOTS = ("voyager", "app", "payload_analyzer")
_FRAME_RE = re.compile(
    r"^(?:voyager|app|payload_analyzer)(?:\.[a-z_][a-z0-9_]{0,47}){0,8}:[A-Za-z_][A-Za-z0-9_]{0,63}:[1-9][0-9]{0,6}$"
)
_REPO_ROOT = Path(__file__).resolve().parent.parent


def safe_phase(phase: str) -> str:
    p = str(phase or "").strip().lower()
    return p if p in ALLOWED_PHASES else "other"


def safe_analyzer(name: str) -> str:
    s = str(name or "").strip()
    return s if _ANALYZER_RE.fullmatch(s) else ""


@functools.lru_cache(maxsize=256)
def _shipped_functions(mod: str) -> frozenset[str]:
    """Functions defined in shipped repository module `mod`, or empty if `mod` is not a shipped file."""
    parts = mod.split(".")
    if not parts or parts[0] not in _OWN_ROOTS:
        return frozenset()
    base = _REPO_ROOT.joinpath(*parts)
    candidates = (base.with_suffix(".py"), base / "__init__.py")
    target = next((p for p in candidates if p.is_file()), None)
    if target is None:
        return frozenset()
    try:
        resolved = target.resolve()
        resolved.relative_to(_REPO_ROOT)
        tree = ast.parse(resolved.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, ValueError, SyntaxError):
        return frozenset()
    return frozenset(
        node.name for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    )


def safe_frame(entry: object) -> str:
    """Validate `module:function:line` against shipped repo files and functions defined in them (A7)."""
    s = str(entry or "").strip()
    if not _FRAME_RE.fullmatch(s):
        return ""
    mod, fn, _ = s.split(":", 2)
    return s if fn in _shipped_functions(mod) else ""


def _shaped_frames(entries: object, limit: int = 5) -> list[str]:
    """Frames that only match the strict pattern: what a tripping process records. No file is read or parsed here,
    as memory is short; `safe_frames` checks membership of our shipped code where the record is received."""
    if not isinstance(entries, (list, tuple)):
        return []
    return [e for e in entries if isinstance(e, str) and _FRAME_RE.fullmatch(e)][:limit]


def safe_frames(entries: object, limit: int = 5) -> list[str]:
    """Return up to `limit` strictly validated shipped `module:function:line` frames."""
    if not isinstance(entries, (list, tuple)):
        return []
    out: list[str] = []
    for item in entries:
        f = safe_frame(item)
        if f:
            out.append(f)
            if len(out) >= limit:
                break
    return out


def _module_from_filename(filename: str) -> str:
    if not filename:
        return ""
    try:
        rel = Path(filename).resolve().relative_to(_REPO_ROOT)
    except (OSError, ValueError):
        return ""
    parts = list(rel.parts)
    if not parts or parts[0] not in _OWN_ROOTS or not parts[-1].endswith(".py"):
        return ""
    parts[-1] = parts[-1][:-3]
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def capture_own_frames(tid: int | None = None, limit: int = 5) -> list[str]:
    """Capture up to `limit` innermost stack frames of thread `tid` belonging to shipped repo code."""
    target = threading.get_ident() if tid is None else tid
    try:
        frame = sys._current_frames().get(target)
    except Exception:
        return []
    out: list[str] = []
    while frame is not None and len(out) < limit:
        code = frame.f_code
        mod = _module_from_filename(code.co_filename)
        if mod and mod != "voyager.memguard":
            cand = f"{mod}:{code.co_name}:{frame.f_lineno}"
            if _FRAME_RE.fullmatch(cand):
                out.append(cand)
        frame = frame.f_back
    return out


class MemoryLimit(MemoryError):
    """Raised when a worker process exceeds its self-imposed memory ceiling."""

    def __init__(self, phase: str = "", analyzer: str = "", rss_mb: int = 0, limit_mb: int = 0):
        self.phase = safe_phase(phase) if phase else ""
        self.analyzer = safe_analyzer(analyzer)
        self.rss_mb = int(rss_mb)
        self.limit_mb = int(limit_mb)
        parts = []
        if self.phase:
            parts.append(f"phase {self.phase}")
        if self.analyzer:
            parts.append(f"analyzer {self.analyzer}")
        detail = "; ".join(parts)
        msg = f"MemoryLimit: {detail}" if detail else "MemoryLimit"
        super().__init__(msg)


# --------------------------------------------------------------------------- OS memory queries (stdlib only)
if os.name == "nt":
    class _MEMORYSTATUSEX(ctypes.Structure):
        _fields_ = [
            ("dwLength", ctypes.c_ulong),
            ("dwMemoryLoad", ctypes.c_ulong),
            ("ullTotalPhys", ctypes.c_ulonglong),
            ("ullAvailPhys", ctypes.c_ulonglong),
            ("ullTotalPageFile", ctypes.c_ulonglong),
            ("ullAvailPageFile", ctypes.c_ulonglong),
            ("ullTotalVirtual", ctypes.c_ulonglong),
            ("ullAvailVirtual", ctypes.c_ulonglong),
            ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
        ]

    class _PROCESS_MEMORY_COUNTERS_EX(ctypes.Structure):
        _fields_ = [
            ("cb", ctypes.c_ulong),
            ("PageFaultCount", ctypes.c_ulong),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
            ("PrivateUsage", ctypes.c_size_t),
        ]

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    _kernel32.GlobalMemoryStatusEx.argtypes = [ctypes.POINTER(_MEMORYSTATUSEX)]
    _kernel32.GlobalMemoryStatusEx.restype = ctypes.c_int

    _psapi = ctypes.WinDLL("psapi", use_last_error=True)
    _psapi.GetProcessMemoryInfo.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_PROCESS_MEMORY_COUNTERS_EX),
        ctypes.c_ulong,
    ]
    _psapi.GetProcessMemoryInfo.restype = ctypes.c_int


def total_physical_mb() -> int:
    """Total physical RAM of this machine in MiB, or 0 if unavailable."""
    if os.name == "nt":
        try:
            st = _MEMORYSTATUSEX()
            st.dwLength = ctypes.sizeof(st)
            if _kernel32.GlobalMemoryStatusEx(ctypes.byref(st)):
                return int(st.ullTotalPhys // 1048576)
        except OSError:
            return 0
        return 0
    try:
        pages = os.sysconf("SC_PHYS_PAGES")
        size = os.sysconf("SC_PAGE_SIZE")
        if pages > 0 and size > 0:
            return int((pages * size) // 1048576)
    except (AttributeError, ValueError, OSError):
        pass
    return 0


def _measure_bytes() -> int:
    """Current process memory footprint in bytes (max of WorkingSetSize and PrivateUsage on Windows)."""
    if os.name == "nt":
        try:
            pmc = _PROCESS_MEMORY_COUNTERS_EX()
            pmc.cb = ctypes.sizeof(pmc)
            if _psapi.GetProcessMemoryInfo(_kernel32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb):
                return int(max(pmc.WorkingSetSize, pmc.PrivateUsage))
        except OSError:
            return 0
        return 0
    try:
        with open("/proc/self/statm", encoding="ascii") as fh:
            parts = fh.read().split()
            if len(parts) >= 2:
                return int(parts[1]) * os.sysconf("SC_PAGE_SIZE")
    except (OSError, ValueError):
        pass
    try:
        import resource
        return int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss) * 1024
    except Exception:
        return 0


def available_physical_mb() -> int:
    """Currently available physical RAM of this machine in MiB, or 0 if unavailable."""
    if os.name == "nt":
        try:
            st = _MEMORYSTATUSEX()
            st.dwLength = ctypes.sizeof(st)
            if _kernel32.GlobalMemoryStatusEx(ctypes.byref(st)):
                return int(st.ullAvailPhys // 1048576)
        except OSError:
            return 0
        return 0
    try:
        with open("/proc/meminfo", encoding="ascii") as fh:
            for line in fh:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        pass
    try:
        import psutil
        return int(psutil.virtual_memory().available // 1048576)
    except Exception:
        return 0


CHILD_POLL_S = 2.0
_CHILD_GUARD = threading.Lock()
_CHILD_TRACK_DEPTH = 0
_CHILD_CACHE_BYTES = 0
_CHILD_CACHE_AT = 0.0


@contextmanager
def track_children():
    """Enable cached descendant-process memory accounting while a ProcessPoolExecutor/child is active."""
    global _CHILD_TRACK_DEPTH, _CHILD_CACHE_BYTES, _CHILD_CACHE_AT
    with _CHILD_GUARD:
        _CHILD_TRACK_DEPTH += 1
    try:
        yield
    finally:
        with _CHILD_GUARD:
            _CHILD_TRACK_DEPTH = max(0, _CHILD_TRACK_DEPTH - 1)
            if _CHILD_TRACK_DEPTH == 0:
                _CHILD_CACHE_BYTES = 0
                _CHILD_CACHE_AT = 0.0


def _children_bytes() -> int:
    """Cached sum of RSS/private footprint across live descendants; skipped when no children are tracked."""
    global _CHILD_CACHE_BYTES, _CHILD_CACHE_AT
    with _CHILD_GUARD:
        if _CHILD_TRACK_DEPTH <= 0:
            return 0
        now = time.monotonic()
        if (now - _CHILD_CACHE_AT) < CHILD_POLL_S:
            return _CHILD_CACHE_BYTES
    try:
        import psutil
        total = 0
        for child in psutil.Process().children(recursive=True):
            try:
                mi = child.memory_info()
                total += int(max(getattr(mi, "rss", 0), getattr(mi, "private", 0)))
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                continue
    except Exception:
        total = 0
    with _CHILD_GUARD:
        _CHILD_CACHE_BYTES = total
        _CHILD_CACHE_AT = time.monotonic()
    return total


def _terminate_children() -> None:
    """Best-effort termination of descendant processes before a hard MemoryLimit exit."""
    try:
        import psutil
        for child in psutil.Process().children(recursive=True):
            try:
                child.terminate()
            except Exception:
                pass
    except Exception:
        pass


def _measure_tree_bytes() -> int:
    """Current process plus all descendant processes memory footprint in bytes."""
    return _measure_bytes() + _children_bytes()


def pool_workers(
    requested: int | None = None,
    *,
    per_worker_mb: int = 512,
    max_workers: int = 4,
    cpu_divisor: int = 1,
) -> int:
    """Bound ProcessPoolExecutor workers so parent + pool children stay within the shared ceiling."""
    g = _ACTIVE
    limit = g.limit_mb if (g is not None and g.limit_mb > 0) else default_limit_mb()
    mem_cap = max(1, limit // max(1, int(per_worker_mb))) if limit > 0 else max_workers
    if requested is not None:
        return max(1, min(int(requested), mem_cap))
    cpus = os.cpu_count() or 2
    cpu_cap = max(1, (cpus // cpu_divisor) if cpu_divisor > 1 else (cpus - 1))
    return max(1, min(max_workers, cpu_cap, mem_cap))


def rss_mb() -> int:
    """Current process RSS / private footprint in MiB."""
    return int(_measure_bytes() // 1048576)


def default_limit_mb(
    total_phys_mb: int | None = None,
    avail_phys_mb: int | None = None,
    *,
    respect_available: bool = True,
) -> int:
    """Default per-worker memory ceiling in MiB: RAM_FRACTION of physical RAM, clamped to [FLOOR_MB, CAP_MB],
    and (when respect_available is True) capped to available RAM minus a safety margin (never below FLOOR_MB)."""
    raw = os.environ.get(LIMIT_ENV)
    if raw is not None and str(raw).strip() != "":
        try:
            v = int(str(raw).strip())
            return max(0, v)
        except ValueError:
            pass
    phys = total_physical_mb() if total_phys_mb is None else int(total_phys_mb)
    base = 2048 if phys <= 0 else max(FLOOR_MB, min(CAP_MB, int(phys * RAM_FRACTION)))
    if not respect_available:
        return base
    avail = available_physical_mb() if avail_phys_mb is None else int(avail_phys_mb)
    if avail > 0:
        margin = min(1024, max(256, int(phys * 0.10))) if phys > 0 else 512
        avail_cap = max(FLOOR_MB, avail - margin)
        return min(base, avail_cap)
    return base


def _inject_exception(tid: int, exc_type: type[BaseException]) -> bool:
    """Best-effort asynchronous exception injection into Python thread `tid`."""
    try:
        res = ctypes.pythonapi.PyThreadState_SetAsyncExc(ctypes.c_ulong(tid), ctypes.py_object(exc_type))
        if res > 1:
            ctypes.pythonapi.PyThreadState_SetAsyncExc(ctypes.c_ulong(tid), None)
            return False
        return res == 1
    except Exception:
        return False


# --------------------------------------------------------------------------- Guard & active scope
_ACTIVE_LOCK = threading.Lock()
_ACTIVE: MemoryGuard | None = None


def current() -> MemoryGuard | None:
    return _ACTIVE


@contextmanager
def scope(phase: str, analyzer: str = ""):
    """Record the current phase and optional analyzer on the active MemoryGuard (no-op if none)."""
    g = _ACTIVE
    if g is None:
        yield
        return
    with g.scope(phase, analyzer):
        yield


def check() -> None:
    """Check the active MemoryGuard synchronously (no-op if none)."""
    g = _ACTIVE
    if g is not None:
        g.check()


class MemoryGuard:
    """Per-worker memory watchdog & per-phase peak RSS tracker."""

    def __init__(
        self,
        limit_mb: int | None = None,
        *,
        poll_s: float = DEFAULT_POLL_S,
        on_limit=None,
        inject_async: bool = True,
        hard_grace_s: float | None = HARD_GRACE_S,
    ):
        self.limit_mb = default_limit_mb() if limit_mb is None else max(0, int(limit_mb))
        self.fixed_limit_mb = default_limit_mb(respect_available=False) if limit_mb is None else self.limit_mb
        self.limit_lowered = bool(self.limit_mb > 0 and self.limit_mb < self.fixed_limit_mb)
        self.limit_bytes = self.limit_mb * 1048576
        self.poll_s = max(0.01, float(poll_s))
        self.on_limit = on_limit
        self.inject_async = bool(inject_async)
        self.hard_grace_s = hard_grace_s

        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._main_tid = threading.get_ident()
        self._prev_active: MemoryGuard | None = None

        self.phase: str = "init"
        self.analyzer: str = ""
        self.peak_mb: int = 0
        self.peaks: dict[str, int] = {}
        self._cpu_start: float | None = None
        self.cpu_s: float = 0.0
        self.phase_cpu_s: dict[str, float] = {}
        self._scope_stack: list[tuple[str, float]] = []
        self.tripped: tuple[str, str, int, int] | None = None
        self.trip_frames: list[str] = []
        self._tripped_at: float | None = None

    def refresh_limit(self) -> int:
        """Re-evaluate the ceiling against currently available RAM (e.g. right after heavy-slot admission)."""
        lim = default_limit_mb()
        fixed = default_limit_mb(respect_available=False)
        with self._lock:
            self.limit_mb = lim
            self.fixed_limit_mb = fixed
            self.limit_lowered = bool(lim > 0 and lim < fixed)
            self.limit_bytes = lim * 1048576
        return lim

    def _scope_key(self, phase: str, analyzer: str) -> str:
        return f"{phase}:{analyzer}" if analyzer else phase

    def sample(self) -> int:
        """Measure current process-tree footprint in bytes and update peak_mb and per-scope peaks."""
        used = _measure_tree_bytes()
        mb = int(used // 1048576)
        with self._lock:
            if mb > self.peak_mb:
                self.peak_mb = mb
            key = self._scope_key(self.phase, self.analyzer)
            if mb > self.peaks.get(key, 0):
                self.peaks[key] = mb
        return used

    def _note_frames(self) -> None:
        """Best effort, only once the limit is in force: a failure here must never weaken it."""
        try:
            self.trip_frames = capture_own_frames(self._main_tid, limit=5)
        except Exception:                       # MemoryError included
            pass

    def _trip(self, used_mb: int) -> None:
        with self._lock:
            if self.tripped is not None:
                return
            phase, analyzer = self.phase, self.analyzer
            self.tripped = (phase, analyzer, used_mb, self.limit_mb)
            self._tripped_at = time.monotonic()
        self._note_frames()
        if self.on_limit is not None:
            try:
                self.on_limit(phase, analyzer, used_mb, self.limit_mb)
            except Exception:
                pass
        if self.inject_async:
            _inject_exception(self._main_tid, MemoryLimit)

    def check(self) -> None:
        """Raise MemoryLimit if tripped or if current usage exceeds the ceiling."""
        with self._lock:
            trip = self.tripped
        if trip is not None:
            raise MemoryLimit(*trip)
        used = self.sample()
        if self.limit_bytes and used > self.limit_bytes:
            gc.collect()
            used = self.sample()
            if used > self.limit_bytes:
                mb = int(used // 1048576)
                with self._lock:
                    phase, analyzer = self.phase, self.analyzer
                    first = self.tripped is None
                    if first:
                        self.tripped = (phase, analyzer, mb, self.limit_mb)
                        self._tripped_at = time.monotonic()
                if first:
                    self._note_frames()
                if self.on_limit is not None:
                    try:
                        self.on_limit(phase, analyzer, mb, self.limit_mb)
                    except Exception:
                        pass
                raise MemoryLimit(phase, analyzer, mb, self.limit_mb)

    @contextmanager
    def scope(self, phase: str, analyzer: str = ""):
        p = safe_phase(phase)
        a = safe_analyzer(analyzer)
        key = self._scope_key(p, a)
        t0 = time.process_time()
        entry = (key, t0)
        with self._lock:
            prev_p, prev_a = self.phase, self.analyzer
            self.phase, self.analyzer = p, a
            self._scope_stack.append(entry)
        self.sample()
        try:
            self.check()
            yield
        finally:
            dt = max(0.0, time.process_time() - t0)
            self.sample()
            with self._lock:
                for i in range(len(self._scope_stack) - 1, -1, -1):
                    if self._scope_stack[i] is entry:
                        del self._scope_stack[i]
                        break
                self.phase_cpu_s[key] = self.phase_cpu_s.get(key, 0.0) + dt
                self.phase, self.analyzer = prev_p, prev_a

    def _watch(self) -> None:
        while not self._stop.wait(self.poll_s):
            used = self.sample()
            if not self.limit_bytes:
                continue
            with self._lock:
                trip = self.tripped
                tripped_at = self._tripped_at
            if trip is not None:
                if self.inject_async and self.hard_grace_s is not None and tripped_at is not None:
                    if time.monotonic() - tripped_at >= self.hard_grace_s:
                        _terminate_children()
                        os._exit(137)
                continue
            if used > self.limit_bytes:
                gc.collect()
                used = self.sample()
                if used > self.limit_bytes:
                    self._trip(int(used // 1048576))

    def start(self) -> MemoryGuard:
        global _ACTIVE
        with _ACTIVE_LOCK:
            self._prev_active = _ACTIVE
            _ACTIVE = self
        self._cpu_start = time.process_time()
        self.sample()
        self._stop.clear()
        self._thread = threading.Thread(target=self._watch, name="voyager-memguard", daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        global _ACTIVE
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=1.0)
            self._thread = None
        if self._cpu_start is not None:
            self.cpu_s = max(self.cpu_s, time.process_time() - self._cpu_start)
            self._cpu_start = None
        self.sample()
        with _ACTIVE_LOCK:
            if _ACTIVE is self:
                _ACTIVE = self._prev_active
            self._prev_active = None

    def summary(self) -> dict:
        with self._lock:
            now_cpu = time.process_time() if (self._cpu_start is not None or self._scope_stack) else None
            cpu = self.cpu_s
            if self._cpu_start is not None and now_cpu is not None:
                cpu = max(cpu, now_cpu - self._cpu_start)
            phase_cpu = dict(self.phase_cpu_s)
            if now_cpu is not None:
                for s_key, s_t0 in self._scope_stack:
                    phase_cpu[s_key] = phase_cpu.get(s_key, 0.0) + max(0.0, now_cpu - s_t0)
            out: dict = {
                "peak_rss_mb": int(self.peak_mb),
                "phase_rss_mb": dict(self.peaks),
                "cpu_s": round(max(0.0, cpu), 1),
                "phase_cpu_s": {k: round(v, 1) for k, v in phase_cpu.items()},
                "limit_mb": int(self.limit_mb),
            }
            if self.limit_lowered:
                out["limit_lowered"] = True
            if self.tripped is not None:
                out["limit_phase"] = self.tripped[0]
                out["limit_analyzer"] = self.tripped[1]
                lf = _shaped_frames(self.trip_frames)
                if lf:
                    out["limit_frames"] = lf
            return out

    def write_sidecar(self, stage_file: str | Path | None) -> None:
        """Write memguard.json beside VOYAGER_STAGE_FILE so jobrun.py can merge peak RSS & MemoryLimit info."""
        if not stage_file:
            return
        try:
            p = Path(stage_file).with_name("memguard.json")
            tmp = p.with_name("memguard.json.tmp")
            tmp.write_text(json.dumps(self.summary(), sort_keys=True), encoding="utf-8")
            os.replace(tmp, p)
        except OSError:
            pass

    def __enter__(self) -> MemoryGuard:
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()
