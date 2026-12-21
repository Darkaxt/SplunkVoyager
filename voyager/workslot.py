"""Installation-wide coordination for heavy local work and concurrent Splunk searches.

No daemon, no external dependency: uses OS file locks (byte range at `_LOCK_AT` on Windows,
`flock` elsewhere) so a killed holder frees its slot at once and detached runners across app
versions share the same coordination files.

Lock acquisition order (strict partial order; no cycle possible):
1. Per-job attempt lock:    `entities/topup/<jid>/topup.lock`
2. Machine top-up lock:     `<inv_root>/.topup.lock` (non-blocking retry with #3; never held
                            while waiting for #3)
3. Per-investigation locks: `<inv>/.<lock>.lock` (`.entities.lock`, `.network:<jid>.lock`,
                            `.structure.lock`), `<inv>/compact.lock` (non-blocking),
                            `<inv>/.rebuild-worker.lock`
4. Global heavy slot:       `<inv_root>/.heavy-slot.lock` (plus short-lived `.heavy-slot-queue.lock`
                            held only during millisecond read-modify-write of the queue JSON)
5. Short-lived leaf locks:  `<job_dir>/job.json.lock`, `<inv_root>/.{slug}.job-admission.lock`
                            (NEVER held while waiting for #4)
6. Per-case result access:  `<inv_root>/.{slug}.result-access.lock` — server threads and page
                            handlers (e.g. `digest_tick`, PDF export) NEVER block on #4 while
                            holding #6; they try #4 non-blockingly and defer if busy.
                            `prepare_rebuild_job` drains #6 BEFORE #4 is acquired.
7. Global search slots:     `<inv_root>/.search-slots/slot-<i>.lock` — independent of #4;
                            non-blocking try-acquire per poll cycle, never waits while holding #4.

A process may hold its investigation locks (#1-#3) and then wait for #4, but a holder of #4
never waits for #1-#3 or #6.
"""
from __future__ import annotations

import json
import os
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

from voyager import common, jobrun, memguard

SLOT_DIR_ENV = "VOYAGER_WORKSLOT_DIR"
HELD_ENV = "VOYAGER_WORKSLOT_HELD"
JOB_DIR_ENV = "VOYAGER_JOB_DIR"
PRIORITY_ENV = "VOYAGER_WORKSLOT_PRIORITY"
INV_ENV = "VOYAGER_WORKSLOT_INV"
INV_NAME_ENV = "VOYAGER_WORKSLOT_INV_NAME"
MIN_FREE_RAM_ENV = "VOYAGER_MIN_FREE_RAM_MB"
PROMOTE_AFTER_ENV = "VOYAGER_WORKSLOT_PROMOTE_S"

MAX_USER_STREAK = 3
DEFAULT_PROMOTE_AFTER_S = 600.0
DEFAULT_POLL_S = 0.25
LOW_MEM_REFRESH_S = 30.0

ALLOWED_KINDS = frozenset({
    "report", "network", "compact", "rebuild", "topup",
    "digest", "structure", "analyzer", "heavy",
})
_KIND_LABELS = {
    "report": "the report",
    "network": "the network analysis",
    "compact": "storage compaction",
    "rebuild": "the rebuild",
    "topup": "the update",
    "digest": "the digest analysis",
    "structure": "log structure analysis",
    "analyzer": "the analysis",
    "heavy": "heavy work",
}

_LOCAL_GUARD = threading.Lock()
_HELD_OWNER_TID: int | None = None
_HELD_DEPTH = 0
_HELD_TOKEN = ""


def current_token() -> str:
    """Return the active heavy-slot token ONLY for the thread that owns it (or inherited via env)."""
    tid = threading.get_ident()
    with _LOCAL_GUARD:
        if _HELD_OWNER_TID == tid and _HELD_DEPTH > 0:
            return _HELD_TOKEN
    return os.environ.get(HELD_ENV) or ""


class SlotBusy(RuntimeError):
    """Non-blocking heavy slot acquisition failed because the slot is busy or free RAM is low."""


def safe_kind(kind: str | None) -> str:
    k = str(kind or "").strip().lower()
    return k if k in ALLOWED_KINDS else "heavy"


def _prio_num(priority: str | int | None) -> int:
    if isinstance(priority, int):
        return 0 if priority <= 0 else 1
    p = str(priority or "").strip().lower()
    return 1 if p in ("background", "bg", "1") else 0


def slot_dir(path: str | Path | None = None) -> Path:
    """Resolve the installation's coordination root (`<data>/investigations`)."""
    if path is not None:
        p = Path(path).resolve()
        for cand in (p, *p.parents):
            if (cand / "investigation.json").is_file():
                return cand.parent
        return p
    env_dir = os.environ.get(SLOT_DIR_ENV)
    if env_dir:
        return Path(env_dir)
    from voyager import voyager_settings
    return Path(voyager_settings.SETTINGS_PATH).resolve().parent / "investigations"


def infer_slot_dir(hint: str | Path | None = None) -> Path:
    """Infer `<data>/investigations` from a file/dir inside an investigation, else fall back to env/settings."""
    if hint is not None:
        p = Path(hint).resolve()
        for cand in (p, *p.parents):
            if (cand / "investigation.json").is_file():
                return cand.parent
    return slot_dir(None)


def step_heavy_kind(argv) -> str | None:
    """Return the heavy work kind for a pure heavy job step argv, or None for light/mixed steps."""
    if not argv:
        return None
    parts = [str(a) for a in argv]
    if "voyager.analyzers.run" in parts:
        return "report" if "incident" in parts else "analyzer"
    if "voyager.network_feed" in parts:
        idx = parts.index("voyager.network_feed")
        sub = parts[idx + 1] if idx + 1 < len(parts) else ""
        if sub in ("merge", "analyse", "view", "iocs", "refresh", "compress"):
            return "network"
        return None
    if "voyager.attack_store" in parts:
        return "network"
    if "app.services.attack_map" in parts:
        return "network"
    if "voyager.storage_compact" in parts:
        return "compact"
    if "voyager.sources.structure_job" in parts:
        return "structure"
    if any(Path(a).name == "report_builder.py" for a in parts[1:3]):
        return "network"
    return None


def min_free_ram_mb() -> int:
    """Minimum available physical RAM (MiB) required before starting heavy local work (0 disables)."""
    raw = os.environ.get(MIN_FREE_RAM_ENV)
    if raw is not None and str(raw).strip() != "":
        try:
            return max(0, int(str(raw).strip()))
        except ValueError:
            pass
    phys = memguard.total_physical_mb()
    if phys <= 0:
        return 512
    return min(1024, max(256, int(phys * 0.10)))


def _promote_after_s() -> float:
    raw = os.environ.get(PROMOTE_AFTER_ENV)
    if raw is not None and str(raw).strip() != "":
        try:
            return max(0.0, float(str(raw).strip()))
        except ValueError:
            pass
    return DEFAULT_PROMOTE_AFTER_S


def _pid_live(pid: int | None, started: float | None = None) -> bool:
    if not pid or not jobrun.pid_alive(pid):
        return False
    if started is not None:
        ct = jobrun.ctime(pid)
        if ct is not None and abs(ct - float(started)) >= 0.01:
            return False
    return True


def _lock_path(root: Path) -> Path:
    return root / ".heavy-slot.lock"


def _queue_path(root: Path) -> Path:
    return root / ".heavy-slot-queue.json"


def _read_holder(root: Path) -> dict:
    try:
        raw = _lock_path(root).read_text(encoding="utf-8").strip()
        if not raw:
            return {}
        data = json.loads(raw)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_holder(fd: int, info: dict) -> None:
    payload = json.dumps(info, sort_keys=True).encode("utf-8")
    os.lseek(fd, 0, os.SEEK_SET)
    os.ftruncate(fd, 0)
    os.write(fd, payload)


def _try_lock_file(path: Path) -> int | None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_CREAT | os.O_RDWR)
    if not jobrun._try_lock(fd):
        os.close(fd)
        return None
    return fd


def _unlock_file(fd: int, *, clear: bool = True) -> None:
    try:
        if clear:
            os.lseek(fd, 0, os.SEEK_SET)
            os.ftruncate(fd, 0)
        jobrun._unlock(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _inherited_held(root: Path) -> bool:
    tok = os.environ.get(HELD_ENV) or ""
    if not tok:
        return False
    holder = _read_holder(root)
    return bool(holder.get("token") == tok and _pid_live(holder.get("pid"), holder.get("pid_ctime")))


def _prune_waiters(entries: list[dict]) -> list[dict]:
    return [e for e in entries if isinstance(e, dict) and _pid_live(e.get("pid"), e.get("pid_ctime"))]


def _read_queue(root: Path) -> dict:
    data = jobrun.optional(_queue_path(root))
    waiters = data.get("waiters") if isinstance(data.get("waiters"), list) else []
    streak = data.get("user_streak") if type(data.get("user_streak")) is int else 0
    return {"waiters": _prune_waiters(waiters), "user_streak": max(0, streak)}


def _modify_queue(root: Path, fn):
    qpath = _queue_path(root)
    qpath.parent.mkdir(parents=True, exist_ok=True)
    with jobrun.locked(qpath):
        state = _read_queue(root)
        res = fn(state)
        common.write_json_atomic(qpath, state)
        return res


def _next_waiter_id(state: dict, now_t: float) -> str | None:
    waiters = state["waiters"]
    if not waiters:
        return None
    promote_s = _promote_after_s()
    bg = [w for w in waiters if _prio_num(w.get("priority")) == 1]
    if bg and state.get("user_streak", 0) >= MAX_USER_STREAK:
        bg.sort(key=lambda w: (float(w.get("enqueued") or 0.0), str(w.get("id") or "")))
        return bg[0].get("id")

    def sort_key(w: dict):
        enq = float(w.get("enqueued") or 0.0)
        prio = _prio_num(w.get("priority"))
        if prio == 1 and (now_t - enq) >= promote_s:
            prio = 0
        return (prio, enq, str(w.get("id") or ""))

    ordered = sorted(waiters, key=sort_key)
    return ordered[0].get("id")


def _format_wait_reason(holder: dict, my_inv: str) -> str:
    kind = safe_kind(holder.get("kind"))
    label = _KIND_LABELS.get(kind, "heavy work")
    h_inv = str(holder.get("inv") or "")
    h_name = str(holder.get("inv_name") or "").strip()
    if h_inv and my_inv and h_inv == my_inv:
        return f"Waiting for {label} of this investigation"
    if h_name:
        return f"Waiting for {label} of {h_name}"
    return f"Waiting for {label} of another investigation"


def _set_job_waiting(job_dir: Path | None, reason: str | None, wait_kind: str | None) -> None:
    if job_dir is None:
        return
    jpath = Path(job_dir) / "job.json"
    if not jpath.is_file():
        return
    try:
        def _upd(d):
            if reason is not None:
                if d.get("status") in ("running", "waiting"):
                    d["status"] = "waiting"
                    d["waiting_reason"] = reason
                    d["waiting_kind"] = wait_kind
            else:
                if d.get("status") == "waiting" and d.get("waiting_kind") in ("heavy_slot", "low_memory"):
                    d["status"] = "running"
                d.pop("waiting_reason", None)
                d.pop("waiting_kind", None)
        jobrun.modify(jpath, _upd)
    except OSError:
        pass


def _try_claim_slot(sroot: Path, holder_info: dict) -> int | None:
    """Atomically claim thread-local ownership and the OS lock; returns fd or None if busy."""
    global _HELD_OWNER_TID, _HELD_DEPTH, _HELD_TOKEN
    tid = threading.get_ident()
    with _LOCAL_GUARD:
        if _HELD_OWNER_TID is not None:
            return None
        fd = _try_lock_file(_lock_path(sroot))
        if fd is None:
            return None
        _HELD_OWNER_TID = tid
        _HELD_DEPTH = 1
        _HELD_TOKEN = holder_info["token"]
    _write_holder(fd, holder_info)
    return fd


def _release_claimed_slot(fd: int) -> None:
    global _HELD_OWNER_TID, _HELD_DEPTH, _HELD_TOKEN
    with _LOCAL_GUARD:
        _HELD_DEPTH = max(0, _HELD_DEPTH - 1)
        if _HELD_DEPTH == 0:
            _HELD_OWNER_TID = None
            _HELD_TOKEN = ""
    _unlock_file(fd, clear=True)


def _acquire_nonblocking(sroot: Path, holder_info: dict, inv: str) -> int:
    min_mb = min_free_ram_mb()
    avail = memguard.available_physical_mb()
    if min_mb > 0 and avail > 0 and avail < min_mb:
        raise SlotBusy(f"Waiting for free memory ({avail} MB free, need {min_mb} MB)")
    if _read_queue(sroot)["waiters"]:
        raise SlotBusy("Another heavy job is queued")
    fd = _try_claim_slot(sroot, holder_info)
    if fd is None:
        raise SlotBusy(_format_wait_reason(_read_holder(sroot), inv))
    return fd


def _acquire_blocking(
    sroot: Path,
    holder_info: dict,
    *,
    prio: int,
    inv: str,
    jdir: Path | None,
    stop,
    on_wait,
    poll_s: float,
) -> int:
    wid = f"{holder_info['pid']}-{uuid.uuid4().hex[:8]}"
    entry = {
        "id": wid, "pid": holder_info["pid"], "pid_ctime": holder_info["pid_ctime"],
        "priority": prio, "enqueued": time.time(), "kind": holder_info["kind"],
        "inv": inv, "waiting_for": "slot",
    }
    _modify_queue(sroot, lambda st: st["waiters"].append(entry))
    last_kind: str | None = None
    last_reason: str | None = None
    last_mem_refresh = 0.0
    set_waiting = False
    fd = None
    try:
        while True:
            if stop is not None:
                why = stop()
                if why:
                    raise SlotBusy(str(why))
            min_mb = min_free_ram_mb()
            avail = memguard.available_physical_mb()
            if min_mb > 0 and avail > 0 and avail < min_mb:
                now_mono = time.monotonic()
                if last_kind != "low_memory" or (now_mono - last_mem_refresh) >= LOW_MEM_REFRESH_S:
                    reason = f"Waiting for free memory ({avail} MB free, need {min_mb} MB)"
                    if last_kind != "low_memory":
                        _modify_queue(sroot, lambda st: [
                            w.update(waiting_for="memory") for w in st["waiters"] if w.get("id") == wid
                        ])
                    _set_job_waiting(jdir, reason, "low_memory")
                    set_waiting = True
                    if on_wait is not None:
                        on_wait(reason, "low_memory")
                    last_kind = "low_memory"
                    last_reason = reason
                    last_mem_refresh = now_mono
                time.sleep(poll_s)
                continue

            if _next_waiter_id(_read_queue(sroot), time.time()) == wid:
                fd = _try_claim_slot(sroot, holder_info)
                if fd is not None:
                    def _claim(st):
                        st["waiters"] = [w for w in st["waiters"] if w.get("id") != wid]
                        has_bg = any(_prio_num(w.get("priority")) == 1 for w in st["waiters"])
                        if prio == 1:
                            st["user_streak"] = 0
                        elif has_bg:
                            st["user_streak"] = st.get("user_streak", 0) + 1
                    _modify_queue(sroot, _claim)
                    if set_waiting:
                        _set_job_waiting(jdir, None, None)
                    return fd

            reason = _format_wait_reason(_read_holder(sroot), inv)
            if last_kind != "heavy_slot" or reason != last_reason:
                if last_kind != "heavy_slot":
                    _modify_queue(sroot, lambda st: [
                        w.update(waiting_for="slot") for w in st["waiters"] if w.get("id") == wid
                    ])
                _set_job_waiting(jdir, reason, "heavy_slot")
                set_waiting = True
                if on_wait is not None:
                    on_wait(reason, "heavy_slot")
                last_kind = "heavy_slot"
                last_reason = reason
            time.sleep(poll_s)
    except BaseException:
        if fd is not None:
            _release_claimed_slot(fd)
        else:
            try:
                _modify_queue(sroot, lambda st: st.__setitem__(
                    "waiters", [w for w in st["waiters"] if w.get("id") != wid]
                ))
            except OSError:
                pass
        raise


@contextmanager
def heavy_slot(
    root: str | Path | None = None,
    *,
    kind: str = "heavy",
    priority: str | int | None = None,
    inv: str = "",
    inv_name: str = "",
    job: str = "",
    blocking: bool = True,
    stop=None,
    on_wait=None,
    poll_s: float = DEFAULT_POLL_S,
    job_dir: str | Path | None = None,
):
    """Serialize heavy local work across all investigations and processes of this installation.
    Yields the holder token (to pass explicitly via HELD_ENV only to the holder's own child)."""
    global _HELD_DEPTH
    sroot = slot_dir(root)
    tid = threading.get_ident()
    with _LOCAL_GUARD:
        if _HELD_OWNER_TID == tid and _HELD_DEPTH > 0:
            _HELD_DEPTH += 1
            reenter_tok = _HELD_TOKEN
        else:
            reenter_tok = ""
    if reenter_tok:
        try:
            yield reenter_tok
        finally:
            with _LOCAL_GUARD:
                _HELD_DEPTH -= 1
        return
    if _inherited_held(sroot):
        yield os.environ.get(HELD_ENV) or ""
        return

    skind = safe_kind(kind)
    prio = _prio_num(priority if priority is not None else os.environ.get(PRIORITY_ENV, "user"))
    inv = inv or os.environ.get(INV_ENV, "")
    inv_name = inv_name or os.environ.get(INV_NAME_ENV, "")
    jdir = Path(job_dir) if job_dir else (Path(os.environ[JOB_DIR_ENV]) if os.environ.get(JOB_DIR_ENV) else None)
    pid = os.getpid()
    tok = uuid.uuid4().hex
    holder_info = {
        "token": tok, "pid": pid, "pid_ctime": jobrun.ctime(pid), "kind": skind,
        "inv": inv, "inv_name": inv_name, "job": job, "since": time.time(),
    }
    if blocking:
        fd = _acquire_blocking(sroot, holder_info, prio=prio, inv=inv, jdir=jdir,
                               stop=stop, on_wait=on_wait, poll_s=poll_s)
    else:
        fd = _acquire_nonblocking(sroot, holder_info, inv)
    try:
        yield tok
    finally:
        _release_claimed_slot(fd)


def user_waiting(root: str | Path | None = None) -> bool:
    """True when at least one live user-priority (priority == 0) waiter is queued for the heavy slot."""
    sroot = slot_dir(root)
    if not _queue_path(sroot).is_file():
        return False
    my_pid = os.getpid()
    for w in _read_queue(sroot)["waiters"]:
        if _prio_num(w.get("priority")) == 0 and w.get("pid") != my_pid:
            return True
    return False


@contextmanager
def pdf_slot(root: str | Path | None = None, *, timeout_s: float = 45.0, poll_s: float = 0.1):
    """Allow one PDF export at a time per installation, completely independent of the heavy slot."""
    sroot = slot_dir(root)
    lpath = sroot / ".pdf-slot.lock"
    deadline = time.monotonic() + max(0.0, float(timeout_s))
    fd = None
    while fd is None:
        fd = _try_lock_file(lpath)
        if fd is not None:
            break
        if time.monotonic() >= deadline:
            raise SlotBusy("Another PDF export is currently running")
        time.sleep(poll_s)
    try:
        yield
    finally:
        _unlock_file(fd, clear=True)


def status_snapshot(root: str | Path | None = None) -> dict:
    """Non-blocking snapshot of heavy slot state using fixed words and counts only (safe for #325)."""
    sroot = slot_dir(root)
    busy, kind = False, None
    lpath = _lock_path(sroot)
    if lpath.is_file():
        fd = _try_lock_file(lpath)
        if fd is None:
            busy = True
            kind = safe_kind(_read_holder(sroot).get("kind"))
        else:
            _unlock_file(fd, clear=False)
    waiters = _read_queue(sroot)["waiters"] if _queue_path(sroot).is_file() else []
    wait_mem = sum(1 for w in waiters if w.get("waiting_for") == "memory")
    return {"busy": busy, "kind": kind, "waiting": len(waiters), "waiting_memory": wait_mem}


def status_line(root: str | Path | None = None) -> str:
    """One fixed-word status line for #325 (never includes investigation names or job titles)."""
    snap = status_snapshot(root)
    state = f"busy ({snap['kind']})" if snap["busy"] else "free"
    mem = f" ({snap['waiting_memory']} low memory)" if snap["waiting_memory"] else ""
    return f"Heavy slot: {state}; waiting {snap['waiting']}{mem}"


class SearchSlot:
    """One OS-locked global Splunk search slot (auto-freed if the process exits or is killed)."""

    def __init__(self, index: int, fd: int):
        self.index = index
        self._fd: int | None = fd

    def release(self) -> None:
        fd, self._fd = self._fd, None
        if fd is not None:
            _unlock_file(fd, clear=True)


def search_slot_limit(default: int = 2) -> int:
    """Installation-wide Splunk concurrent search slot count from Settings `max_jobs`."""
    try:
        from voyager import voyager_settings
        val = int((voyager_settings.load() or {}).get("max_jobs") or default)
        return max(1, val)
    except Exception:
        return max(1, int(default or 1))


def try_acquire_search_slot(root: str | Path | None = None, limit: int | None = None) -> SearchSlot | None:
    """Try to acquire one of `limit` installation-wide Splunk search slots without blocking."""
    sroot = slot_dir(root) / ".search-slots"
    cap = search_slot_limit() if limit is None else max(1, int(limit or 1))
    for i in range(cap):
        fd = _try_lock_file(sroot / f"slot-{i}.lock")
        if fd is not None:
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                os.ftruncate(fd, 0)
                os.write(fd, str(os.getpid()).encode("ascii"))
            except OSError:
                pass
            return SearchSlot(i, fd)
    return None
