"""Finish explicit Compact stops even when a detached worker cannot read its marker."""
import logging
import threading
from pathlib import Path

import psutil

from voyager import jobrun, rebuild, storage_compact
from . import compaction
from .core import PY

_guard = threading.Lock()
_pending = set()


def _requested(jd, job):
    return (job.get("kind") == "compact" and job.get("id") == jd.name and job.get("status") == "running"
            and jobrun.optional(jd / "yield.json").get("reason") == compaction.USER_STOP_REASON)


def schedule(jd):
    job = jobrun.optional(jd / "job.json")
    if not _requested(jd, job):
        return
    key = (jd, job.get("launch_id"), job.get("pid"), job.get("step_started"))
    with _guard:
        if key in _pending:
            return
        _pending.add(key)
    timer = threading.Timer(2, _finish, args=(key,))
    timer.daemon = True
    timer.start()


def _worker(jd, job):
    """Follow only this launch's exact command, including a Windows venv redirector."""
    inv = jd.parent.parent
    pid, token = job.get("pid"), job.get("launch_id")
    if not pid or not token or job.get("runner_worker") != pid:
        return None
    runner = psutil.Process(pid)
    if runner.cmdline()[1:] != ["-m", "voyager.jobrun", str(jd), token]:
        return None
    steps = job.get("steps") or []
    argv = steps[0].get("argv") if len(steps) == 1 else None
    base = [PY, "-m", "voyager.storage_compact", "compact", str(inv)]
    if argv not in (base, base + ["--automatic"], base + ["--convert"]):
        return None
    children = runner.children()
    while len(children) == 1:
        child = children[0]
        if child.cmdline()[1:] != argv[1:]:
            return None
        children = child.children()
        if not children and any(Path(f.path) == inv / "compact.lock" for f in child.open_files()):
            if runner.is_running() and child.is_running():
                return runner, child
    return None


def _interrupt(jd, job):
    inv = jd.parent.parent
    stage = jobrun.optional(jd / "stage.json").get("stage")
    if stage == "recovering interrupted round" or any("--recover-only" in (s.get("argv") or [])
                                                    for s in job.get("steps", [])):
        return None, "Finishing recovery of an interrupted round."
    pair = _worker(jd, job)
    if not pair:
        return None, "Cannot verify the exact storage worker. Waiting for it to acknowledge Stop."
    runner, child = pair
    if (inv / "entities" / f".mapper.convert.{child.pid}.tmp").exists():
        return None, "Finishing the database rewrite before releasing storage."
    if storage_compact.network.interrupted_install(inv):
        return None, "Waiting for the in-progress network install to settle."
    if not _requested(jd, job) or (jd / "outcome.json").exists():
        return None, None
    # Never signal the runner, its redirector, or a process selected just by PID. The runner
    # remains responsible for its own exit. SQLite and the durable undo cover interrupted rounds.
    child.terminate()
    child.wait(timeout=3)
    jobrun.write(jd / "outcome.json", {"status": "stopped", "aborted": True,
                                      "reason": "Stopped an unresponsive storage worker."})
    return runner, None


def _finish(key):
    jd, token, pid, started = key
    inv, path = jd.parent.parent, jd / "job.json"
    try:
        if not path.is_file():
            return
        with rebuild.admission(inv), jobrun.locked(path):
            job = jobrun.optional(path)
            if (not _requested(jd, job) or job.get("launch_id") != token or job.get("pid") != pid
                    or job.get("step_started") != started):
                return  # cooperated, or this is a later attempt
            try:
                runner, detail = _interrupt(jd, job)
            except (psutil.Error, OSError, ValueError) as exc:
                runner, detail = None, f"Could not confirm storage worker exit ({type(exc).__name__})."
            if detail:
                jobrun.write(path, {**job, "stop_detail": detail})
        if runner and storage_compact.pending_undo_owner(inv) == jd:
            # Start normal recovery promptly. If another job (e.g. confirmed cleanup) owns
            # admission, the normal recovery-only pass still sees the untouched undo.
            runner.wait(timeout=5)
            with rebuild.admission(inv):
                if (storage_compact.interrupted_undo(inv) == jd and not (inv / rebuild.MARK).exists()
                        and not compaction._jobs._busy_reason(inv)):
                    compaction._spawn_compact(inv, automatic=True, recovery_only=True)
    except (OSError, ValueError, RuntimeError, psutil.Error):
        logging.getLogger(__name__).exception("Could not finish storage stop for %s", jd.name)
    finally:
        with _guard:
            _pending.discard(key)
