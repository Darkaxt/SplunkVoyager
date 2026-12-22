"""Jobs: creation, the detached runner launch, queue, Stop, resume, status, busy checks, rebuild queue."""
import glob
import shutil
import os
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

from voyager import common, jobrun, rebuild
from app.config import logger
from .core import PY, ROOT, _analysis_steps, _case_writer, _modify_job, _now, _read, _tail, _write
from . import compaction as _compaction, core as _core, entities as _entities


def jobs_running(slug):
    """How many of the investigation's jobs are queued, waiting or running."""
    d = _core.inv_dir(slug)
    return sum(job_status(d, j.name, tail=0)["status"] in ("running", "waiting", "queued")
               for j in (d / "jobs").glob("*") if j.is_dir())


def _new_job(d, kind, title, steps, lock=None, meta=None):
    with rebuild.admission(d):
        rebuild.require_available(d)
        return _allocate_job(d, kind, title, steps, lock, meta)


def _allocate_job(d, kind, title, steps, lock=None, meta=None):
    jid = f"{kind}-{datetime.now():%Y%m%d-%H%M%S}"
    n = 2
    while (d / "jobs" / jid).exists() or (kind == "entities" and (d / "entities" / "topup" / jid).exists()):
        jid = f"{kind}-{datetime.now():%Y%m%d-%H%M%S}-{n}"
        n += 1
    from voyager import updater
    jd = d / "jobs" / jid
    jd.mkdir(parents=True)
    job = {"id": jid, "kind": kind, "title": title, "created": _now(), "status": "queued", "step": 0,
           "steps": steps, "lock": lock, "meta": meta or {}, "version": common.FORMAT_VERSION}
    build = updater.running_build()
    if build:
        job["build"] = build
    _write(jd / "job.json", job)
    return jid


_SPAWN_LOCK = threading.Lock()


def _record_runner_exit(jd, launch_id, rc, log_start):
    """Record early deaths only for this launch, never for a stopped or replaced job."""
    from voyager import jobrun
    path, log_path = jd / "job.json", jd / "log.txt"
    with rebuild.admission(jd.parent.parent), jobrun.locked(path):
        job = jobrun.optional(path)
        if job.get("status") != "queued" or job.get("launch_id") != launch_id:
            return
        detail = ""
        with log_path.open("a+b") as log:
            end = log.tell()
            log.seek(max(log_start, end - 4096))
            lines = log.read(4096).decode("utf-8", errors="replace").strip().splitlines()
            if lines:
                detail = lines[-1][:400]
            message = f"Runner exited before starting the job (exit {rc})"
            message += f": {detail}" if detail else "; it produced no diagnostic output."
            log.write(f"\n[{_now()}] {message}\n".encode("utf-8"))
        if (job.get("meta") or {}).get("topup"):
            from voyager import topup
            topup.Record(topup.home(jd.parent.parent, jd.name) / topup.RECORD).save(outcome="failed", reason=message)
        job.update(status="interrupted", rc=rc, ended=_now(), error=message)
        jobrun.write(path, job)


def _watch_runner(jd, launch_id, process, log_start):
    rc = process.wait()
    try:
        _record_runner_exit(jd, launch_id, rc, log_start)
    except (OSError, ValueError):
        logger.exception("Could not record runner exit for %s (exit %s)", jd.name, rc)


def _spawn(jd):
    from uuid import uuid4

    jd = Path(jd)
    d = jd.parent.parent
    with rebuild.admission(d), _SPAWN_LOCK:
        rebuild.require_available(d, jd.name)
        from voyager import workslot
        spawn_env = dict(os.environ, PYTHONUNBUFFERED="1", PYTHONIOENCODING="utf-8")
        spawn_env.pop(workslot.HELD_ENV, None)
        kw = {"cwd": str(ROOT), "stdin": subprocess.DEVNULL, "close_fds": True, "env": spawn_env}
        if os.name == "nt":
            # own process group and a hidden console; below normal priority yields CPU to the desktop
            kw["creationflags"] = 0x00000200 | 0x08000000 | 0x00004000
        else:
            kw["start_new_session"] = True
            kw["preexec_fn"] = lambda: os.nice(10)
        from voyager import updater
        launch_id = uuid4().hex
        build = updater.running_build()

        def _mark_launch(job):
            job.update(runner_required=True, launch_id=launch_id, runner=None, runner_worker=None)
            if build:
                job["build"] = build

        _modify_job(jd, _mark_launch)
        with (jd / "log.txt").open("ab") as log:
            log_start = log.tell()
            kw["stdout"] = kw["stderr"] = log
            try:
                p = subprocess.Popen([sys.executable, "-m", "voyager.jobrun", str(jd), launch_id], **kw)
            except OSError as e:
                message = f"Could not launch the job runner (OS error {e.winerror if hasattr(e, 'winerror') else e.errno})."
                log.write(f"[{_now()}] {message} {e}\n".encode("utf-8", errors="replace"))
                _modify_job(jd, lambda job: job.update(status="interrupted", ended=_now(), rc=None, error=message))
                raise
        # On Windows this may be the venv redirector, not the Python worker that claims the token.
        _modify_job(jd, lambda job: job.update(runner=p.pid, runner_ctime=jobrun.ctime(p.pid)))
        threading.Thread(target=_watch_runner, args=(jd, launch_id, p, log_start), daemon=True).start()


def start_job(slug, jid):
    from voyager import storage_compact
    d = _core.inv_dir(slug)
    jd = d / "jobs" / jid
    with rebuild.admission(d):
        rebuild.require_available(d, jid)
        st = job_status(d, jid, tail=0)
        if st["kind"] == "discard":
            raise RuntimeError("Use Discard conversion scratch to confirm the current files again.")
        if st["kind"] == "rebuild":
            if st["status"] in ("running", "waiting", "queued"):
                raise RuntimeError("rebuild is already running")
            if not (d / rebuild.MARK).exists() and not (jd / "rebuild-result.json").exists():
                raise RuntimeError("No saved rebuild plan. Use Rebuild and confirm removal of local results.")
            return _queue_rebuild(d, jid)
        if st["status"] in ("running", "waiting") or (st["kind"] == "compact" and st["status"] == "queued"):
            raise RuntimeError("job is already running")
        # A paused update can still be resumed after the owner removed its job and log.
        if (st.get("meta") or {}).get("topup") or (
                st["status"] == "missing" and (d / "entities" / "topup" / _core.check_job_id(jid)).is_dir()):
            from . import topups
            return topups.resume_topup(d, jid)
        if st["kind"] == "compact":
            reason = _busy_reason(d)
            if reason:
                raise RuntimeError(f"Compact is unavailable while {reason}.")
            if storage_compact.pending_undo_owner(d) == jd:
                if storage_compact.interrupted_undo(d) != jd:
                    raise RuntimeError("Resolve this compaction job's kept undo before resuming.")
                # Stop on the new attempt must not overwrite the original undo owner's history.
                automatic = (st.get("meta") or {}).get("by") == "automatic"
                return _compaction._spawn_compact(d, automatic=automatic, recovery_only=True).name
            for name in ("yield.json", "outcome.json"):
                (jd / name).unlink(missing_ok=True)
        if st["kind"] == "entities":
            _without_removed(d, jd)
        return _queue_job(d, jd, jid)


def _without_removed(d, jd):
    """An old search resumed: without the values the owner removed for good since."""
    from voyager import cred_seeds
    gone = cred_seeds.unmapped(d / "entities")
    steps = (_read(jd / "job.json", {}) or {}).get("steps") or []
    changed = False
    for s in steps:
        argv = s.get("argv") or []
        if "voyager.pivot_graph" not in argv or "--" not in argv:
            continue
        at = argv.index("--") + 1
        left = [v for v in argv[at:] if cred_seeds.tag(v) not in gone]
        if len(left) == len(argv) - at:
            continue
        if not left:
            raise RuntimeError("The values of this search were removed. Map them again to search them.")
        s["argv"], changed = argv[:at] + left, True
    if changed:
        _modify_job(jd, lambda job: job.update(steps=steps))


def _queue_job(d, jd, jid):
    from voyager import updater
    build = updater.running_build()

    def queue(job):
        _refresh_analysis_steps(d, job)
        if job.get("kind") == "compact":
            job["step"] = 0
            job.pop("stop_detail", None)
        job.update(status="queued", error=None, error_class=None, started=None, ended=None, rc=None,
                   queued_at=_now(), runner_required=True, pid=None)
        if build:
            job["build"] = build
        for field in ("waiting_for_results", "waiting_for_compaction", "waiting_reason", "waiting_kind",
                      "runner", "runner_worker", "launch_id"):
            job.pop(field, None)
    _modify_job(jd, queue)
    _spawn(jd)
    return jid


def _refresh_analysis_steps(d, job):
    """A network run or re-analysis resumed after an update gets the current analysis steps (from Payload
    analysis on), continuing at the step it stopped in, or at Report view when that step's input is missing."""
    steps = job.get("steps") or []
    names = [s.get("name") for s in steps]
    if "Payload analysis" not in names:
        return
    at = names.index("Payload analysis")
    jid = job.get("id") or ""
    target = (job.get("meta") or {}).get("target") or jid
    nd = d / "network" / target
    title = job.get("title", target).replace("Re-analyse: ", "")
    meta = job.get("meta") or {}
    low = meta.get("low_memory")
    if low is None and target != jid:
        low = (_read(d / "jobs" / target / "job.json", {}).get("meta") or {}).get("low_memory")
    new = _analysis_steps(nd, f"Attack map · {title}", low)
    new_names = [s["name"] for s in new]
    cur = names[min(job.get("step", 0), len(names) - 1)] if names else None
    step = job.get("step", 0)
    if step >= len(names):
        step = at + len(new)                                   # finished: stays finished
    elif step >= at:
        # the step it stopped in; a step that no longer exists: the next one that does (none left: finished)
        later = [n for n in names[step:] if n in new_names]
        k = new_names.index(later[0]) if later else len(new)
        view_at = new_names.index("Report view")
        if k > view_at and not (nd / "analysis.view.json").is_file():
            k = view_at
        step = at + k
    job["steps"] = steps[:at] + new
    job["step"] = step


def stop_job(slug, jid, d=None, expect=None, owner=False):
    """`d`: the jobs' folder when they are not an investigation's (the source profiler's). `expect(job)`: checked
    under the case's admission, at the moment of the Stop; when it says no, nothing is stopped (returns None).
    `owner`: the owner's Stop, which a top-up records before anything is revoked or ended (it latches)."""
    inv = Path(d or _core.inv_dir(slug))
    jd = inv / "jobs" / jid

    def stopped(job):
        if job.get("status") in ("running", "waiting", "queued"):
            job.update(status="stopped", pid=None, ended=_now())

    with rebuild.admission(inv):
        job = _read(jd / "job.json", {})
        if expect is not None and not expect(job):
            return None
        top = None
        if (job.get("meta") or {}).get("topup"):
            from voyager import topup
            if owner:
                topup.mark_stop(topup.home(inv, jid))
            else:
                (topup.home(inv, jid) / "cancel").touch()
            top = topup.Record(topup.home(inv, jid) / topup.RECORD)
            top_sids = top.sids()                # its own searches, kept before its runner is ended
        if job.get("kind") == "discard" and job.get("status") != "queued":
            raise RuntimeError("Cleanup has already started. Check its result in Jobs.")
        if job.get("kind") == "compact":
            if job.get("status") in ("queued", "running", "waiting"):
                _compaction._request_compact_yield(jd, _compaction.USER_STOP_REASON)
                if job["status"] == "queued":  # admission excludes a runner claim until this is persisted
                    _modify_job(jd, stopped)
                else:
                    from . import compact_stop
                    compact_stop.schedule(jd)
            return jid
        pid = job.get("pid")
        state = jobrun.launch_state(pid, jid, job.get("pid_ctime")) if pid else "gone"
        if state == "gone":
            pid = None          # the runner is gone; that number may now belong to an unrelated process: leave it
        if not pid and (jd / "job.json").is_file():
            # Atomically revoke the queue entry before a delayed runner can claim it.
            job = _modify_job(jd, stopped)
    survivors = []
    if pid and state == "unknown":
        # a process under the runner's number that cannot be identified: never ended (it may not be ours), never
        # taken for gone; the job keeps its pid and status
        survivors = [int(pid)]
    elif pid:
        # Only a process seen gone counts as gone: one the system will not let us look at or end (AccessDenied,
        # any other error) is a survivor, and the job keeps its pid and status.
        import psutil
        procs, unsure = [], False
        try:
            p = psutil.Process(int(pid))
            procs = [p]
            procs = [*p.children(recursive=True), p]
        except psutil.NoSuchProcess:
            pass
        except Exception as e:
            logger.info(f"stop {jid}: {e}")
            unsure = True
        for x in procs:
            try:
                x.terminate()
            except psutil.NoSuchProcess:
                pass
            except Exception as e:
                logger.info(f"stop {jid}: {e}")
        try:
            _gone, alive = psutil.wait_procs(procs, timeout=10)
            survivors = sorted(x.pid for x in alive)
        except Exception as e:
            logger.info(f"stop {jid}: {e}")
            survivors = sorted(x.pid for x in procs)
        if unsure and not survivors:
            survivors = [int(pid)]
        if not survivors:       # a process still there: no proof of exit, so its pid and status stay
            with rebuild.admission(inv):
                def stopped_claim(job):
                    if job.get("pid") == pid:
                        stopped(job)
                if (jd / "job.json").is_file():
                    job = _modify_job(jd, stopped_claim)
    if pid:   # the runner's locks are operating-system locks: its exit released them
        try:
            with open(jd / "log.txt", "a", encoding="utf-8") as fh:
                fh.write(f"[{datetime.now():%H:%M:%S}] " + (
                    f"Stop sent, but process(es) {', '.join(map(str, survivors))} have not exited yet.\n"
                    if survivors else "Stopped.\n"))
        except OSError:
            pass
    # cancel the Splunk searches the stopped export had running (they'd otherwise run on until they expire)
    sids, transport = [], []
    st = (job.get("steps") or [{}])[min(job.get("step", 0), max(len(job.get("steps") or [1]) - 1, 0))]
    if top is not None:     # a top-up: only its own attempt's searches, through the transport it recorded
        from voyager import archive, topup_replay
        if not survivors and archive.frozen(inv) is None:
            topup_replay.cleanup(top.path.parent)
        top = topup.Record(top.path)
        tr = top.data.get("transport") or {}
        transport = [x for k in ("base", "locale") if tr.get(k) for x in (f"--{k}", str(tr[k]))]
        sids = sorted(set(top_sids) | set(top.sids())) if tr.get("base") else []
        st = {}
    for g in st.get("progress", []):
        for m in glob.glob(g):
            sids += [w["sid"] for w in (_read(m, {}) or {}).get("windows", [])
                     if w.get("sid") and w.get("state") in ("running", "downloading")]
    if sids:
        kw = {"cwd": str(ROOT), "stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
        if os.name == "nt":
            kw["creationflags"] = 0x00000200 | 0x08000000
        else:
            kw["start_new_session"] = True
        with open(jd / "log.txt", "ab") as log:
            kw["stdout"] = kw["stderr"] = log
            subprocess.Popen([sys.executable, "-m", "voyager.splunk_export", *transport, "delete", *sids,
                              "--verify-minutes", "2"], **kw)
        logger.info(f"stop {jid}: cancelling {len(sids)} Splunk search(es)")
    if survivors:
        raise RuntimeError(f"Stop sent, but {len(survivors)} process(es) of the job have not exited yet; it shows "
                           "as running until they do.")
    return jid


@_case_writer
def delete_job(slug, jid):
    """Remove a job and its log; for a network run also its results and its re-analysis jobs."""
    d = _core.inv_dir(slug)
    st = job_status(d, jid, tail=0)
    if st["kind"] == "reanalysis":
        raise RuntimeError("a re-analysis belongs to its network run: delete that run instead")
    if st["kind"] == "compact":
        from voyager import storage_compact
        with rebuild.admission(d):
            if storage_compact.pending_undo_owner(d) == d / "jobs" / jid:
                raise RuntimeError("Resolve this compaction job's undo before deleting it.")
            if job_status(d, jid, tail=0)["status"] in ("running", "waiting", "queued"):
                raise RuntimeError("stop the job first")
            shutil.rmtree(d / "jobs" / jid, ignore_errors=True)
        return
    if st["status"] in ("running", "waiting", "queued"):
        raise RuntimeError("stop the job first")
    followups = []
    if st["kind"] == "network":
        for j in (d / "jobs").glob("reanalysis-*"):
            fs = job_status(d, j.name, tail=0)
            if (fs.get("meta") or {}).get("target") == jid:
                if fs["status"] in ("running", "waiting", "queued"):
                    raise RuntimeError("a re-analysis of this run is still running: stop it first")
                followups.append(j)
    shutil.rmtree(d / "jobs" / jid, ignore_errors=True)
    for j in followups:
        shutil.rmtree(j, ignore_errors=True)
    if st["kind"] == "network":
        shutil.rmtree(d / "network" / jid, ignore_errors=True)
        _entities._report_after_removal(d)            # K1: the report no longer tells the removed run


QUEUED_GRACE_S = 120


def _age_s(stamp):
    """Seconds since an ISO time stamp (_now()); 0 when there is none or it does not parse."""
    try:
        return (datetime.now() - datetime.fromisoformat(stamp)).total_seconds()
    except (TypeError, ValueError):
        return 0


def _alive(pid, jid=None):
    """pid is a running job runner (of job jid when given): process numbers are reused after a restart."""
    from voyager import jobrun
    return jobrun.job_process(pid, jid)


def _shown_alive(pid, jid, started=None):
    """For the shown status: the archive's rule alone (jobrun.launch_state), so Jobs, the busy check and the
    archive's live set agree: a runner that cannot be identified is not shown interrupted, and a process whose start
    time differs from the one recorded at the launch is not this launch."""
    return bool(pid) and jobrun.launch_state(pid, jid, started) != "gone"


def _ended(jd):
    """The status of a job whose runner is gone without an outcome: stopped when the user's Stop was confirmed (its
    marker), interrupted otherwise (Resume continues at its step)."""
    stop = (_read(jd / "yield.json", {}) or {}).get("reason") == _compaction.USER_STOP_REASON
    return "stopped" if stop else "interrupted"


def _progress(job, jd=None):
    """Windows done / total across the exporter manifests of the current step; a top-up's from its own record."""
    if (job.get("meta") or {}).get("topup") and jd is not None:
        from voyager import topup
        done, total = topup.Record(topup.home(Path(jd).parent.parent, Path(jd).name) / topup.RECORD).progress()
        return {"done": done, "total": total} if total else None
    st = job["steps"][min(job.get("step", 0), len(job["steps"]) - 1)] if job.get("steps") else {}
    done = total = 0
    since = (job.get("step_started") or 0) - 2
    for g in st.get("progress", []):
        for m in glob.glob(g):
            try:
                s = os.stat(m)
            except OSError:
                continue
            if s.st_mtime < since:
                continue          # manifest of earlier work (another value of the same case)
            n_done, n_total = _manifest_counts(m, s)
            total += n_total
            done += n_done
    return {"done": done, "total": total} if total else None


_manifest_cache = {}


def _manifest_counts(path, st):
    """(done, total) windows of an exporter manifest, parsed again only when the file changes: the page asks
    every few seconds, and a long export's manifest holds thousands of windows."""
    key = (path, st.st_mtime_ns, st.st_size)
    got = _manifest_cache.get(key)
    if got is None:
        ws = _read(path, {}).get("windows", [])
        got = (sum(w.get("state") == "done" for w in ws), len(ws))
        if len(_manifest_cache) > 512:
            _manifest_cache.clear()
        if ws:                   # never remember a read that found nothing (a file being replaced)
            _manifest_cache[key] = got
    return got


def _searches_splunk(argv):
    """A step that runs Splunk searches gets the instance as --base (an option, not a value after "--")."""
    argv = list(argv or [])
    return "voyager.rebuild" in argv or "--base" in (argv[:argv.index("--")] if "--" in argv else argv)


def job_status(d, jid, tail=40, *, record=None):
    jd = Path(d) / "jobs" / jid
    job = dict(record) if record is not None else _read(jd / "job.json", {})
    job = job or {"id": jid, "kind": "?", "title": jid, "status": "missing", "steps": []}
    rk = "runner_worker" if job.get("runner_worker") else "runner"
    runner = job.get(rk)
    if job.get("status") in ("running", "waiting") and not _shown_alive(job.get("pid"), jid, job.get("pid_ctime")):
        job["status"] = _ended(jd)        # the runner died (reboot, killed): Resume continues at this step
    elif job.get("status") == "queued" and runner and not _shown_alive(runner, jid, job.get(rk + "_ctime")):
        job["status"] = _ended(jd)        # its runner ended before it started the job
        if job["status"] == "interrupted":
            job["error"] = job.get("error") or "The runner ended before starting the job; see the job log."
    elif job.get("status") == "queued" and not runner and _age_s(job.get("queued_at")
                                                                  or job.get("created")) > QUEUED_GRACE_S:
        # every job is spawned as it is queued: no runner minutes later (a job queued before Release 6.1, or a
        # spawn that failed) means it never started, and it must not block the next job of its kind
        job["status"] = _ended(jd)
        if job["status"] == "interrupted":
            job["error"] = job.get("error") or "the job never started"
    steps = job.get("steps", [])
    out = {k: job.get(k) for k in ("id", "kind", "title", "created", "started", "ended", "status", "rc", "error", "meta")}
    out["step"] = job.get("step", 0)
    out["steps"] = [s["name"] for s in steps]
    if out["kind"] == "rebuild" and out["status"] == "waiting" and job.get("waiting_for_compaction"):
        out["waiting_reason"] = "Waiting for storage compaction"
    elif out["kind"] == "rebuild" and (out["status"] == "queued" or
                                       (out["status"] == "waiting" and job.get("waiting_for_results"))):
        holder = rebuild.local_result_holder(d)
        if holder:
            out["waiting_reason"] = f"Waiting for {holder}"
        elif out["status"] == "waiting":
            out["waiting_reason"] = f"Waiting for result access: {rebuild.UNKNOWN_HOLDER}"
        else:
            out["waiting_reason"] = "Waiting to check investigation result access"
    elif out["status"] == "waiting" and job.get("waiting_reason"):
        out["waiting_reason"] = str(job["waiting_reason"])
    out["progress"] = _progress(job, jd) if job.get("status") in ("running", "interrupted", "stopped") else None
    running = job.get("status") == "running"
    # the keep-alive warning is for jobs with a Splunk search still to run (this step or a later one)
    out["needs_session"] = running and any(_searches_splunk(s.get("argv")) for s in steps[out["step"]:])
    st = _read(jd / "stage.json", None) if running else None
    out["stage"] = ({"stage": str(st["stage"])[:200], **{k: st.get(k) if type(st.get(k)) is int else None
                                                         for k in ("done", "total")}}
                    if isinstance(st, dict) and st.get("stage") else None)
    out["elapsed"] = max(0, int(time.time() - job["step_started"])) if running and job.get("step_started") else None
    if out["kind"] == "discard":
        out["freed_bytes"] = job.get("freed_bytes", 0)
        if out["status"] == "queued":
            out["waiting_reason"] = "Waiting for storage access; compaction must release its lock first."
    if out["kind"] == "compact":
        out["outcome"] = _read(jd / "outcome.json", None)
        out["recovered"] = bool(_read(jd / "recovered.json", None))
        if out["status"] in ("queued", "running", "waiting"):
            out["yield_reason"] = (_read(jd / "yield.json", {}) or {}).get("reason")
            out["stop_requested"] = out["yield_reason"] == _compaction.USER_STOP_REASON
            if out["stop_requested"]:
                out["waiting_reason"] = job.get("stop_detail")
        elif out["outcome"] and out["outcome"].get("status") == "stopped":
            # An older runner may have seen the nonzero exit before the verified stop outcome.
            out.update(status="stopped", error=None)
        elif out["status"] == "failed" and not out["outcome"]:
            from voyager import storage_compact
            if storage_compact.interrupted_undo(Path(d)) == jd:
                out["status"] = "interrupted"
    if out["kind"] == "rebuild":
        out["rebuild_result"] = _read(jd / "rebuild-result.json", None)
    if tail:
        out["log"] = _tail(jd / "log.txt", tail)
    return out


def read_log(slug, jid, tail=400):
    return _tail(_core.inv_dir(slug) / "jobs" / jid / "log.txt", tail)


def _run_busy(d, jid):
    """True while the run's own job, or a job targeting it (a re-analysis), is queued or running."""
    for j in (d / "jobs").glob("*"):
        st = job_status(d, j.name, tail=0)
        if st["status"] in ("running", "waiting", "queued") and (j.name == jid or (st.get("meta") or {}).get("target") == jid):
            return True
    return False


def _entities_busy(d):
    return [j for j in (d / "jobs").glob("entities-*")
            if j.is_dir()
            and (_read(j / "job.json", {}) or {}).get("status") in ("running", "waiting", "queued")
            and job_status(d, j.name, tail=0)["status"] in ("running", "waiting", "queued")]


def _inv_busy(d):
    """True while any job of investigation `d` is queued, waiting, or running."""
    jd = Path(d) / "jobs"
    if not jd.is_dir():
        return False
    for j in jd.iterdir():
        if j.is_dir() and job_status(d, j.name, tail=0)["status"] in ("running", "waiting", "queued"):
            return True
    return False


def is_app_idle():
    """True when no investigation job is queued, waiting, or running. The source profiler and poster do not count:
    they spend their time waiting on Splunk and GitHub, never write investigation files, and a profiler pass can last
    days, which kept the automatic compactor from ever running."""
    if _core.INV_ROOT.is_dir():
        for p in _core.INV_ROOT.iterdir():
            if p.is_dir() and (p / "investigation.json").is_file() and _inv_busy(p):
                return False
    return True


def _launch_live(job, jid):
    """From the job's own record, not its shown status (the archive's stops and its compaction): whether a launch of
    it may still run. A process under its runner's number that cannot be identified counts as running."""
    status = job.get("status")
    if status in ("running", "waiting"):
        return jobrun.launch_state(job.get("pid"), jid, job.get("pid_ctime")) != "gone"
    if status != "queued":
        return False
    for k in ("runner_worker", "runner"):
        if job.get(k):
            return jobrun.launch_state(job[k], jid, job.get(k + "_ctime")) != "gone"
    return _age_s(job.get("queued_at") or job.get("created")) <= QUEUED_GRACE_S


def _live_jobs(d):
    """The ids of the case's jobs whose launch may still run (_launch_live)."""
    jd = Path(d) / "jobs"
    if not jd.is_dir():
        return []
    return [j.name for j in sorted(jd.iterdir())
            if j.is_dir() and _launch_live(_read(j / "job.json", {}) or {}, j.name)]


def _active_jobs(d, except_job=None):
    jd = Path(d) / "jobs"
    if jd.is_dir():
        for j in sorted(jd.iterdir()):
            if j.name != except_job and j.is_dir():
                st = job_status(d, j.name, tail=0)
                if st["status"] in ("running", "waiting", "queued"):
                    st["id"] = st.get("id") or j.name
                    yield st


def _job_busy_reason(st):
    return f"the job \u201c{st.get('title') or st['id']}\u201d is {st['status']} on this investigation"


def _busy_reason(d, *, except_job=None, defer_compaction=False):
    """What is writing investigation d now; rebuilds can queue behind compaction."""
    from voyager import storage_compact
    for st in _active_jobs(d, except_job):
        if not defer_compaction or st["kind"] != "compact":
            return _job_busy_reason(st)
    if not defer_compaction and storage_compact.is_compaction_locked(Path(d)):
        return "storage compaction is running on this investigation"
    return ""


def start_rebuild(slug):
    """Publish the stoppable queue entry before waiting for access to results. A rebuild a new module needs is
    recorded against its version (reports.note_rebuild)."""
    from app.services.workbench import reports
    d = _core.inv_dir(slug).resolve(strict=True)
    jid = _start_rebuild(slug, d)
    reports.note_rebuild(d, jid)
    return jid


def _start_rebuild(slug, d):
    from voyager import jobrun
    with rebuild.admission(d):
        from voyager import archive
        archive.check(d)
        path = d / rebuild.MARK
        if path.exists():
            owner = jobrun.read(path)["job"]
            if not (d / "jobs" / owner / "job.json").exists():
                _write(d / "jobs" / owner / "job.json", _rebuild_job(d, owner))
        else:
            owner = rebuild.requested_job(d)
        if owner and job_status(d, owner, tail=0)["status"] in ("running", "waiting", "queued"):
            return owner
        if owner and path.exists():
            return start_job(slug, owner)
        # Before the snapshot, requeue only from the confirmed Rebuild action. Results may have changed since Stop.
        reason = _busy_reason(d, except_job=owner, defer_compaction=True)
        if reason:
            raise RuntimeError(f"Rebuild unavailable while {reason}.")
        if owner:
            return _queue_rebuild(d, owner)
        jid = _new_job(d, "rebuild", "Rebuild investigation", _rebuild_job(d, None)["steps"], lock="entities")
        jobrun.write(d / rebuild.REQUEST, {"job": jid})
        return _queue_rebuild(d, jid)


def _queue_rebuild(d, jid):
    jd = d / "jobs" / jid
    try:
        return _queue_job(d, jd, jid)
    except OSError as e:
        logger.warning("Could not start rebuild runner: %s", e)
        message = "Could not start the investigation rebuild runner."
        _modify_job(jd, lambda job: job.update(status="failed", ended=_now(), error=message))
        raise RuntimeError(message) from e


def prepare_rebuild_job(d, jid, waiting, waiting_for_compaction=None):
    """After the runner claims the job, drain readers and snapshot under the writer fence."""
    from voyager import jobrun, storage_compact
    path = d / rebuild.MARK
    if not path.exists() and (d / "jobs" / jid / "rebuild-result.json").is_file():
        return  # the previous worker committed its result before the runner recorded success
    lock = storage_compact._InvCompactLock(storage_compact._lock_path_for(d))
    with rebuild.drain_results(d, waiting):
        while True:
            with rebuild.admission(d):
                rebuild.require_available(d, jid)
                if not jobrun.active(jobrun.optional(d / "jobs" / jid / "job.json"), jid):
                    raise RuntimeError("The rebuild request is no longer active")
                saved = path.exists()
                if not saved and rebuild.requested_job(d) != jid:
                    raise RuntimeError("This job does not own the pending rebuild")
                compacting = False
                for st in _active_jobs(d, jid):
                    if st["kind"] == "compact":
                        compacting = True
                    elif not saved:
                        raise RuntimeError(f"Rebuild unavailable while {_job_busy_reason(st)}.")
                try:
                    acquired = not compacting and lock.acquire(probe=saved, strict=True)
                except OSError as e:
                    raise rebuild.ResultAccessError("Could not acquire storage compaction access.") from e
                if acquired:
                    with lock:
                        if not saved:
                            jobrun.write(path, {**rebuild.prepare(d), "job": jid})
                        if rebuild.requested_job(d) == jid:
                            (d / rebuild.REQUEST).unlink(missing_ok=True)
                    return  # on resume, keep the original inventory and cursor
            # The compactor can need admission to reach its next safe point; Stop needs it too.
            if waiting_for_compaction is not None:
                waiting_for_compaction()
                waiting_for_compaction = None
            time.sleep(0.1)


def _rebuild_job(d, jid):
    return {"id": jid, "kind": "rebuild", "title": "Rebuild investigation", "status": "interrupted", "step": 0,
            "lock": "entities", "created": _now(), "steps": [{"name": "Discard and replay saved searches",
            "argv": [PY, "-m", "voyager.rebuild", str(d)]}]}
