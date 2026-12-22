"""Storage compaction: the Compact job, recovery, storage status, the automatic idle pass."""
import shutil
import sqlite3
import threading
from contextlib import closing
from pathlib import Path

from voyager import rebuild
from .core import PY, _case_writer, _read, _write
from . import hold, core as _core, entities as _entities, jobs as _jobs, reports as _reports


_COMPACT_LOCK = threading.Lock()
_AUTO_SKIP = {}  # last idle decision; storage summaries never open the database for it
TOPUP_YIELD_REASON = "an evidence update is waiting"
USER_STOP_REASON = "stopped by you"     # a Compact job's yield the user asked for: automatic passes keep off (#81)


def _last_compaction(d):
    """The last compaction outcome kept with d, or a newer Compact job that died before it could keep one."""
    from voyager import storage_compact
    best = storage_compact.last_compaction(d)
    jd = Path(d) / "jobs"
    if jd.is_dir():
        for j in jd.iterdir():
            job = _read(j / "job.json", {}) if j.is_dir() else {}
            if (job or {}).get("kind") != "compact":
                continue
            st = _jobs.job_status(d, j.name, tail=0)
            when = str(st.get("ended") or st.get("started") or st.get("created") or "")[:19]
            if st.get("status") in ("failed", "interrupted") and (best is None or when > str(best.get("when") or "")):
                best = {"when": when, "status": st["status"],
                        "by": (st.get("meta") or {}).get("by", "Compact"), "reclaimed_bytes": 0,
                        "reason": st.get("error") or f"its job was {st.get('status')}"}
    return best


def storage_info(slug, *, summary=False):
    """Storage, parser freshness, and report-recovery status for one investigation, from cheap facts: nothing here
    proves what a compaction may delete (Compact does that), and an unchanged investigation is not measured again.
    While a job writes the investigation, the last measurement is served."""
    from voyager import storage_compact
    d = _core.inv_dir(slug)
    reason = _jobs._busy_reason(d)
    info = storage_compact.inspect_investigation(
        d, verify=False, allow_stale=bool(reason), summary=summary, background_refresh=True,
    )
    info["auto_compact_skip"] = _AUTO_SKIP.get(d, "")
    info["busy"] = bool(reason)
    info["busy_reason"] = reason
    if summary:
        latest = max((d / "jobs").glob("discard-*"), key=lambda jd: jd.stat().st_mtime_ns, default=None)
        if latest:
            info["discard_job"] = _jobs.job_status(d, latest.name, tail=0)
    if reason and summary and info.get("conversion_runs"):
        active = list(_jobs._active_jobs(d))
        if len(active) == 1 and active[0]["kind"] == "compact" and not (d / rebuild.MARK).exists():
            info["stop_compact"] = active[0]["id"]
    info["interrupted_recovery"] = storage_compact.unproven_job_undo(d / "entities")
    if info["interrupted_recovery"]:
        info["recovery_pending"] = False      # never offer owner disposal of an unproven round
    info["last_compaction"] = _last_compaction(d)
    info["report_status"] = _reports.report_status(slug, busy=bool(reason))
    return info


def rebuild_summary(slug):
    """#110: the storage summary while a rebuild holds the investigation: that it is busy, and the report status with
    the rebuild badge (small files only); nothing is measured and no store is opened."""
    return {"busy": True, "busy_reason": rebuild.BUSY, "rebuilding": True,
            "report_status": _reports.report_status(slug, busy=True)}


def parser_refresh_preview(slug):
    """Read-only selective refresh preview: lists stale/unknown runs, changed families, and affected
    seeds without retrieving anything from Splunk."""
    from voyager import storage_compact
    d = _core.inv_dir(slug)
    pstatus = storage_compact._parsers_status(d / "entities")
    actionable = [r for r in pstatus.get("runs") or () if r.get("status") in ("stale", "unknown")]
    seeds = sorted({s for r in actionable for s in (r.get("seeds") or ()) if s})
    return {
        "searches": _entities._whole_searches(d / "entities", seeds),
        "parsers_stale": pstatus["parsers_stale"],
        "stale_count": len(pstatus["stale_runs"]),
        "unknown_count": len(pstatus["unknown_runs"]),
        "current_count": len(pstatus["current_runs"]),
        "runs": actionable,
        "recommended_seeds": seeds,
    }


def start_compact(slug, convert=False):
    """Start a background job to compact one investigation; convert: also convert its export-era network runs, an
    explicit choice (it needs extra disk while it runs), never part of an ordinary or automatic Compact (#81)."""
    from voyager import storage_compact
    d = _core.inv_dir(slug)
    with rebuild.admission(d):
        reason = _jobs._busy_reason(d)
        if reason:
            raise RuntimeError(f"Compact is unavailable while {reason}.")
        rec_pending, rec_reason = storage_compact._recovery_status(d / "entities")
        if rec_pending and not storage_compact.interrupted_undo(d):
            raise RuntimeError(f"Compaction blocked: {rec_reason}")
        return _spawn_compact(d, automatic=False, convert=bool(convert)).name


def compact_archived(d, token=None):
    """The archive's own compaction: one ordinary Compact job, recorded in the archive flag before it is launched,
    so that it alone passes the freeze (archive.frozen's owner). Refused, like Compact, while a job writes the case
    or a kept undo waits for the owner. Returns the job id (the one already recorded, when there is one)."""
    from voyager import archive, storage_compact
    with rebuild.admission(d):
        rec = archive.state(d)
        if rec is None or rec.get("token") != token:
            return None                     # unarchived (or archived anew) meanwhile
        if rec.get("job"):
            return rec["job"]
        reason = _jobs._busy_reason(d)
        if reason:
            raise RuntimeError(f"Compact is unavailable while {reason}.")
        live = _jobs._live_jobs(d)          # from the launch records: a runner that cannot be identified runs
        if live:
            raise RuntimeError(f"Compact is unavailable while job(s) may still run: {', '.join(live)[:200]}.")
        rec_pending, rec_reason = storage_compact._recovery_status(d / "entities")
        if rec_pending and not storage_compact.interrupted_undo(d):
            raise RuntimeError(f"Compaction blocked: {rec_reason}")
        rebuild.require_available(d, archived_ok=True)     # its launch's own check, before any job exists (#132)
        argv = [PY, "-m", "voyager.storage_compact", "compact", str(d)]
        jid = _jobs._allocate_job(d, "compact", "Compact storage (archived investigation)",
                                  [{"name": "Compact storage", "argv": argv}], meta={"compact": True, "by": "Archive"})
        archive.amend(d, token, job=jid)
        try:
            _jobs._spawn(d / "jobs" / jid)
        except Exception as e:              # never launched: not left queued behind the failure the flag shows
            def failed(job, e=e):
                if job.get("status") == "queued":
                    job.update(status="failed", ended=_core._now(), pid=None, error=str(e)[:300])
            _core._modify_job(d / "jobs" / jid, failed)
            raise
    return jid


def queue_discard(slug, run, stamp):
    """One confirmation, one detached job. Claim priority before asking other work to yield."""
    from voyager import network_stream, storage_compact
    d = _core.inv_dir(slug)
    nd = d / "network" / _core.check_job_id(run)
    with rebuild.admission(d):
        owner = rebuild.pending_discard(d)
        if owner:
            if (_read(d / "jobs" / owner / "job.json", {}).get("meta") or {}).get("run") == run:
                return owner
            raise RuntimeError("Another conversion scratch cleanup is in progress. See Jobs.")
        rebuild.require_available(d)
        owned, unknown = network_stream.convert_scratch(nd, verify_source=False)
        if unknown or nd / network_stream.CONVERT_DIR / "source.json" not in owned:
            raise RuntimeError("Cannot verify ownership of all conversion files. Nothing was removed.")
        if not stamp or stamp != storage_compact.staging.stage_stamp(nd, owned):
            raise RuntimeError("Conversion scratch changed. Review the refreshed size before confirming again.")
        active = list(_jobs._active_jobs(d))
        if any(st["kind"] == "rebuild" for st in active):
            raise RuntimeError("Rebuild owns these files; its saved recovery plan must finish first.")
        jid = _jobs._new_job(d, "discard", f"Discard conversion scratch of {run}",
                             [{"name": "Check export and discard scratch"}], meta={"run": run, "stamp": stamp})
        _jobs._spawn(d / "jobs" / jid)
        # A queued runner cannot claim while admission is held. Active compaction cooperates via its marker.
        for st in active:
            if st["kind"] == "compact" or st["status"] == "queued":
                _jobs.stop_job(slug, st["id"], d=d)
        return jid


def run_discard(d, jid, meta):
    """Only the confirmed runner may enter here. Its queue entry excludes new case writes."""
    from voyager import storage_compact
    run = _core.check_job_id(meta["run"])
    nd = d / "network" / run
    for st in _jobs._active_jobs(d, jid):
        if st["kind"] in ("compact", "rebuild", "discard"):
            continue  # never terminate a maintenance worker
        _jobs.stop_job(d.name, st["id"], d=d)
    with rebuild.admission(d):
        rebuild.require_available(d, jid)
        if rebuild.pending_discard(d) != jid:
            raise RuntimeError("The discard is no longer active.")
        if _jobs._run_busy(d, run):
            raise RuntimeError("The network run still has a writer. Nothing was removed.")
        result = storage_compact.discard_convert_stage(nd, stamp=meta["stamp"])
        if not result["ok"]:
            raise RuntimeError(result["reason"])
        storage_compact.invalidate_investigation_cache(d)
        return result["freed_bytes"]


def pack_finished_windows(log, log_for=None):
    """The export packer's pass (run.py, every ten minutes): the finished windows of older exporters' runs are
    compressed, case by case. An archived case, or one whose results are busy, is left alone."""
    from voyager import archive, exportfiles
    if not _core.INV_ROOT.is_dir():
        return
    for inv in _core.INV_ROOT.iterdir():
        if not (inv / "investigation.json").is_file() or archive.frozen(inv) is not None:
            continue
        try:
            with rebuild.result_access(inv, "packing finished export windows"):
                if (inv / "investigation.json").is_file() and archive.frozen(inv) is None:
                    exportfiles.sweep(inv, log, log_for)
        except rebuild.ResultsBusy:
            continue


def discard_convert_stage(slug, run, *, stamp=None):
    """Discard the pre-install conversion stage of one network run of the investigation, the owner's confirmed
    choice (#81). Refused while a job works on the investigation; the storage module refuses the rest."""
    from voyager import storage_compact
    d = _core.inv_dir(slug)
    run = str(run or "")
    nd = d / "network" / run
    if not run or run in (".", "..") or "/" in run or "\\" in run or ":" in run or not nd.is_dir():
        raise ValueError("Unknown network run.")
    with rebuild.admission(d):
        rebuild.require_available(d)
        reason = _jobs._busy_reason(d)
        if reason:
            raise RuntimeError(f"Discarding is unavailable while {reason}.")
        if storage_compact.unproven_job_undo(d / "entities"):
            raise RuntimeError("Wait for the interrupted round to be recovered before discarding.")
        res = storage_compact.discard_convert_stage(nd, stamp=stamp)
    if not res["ok"]:
        raise RuntimeError(f"Not discarded: {res['reason']}")
    storage_compact.invalidate_investigation_cache(d)
    return res


def _spawn_compact(d, *, automatic, recovery_only=False, convert=False):
    title = ("Automatic storage compaction" if automatic
             else "Convert old network runs (uses extra disk while it runs)" if convert else "Compact storage")
    argv = [PY, "-m", "voyager.storage_compact", "compact", str(d)]
    if automatic:
        argv.append("--automatic")
    if convert:
        argv.append("--convert")
    if recovery_only:
        title = "Recover interrupted storage compaction"
        argv.append("--recover-only")
    jid = _jobs._new_job(d, "compact", title, [{"name": "Compact storage", "argv": argv}],
                   meta={"compact": True, "by": "automatic" if automatic else "Compact"})
    jd = d / "jobs" / jid
    _jobs._spawn(jd)
    return jd


@_case_writer
def resolve_compact_recovery(slug, action):
    """Owner's way out of a kept recovery copy: "keep" the compacted database (delete the copy) or "restore" the
    copy in place. Refused while jobs or compaction run on the investigation."""
    from voyager import storage_compact
    d = _core.inv_dir(slug)
    if _jobs._inv_busy(d) or storage_compact.is_compaction_locked(d):
        raise RuntimeError("Wait until active jobs and compaction finish.")
    return storage_compact.resolve_recovery(d, action)


_COMPACT_PASS = threading.Event()     # set while an automatic compactor pass runs, measuring included


def _request_compact_yield(jd, reason):
    from voyager import jobrun, storage_compact
    path = jd / "yield.json"
    with jobrun.locked(path):
        pending = jobrun.optional(path).get("reason")
        if not pending or (pending == storage_compact.UPDATE_YIELD_REASON and pending != reason) or (
                pending == TOPUP_YIELD_REASON and reason == USER_STOP_REASON):
            _write(path, {"reason": reason})


def compaction_running():
    """Give automatic work its first unit. Owner-started workers survive the server restart:
    neither stop them for an update nor wait for a whole archive or manual conversion."""
    from voyager import jobrun, storage_compact, updater
    running = _COMPACT_PASS.is_set() or _COMPACT_LOCK.locked()
    if _core.INV_ROOT.is_dir():
        for p in _core.INV_ROOT.iterdir():
            if not (p / "investigation.json").is_file():
                continue
            detached = False
            for jd in (p / "jobs").glob("compact-*"):
                job = jobrun.optional(jd / "job.json")
                if job.get("kind") == "compact" and jobrun.active(job, jd.name):
                    if (job.get("meta") or {}).get("by") in ("Archive", "Compact"):
                        if job.get("status") == "running":
                            detached = True
                        else:
                            running = True  # allow launch to settle, never request a stop
                        continue
                    running = True
                    if updater.holding.is_set():
                        _request_compact_yield(jd, storage_compact.UPDATE_YIELD_REASON)
            probe = storage_compact.is_compaction_locked_in_process if detached else storage_compact.is_compaction_locked
            running = running or probe(p)
    return running


def _automatic_unchanged(p):
    """Don't keep launching automatic jobs for an unchanged case with a terminal outcome."""
    from voyager import storage_compact
    last = storage_compact.last_compaction(p) or {}
    return (last.get("by") == "automatic" and last.get("retry") is False
            and bool(last.get("identity")) and last.get("identity") == storage_compact.identity(p))


def _user_stopped(p):
    """The case's newest Compact job (recovery jobs aside) was stopped by the user: automatic passes leave the case
    alone until a Compact is started by hand. Read from the job itself, so jobs from before this rule count too."""
    jd = p / "jobs"
    if not jd.is_dir():
        return False
    for j in sorted((x for x in jd.glob("compact-*") if x.is_dir()), key=lambda x: x.name, reverse=True):
        job = _read(j / "job.json", {}) or {}
        if job.get("kind") != "compact":
            continue
        if any("--recover-only" in (s.get("argv") or ()) for s in job.get("steps") or ()):
            continue
        return (_read(j / "yield.json", {}) or {}).get("reason") == USER_STOP_REASON
    return False


def _needs_recovery(p):
    from voyager import storage_compact
    return bool(storage_compact.interrupted_undo(p) or storage_compact.network.interrupted_install(p))


def priority_topup(p):
    """Queue missing evidence independently of routine reports. The runner waits for the storage lock.
    Only automatic compaction yields; an interrupted install or rollback must finish first."""
    from voyager import cred_seeds
    if not (p / "entities" / "case.json").is_file():
        return None
    with rebuild.admission(p):
        if _needs_recovery(p) or (p / rebuild.MARK).exists():
            return None
        compact, reporting = [], None
        for job in _jobs._active_jobs(p):
            if job['kind'] == 'entities' and (job.get('meta') or {}).get('topup') and not reporting:
                reporting = job['id']  # queue_topup verifies the matching live attempt and its phase
                continue
            if job["kind"] != "compact" or (job.get("meta") or {}).get("by") != "automatic":
                return None
            jd = p / "jobs" / job["id"]
            if any("--recover-only" in step["argv"] for step in _read(jd / "job.json", {}).get("steps", [])):
                return None
            compact.append(jd)
        if cred_seeds.auto_added(p / "entities", prune_stale=False):
            return None  # the normal refresh must remove invalid automatic seeds before another search
        if reporting:
            return None if compact else _reports.queue_topup(p, reporting=reporting)
        jid = _reports.queue_topup(p)
        if not jid and not compact:
            return _reports.queue_accounts(p)
        if jid and _jobs._launch_live(_read(p / "jobs" / jid / "job.json", {}), jid):
            for jd in compact:
                _request_compact_yield(jd, TOPUP_YIELD_REASON)
        return jid


def compact_idle_tick(stop_event=None, log=None, *, recovery_only=False):
    """Automatically compact bloated or legacy investigations, largest saving first. An investigation is left alone
    while a job works on it; work on other investigations does not hold it back. Stops between investigations when
    a restart is requested or an update waits."""
    if not _core.INV_ROOT.is_dir():
        return []
    from voyager import updater
    from . import compact_stop
    # A worker can outlive an app update, including one requested while Stop was pending.
    for marker in _core.INV_ROOT.glob("*/jobs/compact-*/yield.json"):
        if (marker.parents[2] / "investigation.json").is_file():
            compact_stop.schedule(marker.parent)
    _COMPACT_PASS.set()
    try:
        if updater.holding.is_set():        # an update already waits: it goes first, this pass comes after it
            return []
        return _compact_pass(stop_event, log, recovery_only=recovery_only)
    finally:
        _COMPACT_PASS.clear()


def _compact_job(p, stop_event, log, *, recovery_only=False):
    from voyager import storage_compact, updater
    stop_event = stop_event if stop_event is not None else threading.Event()
    with rebuild.admission(p):
        if (p / rebuild.MARK).exists() or stop_event.is_set() or _jobs._busy_reason(p):
            return {"busy": True}
        if not recovery_only and (_user_stopped(p) or hold.held(p) is not None):  # inspection can predate the user's Stop
            return {"busy": True}
        if recovery_only and not _needs_recovery(p):
            return {"busy": True}
        jd = _spawn_compact(p, automatic=True, recovery_only=recovery_only)
    while True:
        st = _jobs.job_status(p, jd.name, tail=0)
        if st["status"] not in ("queued", "running", "waiting"):
            return st["outcome"] or {"failed": True, "reason": st.get("error") or f"job {st['status']}"}
        if stop_event.is_set():
            return {"busy": True, "detached": True}
        if updater.holding.is_set() and not st.get("yield_reason"):
            _request_compact_yield(jd, storage_compact.UPDATE_YIELD_REASON)
        if stop_event.wait(5):
            return {"busy": True, "detached": True}


def _idle_estimate(p):
    """Free SQLite pages plus the rows compaction would delete (the removable-bytes counter the writer keeps), both
    read in one read transaction, never by a scan. An unknown counter is never taken as zero: free pages alone must
    then reach the threshold. Pruning rows needs only a round's bounded space; returning free pages of an older
    store needs room for its rewrite."""
    from voyager import storage_compact as sc
    ed = p / "entities"
    db = ed / "mapper.db"

    def skip(why):
        return {"needs_compaction": False, "skip": f"Automatic compaction skipped: {why}; run Compact to prune rows."}

    if sc._recovery_status(ed)[0]:
        return {"needs_compaction": False}  # recovery has its own instructions
    try:
        with closing(sqlite3.connect(db.absolute().as_uri() + "?mode=ro", uri=True, timeout=0)) as con:
            con.execute("BEGIN")
            page, pages, unused, mode = (int(con.execute(f"PRAGMA {key}").fetchone()[0])
                                         for key in ("page_size", "page_count", "freelist_count", "auto_vacuum"))
            removable = sc.common.read_removable(con)
        if page <= 0 or not 0 <= unused < pages:
            return skip("reclaimable space unknown")
        total, reclaim = pages * page, unused * page
        mib = 2**20
        threshold = max(64, min(1024, (total + 100 * mib - 1) // (100 * mib)))
        if removable is None and reclaim < threshold * mib:
            return skip(f"under {threshold} MiB of free pages and the removable rows unknown")
        rows = removable or 0
        if reclaim + rows < threshold * mib:
            return skip(f"under {threshold} MiB reclaimable")
        free = shutil.disk_usage(ed).free
        if free < sc.FREE_RESERVE + sc.ROUND_MIN:
            return skip("not enough disk space for a pruning round")
        if rows < threshold * mib:       # the free pages are needed to reach the threshold: they must go back
            if mode == 0 and free < 2 * (total - reclaim) + sc.FREE_RESERVE:
                return skip("not enough disk space to return free pages")
            if mode not in (0, 2):
                return skip("free pages can only be reused")
        return {"needs_compaction": True, "total_bytes": total, "reclaimable_bytes_est": reclaim + rows}
    except (sqlite3.Error, OSError, TypeError, ValueError):
        return skip("reclaimable space unknown")


def _compact_pass(stop_event, log, *, recovery_only=False):
    from voyager import archive, updater
    done = []
    candidates = []
    for p in sorted(_core.INV_ROOT.iterdir()):
        if stop_event is not None and stop_event.is_set():
            return done
        if not (p.is_dir() and (p / "investigation.json").is_file()) or archive.frozen(p) is not None:
            continue
        # Queue before picking any idle work, even with automatic compaction disabled.
        try:
            if priority_topup(p):
                continue
        except Exception as e:
            if log:
                log(f"Evidence update check of {p.name} skipped: {e}")
        try:
            with rebuild.result_access(p, "checking storage compaction candidates"):
                if not (p / "investigation.json").is_file():
                    continue
                stopped = _user_stopped(p) or hold.held(p) is not None
                if _needs_recovery(p):
                    candidates.append((float("inf"), 0, p, recovery_only or stopped))
                    continue
                if recovery_only or stopped:      # a user's Stop holds until a Compact by hand; recovery still runs
                    continue
                info = _idle_estimate(p)
                if info.get("skip"):
                    _AUTO_SKIP[p] = info["skip"]
                else:
                    _AUTO_SKIP.pop(p, None)
        except Exception:
            continue
        if info.get("needs_compaction") and not _automatic_unchanged(p):
            candidates.append((info.get("reclaimable_bytes_est") or 0, info.get("total_bytes") or 0, p, False))
    candidates.sort(key=lambda x: (-x[0], -x[1], x[2].name))
    if not candidates or not _COMPACT_LOCK.acquire(blocking=False):
        return done
    attempted = False                   # a compaction that ran (one a job of its case refused does not count)
    try:
        for _rec, _tot, p, recover in candidates:
            if (stop_event is not None and stop_event.is_set()) or (attempted and updater.holding.is_set()):
                break                   # an update waiting yields the pass only after one real attempt
            if _jobs._inv_busy(p):
                continue
            try:
                res = (_compact_job(p, stop_event, log, recovery_only=True) if recover
                       else _compact_job(p, stop_event, log))
                done.append(res)
                attempted = attempted or not res.get("busy")
                if res.get("failed") and not res.get("busy"):
                    if log:
                        log(f"Idle storage compaction of {p.name} did not complete: {res.get('reason')}")
                if log and res.get("reclaimed_bytes"):
                    log(f"Idle storage compaction of {p.name}: reclaimed {res['reclaimed_bytes'] / 2**20:,.1f} MB "
                        f"({res['bytes_before'] / 2**20:,.1f} MB -> {res['bytes_after'] / 2**20:,.1f} MB)")
            except Exception as e:
                if log:
                    log(f"Idle storage compaction of {p.name} skipped: {e}")
    finally:
        _COMPACT_LOCK.release()
    return done
