"""Incident report freshness: automatic refresh with bounded retries, manual retry, status."""
import threading
import time
from pathlib import Path

from voyager import rebuild
from app.config import logger
from .core import _case_writer, _cred_step, _read
from . import core as _core, entities as _entities, jobs as _jobs, summaries as _summaries


_REFRESH_LOCKS_GUARD = threading.Lock()
_REFRESH_LOCKS = {}         # slug -> threading.Lock (per-investigation, never blocks other slugs)
_REFRESH_INFLIGHT = set()   # slugs currently being checked/refreshed asynchronously


def _slug_refresh_lock(slug):
    with _REFRESH_LOCKS_GUARD:
        lk = _REFRESH_LOCKS.get(slug)
        if lk is None:
            lk = threading.Lock()
            _REFRESH_LOCKS[slug] = lk
        return lk


COMPACT_FIRST = threading.Event()       # cleared by run.py at a start; set once automatic compaction had its turn
COMPACT_FIRST.set()


def refresh_report_async(slug, include_creds=True):
    """Non-blocking wrapper around refresh_report(slug) for HTTP page/poll handlers.

    Runs at most one background check per slug at a time so opening or polling an investigation
    never stalls for tens of seconds waiting on disk/SQLite cleanup or another investigation's lock.
    Does nothing until automatic compaction has had its first turn after a start (the report refresher
    catches up then).
    """
    if not COMPACT_FIRST.is_set():
        return False
    from voyager import archive
    try:
        if archive.frozen(_core.inv_dir(slug)) is not None:   # no thread at all for an archived case
            return False
    except (FileNotFoundError, ValueError):
        return False
    with _REFRESH_LOCKS_GUARD:
        if slug in _REFRESH_INFLIGHT:
            return False
        _REFRESH_INFLIGHT.add(slug)

    def _go():
        try:
            refresh_report(slug, include_creds=include_creds)
        except (OSError, ValueError, RuntimeError) as e:
            logger.warning("background report refresh of %s skipped: %s", slug, e)
        except Exception as e:
            logger.error("background report refresh of %s failed: %s", slug, e)
        finally:
            with _REFRESH_LOCKS_GUARD:
                _REFRESH_INFLIGHT.discard(slug)

    threading.Thread(target=_go, daemon=True, name=f"refresh-{slug[:24]}").start()
    return True


REPORT_AUTO_RETRIES = 2


def _report_is_valid_current(d, target_version):
    """True only when incident_report.html exists, is stamped >= target_version, and is a complete HTML document."""
    from voyager.analyzers.incident import workspace

    try:
        version, complete, _ = workspace.report_file_stamp(Path(d) / "entities")
        return complete and version is not None and version >= target_version
    except OSError:
        return False


def _report_current(d, evaluate=True, *, stamp=None):
    """The one rule both the background refresh and opening a case use: the report is complete and either written
    at REPORT_VERSION, or written earlier by a format whose later bumps none apply to this case's records
    (report_scope). False regenerates it."""
    from voyager import report_scope
    from voyager.analyzers import incident
    from voyager.analyzers.incident import workspace

    if evaluate:
        # a rebuild a new module needs is recorded first, from what mapped the records, whatever the report file
        # says: a missing or cut-short report is written again and must never hide it (#111)
        report_scope.flag_rebuild(d, incident.REPORT_VERSION, incident.REPORT_SCOPE)
    try:
        version, complete, _ = stamp or workspace.report_file_stamp(Path(d) / "entities")
    except OSError:
        return False
    if not complete or version is None:
        return False
    if version >= incident.REPORT_VERSION:
        return True
    if not evaluate:            # the status path: a valid mark only, never the facts (#98)
        return report_scope.marked(d, version, incident.REPORT_VERSION, incident.REPORT_SCOPE)
    # In scope: the report is written again with what the stored records allow
    return report_scope.skips(d, version, incident.REPORT_VERSION, incident.REPORT_SCOPE)


def _settle(d):
    """Settle the rebuild records whose job finished, whoever reads them (the page or a background refresh): a
    finished rebuild "done"; a finished top-up settles each version from its own module only (R7): "done" when
    nothing is left for it, otherwise "partial" with what is left by kind ("left", topup.left; "count": its windows;
    "reasons": why pulls were not updated), which only the owner's rebuild reads. Returns (records, [(record, its
    job's status), ...] of the ones still open)."""
    from voyager import report_scope, topup as _topup
    from voyager.analyzers import incident
    rec = report_scope.rebuilds(d)
    open_, settled = [], False
    for r in rec.values():
        if not isinstance(r, dict) or r.get("state") in ("done", "partial") or not isinstance(r.get("version"), int):
            continue
        st = _jobs.job_status(d, r["job"], tail=0) if r.get("job") else {}
        if st.get("status") != "done":
            open_.append((r, st))
            continue
        job = _read(Path(d) / "jobs" / r["job"] / "job.json", {}) or {}
        name = (incident.REPORT_SCOPE.get(r["version"]) or {}).get("analyzer") \
            if (job.get("meta") or {}).get("topup") else None
        got = _topup.left(Path(d) / "entities", [name]) if name else {}
        left = {k: int(n) for k, n in got.items() if n}
        for k in ("count", "left", "reasons"):
            r.pop(k, None)
        if left:                    # anything it could not read or confirm, never "done" (#149); never retried
            r.update(state="partial", count=int(got.get("windows") or 0), left=left)
            if left.get("not_updated"):
                r["reasons"] = _topup.reasons(Path(d) / "entities", [name])
        else:
            r["state"] = "done"
        settled = True
    if settled:
        report_scope.save_rebuilds(d, rec)
    return rec, open_


def _rebuild_status(d):
    """The rebuild this case still needs for a new module: {"version", "module", "job", "state", "error"} (job and
    live state of the rebuild the owner started for it, if any); None when none is needed. Driven by the record
    (rebuild_check.json), never by the report's version; a completed rebuild job settles every version it was
    started for (_settle). "partial": a top-up left "count" windows only a rebuild reads; "refused": why an
    automatic top-up did not start."""
    from voyager import report_scope
    from voyager.analyzers import incident

    rec, open_ = _settle(d)
    pending = [(r["version"], r, st) for r, st in open_]
    pending += [(r["version"], r, {"status": "partial"}) for r in rec.values()
                if isinstance(r, dict) and r.get("state") == "partial" and isinstance(r.get("version"), int)]
    if not pending:
        return None
    version, r, st = max(pending, key=lambda x: x[0])
    partial = r.get("state") == "partial"
    job = (_read(Path(d) / "jobs" / r["job"] / "job.json", {}) or {}) if r.get("job") else {}
    topup = bool((job.get("meta") or {}).get("topup")) and not partial
    error = st.get("error")
    if topup and st.get("status") == "interrupted" and int(r.get("resumes") or 0) >= TOPUP_RESUMES:
        error = f"it stopped {int(r['resumes']) + 1} times without finishing"
    out = {"version": version, "module": report_scope.module(incident.REPORT_SCOPE, version), "job": r.get("job"),
           "state": st.get("status"), "error": error, "topup": topup}
    if partial:
        out["count"] = int(r.get("count") or 0)
        out["left"] = r.get("left") if isinstance(r.get("left"), dict) else {"windows": out["count"]}
        if isinstance(r.get("reasons"), dict):
            out["reasons"] = r["reasons"]
    if r.get("refused"):
        out["refused"] = r["refused"]
    return out


def _topup_elsewhere():
    """Whether a top-up job of any case is still active: one case at a time."""
    if not _core.INV_ROOT.is_dir():
        return False
    for c in _core.INV_ROOT.iterdir():
        for jd in (c / "jobs").glob("entities-*") if (c / "jobs").is_dir() else ():
            job = _read(jd / "job.json", {}) or {}
            if (job.get("meta") or {}).get("topup") and job.get("status") in ("queued", "running", "waiting") \
                    and _jobs.job_status(c, jd.name, tail=0)["status"] in ("queued", "running", "waiting"):
                return True
    return False


def _endpoint(base):
    """An instance's endpoint as compared (R6, A2): scheme and host case-insensitive; port and path as written."""
    from urllib.parse import urlsplit
    u = urlsplit(str(base).strip())
    return f"{u.scheme.lower()}://{u.netloc.lower()}{u.path.rstrip('/')}"


def _topup_transport(d):
    """The exporter options of the case's own Splunk instance for an automatic search (#151): the instance it names,
    by exact name, only while it points where the case's searches went. ValueError (the reason) when it was removed,
    now points elsewhere, or the searches recorded no endpoint or several: never another instance or the default."""
    from voyager import voyager_settings
    d = Path(d)
    name = (_read(d / "investigation.json", {}) or {}).get("instance")
    s = voyager_settings.load()
    inst = next((i for i in s.get("instances") or [] if name and i.get("name") == name), None)
    if inst is None or not inst.get("base"):
        raise ValueError("its Splunk instance is no longer in Settings")
    used = set()
    jobs = d / "jobs"
    for jd in (sorted(p for p in jobs.iterdir() if p.is_dir()) if jobs.is_dir() else ()):
        job = _read(jd / "job.json", {}) or {}
        if job.get("kind") != "entities" or (job.get("meta") or {}).get("topup"):
            continue
        for step in job.get("steps") or []:
            argv = step.get("argv") or []
            base = rebuild._arg(argv, "--base") if "voyager.pivot_graph" in argv else None
            if base:
                used.add(_endpoint(base))
    groups = (_read(d / "entities" / "case.json", {}) or {}).get("groups") or {}
    used |= {_endpoint(g["rebuild_transport"]["base"]) for g in groups.values()
             if isinstance(g, dict) and isinstance(g.get("rebuild_transport"), dict)
             and g["rebuild_transport"].get("base")}
    if not used:
        raise ValueError("its searches recorded no Splunk endpoint")
    if used != {_endpoint(inst["base"])}:
        raise ValueError("its Splunk instance now points elsewhere than its searches went")
    args = ["--base", inst["base"], "--locale", inst.get("locale") or "en-US",
            "--max-jobs", str(s.get("max_jobs") or 2)]
    return args + (["--app", inst["app"]] if inst.get("app") else [])


TOPUP_RESUMES = 3                       # automatic resumes of an interrupted top-up making no progress (#153)
_ACTIVE = ("queued", "running", "waiting")
_TOPUP_ADMISSION = threading.RLock()    # one start or resume decision at a time, across every case (#153)
_BINDING = ("--base", "--locale", "--app")


def _binding(argv):
    """The instance a top-up's search goes to, as its argv says: (endpoint, locale, app)."""
    base = rebuild._arg(argv, "--base")
    return (_endpoint(base) if base else None, rebuild._arg(argv, "--locale"), rebuild._arg(argv, "--app"))


def _transport_record(argv):
    """The non-secret transport a top-up records for its own Stop (R5): base, locale, app as given."""
    return {k[2:]: rebuild._arg(argv, k) for k in _BINDING if rebuild._arg(argv, k)}


def topup_admit(d, jid):
    """Admission of a top-up job's start or resume (R6, A2, A3), the same rule as its queueing: its search step runs
    only for the modules a version still positively wants, only while no other case's top-up is active, and only
    through the case's own instance with the argv it was queued with. A module that dropped out is planned out of
    the argv; nothing left, another instance or another argv pauses it with the reason (RuntimeError "paused: ...",
    said on the badge). A report-only continuation (a later step) needs none of it."""
    from voyager import report_scope
    from voyager.analyzers import incident
    d = Path(d)
    jd = d / "jobs" / jid
    job = _read(jd / "job.json", {}) or {}
    if not (job.get("meta") or {}).get("topup") or int(job.get("step") or 0) >= 1:
        return
    with _TOPUP_ADMISSION:
        rec = report_scope.rebuilds(d)
        mine = [r for r in rec.values() if isinstance(r, dict) and r.get("job") == jid
                and r.get("state") not in ("done", "partial") and isinstance(r.get("version"), int)]

        def pause(why):
            for r in mine:
                r["refused"] = why
            report_scope.save_rebuilds(d, rec)
            raise RuntimeError(f"paused: {why}")

        names = sorted({incident.REPORT_SCOPE[r["version"]]["analyzer"] for r in mine if _wanted(d, r)})
        if not names:
            pause("its module has nothing it can read now")
        if _topup_elsewhere():
            pause("another investigation's update is running")
        try:
            common = _topup_transport(d)
        except (ValueError, TypeError, KeyError, OSError) as e:
            pause(str(e))
        argv = list(job["steps"][0].get("argv") or [])
        if _binding(argv) != _binding(common):
            pause("its Splunk instance or options changed since it was queued")
        if rebuild._arg(argv, "--analyzers") != ",".join(names):
            def replan(job):
                a = job["steps"][0]["argv"]
                a[a.index("--analyzers") + 1] = ",".join(names)
            _jobs._modify_job(jd, replan)
        for r in mine:
            r.pop("refused", None)
        report_scope.save_rebuilds(d, rec)


def _wanted(d, r):
    """An automatic search for this need only on current positive facts (#152): its version is an installed typed
    module's, the case's records are known and of its scope, and the module positively has windows to measure.
    Unknown facts, an obsolete need, or a coverage that says nothing start nothing."""
    import sqlite3
    from voyager import report_scope
    from voyager.analyzers import incident
    scope = incident.REPORT_SCOPE.get(r["version"])
    if not report_scope.valid(scope):
        return False
    a = report_scope._typed(scope.get("analyzer"))
    if a is None:
        return False
    try:
        got = report_scope.facts(d)
        return got is not None and report_scope._applies(got, scope) and report_scope._evidence(d, scope) is True \
            and report_scope._unmeasured(d, a) is True
    except (OSError, ValueError, TypeError, sqlite3.Error):
        return False


def queue_topup(d):
    """Auto top-up: a rebuild a new typed module needs (rebuild_check.json, state "needed") becomes a background job
    that reads the case's pulls again for that module only (pivot_graph topup), then writes the report: no button,
    no confirm, one case at a time, low priority (every runner is), never on a case the rebuild guard refuses (an
    archived case, a rebuild, a discard), only on current positive facts and the case's own instance. Each record
    is settled and decided on its own: a finished job settles here too; a stopped, failed or "partial" one stays
    paused (Jobs resumes it, or the owner's rebuild) and holds back no other need. An interrupted top-up is resumed,
    at most TOPUP_RESUMES times without progress. A version that is not a typed module's keeps the owner's Rebuild.
    Returns the job id it queued or resumed."""
    with _TOPUP_ADMISSION:
        return _queue_topup(Path(d))


def _queue_topup(d):
    from voyager import report_scope
    from voyager.analyzers import incident
    rec, open_ = _settle(d)
    if any(st.get("status") in _ACTIVE for _, st in open_):
        return None                                     # this case's update is under way
    by_job = {}
    for r, st in open_:
        if r.get("job"):
            by_job.setdefault(r["job"], (st, []))[1].append(r)
    for jid, (st, rs) in by_job.items():
        job = _read(d / "jobs" / jid / "job.json", {}) or {}
        if not (job.get("meta") or {}).get("topup") or st.get("status") != "interrupted":
            continue                                    # stopped, failed, cancelled: paused for the owner
        progress = st.get("progress")
        tries = int(rs[0].get("resumes") or 0) if rs[0].get("progress") == progress else 0
        if tries >= TOPUP_RESUMES:
            continue                                    # it keeps stopping: Jobs shows it, the owner resumes it
        if _topup_elsewhere():
            return None
        for r in rs:
            r.update(resumes=tries + 1, progress=progress)
        report_scope.save_rebuilds(d, rec)
        try:
            _jobs.start_job(d.name, jid)
        except (RuntimeError, ValueError, OSError) as e:
            logger.info("top-up of %s not resumed: %s", d.name, e)
            return None
        return jid
    want = [r for r, _ in open_ if not r.get("job") and _wanted(d, r)]   # a "refused" record is asked again
    if not want or _topup_elsewhere():
        return None
    try:
        rebuild.require_available(d)
    except (RuntimeError, ValueError, TypeError, KeyError):
        return None
    try:
        common = _topup_transport(d)
    except (ValueError, TypeError, KeyError, OSError) as e:     # refused, said on the badge; nothing falls back
        for r in want:
            r["refused"] = str(e)
        report_scope.save_rebuilds(d, rec)
        return None
    version = max(r["version"] for r in want)
    names = sorted({incident.REPORT_SCOPE[r["version"]]["analyzer"] for r in want})
    title = f"Update for {report_scope.module(incident.REPORT_SCOPE, version)}"
    ed = d / "entities"
    steps = [{"name": title, "argv": [_core.PY, "-m", "voyager.pivot_graph", "topup", str(ed),
                                      "--analyzers", ",".join(names), *common],
              "progress": []},                  # its own record shows its progress (jobs._progress), R5
             _core._report_step(d)]
    jid = _jobs._new_job(d, "entities", title, steps, lock="entities", meta={"topup": version, "analyzers": names})
    from voyager import topup as _topup
    rec_path = d / "jobs" / jid / "topup.json"
    tr = _topup.Record(rec_path)
    tr.data["transport"] = _transport_record(common)
    tr.save()
    _jobs._modify_job(d / "jobs" / jid, lambda job: job["steps"][0]["argv"].extend(["--record", str(rec_path)]))
    for r in want:
        r.update(job=jid, state="queued")
        r.pop("refused", None)
    report_scope.save_rebuilds(d, rec)
    _jobs._spawn(d / "jobs" / jid)
    return jid


def note_rebuild(d, jid):
    """The owner started (or resumed) the investigation's rebuild: every version still waiting for one gets it."""
    from voyager import report_scope
    rec = report_scope.rebuilds(d)
    waiting = [r for r in rec.values() if isinstance(r, dict) and r.get("state") != "done" and r.get("job") != jid]
    for r in waiting:
        r.update(job=jid, state="queued")
    if waiting:
        report_scope.save_rebuilds(d, rec)


def report_status(slug):
    """Report freshness and bounded-retry recovery status for one investigation."""
    from voyager.analyzers import incident
    d = _core.inv_dir(slug)
    has_input = _entities._has_report_input(d)
    from voyager.analyzers.incident.workspace.store import report_file_info
    try:
        stamp, history_gap = report_file_info(d / "entities") if has_input else ([None, False, None], False)
    except OSError:
        stamp, history_gap = [None, False, None], False
    current = has_input and _report_current(d, evaluate=False, stamp=stamp)
    active = False
    auto_failed = 0
    last_error = ""
    jobs = d / "jobs"
    if jobs.is_dir():
        for jd in sorted(p for p in jobs.iterdir() if p.is_dir()):
            job = _read(jd / "job.json", {}) or {}
            meta = job.get("meta") or {}
            # A detached report can outlive an app update. Show it, but never charge a previous
            # version's failures against this version's retry budget.
            same = meta.get("report") == incident.REPORT_VERSION
            if not same and not (meta.get("report") and job.get("status") in ("queued", "running", "waiting")
                                 and job.get("kind") == "entities" and job.get("title") == "Incident report"):
                continue
            st_info = _jobs.job_status(d, jd.name, tail=0)
            st = st_info.get("status")
            if st in ("queued", "running", "waiting"):
                active = True
            elif same and (st in ("failed", "stopped", "cancelled") or (st == "done" and not current)):
                if not meta.get("manual_retry"):
                    auto_failed += 1
                if st_info.get("error"):
                    last_error = str(st_info["error"])
    retry = bool(has_input and not current and not active and auto_failed >= REPORT_AUTO_RETRIES)
    # A missing mark may just mean the scope check has not run yet. Do not promise a job or a rebuild.
    state = None
    if has_input and not current:
        state = ("active" if active else "retry" if retry else
                 "waiting_compaction" if not COMPACT_FIRST.is_set() else "pending")
    return {
        "refresh_state": state,
        "report_version": stamp[0] if stamp[1] else None,
        "command_history_gap": history_gap,
        "has_input": has_input,
        "current": current,
        "active": active,
        "auto_failed": auto_failed,
        "max_auto_retries": REPORT_AUTO_RETRIES,
        "needs_manual_retry": retry,
        "last_error": last_error,
        "rebuild": _rebuild_status(d),
    }


@_case_writer
def retry_report(slug):
    """Explicit manual recovery action when automatic report regeneration exhausted bounded retries."""
    from voyager.analyzers import incident
    with _slug_refresh_lock(slug):
        d = _core.inv_dir(slug)
        if not _entities._has_report_input(d):
            raise ValueError("This investigation has no mapped data to build a report from.")
        if _jobs._entities_busy(d):
            raise RuntimeError("Wait until active entity jobs finish before retrying the report.")
        return _entities._report_job(d, meta={"report": incident.REPORT_VERSION, "manual_retry": True}, include_creds=False)


def refresh_report(slug, include_creds=True):
    """L6: regenerate an investigation's report when missing or written by an older report format, from the results
    already on disk (no remap). Serialized per slug so concurrent page loads and startup background
    refreshers never spawn duplicate Incident report jobs and different investigations never block each other.
    Distinguishes active, failed/stopped, and successful jobs so failed upgrades recover with bounded retries
    (up to REPORT_AUTO_RETRIES) and never spin in an infinite loop. Returns the job id, or None."""
    from voyager import archive, cred_seeds
    from voyager.analyzers import incident
    from voyager import storage_compact
    d = _core.inv_dir(slug)
    if archive.frozen(d) is not None:       # archived: the report stays as it was archived
        return None
    with rebuild.admission(d), _slug_refresh_lock(slug):
        if (d / rebuild.MARK).exists():
            return None
        if not _entities._has_report_input(d) or storage_compact.is_compaction_locked(d):
            return None         # compaction first: the report is regenerated once it finishes
        current = _report_current(d)
        # Release 18.9: if an update just ruled one or more auto-added credential seeds unconditionally invalid
        # (e.g. auth-scheme tokens, bare hashes, plain words), stop any active entity search wasting Splunk time on
        # them, cancel its Splunk SIDs, prune/blacklist the invalid seeds, and immediately resume the valid ones.
        invalid_now = cred_seeds.auto_added(d / "entities", prune_stale=False)
        if invalid_now:
            busy = _jobs._entities_busy(d)
            for jd in busy:
                logger.info(f"Stopping entity job {jd.name} to remove {len(invalid_now)} invalid auto-added seed(s)")
                _jobs.stop_job(slug, jd.name)
            return _entities.delete_entities(slug, [v for _, v in invalid_now], include_creds=include_creds, blacklist=True)
        # Release 14.2 / 16.0.1 / 17.1: unmap stale auto-added seeds dropped by a current report once idle
        gone = cred_seeds.auto_added(d / "entities", prune_stale=current)
        if gone and not _jobs._entities_busy(d):
            return _entities.delete_entities(slug, [v for _, v in gone], include_creds=include_creds)
        # Release 18.48: detected clear passwords and high-signal attacker IPs wait in the Suggested Entities
        # confirmation queue instead of triggering automatic Splunk searches.
        # Auto-resume any already-mapped incomplete seeds in ONE combined Splunk search once per set.
        inc = _summaries._incomplete_seeds(d / "entities") if (include_creds and _cred_step(d) is not None) else []
        inc_tags = sorted(cred_seeds.tag(v) for v in inc)
        if _jobs._entities_busy(d):
            return None
        jobs = d / "jobs"
        inc_tried = False
        for jd in (sorted(p for p in jobs.iterdir() if p.is_dir()) if jobs.is_dir() else ()):
            job = _read(jd / "job.json", {}) or {}
            meta = job.get("meta") or {}
            if inc_tags and meta.get("resume_incomplete") == inc_tags:
                inc_tried = True
            if job.get("lock") == "entities" and job.get("status") in ("queued", "running", "waiting") and \
                    _jobs.job_status(d, jd.name, tail=0)["status"] in ("queued", "running", "waiting"):
                return None
        topup = queue_topup(d)                  # a new module's records: read again in the background (auto top-up)
        if topup:
            return topup
        if inc_tags and not inc_tried:
            return _entities.start_entities(slug, [], include_incomplete=True,
                                  title=f"Search {len(inc)} incomplete value(s)",
                                  extra_meta={"resume_incomplete": inc_tags,
                                              "report": incident.REPORT_VERSION})
        if current:
            return None
        auto_attempts = 0
        for jd in (sorted(p for p in jobs.iterdir() if p.is_dir()) if jobs.is_dir() else ()):
            job = _read(jd / "job.json", {}) or {}
            meta = job.get("meta") or {}
            if meta.get("report") != incident.REPORT_VERSION:
                continue
            st = _jobs.job_status(d, jd.name, tail=0)["status"]
            if st in ("queued", "running", "waiting"):
                return None
            if not meta.get("manual_retry"):
                auto_attempts += 1
        if auto_attempts >= REPORT_AUTO_RETRIES:
            return None
        return _entities._report_job(d, meta={"report": incident.REPORT_VERSION}, include_creds=False)


def _wait_for_job(d, jid, stop_event):
    """Until job jid of investigation d is no longer queued or running (or stop_event is set)."""
    while not (stop_event is not None and stop_event.is_set()):
        try:
            st = _jobs.job_status(d, jid, tail=0)["status"]
        except Exception:
            break
        if st not in ("queued", "running", "waiting"):
            break
        time.sleep(2)


def refresh_stale_reports(wait=True, stop_event=None, log=None):
    """Regenerate every investigation whose report is older than REPORT_VERSION, and a bump since applies to
    (report_scope), in the background (local disk only,
    no Splunk queries), one at a time so CPU stays light. Called shortly after startup/auto-update so investigations
    open instantaneously when the analyst connects later."""
    from voyager import archive
    if not _core.INV_ROOT.is_dir():
        return []
    started = []
    for p in sorted(_core.INV_ROOT.iterdir()):
        if stop_event is not None and stop_event.is_set():
            break
        if not (p.is_dir() and (p / "investigation.json").is_file()) or archive.frozen(p) is not None:
            continue
        slug = p.name
        try:
            jid = refresh_report(slug, include_creds=False)
        except Exception as e:
            if log:
                log(f"Background report refresh of {slug} skipped: {e}")
            continue
        if not jid:
            continue
        started.append((slug, jid))
        if log:
            log(f"Background report refresh started for {slug}: {jid}")
        if wait:
            _wait_for_job(p, jid, stop_event)
            # If the newly written current report dropped stale auto-added credential seeds, prune and rewrite immediately
            if not (stop_event is not None and stop_event.is_set()):
                try:
                    jid2 = refresh_report(slug, include_creds=False)
                except Exception:
                    jid2 = None
                if jid2:
                    started.append((slug, jid2))
                    if log:
                        log(f"Background stale-seed prune + rewrite started for {slug}: {jid2}")
                    _wait_for_job(p, jid2, stop_event)
    return started
