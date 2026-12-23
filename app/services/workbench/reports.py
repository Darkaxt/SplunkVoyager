"""Incident report freshness: automatic refresh with bounded retries, manual retry, status."""
import threading
import time
from pathlib import Path

from voyager import rebuild
from app.config import logger
from .core import _case_writer, _cred_step, _read
from . import hold, core as _core, entities as _entities, jobs as _jobs, summaries as _summaries
from .topups import cleanup as topups_cleanup, queue_topup, resume_topup, topup_state  # noqa: F401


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
    Before compaction has had its first turn only missing evidence may queue, not routine reports.
    """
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
MEMORY_AUTO_RETRIES = 1
LOWERED_MEMORY_RETRIES = 2


def _is_memory_failure(job) -> bool:
    return bool(job.get("error_class") == "MemoryLimit" or job.get("limit_phase") or job.get("rc") == 137)


def _lowered_memory_failure(job) -> bool:
    return bool(job.get("limit_lowered") is True and _is_memory_failure(job))


def _same_report_version(job, version, rev) -> bool:
    meta = job.get("meta") or {}
    if meta.get("report") != version:
        return False
    if rev is not None and meta.get("rev", 0) != rev:
        return False
    return True


def _same_report_budget(job, version, rev, build):
    """Shared retry-budget rule for report_status() and refresh_report(): charge failures only to
    the build that failed. Jobs without a recorded build do not count against a known build; without
    a known build sha, behave as before."""
    if not _same_report_version(job, version, rev):
        return False
    meta = job.get("meta") or {}
    job_build = job.get("build") or meta.get("build")
    if build and job_build != build:
        return False
    return True


def _report_retry_budget(d, version, rev, build, *, current=False, deferred=False) -> dict:
    """Shared retry budget for report_status() and refresh_report().

    When the last failure of this (version, rev) across any build was a full-ceiling MemoryLimit,
    a new build gets 1 automatic attempt instead of 2; other failures keep 2; lowered-ceiling
    MemoryLimit failures keep their own bound of 2 and flag retries to wait for full ceiling.
    """
    active = False
    auto_failed = 0
    lowered_failed = 0
    last_error = ""
    last_failure_key = None
    last_failure_full_mem = False
    jobs = d / "jobs"
    if jobs.is_dir():
        for jd in sorted(p for p in jobs.iterdir() if p.is_dir()):
            job = _read(jd / "job.json", {}) or {}
            meta = job.get("meta") or {}
            same_ver = _same_report_version(job, version, rev)
            same = _same_report_budget(job, version, rev, build)
            is_active_report = (
                meta.get("report") and job.get("status") in ("queued", "running", "waiting")
                and job.get("kind") == "entities" and job.get("title") == "Incident report"
            )
            if not same_ver and not is_active_report:
                continue
            st_info = _jobs.job_status(d, jd.name, tail=0)
            st = st_info.get("status")
            if st in ("queued", "running", "waiting") and (same or is_active_report):
                active = True
                continue
            if not deferred and (st in ("failed", "stopped", "cancelled") or (st == "done" and not current)):
                if same_ver and st == "failed":
                    fkey = (str(job.get("ended") or job.get("created") or ""), jd.name)
                    if last_failure_key is None or fkey > last_failure_key:
                        last_failure_key = fkey
                        last_failure_full_mem = _is_memory_failure(job) and not _lowered_memory_failure(job)
                if same:
                    if not meta.get("manual_retry"):
                        if _lowered_memory_failure(job):
                            lowered_failed += 1
                        else:
                            auto_failed += 1
                    if st_info.get("error"):
                        last_error = str(st_info["error"])
    max_retries = MEMORY_AUTO_RETRIES if last_failure_full_mem else REPORT_AUTO_RETRIES
    exhausted = bool(auto_failed >= max_retries or lowered_failed >= LOWERED_MEMORY_RETRIES)
    return {
        "active": active,
        "auto_failed": auto_failed,
        "lowered_failed": lowered_failed,
        "max_retries": max_retries,
        "exhausted": exhausted,
        "last_error": last_error,
    }


def _report_is_valid_current(d, target_version):
    """True only when incident_report.html exists, is stamped >= target_version, and is a complete HTML document."""
    from voyager.analyzers.incident import workspace

    try:
        version, complete, _ = workspace.report_file_stamp(Path(d) / "entities")
        return complete and version is not None and version >= target_version
    except OSError:
        return False


def _rev(d):
    """Job history is removable; only the case store knows the evidence revision."""
    from voyager import topup
    ed = Path(d) / "entities"
    # The durable attempt directory is created before the first export; deleting a log never removes it.
    return topup.revision(ed) if (ed / "topup").is_dir() else 0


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
    from voyager import topup
    rev = _rev(d)
    if rev is None or (rev and rev != topup.published_rev(Path(d) / "entities")):
        return False            # a top-up committed evidence the report has not read (ADD-1): a local refresh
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


def report_due(d):
    """Whether the case's report is about to be written again: it is there, but not what this version would write, and
    its automatic tries are not used up. (One cut short is told as that.)"""
    from voyager import updater
    from voyager.analyzers import incident
    from voyager.analyzers.incident import workspace
    version, complete, _ = workspace.report_file_stamp(Path(d) / "entities")
    if version is None or not complete or _report_current(d, evaluate=False):
        return False
    return not _report_retry_budget(d, incident.REPORT_VERSION, _rev(d), updater.running_build())["exhausted"]


def _rebuild_status(d):
    """The rebuild this case still needs for a new module: {"version", "module", "job", "state", "error"} (job and
    live state of the rebuild the owner started for it, if any); None when none is needed. Driven by the record
    (rebuild_check.json), never by the report's version; a completed rebuild job settles every version it was
    started for."""
    from voyager import report_scope
    from voyager.analyzers import incident

    rec = report_scope.rebuilds(d)
    pending, settled = [], False
    for r in rec.values():
        if not isinstance(r, dict) or r.get("state") == "done" or not isinstance(r.get("version"), int):
            continue
        st = _jobs.job_status(d, r["job"], tail=0) if r.get("job") else {}
        if st.get("status") == "done":
            r["state"], settled = "done", True
        else:
            pending.append((r["version"], r, st))
    if settled:
        report_scope.save_rebuilds(d, rec)
    if not pending:
        return None
    version, r, st = max(pending, key=lambda x: x[0])
    return {"version": version, "module": report_scope.module(incident.REPORT_SCOPE, version), "job": r.get("job"),
            "state": st.get("status"), "error": st.get("error")}


def note_rebuild(d, jid):
    """The owner started (or resumed) the investigation's rebuild: every version still waiting for one gets it."""
    from voyager import report_scope
    rec = report_scope.rebuilds(d)
    waiting = [r for r in rec.values() if isinstance(r, dict) and r.get("state") != "done" and r.get("job") != jid]
    for r in waiting:
        r.update(job=jid, state="queued")
    if waiting:
        report_scope.save_rebuilds(d, rec)


def report_status(slug, *, busy=None):
    """Report freshness and bounded-retry recovery status for one investigation."""
    from voyager.analyzers import incident
    d = _core.inv_dir(slug)
    has_input = _entities._has_report_input(d)
    from voyager.analyzers.incident.workspace.store import report_file_info
    try:
        stamp, history_gap, reason = (report_file_info(d / "entities", with_reason=True) if has_input else
                                      ([None, False, None], False, None))
    except OSError:
        stamp, history_gap, reason = [None, False, None], False, None
    # Storage supplies its existing busy check. Direct freshness checks before the
    # first attempt need only the report header, not a plan for a possible search.
    attempted = (d / 'entities' / 'topup').is_dir()
    deferred = busy and attempted
    current = None if deferred else has_input and _report_current(d, evaluate=False, stamp=stamp)
    from voyager import updater
    rev = None if deferred else _rev(d) if has_input else 0
    build = updater.running_build()
    budget = _report_retry_budget(d, incident.REPORT_VERSION, rev, build, current=bool(current), deferred=bool(deferred))
    active = budget["active"]
    auto_failed = budget["auto_failed"]
    last_error = budget["last_error"]
    max_retries = budget["max_retries"]
    retry = bool(has_input and not current and not active and budget["exhausted"])
    # A missing mark may just mean the scope check has not run yet. Do not promise a job or a rebuild.
    state = None
    if has_input and not current and (not deferred or active):
        state = ("active" if active else "retry" if retry else
                 "waiting_compaction" if not COMPACT_FIRST.is_set() else "pending")
    from . import origin_view
    if busy:
        states, origins = origin_view.progress(d) if attempted else ([], None)
    elif busy is False or attempted:
        states = _topup_status(d)
        origins = origin_view.status(d, states) if has_input else None
    else:
        states, origins = [], None
    return {
        "refresh_state": state,
        "report_version": stamp[0] if stamp[1] else None,
        "command_history_gap": history_gap,
        "command_reason": reason,
        "has_input": has_input,
        "current": current,
        "active": active,
        "auto_failed": auto_failed,
        "max_auto_retries": max_retries,
        "needs_manual_retry": retry,
        "last_error": last_error,
        "rebuild": _rebuild_status(d),
        "topup": states,
        "origins": origins,
    }


def _topup_status(d):
    try:
        return topup_state(d)
    except Exception as e:                  # the page still shows the report; the top-up's state is not known
        logger.warning("top-up state of %s not read: %s", Path(d).name, e)
        return [{"state": "unknown", "reason": "its state could not be read", "module": None}]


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


def queue_accounts(d):
    """Called under case admission, after other entity work and evidence recovery."""
    from voyager import archive, explicit_accounts, published, storage_compact, topup
    ed = d / "entities"
    if (not published.path(ed, explicit_accounts.FOUND).is_file() or archive.frozen(d) is not None
            or storage_compact.is_compaction_locked(d) or _jobs._entities_busy(d) or hold.held(d) is not None):
        return None
    try:
        rebuild.require_available(d)
        argv = topup.transport(d)
        pending = explicit_accounts.plan(ed, argv)
    except (RuntimeError, ValueError, OSError, TypeError, KeyError) as e:
        logger.warning("Cannot plan explicit account search for %s: %s", d.name, e)
        return None
    if not _report_current(d, evaluate=False):
        return None
    if not pending:
        from .topups import queue_origins
        return queue_origins(d, argv)
    scope = pending[0]
    for path in (d / "jobs").glob("entities-*/job.json"):
        if ((_read(path, {}) or {}).get("meta") or {}).get("account_scope") == scope:
            # Never auto-retry a stopped or failed account batch. The origin top-up is independent.
            from .topups import queue_origins
            return queue_origins(d, argv)
    title = "Search accounts: explicit-credential use"
    command = [_core.PY, "-m", "voyager.pivot_graph", "explicit-accounts", str(ed), "--scope", scope, *argv]
    steps = [{"name": title, "argv": command, "progress": _core._entity_progress(ed)}, _core._report_step(d)]
    jid = _jobs._new_job(d, "entities", title, steps, lock="entities", meta={"account_scope": scope})
    _jobs._spawn(d / "jobs" / jid)
    return jid


def refresh_report(slug, include_creds=True, *, background=False):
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
        if (d / rebuild.MARK).exists() or hold.held(d) is not None:     # paused by the owner's Stop
            return None
        if not _entities._has_report_input(d):
            return None
        if not COMPACT_FIRST.is_set() or storage_compact.is_compaction_locked(d):
            from .compaction import priority_topup
            return priority_topup(d)
        current = _report_current(d)
        # Release 18.9: if an update just ruled one or more auto-added credential seeds unconditionally invalid
        # (e.g. auth-scheme tokens, bare hashes, plain words), stop any active entity search wasting Splunk time on
        # them, cancel its Splunk SIDs, prune/blacklist the invalid seeds, and immediately resume the valid ones.
        invalid_now = cred_seeds.auto_added(d / "entities", prune_stale=False) if hold.held(d) is None else []
        if hold.held(d) is not None:            # each check may read for minutes: the owner paused meanwhile
            return None
        if invalid_now:
            busy = _jobs._entities_busy(d)
            for jd in busy:
                logger.info(f"Stopping entity job {jd.name} to remove {len(invalid_now)} invalid auto-added seed(s)")
                _jobs.stop_job(slug, jd.name)
            return _entities.delete_entities(slug, [v for _, v in invalid_now], include_creds=include_creds, blacklist=True)
        # Release 14.2 / 16.0.1 / 17.1: unmap stale auto-added seeds dropped by a current report once idle
        gone = cred_seeds.auto_added(d / "entities", prune_stale=current)
        if hold.held(d) is not None:
            return None
        if gone and not _jobs._entities_busy(d):
            return _entities.delete_entities(slug, [v for _, v in gone], include_creds=include_creds)
        # Y1: a password in clear not searched yet (a network run found it, or a search stopped) is searched on its
        # own, once per set (no confirmation: 545f837 had gated it; attacker IPs stay suggestions, never searched).
        can_search = include_creds and _cred_step(d) is not None
        pend = sorted(cred_seeds.tag(v) for v in cred_seeds.pending_all(d / "entities")) if can_search else []
        # Auto-resume any already-mapped incomplete seeds in ONE combined Splunk search once per set.
        inc = _summaries._incomplete_seeds(d / "entities", automatic=True) if (include_creds and _cred_step(d) is not None) else []
        inc_tags = sorted(cred_seeds.tag(v) for v in inc)
        busy = _jobs._entities_busy(d)
        if busy:
            from .compaction import priority_topup
            if len(busy) == 1 and (_read(busy[0] / 'job.json', {}).get('meta') or {}).get('topup'):
                return priority_topup(d)
            return None
        jobs = d / "jobs"
        inc_tried = creds_tried = False
        for jd in (sorted(p for p in jobs.iterdir() if p.is_dir()) if jobs.is_dir() else ()):
            job = _read(jd / "job.json", {}) or {}
            meta = job.get("meta") or {}
            if inc_tags and meta.get("resume_incomplete") == inc_tags:
                inc_tried = True
            if pend and meta.get("creds") == pend:
                creds_tried = True                  # never the same passwords searched twice
            if job.get("lock") == "entities" and job.get("status") in ("queued", "running", "waiting") and \
                    _jobs.job_status(d, jd.name, tail=0)["status"] in ("queued", "running", "waiting"):
                return None
        if hold.held(d) is not None:
            return None
        topups_cleanup(d)
        jid = queue_topup(d)                    # a new module's records read again in the background (auto top-up)
        if jid:
            return jid
        if hold.held(d) is not None:
            return None
        if inc_tags and not inc_tried:
            return _entities.start_entities(slug, [], include_incomplete=True,
                                  title=f"Search {len(inc)} incomplete value(s)",
                                  extra_meta={"resume_incomplete": inc_tags,
                                              "report": incident.REPORT_VERSION, "creds": pend})
        if pend and not creds_tried:
            return _entities._report_job(d, meta={"report": incident.REPORT_VERSION, "creds": pend})
        if current:
            return queue_accounts(d)
        from voyager import updater
        rev, build = _rev(d), updater.running_build()
        budget = _report_retry_budget(d, incident.REPORT_VERSION, rev, build, current=False, deferred=False)
        if budget["active"] or budget["exhausted"]:
            return None
        return _entities._report_job(
            d,
            meta={"report": incident.REPORT_VERSION, **({"rev": rev} if rev else {}),
                  **({"priority": "background"} if background else {}),
                  **({"retry_after_lowered_memory": True} if budget["lowered_failed"] > 0 else {})},
            include_creds=False,
        )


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
            jid = refresh_report(slug, include_creds=False, background=True)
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
                    jid2 = refresh_report(slug, include_creds=False, background=True)
                except Exception:
                    jid2 = None
                if jid2:
                    started.append((slug, jid2))
                    if log:
                        log(f"Background stale-seed prune + rewrite started for {slug}: {jid2}")
                    _wait_for_job(p, jid2, stop_event)
    return started
