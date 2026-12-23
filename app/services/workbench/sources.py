"""Source profiler, poster, structure jobs and the hourly beacon and digest ticks."""
import hashlib
import json
import time

from voyager import voyager_settings
from voyager import rebuild
from app.config import logger
from .core import PY
from . import core as _core, jobs as _jobs, reports as _reports


def sources_data_dir():
    """Where data/sources lives: beside the investigations (tests move INV_ROOT, and the store with it)."""
    return _core.INV_ROOT.parent


def start_structure(slug):
    """Q7: profile the investigation's saved raw logs into anonymised structure reports (local outbox only)."""
    from voyager.sources import saved
    d = _core.inv_dir(slug)
    if not saved.raw_folders(d):
        raise ValueError("this investigation has no saved raw logs (the entity mapper keeps them)")
    jd = d / "jobs"
    if jd.is_dir() and any(_jobs.job_status(d, p.name, tail=0)["status"] in ("queued", "waiting", "running")
                           for p in jd.glob("structure-*")):
        raise RuntimeError("a log structure analysis is already running in this investigation")
    s = voyager_settings.load()
    words = str(s.get("shape_key_words") or "")
    post = post_args(s)
    steps = [{"name": "Analyse log structure",
              "argv": [PY, "-m", "voyager.sources.structure_job", "--inv", str(d),
                       "--data-dir", str(sources_data_dir()), f"--key-words={words}",
                       f"--families={s.get('source_families') or ''}", *post]}]
    jid = _jobs._new_job(d, "structure", "Analyse log structure" + ("" if post else " (nothing is sent)"), steps,
                   lock="structure")
    _jobs._spawn(d / "jobs" / jid)
    return jid


PROFILE_REFRESH_DAYS = 7
DISCOVERY_HOURS = 24                     # M1: a new sourcetype gets its report within a day


def post_args(s):
    """Q4: the posting arguments for a source job, or [] while posting is off. Secrets are never arguments: the
    job reads the token and the proxy password from the DPAPI store itself."""
    if not (s.get("posting_enabled") and s.get("source_repo")):
        return []
    return ["--post", "--repo", s["source_repo"], "--proxy-url", s.get("proxy_url") or "",
            "--proxy-user", s.get("proxy_user") or ""]


def _profiler_dir():
    return sources_data_dir() / "sources"


def profiler_jobs(tail=0, kind="profiler", limit=None):
    """The source profiler's (or poster's) jobs, newest first; `limit`: only that many (the Sources page polls)."""
    jd = _profiler_dir() / "jobs"
    if not jd.is_dir():
        return []
    return [_jobs.job_status(_profiler_dir(), p.name, tail=tail)
            for p in sorted(jd.glob(f"{kind}-*"), key=lambda p: p.name, reverse=True)[:limit]]


def start_poster(*, startup=False):
    """Q4: post the outbox's pending reports now (the jobs also post after they run)."""
    post = post_args(voyager_settings.load())
    if not post:
        raise RuntimeError("posting is off, or no repository is set (Settings, Source reporting)")
    if any(j["status"] in ("queued", "waiting", "running") for j in profiler_jobs(kind="poster")):
        raise RuntimeError("pending reports are already being posted")
    d = _profiler_dir()
    d.mkdir(parents=True, exist_ok=True)
    argv = [PY, "-m", "voyager.sources.github", "--data-dir", str(sources_data_dir()),
            "--inv-root", str(_core.INV_ROOT), *post]
    if startup:
        argv.append('--startup-digests')
    jid = _jobs._new_job(d, "poster", "Post pending source reports", [{"name": "Post to GitHub", "argv": argv}],
                   lock="poster")
    _jobs._spawn(d / "jobs" / jid)
    return jid


def start_profiler():
    """Q1: inventory Splunk's sourcetypes and profile them into the local outbox, within the search-disk margin."""
    if any(j["status"] in ("queued", "waiting", "running") for j in profiler_jobs()):
        raise RuntimeError("the source profiler is already running")
    s = voyager_settings.load()
    inst = voyager_settings.instance(None)
    if not inst.get("base"):
        raise ValueError("no Splunk instance in Settings")
    argv = [PY, "-m", "voyager.sources.profiler", "--data-dir", str(sources_data_dir()),
            "--inv-root", str(_core.INV_ROOT), "--quota-mb", str(int(s.get("splunk_quota_mb") or 0)),
            "--refresh-days", str(s.get("profile_refresh_days") or PROFILE_REFRESH_DAYS), f"--key-words={s.get('shape_key_words') or ''}",
            f"--families={s.get('source_families') or ''}",
            "--base", inst["base"], "--locale", inst.get("locale") or "en-US", *post_args(s)]
    if inst.get("app"):
        argv += ["--app", inst["app"]]
    d = _profiler_dir()
    d.mkdir(parents=True, exist_ok=True)
    from voyager import families, updater
    from voyager.sources.beacon import version
    jid = _jobs._new_job(d, "profiler", "Profile Splunk sources" + ("" if "--post" in argv else " (nothing is sent)"),
                   [{"name": "Profile sources", "argv": argv}], lock="profiler",
                   meta={"parser_versions": families.versions(),       # M2: the parsers this run reads with
                         "app_version": version(),                     # and the code it runs
                         "code_sha": updater.running_version().get("sha") or "",
                         "supports_reload": True})
    _jobs._spawn(d / "jobs" / jid)
    return jid


def profiler_tick(active=None):
    """The app's hourly check, while a Splunk session is active: start the profiler when the last inventory is over
    DISCOVERY_HOURS old (M1: new sourcetypes are found and reported; the run profiles only new sources and those
    older than "Re-profile after" or read by a changed parser), or when the family parsers changed since the last
    run (M2: an update re-profiles what its parsers read, without anyone clicking). Returns the job id, or None."""
    from voyager.sources.profiler import last_inventory, parsers_changed
    if active is None:
        from app.models.database import Session
        active = bool(Session.get_all_active())
    if not active:
        return None
    d = sources_data_dir()
    due = time.time() - last_inventory(d) >= DISCOVERY_HOURS * 3600 or parsers_changed(d)
    if not due:
        if _stop_stale_profiler():
            try:
                return start_profiler()
            except (RuntimeError, ValueError):
                return None
        return None
    try:
        return start_profiler()
    except ValueError:
        return None
    except RuntimeError:                       # a run is going: replace it if older parsers started it
        if not _stop_stale_profiler():
            return None
    try:
        return start_profiler()
    except (RuntimeError, ValueError):
        return None


def beacon_tick(active=None, gh=None, log=None):
    """The app's hourly beacon (Release 8.1): while posting is on, rewrite this install's beacon issue with the
    app's resource use and the state of its areas. Returns the issue number, or None when nothing was sent. Never
    raises: a failed beacon is logged by its category only and the next hour tries again."""
    from voyager import secret_store
    from voyager.sources import beacon, delivery, github
    from voyager.sources.profiler import parsers_changed
    from voyager.sources.store import open_sources
    log = log or logger.info
    s = voyager_settings.load()
    if not (s.get("posting_enabled") and s.get("source_repo")):
        return None
    d = sources_data_dir()
    try:
        if gh is None:
            token = secret_store.get_secret(d, "github_token")
            if not token:
                return None
            gh = github.GitHub(s["source_repo"], token, s.get("proxy_url") or "", s.get("proxy_user") or "",
                               secret_store.get_secret(d, "proxy_password") or "")
        if active is None:
            from app.models.database import Session
            active = bool(Session.get_all_active())
        jobs, posts = profiler_jobs(limit=1), profiler_jobs(kind="poster", limit=1)
        st = open_sources(d)
        kick_poster = False
        try:
            with delivery.tracking('beacon'):
                snap = beacon.snapshot(st, d, profiler=jobs[0] if jobs else None, poster=posts[0] if posts else None,
                                       session=active, stale_parsers=parsers_changed(d), inv_root=_core.INV_ROOT)
                delivery.stage('sampling')
                snap["threads"], snap["hot"] = beacon.threads(), beacon.hot_frames()
                delivery.stage('sending')
                res = beacon.send(st, gh, beacon.render(snap), log)
            # If non-stale pending reports have been sitting in the outbox (e.g. after a transient error or lock
            # contention), kick the poster so they do not stay stranded for hours.
            from voyager import families
            cur_v = families.versions()
            kick_poster = any(
                (e.get("size") or 0) > 0 and not st.stale(e["pseudonym"], cur_v)
                for e in st.outbox(["pending"])
            ) or github.analyzer_labels_need_sync(st)
        finally:
            st.close()
        if kick_poster and post_args(s):
            try:
                start_poster()
            except RuntimeError:
                pass
        return res
    except github.PostError as x:
        log(f"Beacon not sent ({x.category})")
    except Exception as e:                                 # noqa: BLE001 - the category only, never the text
        log(f"Beacon not sent ({type(e).__name__})")
    return None


def _digest_mark(ed) -> list:
    """What an investigation's digest depends on locally: its case and its store as they are on disk."""
    out = []
    for name in ("case.json", "mapper.db", "mapper.db-wal"):
        p = ed / name
        out.append([name, p.stat().st_mtime_ns, p.stat().st_size] if p.is_file() else [name, None, None])
    return out


def _startup_digests():
    """An update can restart the app before the first beacon. Dispatch already-built reports independently."""
    from contextlib import closing
    from voyager.sources import github
    from voyager.sources.store import open_sources
    try:
        if not post_args(voyager_settings.load()) or not (_profiler_dir() / 'sources.db').is_file():
            return
        with closing(open_sources(sources_data_dir())) as store:
            if not next(github.startup_digests(store, _core.INV_ROOT.resolve()), None):
                return
        start_poster(startup=True)
    except Exception as exc:  # an active poster or unavailable store must not stop the regular loop
        logger.info('Startup digest dispatch deferred (%s)', type(exc).__name__)


def beacon_loop(wait):
    """Keep the hourly beacon, but don't lose the digest slot to a detached job or report refresh."""
    _startup_digests()
    delay = 300
    while not wait(delay):
        n = beacon_tick()
        if n:
            logger.info(f"Beacon issue #{n} updated")
        due = time.monotonic() + 3600
        only = None
        while True:
            deferred = set()
            q = digest_tick(only=only, deferred=deferred)
            if q:
                logger.info(f"{q} investigation digest(s) queued")
            delay = max(0, due - time.monotonic())
            if not deferred or delay <= 60:
                break
            if wait(60):
                return
            only = deferred


def _dispatch_digest(st, ps, slug, deferred):
    from voyager.sources import delivery
    try:
        if not post_args(voyager_settings.load()):
            return
        start_poster()
    except RuntimeError:
        # A running poster may have taken its snapshot before this entry was queued.
        delivery.note(st, ps, 'poster-busy')
        if deferred is not None:
            deferred.add(slug)
    except (OSError, ValueError, TypeError):
        delivery.note(st, ps, 'queue-error')
    else:
        delivery.note(st, ps, 'starting')


def digest_tick(log=None, *, only=None, deferred=None):
    """F5, the feedback-autoupgrade loop: the app's hourly check digests each investigation's entity map into the
    source outbox (issue `Investigation inv-...`), again only when its input, stored report or renderer changed.
    An investigation with active entity jobs waits. A new report generation is published even when its visible
    stamp is unchanged. The builder commit is provenance, not a reason to run again. Starts the poster when it
    queued something while posting is on. Returns how many entries it queued or refreshed. Never raises."""
    from voyager import archive, storage_compact, workslot
    import sqlite3
    from voyager.sources import delivery, digest
    from voyager.sources.store import open_sources
    log = log or logger.info
    queued = 0
    try:
        if not _core.INV_ROOT.is_dir():
            return 0
        st = open_sources(sources_data_dir())
        try:
            for ed in sorted(_core.INV_ROOT.glob("*/entities")):
                d = ed.parent
                if only is not None and d.name not in only:
                    continue
                launch = False
                ps = st.pseudonym('investigation', d.name)
                if archive.frozen(d) is not None:          # archived: nothing is published for it
                    delivery.note(st, ps, 'archived')
                    continue
                try:
                    with rebuild.result_access(d, "publishing an investigation digest"):
                        if _jobs._entities_busy(d) or storage_compact.is_compaction_locked(d):
                            delivery.note(st, ps, 'busy')
                            if deferred is not None:
                                deferred.add(d.name)
                            continue
                        if not (ed / "mapper.db").is_file():
                            delivery.note(st, ps, 'no-store')
                            continue
                        if _reports.report_due(d):         # it would only analyse the case again beside the report
                            delivery.note(st, ps, 'report-due')
                            _reports.refresh_report_async(d.name, include_creds=False)
                            if deferred is not None:
                                deferred.add(d.name)
                            continue
                        key = f"digest:{d.name}"
                        try:
                            want = {"mark": _digest_mark(ed), "versions": digest.versions(),
                                    "report": digest.stored_report(ed)}
                            if json.loads(st.get_meta(key) or "null") == want:
                                if delivery.waiting(st, ps):
                                    launch = True
                                else:
                                    delivery.note(st, ps, 'unchanged')
                                continue
                            delivery.note(st, ps, 'building')
                            with delivery.tracking(ps):
                                body = digest.build(ed, st.pseudonym, ps, want["report"])
                            if digest.stored_report(ed) != want["report"]:
                                delivery.note(st, ps, 'changed')
                                if deferred is not None:
                                    deferred.add(d.name)
                                continue  # observe the new generation together
                        except workslot.SlotBusy:
                            raise
                        except Exception as e:                     # noqa: BLE001 - one investigation never stops the rest
                            delivery.note(st, ps, 'build-db' if isinstance(e, sqlite3.Error) else
                                          'build-io' if isinstance(e, OSError) else
                                          'build-memory' if isinstance(e, MemoryError) else 'build-error')
                            log(f"Digest of an investigation not made ({type(e).__name__})")
                            continue
                        if not body:
                            delivery.note(st, ps, 'no-body')
                            continue  # no body is not a processed generation
                        h = hashlib.sha256(body.encode("utf-8"))
                        # Generation and file identity participate only in local deduplication.
                        h.update(json.dumps(want["report"], sort_keys=True).encode("utf-8"))
                        if st.queue(ps, "investigation", body, h.hexdigest(), "pending", "", {"versions": want["versions"]},
                                    "investigation") is not None:
                            queued += 1
                            launch = True
                            delivery.note(st, ps, 'queued')
                        else:
                            delivery.note(st, ps, 'duplicate')
                        want["mark"] = _digest_mark(ed)            # as the build left it (opening the store may touch it)
                        st.set_meta(key, json.dumps(want))
                except (rebuild.ResultsBusy, workslot.SlotBusy):
                    delivery.note(st, ps, 'busy')
                    if deferred is not None:
                        deferred.add(d.name)
                except (sqlite3.Error, OSError, ValueError, TypeError) as e:
                    st.db.rollback()
                    delivery.note(st, ps, 'queue-error')
                    log(f"Digest queue failed ({type(e).__name__})")
                finally:
                    # Release result_access first, but don't wait for another case's build.
                    if launch:
                        _dispatch_digest(st, ps, d.name, deferred)
        finally:
            st.close()
    except Exception as e:                                 # noqa: BLE001 - the category only, never the text
        log(f"Investigation digests not made ({type(e).__name__})")
    return queued


def _stop_stale_profiler() -> bool:
    """M2: stop the profiler runs started by other parser versions, another app version or another commit (or before
    runs recorded them). A reload-capable run reloads cleanly at the next sourcetype boundary on its own; older runs
    (or one still stale >30 min after an update) are stopped so a fresh run on current code can start. True when one
    was stopped."""
    from voyager import families, updater
    from voyager.sources.beacon import version
    stopped = False
    running_sha = updater.running_version().get("sha") or ""
    applied_at = float(updater.read_state().get("applied_at") or 0)
    current = (families.versions(), version(), running_sha)
    for j in profiler_jobs():
        busy = j.get("status") in ("queued", "waiting", "running")
        meta = j.get("meta") or {}
        if not busy:
            continue
        job_sig = (meta.get("parser_versions"), meta.get("app_version"), meta.get("code_sha") or "")
        if job_sig == current:
            continue
        if meta.get("supports_reload") and applied_at and (time.time() - applied_at) < 1800:
            # Give a reload-capable profiler up to 30 min to finish its current sourcetype and self-reload cleanly.
            continue
        logger.info(f"Stopping {j['id']}: started by other parsers or code than this version's")
        _jobs.stop_job(None, j["id"], d=_profiler_dir())
        stopped = True
    return stopped
