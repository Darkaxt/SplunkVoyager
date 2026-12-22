"""Investigation lifecycle: list, create, open, edit, delete, impact of destructive actions, and the page's polling tags."""
import glob
import hashlib
import shutil
import json
import os
import time

from voyager import voyager_settings
from voyager import common, published, rebuild
from .core import _keepalive, _keepalive_url, _now, _read, _requests_path, _write, slugify
from . import hold, core as _core, entities as _entities, findings as _findings, jobs as _jobs, summaries as _summaries


def list_investigations():
    out = []
    for f in sorted(_core.INV_ROOT.glob("*/investigation.json")):
        inv = _read(f, {})
        try:
            common.check_version(inv, "This investigation")
        except ValueError as e:      # listed, so the owner sees it, but not read further
            out.append({"slug": f.parent.name, "name": inv.get("name") or f.parent.name,
                        "created": inv.get("created", ""), "error": str(e), "jobs_running": 0, "jobs_total": 0})
            continue
        jobs = [_jobs.job_status(f.parent, j.name, tail=0) for j in sorted((f.parent / "jobs").glob("*")) if j.is_dir()]
        inv["jobs_running"] = sum(j["status"] in ("running", "waiting", "queued") for j in jobs)
        inv["jobs_total"] = len(jobs)
        out.append(_archive_view(f.parent, inv))
    return sorted(out, key=lambda x: x.get("created", ""), reverse=True)


def create_investigation(name, earliest, latest, notes="", instance=""):
    if not name.strip():
        raise ValueError("name is required")
    if not earliest:
        raise ValueError("earliest time is required")
    inst = voyager_settings.instance(instance or None)
    if not inst.get("base"):
        raise ValueError("Add a Splunk instance in Settings first")
    _core.INV_ROOT.mkdir(parents=True, exist_ok=True)
    slug = slugify(name)
    d = _core.INV_ROOT / slug
    (d / "jobs").mkdir(parents=True)
    inv = {"slug": slug, "name": name.strip(), "earliest": earliest, "latest": latest or "now",
           "notes": notes, "instance": inst["name"], "created": _now(), "version": common.FORMAT_VERSION}
    from voyager import jobrun
    with jobrun.locked(d / "investigation.json"):       # every writer and archive reader holds this lock
        _write(d / "investigation.json", inv)
    return inv


def get_investigation(slug):
    d = _core.inv_dir(slug)
    inv = _read(d / "investigation.json", {})
    common.check_version(inv, "This investigation")
    jobs = [_jobs.job_status(d, j.name) for j in (d / "jobs").glob("*") if j.is_dir()]
    jobs.sort(key=lambda j: (j.get("created") or "", j["id"]), reverse=True)   # newest first
    inv["jobs"] = jobs
    inv["automatic_paused"] = hold.held(d) is not None
    _archive_view(d, inv)
    inv["keepalive"] = _keepalive(d)
    inv["keepalive_url"] = _keepalive_url(d)
    try:
        with rebuild.result_access(d, "loading the investigation overview"):
            return _investigation_results(slug, d, inv, jobs)
    except (rebuild.ResultsBusy, rebuild.ResultAccessError):
        # Keep the ordinary job controls visible, but do not open stores being replaced. The published report stays
        # readable (#110), from a file check only; the workbook is checked against the store, so it is not offered.
        inv.update(network=[], entities={"seeds": [], "suggested": [], "analyzers": []}, rebuilding=True,
                   report=_report_link(d / "entities"), workbook=False)
        return inv


def _report_link(ed):
    return published.path(ed, "incident_report.html").is_file() and "entities/incident_report.html"


STANDALONE_REPORT = ("entities/incident_report.html", "entities/incident_report.md")


def archived_report(d, rel):
    """#128 (the narrow #110 exception): the last standalone report of an archived case stays readable past a stopped
    rebuild's checkpoint. It is one complete file, written whole, so no store is opened; nothing runs on an archived
    case, and a rebuild still exiting keeps it closed."""
    from voyager import archive
    return (rel in STANDALONE_REPORT and published.path(d / "entities", rel.split("/")[-1]).is_file()
            and archive.archived(d) is not None
            and not rebuild.pending_job(d))


def _investigation_results(slug, d, inv, jobs):
    from voyager import blocklist, splunk_export
    bl = blocklist.from_settings()
    net = []
    for j in jobs:
        if j["kind"] != "network":
            continue
        nd = d / "network" / j["id"]
        busy = any(x["kind"] == "reanalysis" and (x.get("meta") or {}).get("target") == j["id"]
                   and x["status"] in ("running", "waiting", "queued") for x in jobs)
        mp = nd / "pull" / "manifest.json"
        mdata = _read(mp, {}) if mp.is_file() else {}
        net_range = ([int(mdata["earliest"]), int(mdata["latest"])]
                     if isinstance(mdata, dict) and mdata.get("earliest") is not None and mdata.get("latest") is not None
                     else None)
        ext_pend = splunk_export.pending_backfill_state(nd / "pull") if mp.is_file() else None
        m_wins = (mdata.get("windows") or []) if isinstance(mdata, dict) else []
        all_done = bool(m_wins) and all(w.get("state") == "done" for w in m_wins)
        net.append({"job": j["id"], "title": j["title"], "status": "reanalysing" if busy else j["status"],
                    "can_reanalyse": (_requests_path(nd).is_file() or (nd / "stream.db").is_file()) and not busy
                                     and j["status"] not in ("running", "waiting", "queued"),
                    "can_search_again": bool((_read(d / "jobs" / j["id"] / "job.json", {}).get("meta") or {}).get("base"))
                                        and j["status"] not in ("running", "waiting", "queued"),
                    "can_extend": mp.is_file() and (nd / "stream.db").is_file() and (all_done or bool(ext_pend))
                                  and not busy and j["status"] not in ("running", "waiting", "queued"),
                    "extend_pending": ext_pend,
                    "range": net_range,
                    "map": (nd / "attack_map.html").is_file() and f"network/{j['id']}/attack_map.html",
                    "map_url": ((nd / "attack.db").is_file() or (nd / "analysis.json").is_file()
                                or (nd / "analysis.json.gz").is_file()) and f"/inv/{slug}/network/{j['id']}/map",
                    "mode": _read(nd / "analysis.mode.json"),
                    "findings": _findings.findings_page(nd, bl)})
    inv["network"] = net
    ed = d / "entities"
    # O3: the page opens two files, the report and the workbook; other files stay on disk, unlinked
    inv["report"] = _report_link(ed)                                                                  # K1
    inv["workbook"] = published.path(ed, "incident_events.xlsx").is_file() and "entities/incident_events.xlsx"
    case = _read(ed / "case.json", {"seeds": []})
    seeds = case.get("seeds", [])
    # each summary is bound to what it is computed from (the fingerprints its own cache uses): seeds and the
    # entity database for the counts; case, findings, blocklist and stores for the suggestions
    stats_in = repr((json.dumps(seeds, sort_keys=True, default=str), _summaries._file_sig(ed / "mapper.db"),
                     _summaries._file_sig(ed / "mapper.db-wal")))
    stats, stats_loading = _summaries._summary("event counts", d, stats_in, lambda: _summaries._seed_stats(ed, seeds), {})
    sig = _summaries._suggested_sig(d, bl)
    suggested, sug_loading = _summaries._summary("suggested entities", d, repr(sig),
                                      lambda: _summaries.suggested_entities(d, bl), [])
    inv["summaries_loading"] = stats_loading or sug_loading
    searching = _summaries._entity_search_running(d, jobs)
    inv["entities"] = {"seeds": [_summaries._page_seed(s, ed, stats, searching=searching, case=case) for s in seeds],
                       "recreate": _entities.recreate_info(ed, case),
                       "extend": _entities.extend_info(ed, case),
                       "suggested": [dict(x) for x in suggested],
                       "command_gap_groups": _summaries.command_gap_groups(d, sig),
                       "command_reason": _summaries.command_gap_groups(d, sig, reason=True),
                       "analyzers": [{k: v for k, v in a.items() if k != "outputs"} for a in _entities._analyzer_list(ed)]}
    return inv


def delete_investigation(slug):
    """Stop the investigation's jobs (and their Splunk searches), then remove its folder. Allowed on an archived
    case; a rebuild, a discard or a compaction still refuses it."""
    d = _core.inv_dir(slug)
    with rebuild.admission(d):
        rebuild.require_available(d, archived_ok=True)
        return _delete_investigation(slug, d)


def _delete_investigation(slug, d):
    from voyager import storage_compact
    if storage_compact.is_compaction_locked(d) or any(
            _jobs.job_status(d, j.name, tail=0)["status"] in ("running", "waiting", "queued")
            for j in (d / "jobs").glob("compact-*")):
        raise RuntimeError("Wait for storage compaction to finish or stop at a safe point before deleting.")
    for j in (d / "jobs").glob("*"):
        if j.is_dir() and _jobs.job_status(d, j.name, tail=0)["status"] in ("running", "waiting", "queued"):
            _jobs.stop_job(slug, j.name)
    for _ in range(20):          # Windows: a process that just stopped may still hold a file for a moment
        shutil.rmtree(d, ignore_errors=True)
        if not d.exists():
            return
        time.sleep(0.5)
    raise RuntimeError(f"could not remove everything in {d}; close any file open from it and try again")


def _du(path):
    size = files = 0
    for root, _, names in os.walk(path):
        for n in names:
            try:
                size += os.path.getsize(os.path.join(root, n))
                files += 1
            except OSError:
                pass
    return size, files


def _human(b):
    for unit in ("B", "KB", "MB", "GB"):
        if b < 1024 or unit == "GB":
            return f"{b:,.0f} {unit}" if unit == "B" else f"{b:,.1f} {unit}"
        b /= 1024


def _searches(d, jid):
    """Splunk searches a job has in progress (from its export manifests)."""
    job = _read(d / "jobs" / jid / "job.json", {})
    n = 0
    for st in job.get("steps") or []:
        for g in st.get("progress", []):
            for m in glob.glob(g):
                n += sum(1 for w in (_read(m, {}) or {}).get("windows", []) if w.get("state") in ("running", "downloading"))
    return n


def investigation_shell(slug):
    """What the investigation page needs before its first poll, from investigation.json and case.json only: the
    poll (/api/inv/<slug>) fills in jobs, runs, searches and summaries."""
    d = _core.inv_dir(slug)
    inv = _read(d / "investigation.json", {})
    if not inv and not (d / "investigation.json").is_file():
        raise FileNotFoundError(slug)
    common.check_version(inv, "This investigation")
    inv.setdefault("slug", slug)
    _archive_view(d, inv)
    ed = d / "entities"
    inv["report"] = _report_link(ed)
    inv["workbook"] = published.path(ed, "incident_events.xlsx").is_file() and "entities/incident_events.xlsx"
    case = _read(ed / "case.json", {"seeds": []}) or {}
    inv["entities"] = {"seeds": [s for s in case.get("seeds") or () if isinstance(s, dict) and s.get("value")],
                       "analyzers": [{k: v for k, v in a.items() if k != "outputs"} for a in _entities._analyzer_list(ed)]}
    return inv


def impact(slug, action, jid=None, values=None, earliest=None, latest=None):
    """What a destructive action would remove or replace, for the confirmation the server asks for first.
    None when nothing would be lost. 'type' = text the user must type; the token to send back is that text."""
    d = _core.inv_dir(slug)
    inv = _read(d / "investigation.json", {})
    if action == "delete_investigation":
        jobs = [_jobs.job_status(d, j.name, tail=0) for j in (d / "jobs").glob("*") if j.is_dir()]
        running = [j for j in jobs if j["status"] in ("running", "waiting", "queued")]
        size, files = _du(d)
        seeds = len(_read(d / "entities" / "case.json", {"seeds": []}).get("seeds", []))
        nets = sum(1 for j in jobs if j["kind"] == "network")
        name = inv.get("name") or slug
        lines = [f"{nets} network run(s), {seeds} mapped value(s), {len(jobs)} job(s) in total.",
                 f"{_human(size)} in {files:,} files are removed: exports, reports, attack maps, graphs and logs."]
        if running:
            lines.append(f"{len(running)} running job(s) are stopped and their Splunk searches cancelled: "
                         + ", ".join(j["title"][:60] for j in running[:5]))
        lines.append("This cannot be undone.")
        return {"title": f"Delete the investigation “{name}”?", "lines": lines, "type": name,
                "token": name, "label": "Delete investigation"}
    if action == "archive":
        from voyager import archive
        if archive.state(d) is not None:
            return None
        running = [j for j in _jobs._active_jobs(d)]
        lines = ["Its report, workspace, workbook and exports stay open to read.",
                 "Once its jobs have stopped, its storage is compacted once in the background (Jobs shows it).",
                 "Nothing else runs on it while it is archived: no searches, extensions, refreshes, report rewrites "
                 "or publishing. Unarchive turns that back on; it starts nothing by itself."]
        if running:
            lines.insert(0, f"{len(running)} running job(s) are stopped: "
                         + ", ".join((j.get("title") or j["id"])[:60] for j in running[:5]))
        return {"title": f"Archive the investigation \u201c{inv.get('name') or slug}\u201d?", "lines": lines,
                "token": "archive", "label": "Archive"}
    if action in ("delete_job", "stop", "reanalyze"):
        st = _jobs.job_status(d, jid, tail=0)
        title = st.get("title") or jid
        if action == "stop":
            if st.get("kind") == "discard":
                return {"title": "Cancel queued cleanup?", "token": f"stop:{jid}", "label": "Cancel cleanup",
                        "lines": ["Already stopped jobs stay stopped. No scratch will be discarded if still queued."]}
            if st.get("kind") == "compact":
                return {"title": f"Stop “{title}”?", "token": f"stop:{jid}", "label": "Stop compaction", "lines": [
                    "Uncommitted pruning rolls back. Recovery restores any interrupted, unverified round.",
                    "Automatic compaction stays paused until you resume or start Compact. Recovery is still allowed."]}
            n = _searches(d, jid)
            return {"title": f"Stop “{title}”?", "token": f"stop:{jid}", "label": "Stop job", "lines": [
                (f"{n} Splunk search(es) in progress are cancelled." if n else "Its current step is interrupted."),
                "Finished windows and results are kept: Resume continues from where it stopped."]}
        if action == "reanalyze":
            nd = d / "network" / jid
            out = [f for f in ("analysis.json", "analysis.json.gz", "analysis.view.json", "attack.db", "report.html", "findings", "findings.json",
                               "attack_map.html") if (nd / f).exists()]
            return {"title": f"Re-analyse “{title}”?", "token": f"reanalyze:{jid}", "label": "Re-analyse",
                    "lines": [f"Replaced with the new results: {', '.join(out) or 'nothing yet'}.",
                              ("What the run kept of each window is analysed again" if (nd / "stream.db").is_file()
                               else "The export is kept") + " and Splunk isn't queried. "
                              "The current report can't be restored."]}
        if st["kind"] == "network":
            nd = d / "network" / jid
            size, files = _du(nd)
            ex, _ = _du(nd / "export")
            ex += sum(f.stat().st_size for f in nd.glob("stream.db*") if f.is_file())
            re_n = sum(1 for j in (d / "jobs").glob("reanalysis-*")
                       if (_read(j / "job.json", {}).get("meta") or {}).get("target") == jid)
            return {"title": f"Delete the network run “{title}”?", "type": "delete", "token": "delete",
                    "label": "Delete run", "lines": [
                        f"{_human(size)} in {files:,} files are removed, including what was kept from Splunk ({_human(ex)}), "
                        f"the report, findings and attack map" + (f", and its {re_n} re-analysis job(s)" if re_n else "") + ".",
                        "Getting them back means exporting from Splunk again. This cannot be undone."]}
        return {"title": f"Remove the job “{title}”?", "token": f"delete:{jid}", "label": "Remove job",
                "lines": ["Its log is removed. Mapped values, their search results and the graph stay."]}
    if action == "delete_entities":
        ed = d / "entities"
        case, gone, stay, dirs, kept, _ = _entities._entities_plan(d, None if values is None else set(values))
        if not gone and values is not None:
            return None
        if values is None:
            size, files = _du(ed)
            what = f"All {len(gone)} mapped value(s)"
        else:
            size = sum(_du(p)[0] for p in dirs)
            files = sum(_du(p)[1] for p in dirs)
            what = f"{len(gone)} mapped value(s)"
        lines = [f"{what}: {_human(size)} in {files:,} files of Splunk results are removed"
                 + (", with the graph and the auth report." if values is None else
                    ". The graph and the auth report are removed and the graph is rebuilt from the values that stay."
                    if stay else ", with the graph and the auth report.")]
        if kept:
            lines.append(f"{len(kept)} search folder(s) are shared with values that stay: they are kept, and the "
                         "removed values' events in them are no longer used. An event found there by a removed value "
                         "and by one that stays keeps its authentication events, but what the event names was counted "
                         "under the value listed first in the search: if that is a removed value, those counts are "
                         "shown again only after the values that stay are searched again.")
        if values is not None and stay:
            lines.append("An event found by a removed value and by a value searched separately that stays was counted "
                         "under the value searched first: if that is a removed value, the graph shows the event no "
                         "longer until the value that stays is searched again (its authentication events stay).")
        lines.append("Getting them back means searching Splunk again. This cannot be undone.")
        lines.append(("The running job is stopped first. " if _jobs._entities_busy(d) else "")
                     + "Automatic updates of this investigation pause until you resume them, so you can remove more; "
                       "the report is written again then.")
        from voyager import cred_seeds              # what the app would add again by itself
        clear = {str(r.get("value") or "").strip() for r in cred_seeds.found(ed) if r.get("verdict") == "in clear"}
        if values is not None:                      # a password by its label, as everywhere outside its table
            lines.append("The values: " + ", ".join(cred_seeds.label(s["value"], ed) if s.get("kind") == "credential"
                                                    or s["value"] in clear else s["value"] for s in gone))
        has_auto = any(s.get("kind") in ("credential", "explicit_account") or s.get("expanded") or s["value"] in clear
                       for s in gone)
        return {"title": f"Remove {len(gone)} mapped value(s) and their results?", "type": "delete", "token": "delete",
                "label": "Clear & Blacklist" if has_auto else "Clear", "lines": lines,
                "choice": {
                    "key": "blacklist",
                    "default": bool(has_auto),
                    "options": [
                        {"value": False, "label": "Clear only",
                         "detail": ("Remove the mapped results now. The app adds it again by itself when the logs still hold it."
                                    if has_auto else
                                    "Remove the mapped results now; the value can still be collected again later."),
                         "button": "Clear"},
                        {"value": True, "label": "Clear and blacklist",
                         "detail": "Remove the mapped results and never auto-collect it again in this investigation.",
                         "button": "Clear & Blacklist"},
                    ],
                }}
    if action == "reset_range":
        earliest, latest = earliest or inv.get("earliest"), latest or inv.get("latest") or "now"
        ed = d / "entities"
        case_seeds = _read(ed / "case.json", {"seeds": []}).get("seeds", [])
        seeds = {s["value"]: s for s in case_seeds if s.get("value")}
        targets = [v for v in (values or []) if v] or list(seeds)
        hit = [seeds[v] for v in targets if v in seeds and (seeds[v].get("earliest"), seeds[v].get("latest")) != (earliest, latest)]
        if not hit:
            return None
        lines = []
        for s_ in hit:
            if s_.get("group"):
                lines.append(f"{s_['value']}: {s_.get('earliest')} → {s_.get('latest')} becomes {earliest} → {latest}; "
                             "it is searched again (its earlier results are shared with the values searched with it "
                             "and stay on disk, no longer counted for it).")
                continue
            size, _ = _du(ed / "seeds" / s_.get("slug", "-"))
            lines.append(f"{s_['value']}: {s_.get('earliest')} → {s_.get('latest')} becomes {earliest} → {latest}; "
                         f"its earlier results ({_human(size)}) are removed and searched again.")
        return {"title": f"Replace the earlier search of {len(hit)} mapped value(s)?", "token": "reset:" + ",".join(sorted(s_["value"] for s_ in hit)),
                "label": "Replace and search again", "lines": lines}
    raise ValueError(f"unknown action {action}")


def archive_investigation(slug, wait=False):
    """Archive: the flag is written first (from then on nothing starts on the case), then every job of the case is
    stopped through its own Stop and, once they have exited, the case is compacted (`_after_archive`), in the
    background unless `wait`. Returns the archive record."""
    from voyager import archive
    from voyager.analyzers.incident import workspace
    d = _core.inv_dir(slug)
    if not (d / "investigation.json").is_file():
        raise FileNotFoundError(slug)

    def version():
        try:
            return {"report_version": workspace.report_file_stamp(d / "entities")[0]}
        except OSError:
            return {"report_version": None}
    # Not behind the case's admission (a rebuild inventory or a discard may hold it for long): the flag's own lock
    # only. An admission already past its check ends in a job the stop below catches, or that its launch refuses.
    # The report version is read under that lock, where a publish checks the flag (#141).
    import secrets
    rec = archive.mark(d, {"at": _now(), "report_version": None, "token": secrets.token_hex(8)}, bound=version)
    targets = _stop_targets(d)
    if wait:
        _after_archive(slug, d, rec.get("token"), targets)
    else:
        import threading
        threading.Thread(target=_after_archive, args=(slug, d, rec.get("token"), targets), daemon=True,
                         name=f"archive-{slug[:24]}").start()
    return rec


def _launch(d, jid):
    """What tells one launch of a job from the next: queuing and starting stamp it anew."""
    return _launch_of(_read(d / "jobs" / jid / "job.json", {}) or {})


def _launch_of(job):
    """Its queuing and start stamps (seconds) and its runner's launch id, which tells launches of one second apart."""
    return [job.get("queued_at") or job.get("created"), job.get("started"), job.get("launch_id")]


def _same_launch(now, then):
    """`then` taken before its runner claimed it (no launch id yet) still matches that same launch."""
    return list(now[:2]) == list(then[:2]) and (len(then) < 3 or then[2] is None or now[2] == then[2])


def _stop_targets(d):
    """The active jobs to stop, the archive's own compaction excepted."""
    from voyager import archive
    try:
        owner = (archive.state(d) or {}).get("job")
    except (OSError, ValueError):
        owner = None
    return [[jid, _launch(d, jid)] for jid in _jobs._live_jobs(d) if jid != owner]


def _job_processes(d, jid):
    """The processes of a job, its runner and everything under it, taken before its Stop: what to see exit.
    psutil.Process knows its own start time: a number reused later is never taken for it."""
    import psutil
    from voyager import jobrun
    job = _read(d / "jobs" / jid / "job.json", {}) or {}
    out, seen = [], set()
    for k in ("pid", "runner_worker", "runner"):
        pid = job.get(k)
        if not pid or pid in seen or jobrun.launch_state(pid, jid, job.get(k + "_ctime")) == "gone":
            continue
        seen.add(pid)
        try:
            p = psutil.Process(int(pid))
        except psutil.Error:
            continue
        out.append(p)
        try:
            out += p.children(recursive=True)
        except psutil.Error:
            pass
    return out


def _proc_ids(procs):
    """Processes as [pid, start time] (None when it cannot be read): what the archive record keeps on disk."""
    out = []
    for p in procs:
        try:
            out.append([p.pid, p.create_time()])
        except Exception:
            out.append([p.pid, None])
    return out


def _proc_alive(pid, started=None):
    """A process kept in the archive record counts as gone only when no process has that number any more, or the one
    that has it started at another time; anything that cannot be read is still there."""
    import psutil
    try:
        p = psutil.Process(int(pid))
        if p.status() == psutil.STATUS_ZOMBIE:
            return False
    except psutil.NoSuchProcess:
        return False
    except Exception:
        return True
    if started is not None:
        try:
            return abs(p.create_time() - float(started)) < 0.01
        except psutil.NoSuchProcess:
            return False
        except Exception:
            return True
    return True


def _keep_procs(d, token, procs):
    """Before a Stop: its processes into the archive record on disk, so that a restart still waits for them."""
    from voyager import archive
    try:
        rec = archive.state(d) or {}
    except (OSError, ValueError):
        rec = {}
    kept = [list(x) for x in rec.get("procs") or [] if isinstance(x, list) and x and _proc_alive(*x[:2])]
    known = {(x[0], x[1] if len(x) > 1 else None) for x in kept}
    kept += [x for x in _proc_ids(procs) if (x[0], x[1]) not in known]
    archive.amend(d, token, procs=kept or None)


def _kept_alive(rec):
    return [x for x in (rec or {}).get("procs") or [] if isinstance(x, list) and x and _proc_alive(*x[:2])]


def _running(p):
    import psutil
    try:
        return p.is_running() and p.status() != psutil.STATUS_ZOMBIE
    except psutil.Error:
        return False


def _in_force(d, token):
    """This archive's record when it is still in force (read positively, same token); else None."""
    from voyager import archive
    rec = archive.archived(d)
    return rec if rec is not None and rec.get("token") == token else None


def _stop_archived(slug, d, token, targets):
    """Stop the job launches the archive found active (`targets`: [job id, launch]), each only while this same
    archive (`token`) is still in force, read positively: a late stop never touches a case unarchived (or archived
    anew) meanwhile, nor a job launched after that. Returns the processes of the jobs it stopped, taken before each
    Stop, to see them exit."""
    from app.config import logger
    procs = []
    for jid, launch in targets:
        if _in_force(d, token) is None:
            break
        if not _same_launch(_launch(d, jid), launch):
            continue
        now = _job_processes(d, jid)
        procs += now
        try:
            _keep_procs(d, token, now)
        except (OSError, ValueError) as e:
            logger.warning("archive of %s: processes of %s not recorded: %s", slug, jid, e)

        def bound(job, jid=jid, launch=launch):         # read again under admission, at the moment of the Stop
            rec = _in_force(d, token)
            return rec is not None and rec.get("job") != jid and _same_launch(_launch_of(job), launch)
        try:
            _jobs.stop_job(slug, jid, expect=bound)
        except (RuntimeError, ValueError, OSError) as e:      # a survivor, or a cleanup finishing on its own
            logger.warning("archive of %s: job %s not stopped: %s", slug, jid, e)
    return procs


def _after_archive(slug, d, token, targets, poll=1.0, grace=30.0):
    """After the flag: stop the archive's targets, wait until their processes have actually exited (the processes
    themselves, not the jobs' status) and nothing writes the case, then compact it once through the existing
    Compact, as the archive's own job. Ends without compacting when this archive is no longer in force. A process
    still there after `grace` seconds is shown on the flag ("waiting") while the wait goes on; a failure is recorded
    in the flag. The case stays archived either way."""
    from voyager import archive, storage_compact
    from app.config import logger
    from . import compaction as _compaction
    procs = _stop_archived(slug, d, token, targets)
    start, shown = time.monotonic(), None
    while True:
        try:
            rec = archive.state(d)
        except (OSError, ValueError):       # unreadable now: still archived as far as we know; look again
            rec = {"token": token}
        if rec is None or rec.get("token") != token or rec.get("job") or rec.get("compaction"):
            return None                     # unarchived or archived anew, or its compaction started or failed
        procs = [p for p in procs if _running(p)]
        kept = _kept_alive(rec)             # those of a Stop before a restart too
        active = _jobs._live_jobs(d)
        if (rec.get("at") is not None and not procs and not kept and not active
                and not storage_compact.is_compaction_locked(d)):
            break
        if time.monotonic() - start >= grace:
            n = len({p.pid for p in procs} | {x[0] for x in kept})
            why = (f"{n} process(es) of stopped jobs still running" if n
                   else f"job(s) still active: {', '.join(active)[:200]}" if active else "storage compaction running")
            if why != shown:
                try:
                    archive.amend(d, token, waiting=why)
                    shown = why
                except (OSError, ValueError):
                    pass
        time.sleep(poll)
    try:
        archive.amend(d, token, waiting=None, procs=None)
    except (OSError, ValueError):
        pass
    try:
        return _compaction.compact_archived(d, token)
    except (RuntimeError, ValueError, OSError) as e:
        logger.warning("archive of %s: compaction not started: %s", slug, e)
        try:
            archive.amend(d, token, compaction="failed", compaction_error=str(e)[:300])
        except (OSError, ValueError):
            pass
        return None


def resume_archives(wait=False):
    """At a start, from the flag on disk: an archive cut short by the last stop stops the jobs of the case still
    active now and, when its compaction never started, waits for their exit and compacts. Each case in the
    background unless `wait`."""
    from voyager import archive
    if not _core.INV_ROOT.is_dir():
        return
    for d in sorted(p for p in _core.INV_ROOT.iterdir() if (p / "investigation.json").is_file()):
        rec = archive.archived(d)
        if rec is None:
            continue
        targets = _stop_targets(d)
        compacted = rec.get("job") or rec.get("compaction")
        owner = rec.get("job") if not rec.get("compaction") else None
        if compacted and not targets and not owner:
            continue
        fn, args = ((_resume_archive, (d.name, d, rec.get("token"), targets, owner)) if compacted
                    else (_after_archive, (d.name, d, rec.get("token"), targets)))
        if wait:
            fn(*args)
        else:
            import threading
            threading.Thread(target=fn, args=args, daemon=True, name=f"archive-{d.name[:24]}").start()


def _resume_archive(slug, d, token, targets, owner, poll=1.0):
    """A restart of an archive whose compaction was allocated: stop its other jobs still active, then launch its own
    compaction again when no runner has it (queued, or interrupted) and every process of the stops has exited; one
    stopped by the user (its Stop marker) stays stopped, and the flag says so."""
    from voyager import archive
    from app.config import logger
    _stop_archived(slug, d, token, targets)
    while True:
        rec = _in_force(d, token)
        if not owner or rec is None or rec.get("job") != owner or rec.get("compaction") or _job_processes(d, owner):
            return                          # not this archive's, or its compaction has a runner
        if not _kept_alive(rec):
            break
        time.sleep(poll)                    # a process of the stops lives on (no proof of exit): no launch yet
    from . import compaction as _compaction
    try:
        # the last check and the launch under the case's admission, which a Stop takes too: a Stop either lands
        # before the check (its marker is seen) or after the launch (it stops the new one)
        with rebuild.admission(d):
            rec = _in_force(d, token)
            if rec is None or rec.get("job") != owner or rec.get("compaction"):
                return
            st = _jobs.job_status(d, owner, tail=0)["status"]
            if (_read(d / "jobs" / owner / "yield.json", {}) or {}).get("reason") == _compaction.USER_STOP_REASON:
                try:
                    archive.amend(d, token, compaction="stopped")
                except (OSError, ValueError):
                    pass
                return
            if st == "queued":
                _jobs._spawn(d / "jobs" / owner)
            elif st == "interrupted":
                _jobs.start_job(slug, owner)
    except (RuntimeError, ValueError, OSError) as e:
        logger.warning("archive of %s: compaction not resumed: %s", slug, e)
        try:
            archive.amend(d, token, compaction="failed", compaction_error=str(e)[:300])
        except (OSError, ValueError):
            pass


def _archive_view(d, inv):
    """The archive record as the page shows it: with its compaction's state (running, done, stopped, failed)."""
    rec = inv.get("archived")
    if not isinstance(rec, dict) or not rec.get("job") or rec.get("compaction"):
        return inv
    st = _jobs.job_status(d, rec["job"], tail=0)
    s = st.get("status")
    rec["compaction"] = ("running" if s in ("queued", "running", "waiting") else s if s in ("done", "stopped")
                         else "failed")
    if rec["compaction"] == "failed" and st.get("error"):
        rec["compaction_error"] = str(st["error"])[:300]
    return inv

def unarchive_investigation(slug):
    """Clear the flag; nothing is started (the next open or action decides)."""
    from voyager import archive
    d = _core.inv_dir(slug)
    with rebuild.admission(d):
        archive.clear(d)
    return {"status": "ok"}


def update_investigation(slug, **kv):
    from voyager import jobrun
    p = _core.inv_dir(slug) / "investigation.json"
    with jobrun.locked(p):          # two requests editing at once must not drop each other's change
        from voyager import archive
        inv = common.read_json(p, None)
        if not isinstance(inv, dict):
            raise RuntimeError(archive.UNREADABLE)
        if isinstance(inv.get(archive.KEY), dict):     # checked here, at the write, not only by the routes
            raise RuntimeError(archive.REFUSED)
        inv.update({k: v for k, v in kv.items() if k in ("name", "earliest", "latest", "notes", "instance")})
        _write(p, inv)
    return inv


_BOOT = f"{os.getpid()}-{time.time_ns()}"     # a restarted (or updated) server never answers 304 to an old tag


def _stat_into(h, p):
    try:
        st = os.stat(p)
    except OSError:
        h.update(f"{p}|-\n".encode())
        return
    h.update(f"{p}|{st.st_mtime_ns}|{st.st_size}\n".encode())


def _entries_into(h, folder):
    """The stat of each top-level entry of folder (not recursive: what the page shows is named at the top)."""
    try:
        with os.scandir(folder) as it:
            names = sorted(e.name for e in it)
    except OSError:
        h.update(f"{folder}|-\n".encode())
        return
    for n in names:
        _stat_into(h, os.path.join(folder, n))


def investigation_etag(slug):
    """A tag over everything get_investigation(slug) is built from, cheap to compute (stats, no reads but the job
    files): the page polls every few seconds and gets 304 while it is unchanged (C5). None while a findings
    overview of the investigation is still loading in the worker: that answer changes without any file changing."""
    d = _core.inv_dir(slug)
    root = str(d) + os.sep
    if any(k.startswith(root) for k in list(_findings._findings_jobs)) or _summaries._summaries_loading(d):
        return None
    h = hashlib.sha1(_BOOT.encode())
    h.update(f"keepalive|{_keepalive(d)}\n".encode())
    _stat_into(h, d / "investigation.json")
    _stat_into(h, d / rebuild.MARK)
    _stat_into(h, d / rebuild.REQUEST)
    _stat_into(h, d / hold.MARK)
    _stat_into(h, voyager_settings.SETTINGS_PATH)
    try:
        jids = sorted(j.name for j in (d / "jobs").iterdir() if j.is_dir())
    except OSError:
        jids = []
    for jid in jids:
        jd = d / "jobs" / jid
        _stat_into(h, jd / "job.json")
        _stat_into(h, jd / "log.txt")
        _stat_into(h, jd / "stage.json")
        job = _read(jd / "job.json", {}) or {}
        if job.get("kind") == "compact":
            for name in ("yield.json", "outcome.json", "recovered.json"):
                _stat_into(h, jd / name)
        if (job.get("meta") or {}).get("topup"):        # its attempt's progress revision, and the owner's Stop (A12)
            from voyager import topup
            home = topup.home(d, jid)
            rec = _read(home / topup.RECORD, {}) or {}
            h.update(f"topup|{jid}|{rec.get('attempt')}|{rec.get('rev')}\n".encode())
            _stat_into(h, home / topup.RECORD)
            _stat_into(h, home / topup.STOP)
        status = job.get("status")
        if status in ("running", "waiting", "queued"):
            rk = ("runner_worker" if job.get("runner_worker") else "runner") if status == "queued" else "pid"
            # the shown status's own rule (jobs._shown_alive), so the page's cache key changes when it does
            alive = _jobs._shown_alive(job.get(rk), jid, job.get(rk + "_ctime"))
            h.update(f"alive|{jid}|{bool(alive)}\n".encode())
        if status in ("running", "interrupted", "stopped", "waiting") and job.get("steps"):
            st = job["steps"][min(job.get("step", 0), len(job["steps"]) - 1)]
            for g in st.get("progress", []):
                for m in sorted(glob.glob(g)):
                    _stat_into(h, m)
    nroot = d / "network"
    try:
        runs = sorted(n.name for n in nroot.iterdir() if n.is_dir())
    except OSError:
        runs = []
    for run in runs:
        _entries_into(h, nroot / run)
        _entries_into(h, nroot / run / "findings")
    _entries_into(h, d / "entities")
    ap = (voyager_settings.load().get("analyzer_path") or "").strip()
    if ap:
        _entries_into(h, ap)
    return h.hexdigest()


_ws_rev = {}


def bump_workspace_rev(slug):
    """Bump per-investigation workspace revision so workspace_etag invalidates even on coarse timestamps."""
    with _summaries._DB_CACHE_LOCK:
        _ws_rev[slug] = _ws_rev.get(slug, 0) + 1


def _stat_wal_into(h, p):
    """Hash a SQLite -wal file only when non-empty (0-byte -wal has zero frames, same as absent)."""
    try:
        st = os.stat(p)
        if st.st_size > 0:
            h.update(f"{p}|{st.st_mtime_ns}|{st.st_size}\n".encode())
            return
    except OSError:
        pass
    h.update(f"{p}|-\n".encode())


def workspace_etag(slug, *, live=False):
    """Poll the published generation, not every unrelated pull's WAL writes. Only the classic API needs legacy file stats."""
    import sqlite3
    from voyager.analyzers.incident.workspace.store import report_generation
    d = _core.inv_dir(slug)
    ed = d / "entities"
    h = hashlib.sha1(_BOOT.encode())
    try:
        generation = report_generation(ed, live=live)
    except (OSError, sqlite3.Error):
        generation = None
    if generation:
        h.update(f"snapshot|{generation}\n".encode())
    else:
        _stat_into(h, ed / "mapper.db")
        _stat_wal_into(h, ed / "mapper.db-wal")
    _stat_into(h, d / "investigation.json")
    with _summaries._DB_CACHE_LOCK:
        rev = _ws_rev.get(slug, 0)
    # The live view polls the job count separately from the snapshot representation. Counting
    # historical jobs must neither block first paint nor invalidate an unchanged report.
    running = "live" if live else _jobs.jobs_running(slug)
    h.update(f"running|{running}|ka|{_keepalive(d)}|rev|{rev}\n".encode())
    return h.hexdigest()
