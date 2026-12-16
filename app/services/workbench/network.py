"""Network analysis runs (Payload Analyzer): start, re-analyse, search again, extend, attack map."""
import time
from datetime import datetime, timezone

from .core import PY, ROOT, _analysis_steps, _case_writer, _modify_job, _read, _report_step, _requests_path, job_title
from . import core as _core, jobs as _jobs


@_case_writer
def start_network(slug, base, extract="", fields=None, earliest=None, latest=None, chunk="1d", title="",
                  low_memory=False):
    from voyager.network_feed import build_query
    d = _core.inv_dir(slug)
    inv = _read(d / "investigation.json", {})
    spl = build_query(base, extract, fields)
    earliest, latest = earliest or inv["earliest"], latest or inv.get("latest") or "now"
    jid_dir = d / "network"
    title = title.strip() or base.strip().splitlines()[0][:80]
    # the job id is known only after creation: create, then fill the paths in
    jid = _jobs._new_job(d, "network", title, [], meta={"base": base, "extract": extract, "fields": fields or {},
                                                 "earliest": earliest, "latest": latest, "chunk": chunk, "spl": spl,
                                                 "low_memory": bool(low_memory)})
    nd = jid_dir / jid
    nd.mkdir(parents=True, exist_ok=True)
    (nd / "query.spl").write_text(spl, encoding="utf-8")
    common = _core._common_export_args(d)     # --base B --locale L, then --max-jobs N [--app A]
    # newest window first, each analysed as it comes; only what matters is kept (stream.db), and the analysis,
    # attack store, report and findings are rebuilt while it runs. Resume continues with the windows not done.
    steps = [
        {"name": "Splunk stream and analysis", "argv": [PY, "-m", "voyager.network_feed", "stream", str(nd),
                                                        "--query", "@" + str(nd / "query.spl"),
                                                        f"--earliest={earliest}", f"--latest={latest}",
                                                        "--chunk", chunk] + common,
         "progress": [str(nd / "pull" / "manifest.json")]},
        _report_step(d),
    ]
    _modify_job(d / "jobs" / jid, lambda job: job.update(steps=steps))
    _jobs._spawn(d / "jobs" / jid)
    return jid


def map_export_running(slug, jid):
    d = _core.inv_dir(slug)
    for j in (d / "jobs").glob("*"):
        jj = _read(j / "job.json", {}) or {}
        if (jj.get("meta") or {}).get("map_export") == jid and _jobs.job_status(d, j.name, tail=0)["status"] in ("running", "waiting", "queued"):
            return j.name
    return None


def start_map_export(slug, jid, title):
    """The attack map as a copy that opens without Voyager (attack_map_export.zip in the run's folder)."""
    d = _core.inv_dir(slug)
    nd = d / "network" / jid
    if not (nd / "attack.db").is_file():
        raise ValueError("this run has no attack store yet")
    running = map_export_running(slug, jid)
    if running:
        return running
    jid2 = _jobs._new_job(d, "reanalysis", f"Export attack map: {job_title(slug, jid)}",
                    [{"name": "Export attack map", "argv": [PY, "-m", "app.services.attack_map", "export", str(nd),
                                                            "--title", title], "cwd": str(ROOT)}],
                    meta={"map_export": jid, "target": jid})
    _jobs._spawn(d / "jobs" / jid2)
    return jid2


def start_store(slug, jid, update=False):
    """Build a run's attack store (runs analysed before the store existed), or update one built by an earlier
    version (update=True: resources, groupings and ring figures added, no rebuild)."""
    d = _core.inv_dir(slug)
    nd = d / "network" / jid
    src = nd / "analysis.json" if (nd / "analysis.json").is_file() else nd / "analysis.json.gz"
    if update and (nd / "attack.db").is_file():
        src = None
    elif not src.is_file():
        raise ValueError("this run has no analysis yet")
    for j in (d / "jobs").glob("*"):
        jj = _read(j / "job.json", {}) or {}
        if (jj.get("meta") or {}).get("store") == jid and _jobs.job_status(d, j.name, tail=0)["status"] in ("running", "waiting", "queued"):
            return j.name
    title = job_title(slug, jid)
    argv = [PY, "-m", "voyager.attack_store", "update", str(nd / "attack.db")] if src is None \
        else [PY, "-m", "voyager.attack_store", "build", str(src)]
    jid2 = _jobs._new_job(d, "reanalysis", f"Attack store: {title}",
                    [{"name": "Attack store" + (" update" if src is None else ""), "argv": argv}],
                    meta={"store": jid, "target": jid})
    _jobs._spawn(d / "jobs" / jid2)
    return jid2


def reanalyze_network(slug, jid):
    """Run Payload Analyzer again on a finished export (e.g. after updating it); Splunk isn't queried."""
    d = _core.inv_dir(slug)
    nd = d / "network" / jid
    stream = (nd / "stream.db").is_file()
    if not stream and not _requests_path(nd).is_file():
        raise ValueError("this run has no merged export yet: let it finish (or Resume it) first")
    if _jobs._run_busy(d, jid):
        raise RuntimeError("this run is already being processed")
    job = _read(d / "jobs" / jid / "job.json", {})
    title = job.get("title", jid)
    steps = ([{"name": "Analysis from the stream", "argv": [PY, "-m", "voyager.network_feed", "refresh", str(nd)]},
              _report_step(d)] if stream else _analysis_steps(nd, f"Attack map · {title}", (job.get("meta") or {}).get("low_memory")))
    new = _jobs._new_job(d, "reanalysis", f"Re-analyse: {title}", steps, meta={"target": jid})
    _jobs._spawn(d / "jobs" / new)
    return new


def search_network_again(slug, jid):
    """W6: query Splunk again from the run's provenance (search, field names, range, window size) as a new run;
    the run it came from stays as it is."""
    job = _read(_core.inv_dir(slug) / "jobs" / jid / "job.json", {})
    m = job.get("meta") or {}
    if job.get("kind") != "network" or not m.get("base"):
        raise ValueError("this run does not record the search that started it")
    return start_network(slug, m["base"], m.get("extract") or "", m.get("fields") or {}, m.get("earliest"),
                         m.get("latest"), m.get("chunk") or "1d", f"{job.get('title', jid)} (searched again)",
                         bool(m.get("low_memory")))


def _run_transport(job):
    """The run's own endpoint: a rebuild's saved binding, else its recorded stream command; None when neither, so
    changed settings never move an extension elsewhere (nor break the run's next rebuild)."""
    from voyager import rebuild
    t = (job.get("meta") or {}).get("rebuild_transport")
    if not t:
        argv = next((st.get("argv") or [] for st in job.get("steps") or []
                     if "voyager.network_feed" in (st.get("argv") or []) and "stream" in st["argv"]), [])
        t = {k: rebuild._arg(argv, "--" + k.replace("_", "-")) for k in ("base", "locale", "app", "max_jobs", "poll")}
    if not (t.get("base") and t.get("locale") and t.get("max_jobs")):
        return None
    return ["--base", t["base"], "--locale", t["locale"], "--max-jobs", str(t["max_jobs"])] + [
        a for k in ("app", "poll") if t.get(k) for a in ("--" + k, str(t[k]))]


@_case_writer
def extend_network(slug, jid, earliest=None, to_now=False):
    """Extend a finished streamed network run backwards ONLY over [new_lo, cur_lo), keeping existing done
    windows, stream.db data, and original end bound. When `earliest` is omitted, resumes any pending extension
    recorded in `pull/manifest.json` on disk (survives app restart). `to_now`: the owner's manual "Extend to now",
    ONLY over [cur_hi, the time read here once); refused while an extension is unfinished (Finish resumes it)."""
    from voyager import splunk_export, storage_compact
    d = _core.inv_dir(slug)
    nd = d / "network" / jid
    mp = nd / "pull" / "manifest.json"
    if not mp.is_file() or not (nd / "stream.db").is_file():
        raise ValueError("This network run has no streamed pull manifest to extend backwards.")
    if not (nd / "query.spl").is_file():
        raise ValueError("This network run has no saved query.spl to extend.")
    if storage_compact.is_compaction_locked(d):
        raise RuntimeError("Wait until storage compaction finishes before extending this network run.")
    orig_job = _read(d / "jobs" / jid / "job.json", {}) or {}
    if orig_job.get("status") in ("running", "waiting", "queued"):
        raise RuntimeError("Wait until this network run finishes before extending it backwards.")
    for jp in (d / "jobs").glob("*"):
        if not jp.is_dir():
            continue
        jj = _read(jp / "job.json", {}) or {}
        if (jj.get("meta") or {}).get("target") == jid and _jobs.job_status(d, jp.name, tail=0)["status"] in ("running", "waiting", "queued"):
            raise RuntimeError("Wait until the active job for this network run finishes.")
    meta = orig_job.get("meta") or {}
    chunk = meta.get("chunk")
    if to_now and earliest:
        raise ValueError("Extend either to an earlier start or to now, not both at once.")
    try:
        if to_now:
            res = splunk_export.extend_manifest_forward(nd / "pull", int(time.time()), chunk=chunk)
        else:
            res = splunk_export.extend_manifest_backwards(nd / "pull", earliest=earliest, chunk=chunk)
    except SystemExit as e:
        raise ValueError(str(e)) from e
    if res.get("already_covered"):
        raise ValueError("This network run already covers that time; nothing to pull.")
    later = res.get("direction") == "later"
    mdata = _read(mp, {}) or {}
    orig_latest = str(int(res["latest"] if later else mdata["latest"]))
    common_args = _run_transport(orig_job) or _core._common_export_args(d)
    stream_argv = [
        PY, "-m", "voyager.network_feed", "stream", str(nd),
        "--query", "@" + str(nd / "query.spl"),
        f"--earliest={res['earliest']}", f"--latest={orig_latest}",
    ]
    if chunk:
        stream_argv += ["--chunk", str(chunk)]
    stream_argv += common_args
    to_iso = datetime.fromtimestamp(int(res["latest"]), timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    title = (f"Finish extending to {to_iso}: {job_title(slug, jid)}" if later and res.get("resumed")
             else f"Extend to {to_iso}: {job_title(slug, jid)}" if later
             else f"Finish earlier backfill: {job_title(slug, jid)}" if res.get("resumed")
             else f"Extend backwards ({earliest}): {job_title(slug, jid)}")
    steps = [
        {"name": "Pull newer network windows" if later else "Backfill earlier network windows", "argv": stream_argv,
         "progress": [str(mp)]},
        _report_step(d),
    ]
    jid2 = _jobs._new_job(d, "reanalysis", title, steps, lock=f"network:{jid}",
                    meta={"target": jid, "extend_network": True, "earliest": res["earliest"],
                          "latest": res["latest"] if later else None})
    _jobs._spawn(d / "jobs" / jid2)
    return jid2
