"""Investigations and their jobs (network analysis, entity mapping) for the web GUI.

Layout under data/investigations/<slug>/:
  investigation.json
  network/<job id>/   stream.db (what matters of each Splunk window: groups with a payload, size samples,
                      credentials), pull/manifest.json, analysis.json(.gz), analysis.view.json, attack.db,
                      report.html, findings/ (one file per list, summary.json; Release 4: findings.json);
                      runs made before Stage 4.3: export/ and requests.jsonl.gz
  entities/           one pivot case shared by all entity jobs: case.json, mapper.db, the incident report
  jobs/<job id>/      job.json (steps, status), log.txt
Jobs run in voyager.jobrun, detached from the web app.
"""
import glob
import hashlib
import shutil
import json
import os
import re
import subprocess
import sys
import threading
import time
from collections import OrderedDict
from datetime import datetime, timezone
from urllib.parse import urlsplit
from pathlib import Path
from functools import wraps

from voyager import voyager_settings
from voyager import common, rebuild
from app.config import DATA_DIR, logger
from app.services import bridge

ROOT = Path(__file__).resolve().parents[2]
INV_ROOT = Path(DATA_DIR) / "investigations"
PY = "{python}"   # replaced by jobrun with its own interpreter


def _now():
    return datetime.now().isoformat(timespec="seconds")


def _read(p, default=None):
    """A JSON state file, or default. Files are only ever replaced whole, so a failed read is a file being
    replaced at that instant (Windows): one quick second try, no sleeping loop on the request path."""
    for attempt in range(2):
        try:
            return json.loads(Path(p).read_text(encoding="utf-8"))
        except FileNotFoundError:
            return default
        except (OSError, ValueError):
            if attempt == 0:
                time.sleep(0.05)
    return default


def _write(p, data):
    common.write_json_atomic(p, data)


def _modify_job(jd, fn):
    """Change a job's job.json under the lock the runner uses too."""
    from voyager import jobrun
    return jobrun.modify(Path(jd) / "job.json", fn)


def slugify(name):
    s = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:48] or "investigation"
    base, i = s, 2
    while (INV_ROOT / s).exists():
        s, i = f"{base}-{i}", i + 1
    return s


def inv_dir(slug):
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", slug or ""):
        raise ValueError("bad investigation id")
    d = INV_ROOT / slug
    if not (d / "investigation.json").is_file():
        raise FileNotFoundError(slug)
    return d


def check_job_id(jid):
    """A job or run id from a request names one folder: no path separators (a backslash too, on Windows) and never
    "." or "..", which would reach the investigation's folder or beyond."""
    if not re.fullmatch(r"[\w-][\w.-]*", jid or ""):
        raise ValueError("bad job id")
    return jid


# ------------------------------------------------------------------ findings
FINDINGS_TOP = 50                    # rows per list sent with the investigation page (polled every 3 s)
FINDINGS_PAGE = 500                  # rows per page of a whole list ("Show all")
FINDINGS_SYNC_BYTES = 20 * 2**20      # larger findings are read in a separate process, never in the server
_findings_cache, _findings_jobs, _findings_failed = {}, {}, {}   # jobs: run folder -> (findings key, worker job)
_rows_cache, _rows_jobs = OrderedDict(), {}   # pages of whole lists: (findings key, list, offset, limit) -> page;
#                                               jobs: (run folder, list) -> (page key, worker job)
_convert_jobs = {}                            # run folder -> worker job
ROWS_CACHED = 64                     # pages kept in the server (each at most FINDINGS_PAGE rows)
_findings_pool = None


def _pool():
    """One low-priority worker process at a time; it is replaced after each file (its memory goes back)."""
    global _findings_pool
    if _findings_pool is None:
        import multiprocessing
        from voyager import findings_worker
        _findings_pool = multiprocessing.get_context("spawn").Pool(1, initializer=findings_worker.low_priority,
                                                                   maxtasksperchild=1)
        import atexit
        atexit.register(_findings_pool.terminate)
    return _findings_pool


def _fkey(nd, bl):
    """(cache key, bytes to read) of a run's findings, or None when there are none (yet)."""
    from voyager import findings_store
    loc = findings_store.location(nd)
    if loc is None:
        return None
    kind, where = loc
    if kind == "dir":
        marker = where / findings_store.SUMMARY
        try:
            s = findings_store.summary(where)
        except (OSError, ValueError):
            return None                      # replaced or unreadable this instant: the next poll sees it
        paths = [findings_store.list_path(where, s, k) for k in ("sources", "callbacks")]
        size = sum(p.stat().st_size for p in paths if p.is_file())
    else:
        marker = where
        size = where.stat().st_size
    st = marker.stat()
    return (str(marker), st.st_mtime_ns, st.st_size, bl.single_label, tuple(r[2] for r in bl.rules)), size


def findings_page(nd, bl):
    """What the investigation page shows of a run's findings: the first rows of each list and the totals. Only
    this is kept in the server. Large lists (or a large Release 4 findings.json) are read by the worker process;
    meanwhile {"loading": True, "size": bytes}."""
    from voyager import findings_worker
    try:
        fk = _fkey(nd, bl)
    except OSError:
        return None
    if fk is None:
        return None
    key, size = fk
    ck = str(nd)
    hit = _findings_cache.get(ck)
    if hit and hit[0] == key:
        return hit[1]
    if size <= FINDINGS_SYNC_BYTES:
        val = findings_worker.overview(nd, bl, FINDINGS_TOP)
        _findings_cache[ck] = (key, val)
        return val
    state, val = _from_worker(_findings_jobs, ck, key, findings_worker.overview, (nd, bl, FINDINGS_TOP))
    if state == "loading":
        return {"loading": True, "size": size}
    if state == "error":
        return {"loading": False, "error": val, "size": size}
    _findings_cache[ck] = (key, val)
    return val


def _from_worker(jobs, slot, key, fn, args, kept=None):
    """fn(*args) in the worker process, never waiting for it: ("ok", result) once ready, else ("loading", None),
    or ("error", message). At most one job per slot (a run, or a run's list): while one runs, a request for another
    key (a refreshed summary, another page) waits for it instead of queueing a pass the single worker would make
    anyway; a finished job for an older key goes to kept(key, result) and the current key is asked for then."""
    if key in _findings_failed:
        return "error", _findings_failed[key]
    cur = jobs.get(slot)
    if cur is not None:
        k, job = cur
        if not job.ready():
            return "loading", None
        jobs.pop(slot, None)
        try:
            val = job.get()
        except Exception as e:                # MemoryError on a huge file, a half-written file...
            _findings_failed[k] = f"could not read the findings: {type(e).__name__}: {e}"[:300]
            if k == key:
                return "error", _findings_failed[k]
        else:
            if k == key:
                return "ok", val
            if kept:
                kept(k, val)
    jobs[slot] = (key, _pool().apply_async(fn, args))
    return "loading", None


def _keep_rows(key, val):
    _rows_cache[key] = val
    while len(_rows_cache) > ROWS_CACHED:
        _rows_cache.popitem(last=False)


def findings_rows(slug, jid, which, offset=0, limit=FINDINGS_PAGE):
    """One page of a whole list of a run's findings (sources, callbacks, hidden-sources, hidden-callbacks):
    {"rows", "total", "offset"}, or {"loading": True} while the worker reads a large list (ask again)."""
    from voyager import blocklist
    from voyager import findings_worker
    check_job_id(jid)
    if which not in ("sources", "callbacks", "hidden-sources", "hidden-callbacks"):
        raise ValueError("unknown list")
    try:
        offset, limit = int(offset), int(limit)
    except (TypeError, ValueError):
        raise ValueError("offset and limit are numbers")
    offset, limit = max(0, offset), min(max(1, limit), FINDINGS_PAGE)
    nd = inv_dir(slug) / "network" / jid
    bl = blocklist.from_settings()
    fk = _fkey(nd, bl)
    if fk is None:
        return {"rows": [], "total": 0, "offset": offset}
    key = (fk[0], which, offset, limit)
    if key in _rows_cache:
        _rows_cache.move_to_end(key)
        return _rows_cache[key]
    if fk[1] <= FINDINGS_SYNC_BYTES:
        val = findings_worker.page(nd, bl, which, offset, limit)
    else:
        state, val = _from_worker(_rows_jobs, (str(nd), which), key, findings_worker.page,
                                  (nd, bl, which, offset, limit), _keep_rows)
        if state == "loading":
            return {"loading": True}
        if state == "error":
            return {"loading": False, "error": val}
    _keep_rows(key, val)
    return val


def _convert_findings_fenced(nd):
    from voyager import findings_worker
    inv = nd.parent.parent
    with rebuild.admission(inv):
        rebuild.require_available(inv)
        return findings_worker.convert(nd)


def convert_findings(slug, jid):
    """Turn a Release 4 findings.json into the folder layout (H5), in the worker when large: {"status":
    "converted", "counts"} or {"loading": True} while it runs (ask again)."""
    from voyager import findings_store
    check_job_id(jid)
    inv = inv_dir(slug)
    rebuild.require_available(inv)
    nd = inv / "network" / jid
    key = ("convert", str(nd))
    loc = findings_store.location(nd)
    if (loc is None or loc[0] != "legacy") and str(nd) not in _convert_jobs:
        raise ValueError("this run's findings are already in the new layout")
    if str(nd) not in _convert_jobs and _run_busy(inv_dir(slug), jid):
        raise ValueError("this run is being processed: convert it once that job has finished")
    if str(nd) not in _convert_jobs and loc[1].stat().st_size <= FINDINGS_SYNC_BYTES:
        counts = _convert_findings_fenced(nd)
    else:
        state, counts = _from_worker(_convert_jobs, str(nd), key, _convert_findings_fenced, (nd,))
        if state == "loading":
            return {"loading": True}
        if state == "error":
            return {"loading": False, "error": counts}
    _findings_cache.pop(str(nd), None)
    return {"status": "converted", "counts": counts}


def _tail(path, n):
    """The last n lines of a file, reading only its end."""
    try:
        with open(path, "rb") as fh:
            fh.seek(0, 2)
            end = fh.tell()
            size, data = 0, b""
            while end > 0 and data.count(b"\n") <= n:
                size = min(end, max(65536, size * 2))
                fh.seek(end - size)
                data = fh.read(size) + data
                end -= size
        text = data.decode("utf-8", errors="replace").replace("\r\n", "\n")   # logs written in text mode on Windows
        return "".join(text.splitlines(keepends=True)[-n:])
    except OSError:
        return ""


# ------------------------------------------------------------------ investigations
def list_investigations():
    out = []
    for f in sorted(INV_ROOT.glob("*/investigation.json")):
        inv = _read(f, {})
        try:
            common.check_version(inv, "This investigation")
        except ValueError as e:      # listed, so the owner sees it, but not read further
            out.append({"slug": f.parent.name, "name": inv.get("name") or f.parent.name,
                        "created": inv.get("created", ""), "error": str(e), "jobs_running": 0, "jobs_total": 0})
            continue
        jobs = [job_status(f.parent, j.name, tail=0) for j in sorted((f.parent / "jobs").glob("*")) if j.is_dir()]
        inv["jobs_running"] = sum(j["status"] in ("running", "waiting", "queued") for j in jobs)
        inv["jobs_total"] = len(jobs)
        out.append(inv)
    return sorted(out, key=lambda x: x.get("created", ""), reverse=True)


def create_investigation(name, earliest, latest, notes="", instance=""):
    if not name.strip():
        raise ValueError("name is required")
    if not earliest:
        raise ValueError("earliest time is required")
    inst = voyager_settings.instance(instance or None)
    if not inst.get("base"):
        raise ValueError("Add a Splunk instance in Settings first")
    INV_ROOT.mkdir(parents=True, exist_ok=True)
    slug = slugify(name)
    d = INV_ROOT / slug
    (d / "jobs").mkdir(parents=True)
    inv = {"slug": slug, "name": name.strip(), "earliest": earliest, "latest": latest or "now",
           "notes": notes, "instance": inst["name"], "created": _now(), "version": common.FORMAT_VERSION}
    _write(d / "investigation.json", inv)
    return inv


def get_investigation(slug):
    d = inv_dir(slug)
    inv = _read(d / "investigation.json", {})
    common.check_version(inv, "This investigation")
    jobs = [job_status(d, j.name) for j in (d / "jobs").glob("*") if j.is_dir()]
    jobs.sort(key=lambda j: (j.get("created") or "", j["id"]), reverse=True)   # newest first
    inv["jobs"] = jobs
    inv["keepalive"] = _keepalive(d)
    inv["keepalive_url"] = _keepalive_url(d)
    try:
        with rebuild.result_access(d, "loading the investigation overview"):
            return _investigation_results(slug, d, inv, jobs)
    except (rebuild.ResultsBusy, rebuild.ResultAccessError):
        # Keep the ordinary job controls visible, but do not open stores being replaced.
        inv.update(network=[], entities={"seeds": [], "suggested": [], "analyzers": []}, rebuilding=True)
        return inv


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
                    "findings": findings_page(nd, bl)})
    inv["network"] = net
    ed = d / "entities"
    # O3: the page opens two files, the report and the workbook; other files stay on disk, unlinked
    inv["report"] = (ed / "incident_report.html").is_file() and "entities/incident_report.html"     # K1
    inv["workbook"] = (ed / "incident_events.xlsx").is_file() and "entities/incident_events.xlsx"
    case = _read(ed / "case.json", {"seeds": []})
    seeds = case.get("seeds", [])
    # each summary is bound to what it is computed from (the fingerprints its own cache uses): seeds and the
    # entity database for the counts; case, findings, blocklist and stores for the suggestions
    stats_in = repr((json.dumps(seeds, sort_keys=True, default=str), _file_sig(ed / "mapper.db"),
                     _file_sig(ed / "mapper.db-wal")))
    stats, stats_loading = _summary("event counts", d, stats_in, lambda: _seed_stats(ed, seeds), {})
    suggested, sug_loading = _summary("suggested entities", d, repr(_suggested_sig(d, bl)),
                                      lambda: suggested_entities(d, bl), [])
    inv["summaries_loading"] = stats_loading or sug_loading
    searching = _entity_search_running(d, jobs)
    inv["entities"] = {"seeds": [_page_seed(s, ed, stats, searching=searching, case=case) for s in seeds],
                       "recreate": recreate_info(ed, case),
                       "extend": extend_info(ed, case),
                       "suggested": [dict(x) for x in suggested],
                       "analyzers": [{k: v for k, v in a.items() if k != "outputs"} for a in _analyzer_list(ed)]}
    return inv


def jobs_running(slug):
    """How many of the investigation's jobs are queued, waiting or running."""
    d = inv_dir(slug)
    return sum(job_status(d, j.name, tail=0)["status"] in ("running", "waiting", "queued")
               for j in (d / "jobs").glob("*") if j.is_dir())


def _case_writer(fn):
    @wraps(fn)
    def guarded(slug, *args, **kwargs):
        d = inv_dir(slug)
        with rebuild.admission(d):
            rebuild.require_available(d)
            return fn(slug, *args, **kwargs)
    return guarded


@_case_writer
def delete_investigation(slug):
    """Stop the investigation's jobs (and their Splunk searches), then remove its folder."""
    import shutil
    from voyager import storage_compact
    d = inv_dir(slug)
    if storage_compact.is_compaction_locked(d) or any(
            job_status(d, j.name, tail=0)["status"] in ("running", "waiting", "queued")
            for j in (d / "jobs").glob("compact-*")):
        raise RuntimeError("Wait for storage compaction to finish or stop at a safe point before deleting.")
    for j in (d / "jobs").glob("*"):
        if j.is_dir() and job_status(d, j.name, tail=0)["status"] in ("running", "waiting", "queued"):
            stop_job(slug, j.name)
    for _ in range(20):          # Windows: a process that just stopped may still hold a file for a moment
        shutil.rmtree(d, ignore_errors=True)
        if not d.exists():
            return
        time.sleep(0.5)
    raise RuntimeError(f"could not remove everything in {d}; close any file open from it and try again")


# ------------------------------------------------------------------ double check before destructive actions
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


_legacy_s1_cache = {}
_seed_stats_cache = {}          # str(ed) -> (sig, seed_sig, ts_monotonic, dict)
_suggested_cache = {}           # str(d)  -> (fingerprint, list)
_DB_CACHE_LOCK = threading.Lock()
_SUMMARIES = {}                 # (kind, investigation dir) -> {"thread": pass running or None, "last": value,
                                #  "inputs": what "last" was computed from (None: not computed or failed), "want": asked}
_SUMMARY_WAIT_S = 0.25          # an unchanged summary (its own cache) answers well within this


def _summary(kind, d, inputs, compute, default):
    """(value, loading): one background pass per investigation and kind computes `compute()` from `inputs`; the
    caller gets its result when it is ready within a moment (cached summaries are), else the last known value and
    loading=True. loading stays True while the value is not the one of these inputs: a pass still running for
    earlier inputs, or one that failed (tried again at the next call). A pass already running is joined, never
    started twice, so polls never pile up reads of a large store."""
    key = (kind, str(d))
    with _DB_CACHE_LOCK:
        ent = _SUMMARIES.setdefault(key, {"thread": None, "last": default, "inputs": None, "want": inputs})
        ent["want"] = inputs
        t = ent["thread"]
        if t is None:
            def run(inp=inputs):
                try:
                    with rebuild.result_access(d, "computing an investigation summary"):
                        v = compute()
                except Exception as e:                  # noqa: BLE001 - the page keeps the last value, marked old
                    logger.warning("%s of %s not computed: %s", kind, Path(d).name, type(e).__name__)
                    with _DB_CACHE_LOCK:
                        ent["inputs"] = None
                else:
                    with _DB_CACHE_LOCK:
                        ent["last"], ent["inputs"] = v, inp
                finally:
                    with _DB_CACHE_LOCK:
                        ent["thread"] = None
            t = ent["thread"] = threading.Thread(target=run, daemon=True, name=f"{kind}-{Path(d).name[:24]}")
            t.start()
    t.join(_SUMMARY_WAIT_S)
    with _DB_CACHE_LOCK:
        return ent["last"], ent["thread"] is not None or ent["inputs"] != inputs


def _summaries_loading(d):
    """True while a summary of investigation d is not the current one (a pass runs, or the last one failed or was
    for other inputs): its answer is about to change, so it is never tagged."""
    ds = str(d)
    with _DB_CACHE_LOCK:
        return any(k[1] == ds and (e["thread"] is not None or e["inputs"] != e["want"]) for k, e in _SUMMARIES.items())


def investigation_shell(slug):
    """What the investigation page needs before its first poll, from investigation.json and case.json only: the
    poll (/api/inv/<slug>) fills in jobs, runs, searches and summaries."""
    d = inv_dir(slug)
    inv = _read(d / "investigation.json", {})
    if not inv and not (d / "investigation.json").is_file():
        raise FileNotFoundError(slug)
    common.check_version(inv, "This investigation")
    inv.setdefault("slug", slug)
    ed = d / "entities"
    inv["report"] = (ed / "incident_report.html").is_file() and "entities/incident_report.html"
    inv["workbook"] = (ed / "incident_events.xlsx").is_file() and "entities/incident_events.xlsx"
    case = _read(ed / "case.json", {"seeds": []}) or {}
    inv["entities"] = {"seeds": [s for s in case.get("seeds") or () if isinstance(s, dict) and s.get("value")],
                       "analyzers": [{k: v for k, v in a.items() if k != "outputs"} for a in _analyzer_list(ed)]}
    return inv
_SEED_STATS_WAL_TTL_S = 5.0


def _file_sig(path):
    """Cheap (mtime_ns, size) signature of a file, or None when absent."""
    try:
        st = os.stat(path)
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return None


def _legacy_stage1_counts(stage_dir, col):
    """Cached (events, sources) from pre-4.3 stage-1 part files (JSONL or CSV), else None."""
    from voyager import exportfiles, pivot_graph as pg
    stage_dir = Path(stage_dir)
    if not stage_dir.is_dir():
        return None
    parts = exportfiles.parts(stage_dir, "jsonl") or exportfiles.parts(stage_dir, "csv")
    if not parts:
        return None
    sig = tuple((p.key, p.size) for p in parts)
    key = (str(stage_dir), col)
    hit = _legacy_s1_cache.get(key)
    if hit and hit[0] == sig:
        return hit[1]
    nodes = pg.stage1_nodes(stage_dir, col)
    res = (sum(int(d.get("count") or 0) for d in nodes.values()), len(nodes))
    if len(_legacy_s1_cache) > 512:
        _legacy_s1_cache.clear()
    _legacy_s1_cache[key] = (sig, res)
    return res


def _seed_stats(ed, seeds):
    """{seed_value: (events, sources)} from mapper.db's stage-1 table, falling back to pre-4.3 legacy
    stage-1 part files and mapper.db's raw-pull table (pt) so pre-overhaul investigations show real counts.

    Cached by mapper.db / WAL / seed signatures so frequent /api/inv/<slug> polling avoids repeated SQLite reads
    and gracefully reuses the last result if a writer briefly locks a legacy non-WAL database."""
    import sqlite3
    ed = Path(ed)
    if not seeds:
        return {}
    from voyager import pivot_graph as pg
    by_key = {}
    seed_slices = {}
    for s in seeds:
        v = s.get("value")
        if not v:
            continue
        slices = []
        if not s.get("group") and s.get("slug"):
            run, col = f"seeds/{s['slug']}/stage1", "count"
            by_key[(run, col)] = v
            slices.append((ed / "seeds" / s["slug"] / "stage1", col, f"seeds/{s['slug']}/raw/", ""))
        for gid, gi in pg.seed_group_refs(s):
            run, col = f"groups/{gid}/stage1", f"s{gi}"
            by_key[(run, col)] = v
            slices.append((ed / "groups" / gid / "stage1", col, f"groups/{gid}/raw/", str(gi)))
        if slices:
            seed_slices[v] = slices
    if not by_key:
        return {}
    db = ed / "mapper.db"
    seed_sig = tuple(sorted(by_key.items()))
    sig = (
        seed_sig,
        _file_sig(db),
        _file_sig(ed / "mapper.db-wal"),
    )
    ck = str(ed)
    now_m = time.monotonic()
    with _DB_CACHE_LOCK:
        hit = _seed_stats_cache.get(ck)
    if hit:
        if hit[0] == sig:
            return dict(hit[3])
        # While active Splunk pull jobs write to mapper.db-wal continuously, throttle re-querying
        # to once every _SEED_STATS_WAL_TTL_S when the seed list itself hasn't changed.
        if hit[1] == seed_sig and (now_m - hit[2]) < _SEED_STATS_WAL_TTL_S:
            return dict(hit[3])
    out = {}
    pt_rows = None
    locked = False
    if db.is_file():
        try:
            con = sqlite3.connect(f"file:{db.resolve().as_posix()}?mode=ro", uri=True, timeout=1.0)
            try:
                tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                if "s1" in tables:
                    ev_sum = {}
                    src_sets = {}
                    for run, col, idx, st, evs in con.execute(
                            "SELECT run, col, idx, st, sum(n) FROM s1 GROUP BY run, col, idx, st"):
                        v = by_key.get((str(run).replace("\\", "/"), col))
                        if v is not None:
                            ev_sum[v] = ev_sum.get(v, 0) + int(evs or 0)
                            src_sets.setdefault(v, set()).add((idx, st))
                    for v, total in ev_sum.items():
                        out[v] = (total, len(src_sets.get(v, ())))
                if any(v not in out for v in seed_slices) and "pt" in tables:
                    pt_rows = [(str(run).replace("\\", "/"), str(tag or ""), int(nev or 0))
                               for run, tag, nev in con.execute("SELECT run, tag, nev FROM pt")]
            finally:
                con.close()
        except sqlite3.OperationalError as e:
            if "locked" in str(e).lower() or "busy" in str(e).lower():
                locked = True
                from voyager import health
                health.tracker.record_db_lock("mapper.db", "seed_stats busy")
        except sqlite3.Error:
            pass
    if locked and hit:
        return dict(hit[3])
    # Fallback 1: pre-4.3 legacy stage-1 part files (JSONL/CSV/zip)
    for v, slices in seed_slices.items():
        if v not in out:
            tot_ev, tot_src = 0, 0
            for stage_dir, col, _, _ in slices:
                got = _legacy_stage1_counts(stage_dir, col)
                if got is not None and got[0] > 0:
                    tot_ev += got[0]
                    tot_src += got[1]
            if tot_ev > 0:
                out[v] = (tot_ev, tot_src)
    # Fallback 2: mapper.db raw-pull table (pt) if stage-1 rows and legacy stage-1 files are absent
    if pt_rows:
        for v, slices in seed_slices.items():
            if v not in out:
                matched = [nev for _, _, raw_prefix, want_tag in slices
                           for run, tag, nev in pt_rows
                           if run.startswith(raw_prefix) and tag == want_tag and nev > 0]
                if matched:
                    out[v] = (sum(matched), len(matched))
    if not locked:
        with _DB_CACHE_LOCK:
            if len(_seed_stats_cache) > 128:
                _seed_stats_cache.clear()
            _seed_stats_cache[ck] = (sig, seed_sig, now_m, dict(out))
    return out


def _entity_search_running(d, jobs):
    """True only when an entity job's active step is actually searching Splunk (not merely rebuilding Incident report)."""
    for j in jobs or ():
        if j.get("kind") != "entities" or j.get("status") not in ("running", "waiting", "queued"):
            continue
        job = _read(d / "jobs" / j["id"] / "job.json", {}) or {}
        steps = job.get("steps") or []
        idx = int(j.get("step") or 0)
        cur = steps[idx] if 0 <= idx < len(steps) else None
        if cur is None:
            continue
        argv = cur.get("argv") or []
        if _searches_splunk(argv) or "voyager.cred_seeds" in argv:
            return True
    return False


def _stage1_done(ed, s):
    """True when the seed's Stage-1 Splunk export manifest completed all windows (even if a later raw pull stopped)."""
    if s.get("group"):
        m = Path(ed) / "groups" / s["group"] / "stage1" / "manifest.json"
    elif s.get("slug"):
        m = Path(ed) / "seeds" / s["slug"] / "stage1" / "manifest.json"
    else:
        return False
    ws = (_read(m, {}) or {}).get("windows") or []
    return bool(ws) and all(w.get("state") == "done" for w in ws)


def _incomplete_seeds(ed):
    """Mapped values in case.json whose Stage-1 search has not completed yet (no done flag, no Stage-1 rows,
    and no completed Stage-1 manifest)."""
    case = _read(Path(ed) / "case.json", {"seeds": []})
    seeds = case.get("seeds") or []
    stats = _seed_stats(ed, seeds)
    out = []
    for s in seeds:
        v = (s.get("value") or "").strip()
        if not v or s.get("done") or v in stats or _stage1_done(ed, s):
            continue
        out.append(v)
    return out


def _page_seed(s, ed, stats=None, searching=False, case=None):
    """A mapped value as the page shows it: always its actual string entity so the analyst can see and drop
    exactly what is mapped, with its own stage-1 Splunk event/source counts and truthful status. `covered` is the
    absolute interval its finished searches cover (epoch seconds), apart from the range it was asked for."""
    done = bool(s.get("done")) or _stage1_done(ed, s)
    out = {"value": s["value"], "earliest": s.get("earliest"), "latest": s.get("latest"),
           "done": done}
    if case is not None and done:
        from voyager import pivot_graph as pg
        try:
            out["covered"] = pg.search_bounds(ed, case, s)
        except (OSError, ValueError, KeyError, TypeError):
            out["covered"] = None
    if stats and s["value"] in stats:
        out["events"], out["sources"] = stats[s["value"]]
        out["status"] = "mapped"
    elif done:
        out["events"], out["sources"] = 0, 0
        out["status"] = "mapped"
    else:
        out["status"] = "searching" if searching else "incomplete"
    if s.get("kind") == "credential":
        from voyager import cred_seeds
        out.update(credential=True, note=cred_seeds.label(s["value"], ed))
    return out


def _valid_ip(val):
    import ipaddress
    s = str(val or "").strip()
    if not s or ("." not in s and ":" not in s):
        return ""
    if s.lower().startswith("::ffff:"):
        s = s[7:]
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return ""
    if ip.is_unspecified or ip.is_loopback or ip.is_multicast:
        return ""
    return str(ip)


def _suggested_sig(d, bl):
    """Cheap stat fingerprint of every file suggested_entities() reads."""
    ed = d / "entities"
    net_sigs = []
    nd_root = d / "network"
    if nd_root.is_dir():
        try:
            for nd in sorted(p for p in nd_root.iterdir() if p.is_dir()):
                net_sigs.append((nd.name, _file_sig(nd / "attack.db"), _file_sig(nd / "attack.db-wal")))
        except OSError:
            pass
    bl_sig = (getattr(bl, "single_label", None), tuple(r[2] for r in getattr(bl, "rules", ()))) if bl else None
    rep_sig = _file_sig(ed / "incident_report.html")
    # ws_snapshot is written alongside incident_report.html; omit mapper.db-wal once a report exists so
    # active Splunk pull writes do not thrash suggested_entities() on every poll.
    db_sig = None if rep_sig is not None else (_file_sig(ed / "mapper.db"), _file_sig(ed / "mapper.db-wal"))
    return (
        _file_sig(ed / "case.json"),
        _file_sig(ed / "credentials_found.json"),
        _file_sig(d / "credentials_unmapped.json"),
        rep_sig,
        db_sig,
        _file_sig(ed / "workspace.json"),
        tuple(net_sigs),
        bl_sig,
    )


def suggested_entities(d, bl=None):
    """Detected candidate entities (clear-text passwords and high-signal malicious IPs) awaiting explicit user
    confirmation before being searched in Splunk. Excludes already-mapped seeds, discarded values, and blocklisted IPs.

    Cached by file fingerprints so frequent /api/inv/<slug> polling avoids re-parsing multi-MB workspace snapshots
    and gracefully returns the last cached result if a database is briefly locked."""
    import sqlite3
    from voyager import cred_seeds
    d = Path(d)
    ed = d / "entities"
    if bl is None:
        from voyager import blocklist
        bl = blocklist.from_settings()
    ck = str(d)
    sig = _suggested_sig(d, bl)
    with _DB_CACHE_LOCK:
        hit = _suggested_cache.get(ck)
    if hit and hit[0] == sig:
        return [dict(item) for item in hit[1]]

    case = _read(ed / "case.json", {"seeds": []}) or {}
    mapped = {str(s.get("value") or "").strip() for s in (case.get("seeds") or []) if isinstance(s, dict)}
    mapped_low = {v.lower() for v in mapped}
    dismissed = cred_seeds.unmapped(ed)

    out = []
    # 1. Plain-text passwords from credentials_found.json (same strict filter as cred_seeds.pending)
    found_rows = {str(r.get("value") or "").strip(): r for r in cred_seeds.found(ed)
                  if isinstance(r, dict) and (r.get("value") or "").strip()}
    for val in cred_seeds.pending(ed):
        r = found_rows.get(val) or {}
        bits = []
        if r.get("ref"):
            bits.append(str(r["ref"]))
        acct = str(r.get("account") or "").strip()
        if acct and acct.lower() != "not named":
            bits.append(f"account {acct}")
        if r.get("shape"):
            bits.append(str(r["shape"]))
        elif r.get("fields"):
            bits.append(", ".join(str(x) for x in list(r["fields"])[:2]))
        out.append({
            "kind": "credential",
            "kind_label": "Credential",
            "value": val,
            "meta": " · ".join(bits) if bits else "clear-text password",
            "severity": "high",
            "sources": ["Credentials"],
        })

    # 2. High-signal malicious IPs: exploitation/extraction HTTP attackers (network runs + HTTP logs),
    # high-severity IDS alert sources, and Kerberos/Windows auth attack source IPs.
    ip_info = {}
    locked = False

    def add_ip(raw_ip, source, reason, sev="high", rank=1, count=0):
        ip = _valid_ip(raw_ip)
        if not ip or ip in mapped or ip.lower() in mapped_low:
            return
        if cred_seeds.tag(ip) in dismissed:
            return
        if bl and bl.match(ip):
            return
        rec = ip_info.setdefault(ip, {"reasons": [], "sources": [], "sev": sev, "rank": rank, "count": 0})
        if reason and reason not in rec["reasons"]:
            rec["reasons"].append(reason)
        if source and source not in rec["sources"]:
            rec["sources"].append(source)
        if sev == "high":
            rec["sev"] = "high"
        rec["rank"] = max(rec["rank"], rank)
        rec["count"] += int(count or 0)

    # 2a. Dedicated Network Analysis runs (attack.db: exploitation & extraction only)
    nd_root = d / "network"
    if nd_root.is_dir():
        for nd in sorted(p for p in nd_root.iterdir() if p.is_dir()):
            adb = nd / "attack.db"
            if not adb.is_file():
                continue
            try:
                con = sqlite3.connect(f"file:{adb.resolve().as_posix()}?mode=ro", uri=True, timeout=1.0)
                try:
                    by_ip = {}
                    for ip, phase, cat, site, reqs in con.execute(
                            "SELECT i.ip, p.phase, p.cat, coalesce(t.site, ''), sum(g.requests) "
                            "FROM payload p JOIN grp g ON g.payload = p.id "
                            "JOIN srcset_ip si ON si.srcset = g.srcset "
                            "JOIN ip i ON i.id = si.ip LEFT JOIN target t ON t.id = g.target "
                            "WHERE p.phase IN ('exploitation', 'extraction') "
                            "GROUP BY i.ip, p.phase, p.cat, t.site"):
                        e = by_ip.setdefault(ip, {"phases": set(), "cats": set(), "sites": set(), "reqs": 0})
                        e["phases"].add(str(phase or ""))
                        if cat:
                            e["cats"].add(str(cat).upper())
                        if site:
                            e["sites"].add(str(site))
                        e["reqs"] += int(reqs or 0)
                    for ip, e in by_ip.items():
                        stage = "Exploitation" if "exploitation" in e["phases"] else "Extraction"
                        cats = ", ".join(sorted(e["cats"])[:3])
                        msg = f"{stage} ({cats})" if cats else stage
                        if e["reqs"]:
                            msg += f" · {e['reqs']:,} req"
                        if e["sites"]:
                            msg += f" · {len(e['sites'])} site(s)"
                        add_ip(ip, "Network run", msg, sev="high",
                               rank=4 if stage == "Exploitation" else 3, count=e["reqs"])
                finally:
                    con.close()
            except sqlite3.OperationalError as e:
                if "locked" in str(e).lower() or "busy" in str(e).lower():
                    locked = True
                    from voyager import health
                    health.tracker.record_db_lock("attack.db", "suggested_entities busy")
            except sqlite3.Error:
                pass

    # 2b-2d. Workspace snapshot (stored in mapper.db ws_snapshot, with optional workspace.json fallback)
    ws = None
    try:
        from voyager.analyzers.incident import workspace as _ws_mod
        ws = _ws_mod.read(ed, timeout=1.0)
    except sqlite3.OperationalError as e:
        if "locked" in str(e).lower() or "busy" in str(e).lower():
            locked = True
            from voyager import health
            health.tracker.record_db_lock("mapper.db", "workspace read busy")
        ws = None
    except Exception:
        ws = None
    if not isinstance(ws, dict):
        ws = _read(ed / "workspace.json", {}) or {}
    if isinstance(ws, dict):
        # 2b. HTTP payload analysis (exploitation & extraction from HTTP logs / network runs)
        for it in ((ws.get("http_analysis") or {}).get("items") or ()):
            stage = str(it.get("stage") or "").lower()
            if stage not in ("exploitation", "extraction"):
                continue
            cat = str(it.get("category_label") or it.get("category") or "HTTP attack")
            reqs = int(it.get("requests") or 1)
            src_lbl = "Network run" if it.get("origin") == "network_run" else "HTTP logs"
            for ip in (it.get("source_ips") or ()):
                add_ip(ip, src_lbl, f"{stage.capitalize()} ({cat})", sev="high",
                       rank=4 if stage == "exploitation" else 3, count=reqs)

        # 2c. High-severity IDS / Suricata alert source IPs
        for ep in (ws.get("episodes") or ()):
            if not isinstance(ep, dict):
                continue
            rules = set(ep.get("rules") or ())
            is_ids = ep.get("cat") == "ids" or "ids.alert" in rules
            if not is_ids or str(ep.get("sev") or "").lower() != "high":
                continue
            sig_lbl = str(ep.get("title") or ep.get("summary") or "High IDS alert")[:80]
            ips = list(ep.get("addresses") or ())
            for ev in (ep.get("events") or ()):
                if isinstance(ev, dict) and ev.get("src"):
                    ips.append(ev["src"])
            for ip in ips:
                add_ip(ip, "IDS alert", sig_lbl, sev="high", rank=3, count=int(ep.get("count") or 1))

        # 2d. Kerberos & Windows auth attack source IPs (high/medium findings)
        for f in ((ws.get("kerberos_analysis") or {}).get("findings") or ()):
            if not isinstance(f, dict):
                continue
            sev = str(f.get("severity") or "").lower()
            if sev not in ("high", "medium"):
                continue
            title = str(f.get("title") or f.get("rule") or "Kerberos finding")
            cnt = int(f.get("count") or 1)
            for ip in (f.get("src_ips") or ()):
                add_ip(ip, "Kerberos", f"{title} ({cnt:,}×)", sev=sev,
                       rank=3 if sev == "high" else 2, count=cnt)

    if locked and hit:
        return [dict(item) for item in hit[1]]

    ip_rows = []
    for ip, rec in sorted(ip_info.items(), key=lambda kv: (-kv[1]["rank"], -kv[1]["count"], kv[0])):
        meta = " · ".join(rec["reasons"][:2])
        if rec["sources"]:
            meta = f"{meta} [{', '.join(rec['sources'][:2])}]" if meta else ", ".join(rec["sources"][:2])
        ip_rows.append({
            "kind": "attacker_ip",
            "kind_label": "Attacker IP",
            "value": ip,
            "meta": meta or "High-signal attacker IP",
            "severity": rec["sev"],
            "sources": rec["sources"],
        })
    result = out + ip_rows
    if not locked:
        with _DB_CACHE_LOCK:
            if len(_suggested_cache) > 128:
                _suggested_cache.clear()
            _suggested_cache[ck] = (sig, [dict(item) for item in result])
    return result


def discard_suggested(slug, values):
    """Dismiss/blacklist suggested candidate values so they are not suggested again for this investigation."""
    from voyager import cred_seeds
    d = inv_dir(slug)
    ed = d / "entities"
    ed.mkdir(parents=True, exist_ok=True)
    clean = [str(v).strip() for v in (values or ()) if v and str(v).strip()]
    if clean:
        cred_seeds.dismiss(ed, clean)
    with _DB_CACHE_LOCK:
        _suggested_cache.pop(str(d), None)
    return suggested_entities(d)


def impact(slug, action, jid=None, values=None, earliest=None, latest=None):
    """What a destructive action would remove or replace, for the confirmation the server asks for first.
    None when nothing would be lost. 'type' = text the user must type; the token to send back is that text."""
    d = inv_dir(slug)
    inv = _read(d / "investigation.json", {})
    if action == "delete_investigation":
        jobs = [job_status(d, j.name, tail=0) for j in (d / "jobs").glob("*") if j.is_dir()]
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
    if action in ("delete_job", "stop", "reanalyze"):
        st = job_status(d, jid, tail=0)
        title = st.get("title") or jid
        if action == "stop":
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
        case, gone, stay, dirs, kept, _ = _entities_plan(d, None if values is None else set(values))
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
        if values is not None:
            lines.append("The values: " + ", ".join(s["value"] for s in gone))
        has_auto = any(s.get("kind") == "credential" or s.get("expanded") for s in gone)
        return {"title": f"Remove {len(gone)} mapped value(s) and their results?", "type": "delete", "token": "delete",
                "label": "Clear & Blacklist" if has_auto else "Clear", "lines": lines,
                "choice": {
                    "key": "blacklist",
                    "default": bool(has_auto),
                    "options": [
                        {"value": False, "label": "Clear only",
                         "detail": "Remove the mapped results now; the value can still be collected again later.",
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


def update_investigation(slug, **kv):
    from voyager import jobrun
    p = inv_dir(slug) / "investigation.json"
    with jobrun.locked(p):          # two requests editing at once must not drop each other's change
        inv = _read(p, {})
        inv.update({k: v for k, v in kv.items() if k in ("name", "earliest", "latest", "notes", "instance")})
        _write(p, inv)
    return inv


# ------------------------------------------------------------------ jobs
def _new_job(d, kind, title, steps, lock=None, meta=None):
    with rebuild.admission(d):
        rebuild.require_available(d)
        return _allocate_job(d, kind, title, steps, lock, meta)


def _allocate_job(d, kind, title, steps, lock=None, meta=None):
    jid = f"{kind}-{datetime.now():%Y%m%d-%H%M%S}"
    n = 2
    while (d / "jobs" / jid).exists():
        jid = f"{kind}-{datetime.now():%Y%m%d-%H%M%S}-{n}"
        n += 1
    jd = d / "jobs" / jid
    jd.mkdir(parents=True)
    job = {"id": jid, "kind": kind, "title": title, "created": _now(), "status": "queued", "step": 0,
           "steps": steps, "lock": lock, "meta": meta or {}, "version": common.FORMAT_VERSION}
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
        kw = {"cwd": str(ROOT), "stdin": subprocess.DEVNULL, "close_fds": True,
              "env": dict(os.environ, PYTHONUNBUFFERED="1", PYTHONIOENCODING="utf-8")}
        if os.name == "nt":
            # own process group and a hidden console; below normal priority yields CPU to the desktop
            kw["creationflags"] = 0x00000200 | 0x08000000 | 0x00004000
        else:
            kw["start_new_session"] = True
            kw["preexec_fn"] = lambda: os.nice(10)
        launch_id = uuid4().hex
        _modify_job(jd, lambda job: job.update(runner_required=True, launch_id=launch_id,
                                                runner=None, runner_worker=None))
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
        _modify_job(jd, lambda job: job.update(runner=p.pid))
        threading.Thread(target=_watch_runner, args=(jd, launch_id, p, log_start), daemon=True).start()


def start_job(slug, jid):
    from voyager import storage_compact
    d = inv_dir(slug)
    jd = d / "jobs" / jid
    with rebuild.admission(d):
        rebuild.require_available(d, jid)
        st = job_status(d, jid, tail=0)
        if st["kind"] == "rebuild":
            if st["status"] in ("running", "waiting", "queued"):
                raise RuntimeError("rebuild is already running")
            if not (d / rebuild.MARK).exists() and not (jd / "rebuild-result.json").exists():
                raise RuntimeError("No saved rebuild plan. Use Rebuild and confirm removal of local results.")
            return _queue_rebuild(d, jid)
        if st["status"] in ("running", "waiting") or (st["kind"] == "compact" and st["status"] == "queued"):
            raise RuntimeError("job is already running")
        if st["kind"] == "compact":
            reason = _busy_reason(d)
            if reason:
                raise RuntimeError(f"Compact is unavailable while {reason}.")
            if storage_compact.pending_undo_owner(d) == jd:
                if storage_compact.interrupted_undo(d) != jd:
                    raise RuntimeError("Resolve this compaction job's kept undo before resuming.")
                # Stop on the new attempt must not overwrite the original undo owner's history.
                automatic = (st.get("meta") or {}).get("by") == "automatic"
                return _spawn_compact(d, automatic=automatic, recovery_only=True).name
            for name in ("yield.json", "outcome.json"):
                (jd / name).unlink(missing_ok=True)
        return _queue_job(d, jd, jid)


def _queue_job(d, jd, jid):
    def queue(job):
        _refresh_analysis_steps(d, job)
        if job.get("kind") == "compact":
            job["step"] = 0
        job.update(status="queued", error=None, queued_at=_now(), runner_required=True, pid=None)
        for field in ("waiting_for_results", "waiting_for_compaction", "runner", "runner_worker", "launch_id"):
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


def stop_job(slug, jid, d=None):
    """`d`: the jobs' folder when they are not an investigation's (the source profiler's)."""
    inv = Path(d or inv_dir(slug))
    jd = inv / "jobs" / jid

    def stopped(job):
        if job.get("status") in ("running", "waiting", "queued"):
            job.update(status="stopped", pid=None, ended=_now())

    with rebuild.admission(inv):
        job = _read(jd / "job.json", {})
        if job.get("kind") == "compact":
            if job.get("status") in ("queued", "running", "waiting"):
                _request_compact_yield(jd, "stopped by you")
            return jid
        pid = job.get("pid")
        if pid and not _alive(pid, jid):
            pid = None          # the runner is gone; that number may now belong to an unrelated process: leave it
        if not pid and (jd / "job.json").is_file():
            # Atomically revoke the queue entry before a delayed runner can claim it.
            job = _modify_job(jd, stopped)
    if pid:
        try:
            import psutil
            p = psutil.Process(int(pid))
            kids = p.children(recursive=True)
            for k in kids:
                k.terminate()
            p.terminate()
            psutil.wait_procs(kids + [p], timeout=10)
        except Exception as e:  # already gone
            logger.info(f"stop {jid}: {e}")
        with rebuild.admission(inv):
            def stopped_claim(job):
                if job.get("pid") == pid:
                    stopped(job)
            if (jd / "job.json").is_file():
                job = _modify_job(jd, stopped_claim)
    if pid:   # the runner's locks are operating-system locks: its exit released them
        try:
            with open(jd / "log.txt", "a", encoding="utf-8") as fh:
                fh.write(f"[{datetime.now():%H:%M:%S}] Stopped.\n")
        except OSError:
            pass
    # cancel the Splunk searches the stopped export had running (they'd otherwise run on until they expire)
    sids = []
    st = (job.get("steps") or [{}])[min(job.get("step", 0), max(len(job.get("steps") or [1]) - 1, 0))]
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
            subprocess.Popen([sys.executable, "-m", "voyager.splunk_export", "delete", *sids, "--verify-minutes", "2"],
                             **kw)
        logger.info(f"stop {jid}: cancelling {len(sids)} Splunk search(es)")
    return jid


@_case_writer
def delete_job(slug, jid):
    """Remove a job and its log; for a network run also its results and its re-analysis jobs."""
    import shutil
    d = inv_dir(slug)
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
        _report_job(d)                      # K1: the report no longer tells the removed run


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
    import hashlib
    d = inv_dir(slug)
    root = str(d) + os.sep
    if any(k.startswith(root) for k in list(_findings_jobs)) or _summaries_loading(d):
        return None
    h = hashlib.sha1(_BOOT.encode())
    h.update(f"keepalive|{_keepalive(d)}\n".encode())
    _stat_into(h, d / "investigation.json")
    _stat_into(h, d / rebuild.MARK)
    _stat_into(h, d / rebuild.REQUEST)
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
        status = job.get("status")
        if status in ("running", "waiting", "queued"):
            pid = (job.get("runner_worker") or job.get("runner")) if status == "queued" else job.get("pid")
            h.update(f"alive|{jid}|{bool(_alive(pid, jid))}\n".encode())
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
    with _DB_CACHE_LOCK:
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


def workspace_etag(slug):
    """Cheap stat-only ETag for /api/inv/<slug>/workspace so polling an unchanged snapshot returns 304
    without opening mapper.db or re-serializing multi-MB workspace JSON."""
    d = inv_dir(slug)
    ed = d / "entities"
    h = hashlib.sha1(_BOOT.encode())
    _stat_into(h, ed / "mapper.db")
    _stat_wal_into(h, ed / "mapper.db-wal")
    _stat_into(h, d / "investigation.json")
    with _DB_CACHE_LOCK:
        rev = _ws_rev.get(slug, 0)
    h.update(f"running|{jobs_running(slug)}|ka|{_keepalive(d)}|rev|{rev}\n".encode())
    return h.hexdigest()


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


def _progress(job):
    """Windows done / total across the exporter manifests of the current step."""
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


def job_status(d, jid, tail=40):
    jd = Path(d) / "jobs" / jid
    job = _read(jd / "job.json", {}) or {"id": jid, "kind": "?", "title": jid, "status": "missing", "steps": []}
    runner = job.get("runner_worker") or job.get("runner")
    if job.get("status") in ("running", "waiting") and not _alive(job.get("pid"), jid):
        job["status"] = "interrupted"     # the runner died (reboot, killed): Resume continues at this step
    elif job.get("status") == "queued" and runner and not _alive(runner, jid):
        job["status"] = "interrupted"     # its runner ended before it started the job
        job["error"] = job.get("error") or "The runner ended before starting the job; see the job log."
    elif job.get("status") == "queued" and not runner and _age_s(job.get("queued_at")
                                                                  or job.get("created")) > QUEUED_GRACE_S:
        # every job is spawned as it is queued: no runner minutes later (a job queued before Release 6.1, or a
        # spawn that failed) means it never started, and it must not block the next job of its kind
        job["status"] = "interrupted"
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
    out["progress"] = _progress(job) if job.get("status") in ("running", "interrupted", "stopped") else None
    running = job.get("status") == "running"
    # the keep-alive warning is for jobs with a Splunk search still to run (this step or a later one)
    out["needs_session"] = running and any(_searches_splunk(s.get("argv")) for s in steps[out["step"]:])
    st = _read(jd / "stage.json", None) if running else None
    out["stage"] = ({"stage": str(st["stage"])[:200], **{k: st.get(k) if type(st.get(k)) is int else None
                                                         for k in ("done", "total")}}
                    if isinstance(st, dict) and st.get("stage") else None)
    out["elapsed"] = max(0, int(time.time() - job["step_started"])) if running and job.get("step_started") else None
    if out["kind"] == "compact":
        out["outcome"] = _read(jd / "outcome.json", None)
        out["recovered"] = bool(_read(jd / "recovered.json", None))
        if out["status"] in ("queued", "running", "waiting"):
            out["yield_reason"] = (_read(jd / "yield.json", {}) or {}).get("reason")
        elif out["outcome"] and out["outcome"].get("status") == "stopped":
            out["status"] = "stopped"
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
    return _tail(inv_dir(slug) / "jobs" / jid / "log.txt", tail)


def _keepalive(d):
    """Whether a keep-alive tab of the investigation's Splunk posted lately (of any, when it has none)."""
    try:
        u = urlsplit(_instance(d)["base"])
    except ValueError:
        return bridge.keepalive_open()
    return bridge.keepalive_open(f"{u.scheme}://{u.netloc}".lower())


def _keepalive_url(d):
    """Managed keep-alive landing URL for this investigation's Splunk instance (empty if none configured)."""
    try:
        inst = _instance(d)
    except ValueError:
        return voyager_settings.keepalive_url()
    return voyager_settings.keepalive_url(inst.get("name") or inst.get("base"))


def _instance(d):
    """The investigation's Splunk instance (falls back to the default one if it was removed from Settings)."""
    inst = voyager_settings.instance(_read(d / "investigation.json", {}).get("instance") or None)
    if not inst.get("base"):
        raise ValueError("Add a Splunk instance in Settings first")
    return inst


def _common_export_args(d):
    """Where and how searches run: --base/--locale/--app of the investigation's instance."""
    s = voyager_settings.load()
    inst = _instance(d)
    args = ["--base", inst["base"], "--locale", inst["locale"], "--max-jobs", str(s.get("max_jobs") or 2)]
    if inst.get("app"):
        args += ["--app", inst["app"]]
    return args


# ------------------------------------------------------------------ module: network analysis (Payload Analyzer)
@_case_writer
def start_network(slug, base, extract="", fields=None, earliest=None, latest=None, chunk="1d", title="",
                  low_memory=False):
    from voyager.network_feed import build_query
    d = inv_dir(slug)
    inv = _read(d / "investigation.json", {})
    spl = build_query(base, extract, fields)
    earliest, latest = earliest or inv["earliest"], latest or inv.get("latest") or "now"
    jid_dir = d / "network"
    title = title.strip() or base.strip().splitlines()[0][:80]
    # the job id is known only after creation: create, then fill the paths in
    jid = _new_job(d, "network", title, [], meta={"base": base, "extract": extract, "fields": fields or {},
                                                 "earliest": earliest, "latest": latest, "chunk": chunk, "spl": spl,
                                                 "low_memory": bool(low_memory)})
    nd = jid_dir / jid
    nd.mkdir(parents=True, exist_ok=True)
    (nd / "query.spl").write_text(spl, encoding="utf-8")
    pa = ROOT / "payload_analyzer"
    common = _common_export_args(d)     # --base B --locale L, then --max-jobs N [--app A]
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
    _spawn(d / "jobs" / jid)
    return jid


def _requests_path(nd):
    """The run's merged requests: compressed (since 2026-12-01), or plain from an earlier merge."""
    return nd / "requests.jsonl" if (nd / "requests.jsonl").is_file() and not (nd / "requests.jsonl.gz").is_file() \
        else nd / "requests.jsonl.gz"


def _analysis_steps(nd, title="Attack map", low_memory=False):
    pa = ROOT / "payload_analyzer"
    return [
        # two stages streamed through a JSON Lines intermediate (pipeline loads it whole: MemoryError on big logs)
        {"name": "Payload analysis", "argv": [PY, "-m", "voyager.network_feed", "analyse",
                                              str(_requests_path(nd)), "-o", str(nd / "analysis.json")]
                                             + (["--low-memory"] if low_memory else [])},
        # every payload and request group in a SQLite store: what the attack map and SQL queries read
        {"name": "Attack store", "argv": [PY, "-m", "voyager.attack_store", "build", str(nd / "analysis.json")]},
        # the report and the map load their input whole: they get a view that fits in memory (all of a small
        # analysis); the full analysis is compressed to analysis.json.gz and the findings read all of it
        {"name": "Report view", "argv": [PY, "-m", "voyager.network_feed", "view", str(nd / "analysis.json")]},
        {"name": "HTML report", "argv": [PY, "-I", str(pa / "report_builder.py"), str(nd / "analysis.view.json"),
                                         "-o", str(nd / "report.html")]},
        {"name": "Findings and credentials", "argv": [PY, "-m", "voyager.network_feed", "iocs",
                                                             str(nd / "analysis.json"), "-o", str(nd / "findings")]},
        _report_step(nd.parent.parent),
    ]


def get_investigation_meta(slug):
    return _read(inv_dir(slug) / "investigation.json", {})


def job_title(slug, jid):
    return (_read(inv_dir(slug) / "jobs" / jid / "job.json", {}) or {}).get("title") or jid


def map_export_running(slug, jid):
    d = inv_dir(slug)
    for j in (d / "jobs").glob("*"):
        jj = _read(j / "job.json", {}) or {}
        if (jj.get("meta") or {}).get("map_export") == jid and job_status(d, j.name, tail=0)["status"] in ("running", "waiting", "queued"):
            return j.name
    return None


def start_map_export(slug, jid, title):
    """The attack map as a copy that opens without Voyager (attack_map_export.zip in the run's folder)."""
    d = inv_dir(slug)
    nd = d / "network" / jid
    if not (nd / "attack.db").is_file():
        raise ValueError("this run has no attack store yet")
    running = map_export_running(slug, jid)
    if running:
        return running
    jid2 = _new_job(d, "reanalysis", f"Export attack map: {job_title(slug, jid)}",
                    [{"name": "Export attack map", "argv": [PY, "-m", "app.services.attack_map", "export", str(nd),
                                                            "--title", title], "cwd": str(ROOT)}],
                    meta={"map_export": jid, "target": jid})
    _spawn(d / "jobs" / jid2)
    return jid2


def start_store(slug, jid, update=False):
    """Build a run's attack store (runs analysed before the store existed), or update one built by an earlier
    version (update=True: resources, groupings and ring figures added, no rebuild)."""
    d = inv_dir(slug)
    nd = d / "network" / jid
    src = nd / "analysis.json" if (nd / "analysis.json").is_file() else nd / "analysis.json.gz"
    if update and (nd / "attack.db").is_file():
        src = None
    elif not src.is_file():
        raise ValueError("this run has no analysis yet")
    for j in (d / "jobs").glob("*"):
        jj = _read(j / "job.json", {}) or {}
        if (jj.get("meta") or {}).get("store") == jid and job_status(d, j.name, tail=0)["status"] in ("running", "waiting", "queued"):
            return j.name
    title = job_title(slug, jid)
    argv = [PY, "-m", "voyager.attack_store", "update", str(nd / "attack.db")] if src is None \
        else [PY, "-m", "voyager.attack_store", "build", str(src)]
    jid2 = _new_job(d, "reanalysis", f"Attack store: {title}",
                    [{"name": "Attack store" + (" update" if src is None else ""), "argv": argv}],
                    meta={"store": jid, "target": jid})
    _spawn(d / "jobs" / jid2)
    return jid2


def _run_busy(d, jid):
    """True while the run's own job, or a job targeting it (a re-analysis), is queued or running."""
    for j in (d / "jobs").glob("*"):
        st = job_status(d, j.name, tail=0)
        if st["status"] in ("running", "waiting", "queued") and (j.name == jid or (st.get("meta") or {}).get("target") == jid):
            return True
    return False


def reanalyze_network(slug, jid):
    """Run Payload Analyzer again on a finished export (e.g. after updating it); Splunk isn't queried."""
    d = inv_dir(slug)
    nd = d / "network" / jid
    stream = (nd / "stream.db").is_file()
    if not stream and not _requests_path(nd).is_file():
        raise ValueError("this run has no merged export yet: let it finish (or Resume it) first")
    if _run_busy(d, jid):
        raise RuntimeError("this run is already being processed")
    job = _read(d / "jobs" / jid / "job.json", {})
    title = job.get("title", jid)
    steps = ([{"name": "Analysis from the stream", "argv": [PY, "-m", "voyager.network_feed", "refresh", str(nd)]},
              _report_step(d)] if stream else _analysis_steps(nd, f"Attack map · {title}", (job.get("meta") or {}).get("low_memory")))
    new = _new_job(d, "reanalysis", f"Re-analyse: {title}", steps, meta={"target": jid})
    _spawn(d / "jobs" / new)
    return new


def search_network_again(slug, jid):
    """W6: query Splunk again from the run's provenance (search, field names, range, window size) as a new run;
    the run it came from stays as it is."""
    job = _read(inv_dir(slug) / "jobs" / jid / "job.json", {})
    m = job.get("meta") or {}
    if job.get("kind") != "network" or not m.get("base"):
        raise ValueError("this run does not record the search that started it")
    return start_network(slug, m["base"], m.get("extract") or "", m.get("fields") or {}, m.get("earliest"),
                         m.get("latest"), m.get("chunk") or "1d", f"{job.get('title', jid)} (searched again)",
                         bool(m.get("low_memory")))


# ------------------------------------------------------------------ module: entity evolution mapper (pivot graph)
def _report_step(d):
    """K1: the incident report written again, the last step of every job that changes what it tells."""
    title = _read(d / "investigation.json", {}).get("name", "") or d.name
    return {"name": "Incident report", "argv": [PY, "-m", "voyager.analyzers.run", "incident", str(d),
                                                "--title", f"{title}: Incident report"]}


def _cred_step(d):
    """Y1: the passwords the report found in clear searched as mapped values, the report written again,
    until no new one is found. None without a Splunk instance. No value is on its command line: the search reads
    them from the investigation's files."""
    try:
        common = _common_export_args(d)
    except (ValueError, TypeError, KeyError):         # no Splunk instance configured
        return None
    inv = _read(d / "investigation.json", {})
    ed = d / "entities"
    seeds = [PY, "-m", "voyager.pivot_graph", "seeds", str(ed), f"--earliest={inv.get('earliest') or '-30d'}",
             f"--latest={inv.get('latest') or 'now'}", "--max-events", "500000"] + common
    return {"name": "Search what the report found",
            "argv": [PY, "-m", "voyager.cred_seeds", str(ed), "--seeds", json.dumps(seeds),
                     "--report", json.dumps(_report_step(d)["argv"])],
            "progress": [str(ed / "groups" / "*" / "stage1" / "manifest.json"),
                         str(ed / "groups" / "*" / "raw" / "*" / "manifest.json")]}


def _with_creds(d, steps):
    c = _cred_step(d)
    return steps + [c] if c else steps


@_case_writer
def start_entities(slug, values, earliest=None, latest=None, include="", max_events=500000, title="",
                   reset_range=False, include_incomplete=False, extra_meta=None):
    d = inv_dir(slug)
    inv = _read(d / "investigation.json", {})
    values = [v.strip() for v in (values or ()) if v and v.strip()]
    ed = d / "entities"
    ed.mkdir(parents=True, exist_ok=True)
    if not values and reset_range:
        values = [s["value"].strip() for s in _read(ed / "case.json", {"seeds": []}).get("seeds", [])
                  if isinstance(s, dict) and (s.get("value") or "").strip()]
    inc = _incomplete_seeds(ed) if (include_incomplete or not values) else []
    if not values and not inc:
        raise ValueError("no values to map")
    if not values and inc:
        include_incomplete = True
    earliest, latest = earliest or inv["earliest"], latest or inv.get("latest") or "now"
    from voyager import cred_seeds
    if values:
        cred_seeds.undismiss(ed, values)
    common = _common_export_args(d)
    # all the values in one search (and one raw pull per index/sourcetype), each event tagged in Splunk with
    # the values it matches and stored once (with URL-encoding variants via pivot_graph.variants)
    argv = [PY, "-m", "voyager.pivot_graph", "seeds", str(ed), f"--earliest={earliest}", f"--latest={latest}",
            "--max-events", str(int(max_events))] + common
    if include.strip():
        argv += [f"--include={include.strip()}"]
    if reset_range:
        argv.append("--reset-range")   # a value already mapped with another range is searched again
    if include_incomplete:
        argv.append("--incomplete")
    # values come from the logs: after "--" a value such as "--base-search=... | delete" stays a value
    if values:
        argv += ["--", *values]
    if values:
        name = f"Search {values[0][:60]}" if len(values) == 1 else f"Search {len(values)} values together"
    else:
        name = f"Search {len(inc)} incomplete value(s) together"
    steps = [{"name": name, "argv": argv,
              "progress": [str(ed / sub / "*" / "stage1" / "manifest.json") for sub in ("seeds", "groups")]
                          + [str(ed / sub / "*" / "raw" / "*" / "manifest.json") for sub in ("seeds", "groups")]},
             _report_step(d)]
    if not title.strip():
        title = ("Map " + ", ".join(values))[:100] if values else f"Search {len(inc)} incomplete value(s)"
    else:
        title = title.strip()
    meta = {"values": values, "earliest": earliest, "latest": latest}
    if extra_meta:
        meta.update(extra_meta)
    jid = _new_job(d, "entities", title, steps, lock="entities", meta=meta)
    _spawn(d / "jobs" / jid)
    return jid


def sources_data_dir():
    """Where data/sources lives: beside the investigations (tests move INV_ROOT, and the store with it)."""
    return INV_ROOT.parent


def start_structure(slug):
    """Q7: profile the investigation's saved raw logs into anonymised structure reports (local outbox only)."""
    from voyager.sources import saved
    d = inv_dir(slug)
    if not saved.raw_folders(d):
        raise ValueError("this investigation has no saved raw logs (the entity mapper keeps them)")
    jd = d / "jobs"
    if jd.is_dir() and any(job_status(d, p.name, tail=0)["status"] in ("queued", "waiting", "running")
                           for p in jd.glob("structure-*")):
        raise RuntimeError("a log structure analysis is already running in this investigation")
    s = voyager_settings.load()
    words = str(s.get("shape_key_words") or "")
    post = post_args(s)
    steps = [{"name": "Analyse log structure",
              "argv": [PY, "-m", "voyager.sources.structure_job", "--inv", str(d),
                       "--data-dir", str(sources_data_dir()), f"--key-words={words}",
                       f"--families={s.get('source_families') or ''}", *post]}]
    jid = _new_job(d, "structure", "Analyse log structure" + ("" if post else " (nothing is sent)"), steps,
                   lock="structure")
    _spawn(d / "jobs" / jid)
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
    return [job_status(_profiler_dir(), p.name, tail=tail)
            for p in sorted(jd.glob(f"{kind}-*"), key=lambda p: p.name, reverse=True)[:limit]]


def start_poster():
    """Q4: post the outbox's pending reports now (the jobs also post after they run)."""
    post = post_args(voyager_settings.load())
    if not post:
        raise RuntimeError("posting is off, or no repository is set (Settings, Source reporting)")
    if any(j["status"] in ("queued", "waiting", "running") for j in profiler_jobs(kind="poster")):
        raise RuntimeError("pending reports are already being posted")
    d = _profiler_dir()
    d.mkdir(parents=True, exist_ok=True)
    argv = [PY, "-m", "voyager.sources.github", "--data-dir", str(sources_data_dir()), *post]
    jid = _new_job(d, "poster", "Post pending source reports", [{"name": "Post to GitHub", "argv": argv}],
                   lock="poster")
    _spawn(d / "jobs" / jid)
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
            "--inv-root", str(INV_ROOT), "--quota-mb", str(int(s.get("splunk_quota_mb") or 0)),
            "--refresh-days", str(s.get("profile_refresh_days") or PROFILE_REFRESH_DAYS), f"--key-words={s.get('shape_key_words') or ''}",
            f"--families={s.get('source_families') or ''}",
            "--base", inst["base"], "--locale", inst.get("locale") or "en-US", *post_args(s)]
    if inst.get("app"):
        argv += ["--app", inst["app"]]
    d = _profiler_dir()
    d.mkdir(parents=True, exist_ok=True)
    from voyager import families, updater
    from voyager.sources.beacon import version
    jid = _new_job(d, "profiler", "Profile Splunk sources" + ("" if "--post" in argv else " (nothing is sent)"),
                   [{"name": "Profile sources", "argv": argv}], lock="profiler",
                   meta={"parser_versions": families.versions(),       # M2: the parsers this run reads with
                         "app_version": version(),                     # and the code it runs
                         "code_sha": updater.running_version().get("sha") or "",
                         "supports_reload": True})
    _spawn(d / "jobs" / jid)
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
    from voyager.sources import beacon, github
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
            snap = beacon.snapshot(st, d, profiler=jobs[0] if jobs else None, poster=posts[0] if posts else None,
                                   session=active, stale_parsers=parsers_changed(d), inv_root=INV_ROOT)
            snap["threads"], snap["hot"] = beacon.threads(), beacon.hot_frames()   # Release 10.1: what uses the CPU
            res = beacon.send(st, gh, beacon.render(snap), log)
            # If non-stale pending reports have been sitting in the outbox (e.g. after a transient error or lock
            # contention), kick the poster so they do not stay stranded for hours.
            from voyager import families
            cur_v = families.versions()
            kick_poster = any(
                (e.get("size") or 0) > 0 and not st.stale(e["pseudonym"], cur_v)
                for e in st.outbox(["pending"])
            )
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


def digest_tick(log=None):
    """F5, the feedback-autoupgrade loop: the app's hourly check digests each investigation's entity map into the
    source outbox (issue `Investigation inv-...`), again only when its input, stored report or renderer changed.
    An investigation with active entity jobs waits. A new report generation is published even when its visible
    stamp is unchanged. The builder commit is provenance, not a reason to run again. Starts the poster when it
    queued something while posting is on. Returns how many entries it queued or refreshed. Never raises."""
    from voyager import storage_compact
    from voyager.sources import digest
    from voyager.sources.store import open_sources
    log = log or logger.info
    queued = 0
    try:
        if not INV_ROOT.is_dir():
            return 0
        st = open_sources(sources_data_dir())
        try:
            for ed in sorted(INV_ROOT.glob("*/entities")):
                d = ed.parent
                try:
                    with rebuild.result_access(d, "publishing an investigation digest"):
                        if not (ed / "mapper.db").is_file() or _entities_busy(d) or storage_compact.is_compaction_locked(d):
                            continue
                        key = f"digest:{d.name}"
                        try:
                            want = {"mark": _digest_mark(ed), "versions": digest.versions(),
                                    "report": digest.stored_report(ed)}
                            if json.loads(st.get_meta(key) or "null") == want:
                                continue
                            ps = st.pseudonym("investigation", d.name)
                            body = digest.build(ed, st.pseudonym, ps, want["report"])
                            if digest.stored_report(ed) != want["report"]:
                                continue  # the next tick can observe the new generation together
                        except Exception as e:                     # noqa: BLE001 - one investigation never stops the rest
                            log(f"Digest of an investigation not made ({type(e).__name__})")
                            continue
                        if body:
                            h = hashlib.sha256(body.encode("utf-8"))
                            # Generation and file identity participate only in local deduplication.
                            h.update(json.dumps(want["report"], sort_keys=True).encode("utf-8"))
                            if st.queue(ps, "investigation", body, h.hexdigest(), "pending", "", {"versions": want["versions"]},
                                        "investigation") is not None:
                                queued += 1
                        want["mark"] = _digest_mark(ed)            # as the build left it (opening the store may touch it)
                        st.set_meta(key, json.dumps(want))
                except rebuild.ResultsBusy:
                    continue
        finally:
            st.close()
        if queued and post_args(voyager_settings.load()):
            try:
                start_poster()
            except RuntimeError:                           # a poster is running: it or the next run sends it
                pass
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
        stop_job(None, j["id"], d=_profiler_dir())
        stopped = True
    return stopped


def _analyzer_list(ed):
    """The installed analyzers (P3) for the entity mapper: broken ones with their error, each output with its link
    when present. One that collects for another analyzer's report (listed False, J1) has no button; it is in the
    list only when an earlier run left its files, so they stay linked."""
    from voyager import analyzers as an
    out = []
    for name, a in sorted(an.installed().items()):
        automatic = bool(getattr(a, "automatic", False))         # K1: no button, its files linked
        listed = getattr(a, "listed", True) and not automatic
        if not listed and not automatic and not any((ed / f).is_file() for f in a.outputs):
            continue
        out.append({"name": name, "title": a.title or name, "description": getattr(a, "description", "") or "",
                    "listed": listed, "automatic": automatic,
                    "broken": bool(a.broken), "error": a.error if a.broken else "",
                    "outputs": [{"file": f, "label": (getattr(a, "labels", None) or {}).get(f) or f"{a.title or name}: {f}",
                                 "href": (ed / f).is_file() and f"entities/{f}"} for f in a.outputs]})
    return out


def analyzers(slug):
    return _analyzer_list(inv_dir(slug) / "entities")


def start_analyzer(slug, name):
    """Run one installed analyzer over the entity mapper's store (voyager.analyzers.run)."""
    from voyager import analyzers as an
    a = an.installed().get(name)
    if a is None:
        raise ValueError(f"no analyzer named {name!r}")
    if a.broken:
        raise ValueError(f"the analyzer {name!r} cannot run: {a.error}")
    d = inv_dir(slug)
    ed = d / "entities"
    if not (ed / "seeds").is_dir() and not (ed / "groups").is_dir():
        raise ValueError("no entity searches yet")
    title = _read(d / "investigation.json", {}).get("name", "") or slug
    step = {"name": a.title, "argv": [PY, "-m", "voyager.analyzers.run", name, str(d), "--title", f"{title}: {a.title}"]}
    jid = _new_job(d, "entities", a.title, [step], lock="entities")
    _spawn(d / "jobs" / jid)
    return jid


def start_auth(slug):
    """Authentication analysis of the entity mapper's dump (failed / locked / successful logons)."""
    return start_analyzer(slug, "auth")


LEGACY_ENTITY_OUTPUTS = ("graph.html", "graph_entities.xlsx", "auth_report.html", "auth_events.xlsx",
                         "auth_events.jsonl", "graph_entities.csv", "auth_events.csv")   # the last three: older investigations (U1)


def entity_outputs():
    """Every file the entity mapper and the installed analyzers write in the entities folder."""
    from voyager import analyzers as an
    return LEGACY_ENTITY_OUTPUTS + tuple(f for a in an.installed().values() for f in a.outputs
                                         if f not in LEGACY_ENTITY_OUTPUTS and Path(f).name == f and f not in (".", ".."))


def _group_has_data(ed, gid):
    """True when group gid already holds pulled part-*.jsonl files or completed Stage-1 windows on disk."""
    g = Path(ed) / "groups" / gid
    if not g.is_dir():
        return False
    if any(g.rglob("part-*.jsonl")):
        return True
    m = _read(g / "stage1" / "manifest.json", {}) or {}
    return any(w.get("state") == "done" for w in (m.get("windows") or []))


def _entities_plan(d, values=None):
    """What removing mapped values takes away: (values removed, folders removed, folders kept because values that
    stay share them, everything when values is None)."""
    ed = d / "entities"
    case = _read(ed / "case.json", {"seeds": []})
    seeds = case.get("seeds", [])
    if values is not None and any(s.get("kind") == "credential" or "_cred-" in str(s.get("slug") or "") for s in seeds):
        from voyager import cred_seeds                 # Y2: the page sends a credential's tag, not its value
        values = set(values) | {s["value"] for s in seeds
                                if (s.get("kind") == "credential" or "_cred-" in str(s.get("slug") or ""))
                                and cred_seeds.tag(s["value"]) in values}
    gone = [s for s in seeds if values is None or s["value"] in values]
    stay = [s for s in seeds if s not in gone]
    from voyager import pivot_graph as pg
    dirs, kept, detach_groups = [], [], set()
    for s in gone:
        if not s.get("group") and s.get("slug"):
            p = ed / "seeds" / s.get("slug", "-")
            if p not in dirs:
                dirs.append(p)
        for gid in pg.seed_all_groups(s):
            g = ed / "groups" / gid
            peers = [o for o in stay if gid in pg.seed_all_groups(o)]
            if peers and (any(o.get("done") for o in peers) or _group_has_data(ed, gid)):
                if g not in kept:
                    kept.append(g)
            else:
                if peers:
                    detach_groups.add(gid)
                if g not in dirs:
                    dirs.append(g)
    return case, gone, stay, dirs, kept, detach_groups


def _entities_busy(d):
    return [j for j in (d / "jobs").glob("entities-*")
            if j.is_dir()
            and (_read(j / "job.json", {}) or {}).get("status") in ("running", "waiting", "queued")
            and job_status(d, j.name, tail=0)["status"] in ("running", "waiting", "queued")]


@_case_writer
def delete_entities(slug, values=None, include_creds=True, blacklist=None):
    """Remove mapped values with their search results (all of them when values is None). The graph and the auth
    report are removed too (they describe the values that were there); the graph is rebuilt when values remain.
    blacklist=True blacklists every removed value so auto-collection never re-adds it; blacklist=False clears
    without blacklisting (and skips immediate auto-collection on this delete rebuild); blacklist=None keeps the
    default behavior (dismissing auto-collected credential/expanded seeds)."""
    d = inv_dir(slug)
    if _entities_busy(d):
        raise RuntimeError("An entity job is running: stop it first.")
    ed = d / "entities"
    from voyager import cred_seeds
    case, gone, stay, dirs, _, detach_groups = _entities_plan(d, None if values is None else set(values))
    if blacklist is True:
        cred_seeds.dismiss(ed, [s["value"] for s in gone])
    elif blacklist is False:
        cred_seeds.undismiss(ed, [s["value"] for s in gone])
        include_creds = False
    else:
        cred_seeds.dismiss(ed, [s["value"] for s in gone if s.get("kind") == "credential" or s.get("expanded")])
    # (a password or an entity the report expanded to, Z3: not searched again unless cleared without blacklisting)
    if values is None:
        shutil.rmtree(ed, ignore_errors=True)
        return _report_job(d, include_creds=include_creds)
    from voyager import mapper_store, pivot_graph as pg
    for p in dirs:
        shutil.rmtree(p, ignore_errors=True)
        mapper_store.drop(ed, p.relative_to(ed).as_posix())     # what their pulls kept (Stage 4.3)
    for o in stay:
        if o.get("group") in detach_groups:
            o.pop("group", None)
            o.pop("gi", None)
        if o.get("extra_groups"):
            kept_eg = [eg for eg in o["extra_groups"]
                       if not (isinstance(eg, dict) and eg.get("group") in detach_groups)]
            if kept_eg:
                o["extra_groups"] = kept_eg
            else:
                o.pop("extra_groups", None)
    case["seeds"] = stay
    used = {gid for s in stay for gid in pg.seed_all_groups(s)}
    drop_vals = {s["value"] for s in gone}
    cleaned_groups = {}
    for g, v in (case.get("groups") or {}).items():
        if g not in used:
            continue
        gv = dict(v) if isinstance(v, dict) else v
        if isinstance(gv, dict) and isinstance(gv.get("values"), list):
            gv["values"] = [x for x in gv["values"] if x not in drop_vals]
        cleaned_groups[g] = gv
    case["groups"] = cleaned_groups
    _write(ed / "case.json", case)
    for f in entity_outputs():
        (ed / f).unlink(missing_ok=True)
    from voyager.analyzers import incident
    return _report_job(d, meta={"report": incident.REPORT_VERSION}, include_creds=include_creds)


def _report_job(d, meta=None, include_creds=True):
    """K1: the report written again on its own, when nothing else is rebuilt; only when there is something left to
    tell (mapped values or a network run)."""
    if not _has_report_input(d):
        _drop_report(d)                     # nothing left to tell: no report of what is gone
        return None
    steps = [_report_step(d)]
    jid = _new_job(d, "entities", "Incident report", steps, lock="entities", meta=meta)
    _spawn(d / "jobs" / jid)
    return jid


def _has_report_input(d):
    return bool(_read(d / "entities" / "case.json", {}).get("seeds")) or \
        any(p.is_dir() for p in (d / "network").glob("*"))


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


def report_status(slug):
    """Report freshness and bounded-retry recovery status for one investigation."""
    from voyager.analyzers import incident
    d = inv_dir(slug)
    has_input = _has_report_input(d)
    current = _report_is_valid_current(d, incident.REPORT_VERSION) if has_input else False
    active = False
    auto_failed = 0
    last_error = ""
    jobs = d / "jobs"
    if jobs.is_dir():
        for jd in sorted(p for p in jobs.iterdir() if p.is_dir()):
            job = _read(jd / "job.json", {}) or {}
            meta = job.get("meta") or {}
            if meta.get("report") != incident.REPORT_VERSION:
                continue
            st_info = job_status(d, jd.name, tail=0)
            st = st_info.get("status")
            if st in ("queued", "running", "waiting"):
                active = True
            elif st in ("failed", "stopped", "cancelled") or (st == "done" and not current):
                if not meta.get("manual_retry"):
                    auto_failed += 1
                if st_info.get("error"):
                    last_error = str(st_info["error"])
    return {
        "has_input": has_input,
        "current": current,
        "active": active,
        "auto_failed": auto_failed,
        "max_auto_retries": REPORT_AUTO_RETRIES,
        "needs_manual_retry": bool(has_input and not current and not active and auto_failed >= REPORT_AUTO_RETRIES),
        "last_error": last_error,
    }


@_case_writer
def retry_report(slug):
    """Explicit manual recovery action when automatic report regeneration exhausted bounded retries."""
    from voyager.analyzers import incident
    with _slug_refresh_lock(slug):
        d = inv_dir(slug)
        if not _has_report_input(d):
            raise ValueError("This investigation has no mapped data to build a report from.")
        if _entities_busy(d):
            raise RuntimeError("Wait until active entity jobs finish before retrying the report.")
        return _report_job(d, meta={"report": incident.REPORT_VERSION, "manual_retry": True}, include_creds=False)


def refresh_report(slug, include_creds=True):
    """L6: regenerate an investigation's report when missing or written by an older report format, from the results
    already on disk (no remap). Serialized per slug so concurrent page loads and startup background
    refreshers never spawn duplicate Incident report jobs and different investigations never block each other.
    Distinguishes active, failed/stopped, and successful jobs so failed upgrades recover with bounded retries
    (up to REPORT_AUTO_RETRIES) and never spin in an infinite loop. Returns the job id, or None."""
    from voyager import cred_seeds
    from voyager.analyzers import incident
    from voyager import storage_compact
    d = inv_dir(slug)
    with rebuild.admission(d), _slug_refresh_lock(slug):
        if (d / rebuild.MARK).exists():
            return None
        if not _has_report_input(d) or storage_compact.is_compaction_locked(d):
            return None         # compaction first: the report is regenerated once it finishes
        current = _report_is_valid_current(d, incident.REPORT_VERSION)
        # Release 18.9: if an update just ruled one or more auto-added credential seeds unconditionally invalid
        # (e.g. auth-scheme tokens, bare hashes, plain words), stop any active entity search wasting Splunk time on
        # them, cancel its Splunk SIDs, prune/blacklist the invalid seeds, and immediately resume the valid ones.
        invalid_now = cred_seeds.auto_added(d / "entities", prune_stale=False)
        if invalid_now:
            busy = _entities_busy(d)
            for jd in busy:
                logger.info(f"Stopping entity job {jd.name} to remove {len(invalid_now)} invalid auto-added seed(s)")
                stop_job(slug, jd.name)
            return delete_entities(slug, [v for _, v in invalid_now], include_creds=include_creds, blacklist=True)
        # Release 14.2 / 16.0.1 / 17.1: unmap stale auto-added seeds dropped by a current report once idle
        gone = cred_seeds.auto_added(d / "entities", prune_stale=current)
        if gone and not _entities_busy(d):
            return delete_entities(slug, [v for _, v in gone], include_creds=include_creds)
        # Release 18.48: detected clear passwords and high-signal attacker IPs wait in the Suggested Entities
        # confirmation queue instead of triggering automatic Splunk searches.
        # Auto-resume any already-mapped incomplete seeds in ONE combined Splunk search once per set.
        inc = _incomplete_seeds(d / "entities") if (include_creds and _cred_step(d) is not None) else []
        inc_tags = sorted(cred_seeds.tag(v) for v in inc)
        if _entities_busy(d):
            return None
        jobs = d / "jobs"
        inc_tried = False
        for jd in (sorted(p for p in jobs.iterdir() if p.is_dir()) if jobs.is_dir() else ()):
            job = _read(jd / "job.json", {}) or {}
            meta = job.get("meta") or {}
            if inc_tags and meta.get("resume_incomplete") == inc_tags:
                inc_tried = True
            if job.get("lock") == "entities" and job.get("status") in ("queued", "running", "waiting") and \
                    job_status(d, jd.name, tail=0)["status"] in ("queued", "running", "waiting"):
                return None
        if inc_tags and not inc_tried:
            return start_entities(slug, [], include_incomplete=True,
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
            st = job_status(d, jd.name, tail=0)["status"]
            if st in ("queued", "running", "waiting"):
                return None
            if not meta.get("manual_retry"):
                auto_attempts += 1
        if auto_attempts >= REPORT_AUTO_RETRIES:
            return None
        return _report_job(d, meta={"report": incident.REPORT_VERSION}, include_creds=False)


def refresh_stale_reports(wait=True, stop_event=None, log=None):
    """Regenerate every investigation whose report is older than REPORT_VERSION in the background (local disk only,
    no Splunk queries), one at a time so CPU stays light. Called shortly after startup/auto-update so investigations
    open instantaneously when the analyst connects later."""
    if not INV_ROOT.is_dir():
        return []
    started = []
    for p in sorted(INV_ROOT.iterdir()):
        if stop_event is not None and stop_event.is_set():
            break
        if not (p.is_dir() and (p / "investigation.json").is_file()):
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
            while not (stop_event is not None and stop_event.is_set()):
                try:
                    st = job_status(p, jid, tail=0)["status"]
                except Exception:
                    break
                if st not in ("queued", "running", "waiting"):
                    break
                time.sleep(2)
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
                    while not (stop_event is not None and stop_event.is_set()):
                        try:
                            st = job_status(p, jid2, tail=0)["status"]
                        except Exception:
                            break
                        if st not in ("queued", "running", "waiting"):
                            break
                        time.sleep(2)
    return started


def _drop_report(d):
    from voyager import analyzers as an
    inc = an.installed().get("incident")
    for f in (inc.outputs if inc else ()):
        if Path(f).name == f:
            (d / "entities" / f).unlink(missing_ok=True)
    from voyager.analyzers.incident import workspace
    workspace.clear(d / "entities")         # and no workspace of it


_COMPACT_LOCK = threading.Lock()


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
    if INV_ROOT.is_dir():
        for p in INV_ROOT.iterdir():
            if p.is_dir() and (p / "investigation.json").is_file() and _inv_busy(p):
                return False
    return True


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
            st = job_status(d, j.name, tail=0)
            when = str(st.get("ended") or st.get("started") or st.get("created") or "")[:19]
            if st.get("status") in ("failed", "interrupted") and (best is None or when > str(best.get("when") or "")):
                best = {"when": when, "status": st["status"],
                        "by": (st.get("meta") or {}).get("by", "Compact"), "reclaimed_bytes": 0,
                        "reason": st.get("error") or f"its job was {st.get('status')}"}
    return best


def storage_info(slug):
    """Storage, parser freshness, and report-recovery status for one investigation, from cheap facts: nothing here
    proves what a compaction may delete (Compact does that), and an unchanged investigation is not measured again.
    While a job writes the investigation, the last measurement is served."""
    from voyager import storage_compact
    d = inv_dir(slug)
    reason = _busy_reason(d)
    info = storage_compact.inspect_investigation(d, verify=False, allow_stale=bool(reason))
    info["busy"] = bool(reason)
    info["busy_reason"] = reason
    info["interrupted_recovery"] = storage_compact.unproven_job_undo(d / "entities")
    if info["interrupted_recovery"]:
        info["recovery_pending"] = False      # never offer owner disposal of an unproven round
    info["last_compaction"] = _last_compaction(d)
    info["report_status"] = report_status(slug)
    return info


def parser_refresh_preview(slug):
    """Read-only selective refresh preview: lists stale/unknown runs, changed families, and affected
    seeds without retrieving anything from Splunk."""
    from voyager import storage_compact
    d = inv_dir(slug)
    pstatus = storage_compact._parsers_status(d / "entities")
    actionable = [r for r in pstatus.get("runs") or () if r.get("status") in ("stale", "unknown")]
    seeds = sorted({s for r in actionable for s in (r.get("seeds") or ()) if s})
    return {
        "searches": _whole_searches(d / "entities", seeds),
        "parsers_stale": pstatus["parsers_stale"],
        "stale_count": len(pstatus["stale_runs"]),
        "unknown_count": len(pstatus["unknown_runs"]),
        "current_count": len(pstatus["current_runs"]),
        "runs": actionable,
        "recommended_seeds": seeds,
    }


def _whole_searches(ed, values):
    """The searches holding `values`, each once: all its values and its range. What is offered for discarding is
    the whole search, never a value alone."""
    from voyager import pivot_graph as pg
    case = _read(Path(ed) / "case.json", {"seeds": []}) or {"seeds": []}
    case = {**case, "seeds": [s for s in case.get("seeds", []) if isinstance(s, dict) and s.get("value")]}
    out, seen = [], set()
    for v in values:
        sd = next((s for s in case["seeds"] if s["value"] == v), None)
        if sd is None or v in seen:
            continue
        team = pg.search_team(case, sd)
        seen.update(s["value"] for s in team)
        out.append({"values": [s["value"] for s in team], "range": pg.search_bounds(ed, case, sd)})
    return out


def recreate_info(ed, case=None):
    """What the page shows for "discard and search again": for each value, the other values its search holds and
    the range it covers (None when not recorded); a discard or search that did not finish; the values left as
    they were, with why."""
    from voyager import pivot_graph as pg
    case = case if case is not None else (_read(Path(ed) / "case.json", {"seeds": []}) or {"seeds": []})
    seeds = [s for s in case.get("seeds", []) if isinstance(s, dict) and s.get("value")]
    case = {**case, "seeds": seeds}
    mark = case.get("recreate") or None
    return {"searches": {s["value"]: {"with": pg.search_peers(case, s), "range": pg.search_bounds(ed, case, s)}
                         for s in seeds},
            "pending": mark and {"values": mark.get("values", []), "phase": mark.get("phase")},
            "skipped": case.get("recreate_skipped") or {}}


def extend_info(ed, case=None):
    """What the page shows for "extend backwards": read directly from case.json on disk (survives app restart).
    Lists any unfinished backfill slices (group, values, earliest, latest) and any values refused/skipped."""
    from voyager import pivot_graph as pg
    case = case if case is not None else (_read(Path(ed) / "case.json", {"seeds": []}) or {"seeds": []})
    seeds = [s for s in case.get("seeds", []) if isinstance(s, dict) and s.get("value")]
    sub = {**case, "seeds": seeds}
    pending, seen_g = [], set()
    for s in seeds:
        for eg in pg.seed_pending_backfills(s):
            gid = eg["group"]
            if gid in seen_g:
                continue
            seen_g.add(gid)
            team = pg.search_team(sub, s)
            pending.append({
                "group": gid,
                "values": [m["value"] for m in team],
                "earliest": int(eg["earliest"]),
                "latest": int(eg["latest"]),
                "direction": "later" if pg.is_later(eg) else "earlier",
            })
    return {
        "pending": pending or None,
        "skipped": case.get("extend_skipped") or {},
    }


def start_selective_parser_refresh(slug, values):
    """The selected values only: their searches are discarded and run again as they were made."""
    return start_recreate(slug, values)


def start_recreate(slug, values):
    """Discard the selected values' searches and run them again with the definition each was made with (its own
    bounds, filters and limits, never the investigation's defaults); the values searched with them that are not
    selected keep their results. The owner's explicit selection only."""
    from voyager import storage_compact
    vals = list(dict.fromkeys(str(v).strip() for v in (values or ()) if str(v).strip()))
    d = inv_dir(slug)
    ed = d / "entities"
    if not vals and not (_read(ed / "case.json", {}) or {}).get("recreate"):
        raise ValueError("Select at least one value to search again.")
    if _inv_busy(d) or storage_compact.is_compaction_locked(d):
        raise RuntimeError("Wait until the running jobs finish before searching again.")
    pending, reason = storage_compact._recovery_status(ed)
    if pending:
        raise RuntimeError(f"Searching again is blocked: {reason}")
    argv = [PY, "-m", "voyager.pivot_graph", "recreate", str(ed), *_common_export_args(d)] + (["--", *vals] if vals else [])
    steps = [{"name": f"Search {len(vals)} value(s) again",
              "argv": argv,
              "progress": [str(ed / sub / "*" / "stage1" / "manifest.json") for sub in ("seeds", "groups")]
                          + [str(ed / sub / "*" / "raw" / "*" / "manifest.json") for sub in ("seeds", "groups")]},
             _report_step(d)]
    title = f"Discard and search again ({len(vals)} value(s))" if vals else "Finish discarding and searching again"
    jid = _new_job(d, "entities", title, steps, lock="entities",
                   meta={"values": vals, "recreate": True})
    _spawn(d / "jobs" / jid)
    return jid


def extend_entities(slug, earliest=None, values=None, update_meta=False, to_now=False):
    """Extend existing entity searches backwards to an earlier start time (or resume unfinished extensions when
    `earliest` is omitted), pulling ONLY the missing earlier interval while keeping existing results, the original
    end bound, original filters/options, and original search membership. `to_now`: the owner's manual "Extend to
    now": one end time is read here, once, and every search pulls only [its own verified end, that time); refused
    while any extension is unfinished (Finish, without `earliest`, resumes that one with its recorded bounds)."""
    from voyager import pivot_graph as pg, storage_compact
    d = inv_dir(slug)
    ed = d / "entities"
    case = _read(ed / "case.json", {}) or {}
    seeds = [s for s in case.get("seeds", []) if isinstance(s, dict) and s.get("value")]
    if not seeds:
        raise ValueError("No mapped values in this investigation yet.")
    if case.get("recreate"):
        raise RuntimeError("Finish the pending discard-and-search-again run before extending searches backwards.")
    if _inv_busy(d) or storage_compact.is_compaction_locked(d):
        raise RuntimeError("Wait until the running jobs finish before extending searches backwards.")
    pending, reason = storage_compact._recovery_status(ed)
    if pending:
        raise RuntimeError(f"Extending searches is blocked: {reason}")
    vals = list(dict.fromkeys(str(v).strip() for v in (values or ()) if str(v).strip()))
    want_spec = str(earliest).strip() if earliest is not None else ""
    sub = {**case, "seeds": seeds}
    target_seeds = [s for s in seeds if not vals or s["value"] in set(vals)]
    pend_slices = [eg for s in target_seeds for eg in pg.seed_pending_backfills(s)]
    if to_now and want_spec:
        raise ValueError("Extend either to an earlier start or to now, not both at once.")
    if to_now and pend_slices:      # a new action never quietly runs another unfinished one: Finish does that
        if any(not pg.is_later(eg) for eg in pend_slices):
            raise RuntimeError("An earlier backfill of these searches is unfinished; use Finish the earlier "
                               "backfill before extending to now.")
        raise RuntimeError("An extension of these searches to a later end is unfinished; use Finish to complete "
                           "it (with the end it recorded) before extending to now again.")
    want_hi = int(time.time()) if to_now else None
    if not want_spec and not pend_slices and want_hi is None:
        raise ValueError("Provide an earlier start time to extend backwards.")
    want_lo = None
    if want_spec:
        try:
            want_lo = pg._parse_epoch(want_spec)
        except SystemExit as e:
            raise ValueError(str(e)) from e
        # Refuse a new different earlier extension while a backfill is pending for any targeted team
        conflict = next((eg for eg in pend_slices if int(eg["earliest"]) != want_lo), None)
        if conflict is not None:
            raise RuntimeError(
                f"An earlier backfill ({conflict['earliest']} → {conflict['latest']}) is still unfinished; "
                f"finish it before extending further."
            )
    argv = [PY, "-m", "voyager.pivot_graph", "extend", str(ed)]
    if want_spec:
        argv += ["--earliest", want_spec]
    if want_hi is not None:
        argv += ["--latest", str(want_hi)]
    if update_meta and not vals and want_hi is None:
        argv.append("--update-inv-earliest")
    argv += [*_common_export_args(d)]
    if vals:
        argv += ["--", *vals]
    to_iso = (datetime.fromtimestamp(want_hi, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
              if want_hi is not None else "")
    title = (f"Extend {len(vals)} search value(s) backwards to {want_spec}" if vals and want_spec
             else f"Extend searches backwards to {want_spec}" if want_spec
             else f"Extend {len(vals)} search value(s) to {to_iso}" if vals and want_hi is not None
             else f"Extend searches to {to_iso}" if want_hi is not None
             else "Finish extending searches")
    steps = [{"name": title,
              "argv": argv,
              "progress": [str(ed / sub_d / "*" / "stage1" / "manifest.json") for sub_d in ("seeds", "groups")]
                          + [str(ed / sub_d / "*" / "raw" / "*" / "manifest.json") for sub_d in ("seeds", "groups")]},
             _report_step(d)]
    jid = _new_job(d, "entities", title, steps, lock="entities",
                   meta={"values": vals, "extend_earliest": want_spec or None, "extend_latest": want_hi})
    _spawn(d / "jobs" / jid)
    return jid


@_case_writer
def extend_network(slug, jid, earliest=None, to_now=False):
    """Extend a finished streamed network run backwards ONLY over [new_lo, cur_lo), keeping existing done
    windows, stream.db data, and original end bound. When `earliest` is omitted, resumes any pending extension
    recorded in `pull/manifest.json` on disk (survives app restart). `to_now`: the owner's manual "Extend to now",
    ONLY over [cur_hi, the time read here once); refused while an extension is unfinished (Finish resumes it)."""
    from voyager import splunk_export, storage_compact
    d = inv_dir(slug)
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
        if (jj.get("meta") or {}).get("target") == jid and job_status(d, jp.name, tail=0)["status"] in ("running", "waiting", "queued"):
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
    common_args = _common_export_args(d)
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
    jid2 = _new_job(d, "reanalysis", title, steps, lock=f"network:{jid}",
                    meta={"target": jid, "extend_network": True, "earliest": res["earliest"],
                          "latest": res["latest"] if later else None})
    _spawn(d / "jobs" / jid2)
    return jid2


def start_rebuild(slug):
    """Publish the stoppable queue entry before waiting for access to results."""
    from voyager import jobrun
    d = inv_dir(slug).resolve(strict=True)
    with rebuild.admission(d):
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


def start_compact(slug):
    """Start a background job to convert legacy runs and compact mapper.db for one investigation."""
    from voyager import storage_compact
    d = inv_dir(slug)
    with rebuild.admission(d):
        reason = _busy_reason(d)
        if reason:
            raise RuntimeError(f"Compact is unavailable while {reason}.")
        rec_pending, rec_reason = storage_compact._recovery_status(d / "entities")
        if rec_pending and not storage_compact.interrupted_undo(d):
            raise RuntimeError(f"Compaction blocked: {rec_reason}")
        return _spawn_compact(d, automatic=False).name


def _spawn_compact(d, *, automatic, recovery_only=False):
    title = "Automatic storage compaction" if automatic else "Compact storage & convert legacy runs"
    argv = [PY, "-m", "voyager.storage_compact", "compact", str(d)]
    if automatic:
        argv.append("--automatic")
    if recovery_only:
        title = "Recover interrupted storage compaction"
        argv.append("--recover-only")
    jid = _new_job(d, "compact", title, [{"name": "Compact storage", "argv": argv}],
                   meta={"compact": True, "by": "automatic" if automatic else "Compact"})
    jd = d / "jobs" / jid
    _spawn(jd)
    return jd


@_case_writer
def resolve_compact_recovery(slug, action):
    """Owner's way out of a kept recovery copy: "keep" the compacted database (delete the copy) or "restore" the
    copy in place. Refused while jobs or compaction run on the investigation."""
    from voyager import storage_compact
    d = inv_dir(slug)
    if _inv_busy(d) or storage_compact.is_compaction_locked(d):
        raise RuntimeError("Wait until active jobs and compaction finish.")
    return storage_compact.resolve_recovery(d, action)




_COMPACT_PASS = threading.Event()     # set while an automatic compactor pass runs, measuring included


def _request_compact_yield(jd, reason):
    from voyager import jobrun, storage_compact
    path = jd / "yield.json"
    with jobrun.locked(path):
        pending = jobrun.optional(path).get("reason")
        if not pending or (pending == storage_compact.UPDATE_YIELD_REASON and pending != reason):
            _write(path, {"reason": reason})


def compaction_running():
    """Updates wait for active compaction, including a job detached by an app restart."""
    from voyager import jobrun, storage_compact, updater
    running = _COMPACT_PASS.is_set() or _COMPACT_LOCK.locked()
    if INV_ROOT.is_dir():
        for p in INV_ROOT.iterdir():
            if not (p / "investigation.json").is_file():
                continue
            for jd in (p / "jobs").glob("compact-*"):
                job = jobrun.optional(jd / "job.json")
                if job.get("kind") == "compact" and jobrun.active(job, jd.name):
                    running = True
                    if updater.holding.is_set():
                        _request_compact_yield(jd, storage_compact.UPDATE_YIELD_REASON)
            running = running or storage_compact.is_compaction_locked(p)
    return running


def _automatic_unchanged(p):
    """Don't keep launching automatic jobs for an unchanged case with a terminal outcome."""
    from voyager import storage_compact
    last = storage_compact.last_compaction(p) or {}
    return (last.get("by") == "automatic" and last.get("retry") is False
            and bool(last.get("identity")) and last.get("identity") == storage_compact.identity(p))


def compact_idle_tick(stop_event=None, log=None, *, recovery_only=False):
    """Automatically compact bloated or legacy investigations, largest saving first. An investigation is left alone
    while a job works on it; work on other investigations does not hold it back. Stops between investigations when
    a restart is requested or an update waits."""
    if not INV_ROOT.is_dir():
        return []
    from voyager import updater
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
        if (p / rebuild.MARK).exists() or stop_event.is_set() or _busy_reason(p):
            return {"busy": True}
        if recovery_only and not storage_compact.interrupted_undo(p):
            return {"busy": True}
        jd = _spawn_compact(p, automatic=True, recovery_only=recovery_only)
    while True:
        st = job_status(p, jd.name, tail=0)
        if st["status"] not in ("queued", "running", "waiting"):
            return st["outcome"] or {"failed": True, "reason": st.get("error") or f"job {st['status']}"}
        if stop_event.is_set():
            return {"busy": True, "detached": True}
        if updater.holding.is_set() and not st.get("yield_reason"):
            _request_compact_yield(jd, storage_compact.UPDATE_YIELD_REASON)
        if stop_event.wait(5):
            return {"busy": True, "detached": True}


def _compact_pass(stop_event, log, *, recovery_only=False):
    from voyager import storage_compact, updater
    done = []
    candidates = []
    for p in sorted(INV_ROOT.iterdir()):
        if stop_event is not None and stop_event.is_set():
            return done
        if not (p.is_dir() and (p / "investigation.json").is_file()):
            continue
        try:
            with rebuild.result_access(p, "checking storage compaction candidates"):
                if not (p / "investigation.json").is_file():
                    continue
                if storage_compact.interrupted_undo(p):
                    candidates.append((float("inf"), 0, p))
                    continue
                if recovery_only:
                    continue
                info = storage_compact.inspect_investigation(p, verify=False)
        except Exception:
            continue
        if info.get("needs_compaction") and not _automatic_unchanged(p):
            candidates.append((info.get("reclaimable_bytes_est") or 0, info.get("total_bytes") or 0, p))
    candidates.sort(key=lambda x: (-x[0], -x[1], x[2].name))
    if not candidates or not _COMPACT_LOCK.acquire(blocking=False):
        return done
    attempted = False                   # a compaction that ran (one a job of its case refused does not count)
    try:
        for _rec, _tot, p in candidates:
            if (stop_event is not None and stop_event.is_set()) or (attempted and updater.holding.is_set()):
                break                   # an update waiting yields the pass only after one real attempt
            if _inv_busy(p):
                continue
            try:
                res = (_compact_job(p, stop_event, log, recovery_only=True) if recovery_only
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
