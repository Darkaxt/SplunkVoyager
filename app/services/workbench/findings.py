"""A network run's findings for the page: overview, pages of whole lists, legacy conversion."""
from collections import OrderedDict

from voyager import rebuild
from .core import check_job_id
from . import core as _core, jobs as _jobs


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
    nd = _core.inv_dir(slug) / "network" / jid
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
    inv = _core.inv_dir(slug)
    rebuild.require_available(inv)
    nd = inv / "network" / jid
    key = ("convert", str(nd))
    loc = findings_store.location(nd)
    if (loc is None or loc[0] != "legacy") and str(nd) not in _convert_jobs:
        raise ValueError("this run's findings are already in the new layout")
    if str(nd) not in _convert_jobs and _jobs._run_busy(_core.inv_dir(slug), jid):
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
