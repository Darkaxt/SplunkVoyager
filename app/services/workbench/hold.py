"""The owner's Stop pauses an investigation's automatic work.

The app starts work by itself (a newer report, evidence a module still needs, a password found in the logs) whenever
a page of the investigation loads, and in the background. After the owner stops a job, or removes values while one
runs, none of it starts again until they resume it or start something themselves. The pause is a file in the
investigation, so a restart or an update of the app keeps it."""
from pathlib import Path

from voyager import rebuild

from . import core as _core
from .core import _now, _read, _write

MARK = "automatic-paused.json"
PAUSING = ("entities", "network", "reanalysis")     # compaction keeps its own Stop; a rebuild blocks the rest itself


def held(d):
    """The pause's record ({} when its file cannot be read: still paused), or None."""
    p = Path(d) / MARK
    if not p.is_file():
        return None
    rec = _read(p, {})
    return rec if isinstance(rec, dict) else {}


def put(d):
    """Pause. The record first, so a check that holds the case's admission stops at its next step; then the admission:
    work being queued right now is queued before this returns, so the caller sees it among the jobs, and nothing is
    queued by itself after. A check that takes longer raises jobrun.LockBusy: the pause stays, and asking again goes on."""
    if held(d) is None:
        _write(Path(d) / MARK, {"since": _now()})
    with rebuild.admission(d):
        if held(d) is None:                     # a resume was ending the last pause meanwhile
            _write(Path(d) / MARK, {"since": _now()})


def report_later(d):
    """What the report tells changed during the pause: it is written again on resume."""
    _write(Path(d) / MARK, {**(held(d) or {"since": _now()}), "report": True})


def stop_job(slug, jid):
    """The owner's Stop of one job: the pause first, so nothing takes its place while it ends."""
    from . import jobs
    d = _core.inv_dir(slug)
    st = jobs.job_status(d, jid, tail=0)
    if st.get("kind") in PAUSING and st.get("status") in ("queued", "running", "waiting"):
        put(d)
    return jobs.stop_job(slug, jid, owner=True)


def delete_values(slug, values, blacklist=None):
    """Remove mapped values, stopping the entity jobs that would be in the way. The automatic work pauses, so none of
    them is added again while the owner is still removing, and the report is written once, on resume. A process that
    has not ended yet raises (nothing is removed), and the pause stays, so asking again works. FileNotFoundError when
    none of them is mapped: nothing was removed, and nothing changes."""
    from . import entities, jobs
    d = _core.inv_dir(slug)
    rebuild.require_available(d)
    if values is not None and not entities._entities_plan(d, set(values))[1]:
        raise FileNotFoundError("This value is not mapped any more. Reload the page to see what is.")
    put(d)
    for jd in jobs._entities_busy(d):
        jobs.stop_job(slug, jd.name)
    return entities.delete_entities(slug, values, blacklist=blacklist)


def resume(slug):
    """End the pause. The report is written again when values were removed meanwhile (unless a job of the owner's
    is already going to write it). Returns the job id, or None."""
    from . import entities, jobs
    d = _core.inv_dir(slug)
    with rebuild.admission(d):
        rec = held(d)
        if rec is None:
            return None
        (d / MARK).unlink(missing_ok=True)
        if rec.get("report") and not jobs._entities_busy(d) and not (d / rebuild.MARK).exists():
            return entities._report_job(d, include_creds=False)
    return None
