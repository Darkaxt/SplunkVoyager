"""Auto top-up, the app's side (round 4): one computed state per typed module, and the queueing of an attempt.

Nothing here decides what a top-up reads or admits it: the store says what is left (voyager.topup), and the runner
admits its attempt at dispatch (voyager.topup_replay). The page reads topup_state(), which writes nothing. A case
gets at most one queued or live top-up job. An attempt that was refused, failed, was stopped by the owner, or died
three times without the store moving latches its module until the owner's Resume (resume_topup) is admitted."""
from pathlib import Path

from voyager import rebuild
from .core import _read
from . import core as _core, jobs as _jobs

DEATHS = 3                  # attempts that died without a durable store change before the module latches (D2)


def _typed():
    """{module name: (version, scope)}: the latest typed version of each module in the report's scope."""
    from voyager import report_scope
    from voyager.analyzers import incident
    out = {}
    for v, s in incident.REPORT_SCOPE.items():
        if isinstance(v, int) and report_scope.valid(s) and s.get("analyzer") and v > out.get(s["analyzer"], (0,))[0]:
            out[s["analyzer"]] = (v, s)
    return out


def _attempts(d):
    """[(job folder, job, record)] of the case's top-up jobs, oldest first."""
    from voyager import topup
    jobs = Path(d) / "jobs"
    out = []
    for jd in (sorted(p for p in jobs.iterdir() if p.is_dir()) if jobs.is_dir() else ()):
        job = _read(jd / "job.json", {}) or {}
        if (job.get("meta") or {}).get("topup"):
            out.append((jd, job, topup.Record(jd / topup.RECORD).data))
    return out


def _live(jd, job, rec):
    """Whether a launch of the attempt may still run: its record has no outcome, and its job or runner is alive."""
    from voyager import topup
    return rec.get("outcome") is None and (_jobs._launch_live(job, jd.name) or topup.alive(jd))


def _selection(name):
    from voyager import topup
    return int(getattr(topup.module(name), "selection_version", 1))


def _latch(d, name, rev):
    """Why the module's top-up is paused for the owner, or None (ADD-2): the attempts of its current selection,
    in order. Refused, failed and the owner's Stop latch; a finished attempt clears; an attempt that died without
    an outcome counts when the store has not moved since it started, and DEATHS of them latch. The owner's Resume
    clears the latch once its attempt was admitted."""
    from voyager import topup
    why, deaths, sel = None, 0, _selection(name)
    for jd, job, rec in _attempts(d):
        if (rec.get("sel") or {}).get(name) != sel or _live(jd, job, rec):
            continue
        if rec.get("supersedes") and rec.get("admitted"):
            why, deaths = None, 0
        out = rec.get("outcome")
        if topup.stopped(jd) and out not in ("ok", "partial"):
            why = "stopped by the owner"
        elif out in ("refused", "failed"):
            why = rec.get("reason") or out
        elif out in ("ok", "partial", "archived"):
            why, deaths = None, 0
        elif out is None and job.get("error") and not rec.get("admitted"):
            why = str(job["error"])
        elif out is None and rec.get("rev0", rev) == rev:
            deaths += 1
    if why is None and deaths >= DEATHS:
        why = f"it stopped {deaths} times without finishing"
    return why


def topup_state(d):
    """[{state, version, module, analyzer, reason, left, reasons, job, progress}] per typed module a top-up
    concerns (D6): "waiting" or "fetching" (its live attempt), "paused" (latched), "eligible" (the next trigger
    queues it), "ineligible" (why it cannot), "unknown" (why it cannot be known), "gaps" (nothing left to fetch, but
    the store holds pulls it could not update or records it could not read). Reads only; writes nothing."""
    from voyager import archive, topup
    from . import entities as _entities
    d = Path(d)
    ed = d / "entities"
    if not _entities._has_report_input(d):
        return []
    out, attempts = [], _attempts(d)
    for name, (v, scope) in sorted(_typed().items()):
        w = topup.wanted(d, name)
        if w is False:
            continue
        st = {"state": None, "version": v, "module": scope.get("module") or name, "analyzer": name, "reason": None,
              "left": None, "reasons": None, "job": None, "progress": None}
        live = [(jd, job, rec) for jd, job, rec in attempts
                if name in ((job.get("meta") or {}).get("analyzers") or ()) and _live(jd, job, rec)]
        if live:
            jd, job, rec = live[-1]
            done, total = topup.Record(jd / topup.RECORD).progress()
            st.update(state="waiting" if job.get("status") == "queued" or rec.get("waiting") else "fetching",
                      reason=rec.get("waiting"), job=jd.name,
                      progress={"done": done, "total": total} if total else None)
            out.append(st)
            continue
        todo = topup.plan(ed, [name]) if w else {}
        left = topup.left(ed, [name]) if w else None
        if left is None:
            st.update(state="unknown", reason="whether its records need it cannot be known here")
        elif todo:
            why = _latch(d, name, topup.revision(ed))
            if why:
                st.update(state="paused", reason=why)
            elif archive.frozen(d) is not None:
                st.update(state="ineligible", reason="the investigation is archived")
            else:
                argv = topup.transport(d)
                why = topup.check_instance(d, argv) if argv else "its Splunk instance is no longer in Settings"
                st.update(state="ineligible" if why else "eligible", reason=why)
        elif any(left.values()):
            st.update(state="gaps", left=left, reasons=topup.reasons(ed, [name]))
        else:
            continue
        out.append(st)
    return out


def _start(d, names, version, module, supersedes=None):
    """A new top-up job: one step, no case lock taken by the app (its runner takes it), its record, spawned."""
    from voyager import rebuild as _rb, topup
    argv = topup.transport(d) or []
    ed = d / "entities"
    title = f"Update for {module}"
    steps = [{"name": title, "argv": [_core.PY, "-m", "voyager.pivot_graph", "topup", str(ed),
                                      "--analyzers", ",".join(names), *argv], "progress": []}]
    meta = {"topup": version, "analyzers": list(names), **({"resume_of": supersedes} if supersedes else {})}
    jid = _jobs._new_job(d, "entities", title, steps, lock=None, meta=meta)
    jd = d / "jobs" / jid
    rec = topup.Record(jd / topup.RECORD)
    rec.save(job=jid, names=list(names), sel={n: _selection(n) for n in names}, supersedes=supersedes,
             transport={k[2:]: _rb._arg(argv, k) for k in ("--base", "--locale", "--app") if _rb._arg(argv, k)})
    _jobs._modify_job(jd, lambda job: job["steps"][0]["argv"].extend(["--job", jid]))
    try:
        _jobs._spawn(jd)
    except (OSError, RuntimeError, ValueError) as e:
        rec.save(outcome="failed", reason=f"it could not be started ({e})")
    return jid


def queue_topup(d):
    """The trigger's one action: a new attempt for the eligible modules, when the case is available and has no
    queued or live top-up job. Returns its job id, or None."""
    d = Path(d)
    with rebuild.admission(d):
        try:
            rebuild.require_available(d)
        except (RuntimeError, ValueError, OSError):
            return None
        if any(_live(jd, job, rec) for jd, job, rec in _attempts(d)):
            return None
        due = [s for s in topup_state(d) if s["state"] == "eligible"]
        if not due:
            return None
        top = max(due, key=lambda s: s["version"])
        return _start(d, sorted(s["analyzer"] for s in due), top["version"], top["module"])


def resume_topup(d, jid):
    """The owner's Resume of a top-up job: a new attempt superseding it (its latch clears once admitted)."""
    d = Path(d)
    job = _read(d / "jobs" / jid / "job.json", {}) or {}
    meta = job.get("meta") or {}
    names = list(meta.get("analyzers") or ())
    if not names:
        raise RuntimeError("This update names no module to read again.")
    module = (_typed().get(names[0]) or (0, {}))[1].get("module") or names[0]
    return _start(d, names, meta["topup"], module, supersedes=jid)


def cleanup(d):
    """The replay folders that dead attempts left (their own records list them), removed."""
    from voyager import topup_replay
    for jd, job, rec in _attempts(d):
        if any(p.get("dir") for p in (rec.get("pulls") or {}).values()) and not _live(jd, job, rec):
            topup_replay.cleanup(jd)
