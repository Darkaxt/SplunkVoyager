"""Auto top-up, the app's side (round 4): one computed state per typed module, and the queueing of an attempt.

Nothing here decides what a top-up reads or admits it: the store says what is left (voyager.topup), and the runner
admits its attempt at dispatch (voyager.topup_replay). The page reads topup_state(), which writes nothing except persisting a file-stat-keyed compatibility cache on a miss (never on archived cases). One
successor may wait for a finished fetch to yield its unpublished report. Only one attempt may read or publish
at a time. An attempt that was refused, failed, was stopped by the owner, or died
three times without the store moving latches its module until Resume is admitted, except for one recovery of the old progress rename bug."""
import sqlite3
import time
from pathlib import Path

from voyager import rebuild
from . import hold, core as _core, jobs as _jobs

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
    """Case-owned attempts in queue order, including ones whose log was deleted."""
    from voyager import topup
    records = [(p.parent, topup.Record(p).data) for p in (Path(d) / "entities" / "topup").glob("*/topup.json")]
    return sorted(records, key=lambda pair: pair[1].get("queued", 0))


def _live(home, rec):
    from voyager import topup
    return topup.alive(home) or (topup.claimable(rec) and not topup.stopped(home) and not (home / "cancel").exists())


def _selection(name):
    from voyager import topup
    return int(getattr(topup.module(name), "selection_version", 1))


def _latch(attempts, name, rev, reporting=None):
    """Only a fresh admission explicitly superseding the controlling attempt clears a pause."""
    from voyager import topup
    why, owner, deaths, sel = None, None, 0, _selection(name)
    for home, rec in attempts:
        if (rec.get("sel") or {}).get(name) != sel or (home.name != reporting and _live(home, rec)):
            continue
        if owner and rec.get("supersedes") == owner and rec.get("admitted"):
            why, owner, deaths = None, None, 0
        out = rec.get("outcome")
        if topup.stopped(home) or out == "stopped":
            why, owner = "stopped by the owner", home.name
        elif out == "refused" or (out == "failed" and not (
                rec.get("admitted") and rec.get("rev0") is not None and rev is not None and rec.get("rev0") != rev)):
            why, owner = rec.get("reason") or out, home.name
        elif any((p.get('recovery') or {}).get(name) for p in (rec.get('pulls') or {}).values()):
            # An interrupted retry must not replay the same skip, even if other pulls made progress.
            pending = topup.recovery(home.parent.parent, name)
            if any(run in pending and (p.get('recovery') or {}).get(name) == pending[run]
                   for run, p in rec['pulls'].items()):
                why, owner = 'the recovery was interrupted', home.name
            elif out in ('ok', 'partial', 'failed'):
                deaths = 0
        elif out in ('ok', 'partial', 'failed'):
            deaths = 0
        elif out is None and not (home / "cancel").exists() and rec.get("rev0", rev) == rev:
            deaths += 1
            if not owner and deaths >= DEATHS:
                why, owner = f"it stopped {deaths} times without finishing", home.name
    return why, owner


def topup_state(d, *, reporting=None):
    """[{state, version, module, analyzer, reason, left, reasons, job, progress}] per typed module a top-up
    concerns (D6): "waiting" or "fetching" (its live attempt), "paused" (latched), "eligible" (the next trigger
    queues it), "ineligible" (why it cannot), "unknown" (why it cannot be known), "gaps" (nothing left to fetch, but
    the store holds pulls it could not update or records it could not read). Reads only, except persisting
    entities/compat_mark.json on a compatibility cache miss (never on archived cases)."""
    from voyager import archive, topup
    from . import entities as _entities
    d = Path(d)
    ed = d / "entities"
    if not _entities._has_report_input(d):
        return []
    out, attempts = [], _attempts(d)
    for name, (v, scope) in sorted(_typed().items()):
        # A fully measured module with no gaps has no status to show. Check the small
        # window/gap ledgers before reading kind/sample rows to establish applicability (#216).
        unread = {}
        left = topup.left(ed, [name], unread_by_view=unread)
        if left is not None and not any(left.values()) and not any(
                name in rec.get('names', ()) and _live(home, rec) for home, rec in attempts):
            continue
        if unread.get('invalid_encoding') and not unread.get('oversized') and not left['windows']:
            # A transport error says nothing about event type and authorizes no search.
            applies, w = True, False
        else:
            applies, w = topup.applicability(d, name)
        if applies is False:
            continue
        st = {"state": None, "version": v, "module": scope.get("module") or name, "analyzer": name, "reason": None,
              "left": None, "reasons": None, "job": None, "progress": None}
        live = [(jd, rec) for jd, rec in attempts if jd.name != reporting and name in rec.get("names", ()) and _live(jd, rec)]
        if live:
            jd, rec = live[-1]
            done, total = topup.Record(jd / topup.RECORD).progress()
            st.update(state="waiting" if not rec.get("started") or rec.get("waiting") else "fetching",
                      reason=rec.get("waiting"), job=jd.name,
                      progress={"done": done, "total": total} if total else None)
            out.append(st)
            continue
        todo = topup.plan(ed, [name]) if w else {}
        if w is None:
            left = None
        elif left is None:
            left = topup.left(ed, [name], unread_by_view=unread)
        if left is None:
            st.update(state="unknown", reason="whether its records need it cannot be known here")
        elif todo:
            why, owner = _latch(attempts, name, topup.revision(ed), reporting)
            if why:
                st.update(state="paused", reason=why, job=owner)
            elif archive.frozen(d) is not None:
                st.update(state="ineligible", reason="the investigation is archived")
            else:
                argv = topup.transport(d)
                why = topup.preview(d, argv, todo) if argv else "its Splunk instance is no longer in Settings"
                st.update(state="ineligible" if why else "eligible", reason=why)
        elif any(left.values()):
            from voyager.topup_legacy import WORDS
            from voyager.analyzers.base import UNREAD
            st.update(state="gaps", left=left, reasons=topup.reasons(ed, [name]),
                      unread={UNREAD[k]: n for k, n in unread.items() if n})
            if unread.get('oversized') and not left['not_updated'] and not left['failed']:
                reason = UNREAD['oversized']
                st['unread'][reason + '; their replayable pull cannot be identified, so they cannot be recovered'] = (
                    st['unread'].pop(reason))
            from voyager import survivor_pulls as sp, topup_legacy
            removed = st['reasons'].pop(topup_legacy.REMOVED, 0) if name == 'actions' else 0
            if removed:
                left['not_updated'] -= removed
                why, owner = _latch(attempts, sp.NAME, topup.revision(ed))
                summary = sp.summary(ed)
                if why:
                    out.append(dict(analyzer=sp.NAME, module=sp.TITLE, state='paused', reason=why, job=owner))
                elif summary.get('uncovered') or summary.get('unknown'):
                    out.append(dict(analyzer=sp.NAME, module=sp.TITLE, state='unknown',
                                    reason='remaining search windows lack verified coverage'))
                if not any(left.values()):
                    continue
            if WORDS.keys() & st['reasons'].keys():
                st['research'] = True
        else:
            continue
        out.append(st)
    from voyager import origin_process as op
    if not any(op.NAME in rec.get('names', ()) for _, rec in attempts):
        return out
    live = [(home, rec) for home, rec in attempts if op.NAME in rec.get('names', ()) and _live(home, rec)]
    why, owner = _latch(attempts, op.NAME, topup.revision(ed))
    if live or why:
        home, rec = live[-1] if live else (None, {})
        progress = topup.Record(home / topup.RECORD).progress() if home else (0, 0)
        out.append(dict(state=('fetching' if rec.get('started') and not rec.get('waiting') else 'waiting')
                        if home else 'paused', version=105, module=op.TITLE, analyzer=op.NAME,
                        reason=rec.get('waiting') if home else why, left=None, reasons=None,
                        job=home.name if home else owner,
                        progress=dict(done=progress[0], total=progress[1]) if progress[1] else None))
    return out


def _progress_failure(attempts, owner):
    """Only the old writer's exact rename, once. A queued successor spends the retry even if it dies."""
    from voyager import topup
    if any(r.get('supersedes') == owner for _, r in attempts):
        return False
    for home, rec in attempts:
        if home.name != owner:
            continue
        if (rec.get('job') != owner or rec.get('names') != ['origins'] or rec.get('supersedes')
                or rec.get('outcome') != 'failed' or topup.stopped(home) or (home / 'cancel').exists()):
            return False
        path = str(home / topup.RECORD)
        reason = rec.get('reason')
        return (isinstance(reason, str) and reason.startswith(('PermissionError: [WinError 5] ',
                                                              'PermissionError: [WinError 32] '))
                and reason.endswith(f": {path + '.tmp'!r} -> {path!r}"))
    return False


def queue_origins(d, argv):
    """Called under case admission after normal evidence recovery and account expansion."""
    import sqlite3
    from voyager import origin_process as op, topup
    ed = d / 'entities'
    attempts = _attempts(d)
    if not argv or any(_live(*a) for a in attempts):
        return None
    rev = topup.revision(ed)
    why, owner = _latch(attempts, op.NAME, rev)
    if _latch(attempts, 'actions', rev)[0] or (why and not _progress_failure(attempts, owner)):
        return None
    try:
        todo = op.plan(ed)
        if todo and not any(topup.check_instance(d, argv, app) for app in {i[2] for i, _ in todo.values()}):
            return _start(d, [op.NAME], 105, op.TITLE, supersedes=owner, origin_plan=todo)
    except (OSError, ValueError, TypeError, KeyError, sqlite3.Error) as exc:
        from app.config import logger
        logger.warning('Cannot plan process history: %s', type(exc).__name__)
    return None


def _start(d, names, version, module, supersedes=None, reporting=None, origin_plan=None, survivor_scope=None):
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
    rec = topup.Record(topup.home(d, jid) / topup.RECORD)
    if survivor_scope:
        rec.data['survivor_scope'] = survivor_scope
    if origin_plan:
        from voyager import origin_process as op
        rec.data['origin_scope'] = op.signature(origin_plan)
        rec.data['routes'] = {run: [identity[3], len(wins), wins[0][0], wins[-1][1]]
                              for run, (identity, wins) in origin_plan.items()}
    rec.save(job=jid, queued=time.time(), version=version, module=module, follows=reporting,
             names=list(names), sel={n: _selection(n) for n in names}, supersedes=supersedes,
             transport={k[2:]: _rb._arg(argv, k) for k in ("--base", "--locale", "--app") if _rb._arg(argv, k)})
    _jobs._modify_job(jd, lambda job: job["steps"][0]["argv"].extend(["--job", jid]))
    try:
        _jobs._spawn(jd)
    except (OSError, RuntimeError, ValueError) as e:
        rec.save(outcome="failed", reason=f"it could not be started ({e})")
        _jobs._modify_job(jd, lambda job: job.update(status="failed", error=rec.data["reason"]))
    return jid


def _survivors(d, reporting=None, resume=None):
    from voyager import archive, origin_process, survivor_pulls as sp, topup
    from voyager.topup_legacy import REMOVED
    ed = d / 'entities'
    try:
        if (not (ed / 'topup').is_dir() or archive.frozen(d) is not None
                or REMOVED not in topup.reasons(ed, ['actions'])
                or not topup.module('actions')):
            return None
        attempts, rev = _attempts(d), topup.revision(ed)
        if _latch(attempts, 'actions', rev, reporting)[0] or _latch(attempts, sp.NAME, rev, reporting)[1] != resume:
            return None
        todo, counts = sp.plan(ed)
        sp.snapshot(ed, counts)
        argv = topup.transport(d)
        if (todo and argv and topup.applicability(d, 'actions')[0] is True
                and not any(topup.check_instance(d, argv, app) for app in {v[0][2] for v in todo.values()})):
            return _start(d, [sp.NAME], _typed()['actions'][0], sp.TITLE, supersedes=resume, reporting=reporting,
                          survivor_scope=origin_process.signature(todo))
    except (OSError, ValueError, TypeError, KeyError, sqlite3.Error) as exc:
        from app.config import logger
        logger.warning('Cannot plan remaining searches: %s', type(exc).__name__)
    return None


def queue_topup(d, *, reporting=None):
    """One eligible attempt; only an opted-in reporting predecessor may still be live."""
    d = Path(d)
    with rebuild.admission(d):
        if hold.held(d) is not None:        # paused by the owner's Stop
            return None
        try:
            rebuild.require_available(d)
        except (RuntimeError, ValueError, OSError):
            return None
        from voyager import topup
        live = [(home, rec) for home, rec in _attempts(d) if _live(home, rec)]
        if reporting:
            if len(live) != 1:
                return None
            home, rec = live[0]
            if (home.name != reporting or rec.get('job') != reporting or not rec.get('admitted')
                    or rec.get('phase') != 'local report' or not rec.get('can_yield')
                    or rec.get('outcome') not in ('ok', 'partial') or topup.stopped(home)
                    or (home / 'cancel').exists() or not topup.alive(home)):
                return None
        elif live:
            return None
        due = [s for s in topup_state(d, reporting=reporting) if s["state"] == "eligible"]
        if hold.held(d) is not None:        # paused while the store was read
            return None
        if not due:
            return _survivors(d, reporting=reporting)
        top = max(due, key=lambda s: s["version"])
        return _start(d, sorted(s["analyzer"] for s in due), top["version"], top["module"], reporting=reporting)


def resume_topup(d, jid):
    """The owner's Resume of a top-up job: a new attempt superseding it (its latch clears once admitted)."""
    d = Path(d)
    from voyager import topup
    with rebuild.admission(d):
        rebuild.require_available(d)
        attempts = _attempts(d)
        if any(_live(*a) for a in attempts):
            raise RuntimeError("An update is already queued or running.")
        rec = dict(attempts).get(topup.home(d, jid), {})
        rev = topup.revision(d / "entities")
        names = [n for n in rec.get("names", ()) if _latch(attempts, n, rev)[1] == jid]
        if not names:
            raise RuntimeError("This update is no longer paused. Refresh the investigation.")
        if names == ['survivors']:
            queued = _survivors(d, resume=jid)
            if not queued:
                raise RuntimeError('No eligible search remains for these values.')
            return queued
        if names == ['origins']:
            from voyager import origin_process as op
            todo = op.plan(d / 'entities')
            if not todo:
                raise RuntimeError('No outstanding process history for these accounts.')
            return _start(d, names, rec["version"], rec["module"], supersedes=jid, origin_plan=todo)
        return _start(d, names, rec["version"], rec["module"], supersedes=jid)


def cleanup(d):
    """The replay folders that dead attempts left (their own records list them), removed."""
    from voyager import archive, topup_replay
    if archive.frozen(d) is not None:
        return
    for jd, rec in _attempts(d):
        if any(p.get("dir") for p in (rec.get("pulls") or {}).values()) and not _live(jd, rec):
            topup_replay.cleanup(jd)
