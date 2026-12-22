"""The top-up's runner (round 4): one attempt reads the case's group pulls again for the named typed modules.

The attempt is admitted once, at dispatch, under its locks and after every wait (run): the case available, its
Splunk instance the one its searches went to (topup.check_instance), each module positively wanted. Before each
pull's export the pull's own app is checked too (pull). Each attempt exports into a fresh folder of its own
(<pull>/.topup/<attempt>) that it alone ever reads; the searches it leaves running are kept in its record before
the folder goes, so the owner's Stop can still cancel them (topup.Record.drop). Nothing of another attempt is
adopted or swept. A unit that committed reaches the report through the store's top-up revision: the runner writes
the report itself when the revision moved, and a later refresh does when it died first (ADD-1)."""
import gc
import json
import os
import sys
import time
import uuid
from contextlib import contextmanager, nullcontext
from pathlib import Path

from voyager import archive, memguard, topup, topup_legacy as legacy


# ---------------------------------------------------------------------------------------------- the replay
class ReplayFiles:
    """The export's sink for a replay: each window of the pull written to a file of its own (r<replay n>-w<pull n>
    .jsonl, through a .part file replaced whole at the window's end), outside SQLite. `owner` maps the bounds of
    each pull window exported to its number in the pull; `on_commit()` is told of every window durably written."""

    def __init__(self, rdir, owner, on_commit=None, *, before_submit=None, attempt=None):
        self.before_submit = before_submit
        self.attempt = attempt
        self.boundary = attempt.boundary if attempt else nullcontext
        self.dir = Path(rdir)
        self.owner = {(float(e), float(lt)): int(n) for (e, lt), n in owner.items()}
        self.on_commit = on_commit
        self.fh = self.part = None

    def done(self, n):
        """The exporter's resume question: none of a fresh attempt's windows is done before it exports it."""
        return False

    def file(self, pulln):
        got = sorted(self.dir.glob(f"r*-w{int(pulln)}.jsonl"))
        return got[0] if got else None

    def begin(self, w):
        if self.attempt:
            self.attempt.ready()
        key = (float(w["earliest"]), float(w["latest"]))
        if key not in self.owner:
            raise ValueError(f"window {w.get('n')} is none of the pull's windows")
        self.close()
        self.dir.mkdir(parents=True, exist_ok=True)
        self.part = self.dir / f"r{int(w['n'])}.part"
        self.fh = open(self.part, "w", encoding="utf-8", newline="\n")

    def rows(self, rows):
        if self.attempt:
            self.attempt.ready()
        for r in rows or ():
            self.fh.write(json.dumps(r, separators=(",", ":"), ensure_ascii=False) + "\n")

    def commit(self, w, records=None):
        self.fh.flush()
        os.fsync(self.fh.fileno())
        self.fh.close()
        self.fh = None
        pulln = self.owner[(float(w["earliest"]), float(w["latest"]))]
        with self.boundary():
            os.replace(self.part, self.dir / f"r{int(w['n'])}-w{pulln}.jsonl")
        self.part = None
        if self.on_commit is not None:
            self.on_commit()

    def abort(self, w=None):
        self.close()
        if self.part is not None:
            with (archive.held(self.attempt.ed.parent) if self.attempt else nullcontext()) as frozen:
                if frozen is None:
                    self.part.unlink(missing_ok=True)
                    self.part = None

    def close(self):
        if self.fh is not None:
            self.fh.close()
            self.fh = None


def batches(path, size=500):
    """The rows of a replay file, `size` at a time."""
    batch = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                batch.append(json.loads(line))
                if len(batch) >= size:
                    yield batch
                    batch = []
    if batch:
        yield batch


def _done(windows):
    """{n: (earliest, latest)} of a manifest's done windows; None when a window id is done twice (never collapsed
    into one) or a window cannot be read."""
    try:
        got = [(int(w["n"]), (float(w["earliest"]), float(w["latest"]))) for w in windows or ()
               if w.get("state") == "done"]
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
        return None
    done = dict(got)
    return done if len(done) == len(got) else None


def _pull_state(out):
    """(done windows, manifest, optional node, part signatures) of a pull, None when unreadable."""
    out = Path(out)
    try:
        m = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
        done = _done(m.get("windows"))
        if done is None:
            return None
        from voyager import mapper_store as ms, splunk_export
        if (out / 'manifest.json.tmp').is_file() and splunk_export.Manifest(out).load() != m:
            return None
        node = out / "node.json"
        return done, m, node.read_text(encoding="utf-8") if node.exists() else None, ms.parts_signature(out)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None


def still_of(out):
    """The pull as it is now (its manifest's done windows and bounds, its search, its node.json); the callable
    says whether a later reading is still the same pull (D5)."""
    first = _pull_state(out)
    return lambda: first is not None and _pull_state(out) == first


# ---------------------------------------------------------------------------------------------- the attempt
class Attempt:
    """One attempt of a top-up job: its id (`<job>-<8 hex>`), modules, plan ({run: [module]}), record, the
    dispatch check of a pull's app (`check(app)`: a reason refuses), the stop reason (`halt()`) and how the
    modules still wanted for a pull are found again right before its export (`rederive(run, names)`)."""

    def __init__(self, ed, jid, names, plan, record, check, halt, rederive=None, guard=None, release_global=None):
        self.ed, self.names, self.plan, self.record = Path(ed), list(names), plan, record
        self.attempt = f"{jid}-{uuid.uuid4().hex[:8]}"
        self.check, self.halt = check, halt
        self.rederive = rederive or self._rederive
        self.guard = guard or (lambda: None)
        self.release_global = release_global or (lambda: None)
        self.seen = set()

    def ready(self):
        why = self.halt()
        if why:
            raise topup.Stopped(why)
        self.guard()

    @contextmanager
    def boundary(self):
        """Only the final rename or SQL commit holds the flag lock. Never re-enter it via halt()."""
        jd = self.record.path.parent
        with archive.held(self.ed.parent) as frozen:
            if topup.stopped(jd):
                raise topup.Stopped("stopped by the owner")
            if frozen is not None or (jd / "cancel").exists():
                raise topup.Stopped("the investigation was archived")
            yield

    def _rederive(self, run, names):
        keep = []
        for n in names:
            w = topup.wanted(self.ed.parent, n)
            if w is None:
                raise topup.Refused(f"whether {n} still needs this cannot be known")
            if w and n in (topup.plan(self.ed, [n]).get(run) or ()):
                keep.append(n)
        return keep


def _export(args, query, rdir, earliest, latest, windows, masks, sink, app, ready):
    """The replay's export: one window per range, newest first, into the attempt's own folder."""
    from voyager import pivot_graph as pg
    from voyager import pull as _pull
    print(f"\n>>> top-up -> {rdir}\n    {(pg.mask_all(query, masks) if masks else query)[:300]}", flush=True)
    se, sp = pg.exporter(args)
    if not ready():
        return None
    Path(rdir).mkdir(parents=True, exist_ok=True)
    try:
        return _pull.run_pull((se, sp), query, rdir, earliest, latest, sink, chunk=None, windows=windows,
                              max_jobs=args.max_jobs, app=app, poll=int(args.poll or 15),
                              masks=[v for sec in masks for _, v in pg.variants(sec)], search_level="fast",
                              retry_failed=True)
    except (topup.Refused, topup.Stopped):
        for sid in sink.attempt.record._live(rdir):
            se.cancel_quietly(sp, sid)
        raise


def _valid(args, q, out, run, check=lambda: None):
    """(held windows, the pull's app) of a pull a top-up may read, or (None, why) when it may not."""
    from voyager import splunk_export, topup_unit
    try:
        data = json.loads((out / 'manifest.json').read_text(encoding='utf-8'))
        if not isinstance(data, dict) or splunk_export.Manifest(out).load() != data:
            return None, legacy.MANIFEST
    except (OSError, ValueError):
        return None, "not read: the pull's manifest cannot be read"
    if data.get("query_sha256") != splunk_export.query_hash(q):
        return None, "not read: the pull's search changed since it was made"
    pin = topup_unit.pull_windows(args.case, run)
    held = {n: (e, lt) for n, (e, lt, _) in pin.items()}
    done = _done(data.get("windows"))
    proof = None
    if done and (len(set(done.values())) != len(done) or any(
            not e.is_integer() or not lt.is_integer() or e >= lt for e, lt in done.values())):
        return None, legacy.BOUNDS
    if pin and any(n <= 0 and e is None for n, (e, _, _) in pin.items()):
        if not done:
            return None, legacy.BOUNDS
        proof, why = legacy.prove_import(args.case, out, run, pin, data['windows'], done, check)
        if why:
            return None, why
        held = done
    if not held or done != held:
        return None, "not read: the pull's windows and its records disagree"
    return (held, data.get("app"), pin, proof), None


def pull(args, top, q, out, earliest=None, latest=None, masks=None, meta=None):
    """One finished raw pull of a group search read again for the attempt's modules (run_group's top-up hook):
    the stop reason and the modules still wanted asked again, the pull checked, its app checked (a reason refuses,
    raised), its committed windows exported once into the attempt's own folder, then read locally once per module
    (topup_unit), and the folder removed after its last unit unless archived. Returns the export's exit code."""
    from voyager import mapper_store as ms
    from voyager import exportfiles, topup_unit
    out, rec = Path(out), top.record
    run = ms.run_of(args.case, out)
    names = list(top.plan.get(run) or ())
    if not names or run in top.seen:
        return 0
    top.seen.add(run)
    top.ready()
    names = top.rederive(run, names)
    if not names:
        return 0
    still = still_of(out)
    recovery = {n: key for n in names if (key := topup.recovery(top.ed, n).get(run))}
    if not getattr(args, 'dry_run', False):
        rec.data['pulls'][run] = {'missing_node': not (out / 'node.json').is_file(),
                                  'legacy': ms.legacy_parts(out) or any(n <= 0 for n in topup_unit.pull_windows(top.ed, run)),
                                  'recovery': recovery}
        rec.save()
    original = q is None
    why = None
    if original:
        source, why = legacy.original(top.ed, run)
        if source:
            q, masks, meta = source
    if not why:
        got, why = _valid(args, q, out, run, top.ready)
        if original and why == "not read: the pull's windows and its records disagree":
            why = legacy.BOUNDS
    if why:
        print(f"         top-up: {why}; what the pull holds is kept")
        if not getattr(args, "dry_run", False):
            topup_unit.topup_gap(args.case, out, names, why, top.boundary)
            for n in names:
                rec.unit(run, n, f"not updated: {why}")
        return 0
    held, app, pin, proof = got
    if original:
        earliest, latest = str(min(e for e, _ in held.values())), str(max(lt for _, lt in held.values()))
        unchanged = still

        def still():
            return unchanged() and legacy.original(top.ed, run, meta)[0] == source
    if why := topup.app_error(app):
        raise topup.Refused(why)

    def ready():
        # Authentication may have waited while the owner stopped, archived or changed settings.
        top.ready()
        names[:] = top.rederive(run, names)
        if not names:
            return False
        why = top.check(app)
        if proof:
            from contextlib import closing
            with closing(topup._open(top.ed)) as con:
                if legacy.imported(con, run) != proof[0]:
                    raise topup.Refused('the legacy import changed before export')
        if why or not still() or topup_unit.pull_windows(args.case, run) != pin:
            raise topup.Refused(why or "the pull changed before export")
        return True

    def before_submit():
        if not ready():
            raise topup.Refused("the pull no longer needs this update")
        top.ready()  # Stop or Archive may have arrived during the scope check

    if getattr(args, "dry_run", False):
        ready()
        return 0
    rdir = out / exportfiles.REPLAY_DIR / top.attempt
    rec.pull(run, rdir, held)
    try:
        files = ReplayFiles(rdir, {b: n for n, b in held.items()}, on_commit=lambda: rec.window(run),
                            before_submit=before_submit, attempt=top)
        print(f"         top-up for {', '.join(names)}: {len(held)} window(s) read again")
        try:
            with memguard.scope("export"):
                rc = _export(args, q, rdir, earliest, latest, sorted(held.values()), masks, files, app, ready)
        except OSError as e:                        # a full disk: this attempt's folder goes, what was held stays
            print(f"  !! top-up export stopped ({e})", file=sys.stderr)
            return 1
        finally:
            files.close()
        if rc is None:
            return 0
        top.ready()
        if rc or not all(files.file(n) for n in held):
            return rc or 1
        replay = json.loads((rdir / "manifest.json").read_text(encoding="utf-8"))["windows"]
        mapped = _done(replay)
        if not mapped or len(mapped) != len(replay) or sorted(mapped.values()) != sorted(held.values()):
            return 1
        (rdir / "exported.json").write_text(json.dumps({"attempt": top.attempt}), encoding="utf-8")
        rec.data["pulls"][run]["exported"] = True
        rec.save()
        from voyager import common, workslot
        inv = top.ed.parent
        inv_name = (common.read_json(inv / "investigation.json", {}) or {}).get("name") or inv.name
        top.release_global()
        try:
            with workslot.heavy_slot(
                inv.parent, kind="topup", priority="background",
                inv=inv.name, inv_name=inv_name, job=rec.data.get("job") or "",
                stop=top.halt, on_wait=lambda why, _k: rec.save(waiting=why),
            ):
                rec.save(waiting=None)
                if cur := memguard.current():
                    cur.refresh_limit()
                for name in names:
                    top.ready()
                    wins = [({"n": n, "earliest": e, "latest": lt}, batches(files.file(n)))
                            for n, (e, lt) in sorted(held.items())]
                    with memguard.scope("unit", name):
                        status, why = topup_unit.topup_unit(args.case, out, meta, name, wins, still=still, pin=pin,
                                                            boundary=top.boundary, legacy=proof)
                    said = status if why is None else f"{status}: {why}"
                    rec.unit(run, name, said)
                    print(f"         top-up {name}: {said}")
                    gc.collect()
        except workslot.SlotBusy as exc:
            raise topup.Stopped(top.halt() or str(exc)) from exc
        return 0
    finally:
        if archive.frozen(top.ed.parent) is None:
            rec.drop(run)


def cleanup(jd):
    """The replay folders a dead attempt of this job left, removed (its own record lists them); a live one is
    left alone (Busy)."""
    try:
        with topup.attempt_lock(jd):
            rec = topup.Record(Path(jd) / topup.RECORD)
            for run, pull in rec.data["pulls"].items():
                if pull.get("dir"):
                    rec.drop(run)
    except topup.Busy:
        pass


# ---------------------------------------------------------------------------------------------- the runner
def _argv(args):
    return (["--base", args.base or "", "--locale", args.locale or ""]
            + (["--app", args.app] if args.app else []))


def _guard(d, ed):
    from voyager import common, rebuild
    try:
        rebuild.require_available(d)
    except (RuntimeError, OSError, ValueError) as e:
        raise topup.Refused(str(e)) from e
    if (common.read_json(ed / "case.json", {}) or {}).get("recreate"):
        raise topup.Refused("a discard-and-search-again run has not finished yet")


def _admit(args, d, ed, names, rec, halt, release_global=None):
    _guard(d, ed)
    argv = _argv(args)
    why = topup.check_instance(d, argv)
    if why:
        raise topup.Refused(why)
    keep = []
    for n in names:
        w = topup.wanted(d, n)
        if w is None:
            raise topup.Refused(f"whether {n} needs this cannot be known")
        if w:
            keep.append(n)
    pl = topup.plan(ed, keep) if keep else {}
    wins = topup.windows(ed, list(pl))
    rec.save(admitted=True, modules=pl, plan={r: len(wins.get(r) or ()) for r in pl})
    if not pl:
        return None
    att = Attempt(ed, args.job, keep, pl, rec, check=lambda app: topup.check_instance(d, argv, app),
                  halt=halt, guard=lambda: _guard(d, ed), release_global=release_global)
    rec.save(attempt=att.attempt, phase='export', phase_started=time.time())
    return att


class _Deferred(Exception):
    pass


def _report(d):
    """The incident report written again from the store (in this process, the case still locked)."""
    from voyager import common
    from voyager.analyzers import run as arun
    name = (common.read_json(d / "investigation.json", {}) or {}).get("name") or d.name
    arun.main(["incident", str(d), "--title", f"{name}: Incident report"])


def group(args, gid):
    """Plan from committed raw pulls; stage 1 may be gone, filtered differently, or never imported."""
    att = args.topup
    for run in att.plan:
        if run.split('/')[1] != gid:
            continue
        out = att.ed / run
        if out.resolve().relative_to(att.ed.resolve()).as_posix() != run:
            raise topup.Refused('the pull is outside its original location')
        if pull(args, att, None, out):
            return 1
    return 0


def _attempt(args, d, ed, rec, halt, release_global=None):
    """Admission, then the case's group searches, under the locks; the outcome and the exit code."""
    from voyager import pivot_graph as pg
    names = [n.strip() for n in (args.analyzers or "").split(",") if n.strip()]
    if names != rec.data.get("names"):
        raise topup.Refused("the requested modules changed since queueing")
    if names == ['survivors']:
        from voyager import survivor_pulls
        return survivor_pulls.run(args, ed, rec, halt)
    if names == ["origins"]:
        from voyager import origin_process
        return origin_process.run(args, ed, rec, halt)
    att = _admit(args, d, ed, names, rec, halt, release_global=release_global)
    if att is None:
        print("Nothing to read again.")
        return "ok", "nothing to read", 0
    args.topup = att
    gids = sorted({r.split("/")[1] for r in att.plan})
    failed = sum(pg.run_group(args, gid) for gid in gids)
    if failed:
        return "failed", f"{failed} group search(es) did not finish their top-up", 1
    if att.plan.keys() - att.seen:
        raise topup.Refused('a planned pull was not visited')
    units = [u for p in rec.data["pulls"].values() for u in (p.get("units") or {}).values()]
    return ("partial" if any(str(u).startswith("not updated") for u in units) else "ok"), None, 0


def run(args):
    """The top-up job's one step (pivot_graph topup): the exit code (0 done, stopped or archived; 1 failed; 2
    refused)."""
    ed = Path(args.case)
    d, jid = ed.parent, args.job
    jd = topup.home(d, jid)
    try:
        with topup.attempt_lock(jd):
            rec = topup.Record(jd / topup.RECORD)
            if not topup.claimable(rec.data) or rec.data.get("job") != jid:
                return 1  # already claimed, expired or revoked; never replay an old launch
            rec.save(started=time.time(), rev0=topup.revision(ed), admitted=False)

            previous = topup.home(d, rec.data['follows']) if rec.data.get('follows') else None

            def halt():
                if previous and topup.stopped(previous):
                    return 'stopped by the owner'
                if topup.stopped(jd):
                    return "stopped by the owner"
                return "the investigation was archived" if archive.frozen(d) is not None or (jd / "cancel").exists() else None
            try:
                if previous and not halt() and topup.alive(previous):
                    from voyager import jobrun
                    jobrun.write(previous / 'handoff.json', {'job': jid})
                locks = topup.acquire(d, jid, halt, waiting=lambda why: rec.save(waiting=why))
            except topup.Stopped as e:
                rec.save(outcome="stopped" if str(e) == "stopped by the owner" else "archived", reason=str(e), waiting=None)
                return 0
            try:
                return _locked(args, d, ed, jd, rec, halt, locks)
            finally:
                topup.release(locks)
    except topup.Busy:
        print("Another runner of this top-up is still alive.", file=sys.stderr)
        return 1


def _locked(args, d, ed, jd, rec, halt, locks):
    rec.save(waiting=None)
    extra_rec = {}

    def _mem_fields():
        s = guard.summary()
        return {
            "peak_rss_mb": s["peak_rss_mb"],
            "phase_rss_mb": s["phase_rss_mb"],
            "cpu_s": s["cpu_s"],
            "phase_cpu_s": s["phase_cpu_s"],
        }

    def _on_mem_limit(phase, analyzer, used_mb, limit_mb):
        mf = _mem_fields()
        mf["peak_rss_mb"] = max(mf["peak_rss_mb"], used_mb)
        info = {"outcome": "failed", "reason": str(memguard.MemoryLimit(phase, analyzer, used_mb, limit_mb)),
                "limit_phase": phase, "limit_analyzer": analyzer, **mf}
        rec.save(**info)

    guard = memguard.MemoryGuard(on_limit=_on_mem_limit)
    with guard:
        try:
            outcome, reason, rc = _attempt(args, d, ed, rec, halt, release_global=lambda: topup.release(locks, 0))
        except topup.Refused as e:
            outcome, reason, rc = "refused", str(e), 2
        except topup.Stopped as e:
            outcome, reason, rc = ("stopped" if topup.stopped(jd) else "archived"), str(e), 0
        except memguard.MemoryLimit as e:
            trip = guard.tripped
            phase = e.phase or (trip[0] if trip else guard.phase)
            analyzer = e.analyzer or (trip[1] if trip else guard.analyzer)
            outcome = "failed"
            reason = str(memguard.MemoryLimit(phase, analyzer, e.rss_mb, e.limit_mb))
            extra_rec.update(limit_phase=phase, limit_analyzer=analyzer)
            rc = 1
            gc.collect()
        except Exception as e:                              # StoreFailed and any other: failed, never a success
            outcome, reason, rc = "failed", f"{type(e).__name__}: {e}", 1
            gc.collect()
        if stop_reason := halt():
            outcome, reason, rc = ("stopped" if stop_reason == "stopped by the owner" else "archived"), stop_reason, 0
        rec.save(outcome=outcome, reason=reason, **_mem_fields(), **extra_rec)
        print(f"\nTop-up {outcome}" + (f": {reason}" if reason else "") + ".")
        topup.release(locks, 0)                             # the machine's lock: another case may go on
        if outcome not in ('stopped', 'archived') and (rec.data.get('follows') or topup.revision(ed) != rec.data.get('rev0')):
            if not _local_report(d, jd, rec, guard):
                rec.save(**_mem_fields())
                return rc or 1  # job failure, not a failed fetch: only the local revision remains due
        rec.save(**_mem_fields())
        return rc


def _local_report(d, jd, rec, guard=None):
    """A successor already running under its own attempt lock will re-report even if its fetch changes nothing.
    Never release the case lock mid-write: unwind the unpublished generation first, then exit normally."""
    from voyager import common, progress, workslot
    marker = jd / 'handoff.json'
    inv_name = (common.read_json(d / "investigation.json", {}) or {}).get("name") or d.name

    def _stop_wait():
        if topup.stopped(jd):
            return "stopped by the owner"
        if archive.frozen(d) is not None or (jd / "cancel").exists():
            return "the investigation was archived"
        return None

    def check():
        if not marker.is_file():
            return
        request = common.read_json(marker, {})
        if not isinstance(request, dict) or not request.get('job'):
            return
        try:
            other = topup.home(d, request['job'])
        except (TypeError, ValueError):
            return
        if (topup.alive(other) and not topup.stopped(other) and not (other / 'cancel').exists()
                and topup.Record(other / topup.RECORD).data.get('follows') == jd.name):
            raise _Deferred

    rec.save(phase='local report', phase_started=time.time(), can_yield=True)
    token = progress.report_check.set(check)
    try:
        with workslot.heavy_slot(
            d.parent, kind="report", priority="background", inv=d.name, inv_name=inv_name,
            job=jd.name, stop=_stop_wait, on_wait=lambda why, _k: rec.save(waiting=why),
        ):
            rec.save(waiting=None)
            if guard is not None:
                guard.refresh_limit()
            with memguard.scope('local report'):
                _report(d)
    except workslot.SlotBusy:
        rec.save(waiting=None, deferred=True, report_result='deferred')
        print('Local report stopped while waiting for heavy slot.')
    except _Deferred:
        rec.save(deferred=True, report_result='deferred')
        print('Report deferred to the next top-up.')
    except memguard.MemoryLimit as exc:
        trip = guard.tripped if guard is not None else None
        phase = exc.phase or (trip[0] if trip else 'local report')
        analyzer = exc.analyzer or (trip[1] if trip else '')
        err = str(memguard.MemoryLimit(phase, analyzer, exc.rss_mb, exc.limit_mb))
        rec.save(report_result='failed', report_error=err, limit_phase=phase, limit_analyzer=analyzer)
        print(f'Local report stopped by memory limit ({err}); the next refresh checks its revision.', file=sys.stderr)
        return False
    except (Exception, SystemExit) as exc:
        err = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
        rec.save(report_result='failed', report_error=err)
        print(f'Local report failed ({err}); the next refresh checks its revision.', file=sys.stderr)
        return False
    else:
        rec.save(report_result='published')
    finally:
        progress.report_check.reset(token)
    return True
