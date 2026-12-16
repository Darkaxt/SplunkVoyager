"""Preparing the report's inputs: the anomaly scan, network runs, logons, Kerberos, the model, window drivers and
kinds, and the episodes; with rate-limited progress."""
import re
import sys
import time
from pathlib import Path

from voyager.analyzers.incident.model import _seed_values, build
from voyager.analyzers.incident.phases import SEV_ORDER


class _ProgressLog:
    """Rate-limited timestamped progress logger + live stage updater for long Incident report runs.
    Emits only counts, stage names, sheet names and timings (never raw values or credentials)."""

    def __init__(self, log=None, *, stage_prefix=""):
        self.log = log
        self.stage_prefix = stage_prefix
        self.t0 = time.perf_counter()
        self._last_pulse = 0.0

    def _stamp(self):
        return time.strftime("%H:%M:%S")

    def emit(self, msg, stage=None, done=None, total=None):
        from voyager import progress
        if stage is not None:
            progress.stage(self.stage_prefix + stage, done, total)
        if self.log:
            self.log(f"[{self._stamp()}] [incident] {msg}")

    def pulse(self, stage, msg, done=None, total=None, every_sec=5.0):
        from voyager import progress
        progress.stage(self.stage_prefix + stage, done, total)
        now = time.perf_counter()
        if self.log and now - self._last_pulse >= every_sec:
            self._last_pulse = now
            self.log(f"[{self._stamp()}] [incident] {msg}")

    def elapsed(self, since=None):
        return f"{time.perf_counter() - (self.t0 if since is None else since):.1f}s"

    def wrap_rows(self, sheet, rows, every_rows=25000, every_sec=5.0):
        t0 = time.perf_counter()
        last = t0
        n = 0
        self.emit(f"Workbook sheet '{sheet}': streaming rows...", stage=f"Incident report: workbook · {sheet}")
        for row in rows:
            n += 1
            if n % every_rows == 0:
                now = time.perf_counter()
                if now - last >= every_sec:
                    last = now
                    self.emit(f"Workbook sheet '{sheet}': {n:,} rows written ({now - t0:.1f}s)...",
                              stage=f"Incident report: workbook · {sheet} ({n:,} rows)")
            yield row
        self.emit(f"Workbook sheet '{sheet}': {n:,} rows ({time.perf_counter() - t0:.1f}s)")


def _make_plog(log):
    return log if isinstance(log, _ProgressLog) else _ProgressLog(log)


def _prepare_auth(ed, seeds, plog, started, handoff):
    from voyager.analyzers.auth import FactCollector, report, store
    from voyager.analyzers.auth.replay import FailureReplay
    from voyager.analyzers.incident import coverage, logons, temporal

    projection = temporal._AuthProjection() if handoff is not None else None
    locks = temporal._AuthLockoutCollector()
    facts = FactCollector() if handoff is not None else None
    n_ev = 0
    auth_err = ""
    with FailureReplay() as replay:
        findings = logons.StreamingSteps(replay, seeds)
        acct_hr, times, src_hosts = {}, {}, set()

        def measured():
            nonlocal n_ev, auth_err
            stream = store.events(ed, observe=projection.observe if projection is not None else None, intern=False)
            try:
                while True:
                    try:
                        ev = next(stream)
                    except StopIteration:
                        break
                    except Exception as exc:  # noqa: BLE001 - preserve partial coverage from the auth reader
                        auth_err = f"Auth event read failed ({type(exc).__name__})"
                        break
                    locks.observe(ev)
                    n_ev += 1
                    if n_ev % 50000 == 0:
                        plog.pulse("Incident report: reading auth events",
                                   f"Stage 2/7: {n_ev:,} auth events loaded ({plog.elapsed(started)})...", done=n_ev)
                    if ev["kind"] == "logon":
                        findings.observe(ev)
                        if facts is not None:
                            facts.add(ev)
                        t, result = ev["t"], ev["result"]
                        if t is not None:
                            if ev.get("account"):
                                ak = str(ev["account"]).strip().lower()
                                hc = acct_hr.setdefault(ak, {}).setdefault(int(t // 3600) * 3600, [0, 0, 0])
                                hc[result != "success"] += 1
                                hc[2] += result == "locked"
                            times.setdefault(ev.get("sourcetype") or "", [[], []])[result != "success"].append(t)
                        for v in (ev.get("src_host"), ev.get("src_ip")):
                            if v and not re.fullmatch(r"[0-9.]+|.*:.*", v):
                                src_hosts.add(v)
                    yield ev

            finally:
                stream.close()

        lk_ctx = None

        def final_context():
            nonlocal lk_ctx
            lk_ctx = locks.finish()
            return lk_ctx

        an = report.analyse(measured(), lockout_ctx=final_context, ordered=True)
        steps, after = findings.finish(lk_ctx)
        auth_facts = facts.finish() if facts is not None else None
        if handoff is not None and not auth_err:
            handoff["projection"] = projection
    rows = logons.account_rows(an)
    data = {"analysis": an, "after": after, "rows": rows,
            "acct_hourly": {k: [[h, *c] for h, c in sorted(v.items())] for k, v in acct_hr.items()},
            "times": times, "src_hosts": sorted(src_hosts)}
    cov = coverage.make("logons", eligible=n_ev, scanned=n_ev, skipped=0, failed=int(bool(auth_err)),
                        found=len(steps), reason=auth_err)
    plog.emit(f"Stage 2/7 done in {plog.elapsed(started)}: {n_ev:,} auth events ({an['logons']:,} logons, "
              f"{len(rows):,} account/host rows)")
    return steps, cov, auth_facts, data


def _modules(ed, res):
    """4i: the typed and joins-only analyzers' findings, facts and coverage, read from what they kept at pull time
    (no event is read again). Nothing changes in res when none is installed. A module that fails here is reported
    as failed coverage, never as a clean negative."""
    from voyager import analyzers
    from voyager.analyzers.incident import coverage
    facts = []
    for a in analyzers.modules():
        try:
            found = list(a.findings(ed))
            facts.append(a.facts(ed))
            cov = a.coverage(ed, found=len(found))
        except Exception as exc:                         # noqa: BLE001 - surfaced as failed coverage
            print(f"analyzer {a.name}: its findings could not be read ({type(exc).__name__}: {exc})", file=sys.stderr)
            found, cov = [], coverage.make(a.name, failed=1, reason=f"its findings could not be read ({exc})")
        res["findings"] += found
        if cov is not None:
            res["coverage"][a.name] = cov
    if facts:
        res["module_facts"] = facts


def prepare(ed, res=None, log=None, *, auth_handoff=None, memo=None):
    """(res, model, windows, optional auth facts); never hold the source auth events in memory.

    `memo` (storage compaction's parity check): a dict kept by the caller while the tables the anomaly scan and
    the window contents read (ent, ent_bin, pt, pt_bin, kind, kind_fam, anom_*) cannot change; both are read
    once into it and copied from it after. Every other stage is read afresh each time."""
    import copy
    from voyager.analyzers.anomalies import detect
    from voyager.analyzers.incident import network, window
    ed = Path(ed)
    plog = _make_plog(log)
    t1 = time.perf_counter()
    plog.emit("Stage 1/7: scanning anomalies & timeline series...", stage="Incident report: anomalies & timeline")
    if res is None and memo is not None:
        if "detect" not in memo:
            memo["detect"] = detect.analyse(ed)
        res = copy.deepcopy(memo["detect"])
    res = dict(res or detect.analyse(ed))
    net_f = network.findings(ed.parent)
    res["findings"] = list(res["findings"]) + net_f      # K3: the network analysis runs
    plog.emit(f"Stage 1/7 done in {plog.elapsed(t1)}: {len(res['findings']):,} findings "
              f"({len(net_f):,} from network runs), {len(res.get('hits') or []):,} matched hits, "
              f"{len(res.get('series') or {}):,} timeline sources")
    p0, p1 = (res.get("period") or [None, None])[:2]
    if p0 is None:                                  # no mapped values: the period the network runs cover (K5)
        ts = [t for f in res["findings"] for t in (f["t0"], f["t1"]) if t is not None]
        res["period"] = [min(ts), max(ts)] if ts else [None, None]
    # the logons & listener connections the auth analyzer kept at pull time
    from voyager.analyzers.incident import coverage
    splunk_cov = coverage.splunk_export_coverage(ed)
    t2 = time.perf_counter()
    plog.emit("Stage 2/7: loading authentication & logon events...", stage="Incident report: reading auth events")
    seeds = _seed_values(ed)
    logon_steps, logon_cov, auth_facts, logon_data = _prepare_auth(ed, seeds, plog, t2, auth_handoff)
    for i, f in enumerate(logon_steps):
        f["id"] = f"l{i + 1}"
        res["findings"].append(f)
    from voyager.analyzers.incident import kerberos as _kerb
    try:
        ka = _kerb.analyze_kerberos(ed)
        res["kerberos_analysis"] = ka
        for i, f in enumerate(_kerb.findings_as_steps(ka)):
            f["id"] = f"k{i + 1}"
            res["findings"].append(f)
    except Exception as exc:                             # noqa: BLE001 - surface explicit failure, never silent zero
        ka = _kerb.failed_result(exc)
        res["kerberos_analysis"] = ka
    det_cov = (res.get("coverage") or {}).get("detections")
    res["coverage"] = {
        "splunk_export": splunk_cov,
        "logons": logon_cov,
        "kerberos": ka.get("coverage") or coverage.make("kerberos", status="unobserved"),
        **({"detections": det_cov} if isinstance(det_cov, dict) else {}),
    }
    _modules(ed, res)
    res["findings"].sort(key=lambda f: (f["t0"] if f["t0"] is not None else float("inf"),
                                        SEV_ORDER.get(f["sev"], 2), f["cat"], f["source"]))
    res["logons"] = logon_data

    t3 = time.perf_counter()
    plog.emit("Stage 3/7: building attack model & extracting credentials...", stage="Incident report: model & credentials")
    model = build(res, seeds)
    from voyager import cred_seeds
    model["cred_seeds"] = cred_seeds.credential_values(ed)                   # Y2, Y3
    wins = model["context"]
    plog.emit(f"Stage 3/7 done in {plog.elapsed(t3)}: {len(model['steps']):,} steps, "
              f"{len(model.get('creds') or []):,} credentials, {len(wins):,} anomalous windows")

    t4 = time.perf_counter()
    win_specs = [(w["f"]["id"], w["f"]["idx"], w["f"]["st"], w["f"]["t0"], w["f"]["t1"]) for w in wins]
    plog.emit(f"Stage 4/7: querying window drivers & event kinds across {len(win_specs):,} window(s)...",
              stage="Incident report: window drivers", done=0, total=len(win_specs))
    ckey = ("contents", tuple(win_specs), frozenset(seeds))
    if memo is not None and ckey in memo:
        res["windows"] = copy.deepcopy(memo[ckey])
    else:
        res["windows"] = window.contents(
            ed, win_specs, seeds,
            on_progress=lambda done, total: plog.pulse(
                "Incident report: window drivers",
                f"Stage 4/7: window drivers {done}/{total} ({plog.elapsed(t4)})...",
                done=done, total=total,
            ),
        )
        if memo is not None:
            memo[ckey] = copy.deepcopy(res["windows"])
    res["kinds"] = window.kinds(
        ed, win_specs,
        on_progress=lambda done, total: plog.pulse(
            "Incident report: window event kinds",
            f"Stage 4/7: window event kinds {done}/{total} ({plog.elapsed(t4)})...",
            done=done, total=total,
        ),
    )                                                                          # Z2
    from voyager.analyzers.incident import episodes
    model["episodes"] = episodes.build(res, model, seeds)                      # spec R5, R6: one episode model
    plog.emit(f"Stage 4/7 done in {plog.elapsed(t4)}: {len(model['episodes']['all']):,} episodes built")
    return res, model, wins, auth_facts
