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
            progress.checkpoint()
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


def _prepare_auth(ed, seeds, plog, started, handoff, sel=None):
    from voyager.analyzers.auth import FactCollector, report, store
    from voyager.analyzers.auth.replay import FailureReplay
    from voyager.analyzers.incident import coverage, lockout, logons, relevance, signin_lock, temporal

    import hashlib
    fingerprint = hashlib.sha256() if handoff is not None else None
    projection = temporal._AuthProjection(sel or None) if handoff is not None else None
    locks = temporal._AuthLockoutCollector()
    facts = FactCollector() if handoff is not None else None
    n_ev = 0
    auth_err = ""
    with FailureReplay() as replay:
        findings = logons.StreamingSteps(replay, seeds)
        watch = lockout.Watch()
        acct_hr, times, src_hosts = {}, {}, set()
        names, others = {"accounts": set(), "hosts": set()}, {}     # every name read; who else failed per client

        def measured():
            nonlocal n_ev, auth_err
            stream = store.events(ed, observe=projection.observe if projection is not None else None,
                                  intern=False, fingerprint=fingerprint)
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
                    if ev.get("account"):
                        names["accounts"].add(str(ev["account"]).lower())
                    for v in (ev.get("src_host"), ev.get("src_ip"), ev.get("host"), ev.get("target_host")):
                        if v:
                            names["hosts"].add(v)
                    own = relevance.auth_event(sel, ev) if sel else None
                    if ev["kind"] == "logon":       # a spray is seen whole; its step says whether a selected value is in it
                        findings.observe(ev if own is None else {**ev, "own": own})
                    if own is False:
                        if ev["kind"] == "logon" and ev["result"] != "success" and ev.get("account"):
                            others.setdefault(ev.get("src_ip") or ev.get("src_host") or "", set()).add(
                                str(ev["account"]).lower())
                        continue
                    if sel.account(ev.get("account"), lockout.domain(ev)) if sel else False:
                        watch.observe(ev)
                    if ev["kind"] == "logon":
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
        after = [a for a in after if a["events"][-1].get("own", True)]
        auth_facts = facts.finish() if facts is not None else None
        if handoff is not None and not auth_err:
            handoff["projection"] = projection
            if n_ev:
                handoff['logons'] = fingerprint.hexdigest()
    rows = logons.account_rows(an)
    data = {"analysis": an, "after": after, "rows": rows,
            "acct_hourly": {k: [[h, *c] for h, c in sorted(v.items())] for k, v in acct_hr.items()},
            "times": times, "src_hosts": sorted(src_hosts), "names": names,
            "refused": lockout.explain(watch, lk_ctx, {src: len(a) for src, a in others.items() if src},
                                       {a.lower() for f in steps if f["rule"] == "auth.guessing" and f.get("own", True)
                                        for a in f["accounts"]})
            + signin_lock.records(signin_lock.notices(ed, sel), watch, steps)}
    cov = coverage.make("logons", eligible=n_ev, scanned=n_ev, skipped=0, failed=int(bool(auth_err)),
                        found=len(steps), reason=auth_err)
    plog.emit(f"Stage 2/7 done in {plog.elapsed(started)}: {n_ev:,} auth events ({an['logons']:,} logons, "
              f"{len(rows):,} account/host rows)")
    return steps, cov, auth_facts, data


MODULE_SEV = ("high", "medium", "low")
MODULE_TIME_KINDS = ("point", "recurring", "valid_interval", "unknown")
MODULE_COV_STATUS = ("complete", "verified_zero", "unobserved", "incomplete", "failed", "skipped")
MAX_EPOCH = 253_402_300_799.0               # 9999-12-31 23:59:59 UTC: the last time a report can render


def _num(v, what):
    """An epoch the report can render (finite, 1970 to 9999), or None."""
    if v is None:
        return None
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 <= v <= MAX_EPOCH:
        raise ValueError(f"{what} is not a usable time")
    return float(v)


def _module_cov(a, cov):
    """A module's coverage record checked whole (status, non-negative counts, reason) and rebuilt with
    coverage.make, or None (joins-only)."""
    from voyager.analyzers.incident import coverage
    if cov is None:
        return None
    if not isinstance(cov, dict) or cov.get("status") not in MODULE_COV_STATUS:
        raise ValueError("coverage is not a coverage record")
    counts = {k: cov.get(k, 0) for k in ("eligible", "scanned", "skipped", "failed")}
    if any(isinstance(n, bool) or not isinstance(n, int) or n < 0 for n in counts.values()):
        raise ValueError("coverage counts are not non-negative whole numbers")
    if not isinstance(cov.get("reason", ""), str):
        raise ValueError("a coverage reason is not text")
    return coverage.make(a.name, **counts, status=cov["status"], reason=cov.get("reason", ""))


def _texts(v, what):
    if v is None:
        return []
    if not isinstance(v, (list, tuple)) or not all(isinstance(x, str) for x in v):
        raise ValueError(f"{what} is not a list of names")
    return [x for x in v if x.strip()]


def _proof(v):
    """A module finding's proof (#62): [{what, source, t0, t1, records: [{eid, ref, [child]}]}], the records it rests
    on grouped by kind and source, each by the pull's own references (hex; optional non-negative child index for
    batched arrays; never raw text or a host)."""
    if v is None:
        return []
    ok = isinstance(v, (list, tuple)) and all(
        isinstance(g, dict) and isinstance(g.get("what"), str) and isinstance(g.get("source"), str)
        and isinstance(g.get("records"), (list, tuple)) and all(
            isinstance(x, dict) and all(isinstance(x.get(k), str) and re.fullmatch(r"[0-9a-f]{1,64}", x[k])
                                        for k in ("eid", "ref"))
            and ("child" not in x or (isinstance(x["child"], int) and not isinstance(x["child"], bool)
                                      and x["child"] >= 0))
            for x in g["records"]) for g in v)
    if not ok:
        raise ValueError("a finding's proof is not [{what, source, t0, t1, records: [{eid, ref}]}]")
    if any(isinstance(g.get("count"), bool) or not isinstance(g.get("count", 0), int) for g in v):
        raise ValueError("a proof's count is not a whole number")

    def _rec(x):
        r = {"eid": x["eid"], "ref": x["ref"]}
        if "child" in x:
            r["child"] = x["child"]
        return r

    return [{"what": g["what"], "source": g["source"], "count": g.get("count", len(g["records"])),
             "t0": _num(g.get("t0"), "proof t0"),
             "t1": _num(g.get("t1"), "proof t1"), "records": [_rec(x) for x in g["records"]]}
            for g in v]


def _values(raw):
    """Optional typed dynamic values {type: [value, ...]} a module finding interpolated into prose (#196)."""
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError("a finding's values is not a mapping")
    out = {}
    for k, vs in raw.items():
        if not isinstance(k, str) or not k.isascii() or not k.replace("_", "").isalnum():
            raise ValueError("a finding's values type is malformed")
        vals = _texts(vs, f"values.{k}")
        if vals:
            out[k.lower()] = vals
    return out


def _parts(raw, label):
    """Optional structured [(slot_type, text), ...] parts of a finding title/detail for slot pseudonymisation (#196)."""
    if raw is None:
        return []
    if not isinstance(raw, (list, tuple)):
        raise ValueError(f"a finding's {label} is not a sequence")
    out = []
    for item in raw:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            raise ValueError(f"a finding's {label} entry is not a (type, text) pair")
        slot, text = item
        if not isinstance(slot, str) or not slot.isascii() or not slot.replace("_", "").isalnum():
            raise ValueError(f"a finding's {label} slot type is malformed")
        if not isinstance(text, str):
            raise ValueError(f"a finding's {label} text is not a string")
        out.append((slot.lower(), text))
    return out


def module_step(a, f, hit_of=None):
    """One module finding as an incident step (the dict network.findings and the Kerberos steps give, which the
    episode model, attribution, report and exports read). A module finding: rule, title, severity (high, medium,
    low), t0 (an epoch from 1970 to 9999, or an explicit None) required; t1, idx and st (where its evidence was
    logged), accounts, hosts, addresses, count, criterion, detail, time_kind (temporal's point, recurring,
    valid_interval, unknown) optional. An absent t1 stays absent (an unbounded finding never reads as bounded); a
    time_kind that is not one of those words is dropped and the derived kind applies (point with a t0, else unknown).
    Anything else is not carried. ValueError when it does not have that shape."""
    if not isinstance(f, dict):
        raise ValueError("a finding is not an object")
    rule, title, sev = f.get("rule"), f.get("title"), f.get("severity")
    if not isinstance(rule, str) or not rule or not isinstance(title, str) or not title:
        raise ValueError("a finding has no rule or title")
    if sev not in MODULE_SEV:
        raise ValueError("a finding's severity is not high, medium or low")
    if "t0" not in f:
        raise ValueError("a finding has no t0 (an epoch, or None when it has no time)")
    t0 = _num(f.get("t0"), "t0")
    t1 = _num(f.get("t1"), "t1")
    tk = f.get("time_kind")
    if not isinstance(tk, str) or tk not in MODULE_TIME_KINDS:     # SV Temporal D2: an unknown word is dropped and
        tk = "point" if t0 is not None else "unknown"              # the derived kind applies; the finding stays
    idx, st = f.get("idx") or "", f.get("st") or ""
    count = f.get("count", 1)
    if not isinstance(idx, str) or not isinstance(st, str) or isinstance(count, bool) or not isinstance(count, int):
        raise ValueError("a finding's source or count is malformed")
    for k in ("criterion", "detail"):
        if not isinstance(f.get(k) or "", str):
            raise ValueError(f"a finding's {k} is not text")
    proof = _proof(f.get("proof"))              # its records reach the evidence rows the report already has (#62)
    for g in proof:
        g["hits"] = sorted({hit_of[x["ref"]] for x in g["records"] if x["ref"] in (hit_of or {})})
    hits = sorted({i for g in proof for i in g["hits"]})
    outcome = f.get("outcome")
    if not isinstance(outcome, str) or outcome not in ("success", "failure", "attempt", "partial", "unknown", "unclear"):
        outcome = None
    step = {"cat": a.name, "sev": sev, "rule": rule, "title": title, "criterion": f.get("criterion") or "",
            "idx": idx, "st": st, "source": f"{idx} · {st}" if idx and st else (st or f"{a.title or a.name} analysis"),
            "value": "", "t0": t0, "t1": t1, "count": count, "detail": f.get("detail") or "",
            "hits": hits, "accounts": _texts(f.get("accounts"), "accounts"), "addresses": _texts(f.get("addresses"),
            "addresses"), "hosts": _texts(f.get("hosts"), "hosts"), "related": proof, "detections": [],
            "time_kind": tk, "module": a.name}
    vals = _values(f.get("values"))
    tparts = _parts(f.get("title_parts"), "title_parts")
    dparts = _parts(f.get("detail_parts"), "detail_parts")
    if outcome is not None:
        step["outcome"] = outcome
    if vals:
        step["values"] = vals
    if tparts:
        step["title_parts"] = tparts
    if dparts:
        step["detail_parts"] = dparts
    return step


def _module_result(a, ed, hit_of=None):
    """(steps, facts, coverage) of one module, every part checked before any reaches the report."""
    from voyager.analyzers import facts as fx
    if hasattr(a, "findings_and_facts"):
        raw_findings, got = a.findings_and_facts(ed)
    else:
        raw_findings, got = a.findings(ed), a.facts(ed)
    steps = [module_step(a, f, hit_of) for f in raw_findings]
    if not isinstance(got, (tuple, list)) or len(got) != 2:
        raise ValueError("facts are not (entities, relations)")
    es, rs = list(got[0]), list(got[1])
    fx.validate({"version": fx.VERSION, "analyzer": a.name, "entities": es, "relations": rs})
    return steps, (es, rs), _module_cov(a, a.coverage(ed, found=len(steps)))


def _modules(ed, res, plog=None):
    """4i: the typed and joins-only analyzers' findings, facts and coverage, read from what they kept at pull time
    (no event is read again). Nothing changes in res when none is installed. Each module's result is checked whole
    before any of it is merged; one that fails or does not have the shapes is failed coverage (its reason names no
    plugin text), never a clean negative and never a stop of the report."""
    from voyager import analyzers, memguard
    from voyager.analyzers.incident import coverage
    facts, n = [], 0
    for name, a in sorted(analyzers.installed().items()):   # #56: a module rejected at discovery is unavailable
        if a.broken and getattr(a, "declared_module", False):
            res["coverage"][name] = coverage.make(name, failed=1, reason="unavailable: its declaration was rejected")
    hit_of = {h["ref"]: i for i, h in enumerate(res.get("hits") or ()) if h.get("ref")}
    t_mods = time.perf_counter()
    for a in analyzers.modules():
        t_m = time.perf_counter()
        if plog is not None:
            plog.pulse(f"Incident report: module {a.name}", f"Stage 2b/7: running module '{a.name}'...")
        try:
            with memguard.scope("modules", a.name):
                steps, fs, cov = _module_result(a, ed, hit_of)
        except memguard.MemoryLimit:
            raise
        except Exception as exc:                         # noqa: BLE001 - surfaced as failed coverage
            print(f"analyzer {a.name}: its results could not be used ({type(exc).__name__}: {exc})", file=sys.stderr)
            res["coverage"][a.name] = coverage.make(a.name, failed=1, reason=f"its results could not be used "
                                                    f"({type(exc).__name__})")
            continue
        for s in steps:
            n += 1
            s["id"] = f"m{n}"
            res["findings"].append(s)
        facts.append(fs)
        if cov is not None:
            res["coverage"][a.name] = cov
        if plog is not None and (steps or time.perf_counter() - t_m >= 1.0):
            plog.emit(f"Stage 2b/7: module '{a.name}' done in {plog.elapsed(t_m)} ({len(steps):,} findings)")
    if plog is not None:
        plog.emit(f"Stage 2b/7: module analyzers done in {plog.elapsed(t_mods)} ({n:,} findings total)")
    if facts:
        res["module_facts"] = facts


def prepare(ed, res=None, log=None, *, auth_handoff=None, memo=None):
    """(res, model, windows, optional auth facts); never hold the source auth events in memory.

    `memo` (storage compaction's parity check): a dict kept by the caller while the tables the anomaly scan and
    the window contents read (ent, ent_bin, pt, pt_bin, kind, kind_fam, anom_*) cannot change; both are read
    once into it and copied from it after. Every other stage is read afresh each time."""
    import copy
    from voyager import memguard
    from voyager.analyzers.anomalies import detect
    from voyager.analyzers.incident import network, relevance, window
    ed = Path(ed)
    plog = _make_plog(log)
    t1 = time.perf_counter()
    plog.emit("Stage 1/7: scanning anomalies & timeline series...", stage="Incident report: anomalies & timeline")
    with memguard.scope("anomalies"):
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
    sel = relevance.Selected(relevance.selected(ed))
    with memguard.scope("auth"):
        logon_steps, logon_cov, auth_facts, logon_data = _prepare_auth(ed, seeds, plog, t2, auth_handoff, sel)
    for i, f in enumerate(logon_steps):
        f["id"] = f"l{i + 1}"
        res["findings"].append(f)
    from voyager.analyzers.incident import kerberos as _kerb
    t_kerb = time.perf_counter()
    plog.emit("Stage 2b/7: analyzing Kerberos & running module analyzers...", stage="Incident report: Kerberos & modules")
    try:
        with memguard.scope("kerberos"):
            ka = _kerb.analyze_kerberos(ed, own=sel or None)
        res["kerberos_analysis"] = ka
        k_steps = _kerb.findings_as_steps(ka)
        if sel:
            theirs = _kerb.findings_as_steps({"findings": ka.pop("other_findings", ())})
            k_steps = [{**f, "own": True} for f in k_steps] + [{**f, "own": False} for f in theirs]
        for i, f in enumerate(k_steps):
            f["id"] = f"k{i + 1}"
            res["findings"].append(f)
        plog.emit(f"Stage 2b/7: Kerberos done in {plog.elapsed(t_kerb)} ({len(k_steps):,} findings)")
    except memguard.MemoryLimit:
        raise
    except Exception as exc:                             # noqa: BLE001 - surface explicit failure, never silent zero
        ka = _kerb.failed_result(exc)
        res["kerberos_analysis"] = ka
        plog.emit(f"Stage 2b/7: Kerberos failed in {plog.elapsed(t_kerb)} ({type(exc).__name__})")
    det_cov = (res.get("coverage") or {}).get("detections")
    res["coverage"] = {
        "splunk_export": splunk_cov,
        "logons": logon_cov,
        "kerberos": ka.get("coverage") or coverage.make("kerberos", status="unobserved"),
        **({"detections": det_cov} if isinstance(det_cov, dict) else {}),
    }
    _modules(ed, res, plog=plog)
    res["findings"].sort(key=lambda f: (f["t0"] if f["t0"] is not None else float("inf"),
                                        SEV_ORDER.get(f["sev"], 2), f["cat"], f["source"]))
    res["logons"] = logon_data

    t3 = time.perf_counter()
    plog.emit("Stage 3/7: building attack model & extracting credentials...", stage="Incident report: model & credentials")
    with memguard.scope("model"):
        relevance.apply(ed, res, sel)               # what the report is about; all of it follows from this
        if auth_handoff is not None:
            from voyager.sources import digest_inputs
            auth_handoff['detections'] = digest_inputs.projection(res)
        model = build(res, seeds)
    from voyager import cred_seeds
    model["cred_seeds"] = cred_seeds.credential_values(ed)                   # Y2, Y3
    # each searched password as the report names it: a key entity episodes match by its value or label
    model["cred_labels"] = {v.lower(): cred_seeds.label(v, ed) for v in model["cred_seeds"]}
    model["selected"] = sel or None                 # what every later reader of the store asks (relevance.py)
    if sel:                                         # the selected values, and their own searched passwords
        model["keys"] = sorted({v.lower() for v in sel.values}
                               | {v.lower() for v in model["cred_seeds"] if v in sel.passwords})
    wins = model["context"]
    plog.emit(f"Stage 3/7 done in {plog.elapsed(t3)}: {len(model['steps']):,} steps, "
              f"{len(model.get('creds') or []):,} credentials, {len(wins):,} anomalous windows")

    t4 = time.perf_counter()
    win_specs = [(w["f"]["id"], w["f"]["idx"], w["f"]["st"], w["f"]["t0"], w["f"]["t1"]) for w in wins]
    plog.emit(f"Stage 4/7: querying window drivers & event kinds across {len(win_specs):,} window(s)...",
              stage="Incident report: window drivers", done=0, total=len(win_specs))
    ckey = ("contents", tuple(win_specs), frozenset(seeds))
    with memguard.scope("windows"):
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
    # named, so the finished window count is not left standing while the episodes are built
    plog.emit("Stage 4/7: building episodes...", stage="Incident report: episodes")
    with memguard.scope("episodes"):
        model["episodes"] = episodes.build(res, model, model["keys"])                      # spec R5, R6: one episode model
    plog.emit(f"Stage 4/7 done in {plog.elapsed(t4)}: {len(model['episodes']['all']):,} episodes built")
    return res, model, wins, auth_facts
