"""The beacon (Release 8.1): one GitHub issue per install whose body the app rewrites every hour with its resource
use and the state of its areas: Splunk session, profiler, poster, outbox and parser coverage.

Only numbers, fixed words and pseudonyms leave: never real source names, paths, hosts or error texts.
"""
from __future__ import annotations

import json
import re
import sys
import threading
import time
from collections import Counter
from pathlib import Path

from voyager.sources import delivery
from voyager.sources.github import PostError

MARKER = "<!-- splunktego:beacon -->"
TITLE = "Splunktego beacon"
BAR = 0.8                 # V7: a source is read when its family recognises 80% of its events (owner, 2026-12-09)
_ROOT = Path(__file__).resolve().parents[2]
_cpu = {}                                       # the app's CPU seconds at the last beacon, for the average since
_thread_cpu = {}                                # each thread's CPU seconds at the last beacon (native id)
_VENV = _ROOT / "venv"
_STAGES = ("Inventory of sourcetypes", "Profiling sourcetypes")    # voyager/sources/profiler.py's stages


def version() -> str:
    try:
        for line in (_ROOT / "pyproject.toml").read_text(encoding="utf-8").splitlines():
            if line.startswith("version"):
                return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return "unknown"


def resources(data_dir) -> dict:
    """The app process, the job processes it started, and the machine."""
    import psutil
    me = psutil.Process()
    now, t = time.time(), me.cpu_times()
    cpu_s = t.user + t.system
    prev = _cpu.get(me.pid)
    _cpu[me.pid] = (now, cpu_s)
    cpu_pct = None
    if prev and now > prev[0]:
        cpu_pct = 100 * (cpu_s - prev[1]) / (now - prev[0]) / (psutil.cpu_count() or 1)
    jobs, jobs_rss, each = 0, 0, []
    for c in me.children(recursive=True):
        try:
            rss = c.memory_info().rss
            jobs_rss += rss
            jobs += 1
            ct = c.cpu_times()
            try:
                name = program(c.cmdline())
            except (psutil.AccessDenied, OSError):
                name = "unknown"
            each.append({"program": name, "cpu_s": ct.user + ct.system, "rss_mb": rss / 2**20,
                         "started": c.create_time(), "pid": c.pid, "earlier": False})
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    # Release 11.1: a job runner outlives the app that started it (an update restarts the app); its job file holds
    # its pid. Those are not this process's children, so they are listed from the profiler's jobs folder.
    from voyager.jobrun import job_process
    seen = {j["pid"] for j in each}
    for jf in sorted((Path(data_dir) / "sources" / "jobs").glob("*/job.json")):
        try:
            job = json.loads(jf.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        pid = job.get("pid")
        if job.get("status") not in ("running", "waiting") or not pid or pid in seen                 or not job_process(pid, jf.parent.name):
            continue
        try:
            p = psutil.Process(int(pid))
            tree = [p] + p.children(recursive=True)
            rss = cpu = 0.0
            for q in tree:
                try:
                    rss += q.memory_info().rss
                    ct = q.cpu_times()
                    cpu += ct.user + ct.system
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
            kind = re.sub(r"[^A-Za-z0-9_-]", "", str(job.get("kind") or ""))[:30]
            each.append({"program": f"jobrun {kind}".strip() + " (started by an earlier app run)", "cpu_s": cpu,
                         "rss_mb": rss / 2**20, "started": p.create_time(), "pid": p.pid, "earlier": True})
            jobs += len(tree)
            jobs_rss += rss
            seen.add(p.pid)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    vm = psutil.virtual_memory()
    try:
        free = psutil.disk_usage(str(data_dir)).free
    except OSError:
        free = None
    return {"app_rss_mb": me.memory_info().rss / 2**20, "app_cpu_pct": cpu_pct, "processes": jobs,
            "processes_rss_mb": jobs_rss / 2**20, "jobs": each, "ram_used_pct": vm.percent,
            "ram_available_gb": vm.available / 2**30, "cpus": psutil.cpu_count() or 0,
            "disk_free_gb": None if free is None else free / 2**30}


def program(argv) -> str:
    """Release 10.2: what a job process runs, as fixed words only: its module or script name, and for a job
    runner the job's kind; never its arguments (paths, investigation names, search terms)."""
    args = [str(a) for a in (argv or [])]
    if "-m" in args[1:]:
        i = args.index("-m", 1)
        mod = re.sub(r"[^A-Za-z0-9_.]", "", args[i + 1] if i + 1 < len(args) else "")[:60] or "python"
        if mod != "voyager.jobrun":
            return mod
        kind = None
        if i + 2 < len(args):
            try:
                kind = json.loads((Path(args[i + 2]) / "job.json").read_text(encoding="utf-8")).get("kind")
            except (OSError, ValueError, AttributeError):
                kind = None
        kind = re.sub(r"[^A-Za-z0-9_-]", "", str(kind or ""))[:30]
        return f"jobrun {kind}" if kind else "jobrun"
    for a in args[1:]:
        if a.lower().endswith(".py"):
            return re.sub(r"[^A-Za-z0-9_.-]", "", Path(a).name)[:60] or "script"
    return re.sub(r"[^A-Za-z0-9_.-]", "", Path(args[0]).stem)[:60] if args else "unknown"


def _group(name) -> str:
    """A thread's name without its number: the names are this program's and its libraries' fixed words."""
    g = re.sub(r"[-_ ]?\d+", "", str(name or ""))
    return re.sub(r"[^A-Za-z_ ().]", "", g)[:40] or "unnamed"


def threads() -> dict:
    """Release 10.1: the app's threads by name, how many and the CPU seconds each group used since the last beacon
    (a thread started since: all of its CPU). Threads Python did not start count as "native"."""
    import psutil
    cpu = {t.id: t.user_time + t.system_time for t in psutil.Process().threads()}
    names = {t.native_id: t.name for t in threading.enumerate()}
    out = {}
    for tid, s in cpu.items():
        g = out.setdefault(_group(names[tid]) if tid in names else "native", {"count": 0, "cpu_s": 0.0})
        g["count"] += 1
        g["cpu_s"] += max(0.0, s - _thread_cpu.get(tid, 0.0))
    _thread_cpu.clear()
    _thread_cpu.update(cpu)
    return out


def _ours(path: str) -> bool:
    try:
        p = Path(path).resolve()
        return p.is_relative_to(_ROOT) and not p.is_relative_to(_VENV)
    except (OSError, ValueError):
        return False


def _label(code) -> str:
    rel = Path(code.co_filename).resolve().relative_to(_ROOT).with_suffix("")
    return ".".join(rel.parts) + ":" + code.co_name


def hot_frames(seconds=2.0, every=0.05, busy_share=0.2) -> list:
    """Release 10.1: what the busy threads run. Samples every thread's stack for `seconds`; a thread is busy when
    it used at least `busy_share` of a CPU meanwhile. Returns [(our innermost functions, samples)], most sampled
    first: module:function of this program's code only (never values, paths or library internals)."""
    import psutil
    me = psutil.Process()
    before = {t.id: t.user_time + t.system_time for t in me.threads()}
    samples, own, t0 = [], threading.get_ident(), time.time()
    while time.time() - t0 < seconds:
        for ident, frame in sys._current_frames().items():
            if ident == own:
                continue
            chain, f = [], frame
            while f is not None and len(chain) < 3:
                if _ours(f.f_code.co_filename):
                    chain.append(_label(f.f_code))
                f = f.f_back
            if chain:
                samples.append((ident, " < ".join(chain)))
        time.sleep(every)
    span = max(time.time() - t0, 1e-6)
    after = {t.id: t.user_time + t.system_time for t in me.threads()}
    native = {t.ident: t.native_id for t in threading.enumerate()}
    busy = {i for i, n in native.items() if n in after and after[n] - before.get(n, 0.0) >= busy_share * span}
    return Counter(label for ident, label in samples if ident in busy).most_common()


def coverage(store) -> dict:
    """V7 per source: read (its family recognises at least 80% of the events), under the bar, no family, or a
    profile without parser metrics (made by a run older than Release 7), plus analyzer coverage counts (M0)."""
    import json
    from voyager import families
    from voyager.families import ledger
    no_analyzer: Counter = Counter()
    out = {"read": 0, "under": [], "no_family": [], "no_metrics": 0, "analyzed": 0, "no_analyzer": {}}
    for ps, raw in store.db.execute("SELECT pseudonym, profile_json FROM profiles WHERE kind='sourcetype'"):
        try:
            prof = json.loads(raw)
        except ValueError:
            continue
        fam, fams = prof.get("family"), prof.get("families") or {}
        if not isinstance(fam, dict) or not fams:
            out["no_metrics"] += 1
            continue
        raw_name = fam.get("name")
        fam_obj = families.get(raw_name) if isinstance(raw_name, str) and raw_name else None
        m = fams.get(fam_obj.name) if fam_obj is not None else None
        if not isinstance(m, dict):
            out["no_family"].append(ps)
            continue
        fname = fam_obj.name
        if ledger.is_analyzed(fname):
            out["analyzed"] += 1
        else:
            no_analyzer[fname] += 1
        n, rec = int(m.get("events") or 0), int(m.get("recognised") or 0)
        if n and rec >= BAR * n:
            out["read"] += 1
        else:
            out["under"].append((ps, fname, round(100 * rec / n) if n else 0))
    out["no_analyzer"] = dict(sorted(no_analyzer.items()))
    return out


def _investigation_sourcetypes(inv_root) -> set[str]:
    """Real sourcetype names pulled by any stored investigation (mapper.db, graph.db, or node.json). Local only."""
    root = Path(inv_root) if inv_root else None
    if not root or not root.is_dir():
        return set()
    from voyager.sources import coverage as cov_mod
    used: set[str] = set()
    cases = sorted(p for p in root.iterdir() if p.is_dir())
    delivery.stage('coverage')
    for d in cases:
        used.update(cov_mod.mapper_sources(d / 'entities' / 'mapper.db'))
        for _, _, ws in cov_mod._runs(d / 'graph.db'):
            for s in ws:
                for st, n in (s.get("sourcetypes") or {}).items():
                    if st and st != "unknown" and int(n or 0) > 0:
                        used.add(str(st))
    delivery.stage('nodes')
    for d in cases:
        ed = d / "entities"
        if not ed.is_dir():
            continue
        for pat in ("*/node.json", "seeds/*/raw/*/node.json", "groups/*/raw/*/node.json"):
            for nf in ed.glob(pat):
                try:
                    st = json.loads(nf.read_text(encoding="utf-8")).get("sourcetype")
                except (OSError, ValueError, AttributeError):
                    continue
                if isinstance(st, str) and st and st != "unknown":
                    used.add(st)
    return used


def coverage_gaps(store, inv_root=None) -> list[dict]:
    """Rank profiled sourcetypes that pass (>= 80% recognised) yet still have coverage gaps:
    G1 unread (partly + not read >= 5% of events read),
    G2 empty identity fields (< 50% of recognised events while unmapped keys exist in recognised events),
    G3 dominant unmapped key (largest unmapped key count >= half of recognised events).
    Only numbers, fixed words, pseudonyms and canonical field names are returned."""
    from voyager import families
    used = _investigation_sourcetypes(inv_root)
    delivery.stage('profiles')
    ps_to_name = dict(store.db.execute("SELECT pseudonym, name FROM names WHERE kind='sourcetype'"))
    ps_to_issue = {ps: int(i) for ps, i in store.db.execute(
        "SELECT pseudonym, issue FROM reports WHERE issue IS NOT NULL")}
    rows: list[dict] = []
    for ps, raw in store.db.execute("SELECT pseudonym, profile_json FROM profiles WHERE kind='sourcetype'"):
        try:
            prof = json.loads(raw)
        except ValueError:
            continue
        fam, fams = prof.get("family"), prof.get("families") or {}
        if not isinstance(fam, dict) or not fams:
            continue
        fname = fam.get("name")
        fam_obj = families.get(fname) if fname else None
        m = fams.get(fname) if fam_obj is not None else None
        if not isinstance(m, dict):
            continue
        n, rec = int(m.get("events") or 0), int(m.get("recognised") or 0)
        if not n or rec < BAR * n:
            continue
        unread = max(0, n - rec)
        partly = min(max(0, int(m.get("partly") or 0)), unread)
        not_read = unread - partly
        g1 = unread * 20 >= n

        unmapped = {k: int(v or 0) for k, v in (m.get("unmapped") or {}).items() if int(v or 0) > 0}
        other_unmapped = max(0, int(m.get("other_unmapped") or 0))
        has_unmapped = bool(unmapped) or other_unmapped > 0
        max_unmapped = max(unmapped.values(), default=0)

        id_fields = fam_obj.identity_fields
        id_ev_types = getattr(fam_obj, "identity_field_event_types", None) or {}
        types_map = {str(k): int(v or 0) for k, v in (m.get("types") or {}).items() if int(v or 0) > 0}
        fill = m.get("fill") or {}
        empty_id = []
        eligible_id_fields = 0
        if rec and has_unmapped:
            for f in id_fields:
                elig_types = id_ev_types.get(f)
                if elig_types and types_map:
                    denom = sum(cnt for et, cnt in types_map.items() if et in elig_types)
                    if denom <= 0:
                        continue
                else:
                    denom = rec
                eligible_id_fields += 1
                if int(fill.get(f) or 0) * 2 < denom:
                    empty_id.append(f)
        g2 = bool(empty_id)
        g3 = rec > 0 and max_unmapped * 2 >= rec
        if not (g1 or g2 or g3):
            continue

        sig = prof.get("signatures")
        splunk_events_raw = int(sig.get("events") or 0) if isinstance(sig, dict) and sig.get("events") is not None else None
        g1_share = unread / n
        id_share = (len(empty_id) / eligible_id_fields) if eligible_id_fields else 0.0
        g3_share = (max_unmapped / rec) if g3 else 0.0
        weight = (splunk_events_raw or 0) * (g1_share + max(id_share, g3_share))
        in_inv = bool(ps_to_name.get(ps) in used)
        fver = m.get("version") if m.get("version") is not None else fam.get("version")
        rows.append({
            "pseudonym": ps,
            "issue": ps_to_issue.get(ps),
            "family": fam_obj.name,
            "version": int(fver) if fver is not None else None,
            "recognised_pct": round(100 * rec / n),
            "partly_pct": round(100 * partly / n),
            "not_read_pct": round(100 * not_read / n),
            "empty_identity": empty_id,
            "unmapped_count": len(unmapped),
            "other_unmapped": other_unmapped,
            "unmapped_max_pct": round(100 * max_unmapped / rec) if rec else 0,
            "in_investigation": in_inv,
            "splunk_events": splunk_events_raw,
            "weight": weight,
        })
    rows.sort(key=lambda r: (not r["in_investigation"], -r["weight"], r["pseudonym"]))
    return rows


def _job(j) -> dict:
    if not j:
        return {"status": "never"}
    st = j.get("stage") or {}
    at = None
    if st.get("stage") in _STAGES:                 # only this program's own stage names, with their counts
        at = st["stage"] + (f" {int(st['done']) + 1} of {int(st['total'])}"
                            if isinstance(st.get("done"), int) and isinstance(st.get("total"), int) else "")
    return {"status": j.get("status"), "started": j.get("started") or j.get("created"),
            "finished": j.get("ended"), "at": at}


def _updater_summary() -> dict:
    """Fixed-word summary of updater state (never raw error strings or paths)."""
    try:
        from voyager import updater
        info = updater.running_version()
        st = updater.status
        blk = str(st.get("blocked") or "").lower()
        blocked_kind = None
        if blk:
            if "local commits" in blk:
                blocked_kind = "diverged"
            elif "edited locally" in blk:
                blocked_kind = "local edits"
            elif "rolled back" in blk:
                blocked_kind = "rollback"
            elif "signed" in blk:
                blocked_kind = "unsigned"
            elif "upstream" in blk:
                blocked_kind = "no upstream"
            else:
                blocked_kind = "blocked"
        return {"sha": str(info.get("sha") or "")[:12], "behind": int(st.get("behind") or 0),
                "blocked": blocked_kind, "enabled": bool(st.get("enabled"))}
    except Exception:
        return {"sha": "", "behind": 0, "blocked": None, "enabled": False}


def _running_profiler_parsers(store, profiler) -> dict | None:
    """The parser versions actually running inside the active profiler process (if any)."""
    if not profiler or profiler.get("status") not in ("running", "waiting"):
        return None
    try:
        raw = store.get_meta("profiler_running")
        if raw:
            rec = json.loads(raw)
            if isinstance(rec, dict) and isinstance(rec.get("parsers"), dict):
                pid = rec.get("pid")
                from voyager.jobrun import pid_alive
                if not pid or pid_alive(pid):
                    return rec["parsers"]
    except (ValueError, TypeError):
        pass
    meta = profiler.get("meta") or {}
    pv = meta.get("parser_versions")
    return pv if isinstance(pv, dict) else None


def snapshot(store, data_dir, profiler=None, poster=None, session=None, stale_parsers=None, now=None,
             inv_root=None) -> dict:
    from voyager import families
    cur_parsers = families.versions()
    queue = {}
    for (status, n) in store.db.execute("SELECT status, COUNT(*) FROM outbox GROUP BY status"):
        queue[status] = n
    pending_stale = sum(1 for e in store.outbox(["pending"]) if store.stale(e["pseudonym"], cur_parsers))
    reported = store.db.execute("SELECT COUNT(*) FROM reports WHERE issue IS NOT NULL").fetchone()[0]
    upd = _updater_summary()
    inv_dir = Path(inv_root) if inv_root is not None else Path(data_dir) / "investigations"
    at = now or time.time()
    delivery.stage('resources')
    usage = resources(data_dir)
    delivery.stage('profiles')
    return {"at": at, "version": version(), "code_sha": upd["sha"], "updater": upd,
            "parsers": cur_parsers, "profiler_parsers": _running_profiler_parsers(store, profiler),
            "resources": usage, "session": session, "profiler": _job(profiler),
            "poster": _job(poster), "inventory_at": float(store.get_meta("inventory_at") or 0),
            "stale_parsers": stale_parsers, "queue": queue, "pending_stale": pending_stale,
            "reported": reported, "coverage": coverage(store), "coverage_gaps": coverage_gaps(store, inv_dir)}


def _num(v, fmt="{:,.0f}"):
    return "n/a" if v is None else fmt.format(v)


def _age(t, now):
    if not t:
        return "never"
    try:
        s = max(0, now - float(t))
    except (TypeError, ValueError):
        try:                                     # jobs record their start as an ISO date in local time
            from datetime import datetime
            s = max(0, now - datetime.fromisoformat(str(t)).timestamp())
        except ValueError:
            return "unknown"
    return f"{s / 60:.0f} min ago" if s < 7200 else f"{s / 3600:.1f} h ago" if s < 172800 else f"{s / 86400:.0f} days ago"


def _yes(v):
    return "unknown" if v is None else "yes" if v else "no"


def render(snap: dict) -> str:
    now, r, c, q = snap["at"], snap["resources"], snap["coverage"], snap["queue"]
    total = c["read"] + len(c["under"]) + len(c["no_family"]) + c["no_metrics"]
    sha = snap.get("code_sha") or ""
    ver_label = f"{snap['version']} ({sha})" if sha else snap["version"]
    lines = [MARKER, f"## {TITLE}", "",
             f"Updated {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(now))} by Voyager {ver_label}. "
             "The app rewrites this issue every hour while posting is on.", "",
             "### Resources", "", "| Measure | Value |", "| --- | --- |",
             f"| App memory | {_num(r['app_rss_mb'], '{:,.0f} MB')} |",
             f"| App CPU, average since the last beacon | {_num(r['app_cpu_pct'], '{:.1f} %')} |",
             f"| Job processes running | {r['processes']} ({_num(r['processes_rss_mb'])} MB) |",
             f"| Machine RAM used | {_num(r['ram_used_pct'], '{:.0f} %')} ({_num(r['ram_available_gb'], '{:.1f}')} GB "
             f"available, {r['cpus']} CPUs) |",
             f"| Free disk where the data is | {_num(r['disk_free_gb'], '{:.1f} GB')} |", "",
             "### Areas", "", "| Area | State |", "| --- | --- |",
             f"| Splunk session | {'active' if snap['session'] else 'none' if snap['session'] is not None else 'unknown'} |"]
    for name in ("profiler", "poster"):
        j = snap[name]
        state = j["status"] if j["status"] == "never" else (
            f"{j['status']}, started {_age(j['started'], now)}"
            + (f", finished {_age(j['finished'], now)}" if j.get("finished") else "")
            + (f", at {j['at']}" if j.get("at") and j["status"] == "running" else ""))
        lines.append(f"| {name.capitalize()} | {state} |")
    pending_stale = int(snap.get("pending_stale") or 0)
    outbox_parts = []
    for s, n in sorted(q.items()):
        part = f"{n} {s}"
        if s == "pending" and pending_stale:
            part += f" ({pending_stale} waiting for re-profile)"
        outbox_parts.append(part)
    fmt_p = lambda d: ", ".join(f"{k} v{v}" for k, v in sorted(d.items()))
    parsers_str = fmt_p(snap["parsers"])
    prof_p = snap.get("profiler_parsers")
    if isinstance(prof_p, dict) and prof_p != snap["parsers"]:
        parsers_str += f" (running profiler: {fmt_p(prof_p)})"
    lines += [f"| Last inventory | {_age(snap['inventory_at'], now)} |",
              f"| Parsers changed since the last run | {_yes(snap['stale_parsers'])} |",
              f"| Outbox | {', '.join(outbox_parts) or 'empty'} |",
              f"| Sources with an issue | {snap['reported']} |",
              f"| Parsers | {parsers_str} |"]
    upd = snap.get("updater") or {}
    if upd.get("blocked"):
        lines.append(f"| Updater | blocked ({upd['blocked']}) |")
    elif upd.get("behind"):
        lines.append(f"| Updater | {upd['behind']} commit(s) behind |")
    lines.append("")
    if r.get("jobs"):
        lines += ["### Job processes", "", "| Program | CPU since it started | Memory | Started |",
                  "| --- | --- | --- | --- |"]
        lines += [f"| {j['program']} | {_num(j['cpu_s'], '{:,.0f} s')} | {_num(j['rss_mb'], '{:,.0f} MB')} | "
                  f"{_age(j['started'], now)} |" for j in sorted(r["jobs"], key=lambda j: -j["cpu_s"])]
        lines.append("")
    if snap.get("threads"):
        lines += ["### Threads", "", "| Thread | Count | CPU since the last beacon |", "| --- | --- | --- |"]
        lines += [f"| {name} | {g['count']} | {_num(g['cpu_s'], '{:,.0f} s')} |"
                  for name, g in sorted(snap["threads"].items(), key=lambda x: (-x[1]["cpu_s"], x[0]))]
        lines.append("")
    if snap.get("hot") is not None:
        lines += ["Busy code (stack samples of the threads using at least a fifth of a CPU): "
                  + (", ".join(f"`{f}` {n}" for f, n in snap["hot"]) or "none"), ""]
    lines += ["### Parser coverage (sourcetypes)", "",
              f"{total} profiled: {c['read']} read (at least {round(BAR * 100)}% of events recognised), "
              f"{len(c['under'])} under that, {len(c['no_family'])} with no family, "
              f"{c['no_metrics']} without parser metrics yet."]
    from voyager import families
    known_fams = {f.name for f in families.FAMILIES}
    no_an = {fn: int(cnt) for fn, cnt in (c.get("no_analyzer") or {}).items() if fn in known_fams and int(cnt) > 0}
    no_an_total = sum(no_an.values())
    fam_matched = int(c.get("analyzed") or 0) + no_an_total
    if fam_matched:
        lines.append(
            f"Analyzer coverage: {int(c.get('analyzed') or 0)} of {fam_matched} family-matched source(s) "
            "have a compatible analyzer."
        )
        if no_an_total:
            by_fam = ", ".join(f"{fn} {cnt}" for fn, cnt in sorted(no_an.items()))
            lines.append(f"Parsed, no analyzer yet: {no_an_total} source(s) ({by_fam}).")
        else:
            lines.append("Parsed, no analyzer yet: 0 sources.")
    under_known = [(ps, fam, pct) for ps, fam, pct in c["under"] if fam in known_fams]
    if under_known:
        lines += ["", "Under the bar: " + ", ".join(f"`{ps}` ({fam} {pct}%)" for ps, fam, pct in sorted(under_known))]
    if c["no_family"]:
        lines += ["", "No family: " + ", ".join(f"`{ps}`" for ps in sorted(c["no_family"]))]
    gaps = snap.get("coverage_gaps") or []
    lines += ["", "### Coverage gaps", ""]
    if not gaps:
        lines.append("None")
    else:
        lines += [
            "| Rank | Source | Issue | Family | Recognised | Partly | Not read | Empty identity fields | "
            "Unmapped keys | In investigation | Splunk events |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
        for rank, g in enumerate(gaps, 1):
            issue_s = f"#{g['issue']}" if g.get("issue") else "-"
            fam_s = f"{g['family']} v{g['version']}" if g.get("version") is not None else str(g["family"])
            empty_s = ", ".join(g["empty_identity"]) if g.get("empty_identity") else "-"
            uc = int(g.get("unmapped_count") or 0)
            upct = int(g.get("unmapped_max_pct") or 0)
            unm_s = f"{uc}+ ({upct}%)" if g.get("other_unmapped") else f"{uc} ({upct}%)"
            inv_s = "yes" if g.get("in_investigation") else "no"
            ev_s = _num(g.get("splunk_events"))
            lines.append(
                f"| {rank} | `{g['pseudonym']}` | {issue_s} | {fam_s} | {g['recognised_pct']}% | "
                f"{g['partly_pct']}% | {g['not_read_pct']}% | {empty_s} | {unm_s} | {inv_s} | {ev_s} |"
            )
    return "\n".join(lines) + "\n"


def send(store, gh, body: str, log=None) -> int:
    """Rewrite this install's beacon issue, making it the first time (or when it was deleted). Returns its number."""
    log = log or (lambda m: None)
    number = store.get_meta("beacon_issue")
    if number:
        try:
            gh.edit_issue(int(number), body)
            return int(number)
        except PostError as x:
            if x.status not in (404, 410):
                raise
            log(f"beacon issue #{number} is gone; making a new one")
    number = gh.create_issue(TITLE, body)
    store.set_meta("beacon_issue", str(number))
    return number
