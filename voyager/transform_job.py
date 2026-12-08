"""
A transform or machine job: search Splunk from an entity and turn the events into facts, window by window.

    python voyager/transform_job.py --inv DIR --run RUN --kind ip --transform anywhere \
        --earliest=-7d --latest=now [--machine two-hops] [--base URL ...] -- 198.51.100.23

The exporter runs as a child (newest window first, growing windows, search-disk margin) into
graph/runs/<run>/<search>/export. Every 2 s the job reads its manifest and ingests each finished window into
graph.db in one transaction, then deletes the window's raw file: no raw event outlives its window. Killed and
started again, the exporter resumes its manifest and windows already in graph.db are skipped (their leftover raw
file is deleted), so nothing is counted twice.

A machine runs its steps in order: each step searches the entities the previous step found (only the kinds the
step takes, never one already searched), up to the machine's depth.
"""
import argparse
import json
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pivot_graph  # noqa: E402
from voyager import transforms  # noqa: E402
from voyager.graph import store as gstore  # noqa: E402
from voyager.graph.entities import canonical  # noqa: E402
from voyager.graph.extract import facts_from_event, summarize  # noqa: E402

MANIFEST_POLL_S = 2


def log(msg):
    print(msg, flush=True)


def _spl_hash(spl):
    import hashlib
    return hashlib.sha256(spl.strip().encode("utf-8")).hexdigest()


def _window_facts(part, seeds, window):
    """Read one window's raw file once and fold its facts per relation and source (memory: one row per relation)."""
    agg, per_st = {}, Counter()
    if part.is_file():
        with open(part, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(ev, dict):
                    continue
                per_st[str(ev.get("sourcetype") or "")] += 1
                for f in facts_from_event(ev, seeds):
                    t = f.first if f.first is not None else window.get("earliest")
                    k = (f.src, f.dst, f.rel, f.index, f.sourcetype, f.parser, f.parser_version)
                    r = agg.get(k)
                    if r is None:
                        agg[k] = [1, t, t, f.excerpt]
                    else:
                        r[0] += 1
                        if t is not None and (r[1] is None or t < r[1]):
                            r[1] = t
                        if t is not None and (r[2] is None or t > r[2]):
                            r[2], r[3] = t, f.excerpt          # keep the newest event's excerpt
    facts = [gstore.Fact(src=s, dst=d, rel=rel, count=c, first=a, last=b, index=i, sourcetype=st, parser=p,
                         parser_version=pv, excerpt=x)
             for (s, d, rel, i, st, p, pv), (c, a, b, x) in agg.items()]
    return facts, per_st


def ingest_ready(st, sub, export_dir, seeds, spl_hash):
    """Ingest every finished window of the exporter's manifest that graph.db doesn't have yet. Returns how many."""
    try:
        man = json.loads((export_dir / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return 0                                  # not written yet, or being replaced: next poll
    n = 0
    for w in man.get("windows", []):
        if w.get("state") != "done":
            continue
        part = export_dir / (w.get("file") or f"part-{int(w['n']):04d}.jsonl")
        if not st.window_done(sub, w["n"]):
            facts, per_st = _window_facts(part, seeds, w)
            summary = summarize(per_st, 0)
            if not part.is_file() and w.get("records"):
                summary["note"] = "raw file missing: window not analysed"
            st.ingest_window(sub, {"n": w["n"], "earliest": w.get("earliest"), "latest": w.get("latest")}, spl_hash,
                             facts, summary)
            n += 1
            log(f"  window {w['n']}: {summary['events']:,} events -> {len(facts):,} facts")
        part.unlink(missing_ok=True)              # after the commit: a kill in between only leaves a file to delete
    return n


def run_search(a, st, sub, run_dir, spl, seeds):
    """One exporter child for one SPL; ingest its windows while it runs. Returns the exporter's exit code."""
    export_dir = run_dir / "export"
    export_dir.mkdir(parents=True, exist_ok=True)
    qfile = run_dir / "query.spl"
    qfile.write_text(spl, encoding="utf-8")
    h = _spl_hash(spl)
    cmd = [sys.executable, str(ROOT / "splunk_export.py")]
    if a.base:
        cmd += ["--base", a.base]
    if a.locale:
        cmd += ["--locale", a.locale]
    cmd += ["run", f"@{qfile}", "--out-dir", str(export_dir), f"--earliest={a.earliest}", f"--latest={a.latest}",
            "--chunk", a.chunk, "--newest-first", "--grow", "--max-chunk", a.max_chunk, "--no-pack", "-f", "jsonl",
            "--quota-mb", str(a.quota_mb), "--poll", str(a.poll), "--max-jobs", str(a.max_jobs)]
    if a.app:
        cmd += ["--app", a.app]
    proc = subprocess.Popen(cmd, cwd=str(ROOT))
    try:
        while True:
            rc = proc.poll()
            ingest_ready(st, sub, export_dir, seeds, h)
            if rc is not None:
                return rc
            time.sleep(MANIFEST_POLL_S)
    finally:
        if proc.poll() is None:                   # this job was stopped or failed: don't leave the exporter running
            proc.terminate()
            try:
                proc.wait(15)
            except subprocess.TimeoutExpired:
                proc.kill()


def parse(argv):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--inv", required=True, help="investigation folder (graph.db and graph/runs go here)")
    p.add_argument("--run", required=True)
    p.add_argument("--kind", required=True)
    p.add_argument("--transform", default="")
    p.add_argument("--machine", default="")
    p.add_argument("--earliest", required=True)
    p.add_argument("--latest", default="now")
    p.add_argument("--base")
    p.add_argument("--locale")
    p.add_argument("--app")
    p.add_argument("--max-jobs", type=int, default=2)
    p.add_argument("--quota-mb", type=int, default=None, help="default: the splunk_quota_mb setting")
    p.add_argument("--chunk", default="1h", help="first (newest) window; each next one doubles")
    p.add_argument("--max-chunk", default="1d")
    p.add_argument("--poll", type=int, default=5, help="seconds between the exporter's Splunk status checks")
    p.add_argument("--transforms-dir", default=None, help="in-house transforms (default: the transforms_dir setting)")
    p.add_argument("values", nargs="+")
    a = p.parse_args(argv)
    if a.quota_mb is None:
        import voyager_settings
        a.quota_mb = int(voyager_settings.load().get("splunk_quota_mb") or 0)
    return a


def main(argv=None):
    a = parse(argv)
    reg = transforms.load(a.transforms_dir)
    for e in reg.errors:
        log(f"(in-house transforms: {e})")
    if a.machine:
        m = reg.machine(a.machine)
        steps, depth = m["steps"], m["depth"]
    else:
        reg.spl(a.transform, a.kind, ["x"])       # unknown transform or kind: KeyError before anything runs
        steps, depth = [{"transform": a.transform, "kinds": ["*"]}], 1
    inv = Path(a.inv)
    st = gstore.open_store(inv / "graph.db")
    rc_all = 0
    try:
        frontier = [(a.kind, v) for v in a.values]
        searched = {(k, canonical(k, v) or v) for k, v in frontier}
        for i in range(depth):
            step = steps[min(i, len(steps) - 1)]
            t = reg.transforms[step["transform"]]
            take = lambda k: ("*" in step["kinds"] or k in step["kinds"]) and ("*" in t["kinds"] or k in t["kinds"])
            todo = sorted({(k, v) for k, v in frontier if take(k)})
            if not todo:
                log(f"Step {i + 1}: nothing new to search")
                break
            subs = []
            for kind in sorted({k for k, _ in todo}):
                vals = [v for k, v in todo if k == kind]
                for g in range(0, len(vals), pivot_graph.GROUP_MAX):      # one search per group: no value dropped
                    group = vals[g:g + pivot_graph.GROUP_MAX]
                    sub = f"{a.run}.s{i}.{kind}.{g // pivot_graph.GROUP_MAX}"
                    spl = reg.spl(step["transform"], kind, group)
                    seeds = [(kind, canonical(kind, v) or v) for v in group]
                    st.set_run_meta(sub, {"run": a.run, "step": i, "transform": step["transform"],
                                          "machine": a.machine or None, "kind": kind, "values": group,
                                          "earliest": a.earliest, "latest": a.latest, "spl": spl})
                    log(f"Step {i + 1}/{depth}: {t['label']} on {len(group)} {kind} value(s)")
                    rc = run_search(a, st, sub, inv / "graph" / "runs" / a.run / sub.split(".", 1)[1], spl, seeds)
                    if rc:
                        log(f"  the search ended with code {rc}; facts of its finished windows are kept")
                        rc_all = rc_all or rc
                    subs.append(sub)
            found = set()
            for sub in subs:
                found.update(st.run_entities(sub))
            searched |= {(k, canonical(k, v) or v) for k, v in todo}
            frontier = sorted(found - searched)
        log(f"Done: graph version {st.version()}")
    finally:
        st.close()
    return rc_all


if __name__ == "__main__":
    sys.exit(main())
