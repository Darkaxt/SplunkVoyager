"""
A transform or machine job: search Splunk from an entity and turn the events into facts, window by window.

    python -m voyager.transform_job --inv DIR --run RUN --kind ip --transform anywhere \
        --earliest=-7d --latest=now [--machine two-hops] [--base URL ...] -- 198.51.100.23

The exporter runs in this process (newest window first, growing windows, search-disk margin) and hands each
window's pages to a GraphSink, which folds them into facts in memory and ingests the window into graph.db in one
transaction: no raw event is written to disk (Stage 4.3, W5). graph/runs/<run>/<search> keeps only the query and
the exporter's manifest. Killed and started again, the exporter resumes its manifest and windows already in
graph.db are skipped, so nothing is counted twice.

A machine runs its steps in order: each step searches the entities the previous step found (only the kinds the
step takes, never one already searched), up to the machine's depth.
"""
import argparse
import sys
from collections import Counter
from pathlib import Path

from voyager import progress
from voyager import pivot_graph
from voyager import pull, transforms
from voyager.graph import store as gstore
from voyager.graph.entities import KINDS, canonical
from voyager.graph.extract import EXCERPT, fold_into, folded, summarize


def log(msg):
    print(msg, flush=True)


def _spl_hash(spl):
    import hashlib
    return hashlib.sha256(spl.strip().encode("utf-8")).hexdigest()


FACT_KINDS = {"service": "account", "object": "file"}   # V8: family fact kinds graph.db has not
FAMILY_PROBE = 1000      # rows of a sourcetype every family parser reads; then only the one that read them, or none


class GraphSink:
    """The exporter's window sink for one search (voyager.pull protocol): each page's events are folded into the
    window's facts in memory (one row per relation, never per event) and the window is ingested into graph.db in
    one transaction when its last page is in. graph.db's window row is the done mark, so a window already there is
    neither fetched nor counted again; a window cut short is folded again from its first page."""

    def __init__(self, st, sub, seeds, spl_hash):
        from voyager import analyzers
        self.st, self.sub, self.seeds, self.spl_hash = st, sub, seeds, spl_hash
        self.window, self.agg, self.per_st, self.parsed = None, {}, Counter(), Counter()
        self.analyzers = [a for a in analyzers.installed().values() if not a.broken]
        self.fields = analyzers.allowlist_setting()
        self.fam_memo = {}                       # sourcetype -> [rows probed, Counter(family)] | family | False

    def done(self, n):
        return self.st.window_done(self.sub, n)

    def begin(self, w):
        self.window, self.agg, self.per_st, self.parsed = w, {}, Counter(), Counter()

    def rows(self, rows):
        rows = [r for r in rows if isinstance(r, dict)]
        fold_into(self.agg, self.per_st, rows, self.seeds, self.window.get("earliest"))
        from voyager.analyzers import trusted_view
        for r in rows:          # parsed: an analyzer's or a family's parser understood it (P5, L5, coverage)
            by_analyzer = self.analyzers and any(self._parses(a, trusted_view(r, self.fields)) for a in self.analyzers)
            fam = self._family(r)                # V8: its facts go into the window even when an analyzer read it
            if by_analyzer or fam:
                self.parsed[str(r.get("sourcetype") or "")] += 1

    def _family(self, r):
        """L5 at a bounded cost: a sourcetype's first FAMILY_PROBE rows go through every family parser; after
        them only the family that read the most of them is tried, and a sourcetype none read is not tried again.
        V8: the facts of a recognised row are added to the window. Returns the family's name or None."""
        from voyager import families
        st = str(r.get("sourcetype") or "")
        m = self.fam_memo.get(st)
        if m is False:
            return None
        try:
            if isinstance(m, str):
                fam, f = families.read(r, m)
            else:
                m = self.fam_memo.setdefault(st, [0, Counter()])
                fam, f = families.read(r)
            if fam is not None:
                t = pivot_graph.to_epoch(r.get("_time"))
                self._add_facts(fam, fam.facts(f), r, t if t is not None else (self.window or {}).get("earliest"))
        except Exception as e:                   # one odd row: not parsed, the window goes on
            if not getattr(self, "_fam_err", False):
                self._fam_err = True
                log(f"  family parsers: a row failed ({type(e).__name__}: {e}); such rows count as not parsed")
            return None
        name = fam.name if fam is not None else None
        if not isinstance(m, str):
            m[0] += 1
            if name:
                m[1][name] += 1
            if m[0] >= FAMILY_PROBE:
                self.fam_memo[st] = m[1].most_common(1)[0][0] if m[1] else False
        return name

    def _add_facts(self, fam, facts, r, t):
        """V8: a family's facts of one row, folded into the window like the other facts (one row per relation);
        kinds graph.db has not are mapped (FACT_KINDS) and a value that is not a valid entity is dropped."""
        excerpt = None
        for k1, v1, rel, k2, v2 in facts:
            k1, k2 = FACT_KINDS.get(k1, k1), FACT_KINDS.get(k2, k2)
            if k1 not in KINDS or k2 not in KINDS:
                continue
            a, b = canonical(k1, v1), canonical(k2, v2)
            if a is None or b is None or (k1, a) == (k2, b):
                continue
            if excerpt is None:
                raw = r.get("_raw") or ""
                excerpt = pivot_graph.redact(raw if isinstance(raw, str) else str(raw))[:EXCERPT]
            k = ((k1, a), (k2, b), rel, r.get("index") or "", r.get("sourcetype") or "", fam.name, str(fam.version))
            row = self.agg.get(k)
            if row is None:
                self.agg[k] = [1, t, t, excerpt]
            else:
                row[0] += 1
                if t is not None and (row[1] is None or t < row[1]):
                    row[1] = t
                if t is not None and (row[2] is None or t > row[2]):
                    row[2], row[3] = t, excerpt

    def _parses(self, a, event):
        try:
            return a.parses(event)
        except Exception as e:                   # a plugin's bug: reported, then it is left out of this search
            log(f"  analyzer {a.name}: parses failed ({type(e).__name__}: {e})")
            self.analyzers = [b for b in self.analyzers if b is not a]
            return False

    def commit(self, w, records):
        facts = folded(self.agg)
        summary = summarize(self.per_st, sum(self.parsed.values()), +self.parsed)
        self.window, self.agg, self.per_st, self.parsed = None, {}, Counter(), Counter()
        self.st.ingest_window(self.sub, {"n": w["n"], "earliest": w.get("earliest"), "latest": w.get("latest")},
                              self.spl_hash, facts, summary)
        log(f"  window {w['n']}: {summary['events']:,} events -> {len(facts):,} facts")

    def abort(self, w):
        self.window, self.agg, self.per_st, self.parsed = None, {}, Counter(), Counter()


def run_search(a, st, sub, run_dir, spl, seeds):
    """One search, newest window first, each window analysed in this process as it arrives (no raw file): its facts
    are in graph.db before the next window is read. run_dir keeps only the query and the exporter's manifest (job
    ids, to resume). Returns the exporter's exit code."""
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "query.spl").write_text(spl, encoding="utf-8")
    sink = GraphSink(st, sub, seeds, _spl_hash(spl))
    try:
        return pull.run_pull(pull.session(a.base, a.locale), spl, run_dir, a.earliest, a.latest, sink, chunk=a.chunk,
                             max_chunk=a.max_chunk, grow=True, quota_mb=a.quota_mb, max_jobs=a.max_jobs, app=a.app,
                             poll=a.poll)
    except Exception as e:                       # a lost connection or a bad window: the next search still runs
        log(f"  the search stopped: {type(e).__name__}: {e}")
        return 1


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
        from voyager import voyager_settings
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
                    progress.stage(f"Step {i + 1}/{depth}: {t['label']} on {len(group)} {kind} value(s)")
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
