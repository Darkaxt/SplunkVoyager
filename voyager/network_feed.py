"""Bridge between the Splunk exporter and Payload Analyzer.

  build_query(...)                         SPL: your base search + optional extraction + the request aggregation
  python network_feed.py merge EXPORT_DIR -o requests.jsonl
        merges the per-window results of an export run into one line per (site, uri_path, uri_query):
        counts summed, first/last time kept, sources/statuses/actions united, times written in UTC
  python network_feed.py analyse requests.jsonl -o analysis.json
        Payload Analyzer in two stages (decode to a JSON Lines intermediate, then analyse it as a stream):
        the same result as its `pipeline` command, which loads its whole intermediate into memory at once
        and runs out of memory on large web logs
  python network_feed.py view analysis.json
        analysis.view.json: what the HTML report and the attack map are built from (all of a small analysis; a
        selection of a large one, with the totals of all of it), then analysis.json is compressed to .gz
  python network_feed.py iocs analysis.json -o findings      (a folder: one file per list and summary.json)
        attack sources, callback hosts/URLs and targets from Payload Analyzer's output, ranked by requests
  python network_feed.py stream RUN_DIR --query @query.spl --earliest -7d [--chunk 1d]
        newest first, each window analysed as it comes; only the groups with a payload, response-size samples
        and credentials are kept (RUN_DIR/stream.db), and the results are rebuilt while it runs (no export kept)
  python network_feed.py refresh RUN_DIR
        rebuild such a run's analysis, attack store, report and findings from its stream.db
  python network_feed.py stats analysis.json
        what an analysis is made of, by category, site, parameter and source
"""

import argparse
import sys
from pathlib import Path

from voyager.network.query import (  # noqa: F401  (re-exported for callers and tests)
    FIELDS, FIELD_RE, SIZE_FIELDS, SIZE_SUMS, _epoch, _list, _num, _size_eval, _utc, build_query,
)
from voyager.network.merge import (  # noqa: F401  (re-exported for callers and tests)
    MERGE_BUCKET_ROWS, _RequestsOut, _add, _aggregate_bucket, _bucket_of, _expected_rows, _group_row, _info_path,
    _key, _new_group, _rows, _spread_parts, _write_groups, compress_requests, find_requests_file, merge,
    requests_info,
)
from voyager.network.report import (  # noqa: F401  (re-exported for callers and tests)
    NOT_ATTACK, REPORT_UNITS, VIEW_END, VIEW_START, _attack_cats, _full_name, _iter_compact, _kind,
    _masked_display, _net, _open_text, _phase_class, _rb, _remap_lines, _replace_all, _report_scope, _requests_for,
    _view_name, _water, iocs, iter_analysis, stats, view,
)
from voyager.network.runner import (  # noqa: F401  (re-exported for callers and tests)
    DONE_PARAMS, FULL_FACTOR, MATCHED_FACTOR, PROGRESS, SUM_META, _Progress, _analyse_once, _determined_path,
    _finish_slice, _mem, _merge_slices, _run_slices, _run_tee, _sha256, _split_requests, analyse, memory_plan,
)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("merge")
    m.add_argument("export_dir")
    m.add_argument("-o", "--output", required=True)
    an = sub.add_parser("analyse", help="run Payload Analyzer on merged requests without loading everything at once")
    an.add_argument("requests")
    an.add_argument("-o", "--output", required=True)
    an.add_argument("--low-memory", action="store_true",
                    help="matched parameters only: much less memory, same attack findings, series only over them")
    i = sub.add_parser("iocs")
    i.add_argument("analysis")
    i.add_argument("-o", "--output", required=True)
    v = sub.add_parser("view", help="the part of an analysis the HTML report and the attack map are built from")
    v.add_argument("analysis")
    v.add_argument("-o", "--output")
    v.add_argument("--budget", type=int, help=f"attack payloads kept (default VOYAGER_REPORT_UNITS or {REPORT_UNITS:,})")
    v.add_argument("--keep-plain", action="store_true", help="do not compress the full analysis afterwards")
    cz = sub.add_parser("compress", help="requests.jsonl -> requests.jsonl.gz (what every step reads since 2026-12-01)")
    cz.add_argument("requests")
    st = sub.add_parser("stats", help="what an analysis is made of (reads it element by element, any size)")
    st.add_argument("analysis")
    st.add_argument("--top", type=int, default=15)
    sm = sub.add_parser("stream", help="pull newest first and analyse each window as it comes (no export kept)")
    sm.add_argument("run_dir")
    sm.add_argument("--query", required=True, help="the SPL, or @file")
    sm.add_argument("--earliest", required=True)
    sm.add_argument("--latest", default="now")
    sm.add_argument("--chunk")
    sm.add_argument("--base")
    sm.add_argument("--locale")
    sm.add_argument("--app")
    sm.add_argument("--max-jobs", type=int, default=2)
    sm.add_argument("--quota-mb", type=int, default=0)
    sm.add_argument("--poll", type=float, default=15)
    rf = sub.add_parser("refresh", help="rebuild a window-by-window run's analysis from its stream.db")
    rf.add_argument("run_dir")
    q = sub.add_parser("query", help="print the SPL for a base search")
    q.add_argument("base")
    q.add_argument("--extract", default="")
    for f in FIELDS:
        q.add_argument(f"--{f.replace('_', '-')}", dest=f, default=f)
    for f, dflt in SIZE_FIELDS.items():
        q.add_argument(f"--{f.replace('_', '-')}", dest=f, default=dflt,
                       help=f"size fields, first present wins (default {dflt}; '-' = none)")
    a = ap.parse_args()
    from contextlib import nullcontext
    from voyager import memguard, workslot

    def _run_heavy(path_hint, fn):
        with workslot.heavy_slot(workslot.infer_slot_dir(path_hint), kind="network"):
            guard_cm = memguard.MemoryGuard() if memguard.current() is None else nullcontext()
            with guard_cm:
                return fn()

    if a.cmd == "merge":
        _run_heavy(Path(a.output).resolve().parent, lambda: merge(a.export_dir, a.output))
    elif a.cmd == "analyse":
        _run_heavy(Path(a.output).resolve().parent, lambda: analyse(a.requests, a.output, a.low_memory))
    elif a.cmd == "iocs":
        _run_heavy(Path(a.output).resolve().parent, lambda: iocs(a.analysis, a.output))
    elif a.cmd == "stats":
        stats(a.analysis, a.top)
    elif a.cmd == "compress":
        _run_heavy(Path(a.requests).resolve().parent, lambda: compress_requests(a.requests))
    elif a.cmd == "view":
        _run_heavy(Path(a.analysis).resolve().parent, lambda: view(a.analysis, a.output, a.budget, not a.keep_plain))
    elif a.cmd in ("stream", "refresh"):
        from voyager import network_stream
        if a.cmd == "refresh":
            network_stream.refresh(a.run_dir)
            return
        query = Path(a.query[1:]).read_text(encoding="utf-8") if a.query.startswith("@") else a.query
        sys.exit(network_stream.stream(a.run_dir, query, a.earliest, a.latest, a.chunk, base=a.base, locale=a.locale,
                                       app=a.app, max_jobs=a.max_jobs, quota_mb=a.quota_mb, poll=a.poll))
    else:
        print(build_query(a.base, a.extract, {f: getattr(a, f) for f in (*FIELDS, *SIZE_FIELDS)}))


if __name__ == "__main__":
    main()
