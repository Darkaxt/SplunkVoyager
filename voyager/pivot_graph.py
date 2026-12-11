#!/usr/bin/env python3
"""
pivot_graph.py - IOC pivot graph with an animated timeline, built from Splunk exports.

  1. seed    Stage 1 in Splunk: hourly counts of an IOC by index/sourcetype (cheap), then
             raw pulls (_time, _raw, host only) for every index/sourcetype under a size
             threshold. Both run through splunk_export.py: resumable, sleep-proof.
  2. build   Everything else on the laptop: entity extraction (IPs, URLs, domains, emails,
             accounts, hosts), binning, graph, one self-contained HTML file.
  3. status  What a case folder holds.

Expanding a node = seeding the case again with that entity.

Examples
  python pivot_graph.py seed cases\\acct "<ACCOUNT>" --earliest 2026-10-15 --latest 2026-11-16
  python pivot_graph.py build cases\\acct -o cases\\acct\\graph.html
  python pivot_graph.py seed cases\\acct "10.1.2.3" --earliest 2026-10-20 --latest 2026-10-23
  python pivot_graph.py build cases\\acct --sanitize -o graph_shareable.html
"""
import argparse
import csv
import importlib.util
import glob
import hashlib
import time
import html
import json
import os
import shutil
import re
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, quote_plus, unquote, unquote_plus, urlparse

HERE = Path(__file__).resolve().parents[1]          # the repository root
from voyager import progress  # noqa: E402
from voyager import exportfiles  # noqa: E402  (export folders: part files or export.zip)
from voyager.htmlsafe import json_for_script  # noqa: E402
from voyager import common  # noqa: E402
from voyager.common import spl_quote  # noqa: E402,F401
from voyager import voyager_settings as _vs  # noqa: E402  (shared with the Voyager web app: data/settings.json)
SETTINGS = _vs.load()
EXPORTER = HERE / "voyager" / "splunk_export.py"
BIN = 3600  # base bin: 1 hour

csv.field_size_limit(min(sys.maxsize, 2 ** 31 - 1))


# =========================================================================== helpers
def slug(s, n=60):
    s = re.sub(r"[^A-Za-z0-9._-]+", "_", str(s)).strip("_")
    return (s[:n] or "x")


def to_epoch(v):
    return common.to_epoch(v, naive="local")


def variants(s):
    """Encodings of an IOC to search together: as given, URL-decoded, URL-/form-/double-encoded."""
    out, seen = [], set()

    def add(label, v):
        if v and v.lower() not in seen:
            seen.add(v.lower())
            out.append((label, v))
    add("as given", s)
    base = unquote(s)
    add("url-decoded", base)
    if "+" in s:
        add("form-decoded", unquote_plus(s))
    add("url-encoded", quote(base, safe=""))
    add("form-encoded", quote_plus(base, safe=""))
    add("url-encoded (lenient)", quote(base, safe="!$'()*,;:=&+~"))
    add("double-encoded", quote(quote(base, safe=""), safe=""))
    return out


def mask_all(text, secrets):
    """Replace every variant of every secret (case-insensitive) with <SECRET>."""
    for sec in secrets:
        for _, v in sorted(variants(sec), key=lambda x: -len(x[1])):
            text = re.sub(re.escape(v), "<SECRET>", text, flags=re.I)
    return text


_EXP = None


def exporter(args):
    """Load splunk_export.py in-process (the query, which may hold a secret, never goes on a command line)."""
    global _EXP
    if _EXP:
        return _EXP
    spec = importlib.util.spec_from_file_location("splunk_export", args.exporter)
    se = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(se)
    if not hasattr(se, "Splunk"):         # the root entry point, which hands over to voyager.splunk_export
        se = sys.modules[spec.name]
    base = args.base or se.DEFAULT_BASE
    host = urlparse(base).hostname
    sp = se.Splunk(base, getattr(args, "locale", None) or se.DEFAULT_LOCALE, lambda quiet: se.find_cookies(args.cookies, args.db, host, quiet))
    while True:
        try:
            user, _ = sp.whoami()
            break
        except se.AuthError as e:
            sp.reauth_wait(str(e))
    se.log(f"Authenticated as {user}")
    _EXP = (se, sp)
    return _EXP


def case_load(case_dir):
    p = Path(case_dir) / "case.json"
    if p.is_file():
        return json.loads(p.read_text(encoding="utf-8"))
    return {"created": datetime.now().isoformat(timespec="seconds"), "seeds": []}


def case_save(case_dir, case):
    Path(case_dir).mkdir(parents=True, exist_ok=True)
    common.write_json_atomic(Path(case_dir) / "case.json", case)


def stale_pull(out_dir, query, masks, fmt):
    """A pull folder this version cannot go on with: made with another query, or an unfinished pull in another
    format (an older version's CSV, Stage 4.2). A finished older pull is kept and read as it is."""
    man = Path(out_dir) / "manifest.json"
    if not man.is_file() or (Path(out_dir) / "node.json").is_file():
        return False
    try:
        m = json.loads(man.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        m = {}
    old = m.get("query", "")
    if old.strip() != (mask_all(query, masks) if masks else query).strip():
        return True
    return m.get("format", fmt) != fmt and any(w.get("state") != "done" for w in m.get("windows", []))


def run_export(args, query, out_dir, earliest, latest, chunk, fmt, masks=(), windows=None, sink=None):
    """One pull, newest window first, each window's events through sink() (voyager.mapper_store) in this process:
    the folder keeps only the exporter's manifest (and node.json once a raw pull is done), never the events."""
    shown = mask_all(query, masks) if masks else query
    print(f"\n>>> export -> {out_dir}\n    {shown[:300]}", flush=True)
    if args.dry_run:
        return 0
    from voyager import mapper_store as ms
    from voyager import pull
    out_dir = Path(out_dir)
    if ms.legacy_parts(out_dir):
        if ms.legacy_done(out_dir):
            print("    (pulled by an earlier version: its events are read where they are)", flush=True)
            return 0
        se, sp = exporter(args)
        if not stale_pull(out_dir, query, masks, fmt):
            # finished the way it was started (part files, read once when done): its windows are kept (W8)
            print("    (an earlier version's unfinished pull: finishing it as it was started)", flush=True)
            ns = argparse.Namespace(query=query, out_dir=str(out_dir), earliest=earliest, latest=latest, chunk=chunk,
                                    format=fmt, app=args.app, max_jobs=args.max_jobs, max_attempts=4,
                                    accept_incomplete=False, retry_failed=True, keep_jobs=False, merge=False,
                                    page_size=se.PAGE_SIZE, poll=int(args.poll or 15), job_ttl=3 * 86400,
                                    search_level="fast", mask=[v for sec in masks for _, v in variants(sec)],
                                    windows=windows)
            try:
                se.run(ns, sp)
                return 0
            except SystemExit as e:
                if isinstance(e.code, int) or e.code is None:
                    return e.code or 0
                print(f"    export stopped: {e.code}", flush=True)
                return 1
    se, sp = exporter(args)
    if stale_pull(out_dir, query, masks, fmt):
        print(f"    (the unfinished pull in this folder used another query or format: starting it again)", flush=True)
        shutil.rmtree(out_dir, ignore_errors=True)
        ms.drop(args.case, ms.run_of(args.case, out_dir))
    out_dir.mkdir(parents=True, exist_ok=True)
    s = sink()
    try:
        return pull.run_pull((se, sp), query, out_dir, earliest, latest, s, chunk=chunk, windows=windows,
                             max_jobs=args.max_jobs, app=args.app, poll=int(args.poll or 15),
                             masks=[v for sec in masks for _, v in variants(sec)], search_level="fast",
                             retry_failed=True)
    finally:
        s.close()


def pack_windows(bins, min_events=1000, max_events=50000, gap_hours=2):
    """Raw-pull windows from the stage-1 hourly counts ({hour epoch: events}): hours with hits are merged, empty
    hours between them included, until a window holds at least min_events; past that it still takes the next
    hit hour if it is within gap_hours and the window stays within max_events. An hour over max_events is a
    window of its own; a last window under min_events joins the one before if that stays within max_events.
    Fewer, fuller searches instead of one per burst of activity (an empty stretch costs Splunk little)."""
    hours = sorted((b, c) for b, c in bins.items() if c > 0)
    wins = []                                   # [start, end, events]
    for h, c in hours:
        if wins:
            w = wins[-1]
            fits = w[2] + c <= max_events
            if (w[2] < min_events and fits) or (fits and h - w[1] <= gap_hours * BIN):
                w[1], w[2] = h + BIN, w[2] + c
                continue
        wins.append([h, h + BIN, c])
    if len(wins) > 1 and wins[-1][2] < min_events and wins[-2][2] + wins[-1][2] <= max_events:
        last = wins.pop()
        wins[-1][1], wins[-1][2] = last[1], wins[-1][2] + last[2]
    return [(a, b) for a, b, _ in wins], [n for _, _, n in wins]


def active_ranges(bins, gap_hours=1):
    """Merge the hours that had hits into [start, end) ranges; gaps up to gap_hours are bridged."""
    hours = sorted(b for b, c in bins.items() if c > 0)
    ranges = []
    for h in hours:
        if ranges and h - ranges[-1][1] <= gap_hours * BIN:
            ranges[-1][1] = h + BIN
        else:
            ranges.append([h, h + BIN])
    return [tuple(r) for r in ranges]


def read_parts(folder, kind):
    """Rows of an export folder: loose part files or export.zip."""
    for p in exportfiles.parts(folder, kind):
        if p.size == 0:
            continue
        if kind == "csv":
            with p.open(newline="", encoding="utf-8-sig") as fh:
                yield from csv.DictReader(fh)
        else:
            with p.open() as fh:
                for line in fh:
                    if line.strip():
                        yield json.loads(line)


def read_parts_ref(folder):
    """Like read_parts(jsonl) but yields (part key, line number, event) so samples can be kept as pointers."""
    for p in exportfiles.parts(folder, "jsonl"):
        if p.size == 0:
            continue
        with p.open() as fh:
            for i, line in enumerate(fh):
                if line.strip():
                    yield p.key, i, json.loads(line)


def stage1_nodes(stage_dir, col="count"):
    """{(index, sourcetype): {'count': n, 'bins': {bin_epoch: n}}} from the stage-1 run (col: the count column,
    s<i> for one value of a search of several)."""
    nodes = {}
    stage_dir = Path(stage_dir)
    ms = _sinks()
    if not ms.legacy_parts(stage_dir):                   # Stage 4.3: the hourly counts are in <case>/mapper.db
        cdir = stage_dir.parents[2]
        return ms.stage1(cdir, ms.run_of(cdir, stage_dir), col)
    # an earlier version's pull: JSONL part files (CSV before Stage 4.2)
    rows = read_parts(stage_dir, "jsonl") if exportfiles.parts(stage_dir, "jsonl") else read_parts(stage_dir, "csv")
    for row in rows:
        idx, st = row.get("index", ""), row.get("sourcetype", "")
        t = to_epoch(row.get("_time"))
        try:
            n = int(float(row.get(col) or 0))
        except ValueError:
            continue
        if t is None or n <= 0:
            continue
        b = int(t // BIN * BIN)
        d = nodes.setdefault((idx, st), {"count": 0, "bins": defaultdict(int)})
        d["count"] += n
        d["bins"][b] += n
    return nodes


# =========================================================================== seed
def cmd_seed(args):
    case = case_load(args.case)
    ioc = args.ioc.strip()
    sd = next((s for s in case["seeds"] if s["value"] == ioc), None)
    if sd is None:
        sd = {"value": ioc, "slug": f"{len(case['seeds']) + 1:02d}_{slug(ioc, 40)}",
              "earliest": args.earliest, "latest": args.latest, "added": datetime.now().isoformat(timespec="seconds")}
        case["seeds"].append(sd)
        case_save(args.case, case)
    if (args.earliest, args.latest) != (sd["earliest"], sd["latest"]):
        if getattr(args, "reset_range", False):
            # throw away this seed's results (stage 1 and raw pulls) and search again with the new range
            shutil.rmtree(Path(args.case) / "seeds" / sd["slug"], ignore_errors=True)
            _drop_runs(args.case, f"seeds/{sd['slug']}")
            sd.update(earliest=args.earliest, latest=args.latest)
            sd.pop("variants", None)
            case_save(args.case, case)
            print(f"Range of {ioc!r} reset to {args.earliest} -> {args.latest}; its earlier results were removed.",
                  file=sys.stderr)
        else:
            print(f"\n*** {ioc!r} is already in this case with the range {sd['earliest']} -> {sd['latest']}.\n"
                  f"*** Continuing with THAT range, not {args.earliest} -> {args.latest}.\n"
                  f"*** To search the new range, add --reset-range (redoes this value only) or use a new case folder.\n",
                  file=sys.stderr)
    legacy = "variants" not in sd and (Path(args.case) / "seeds" / sd["slug"] / "stage1").is_dir()
    if legacy:
        print("This seed was started by an earlier version: keeping its original search (IOC as given) so it resumes.")
    var = [("as given", ioc)] if (args.no_variants or legacy) else list(variants(ioc))
    sd["variants"] = [l for l, _ in var]
    case_save(args.case, case)
    print("Searching " + ", ".join(l for l, _ in var) + f" ({len(var)} form(s))")
    if any("*" in v for _, v in var):
        print("  NOTE: '*' is a wildcard in Splunk searches, even in quotes; results may include extra matches.")
    # one form: plain quoted term, exactly as earlier versions wrote it, so existing case folders resume
    terms = spl_quote(var[0][1]) if len(var) == 1 else "(" + " OR ".join(spl_quote(v) for _, v in var) + ")"
    masks = []
    seed_dir = Path(args.case) / "seeds" / sd["slug"]

    # ---- stage 1
    base = args.base_search or "index=*"
    q1 = f"{base} {terms} | bin _time span=1h | stats count by index sourcetype _time"
    rc = run_export(args, q1, seed_dir / "stage1", sd["earliest"], sd["latest"], args.chunk_stage1, "jsonl", masks,
                    sink=lambda: _sinks().stage1_sink(args.case, seed_dir / "stage1"))
    if rc != 0:
        sys.exit(f"Stage 1 did not finish (exit {rc}). Rerun the same command to resume.")
    if args.dry_run:
        return
    nodes = stage1_nodes(seed_dir / "stage1")
    if not nodes:
        print("\nStage 1 found no events for this IOC in the range.")
        return

    # ---- plan raw pulls
    print(f"\nStage 1: {sum(d['count'] for d in nodes.values()):,} events in {len(nodes)} index/sourcetype node(s)\n")
    plan = []
    for (idx, st), d in sorted(nodes.items(), key=lambda kv: kv[1]["count"]):
        forced = any(f.lower() in f"{idx}/{st}".lower() for f in args.include)
        take = (d["count"] <= args.max_events or forced) and not args.stage1_only
        plan.append((idx, st, d["count"], take, d["bins"]))
        print(f"  {'PULL ' if take else 'skip '} {d['count']:>12,}  {idx} / {st}")
    big = [p for p in plan if not p[3] and not args.stage1_only]
    if big:
        print(f"\n  {len(big)} node(s) over --max-events {args.max_events:,} are shown in the graph with their counts "
              f"and timeline only. Force one with --include \"<index>/<sourcetype>\" (or narrow the range).")

    failed = 0
    for idx, st, n, take, bins in plan:
        if not take:
            continue
        rngs, sizes = pack_windows(bins, args.min_window_events, args.max_window_events, args.gap_hours)
        print(f"    {idx}/{st}: {len(rngs)} window(s) for about {sum(sizes):,} events "
              f"({len(active_ranges(bins, args.gap_hours))} burst(s) of activity)")
        q2 = (f"index={spl_quote(idx)} sourcetype={spl_quote(st)} {terms} "
              f"| fields _time _raw index sourcetype host | fields - _bkt _cd _si _serial _indextime _sourcetype _subsecond")
        out = seed_dir / "raw" / slug(f"{idx}__{st}", 90)
        rc = run_export(args, q2, out, sd["earliest"], sd["latest"], None, "jsonl", masks, windows=rngs,
                        sink=lambda: _sinks().raw_sink(args.case, out, {"index": idx, "sourcetype": st}))
        if rc != 0:
            failed += 1
            print(f"  !! raw pull for {idx}/{st} did not finish (exit {rc}); rerun to resume")
        else:
            meta = out / "node.json"
            meta.write_text(json.dumps({"index": idx, "sourcetype": st}), encoding="utf-8")
    print(f"\nDone{' with ' + str(failed) + ' unfinished pull(s)' if failed else ''}. Build the graph with:\n"
          f"  python pivot_graph.py build {args.case}")
    if failed:
        sys.exit(1)
    if not args.dry_run:
        case = case_load(args.case)
        for s_ in case["seeds"]:
            if s_["value"] == ioc:
                s_["done"] = True
        case_save(args.case, case)


def _sinks():
    from voyager import mapper_store
    return mapper_store


def _drop_runs(cdir, prefix):
    """What the pulls under <case>/<prefix> kept is forgotten with their folder."""
    _sinks().drop(cdir, prefix)


# =========================================================================== several values in one search
GROUP_MAX = 40          # values searched together at most (one OR of all their forms, one searchmatch() each)


def eval_str(s):
    """A string literal for eval (searchmatch takes the search as a string)."""
    return '"' + str(s).replace("\\", "\\\\").replace('"', '\\"') + '"'


def seed_terms(var):
    return spl_quote(var[0][1]) if len(var) == 1 else "(" + " OR ".join(spl_quote(v) for _, v in var) + ")"


def seed_stage1(cdir, sd):
    """Stage-1 nodes of one seed, searched alone (seeds/<slug>/stage1) or with others (groups/<g>/stage1)."""
    if sd.get("group"):
        d = Path(cdir) / "groups" / sd["group"] / "stage1"
        return stage1_nodes(d, f"s{sd['gi']}") if d.is_dir() else {}
    d = Path(cdir) / "seeds" / sd["slug"] / "stage1"
    return stage1_nodes(d) if d.is_dir() else {}


def seed_raw(cdir, sd):
    """[(node.json path, tag)] of one seed's raw pulls. tag None: every event is the seed's (searched alone);
    otherwise the event's voyager_seeds field must hold it (a pull shared by the values searched together)."""
    if sd.get("group"):
        out = []
        for meta in sorted(glob.glob(str(Path(cdir) / "groups" / sd["group"] / "raw" / "*" / "node.json"))):
            m = json.loads(Path(meta).read_text(encoding="utf-8"))
            if str(sd["gi"]) in [str(x) for x in m.get("seeds", [])]:
                out.append((meta, str(sd["gi"])))
        return out
    return [(m, None) for m in sorted(glob.glob(str(Path(cdir) / "seeds" / sd["slug"] / "raw" / "*" / "node.json")))]


def ev_tags(ev):
    v = ev.get("voyager_seeds")
    if v is None:
        return ()
    return [str(x) for x in v] if isinstance(v, list) else [str(v)]


def _shown(sd):
    """How a mapped value is named in the log: a credential by whose it is (Y2), others as they are."""
    if sd.get("kind") == "credential":
        from voyager import cred_seeds
        return cred_seeds.label(sd["value"])
    return sd["value"]


def cmd_seeds(args):
    """Several values: one stage-1 search and one raw pull per index/sourcetype for all of them, each event
    tagged in Splunk (searchmatch) with the values it matches, and stored once. With --credentials, the passwords
    the report found in clear (Y1) are added, read from the investigation's files, and mapped as credentials."""
    progress.stage("Searching the values")
    case = case_load(args.case)
    vals = list(dict.fromkeys(v.strip() for v in args.iocs if v and v.strip()))
    creds = set()
    if getattr(args, "credentials", False):
        from voyager import cred_seeds
        creds = set(cred_seeds.pending(args.case))
        vals += [v for v in cred_seeds.pending(args.case) if v not in vals]
    if not vals:
        print("Nothing to search.")
        return
    by_val = {s["value"]: s for s in case["seeds"]}

    def name(v):
        return _shown(by_val.get(v) or {"value": v, "kind": "credential" if v in creds else None})
    legacy, resume, new = [], set(), []
    for v in vals:
        sd = by_val.get(v)
        if sd and (args.earliest, args.latest) != (sd["earliest"], sd["latest"]):
            if args.reset_range:
                if sd.get("group"):
                    print(f"Range of {name(v)!r} reset to {args.earliest} -> {args.latest}; it is searched again "
                          f"(its earlier results stay in the shared folder of the values searched with it).",
                          file=sys.stderr)
                else:
                    shutil.rmtree(Path(args.case) / "seeds" / sd["slug"], ignore_errors=True)
                    _drop_runs(args.case, f"seeds/{sd['slug']}")
                    print(f"Range of {name(v)!r} reset to {args.earliest} -> {args.latest}; its earlier results were removed.",
                          file=sys.stderr)
                for k in ("group", "gi", "done", "variants"):
                    sd.pop(k, None)
                sd.update(earliest=args.earliest, latest=args.latest)
            else:
                print(f"\n*** {name(v)!r} is already in this case with the range {sd['earliest']} -> {sd['latest']}.\n"
                      f"*** Continuing with THAT range, not {args.earliest} -> {args.latest}.\n"
                      f"*** To search the new range, add --reset-range.\n", file=sys.stderr)
        if sd and sd.get("done"):
            print(f"{name(v)!r}: already searched ({sd['earliest']} -> {sd['latest']}).")
            continue
        if sd and sd.get("group"):
            resume.add(sd["group"])                    # searched with others, unfinished: resume that search
        elif sd and (Path(args.case) / "seeds" / sd["slug"] / "stage1").is_dir():
            legacy.append(v)                           # started alone by an earlier version: resume it alone
        else:
            if not sd:
                sd = {"value": v, "slug": f"{len(case['seeds']) + 1:02d}_{slug(v, 40)}",
                      "earliest": args.earliest, "latest": args.latest,
                      "added": datetime.now().isoformat(timespec="seconds")}
                if v in creds:                         # Y2: its folder is named by its tag, never the value
                    from voyager import cred_seeds
                    sd.update(kind="credential", slug=f"{len(case['seeds']) + 1:02d}_{cred_seeds.tag(v)}")
                case["seeds"].append(sd)
                by_val[v] = sd
            new.append(sd)
    groups = case.setdefault("groups", {})
    by_range = defaultdict(list)
    for sd in new:
        by_range[(sd["earliest"], sd["latest"])].append(sd)
    for (e, l), sds in by_range.items():
        for k in range(0, len(sds), GROUP_MAX):
            part = sds[k:k + GROUP_MAX]
            gid = f"g{len(groups) + 1:02d}_" + hashlib.sha1("\n".join(s["value"] for s in part).encode()).hexdigest()[:8]
            groups[gid] = {"values": [s["value"] for s in part], "earliest": e, "latest": l,
                           "added": datetime.now().isoformat(timespec="seconds")}
            for i, sd in enumerate(part):
                sd["group"], sd["gi"] = gid, i
            resume.add(gid)
    case_save(args.case, case)
    failed = 0
    for v in legacy:
        print(f"\n=== {name(v)} (started alone by an earlier version: resumed alone)")
        ns = argparse.Namespace(**{**vars(args), "ioc": v, "reset_range": False})
        try:
            cmd_seed(ns)
        except SystemExit as e:
            if e.code:
                print(f"  !! {e.code}")
                failed += 1
    for gid in sorted(resume):
        failed += run_group(args, gid)
    print(f"\nDone{' with ' + str(failed) + ' unfinished search(es)' if failed else ''}. Build the graph with:\n"
          f"  python pivot_graph.py build {args.case}")
    if failed:
        sys.exit(1)


def run_group(args, gid):
    progress.stage(f"Searching group {gid}")
    case = case_load(args.case)
    g = case["groups"][gid]
    members = sorted((s for s in case["seeds"] if s.get("group") == gid), key=lambda s: s["gi"])
    gdir = Path(args.case) / "groups" / gid
    var = {}
    for sd in members:
        var[sd["gi"]] = [("as given", sd["value"])] if args.no_variants else list(variants(sd["value"]))
        sd["variants"] = [lbl for lbl, _ in var[sd["gi"]]]
    case_save(args.case, case)
    terms = {i: seed_terms(v) for i, v in var.items()}
    masks = [sd["value"] for sd in members if sd.get("kind") == "credential"]     # Y2: the logged searches
    print(f"\n=== Searching {len(members)} value(s) together ({g['earliest']} -> {g['latest']}): "
          + ", ".join(f"{_shown(sd)} ({len(var[sd['gi']])} form(s))" for sd in members))
    if any("*" in v for vs in var.values() for _, v in vs):
        print("  NOTE: '*' is a wildcard in Splunk searches, even in quotes; results may include extra matches.")
    any_terms = "(" + " OR ".join(terms[i] for i in sorted(terms)) + ")"
    marks = ", ".join(f"s{i}=if(searchmatch({eval_str(terms[i])}),1,0)" for i in sorted(terms))
    sums = " ".join(f"sum(s{i}) as s{i}" for i in sorted(terms))
    base = args.base_search or "index=*"
    q1 = f"{base} {any_terms} | eval {marks} | bin _time span=1h | stats count {sums} by index sourcetype _time"
    rc = run_export(args, q1, gdir / "stage1", g["earliest"], g["latest"], args.chunk_stage1, "jsonl", masks,
                    sink=lambda: _sinks().stage1_sink(args.case, gdir / "stage1"))
    if rc != 0:
        print(f"  !! stage 1 did not finish (exit {rc}). Rerun the same command to resume.")
        return 1
    if args.dry_run:
        return 0
    per = {i: stage1_nodes(gdir / "stage1", f"s{i}") for i in terms}
    keys = sorted({k for n in per.values() for k in n})
    for sd in members:
        n = per[sd["gi"]]
        print(f"  {_shown(sd)}: {sum(d['count'] for d in n.values()):,} events in {len(n)} index/sourcetype node(s)")
    if not keys:
        print("\nStage 1 found no events for these values in the range.")
    failed = 0
    for idx, st in sorted(keys, key=lambda k: sum(per[i].get(k, {}).get("count", 0) for i in per)):
        forced = any(f.lower() in f"{idx}/{st}".lower() for f in args.include)
        take = [i for i in sorted(per) if (idx, st) in per[i] and not args.stage1_only
                and (per[i][(idx, st)]["count"] <= args.max_events or forced)]
        counts = ", ".join(f"{_shown(members[i])[:30]} {per[i][(idx, st)]['count']:,}" for i in sorted(per) if (idx, st) in per[i])
        print(f"  {'PULL ' if take else 'skip '} {idx} / {st}: {counts}")
        if not take:
            continue
        bins = defaultdict(int)
        for i in take:
            for b, c in per[i][(idx, st)]["bins"].items():
                bins[b] += c
        rngs, sizes = pack_windows(bins, args.min_window_events, args.max_window_events, args.gap_hours)
        print(f"         {len(rngs)} window(s) for about {sum(sizes):,} events "
              f"({len(active_ranges(bins, args.gap_hours))} burst(s) of activity)")
        marks_ = [f'if(searchmatch({eval_str(terms[i])}),"{i}",null())' for i in take]
        # mvappend() refuses a single argument: one value is tagged with its if() alone
        tag = marks_[0] if len(marks_) == 1 else "mvappend(" + ", ".join(marks_) + ")"
        q2 = (f"index={spl_quote(idx)} sourcetype={spl_quote(st)} "
              + ("(" + " OR ".join(terms[i] for i in take) + ")")
              + f" | eval voyager_seeds={tag}"
              + " | fields _time _raw index sourcetype host voyager_seeds"
              + " | fields - _bkt _cd _si _serial _indextime _sourcetype _subsecond")
        out = gdir / "raw" / slug(f"{idx}__{st}", 90)
        meta = {"index": idx, "sourcetype": st, "seeds": [str(i) for i in take]}
        rc = run_export(args, q2, out, g["earliest"], g["latest"], None, "jsonl", masks, windows=rngs,
                        sink=lambda: _sinks().raw_sink(args.case, out, meta))
        if rc != 0:
            failed += 1
            print(f"  !! raw pull for {idx}/{st} did not finish (exit {rc}); rerun to resume")
        else:
            (out / "node.json").write_text(json.dumps(meta), encoding="utf-8")
    if not failed:
        case = case_load(args.case)
        for sd in case["seeds"]:
            if sd.get("group") == gid:
                sd["done"] = True
        case_save(args.case, case)
    return 1 if failed else 0


# =========================================================================== extraction
TLDS = set("""com net org int edu gov mil eu info biz name pro io co ai app dev cloud online site xyz top club
tech store shop live news me tv cc ws su onion int arpa
ac ad ae af ag al am ao ar at au az ba bd be bf bg bh bi bj bn bo br bs bt bw by bz ca cd cf cg ch ci cl cm cn
cr cu cv cy cz de dj dk dm do dz ec ee eg er es et fi fj fm fr ga gd ge gh gi gl gm gn gr gt gu gy hk hn hr ht
hu id ie il im in iq ir is it je jm jo jp ke kg kh kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc mk ml mm
mn mo mr mt mu mv mw mx my mz na ne ng ni nl no np nz om pa pe pg ph pk pl pr ps pt py qa ro rs ru rw sa sc sd
se sg si sk sl sm sn so sr st sv sy sz tg th tj tk tl tm tn to tr tt tw tz ua ug uk us uy uz va vc ve vn ye za
zm zw""".split())
# file extensions that are also TLDs: "main.py", "run.sh", "README.md", "x.pl"... are files, not domains
FILE_LIKE_TLDS = {"py", "sh", "md", "pl", "rs", "cs", "so", "ps", "sc", "gz", "zip", "mov", "jar"}

RE_URL = re.compile(r"\b(?:https?|t3s?|ldaps?|ftps?|sftp|smb)://[^\s\"'<>()\[\]{}|\\^`]+", re.I)
RE_USERINFO = re.compile(r"(\b[a-z][a-z0-9+.-]*://)([^/\s\"'<>]+)@", re.I)  # greedy: up to the LAST @ (passwords may contain @)
RE_SECRETS = re.compile(r"(?i)\b(password|passwd|pwd|pass|secret|token|apikey|api_key|authorization)(\s*[=:]\s*(?:(?:basic|bearer|digest|negotiate|ntlm)\s+)?)(\"[^\"]*\"|'[^']*'|[^\s,;&\"'}]+)")
RE_IP = re.compile(r"(?<![\w.#-])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\w.]*\d)(?!\.\w)")
RE_EMAIL = re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}(?![\w-])")
RE_DOMAIN = re.compile(r"(?<![\w@.-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+([A-Za-z]{2,24}))(?![\w-])")
# a UNC path starts a value: not inside a path (a\\b\\c) or after a drive (C:\\Windows\\), JSON-escaped or not
# a share path as written (\\host\) or escaped once (\\\\host\\): the backslashes after the host match the escaping
# before it, so escaped newlines starting a value (\\n\\n) are not host n (field digest v21)
RE_UNC = re.compile(r"(?<![\w:\\])(?:\\\\([A-Za-z0-9][\w.-]{0,253})\\(?!\\)|\\\\\\\\([A-Za-z0-9][\w.-]{0,253})\\\\)")
RE_ACCOUNT = re.compile(
    r"(?i)(?<![\w-])(?:user(?:_?name)?|uid|userid|login|account(?:_?name)?|TargetUserName|SubjectUserName|"
    r"src_user|WL_USERNAME|node-manager-username)[\"']?\s*(?:=|:|>)\s*[\"']?([A-Za-z0-9._@$\\-]{2,64})")
# "user" in free text names an account only as sshd/PAM write it (invalid/illegal/for user X) or as FTP's USER X;
# "the user has ..." does not (field digest v15)
RE_ACCOUNT2 = re.compile(r"(?i)\b(?:with userid|requested by|password for(?:\s+(?:(?:invalid|illegal)\s+)?user)?|"
                         r"(?:invalid|illegal|for)\s+user|(?-i:USER)|nmConnect)\s+([A-Za-z0-9._@$\\-]{2,64})")
RE_SFTP = re.compile(r"\[(?:SFTP|FTPS?|HTTPS?):[^:\]]+:([^:\]]+):[^\]]*\]")
NOT_ACCOUNTS = {"-", "null", "none", "n/a", "unknown", "true", "false", "anonymous", "the", "a", "is"}
# words of a sentence after the keyword ("for user message delivery", "USER AND GROUP"): prose, not an account
PROSE = {"an", "and", "or", "not", "no", "of", "to", "in", "on", "at", "by", "as", "if", "it", "its", "be", "was",
         "were", "are", "has", "have", "had", "with", "without", "from", "that", "this", "then", "than", "which",
         "who", "when", "will", "would", "can", "could", "should", "may", "must", "did", "does", "do", "been",
         "being", "but", "so", "all", "any", "each", "some", "message", "messages", "name", "names", "account",
         "accounts", "user", "users", "group", "groups", "profile", "data", "info", "information", "details",
         "request", "requests", "session", "sessions", "password", "id"}
STACK_LINE = re.compile(r"^\s*(?:at\s+[\w$.]+\(|\.\.\.\s*\d+\s+more|Caused by:)")
# a user:password given to a command's -u/--user option (curl, field digest v9); a numeric uid:gid is not one.
# Group 1 is the option and the user, group 2 the password.
RE_USEROPT = re.compile(r"""((?<![\w-])(?:-u|--user)(?:\s+|=|,\s*)['"]?(?!\d+:\d+(?![^\s'",]))[^\s:'"]+:)"""
                        r"""(?!\*{3}|REDACTED)([^\s'",]+)""")


def redact(text):
    text = RE_USEROPT.sub(r"\1REDACTED", text)
    text = RE_USERINFO.sub(r"\1REDACTED@", text)
    return RE_SECRETS.sub(lambda m: f"{m.group(1)}{m.group(2)}REDACTED", text)


def valid_ip(ip):
    if ip in ("0.0.0.0", "255.255.255.255") or ip.startswith("127."):
        return False
    return True


def domain_ok(full, tld, text, end):
    tld = tld.lower()
    if tld not in TLDS:
        return False
    labels = full.split(".")
    if len(labels) == 2 and tld in FILE_LIKE_TLDS:
        return False
    if all(l.isdigit() for l in labels[:-1]):
        return False
    # longer dotted identifier (Java package, class name) continues after the TLD
    if end < len(text) - 1 and text[end] == "." and text[end + 1].isalnum():
        return False
    # Class-like: a label starting with an uppercase letter followed by lowercase (HttpURLConnection, Tomcat9)
    if any(re.match(r"[A-Z][a-z]", l) for l in labels):
        return False
    return True


def extract(raw, host_field=None):
    """Return set of (type, value) found in one redacted event."""
    ents = set()
    lines = [ln for ln in raw.splitlines() if not STACK_LINE.match(ln)]
    text = "\n".join(lines)
    for m in RE_URL.finditer(text):
        u = m.group(0).rstrip(".,;:'\")]}>")
        ents.add(("url", u))
        hm = re.match(r"\w+://(?:[^@/]*@)?([^/:?#]+)", u, re.I)
        if hm:
            h = hm.group(1)
            if RE_IP.fullmatch(h):
                if valid_ip(h):
                    ents.add(("ip", h))
            elif "." in h:
                ents.add(("domain", h.lower()))
            else:
                ents.add(("host", h.lower()))
    text_nourl = RE_URL.sub(" ", text)
    for m in RE_EMAIL.finditer(text_nourl):
        ents.add(("email", m.group(0).lower()))
    text_noemail = RE_EMAIL.sub(" ", text_nourl)
    for m in RE_IP.finditer(text_noemail):
        if valid_ip(m.group(0)):
            ents.add(("ip", m.group(0)))
    for m in RE_DOMAIN.finditer(text_noemail):
        full, tld = m.group(1), m.group(2)
        if RE_IP.fullmatch(full):
            continue
        if domain_ok(full, tld, text_noemail, m.end(1)):
            ents.add(("domain", full.lower()))
    for m in RE_UNC.finditer(text):
        h = m.group(1) or m.group(2)
        if RE_IP.fullmatch(h):
            ents.add(("ip", h))
        else:
            ents.add(("host", h.lower()))
    for rx in (RE_ACCOUNT, RE_ACCOUNT2, RE_SFTP):
        for m in rx.finditer(text):
            v = m.group(1).strip(".,;:'\"")
            if (v.lower() in NOT_ACCOUNTS or v.lower() in PROSE or len(v) < 2 or v.isdigit() or "REDACTED" in v
                    or not re.search(r"[A-Za-z0-9]", v)):
                continue
            ents.add(("account", v.lower()))
    if host_field:
        ents.add(("host", str(host_field).lower()))
    return ents


# =========================================================================== build
def cmd_build(args):
    # one or more case folders; seeds with the same value in several cases are kept once (first case wins)
    progress.stage("Build graph")
    seed_list = []          # (case_dir, seed dict)
    seen_vals = {}
    for cdir in args.case:
        c = case_load(cdir)
        for sd in c["seeds"]:
            lv = sd["value"].lower()
            if lv in seen_vals:
                print(f"note: seed {_shown(sd)!r} is in both {seen_vals[lv]} and {cdir}; using {seen_vals[lv]}",
                      file=sys.stderr)
                continue
            seen_vals[lv] = cdir
            seed_list.append((cdir, sd))
    if not seed_list:
        sys.exit(f"No seeds in {', '.join(args.case)}. Run `seed` first.")
    case = {"seeds": [sd for _, sd in seed_list]}
    # Y2: a value mapped as a credential is named by its tag and shape in everything the graph writes
    from voyager import cred_seeds
    cmask = cred_seeds.masker([sd["value"] for sd in case["seeds"] if sd.get("kind") == "credential"],
                              Path(args.case[0]) if args.case else None)
    group = args.group
    bin_s = args.bin * 60
    if bin_s not in (60, 300, 900, 3600):
        sys.exit("--bin must be 1, 5, 15 or 60 (minutes)")

    def src_id(idx, st):
        """Source node for an index/sourcetype pair, per --group."""
        if group == "sourcetype":
            return f"st:{st}", st
        if group == "index":
            return f"ix:{idx}", idx
        return f"st:{idx}/{st}", f"{idx} · {st}"

    # what each pull kept (<case>/mapper.db); an earlier version's pulls (part files) are read into it once (U1)
    from voyager import mapper_store as ms
    cdirs = list(dict.fromkeys(c for c, _ in seed_list))
    for cdir in cdirs:
        ms.ingest_legacy(cdir, log=lambda m: print(m, file=sys.stderr, flush=True))
    readers = {cdir: ms.Reader(cdir) for cdir in cdirs}
    raw_metas = [(cdir, meta) for cdir, sd in seed_list for meta, _ in seed_raw(cdir, sd)]
    total_ev = sum(readers[c].events(ms.run_of(c, Path(m).parent)) for c, m in raw_metas)
    print(f"Reading what {len(raw_metas)} raw pull(s) kept of {total_ev:,} events", file=sys.stderr)
    t_start, done_ev, src_i = time.time(), 0, 0
    # long tail: entities too rare in a source to ever be drawn or listed get only a compact counter
    tail = {}            # key -> [count, first, last, source bitmask]
    tail_src = []        # source labels, index = bit
    full_per_src = max(args.max_entities, args.table_limit)
    nodes = {}      # id -> node
    edges = {}      # (a, b) -> edge
    samples = defaultdict(list)

    def node(nid, **kw):
        n = nodes.get(nid)
        if n is None:
            n = nodes[nid] = {"id": nid, "count": 0, "first": None, "last": None, "seeds": set(), **kw}
        return n

    def touch(n, t, c=1):
        n["count"] += c
        n["first"] = t if n["first"] is None else min(n["first"], t)
        n["last"] = t if n["last"] is None else max(n["last"], t)

    def edge(a, b, kind):
        e = edges.get((a, b))
        if e is None:
            e = edges[(a, b)] = {"s": a, "t": b, "kind": kind, "bins": defaultdict(int), "count": 0}
        return e

    seed_keys = {}
    seed_terms = {}
    for sd in case["seeds"]:
        v = sd["value"]
        k = ent_key_for_seed(v)
        seed_terms[v] = variants(v)
        for _, var in seed_terms[v]:
            seed_keys[var.lower()] = k
        seed_keys[v.lower()] = k
    key_set = set(seed_keys.values())
    for cdir, sd in seed_list:
        sk = seed_keys[sd["value"].lower()]
        sn = node(sk, type=sk.split(":", 1)[0], label=sd["value"], seed=True)
        sn["seed"] = True
        st_nodes = seed_stage1(cdir, sd)
        print(f"seed {_shown(sd)!r}: {len(st_nodes)} index/sourcetype pair(s) -> "
              f"{len({src_id(i, t)[0] for i, t in st_nodes})} source node(s) (--group {group})", file=sys.stderr)
        for (idx, st), d in st_nodes.items():
            nid, lbl = src_id(idx, st)
            n = node(nid, type="source", label=lbl, by_index={}, by_st={})
            n["by_index"][idx] = n["by_index"].get(idx, 0) + d["count"]
            n["by_st"][st] = n["by_st"].get(st, 0) + d["count"]
            n["seeds"].add(sd["value"])
            edge(sk, nid, "seed")      # bins and first/last filled after the raw pulls (exact when pulled)
            n["stage1"] = n.get("stage1", 0) + d["count"]
        # raw pulls
        raw_bins = {}       # (index, sourcetype) -> {fine bin: events of this seed}
        raw_span = {}       # (index, sourcetype) -> [exact first, exact last] event time
        rd = readers[cdir]
        for meta, tag in seed_raw(cdir, sd):
            m = json.loads(Path(meta).read_text(encoding="utf-8"))
            nid, lbl = src_id(m["index"], m["sourcetype"])
            src_i += 1
            run, tg = ms.run_of(cdir, Path(meta).parent), ("" if tag is None else tag)
            sev = rd.events(run)
            t_src = time.time()
            print(f"[{src_i}/{len(raw_metas)}] {m['index']} · {m['sourcetype']}  ({sev:,} events pulled)",
                  file=sys.stderr, flush=True)
            n = node(nid, type="source", label=lbl, by_index={}, by_st={})
            n["pulled"] = True
            nev = 0
            per_ent = {}   # key -> [count, tmin, tmax, type, label, {bin: n}]
            rb = raw_bins.setdefault((m["index"], m["sourcetype"]), defaultdict(int))
            rt = raw_span.setdefault((m["index"], m["sourcetype"]), [None, None])
            p = rd.pull(run, tg)                 # this value's events in the pull (before dedup), 60-s bins
            if p:
                for b, c in p["bins"].items():
                    rb[int(b // bin_s * bin_s)] += c
                rt[0] = p["tmin"] if rt[0] is None else min(rt[0], p["tmin"])
                rt[1] = p["tmax"] if rt[1] is None else max(rt[1], p["tmax"])
                vc = n.setdefault("variants", {})
                for vl, c in sorted(p["variants"].items()):
                    vc[vl] = vc.get(vl, 0) + c
                nev = p["nev"]                   # counted once: an event pulled before counts there
            # direct seed <-> seed link: events of this pull that also hold another seed (any form), each once
            for a, b2, cnt, tmin, tmax, cb in rd.co(run, tg):
                if a not in key_set or b2 not in key_set:
                    continue                     # a value no longer in the case
                e = edge(a, b2, "cooccur")
                for b, c in cb.items():
                    e["bins"][int(b // bin_s * bin_s)] += c
                e["count"] += cnt
                e["first"] = tmin if "first" not in e else min(e["first"], tmin)
                e["last"] = max(e.get("last", tmax), tmax)
                if not samples.get((a, b2)):
                    samples[(a, b2)] = [{"t": t, "raw": raw if args.no_redact else redact(raw), "src": src_id(i_, s_)[1]}
                                        for t, raw, i_, s_ in rd.co_samples(a, b2)]
            smp = rd.samples(run, tg)
            for typ, low, val, cnt, tmin, tmax, eb in rd.entities(run, tg):
                k = seed_keys.get(low, f"{typ}:{low}")   # value of any seed -> that seed's node
                if k == sk:
                    continue
                pe = per_ent.get(k)
                if pe is None:
                    tv = (nodes[k]["type"], nodes[k]["label"]) if k in nodes and nodes[k].get("seed") else (typ, val)
                    pe = per_ent[k] = [0, tmin, tmax, tv[0], tv[1], {}]
                pe[0] += cnt
                pe[1], pe[2] = min(pe[1], tmin), max(pe[2], tmax)
                for b, c in eb.items():
                    bb = int(b // bin_s * bin_s)
                    pe[5][bb] = pe[5].get(bb, 0) + c
                sl = samples[(nid, k)]
                for ev_id, t in smp.get((typ, low), ()):
                    if len(sl) < 3 and (cdir, ev_id, t) not in sl:
                        sl.append((cdir, ev_id, t))  # a pointer: the text is read only for what reaches the HTML
            n["raw_events"] = n.get("raw_events", 0) + nev
            for fld, v in (("by_index", m["index"]), ("by_st", m["sourcetype"])):
                if not n[fld].get(v):           # no stage-1 count for it: use the pulled events
                    n[fld][v] = n[fld].get(v, 0) + nev
            done_ev += sev
            print(f"      {nev:,} events, {len(per_ent):,} entities in {time.time() - t_src:,.0f}s"
                  f"  | overall {done_ev / max(total_ev, 1):.0%}", file=sys.stderr, flush=True)
            ranked = sorted(per_ent, key=lambda k: -per_ent[k][0])
            if len(ranked) > full_per_src:
                if n["label"] not in tail_src:
                    tail_src.append(n["label"])
                bit = 1 << tail_src.index(n["label"])
                for k in ranked[full_per_src:]:
                    if k in nodes:
                        continue            # already a full node from another source: keep it complete
                    cnt, tmin, tmax = per_ent[k][:3]
                    tr = tail.get(k)
                    if tr is None:
                        tail[k] = [cnt, tmin, tmax, bit]
                    else:
                        tr[0] += cnt; tr[1] = min(tr[1], tmin); tr[2] = max(tr[2], tmax); tr[3] |= bit
                    samples.pop((nid, k), None)
                    del per_ent[k]
            for k, (cnt, tmin, tmax, typ, lbl, bins) in per_ent.items():
                en = node(k, type=typ, label=lbl)
                en["seeds"].add(sd["value"])
                e = edge(nid, k, "entity")
                for b, c in bins.items():
                    e["bins"][b] += c
                e["count"] += cnt
                touch(en, tmin, cnt)
                touch(en, tmax, 0)
                e["first"] = tmin if "first" not in e else min(e["first"], tmin)
                e["share"] = max(e.get("share", 0), cnt / max(nev, 1))
            per_ent = None
        # seed -> source activity: exact (from the pulled events) where pulled, hourly stage-1 counts otherwise
        for (idx, st), d in st_nodes.items():
            nid, _ = src_id(idx, st)
            e = edge(sk, nid, "seed")
            rb = raw_bins.get((idx, st))
            if rb:
                for b, c in rb.items():
                    e["bins"][b] += c
                    e["count"] += c
                t0, t1 = raw_span[(idx, st)]
            else:
                for b, c in d["bins"].items():
                    e["bins"][b] += c
                    e["count"] += c
                t0, t1 = min(d["bins"]), max(d["bins"]) + BIN - 1
                if bin_s < BIN:
                    nodes[nid]["coarse"] = True
            for n_ in (nodes[nid], sn):
                touch(n_, t0, 0)
                touch(n_, t1, 0)

    # merge seed nodes that are also entities (expansions) - same key, nothing to do; mark infra
    src_nodes = [n for n in nodes.values() if n["type"] == "source"]
    deg = defaultdict(int)
    for (a, b), e in edges.items():
        if e["kind"] == "entity":
            deg[b] += 1
    for (a, b), e in edges.items():
        if e["kind"] != "entity":
            continue
        n = nodes[b]
        src = nodes[a]
        if (e.get("share", 0) >= args.infra_share and src.get("raw_events", 0) >= 50) or \
                (len(src_nodes) >= 5 and deg[b] >= 0.6 * len(src_nodes)):
            n["infra"] = True
    # cap entities per source node for drawing (table keeps all)
    keep = set(nodes)
    by_src = defaultdict(list)
    for (a, b), e in edges.items():
        if e["kind"] == "entity":
            by_src[a].append((e["count"], b))
    dropped = 0
    for a, lst in by_src.items():
        lst.sort(reverse=True)
        for _, b in lst[args.max_entities:]:
            if not nodes[b].get("seed") and not nodes[b].get("hidden"):
                nodes[b]["hidden"] = True
                dropped += 1

    # full entity list -> workbook (X3; the HTML only carries what a browser can handle)
    out = args.output or str(Path(args.case[0]) / (("combined_" if len(args.case) > 1 else "") +
                                                ("graph_sanitized.html" if args.sanitize else "graph.html")))
    srcs_of = defaultdict(list)
    for (a, b), e in edges.items():
        if e["kind"] == "entity":
            srcs_of[b].append(nodes[a]["label"])
    all_ents = sorted((n for n in nodes.values() if n["type"] != "source" and not n.get("seed")),
                      key=lambda n: -n["count"])
    list_path = None                         # the entity list's path (a workbook since Stage 4.2)
    if not args.sanitize:
        from voyager.xlsx import write_xlsx
        list_path = str(Path(out).with_name(Path(out).stem + "_entities.xlsx"))
        ts = lambda t: datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        day = lambda t: ts(t) if t else ""

        def ent_rows():
            for n in all_ents:
                yield [n["type"], n["label"], n["count"], day(n["first"]), day(n["last"]),
                       "yes" if n.get("infra") else "", "" if n.get("hidden") else "yes",
                       " | ".join(sorted(srcs_of[n["id"]]))]
            for k, (cnt, tmin, tmax, mask) in sorted(tail.items(), key=lambda kv: -kv[1][0]):
                if nodes.get(k) is not None:    # rare here, but a full node elsewhere: already written above
                    continue
                typ, _, val = k.partition(":")
                yield [typ, val, cnt, ts(tmin), ts(tmax), "", "",
                       " | ".join(sorted(l for i, l in enumerate(tail_src) if mask >> i & 1))]
        write_xlsx(list_path, [("Entities", ["type", "value", "events", "first_utc", "last_utc", "infrastructure",
                                            "in_graph", "sources"],
                                (cred_seeds.mask_data(r, cmask) for r in ent_rows()))])
    # keep in the HTML: everything drawn, plus the busiest hidden entities for the table
    nodes_all = set(nodes)
    extra = [n["id"] for n in all_ents if n.get("hidden")][:args.table_limit]
    keep_ids = {n["id"] for n in nodes.values() if n["type"] == "source" or n.get("seed") or not n.get("hidden")}
    keep_ids.update(extra)
    left_out = len(nodes) - len(keep_ids)
    if left_out:
        nodes = {k: v for k, v in nodes.items() if k in keep_ids}
        edges = {k: v for k, v in edges.items() if k[0] in keep_ids and k[1] in keep_ids}
        samples = defaultdict(list, {k: v for k, v in samples.items() if k[0] in keep_ids and k[1] in keep_ids})

    # read back the sample events that are still referenced
    wanted = defaultdict(set)
    for v in samples.values():
        for x in v:
            if isinstance(x, tuple):
                wanted[x[0]].add(x[1])
    texts = {}
    if not args.sanitize:
        for cdir, ids in wanted.items():
            for i, r in readers[cdir].texts(ids).items():
                texts[(cdir, i)] = r if args.no_redact else redact(r)
    for rd in readers.values():
        rd.close()
    for k in list(samples):
        samples[k] = [x if isinstance(x, dict) else {"t": x[2], "raw": texts.get((x[0], x[1]), "")}
                      for x in samples[k]]

    # sanitisation
    mapping = {}
    if args.sanitize:
        counters = defaultdict(int)
        for n in sorted(nodes.values(), key=lambda n: (n["first"] or 0)):
            typ = n["type"]
            if typ == "source":
                counters["idx"] += 1
                n["label"] = f"SOURCE_{counters['idx']}"
                n.pop("by_index", None)
                n.pop("by_st", None)
            else:
                counters[typ] += 1
                ph = f"{typ.upper()}_{counters[typ]}"
                mapping[n["label"]] = ph
                n["label"] = ph
        samples.clear()

    # serialise
    def ser_node(n):
        o = {k: v for k, v in n.items() if k != "seeds"}
        o["seeds"] = sorted(mapping.get(s, s) for s in n["seeds"]) if args.sanitize else sorted(n["seeds"])
        return o
    out_nodes = [ser_node(n) for n in nodes.values()]
    out_edges = []
    # a fixed order: what a pull found first depends on which values the case held when it ran
    for e in sorted(edges.values(), key=lambda e: (e["s"], e["t"], e["kind"])):
        bins = sorted(e["bins"].items())
        out_edges.append({"s": e["s"], "t": e["t"], "kind": e["kind"], "count": e["count"],
                          "b": [[k, v] for k, v in bins], "share": round(e.get("share", 0), 4),
                          "ft": e.get("first"), "last": e.get("last")})
    samp = {} if args.sanitize else {f"{a}|{b}": v for (a, b), v in sorted(samples.items())}
    seeds_out = [{"value": mapping.get(s["value"], s["value"]) if args.sanitize else s["value"],
                  "key": seed_keys[s["value"].lower()], "earliest": s["earliest"], "latest": s["latest"],
                  "variants": s.get("variants", ["as given"]),
                  # the strings searched (as given, decoded, encoded...), for the report's Splunk links
                  "terms": [] if args.sanitize or s.get("kind") == "credential" else [[l, v] for l, v in seed_terms[s["value"]]
                                                     if l in s.get("variants", ["as given"])]}
                 for s in case["seeds"]]
    case_label, splunk_cfg = " + ".join(str(Path(c)) for c in args.case), {"base": (args.splunk_base or SETTINGS["splunk_base"]).rstrip("/"),
                                                                                    "locale": args.locale or SETTINGS["splunk_locale"],
                                                                                    "app": args.app or SETTINGS["splunk_app"] or "search"}
    # E7: the anomalies of each case, on its source nodes and the timeline (a failure never stops the graph)
    detections = []
    node_ids = {n["id"] for n in out_nodes}
    for cdir in cdirs:
        try:
            from voyager.analyzers.anomalies import detect
            res = detect.analyse(cdir)
        except Exception as e:                       # noqa: BLE001 - reported, the graph is still written
            print(f"note: anomalies of {cdir} not computed: {e}", file=sys.stderr)
            continue
        for f in res["findings"]:
            nid = src_id(f["idx"], f["st"])[0]
            detections.append({"cat": f["cat"], "sev": f["sev"], "title": f["title"], "criterion": f["criterion"],
                               "t0": f["t0"], "t1": f["t1"], "count": f["count"],
                               "node": nid if nid in node_ids else None, "source": f["source"],
                               "detail": f.get("detail", ""), "value": f.get("value", "")})
    if args.sanitize:
        # node ids embed raw values (ip:..., st:index/sourcetype): replace every id with an opaque one
        idmap = {n["id"]: f"n{i}" for i, n in enumerate(out_nodes)}
        for n in out_nodes:
            n["id"] = idmap[n["id"]]
        for e in out_edges:
            e["s"], e["t"] = idmap[e["s"]], idmap[e["t"]]
        for sd in seeds_out:
            sd["key"] = idmap.get(sd["key"], sd["key"])
            sd["earliest"] = sd["latest"] = ""
        case_label, splunk_cfg = "<case>", {"base": "", "locale": "", "app": ""}
        detections = [{"cat": d["cat"], "sev": d["sev"], "title": d["title"], "criterion": d["criterion"],
                       "t0": d["t0"], "t1": d["t1"], "count": d["count"], "node": idmap.get(d["node"])}
                      for d in detections]
    data = {
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "title": args.title, "sanitized": bool(args.sanitize), "bin": bin_s,
        "api": None if args.sanitize else args.voyager_api,
        "nodes": out_nodes, "edges": out_edges, "samples": samp, "seeds": seeds_out,
        "case": case_label, "cases": [] if args.sanitize else [str(Path(c)) for c in args.case],
        "splunk": splunk_cfg, "detections": detections,
    }
    data = cred_seeds.mask_data(data, cmask)
    blob = json_for_script(data, separators=(",", ":"))
    Path(out).write_text(TEMPLATE.replace("__TITLE__", html.escape(args.title)).replace("__DATA__", blob),
                         encoding="utf-8")
    ents = all_ents
    n_tail = sum(1 for k in tail if k not in nodes_all)
    for e in edges.values():
        if e["kind"] == "cooccur":
            print(f"seed link {cmask(nodes[e['s']]['label'])!r} <-> {cmask(nodes[e['t']]['label'])!r}: "
                  f"{e['count']} event(s)",
                  file=sys.stderr)
    print(f"Graph: {len(case['seeds'])} seed(s), {len(src_nodes)} source node(s), {len(ents) + n_tail:,} entities "
          f"({sum(1 for n in ents if n.get('infra'))} infrastructure, {dropped} hidden beyond --max-entities). "
          f"Written to {out} ({os.path.getsize(out) / 1e6:.1f} MB)", file=sys.stderr)
    left_out += n_tail
    if left_out:
        print(f"{left_out:,} low-count hidden entities left out of the HTML table (--table-limit {args.table_limit:,})"
              + (f"; all are in {list_path}" if list_path else ""), file=sys.stderr)
    elif list_path:
        print(f"Entity list: {list_path}", file=sys.stderr)


def ent_key_for_seed(v):
    s = v.strip()
    if RE_IP.fullmatch(s):
        return f"ip:{s}"
    if re.match(r"(?i)^https?://", s):
        return f"url:{s.lower()}"
    if RE_EMAIL.fullmatch(s):
        return f"email:{s.lower()}"
    if re.fullmatch(r"(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24}", s) and s.rsplit(".", 1)[-1].lower() in TLDS:
        return f"domain:{s.lower()}"
    return f"ioc:{s.lower()}"


# =========================================================================== status
def cmd_status(args):
    case = case_load(args.case)
    if not case["seeds"]:
        print("No seeds yet.")
        return
    for sd in case["seeds"]:
        nodes = seed_stage1(args.case, sd)
        pulled = {(json.loads(Path(p).read_text())["index"], json.loads(Path(p).read_text())["sourcetype"])
                  for p, _ in seed_raw(args.case, sd)}
        found = ""
        bins = [b for d in nodes.values() for b in d["bins"]]
        if bins:
            f = lambda t: datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:00")
            found = f"   found {f(min(bins))} -> {f(max(bins))} UTC"
        print(f"\n{_shown(sd)}  [searched {sd['earliest']} -> {sd['latest']}]{found}")
        for (idx, st), d in sorted(nodes.items(), key=lambda kv: -kv[1]["count"]):
            print(f"  {'raw' if (idx, st) in pulled else '   '} {d['count']:>12,}  {idx} / {st}")


# =========================================================================== template
_TEMPLATE_PATH = HERE / "templates" / "reports" / "pivot_graph_template.html"
TEMPLATE = _TEMPLATE_PATH.read_text(encoding="utf-8") if _TEMPLATE_PATH.is_file() else "__EMBEDDED__"


def _seed_options(s):
    s.add_argument("--reset-range", action="store_true",
                   help="the value is already in the case with another time range: drop its results and search again")
    s.add_argument("--no-variants", action="store_true",
                   help="search only the IOC as given (default also searches URL-decoded/encoded forms)")
    s.add_argument("--earliest", required=True)
    s.add_argument("--latest", required=True)
    s.add_argument("--max-events", type=int, default=500000, help="pull raw only for nodes up to this size")
    s.add_argument("--include", action="append", default=[], help="force raw pull for index/sourcetype containing this")
    s.add_argument("--stage1-only", action="store_true")
    s.add_argument("--base-search", help='replace "index=*" (e.g. "index=a OR index=b")')
    s.add_argument("--chunk-stage1", default="1d")
    s.add_argument("--chunk-raw", default="6h", help=argparse.SUPPRESS)   # unused: windows follow the stage-1 counts
    s.add_argument("--min-window-events", type=int, default=1000,
                   help="raw pulls: hours with hits are merged into windows of at least this many events (default 1000)")
    s.add_argument("--max-window-events", type=int, default=50000,
                   help="raw pulls: windows stop growing at this many events (default 50000)")
    s.add_argument("--gap-hours", type=int, default=2,
                   help="raw pulls: once a window has --min-window-events, it still takes hits up to this many hours later")
    s.add_argument("--max-jobs", type=int, default=2)
    s.add_argument("--app", default=None, help="app context (default: Voyager settings, else your default app)")
    s.add_argument("--exporter", default=str(EXPORTER))
    s.add_argument("--base")
    s.add_argument("--locale", default=None, help="locale in Splunk URLs (default: Voyager settings)")
    s.add_argument("--db")
    s.add_argument("--cookies")
    s.add_argument("--poll")
    s.add_argument("--dry-run", action="store_true")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("seed", help="stage-1 counts + raw pulls for an IOC (resumable)")
    s.add_argument("case", help="case folder (created if missing)")
    s.add_argument("ioc", help="IOC to search for (IP, domain, URL, email, account, password, file name...)")
    ss = sub.add_parser("seeds", help="several IOCs searched together: one search for all, each event stored once "
                                      "and tagged in Splunk with the values it matches (resumable)")
    ss.add_argument("case", help="case folder (created if missing)")
    ss.add_argument("iocs", nargs="*", help="IOCs to search for")
    ss.add_argument("--credentials", action="store_true",
                    help="also search the passwords the incident report found in clear (6 characters or more, not "
                         "mapped or unmapped yet), read from the case folder's credentials_found.json")
    for p_ in (s, ss):
        _seed_options(p_)

    b = sub.add_parser("build", help="extract entities locally and write the HTML graph")
    b.add_argument("case", nargs="+", help="one or more case folders; several are combined into one graph")
    b.add_argument("-o", "--output")
    b.add_argument("--bin", type=int, default=5,
                   help="time resolution in minutes: 1, 5 (default), 15 or 60. Pulled sources use their exact "
                        "event times; sources over the pull limit only have hourly counts")
    b.add_argument("--group", choices=["sourcetype", "index", "index-sourcetype"], default="sourcetype",
                   help="one source node per sourcetype (default; its indexes are merged), per index, "
                        "or per index/sourcetype pair (the old behaviour)")
    b.add_argument("--table-limit", type=int, default=20000,
                   help="hidden (not drawn) entities kept in the HTML table, busiest first (default 20000); "
                        "the full list always goes to *_entities.xlsx")
    b.add_argument("--title", default="IOC pivot graph")
    b.add_argument("--voyager-api", help=argparse.SUPPRESS)   # set by the Voyager GUI: in-page "Search it" buttons
    b.add_argument("--sanitize", action="store_true", help="replace every identifier by a placeholder, drop raw samples")
    b.add_argument("--no-redact", action="store_true",
                   help="keep credentials in URLs / password= fields as found (default: redacted in the graph)")
    b.add_argument("--max-entities", type=int, default=80, help="entities drawn per source node (all are in the table)")
    b.add_argument("--infra-share", type=float, default=0.5,
                   help="entity in at least this share of a node's events is flagged as infrastructure")
    b.add_argument("--splunk-base", default=None, help="for pivot links (default: Voyager settings)")
    b.add_argument("--locale", default=None)
    b.add_argument("--app", default=None)

    t = sub.add_parser("status", help="show what the case holds")
    t.add_argument("case")

    a, rest = ap.parse_known_args()
    if rest:              # "seeds ... -- VALUE": iocs takes none after the options, so values after "--" come back here
        if a.cmd == "seeds" and rest[0] == "--":
            a.iocs = list(a.iocs) + rest[1:]
        else:
            ap.error("unrecognized arguments: " + " ".join(rest))
    {"seed": cmd_seed, "seeds": cmd_seeds, "build": cmd_build, "status": cmd_status}[a.cmd](a)


if __name__ == "__main__":
    main()
