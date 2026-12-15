#!/usr/bin/env python3
"""
pivot_graph.py - the entity mapper's Splunk side: searches the key entities and stores what they pull.

  1. seed    Stage 1 in Splunk: hourly counts of an IOC by index/sourcetype (cheap), then
             raw pulls (_time, _raw, host only) for every index/sourcetype under a size
             threshold. Both run through splunk_export.py: resumable, sleep-proof.
  2. seeds   Several IOCs searched together, each event stored once and tagged with the values it matches.
  3. status  What a case folder holds.

The pulls land in the case's mapper.db (voyager/mapper_store.py); the analyzers and the incident report read them
there. Entity extraction (extract) and redaction (redact) live here too.

Examples
  python pivot_graph.py seed cases\\acct "<ACCOUNT>" --earliest 2026-10-15 --latest 2026-11-16
  python pivot_graph.py seeds cases\\acct "10.1.2.3" "<ACCOUNT>" --earliest 2026-10-20 --latest 2026-10-23
"""
import argparse
import csv
import importlib.util
import glob
import hashlib
import json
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


def _group_has_progress(case_dir, gid):
    """True if group gid already has completed Stage-1 windows, legacy parts, or raw pulls on disk."""
    gdir = Path(case_dir) / "groups" / gid
    if not gdir.is_dir():
        return False
    s1 = gdir / "stage1"
    if (s1 / "manifest.json").is_file():
        try:
            m = json.loads((s1 / "manifest.json").read_text(encoding="utf-8"))
            if any(w.get("state") == "done" for w in (m.get("windows") or [])):
                return True
        except (OSError, ValueError):
            pass
    if any(s1.glob("part-*.jsonl")) or (s1 / "export.zip").is_file():
        return True
    raw = gdir / "raw"
    return raw.is_dir() and any(raw.iterdir())


def cmd_seeds(args):
    """Several values: one stage-1 search and one raw pull per index/sourcetype for all of them, each event
    tagged in Splunk (searchmatch) with the values it matches, and stored once. With --credentials, the passwords
    the report found in clear (Y1) are added, read from the investigation's files, and mapped as credentials."""
    progress.stage("Searching the values")
    case = case_load(args.case)
    vals = list(dict.fromkeys(v.strip() for v in args.iocs if v and v.strip()))
    creds = set()
    if getattr(args, "incomplete", False):
        for s in case["seeds"]:
            v = (s.get("value") or "").strip()
            if v and not s.get("done") and v not in vals:
                vals.append(v)
    if getattr(args, "credentials", False):
        from voyager import cred_seeds
        creds = set(cred_seeds.pending(args.case))
        vals += [v for v in cred_seeds.pending(args.case) if v not in vals]
    else:
        # Preserve credential handling (hashed folder slug & masked logged SPL) when a user explicitly confirms
        # a detected clear-text password from the suggested-entities queue.
        try:
            from voyager import cred_seeds
            clear_found = {str(r.get("value") or "").strip() for r in cred_seeds.found(args.case)
                           if r.get("verdict") == "in clear" and (r.get("value") or "").strip()}
            creds = {v for v in vals if v in clear_found}
        except Exception:
            creds = set()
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
                for k in ("group", "gi", "done", "variants", "search"):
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
            # If the unfinished group has zero Stage-1 progress on disk and no done members, detach so all
            # incomplete seeds combine into ONE single Splunk OR search with full URL-encoding variants.
            gid0 = sd["group"]
            peers = [s for s in case["seeds"] if s.get("group") == gid0]
            if not _group_has_progress(args.case, gid0) and not any(p.get("done") for p in peers):
                for p in peers:
                    p.pop("group", None)
                    p.pop("gi", None)
                (case.get("groups") or {}).pop(gid0, None)
                shutil.rmtree(Path(args.case) / "groups" / gid0, ignore_errors=True)
                new.append(sd)
            else:
                resume.add(gid0)                       # searched with others with progress: resume that search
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
            if sd not in new:
                new.append(sd)
    for sd in new:
        if not sd.get("search"):
            sd["search"] = search_definition(args, sd["earliest"], sd["latest"])
    resume.update(_add_groups(args.case, case, new))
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


def search_definition(args, earliest, latest):
    """What a search is, so it can be run again exactly: its absolute bounds (epoch seconds; "-7d" or "now" are
    read once, when the search is made) and the options that decide what it finds and pulls."""
    from voyager import splunk_export
    return {"earliest": splunk_export.parse_time(earliest) if earliest is not None else None,
            "latest": splunk_export.parse_time(latest) if latest is not None else None,
            "base_search": getattr(args, "base_search", None) or "index=*",
            "include": list(getattr(args, "include", None) or []),
            "max_events": int(getattr(args, "max_events", 500000)),
            "no_variants": bool(getattr(args, "no_variants", False)),
            "stage1_only": bool(getattr(args, "stage1_only", False)),
            "chunk_stage1": getattr(args, "chunk_stage1", "1d"),
            "min_window_events": int(getattr(args, "min_window_events", 1000)),
            "max_window_events": int(getattr(args, "max_window_events", 50000)),
            "gap_hours": int(getattr(args, "gap_hours", 2))}


def _add_groups(cdir, case, sds, avoid=()):
    """Put seeds without a group into new groups, one per search definition (at most GROUP_MAX values each).
    `avoid`: group ids just discarded, never reused. Returns the new group ids."""
    groups = case.setdefault("groups", {})
    by_def = defaultdict(list)
    for sd in sds:
        by_def[json.dumps(sd["search"], sort_keys=True)].append(sd)
    made = []
    for _, part_all in by_def.items():
        for k in range(0, len(part_all), GROUP_MAX):
            part = part_all[k:k + GROUP_MAX]
            n_gid = len(groups) + 1
            while True:
                gid = f"g{n_gid:02d}_" + hashlib.sha1("\n".join(s["value"] for s in part).encode()).hexdigest()[:8]
                if gid not in groups and gid not in avoid and not (Path(cdir) / "groups" / gid).exists():
                    break
                n_gid += 1
            g = {"values": [s["value"] for s in part], "earliest": part[0]["earliest"], "latest": part[0]["latest"],
                 "search": part[0]["search"], "added": datetime.now().isoformat(timespec="seconds")}
            groups[gid] = g
            for i, sd in enumerate(part):
                sd["group"], sd["gi"] = gid, i
            made.append(gid)
    return made


def _job_options(cdir, sd):
    """(options, None) of the workbench jobs that made the search of seed `sd`, for searches made before
    definitions were kept: "seeds" jobs naming the value after "--" over the seed's own range (a recreate job or
    one made for another range is no record of it). (None, why) when there is none, none of them finished, or
    they disagree on what the search was."""
    found, finished = {}, False
    for jp in sorted(Path(cdir).resolve().parent.glob("jobs/entities-*/job.json")):
        try:
            job = json.loads(jp.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        for st in job.get("steps") or []:
            argv = [str(a) for a in (st.get("argv") or [])]
            if "voyager.pivot_graph" not in argv or "--" not in argv:
                continue
            i = argv.index("voyager.pivot_graph") + 1
            stop = argv.index("--")
            if argv[i:i + 1] != ["seeds"] or sd["value"] not in argv[stop + 1:]:
                continue
            ap = argparse.ArgumentParser(add_help=False, exit_on_error=False)
            _seed_options(ap)
            try:
                ns, _ = ap.parse_known_args(argv[i + 2:stop])
            except (argparse.ArgumentError, SystemExit, ValueError):
                return None, "the options it was searched with (a job that searched it can't be read)"
            if (ns.earliest, ns.latest) != (sd.get("earliest"), sd.get("latest")):
                continue                                           # another range: not this search
            d = search_definition(ns, None, None)
            found[json.dumps(d, sort_keys=True)] = ns
            finished = finished or job.get("status") == "done"
    if not found:
        return None, "the options it was searched with"
    if len(found) > 1:
        return None, "the options it was searched with (the jobs that searched it disagree)"
    if not finished:
        return None, "the options it was searched with (no job that searched it finished)"
    return next(iter(found.values())), None


def legacy_definition(cdir, case, sd):
    """(definition, None) of the search a seed was made with: kept with it (or its group) since Release 19.1;
    before that, the bounds its stage-1 search recorded and the options of the job that searched it. (None, what
    is missing) when either was not recorded: such a search cannot be made again exactly, so it is left alone."""
    if sd.get("search"):
        return dict(sd["search"]), None
    g = (case.get("groups") or {}).get(sd.get("group") or "")
    if g and g.get("search"):
        return dict(g["search"]), None
    d = Path(cdir) / ("groups" if sd.get("group") else "seeds") / (sd.get("group") or sd.get("slug", "")) / "stage1"
    bounds = None
    try:
        m = json.loads((d / "manifest.json").read_text(encoding="utf-8"))
        bounds = (int(m["earliest"]), int(m["latest"]))
    except (OSError, ValueError, KeyError, TypeError):
        pass
    ns, why = _job_options(cdir, sd)
    missing = ([] if bounds else ["the bounds it was searched over"]) + ([why] if why else [])
    if missing:
        return None, " and ".join(missing)
    out = search_definition(ns, None, None)
    out["earliest"], out["latest"] = bounds
    return out, None


def search_bounds(cdir, case, sd):
    """[earliest, latest] (epoch seconds) a seed's search covers, or None when that was not recorded."""
    for o in (sd.get("search"), ((case.get("groups") or {}).get(sd.get("group") or "") or {}).get("search")):
        if o and o.get("earliest") is not None:
            return [o["earliest"], o["latest"]]
    d = Path(cdir) / ("groups" if sd.get("group") else "seeds") / (sd.get("group") or sd.get("slug", "")) / "stage1"
    try:
        m = json.loads((d / "manifest.json").read_text(encoding="utf-8"))
        return [int(m["earliest"]), int(m["latest"])]
    except (OSError, ValueError, KeyError, TypeError):
        return None


def search_team(case, sd):
    """Every seed searched in the same search as `sd` (itself included), in the search's own order."""
    g = sd.get("group")
    team = [s for s in case["seeds"] if g and s.get("group") == g] or [sd]
    return sorted(team, key=lambda s: s.get("gi", 0))


def search_peers(case, sd):
    """The other values searched in the same search as `sd` (a recreate makes them again with it)."""
    g = sd.get("group")
    return [s["value"] for s in case["seeds"] if g and s.get("group") == g and s is not sd]


def _recreate_plan(cdir, case, defs):
    """Detach the searches of the selected seeds and record what is to be discarded, in one save. A seed
    searched with others makes their whole search again (same definition, same members): what a search kept
    can't be split between its values, so making it again whole is the only way nothing is counted twice and
    nothing it no longer finds stays."""
    groups = case.setdefault("groups", {})
    drops, sel, teams = [], [], []
    for v, d in defs.items():
        sd = next(s for s in case["seeds"] if s["value"] == v)
        if sd in sel:
            continue
        team = search_team(case, sd)
        drops.append(f"groups/{sd['group']}" if sd.get("group") else f"seeds/{sd['slug']}")
        groups.pop(sd.get("group") or "", None)
        for s in team:
            for k in ("group", "gi", "done", "variants"):
                s.pop(k, None)
            s["search"] = d
            sel.append(s)
        teams.append([s["value"] for s in team])
    # each search is made again as itself: two searches that happen to look alike stay two (their own members,
    # their own per-source limits)
    case["recreate"] = {"values": [s["value"] for s in sel], "teams": teams, "drops": drops, "phase": "discard",
                        "started": datetime.now().isoformat(timespec="seconds")}
    case_save(cdir, case)


def _recreate_finish(args):
    """Discard, then search again; each step is recorded, so a stopped run goes on where it stopped."""
    cdir = args.case
    mark = case_load(cdir)["recreate"]
    if mark["phase"] == "discard":
        for pre in mark["drops"]:
            _sinks().drop(cdir, pre)
            shutil.rmtree(Path(cdir) / pre, ignore_errors=True)
        case = case_load(cdir)
        case["recreate"]["phase"] = "search"
        case_save(cdir, case)
    case = case_load(cdir)
    mark = case["recreate"]
    if mark.get("groups") is None:
        avoid = {p.split("/", 1)[1] for p in mark["drops"] if p.startswith("groups/")}
        mark["groups"] = []
        for team in mark.get("teams") or [mark["values"]]:
            sds = [s for v in team for s in case["seeds"] if s["value"] == v and not s.get("group")]
            mark["groups"] += _add_groups(cdir, case, sds, avoid)
        case_save(cdir, case)
    failed = sum(run_group(args, gid) for gid in mark["groups"])
    if failed:
        print(f"\n{failed} search(es) did not finish. Run the same command again to resume them.")
        sys.exit(1)
    case = case_load(cdir)
    case.pop("recreate", None)
    case_save(cdir, case)


def cmd_recreate(args):
    """The selected values' searches are discarded and run again with the definition each was made with (bounds,
    filters, limits), never today's defaults; a search made for several values is made again whole, with the same
    values. A search whose definition was not recorded is left as it is (recreate_skipped says why). A run stopped
    half way is finished by the next one, with or without values."""
    progress.stage("Searching the selected values again")
    case = case_load(args.case)
    from voyager import cred_seeds
    by_ref = {}
    for s in case["seeds"]:
        by_ref[s["value"]] = s["value"]
        if s.get("kind") == "credential":
            by_ref[cred_seeds.tag(s["value"])] = s["value"]
    vals = []
    for v in (x.strip() for x in args.iocs if x and x.strip()):
        if v not in by_ref:
            print("  A value given is not in this case; skipped.")
        elif by_ref[v] not in vals:
            vals.append(by_ref[v])
    if case.get("recreate"):
        print("Finishing the search started before.")
        done = set(case["recreate"]["values"])
        _recreate_finish(args)
        vals = [v for v in vals if v not in done]
    if not vals:
        return
    case = case_load(args.case)
    defs, skipped, seen = {}, {}, set()
    for v in vals:
        sd = next(s for s in case["seeds"] if s["value"] == v)
        if v in seen:
            continue
        team = search_team(case, sd)
        seen.update(s["value"] for s in team)
        # one answer for the whole search: every value in it must lead to the same recorded definition
        found = [legacy_definition(args.case, case, s) for s in team]
        missing = next((m for d, m in found if d is None), None)
        if missing is None and len({json.dumps(d, sort_keys=True) for d, _ in found}) > 1:
            missing = "settings its values agree on (their records disagree)"
        if missing is not None:
            for s in team:
                skipped[s["value"]] = missing
            print(f"  {_shown(sd)}: left as it is, with the other values of its search. {missing[0].upper() + missing[1:]} "
                  f"were not recorded, so its search can't be made again exactly; its results stay.")
            continue
        defs[v] = found[0][0]
        print(f"  {_shown(sd)}: discarded and searched again"
              + (f", with the {len(team) - 1} other value(s) of its search" if len(team) > 1 else ""))
    if skipped:
        case["recreate_skipped"] = skipped
    else:
        case.pop("recreate_skipped", None)
    if not defs:
        case_save(args.case, case)
        return
    _recreate_plan(args.case, case, defs)
    _recreate_finish(args)
    print("\nDone.")


def _manifest_state(out_dir, query):
    """Return ('missing' | 'done' | 'same' | 'changed') for an export directory's manifest.json."""
    mp = Path(out_dir) / "manifest.json"
    if not mp.is_file():
        return "missing"
    try:
        data = json.loads(mp.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return "changed"
    ws = data.get("windows") or []
    if ws and all(w.get("state") == "done" for w in ws):
        return "done"
    from voyager import splunk_export
    same = (splunk_export.query_hash(query) == data["query_sha256"]) if data.get("query_sha256") \
        else (query.strip() == (data.get("query") or "").strip())
    return "same" if same else "changed"


def _reset_export_dir(case_dir, out_dir):
    """Remove an unfinished export folder whose group membership changed and drop its rows from mapper.db."""
    shutil.rmtree(out_dir, ignore_errors=True)
    try:
        from voyager import mapper_store
        rel = Path(out_dir).resolve().relative_to(Path(case_dir).resolve()).as_posix()
        mapper_store.drop(case_dir, rel)
    except Exception:
        pass


def run_group(args, gid):
    progress.stage(f"Searching group {gid}")
    case = case_load(args.case)
    g = case["groups"][gid]
    members = sorted((s for s in case["seeds"] if s.get("group") == gid), key=lambda s: s["gi"])
    if not members:
        return 0
    by_gi = {sd["gi"]: sd for sd in members}
    gdir = Path(args.case) / "groups" / gid
    o = g.get("search") or {**search_definition(args, None, None), "earliest": g["earliest"], "latest": g["latest"]}
    var = {}
    for sd in members:
        var[sd["gi"]] = [("as given", sd["value"])] if o["no_variants"] else list(variants(sd["value"]))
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
    base = o["base_search"] or "index=*"
    q1 = f"{base} {any_terms} | eval {marks} | bin _time span=1h | stats count {sums} by index sourcetype _time"
    st1 = _manifest_state(gdir / "stage1", q1)
    if st1 == "done":
        rc = 0
        print("  -> stage 1 already complete for this group; reusing existing counts.")
    else:
        if st1 == "changed":
            print("  -> resetting unfinished stage 1 (group members changed)")
            _reset_export_dir(args.case, gdir / "stage1")
        rc = run_export(args, q1, gdir / "stage1", str(o["earliest"]), str(o["latest"]), o["chunk_stage1"], "jsonl", masks,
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
        forced = any(f.lower() in f"{idx}/{st}".lower() for f in o["include"])
        take = [i for i in sorted(per) if (idx, st) in per[i] and not o["stage1_only"]
                and (per[i][(idx, st)]["count"] <= o["max_events"] or forced)]
        counts = ", ".join(f"{_shown(by_gi[i])[:30]} {per[i][(idx, st)]['count']:,}"
                           for i in sorted(per) if (idx, st) in per[i] and i in by_gi)
        print(f"  {'PULL ' if take else 'skip '} {idx} / {st}: {counts}")
        if not take:
            continue
        bins = defaultdict(int)
        for i in take:
            for b, c in per[i][(idx, st)]["bins"].items():
                bins[b] += c
        rngs, sizes = pack_windows(bins, o["min_window_events"], o["max_window_events"], o["gap_hours"])
        print(f"         {len(rngs)} window(s) for about {sum(sizes):,} events "
              f"({len(active_ranges(bins, o['gap_hours']))} burst(s) of activity)")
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
        st2 = _manifest_state(out, q2)
        if st2 == "done" and (out / "node.json").is_file():
            print(f"         already complete; keeping existing pull.")
            continue
        if st2 == "changed":
            print(f"         resetting unfinished raw pull for {idx}/{st} (group members changed)")
            _reset_export_dir(args.case, out)
        rc = run_export(args, q2, out, str(o["earliest"]), str(o["latest"]), None, "jsonl", masks, windows=rngs,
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
         "request", "requests", "session", "sessions", "password", "pass", "passed", "passing", "file", "files",
         "id", "error", "errors", "warn", "warning", "debug", "trace", "level", "status", "state", "value", "values",
         "field", "fields", "event", "events", "source", "sources", "target", "targets", "object", "objects",
         "server", "client", "host", "hosts", "domain", "port", "path", "paths", "body", "head", "header", "headers",
         "line", "lines", "text", "word", "words", "token", "tokens", "secret", "secrets", "key", "keys", "code",
         "type", "kind", "mode", "list", "item", "items", "node", "nodes", "rule", "rules", "task", "tasks",
         "step", "steps", "time", "date", "size", "count", "total", "result", "results", "output", "input",
         "index", "query", "search", "table", "check", "valid", "invalid", "empty", "default", "normal", "local",
         "remote", "public", "private", "global", "shared", "first", "second", "third", "other", "another",
         "every", "never", "always", "still", "using", "found", "shown", "given", "taken", "known", "about",
         "after", "before", "under", "above", "below", "between", "through", "during", "within", "because",
         "there", "their", "where", "while", "these", "those", "them", "they", "your", "more", "most", "very",
         "just", "also", "only", "here", "both", "make", "made", "done", "need", "want", "keep", "open", "close",
         "read", "write", "send", "sent", "post", "save", "load", "find", "show", "view", "edit", "drop", "copy",
         "move", "stop", "wait", "exit", "fail", "failed", "failure", "success", "allow", "allowed", "deny",
         "denied", "block", "blocked", "start", "started", "end", "ended", "get", "set", "put", "add", "del",
         "run", "new", "old", "next", "last", "back", "down", "into", "onto", "over", "for", "yes", "off", "out",
         "per", "via", "privilege", "privileges", "permission", "permissions", "credential", "credentials",
         "authentication", "authorization", "principal", "principals", "subject", "subjects", "logon", "login",
         "logout", "logoff", "policy", "policies", "security", "context", "access", "identity", "identities",
         "certificate", "signature", "unspecified", "everyone"}
KNOWN_SYSTEM_ACCOUNTS = frozenset({
    "root", "admin", "administrator", "system", "guest", "nobody", "daemon", "postgres", "mysql",
    "nginx", "apache", "www-data", "ubuntu", "centos", "ec2-user", "operator", "backup", "service",
})
JUNK_ENTITY_WORDS = frozenset((NOT_ACCOUNTS | PROSE) - KNOWN_SYSTEM_ACCOUNTS)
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


def _valid_host(h):
    """Reject 1-char tokens, 2-char non-numbered tokens, pure numbers ('10'), stop-words, or non-hostname garbage ('s', 'n', 'X')."""
    s = str(h or "").strip()
    low = s.lower()
    if low in JUNK_ENTITY_WORDS or len(s) < 2 or s.isdigit() or not any(c.isalpha() for c in s):
        return False
    if len(s) == 2 and not any(c.isdigit() for c in s):
        return False
    return bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9]", s))


def valid_entity(typ, val):
    """One shared validity rule across every entity kind (applied at extraction, drivers, credentials, and chains).
    Rejects stop-words, plain English prose words, 1-2 char junk hosts, pure numbers, and syntax artifacts while
    preserving real OS/service accounts and 2-char logon IDs."""
    t = str(typ or "").strip().lower()
    s = str(val or "").strip()
    if not s or "REDACTED" in s:
        return False
    low = s.lower()
    if t == "host":
        return _valid_host(s)
    if t == "account":
        if len(s) < 2 or s.isdigit() or not re.search(r"[A-Za-z0-9]", s):
            return False
        if low in KNOWN_SYSTEM_ACCOUNTS:
            return True
        if low in JUNK_ENTITY_WORDS:
            return False
        # Check bare part after DOMAIN\ or before @domain too
        bare = low.rsplit("\\", 1)[-1].split("@", 1)[0].strip()
        if not bare or (bare in JUNK_ENTITY_WORDS and "\\" not in low and "@" not in low):
            return False
        return True
    if t == "domain":
        return "." in s and len(s) >= 4 and low not in JUNK_ENTITY_WORDS
    if t == "ip":
        return bool(RE_IP.fullmatch(s)) and valid_ip(s)
    if t == "email":
        return "@" in s and "." in s.split("@", 1)[-1]
    return len(s) >= 2 and low not in JUNK_ENTITY_WORDS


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
            elif _valid_host(h):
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
        elif _valid_host(h):
            ents.add(("host", h.lower()))
    for rx in (RE_ACCOUNT, RE_ACCOUNT2, RE_SFTP):
        for m in rx.finditer(text):
            v = m.group(1).strip(".,;:'\"")
            if not valid_entity("account", v):
                continue
            ents.add(("account", v.lower()))
    if host_field and valid_entity("host", host_field):
        ents.add(("host", str(host_field).lower()))
    return ents


# =========================================================================== build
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


def _seed_options(s):
    _search_options(s)
    _exec_options(s)


def _search_options(s):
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


def _exec_options(s):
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
    ss.add_argument("--incomplete", action="store_true",
                    help="also search every unfinished seed already in case.json together in one combined search")
    ss.add_argument("--credentials", action="store_true",
                    help="also search the passwords the incident report found in clear (6 characters or more, not "
                         "mapped or unmapped yet), read from the case folder's credentials_found.json")
    for p_ in (s, ss):
        _seed_options(p_)

    r = sub.add_parser("recreate", help="discard the selected values' searches and run them again exactly as they "
                                        "were made (bounds, filters, limits); finishes a stopped one first")
    r.add_argument("case")
    r.add_argument("iocs", nargs="*", help="values (or a password's tag) already in the case")
    _exec_options(r)

    t = sub.add_parser("status", help="show what the case holds")
    t.add_argument("case")

    a, rest = ap.parse_known_args()
    if rest:              # "seeds ... -- VALUE": iocs takes none after the options, so values after "--" come back here
        if a.cmd in ("seeds", "recreate") and rest[0] == "--":
            a.iocs = list(a.iocs) + rest[1:]
        else:
            ap.error("unrecognized arguments: " + " ".join(rest))
    {"seed": cmd_seed, "seeds": cmd_seeds, "recreate": cmd_recreate, "status": cmd_status}[a.cmd](a)


if __name__ == "__main__":
    main()
