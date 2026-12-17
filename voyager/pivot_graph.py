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
import io
import json
import re
import shlex
import shutil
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
        ms.drop(args.case, ms.run_of(args.case, out_dir))     # first: a removal that stops keeps the folder
        shutil.rmtree(out_dir, ignore_errors=True)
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
    legacy = as_given(args.case, sd)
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


def seed_group_refs(sd):
    """All (gid, gi) pairs belonging to seed `sd`: its primary group plus any backward-extension backfill groups."""
    out, seen = [], set()
    if sd.get("group") and sd.get("gi") is not None:
        g = sd["group"]
        out.append((g, int(sd["gi"])))
        seen.add(g)
    for eg in (sd.get("extra_groups") or ()):
        if isinstance(eg, dict) and eg.get("group") and eg.get("gi") is not None and eg["group"] not in seen:
            out.append((eg["group"], int(eg["gi"])))
            seen.add(eg["group"])
    return out


def seed_all_groups(sd):
    """Every group id referenced by seed `sd` (primary first, then backfill slices)."""
    return [gid for gid, _ in seed_group_refs(sd)]


def is_later(eg):
    """True for a slice that extends a search towards now (after its end), False for an earlier backfill."""
    return isinstance(eg, dict) and eg.get("direction") == "later"


def seed_pending_backfills(sd):
    """Unfinished extension slices in `sd['extra_groups']`, each direction ordered closest-to-original first:
    earlier backfills by latest descending, then newer slices by earliest ascending."""
    egs = [eg for eg in (sd.get("extra_groups") or ()) if isinstance(eg, dict) and eg.get("group") and not eg.get("done")]
    back = sorted((eg for eg in egs if not is_later(eg)),
                  key=lambda eg: (int(eg.get("latest") or 0), int(eg.get("earliest") or 0)), reverse=True)
    fwd = sorted((eg for eg in egs if is_later(eg)), key=lambda eg: (int(eg.get("earliest") or 0), int(eg.get("latest") or 0)))
    return back + fwd


def _merge_stage1(dst, src):
    for key, val in src.items():
        if key not in dst:
            dst[key] = {"count": val["count"], "bins": dict(val["bins"])}
        else:
            dst[key]["count"] += val["count"]
            for b, c in val["bins"].items():
                dst[key]["bins"][b] = dst[key]["bins"].get(b, 0) + c


def seed_stage1(cdir, sd):
    """Stage-1 nodes of one seed, merged across its primary search (group or legacy folder) and any backfill groups."""
    merged = {}
    if sd.get("group"):
        d = Path(cdir) / "groups" / sd["group"] / "stage1"
        if d.is_dir():
            _merge_stage1(merged, stage1_nodes(d, f"s{sd['gi']}"))
    else:
        d = Path(cdir) / "seeds" / sd["slug"] / "stage1"
        if d.is_dir():
            _merge_stage1(merged, stage1_nodes(d))
    for eg in (sd.get("extra_groups") or ()):
        if not isinstance(eg, dict) or not eg.get("group") or eg.get("gi") is None:
            continue
        d = Path(cdir) / "groups" / eg["group"] / "stage1"
        if d.is_dir():
            _merge_stage1(merged, stage1_nodes(d, f"s{eg['gi']}"))
    return merged


def seed_raw(cdir, sd):
    """[(node.json path, tag)] of one seed's raw pulls across its primary search and any backfill groups.
    tag None: every event is the seed's (searched alone); otherwise the event's voyager_seeds field must hold it."""
    out = []
    if sd.get("group"):
        for meta in sorted(glob.glob(str(Path(cdir) / "groups" / sd["group"] / "raw" / "*" / "node.json"))):
            m = json.loads(Path(meta).read_text(encoding="utf-8"))
            if str(sd["gi"]) in [str(x) for x in m.get("seeds", [])]:
                out.append((meta, str(sd["gi"])))
    else:
        out.extend((m, None) for m in sorted(glob.glob(str(Path(cdir) / "seeds" / sd["slug"] / "raw" / "*" / "node.json"))))
    for eg in (sd.get("extra_groups") or ()):
        if not isinstance(eg, dict) or not eg.get("group") or eg.get("gi") is None:
            continue
        for meta in sorted(glob.glob(str(Path(cdir) / "groups" / eg["group"] / "raw" / "*" / "node.json"))):
            m = json.loads(Path(meta).read_text(encoding="utf-8"))
            if str(eg["gi"]) in [str(x) for x in m.get("seeds", [])]:
                out.append((meta, str(eg["gi"])))
    return out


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
                for k in ("group", "gi", "done", "variants", "search", "extra_groups", "base_earliest", "base_latest"):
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
                # Its folder goes, and with it the bounds a legacy stage 1 recorded: the definition (kept, or
                # recovered now) stays with every member, which are searched again together (#97)
                g0 = (case.get("groups") or {}).get(gid0) or {}
                if not g0.get("search") and g0:
                    _legacy_group_search(args, case, g0, peers, Path(args.case) / "groups" / gid0 / "stage1")
                kept = g0.get("search")
                if kept:
                    for p in peers:
                        if not p.get("search"):
                            p["search"] = dict(kept)
                    # durable before the folder (maybe its only record of the span) goes: a retry interrupted
                    # after the removal finds the group, still attached, with its definition (#97)
                    case_save(args.case, case)
                for p in peers:
                    p.pop("group", None)
                    p.pop("gi", None)
                (case.get("groups") or {}).pop(gid0, None)
                shutil.rmtree(Path(args.case) / "groups" / gid0, ignore_errors=True)
                for p in (peers if kept else [sd]):
                    if p not in new:
                        new.append(p)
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


def as_given(cdir, sd):
    """A single seed started before variants were recorded: it was searched, and resumes, as given."""
    return "variants" not in sd and bool(sd.get("slug")) and (Path(cdir) / "seeds" / sd["slug"] / "stage1").is_dir()


def seed_command(argv):
    """(command, values, options) of a mapper step as any version recorded it, else None: the root script's
    `seed <case> <value> options` (until 30 Nov) and `seeds <case> <values...> options` (1-4 Dec), then
    `seeds <case> options -- values` by the root script and, since 9 Dec, by `-m voyager.pivot_graph`."""
    argv = [str(a) for a in argv]
    i = next((k for k, a in enumerate(argv) if a == "voyager.pivot_graph" or Path(a).name == "pivot_graph.py"), None)
    if i is None or len(argv) < i + 3:
        return None
    cmd, rest = argv[i + 1], argv[i + 3:]
    if "--" in rest:
        stop = rest.index("--")
        return cmd, rest[stop + 1:], rest[:stop]
    if cmd == "seed":
        return cmd, rest[:1], rest[1:]
    k = next((k for k, a in enumerate(rest) if a.startswith("-")), len(rest))
    return cmd, rest[:k], rest[k:]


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
            parsed = seed_command(st.get("argv") or [])
            if not parsed or parsed[0] not in ("seed", "seeds") or sd["value"] not in parsed[1]:
                continue
            if parsed[0] == "seed" and sd.get("group"):
                continue                                           # one value alone: never a group's search
            ap = argparse.ArgumentParser(add_help=False, exit_on_error=False)
            _seed_options(ap)
            try:
                ns, _ = ap.parse_known_args(parsed[2])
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
    g = (case.get("groups") or {}).get(sd.get("group") or "")
    for o in (sd.get("search"), g.get("search") if g else None):
        if o and o.get("assumed"):
            return None, "the options it was searched with (only assumed when it was resumed)"
        if o:
            return dict(o), None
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
    out["no_variants"] = out["no_variants"] or as_given(cdir, sd)
    return out, None


def _parse_epoch(spec):
    """Parse an epoch int/string, ISO-8601 UTC/offset string, or Splunk time spec into exact integer epoch seconds."""
    if isinstance(spec, (int, float)):
        return int(spec)
    s = str(spec).strip()
    if re.fullmatch(r"\d{9,11}(\.\d+)?", s):
        return int(float(s))
    if re.search(r"(?:Z|[+-]\d{2}:?\d{2})$", s):
        try:
            return int(datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp())
        except ValueError:
            pass
    from voyager import splunk_export
    return int(splunk_export.parse_time(s))


def _seed_base_bounds(cdir, case, sd):
    """(base_lo, base_hi) epoch seconds of `sd`'s original primary search (excluding backfill slices), or None."""
    g = (case.get("groups") or {}).get(sd.get("group") or "") or {}
    gs = g.get("search") or {}
    if gs.get("earliest") is not None and gs.get("latest") is not None:
        return int(gs["earliest"]), int(gs["latest"])
    d = Path(cdir) / ("groups" if sd.get("group") else "seeds") / (sd.get("group") or sd.get("slug", "")) / "stage1"
    try:
        m = json.loads((d / "manifest.json").read_text(encoding="utf-8"))
        return int(m["earliest"]), int(m["latest"])
    except (OSError, ValueError, KeyError, TypeError):
        pass
    s = sd.get("search") or {}
    if s.get("earliest") is not None and s.get("latest") is not None:
        lo = int(sd["base_earliest"]) if sd.get("base_earliest") is not None else int(s["earliest"])
        hi = int(sd["base_latest"]) if sd.get("base_latest") is not None else int(s["latest"])
        return lo, hi
    return None


def _contiguous_lo(base_lo, extra_groups, *, include_pending=False):
    """Walk backwards contiguously from `base_lo` through adjacent backfill slices.
    When `include_pending` is False, ONLY `done == True` slices extend coverage so a failed/pending hole
    can never be falsely reported as covered."""
    cur = int(base_lo)
    slices = []
    for eg in (extra_groups or ()):
        if not isinstance(eg, dict) or eg.get("earliest") is None or eg.get("latest") is None:
            continue
        if not include_pending and not eg.get("done"):
            continue
        slices.append((int(eg["earliest"]), int(eg["latest"])))
    changed = True
    while changed:
        changed = False
        for lo, hi in slices:
            if lo < cur <= hi:
                cur = lo
                changed = True
    return cur


def _contiguous_hi(base_hi, extra_groups, *, include_pending=False):
    """Walk forwards contiguously from `base_hi` through adjacent newer slices; like `_contiguous_lo`, only
    finished slices count unless `include_pending`."""
    cur = int(base_hi)
    slices = [(int(eg["earliest"]), int(eg["latest"])) for eg in (extra_groups or ())
              if isinstance(eg, dict) and eg.get("earliest") is not None and eg.get("latest") is not None
              and (include_pending or eg.get("done"))]
    changed = True
    while changed:
        changed = False
        for lo, hi in slices:
            if lo <= cur < hi:
                cur = hi
                changed = True
    return cur


def seed_covered_bounds(cdir, case, sd, *, include_pending=False):
    """[lo, hi] contiguous epoch-second coverage of `sd` (primary + contiguous earlier and newer slices), or None."""
    base = _seed_base_bounds(cdir, case, sd)
    if base is None:
        return None
    base_lo, base_hi = base
    cov_lo = _contiguous_lo(base_lo, sd.get("extra_groups"), include_pending=include_pending)
    cov_hi = _contiguous_hi(base_hi, sd.get("extra_groups"), include_pending=include_pending)
    return [cov_lo, cov_hi]


def search_bounds(cdir, case, sd):
    """[earliest, latest] (epoch seconds) a seed's search contiguously covers, or None when not recorded."""
    cov = seed_covered_bounds(cdir, case, sd, include_pending=False)
    if cov is not None:
        return cov
    for o in (sd.get("search"), ((case.get("groups") or {}).get(sd.get("group") or "") or {}).get("search")):
        if o and o.get("earliest") is not None:
            return [int(o["earliest"]), int(o["latest"])]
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


def _team_definition(cdir, case, team):
    """Resolve the recorded search definition for a whole team (fail closed if any member lacks one or disagrees)."""
    found = [legacy_definition(cdir, case, s) for s in team]
    missing = next((m for d, m in found if d is None), None)
    if missing is None and len({json.dumps(d, sort_keys=True) for d, _ in found}) > 1:
        missing = "settings its values agree on (their records disagree)"
    if missing is not None:
        return None, missing
    return dict(found[0][0]), None


def _add_backfill_group(cdir, case, team, orig_def, gap_lo, gap_hi, *, earliest_label=None, update_inv_earliest=False,
                        avoid=(), later=False, save_legacy=True):
    """Allocate ONE new backfill group for THIS exact original search `team` over half-open [gap_lo, gap_hi).
    Never buckets across separate searches. Persists recovered legacy definitions in a dedicated save BEFORE
    creating the backfill or ever changing any seed's earliest bound."""
    groups = case.setdefault("groups", {})
    # Persist recovered legacy definition on every team member and primary group FIRST (own case_save)
    # before creating any backfill group or ever changing earliest.
    primary_gid = team[0].get("group")
    persisted_legacy = False
    if primary_gid and primary_gid in groups and not groups[primary_gid].get("search"):
        groups[primary_gid]["search"] = dict(orig_def)
        persisted_legacy = True
    for s in team:
        if not s.get("search"):
            s["search"] = dict(orig_def)
            persisted_legacy = True
        if s.get("base_earliest") is None or s.get("base_latest") is None:
            base = _seed_base_bounds(cdir, case, s)
            if s.get("base_earliest") is None:
                s["base_earliest"] = int(base[0]) if base else int(orig_def["earliest"])
            if s.get("base_latest") is None:
                s["base_latest"] = int(base[1]) if base else int(orig_def["latest"])
            persisted_legacy = True
    if persisted_legacy and save_legacy:
        case_save(cdir, case)
    # Build the backfill slice definition: exact original filters/options, half-open [gap_lo, gap_hi).
    slice_def = {k: v for k, v in orig_def.items() if k != "slices"}
    slice_def["earliest"] = int(gap_lo)
    slice_def["latest"] = int(gap_hi)
    n_gid = len(groups) + 1
    while True:
        gid = f"g{n_gid:02d}_" + hashlib.sha1("\n".join(s["value"] for s in team).encode()).hexdigest()[:8]
        if gid not in groups and gid not in avoid and not (Path(cdir) / "groups" / gid).exists():
            break
        n_gid += 1
    groups[gid] = {
        "values": [s["value"] for s in team],
        "earliest": str(int(gap_lo)),
        "latest": str(int(gap_hi)),
        "search": slice_def,
        "backfill_of": primary_gid or team[0].get("slug"),
        "added": datetime.now().isoformat(timespec="seconds"),
    }
    entry_base = {"group": gid, "earliest": int(gap_lo), "latest": int(gap_hi), "done": False}
    if earliest_label:
        entry_base["earliest_label"] = str(earliest_label)
    if update_inv_earliest:
        entry_base["update_inv_earliest"] = True
    if later:
        entry_base["direction"] = "later"
    for i, s in enumerate(team):
        s.setdefault("extra_groups", []).append({**entry_base, "gi": i})
    return gid


def _recreate_slices(case, team, d):
    """(definition of the original search, [earlier slices], None) of a search extended backwards: each slice is
    made again over its own bounds with its own per-source limits, never as one wider search (a source within the
    limit in each slice may be over it across both). (None, None, what is missing) when the original bounds or any
    slice's definition was not kept: then nothing of the search may be discarded."""
    groups = case.get("groups") or {}
    sd = team[0]
    extra = sd.get("extra_groups") or []
    if not extra:
        return dict(d), [], None

    def bounded(o):
        return isinstance(o, dict) and o.get("earliest") is not None and o.get("latest") is not None

    g = groups.get(sd.get("group") or "") or {}
    if bounded(g.get("search")):
        base = dict(g["search"])
    elif sd.get("base_earliest") is not None:
        base = dict(d)
        base["earliest"] = int(sd["base_earliest"])
        if sd.get("base_latest") is not None:
            base["latest"] = int(sd["base_latest"])
    else:
        return None, None, "the bounds of its original search (before it was extended)"
    slices = []
    for eg in extra:
        gs = (groups.get((eg or {}).get("group") or "") or {}).get("search") if isinstance(eg, dict) else None
        if not bounded(gs):
            return None, None, "the settings of an earlier interval it was extended over"
        slices.append({"search": dict(gs), "earliest_label": eg.get("earliest_label"), "later": is_later(eg)})
    slices.sort(key=lambda x: -int(x["search"]["latest"]))                 # closest to the original first
    return base, slices, None


def _recreate_plan(cdir, case, defs):
    """Detach the searches of the selected seeds and record what is to be discarded, in one save. A seed
    searched with others makes their whole search again (same definition, same members): what a search kept
    can't be split between its values, so making it again whole is the only way nothing is counted twice and
    nothing it no longer finds stays. A search extended backwards is made again slice by slice."""
    groups = case.setdefault("groups", {})
    drops, sel, teams, slices = [], [], [], []
    for v, d in defs.items():
        sd = next(s for s in case["seeds"] if s["value"] == v)
        if sd in sel:
            continue
        team = search_team(case, sd)
        base, extra, _ = _recreate_slices(case, team, d)
        drops.append(f"groups/{sd['group']}" if sd.get("group") else f"seeds/{sd['slug']}")
        groups.pop(sd.get("group") or "", None)
        for eg in sd.get("extra_groups") or ():
            if isinstance(eg, dict) and eg.get("group"):
                drops.append(f"groups/{eg['group']}")
                groups.pop(eg["group"], None)
        for s in team:
            for k in ("group", "gi", "done", "variants", "extra_groups", "base_earliest", "base_latest"):
                s.pop(k, None)
            s["search"] = dict(base)
            sel.append(s)
        teams.append([s["value"] for s in team])
        slices.append(extra)
    # each search is made again as itself: two searches that happen to look alike stay two (their own members,
    # their own per-source limits)
    case["recreate"] = {"values": [s["value"] for s in sel], "teams": teams, "slices": slices, "drops": drops,
                        "phase": "discard", "started": datetime.now().isoformat(timespec="microseconds")}
    _recreate_inventory(Path(cdir), case["recreate"])
    case_save(cdir, case)


def _recreate_inventory(cdir, mark):
    from voyager import owned_discard as owned
    roots = [owned.checked(cdir, pre) for pre in mark["drops"]]
    entries = owned.inventory(cdir, [p for root in roots for p in owned.search_files(root)])
    paths = {rel for rel, _ in entries}
    mark["files"] = entries
    mark["unknown"] = sorted(p for root in roots for p in owned.unknown_files(cdir, root, paths))
    mark["dirs"] = sorted({parent.relative_to(cdir).as_posix() for root in roots for rel in paths
                           if root in (cdir / rel).parents for parent in (cdir / rel).parents
                           if parent == root or root in parent.parents} | set(mark["drops"]))


def _allocate_recreate(cdir, case, mark):
    """Pure allocation: the caller saves the whole group list with its phase, or none of it."""
    avoid = {p.split("/", 1)[1] for p in mark["drops"] if p.startswith("groups/")}
    teams = mark.get("teams") or [mark["values"]]
    all_slices = mark.get("slices") or [[] for _ in teams]
    allocated = []
    for team, extra in zip(teams, all_slices):
        sds = [s for v in team for s in case["seeds"] if s["value"] == v and not s.get("group")]
        made = _add_groups(cdir, case, sds, avoid)
        team_groups = list(made)
        if extra and len(made) != 1:
            raise RuntimeError("Cannot allocate the exact search members for a replay")
        if extra:
            members = sorted(sds, key=lambda s: s["gi"])
            for s in members:
                s["base_earliest"] = int(s["search"]["earliest"])
                s["base_latest"] = int(s["search"]["latest"])
            for x in extra:
                team_groups.append(_add_backfill_group(
                    cdir, case, members, x["search"], x["search"]["earliest"], x["search"]["latest"],
                    earliest_label=x.get("earliest_label"), avoid=avoid, later=bool(x.get("later")), save_legacy=False))
        allocated.append(team_groups)
    mark["groups"] = [gid for team_groups in allocated for gid in team_groups]
    return allocated


def _recreate_finish(args):
    """Discard, then search again; each step is recorded, so a stopped run goes on where it stopped."""
    from voyager import owned_discard as owned
    cdir = Path(args.case)
    case = case_load(cdir)
    mark = case["recreate"]
    if mark["phase"] == "discard":
        if "files" not in mark:  # an interruption on an older version
            _recreate_inventory(cdir, mark)
            case_save(cdir, case)
        for pre in mark["drops"]:
            _sinks().drop(cdir, pre)
        owned.finish(cdir, mark["files"], cdir / ".recreate-discard.json", mark["started"])
        owned.empty_dirs(cdir, mark["dirs"])
        for rel in mark["unknown"]:
            print(f"Retained unrecognised file: {rel}")
        _allocate_recreate(cdir, case, mark)
        mark["phase"] = "search"
        case_save(cdir, case)
    elif mark.get("groups") is None:
        _allocate_recreate(cdir, case, mark)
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
        if any(seed_pending_backfills(s) for s in team):
            why = "an earlier backfill of its search is unfinished; finish it before searching again"
            for s in team:
                skipped[s["value"]] = why
            print(f"  {_shown(sd)}: left as it is; {why}.")
            continue
        # one answer for the whole search: every value in it must lead to the same recorded definition
        found = [legacy_definition(args.case, case, s) for s in team]
        missing = next((m for d, m in found if d is None), None)
        if missing is None and len({json.dumps(d, sort_keys=True) for d, _ in found}) > 1:
            missing = "settings its values agree on (their records disagree)"
        if missing is None:
            missing = _recreate_slices(case, team, found[0][0])[2]       # every slice must be reproducible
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


def cmd_extend(args):
    """Extend existing searches backwards to an earlier start time (--earliest), or towards a later fixed end time
    (--latest, "Extend to now": the newer half-open [old_hi, new_hi) from each search's own verified end), by
    pulling ONLY the missing half-open [new_lo, old_lo) interval, keeping existing results, the original end bound, the original filters/options,
    and each original search's exact membership (one backfill group per original search, never merged across
    searches). If --earliest is omitted, resumes any unfinished backfill slices; if a backfill is already
    pending and a different start time is requested, refuses with a clear reason so no hole or overlap can occur."""
    progress.stage("Extending searches backwards")
    case = case_load(args.case)
    if case.get("recreate"):
        print("A discard-and-search-again run has not finished yet. Finish it before extending searches backwards.",
              file=sys.stderr)
        sys.exit(1)
    from voyager import cred_seeds
    by_ref = {}
    for s in case["seeds"]:
        by_ref[s["value"]] = s["value"]
        if s.get("kind") == "credential":
            by_ref[cred_seeds.tag(s["value"])] = s["value"]
    raw_iocs = [x.strip() for x in (getattr(args, "iocs", None) or ()) if x and x.strip()]
    if raw_iocs:
        vals = []
        for v in raw_iocs:
            if v not in by_ref:
                print("  A value given is not in this case; skipped.")
            elif by_ref[v] not in vals:
                vals.append(by_ref[v])
    else:
        vals = [s["value"] for s in case["seeds"]]
    if not vals:
        print("No existing values to extend.")
        return
    want_spec = (getattr(args, "earliest", None) or "").strip()
    want_lo = _parse_epoch(want_spec) if want_spec else None
    hi_spec = (getattr(args, "latest", None) or "").strip()
    want_hi = _parse_epoch(hi_spec) if hi_spec else None         # read once: every search ends at the same time
    if want_lo is not None and want_hi is not None:
        print("Extend either to an earlier start or to a later end, not both at once.", file=sys.stderr)
        sys.exit(2)
    skipped, teams_to_process, seen = {}, [], set()
    for v in vals:
        sd = next((s for s in case["seeds"] if s["value"] == v), None)
        if sd is None or v in seen:
            continue
        team = search_team(case, sd)
        seen.update(s["value"] for s in team)
        if not all(s.get("done") for s in team):
            why = "its original search has not finished yet (finish it before extending backwards)"
            for s in team:
                skipped[s["value"]] = why
            print(f"  {_shown(sd)}: skipped; {why}.")
            continue
        orig_def, missing = _team_definition(args.case, case, team)
        if missing is not None:
            for s in team:
                skipped[s["value"]] = missing
            print(f"  {_shown(sd)}: skipped; {missing} were not recorded, so it cannot be extended safely.")
            continue
        pending = seed_pending_backfills(team[0])
        same = ((want_lo is not None and any(not is_later(eg) and int(eg["earliest"]) == want_lo for eg in pending))
                or (want_hi is not None and any(is_later(eg) and int(eg["latest"]) == want_hi for eg in pending)))
        if pending and (want_lo is not None or want_hi is not None) and not same:
            eg0 = pending[0]
            why = (f"an extension of its search ({eg0['earliest']} -> {eg0['latest']}) is still unfinished; "
                   f"finish it before extending further")
            for s in team:
                skipped[s["value"]] = why
            print(f"  {_shown(sd)}: refused; {why}.")
            continue
        teams_to_process.append(([s["value"] for s in team], orig_def))
    if skipped:
        case["extend_skipped"] = skipped
    else:
        case.pop("extend_skipped", None)
    case_save(args.case, case)
    if not teams_to_process:
        return

    failed = 0
    ran_any = False
    extended_count = 0
    # Investigation-wide intent only: a request naming specific values never sets or inherits update_inv_earliest.
    want_update_meta = bool(getattr(args, "update_inv_earliest", False)) and not raw_iocs
    meta_candidates = []
    for team_vals, orig_def in teams_to_process:
        case = case_load(args.case)
        team = [next(s for s in case["seeds"] if s["value"] == v) for v in team_vals]
        # 1) Resume any unfinished backfill slices for this team first (closest-to-original first).
        #    Stop this team immediately if an adjacent slice fails so a disjoint hole is never created.
        pending = seed_pending_backfills(team[0])
        team_failed = False
        for eg in pending:
            ran_any = True
            print(f"  {_shown(team[0])}: resuming unfinished backfill {eg['earliest']} -> {eg['latest']}"
                  + (f" (with {len(team) - 1} other value(s))" if len(team) > 1 else ""))
            rc = run_group(args, eg["group"])
            if rc != 0:
                failed += 1
                team_failed = True
                break
            extended_count += 1
            if not raw_iocs and not is_later(eg) and (want_update_meta or eg.get("update_inv_earliest")):
                meta_candidates.append((int(eg["earliest"]), eg.get("earliest_label") or str(int(eg["earliest"]))))
        if team_failed:
            continue
        # 2) After contiguous pending slices succeed, compute the remaining gap: [want_lo, cov_lo) backwards or
        #    [cov_hi, want_hi) towards the fixed end.
        if want_lo is None and want_hi is None:
            continue
        case = case_load(args.case)
        team = [next(s for s in case["seeds"] if s["value"] == v) for v in team_vals]
        cov = seed_covered_bounds(args.case, case, team[0], include_pending=False)
        if cov is None:
            continue
        cov_lo, cov_hi = cov
        if want_hi is not None:
            if want_hi <= cov_hi:
                print(f"  {_shown(team[0])}: already covers {cov_lo} -> {cov_hi}; nothing newer to pull.")
                continue
            gid = _add_backfill_group(args.case, case, team, orig_def, cov_hi, want_hi, later=True)
            case_save(args.case, case)
            ran_any = True
            print(f"  {_shown(team[0])}: pulling the newer interval {cov_hi} -> {want_hi} "
                  f"(keeping {cov_lo} -> {cov_hi})"
                  + (f", with {len(team) - 1} other value(s) of its search" if len(team) > 1 else ""))
            if run_group(args, gid) != 0:
                failed += 1
            else:
                extended_count += 1
            continue
        if want_lo >= cov_lo:
            print(f"  {_shown(team[0])}: already covers {cov_lo} -> {cov_hi}; nothing earlier to backfill.")
            continue
        label = want_spec if want_spec else str(want_lo)
        gid = _add_backfill_group(args.case, case, team, orig_def, want_lo, cov_lo,
                                  earliest_label=label, update_inv_earliest=want_update_meta)
        case_save(args.case, case)
        ran_any = True
        print(f"  {_shown(team[0])}: backfilling earlier gap {want_lo} -> {cov_lo} "
              f"(keeping {cov_lo} -> {cov_hi})"
              + (f", with {len(team) - 1} other value(s) of its search" if len(team) > 1 else ""))
        rc = run_group(args, gid)
        if rc != 0:
            failed += 1
        else:
            extended_count += 1
            if want_update_meta:
                meta_candidates.append((int(want_lo), label))

    if not ran_any:
        print("Nothing to backfill.")
        return
    if failed:
        print(f"\nDone with {failed} unfinished backfill search(es). Run the same command again to resume.")
        sys.exit(1)
    # Only advance investigation.json["earliest"] AFTER an investigation-wide backfill (or its resumed
    # investigation-wide pending backfill) finishes cleanly with >=1 search extended; never touch latest.
    if extended_count > 0 and meta_candidates:
        inv_p = Path(args.case).resolve().parent / "investigation.json"
        if inv_p.is_file():
            from voyager import jobrun
            new_lo, new_lbl = min(meta_candidates, key=lambda pair: pair[0])
            with jobrun.locked(inv_p):
                inv = json.loads(inv_p.read_text(encoding="utf-8"))
                cur_lo = None
                if inv.get("earliest"):
                    try:
                        cur_lo = _parse_epoch(inv["earliest"])
                    except SystemExit:
                        cur_lo = None
                if not isinstance(inv.get("archived"), dict) and (cur_lo is None or new_lo < cur_lo):
                    inv["earliest"] = new_lbl
                    tmp = inv_p.with_suffix(".json.tmp")
                    tmp.write_text(json.dumps(inv, indent=2), encoding="utf-8")
                    tmp.replace(inv_p)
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


def _topup_pull(args, top, q, out, earliest, latest, masks, windows, meta):
    """Auto top-up of one finished raw pull (round 3): its committed windows exported once into a replay of their own
    (<pull>/.topup/<key>, exportfiles.REPLAY_DIR: never the pull's manifest, records, coverage or resume state), then
    read locally once per planned module (top["plan"][run]), each in one transaction (mapper_store.topup_unit). A
    pull made with another search, unfinished, with an earlier version's files, or whose windows disagree with its
    records is not read: its modules record it as not updated (an_gap), and a top-up never resets a pull. The key
    binds the search and the windows: a replay resumes only under the same ones; another key's is removed. The job's
    record (top["record"], topup.Record) holds the replay folder, whether it was exported and each unit's outcome.
    `windows` (the pull's planned ranges) is not used. Returns the export's exit code (1 for a full disk)."""
    import hashlib
    from voyager import exportfiles, topup
    from voyager import mapper_store as ms
    from voyager import splunk_export
    out, rec = Path(out), top["record"]
    run = ms.run_of(args.case, out)
    names = [n for n in top["plan"].get(run) or () if not rec.done(run, n)]
    if not names:
        return 0

    def gap(why):
        print(f"         top-up: {why}; what the pull holds is kept")
        if not getattr(args, "dry_run", False):
            ms.topup_gap(args.case, out, names, why)
            for n in names:
                rec.unit(run, n, f"not updated: {why}")
        return 0

    if not (out / "node.json").is_file() or ms.legacy_parts(out):
        return gap("not read: the pull is unfinished or holds an earlier version's files")
    man = splunk_export.Manifest(out)
    try:
        man.load()
    except (OSError, ValueError):
        return gap("not read: the pull's manifest cannot be read")
    if man.data.get("query_sha256") != splunk_export.query_hash(q):
        return gap("not read: the pull's search changed since it was made")
    held = ms.pull_windows(args.case, run)
    try:
        done = {int(w["n"]): (float(w["earliest"]), float(w["latest"])) for w in man.data.get("windows") or []
                if w.get("state") == "done"}
    except (KeyError, TypeError, ValueError):
        done = None
    if not held or done != held or len(set(held.values())) != len(held):
        return gap("not read: the pull's windows and its records disagree")
    if getattr(args, "dry_run", False):
        print(f"         top-up for {', '.join(names)}: {len(held)} window(s) to read again")
        return 0
    key = hashlib.sha256(json.dumps({"query": man.data["query_sha256"], "windows": sorted(
        [n, e, lt] for n, (e, lt) in held.items())}, sort_keys=True).encode()).hexdigest()[:16]
    root = out / exportfiles.REPLAY_DIR
    if root.is_dir():
        for p in root.iterdir():                    # another key's replay: never resumed
            if p.name != key and p.is_dir():
                shutil.rmtree(p, ignore_errors=True)
    rdir = root / key
    rec.pull(run, rdir)
    files = topup.ReplayFiles(rdir, {b: n for n, b in held.items()})
    if not all(files.file(n) for n in held):
        print(f"         top-up for {', '.join(names)}: {len(held)} window(s) read again")
        try:
            rc = _topup_export(args, q, rdir, earliest, latest, sorted(held.values()), masks, files)
        except OSError as e:                        # a full disk: the replay stops, what was held stays
            print(f"  !! top-up export stopped ({e}); the next start resumes it", file=sys.stderr)
            return 1
        finally:
            files.close()
        if rc or not all(files.file(n) for n in held):
            return rc or 1
    rec.exported(run)

    def still():                                    # the pull's search, at the swap
        m = splunk_export.Manifest(out)
        try:
            m.load()
        except (OSError, ValueError):
            return False
        return m.data.get("query_sha256") == splunk_export.query_hash(q)

    for name in names:
        wins = [({"n": n, "earliest": e, "latest": lt}, topup.batches(files.file(n)))
                for n, (e, lt) in sorted(held.items())]
        status, why = ms.topup_unit(args.case, out, meta, name, wins, still=still)
        said = status if why is None else f"{status}: {why}"
        rec.unit(run, name, said)
        print(f"         top-up {name}: {said}")
    shutil.rmtree(rdir, ignore_errors=True)
    if root.is_dir() and not any(root.iterdir()):
        root.rmdir()
    return 0


def _topup_export(args, query, rdir, earliest, latest, windows, masks, sink):
    """The replay's export: one window per range, newest first, into the replay's own folder."""
    from voyager import pull
    print(f"\n>>> top-up -> {rdir}\n    {(mask_all(query, masks) if masks else query)[:300]}", flush=True)
    se, sp = exporter(args)
    Path(rdir).mkdir(parents=True, exist_ok=True)
    return pull.run_pull((se, sp), query, rdir, earliest, latest, sink, chunk=None, windows=windows,
                         max_jobs=args.max_jobs, app=args.app, poll=int(args.poll or 15),
                         masks=[v for sec in masks for _, v in variants(sec)], search_level="fast", retry_failed=True)


def _reset_export_dir(case_dir, out_dir):
    """Remove an unfinished export folder whose group membership changed and drop its rows from mapper.db: the rows
    first, so a removal that stops (DropBusy, raised to the caller) keeps the folder and the next run finishes it."""
    from voyager import mapper_store
    mapper_store.drop(case_dir, Path(out_dir).resolve().relative_to(Path(case_dir).resolve()).as_posix())
    shutil.rmtree(out_dir, ignore_errors=True)


def _group_members(case, gid):
    """Return [(gi, sd), ...] for every seed belonging to `gid` (either as primary group or as a backfill slice)."""
    out = []
    for s in case["seeds"]:
        if s.get("group") == gid and s.get("gi") is not None:
            out.append((int(s["gi"]), s))
            continue
        for eg in (s.get("extra_groups") or ()):
            if isinstance(eg, dict) and eg.get("group") == gid and eg.get("gi") is not None:
                out.append((int(eg["gi"]), s))
                break
    out.sort(key=lambda pair: pair[0])
    return out


def _searched_span(o, stage1):
    """(start, end) epoch seconds the stage-1 counts were searched over: the recorded search's bounds; for a group
    made before searches were recorded (Release 19.1), whose bounds may be relative ("-7d"), the bounds its stage 1
    recorded. None when neither is known: the windows are then not clipped (read again now, "-7d" would move the
    span and could drop every window)."""
    try:
        return int(o["earliest"]), int(o["latest"])
    except (KeyError, TypeError, ValueError):
        pass
    try:
        m = json.loads((Path(stage1) / "manifest.json").read_text(encoding="utf-8"))
        return int(m["earliest"]), int(m["latest"])
    except (OSError, KeyError, TypeError, ValueError):
        return None


def _legacy_group_search(args, case, g, members, stage1):
    """The search of a group made before Release 19.1, which kept only its seeds' bounds (often relative, "-7d"):
    the definition legacy_definition recovers (stage-1 bounds and the options of the job that made it), else this
    job's options, marked assumed, over the bounds its stage 1 recorded, else, never searched, over its bounds read
    now, as it is
    searched now. Kept with the group (saved before any reset), so a stage 1 reset later (members changed) searches
    the same span again. A stage 1 that recorded no bounds leaves its span unknown: nothing is kept, as before."""
    o, _ = legacy_definition(args.case, case, members[0])
    if o is None:
        span = _searched_span({}, stage1)
        if span:
            # the span is the one searched; the options are this job's, assumed: a replay that must repeat the
            # original search (rebuild, recreate) never takes them for the recorded ones (legacy_definition)
            o = {**search_definition(args, None, None), "earliest": span[0], "latest": span[1], "assumed": True}
        elif not (Path(stage1) / "manifest.json").exists():
            o = search_definition(args, g["earliest"], g["latest"])
        else:
            return {**search_definition(args, None, None), "earliest": g["earliest"], "latest": g["latest"]}
    g["search"] = o
    return o


def run_group(args, gid):
    progress.stage(f"Searching group {gid}")
    case = case_load(args.case)
    g = case["groups"][gid]
    pairs = _group_members(case, gid)
    if not pairs:
        return 0
    members = [sd for _, sd in pairs]
    by_gi = {gi: sd for gi, sd in pairs}
    gdir = Path(args.case) / "groups" / gid
    o = g.get("search") or _legacy_group_search(args, case, g, members, gdir / "stage1")
    var = {}
    for gi, sd in pairs:
        var[gi] = [("as given", sd["value"])] if o["no_variants"] else list(variants(sd["value"]))
        sd["variants"] = [lbl for lbl, _ in var[gi]]
    case_save(args.case, case)
    terms = {i: seed_terms(v) for i, v in var.items()}
    masks = [sd["value"] for sd in members if sd.get("kind") == "credential"]     # Y2: the logged searches
    print(f"\n=== Searching {len(members)} value(s) together ({g['earliest']} -> {g['latest']}): "
          + ", ".join(f"{_shown(sd)} ({len(var[gi])} form(s))" for gi, sd in pairs))
    if any("*" in v for vs in var.values() for _, v in vs):
        print("  NOTE: '*' is a wildcard in Splunk searches, even in quotes; results may include extra matches.")
    any_terms = "(" + " OR ".join(terms[i] for i in sorted(terms)) + ")"
    marks = ", ".join(f"s{i}=if(searchmatch({eval_str(terms[i])}),1,0)" for i in sorted(terms))
    sums = " ".join(f"sum(s{i}) as s{i}" for i in sorted(terms))
    base = o["base_search"] or "index=*"
    q1 = f"{base} {any_terms} | eval {marks} | bin _time span=1h | stats count {sums} by index sourcetype _time"
    st1 = _manifest_state(gdir / "stage1", q1)
    top = getattr(args, "topup", None)
    if top is not None and st1 != "done":
        print("  -> top-up: this group's stage 1 is unfinished; its own search reads every module")
        return 0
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
    for gi, sd in pairs:
        n = per[gi]
        print(f"  {_shown(sd)}: {sum(d['count'] for d in n.values()):,} events in {len(n)} index/sourcetype node(s)")
    if not keys:
        print("\nStage 1 found no events for these values in the range.")
    failed = 0
    span = _searched_span(o, gdir / "stage1")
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
        # Stage 1 bins are whole hours, but the original search can begin or end inside an hour.
        start, end = span or (float("-inf"), float("inf"))
        clipped = [(max(a, start), min(b, end), n) for (a, b), n in zip(rngs, sizes)
                   if max(a, start) < min(b, end)]
        if not clipped:
            continue  # passing an empty explicit list would make the exporter plan the full interval
        rngs = [(a, b) for a, b, _ in clipped]
        print(f"         {len(rngs)} window(s) for about {sum(n for _, _, n in clipped):,} events "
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
        if top is not None:
            if _topup_pull(args, top, q2, out, str(o["earliest"]), str(o["latest"]), masks, rngs, meta):
                failed += 1
                print(f"  !! top-up of {idx}/{st} did not finish; the next start resumes it")
            continue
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
    if top is not None:                 # a top-up changes no search: its seeds' bounds stay as they are
        return 1 if failed else 0
    if not failed:
        case = case_load(args.case)
        for sd in case["seeds"]:
            if sd.get("group") == gid:
                sd["done"] = True
            for eg in (sd.get("extra_groups") or ()):
                if isinstance(eg, dict) and eg.get("group") == gid:
                    eg["done"] = True
                    # Only widen sd["search"]["earliest"] and sd["earliest"] across CONTIGUOUS done slices
                    # connected to the original search (never jumping across a failed/pending gap).
                    cov = seed_covered_bounds(args.case, case, sd, include_pending=False)
                    if cov is not None and isinstance(sd.get("search"), dict):
                        old_lo = int(sd["search"]["earliest"])
                        if cov[0] < old_lo:
                            sd["search"]["earliest"] = int(cov[0])
                            # Pick the label of the slice that reaches cov[0], else exact epoch string.
                            lbl = next((e.get("earliest_label") for e in (sd.get("extra_groups") or ())
                                        if isinstance(e, dict) and e.get("done")
                                        and int(e.get("earliest", -1)) == int(cov[0]) and e.get("earliest_label")), None)
                            sd["earliest"] = lbl or str(int(cov[0]))
                        if cov[1] > int(sd["search"]["latest"]):
                            sd["search"]["latest"] = int(cov[1])
                            sd["latest"] = str(int(cov[1]))          # an absolute end, never a moving "now"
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
# an empty assignment followed by another option (--token= --port 443) has no value: the option is not one
RE_SECRETS = re.compile(r"(?i)\b(password|passwd|pwd|pass|secret|token|apikey|api_key|authorization)(\s*[=:]\s*(?:(?:basic|bearer|digest|negotiate|ntlm)\s+)?)(?!(?<=\s)--?[A-Za-z])(\"[^\"]*\"|'[^']*'|[^\s,;&\"'}]+)")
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
_FALLBACK_TOKEN = re.compile(r"[^\s;&|]+|[;&|]+")
_USER_CRED_FLAG = re.compile(r"^(?:-u|--user)$", re.I)
_UID_GID = re.compile(r"^\d+:\d+$")
_MAX_USEROPT_DEPTH = 3
# Verbatim 3a47dbe RE_USEROPT kept private to form the union with the recursive tokeniser (no regression by construction).
_LEGACY_USEROPT = re.compile(
    r"""((?<![\w-])(?:-u|--user)(?:\s+|=|,\s*)['"]?(?!\d+:\d+(?![^\s'",]))[^\s:'"]+:)"""
    r"""(?!\*{3}|REDACTED)([^\s'",]+)"""
)
_LEGACY_USEROPT_PFX = re.compile(r"""^(?:-u|--user)(?:\s+|=|,\s*)['"]?""")


def _legacy_user_option_spans(text):
    """Spans from verbatim 3a47dbe _LEGACY_USEROPT, normalized to (sec_start, sec_end, user, secret_val, flag, opt_start)."""
    out = []
    for m in _LEGACY_USEROPT.finditer(text):
        opt = m.group(1)
        flag = "--user" if opt.lower().startswith("--") else "-u"
        user = _LEGACY_USEROPT_PFX.sub("", opt).rstrip(":")
        out.append((m.start(2), m.end(2), user, m.group(2), flag, m.start(1)))
    return out


def _inner_quoted_slices(text, start, end):
    """Yield (quote_ch, inner_start, inner_end) for every balanced quoted span anywhere inside text[start:end],
    including when punctuation (such as ')' or ',') surrounds the quotes."""
    i = start
    while i < end:
        ch = text[i]
        if ch in ("'", '"'):
            j = i + 1
            while j < end:
                c = text[j]
                if ch == '"' and c == "\\" and j + 1 < end:
                    j += 2
                    continue
                if c == ch:
                    yield ch, i + 1, j
                    i = j + 1
                    break
                j += 1
            else:
                i += 1
            continue
        i += 1


def _scan_compact_comma_token(raw, start):
    """Match compact comma-delimited option tokens such as 'example,-u,alice:Marker' or '-u,alice:part,Marker'.
    A comma ends an option name; it never splits a password value that comes after the colon.
    Returns (span_or_None, occ_or_None, needs_next_flag)."""
    pos = 0
    n = len(raw)
    while pos < n:
        comma = raw.find(",", pos)
        seg = raw[pos:] if comma == -1 else raw[pos:comma]
        # Skip JSON-quoted array tokens ("-u"); _json_user_option_spans handles JSON arrays with exact boundaries.
        if len(seg) >= 2 and seg[0] == '"' and seg[-1] == '"':
            if comma == -1:
                break
            pos = comma + 1
            continue
        seg_clean = seg.strip("'").lstrip("(")
        name, eq, _ = seg_clean.partition("=")
        if eq and _USER_CRED_FLAG.fullmatch(name):
            eq_pos = raw.find("=", pos)
            occ = (start + pos, start + n)
            classified = _classify_user_arg(raw[eq_pos + 1:], start + eq_pos + 1)
            if classified is not None:
                a, b, user, sec_val, is_exempt = classified
                if is_exempt:
                    return None, (a, b), occ, None
                return (a, b, user, sec_val, name.lower()), None, occ, None
            return None, None, occ, None
        if seg_clean.lower() in ("-u", "--user"):
            if comma == -1:
                return None, None, None, None
            rest = raw[comma + 1:]
            if not rest:
                return None, None, None, seg_clean.lower()
            occ = (start + pos, start + n)
            classified = _classify_user_arg(rest, start + comma + 1)
            if classified is not None:
                a, b, user, sec_val, is_exempt = classified
                if is_exempt:
                    return None, (a, b), occ, None
                return (a, b, user, sec_val, seg_clean.lower()), None, occ, None
            return None, None, occ, None
        if comma == -1:
            break
        pos = comma + 1
    return None, None, None, None


def _shlex_tokens(text):
    """Tokenise text once with stdlib shlex.shlex (posix=True, punctuation_chars=';&|', whitespace_split=True),
    recording each token's (decoded_value, start, end) span in text. Unquoted shell operators (; | & && ||)
    end bare values; quoted values keep spaces, commas, and operators. On unbalanced quotes, falls back to a
    plain non-whitespace/operator token for the offending span and resumes shlex on the tail."""
    n = len(text)
    out = []
    pos = 0
    while pos < n:
        lex = shlex.shlex(io.StringIO(text[pos:]), posix=True, punctuation_chars=";&|")
        lex.whitespace_split = True
        lex.commenters = ""
        ws = lex.whitespace
        base = pos
        try:
            while True:
                while pos < n and text[pos] in ws:
                    pos += 1
                if pos >= n:
                    break
                start = pos
                tok = lex.get_token()
                if tok is None:
                    break
                pb = sum(len(x) for x in lex.pushback) + len(getattr(lex, "_pushback_chars", ()))
                end = base + lex.instream.tell() - pb
                while end > start and text[end - 1] in ws:
                    bs = 0
                    k = end - 2
                    while k >= start and text[k] == "\\":
                        bs += 1
                        k -= 1
                    if bs % 2 == 1:
                        break
                    end -= 1
                out.append((tok, start, end))
                pos = end
            break
        except ValueError:
            m = _FALLBACK_TOKEN.match(text, pos)
            if m is None:
                break
            out.append((m.group(0), m.start(), m.end()))
            pos = m.end()
    return out


def _classify_user_arg(raw_arg, arg_start, *, strip_trailing_comma=False):
    """Parse one -u/--user option argument (user:secret) into (sec_start, sec_end, user, secret_val, is_exempt),
    or None when the argument is not a user:secret pair. Numeric uid:gid and full-value placeholders (**** / REDACTED)
    return is_exempt=True with (sec_start, sec_end) narrowed to the exempted value itself."""
    if strip_trailing_comma and raw_arg.endswith(","):
        raw_arg = raw_arg[:-1]
    while raw_arg.endswith(")") and raw_arg.count(")") > raw_arg.count("("):
        raw_arg = raw_arg[:-1]
    if not raw_arg or ":" not in raw_arg:
        return None
    outer_q = None
    if len(raw_arg) >= 2 and raw_arg[0] in ("'", '"') and raw_arg[-1] == raw_arg[0]:
        colon0 = raw_arg.find(":")
        if raw_arg.find(raw_arg[0], 1, colon0) == -1:
            outer_q = raw_arg[0]
    inner = raw_arg[1:-1] if outer_q else raw_arg
    inner_start = arg_start + (1 if outer_q else 0)
    colon = inner.find(":")
    if colon <= 0:
        return None
    user = inner[:colon].strip("\"'")
    raw_secret = inner[colon + 1:]
    if not user or not raw_secret:
        return None
    quoted_sec = len(raw_secret) >= 2 and raw_secret[0] in ("'", '"') and raw_secret[-1] == raw_secret[0]
    sec_val = raw_secret[1:-1] if quoted_sec else raw_secret
    if not sec_val:
        return None
    sec_start = inner_start + colon + 1
    sec_end = inner_start + len(inner)
    if _UID_GID.fullmatch(f"{user}:{sec_val}") or _PLACEHOLDER.fullmatch(sec_val):
        ex_a = sec_start + (1 if quoted_sec else 0)
        ex_b = sec_end - (1 if quoted_sec else 0)
        return ex_a, ex_b, user, sec_val, True
    return sec_start, sec_end, user, sec_val, False


def _parse_user_arg(raw_arg, arg_start, *, strip_trailing_comma=False):
    """Parse one -u/--user option argument (user:secret) into (sec_start, sec_end, user, secret_val), or None.
    The secret is the whole rest of the argument after the first colon (including quotes, commas, and backslashes).
    Numeric uid:gid and full-value placeholders (**** / REDACTED) stay unmasked."""
    classified = _classify_user_arg(raw_arg, arg_start, strip_trailing_comma=strip_trailing_comma)
    if classified is None or classified[4]:
        return None
    return classified[:4]


def _decode_dquote_slice(text, start, end):
    """Decode shell double-quote escapes (\\" and \\\\) inside text[start:end], returning (decoded, pos_map)."""
    chars, pos_map = [], []
    i = start
    while i < end:
        ch = text[i]
        if ch == "\\" and i + 1 < end and text[i + 1] in ('"', "\\"):
            pos_map.append(i)
            chars.append(text[i + 1])
            i += 2
            continue
        pos_map.append(i)
        chars.append(ch)
        i += 1
    pos_map.append(end)
    return "".join(chars), pos_map


def _recurse_user_slice(text, start, end, quote_ch, depth):
    """Recursively scan a quoted or field-value slice text[start:end] and map (spans, occs, exempts) back to text offsets."""
    if depth >= _MAX_USEROPT_DEPTH or end <= start:
        return [], [], []
    sub_raw = text[start:end]
    low = sub_raw.lower()
    if "-u" not in low and "--user" not in low:
        return [], [], []
    if quote_ch == '"':
        decoded, pos_map = _decode_dquote_slice(text, start, end)
        spans, occs, exempts = _scan_user_options_recursive(decoded, depth + 1)
        return ([(pos_map[a], pos_map[b], u, s, fl) for a, b, u, s, fl in spans],
                [(pos_map[oa], pos_map[ob]) for oa, ob in occs],
                [(pos_map[ea], pos_map[eb]) for ea, eb in exempts])
    spans, occs, exempts = _scan_user_options_recursive(sub_raw, depth + 1)
    return ([(start + a, start + b, u, s, fl) for a, b, u, s, fl in spans],
            [(start + oa, start + ob) for oa, ob in occs],
            [(start + ea, start + eb) for ea, eb in exempts])


def _scan_user_options_recursive(text, depth=0):
    """Extract (spans, recognized_occs, exempt_spans) from text using _shlex_tokens, recursing up to
    _MAX_USEROPT_DEPTH into any balanced quoted slices inside tokens (including surrounded by punctuation such as
    ')' or ',') and into field values, plus compact comma-delimited option tokens ('example,-u,alice:secret').
    recognized_occs records every user-option occurrence recognised by the tokeniser (masked OR exempted) so legacy
    never widens or overrides it; exempt_spans records ONLY the exact numeric/placeholder value spans."""
    tokens = _shlex_tokens(text)
    out = []
    occs = []
    exempts = []
    i = 0
    n = len(tokens)
    while i < n:
        _, start, end = tokens[i]
        raw = text[start:end]
        outer_q = raw[0] if (len(raw) >= 2 and raw[0] in ("'", '"') and raw[-1] == raw[0]) else None
        raw_inner = raw[1:-1] if outer_q else raw
        inner_start = start + (1 if outer_q else 0)
        name, eq, arg = raw_inner.partition("=")
        name_clean = name.lstrip("(") if name.startswith("(") else name
        if eq and _USER_CRED_FLAG.fullmatch(name_clean):
            occs.append((start, end))
            classified = _classify_user_arg(arg, inner_start + len(name) + 1)
            if classified is not None:
                a, b, user, sec_val, is_exempt = classified
                if is_exempt:
                    exempts.append((a, b))
                else:
                    out.append((a, b, user, sec_val, name_clean.lower()))
            i += 1
            continue
        comma_sep = raw.endswith(",")
        flag_clean = (raw[:-1] if comma_sep else raw).strip("\"'").lstrip("(").lower()
        if flag_clean in ("-u", "--user") and i + 1 < n:
            _, v_start, v_end = tokens[i + 1]
            val_raw = text[v_start:v_end]
            if ":" in val_raw:
                occs.append((start, v_end))
                classified = _classify_user_arg(val_raw, v_start, strip_trailing_comma=comma_sep)
                if classified is not None:
                    a, b, user, sec_val, is_exempt = classified
                    if is_exempt:
                        exempts.append((a, b))
                    else:
                        out.append((a, b, user, sec_val, flag_clean))
                i += 2
                continue
        if "," in raw:
            compact, comp_ex, comp_occ, next_flag = _scan_compact_comma_token(raw, start)
            if comp_occ is not None:
                occs.append(comp_occ)
            if comp_ex is not None:
                exempts.append(comp_ex)
            if compact is not None:
                out.append(compact)
                i += 1
                continue
            if comp_occ is not None:
                i += 1
                continue
            if next_flag is not None and i + 1 < n:
                _, v_start, v_end = tokens[i + 1]
                val_raw = text[v_start:v_end]
                if ":" in val_raw:
                    occs.append((start, v_end))
                    classified = _classify_user_arg(val_raw, v_start, strip_trailing_comma=True)
                    if classified is not None:
                        a, b, user, sec_val, is_exempt = classified
                        if is_exempt:
                            exempts.append((a, b))
                        else:
                            out.append((a, b, user, sec_val, next_flag))
                    i += 2
                    continue
        if depth < _MAX_USEROPT_DEPTH:
            quoted_hit = False
            for q_ch, q_a, q_b in _inner_quoted_slices(text, start, end):
                quoted_hit = True
                sub_s, sub_o, sub_e = _recurse_user_slice(text, q_a, q_b, q_ch, depth)
                out.extend(sub_s)
                occs.extend(sub_o)
                exempts.extend(sub_e)
            if not quoted_hit:
                if len(raw) >= 2 and raw[0] == "(" and raw[-1] == ")":
                    sub_s, sub_o, sub_e = _recurse_user_slice(text, start + 1, end - 1, None, depth)
                    out.extend(sub_s)
                    occs.extend(sub_o)
                    exempts.extend(sub_e)
                elif eq and arg:
                    val_start = inner_start + len(name) + 1
                    if arg.lower() in ("-u", "--user") and i + 1 < n:
                        _, v_start, v_end = tokens[i + 1]
                        val_raw = text[v_start:v_end]
                        if ":" in val_raw:
                            occs.append((val_start, v_end))
                            classified = _classify_user_arg(val_raw, v_start)
                            if classified is not None:
                                a, b, user, sec_val, is_exempt = classified
                                if is_exempt:
                                    exempts.append((a, b))
                                else:
                                    out.append((a, b, user, sec_val, arg.lower()))
                            i += 2
                            continue
                    else:
                        sub_s, sub_o, sub_e = _recurse_user_slice(text, val_start, val_start + len(arg), None, depth)
                        out.extend(sub_s)
                        occs.extend(sub_o)
                        exempts.extend(sub_e)
        i += 1
    return out, occs, exempts


def _decode_json_slice(text, start, end):
    """Decode the inside of a JSON string text[start:end], returning (decoded, pos_map) where pos_map[k] is the
    raw offset in text for decoded char k (pos_map[len(decoded)] == end)."""
    chars, pos_map = [], []
    i = start
    _ESC = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
    while i < end:
        ch = text[i]
        if ch == "\\" and i + 1 < end:
            nxt = text[i + 1]
            if nxt in _ESC:
                pos_map.append(i)
                chars.append(_ESC[nxt])
                i += 2
                continue
            if nxt == "u" and i + 6 <= end:
                try:
                    cp = int(text[i + 2:i + 6], 16)
                    pos_map.append(i)
                    chars.append(chr(cp))
                    i += 6
                    continue
                except ValueError:
                    pass
        pos_map.append(i)
        chars.append(ch)
        i += 1
    pos_map.append(end)
    return "".join(chars), pos_map


def _json_user_option_spans(text):
    """Scan JSON string arrays (e.g. EXECVE.ARGV) and JSON string field values for -u/--user credentials,
    returning (spans, recognized_occs) mapped back to raw offsets."""
    n = len(text)
    strings = []  # (quote_start, quote_end, prev_ch, prev_before_colon, next_ch)
    i = 0
    while i < n:
        if text[i] != '"':
            i += 1
            continue
        p = i - 1
        while p >= 0 and text[p] in " \t\r\n":
            p -= 1
        prev_ch = text[p] if p >= 0 else ""
        if prev_ch not in ("", "[", "{", ",", ":"):
            i += 1
            continue
        prev_colon_q = False
        if prev_ch == ":":
            q0 = p - 1
            while q0 >= 0 and text[q0] in " \t\r\n":
                q0 -= 1
            prev_colon_q = q0 >= 0 and text[q0] == '"'
        j = i + 1
        closed = False
        while j < n:
            c = text[j]
            if c == "\\":
                j += 2
                continue
            if c == '"':
                closed = True
                break
            if c in "\r\n":
                break
            j += 1
        if not closed:
            i += 1
            continue
        k = j + 1
        while k < n and text[k] in " \t\r\n":
            k += 1
        next_ch = text[k] if k < n else ""
        if next_ch in ("", "]", "}", ",", ":"):
            strings.append((i, j, prev_ch, prev_colon_q, next_ch))
        i = j + 1

    out = []
    occs = []
    exempts = []
    m = len(strings)
    idx = 0
    while idx < m:
        qs, qe, prev_ch, prev_colon_q, next_ch = strings[idx]
        decoded, pos_map = _decode_json_slice(text, qs + 1, qe)
        low = decoded.lower()
        # Coalesced JSON array element pair: "-u", "alice:secret"
        if prev_ch in ("[", ",") and next_ch == "," and low in ("-u", "--user") and idx + 1 < m:
            nqs, nqe, _, _, _ = strings[idx + 1]
            between = text[qe + 1:nqs].strip()
            if between == ",":
                ndec, npos = _decode_json_slice(text, nqs + 1, nqe)
                if ":" in ndec:
                    occs.append((qs, nqe + 1))
                    classified = _classify_user_arg(ndec, 0)
                    if classified is not None:
                        da, db, user, sec_val, is_exempt = classified
                        if is_exempt:
                            exempts.append((npos[da], npos[db]))
                        else:
                            out.append((npos[da], npos[db], user, sec_val, low))
                    idx += 2
                    continue
        # Single JSON array element with inline =: "--user=alice:secret"
        if prev_ch in ("[", ",") and next_ch in (",", "]"):
            name, eq, arg = decoded.partition("=")
            if eq and _USER_CRED_FLAG.fullmatch(name):
                occs.append((qs, qe + 1))
                classified = _classify_user_arg(arg, len(name) + 1)
                if classified is not None:
                    da, db, user, sec_val, is_exempt = classified
                    if is_exempt:
                        exempts.append((pos_map[da], pos_map[db]))
                    else:
                        out.append((pos_map[da], pos_map[db], user, sec_val, name.lower()))
                idx += 1
                continue
        # JSON string field value (or quoted array command string) containing a command line with -u/--user
        if (prev_colon_q or prev_ch in ("[", ",")) and ("-u" in low or "--user" in low):
            sub_s, sub_o, sub_e = _scan_user_options_recursive(decoded, depth=1)
            for da, db, user, sec_val, flag in sub_s:
                out.append((pos_map[da], pos_map[db], user, sec_val, flag))
            for oa, ob in sub_o:
                occs.append((pos_map[oa], pos_map[ob]))
            for ea, eb in sub_e:
                exempts.append((pos_map[ea], pos_map[eb]))
        idx += 1
    return out, occs, exempts


def _merge_user_option_spans(json_spans, token_spans, legacy_spans=(), recognized_occs=(), json_occs=()):
    """Forward O(N log N) merge: JSON-recognised occurrences (masked OR exempted) take precedence over overlapping
    token spans; then legacy 3a47dbe spans are added ONLY for occurrences not recognised by the tokeniser (by option
    start against recognized_occs) and never winning any overlap against primary spans."""
    # 1) Primary merge: JSON spans and JSON-recognised occurrences (including exemptions) precede overlapping token spans
    kept_json = []
    if json_spans:
        for item in sorted(json_spans, key=lambda x: (x[0], x[1])):
            if not kept_json or item[0] >= kept_json[-1][1]:
                kept_json.append(item)
    j_cov_raw = list(json_occs)
    for item in kept_json:
        j_cov_raw.append((item[0], item[1]))
    j_cov = []
    if j_cov_raw:
        for a, b in sorted(j_cov_raw, key=lambda x: (x[0], x[1])):
            if not j_cov or a > j_cov[-1][1]:
                j_cov.append([a, b])
            elif b > j_cov[-1][1]:
                j_cov[-1][1] = b
    kept_tok = []
    if token_spans:
        j, nj = 0, len(j_cov)
        for item in sorted(token_spans, key=lambda x: (x[0], x[1])):
            a, b = item[0], item[1]
            if kept_tok and a < kept_tok[-1][1]:
                continue
            while j < nj and j_cov[j][1] <= a:
                j += 1
            if j < nj and j_cov[j][0] < b:
                continue
            kept_tok.append(item)
    if not kept_json:
        primary = kept_tok
    elif not kept_tok:
        primary = kept_json
    else:
        primary = []
        ij, it, nj, nt = 0, 0, len(kept_json), len(kept_tok)
        while ij < nj and it < nt:
            if kept_json[ij][0] <= kept_tok[it][0]:
                primary.append(kept_json[ij])
                ij += 1
            else:
                primary.append(kept_tok[it])
                it += 1
        if ij < nj:
            primary.extend(kept_json[ij:])
        if it < nt:
            primary.extend(kept_tok[it:])

    if not legacy_spans:
        return primary

    # 2) Build coalesced sorted intervals of all tokeniser-recognised occurrences (masked OR exempted)
    cov_raw = list(recognized_occs)
    for item in primary:
        cov_raw.append((item[0], item[1]))
    cov = []
    if cov_raw:
        for a, b in sorted(cov_raw, key=lambda x: (x[0], x[1])):
            if not cov or a > cov[-1][1]:
                cov.append([a, b])
            elif b > cov[-1][1]:
                cov[-1][1] = b

    # 3) Forward sweep over legacy spans: drop any whose opt_start is inside a recognised occurrence or that
    #    overlaps any primary span; never let legacy win an overlap.
    kept_leg = []
    r, nr = 0, len(cov)
    p, np = 0, len(primary)
    for item in sorted(legacy_spans, key=lambda x: (x[5], x[0], x[1])):
        a, b, user, sec_val, flag, opt_start = item
        while r < nr and cov[r][1] <= opt_start:
            r += 1
        if r < nr and cov[r][0] <= opt_start < cov[r][1]:
            continue
        while p < np and primary[p][1] <= a:
            p += 1
        if p < np and primary[p][0] < b:
            continue
        if kept_leg and a < kept_leg[-1][1]:
            continue
        kept_leg.append((a, b, user, sec_val, flag))

    if not kept_leg:
        return primary
    if not primary:
        return kept_leg
    # 4) Linear merge of primary + kept_leg
    merged = []
    ip, il, np, nl = 0, 0, len(primary), len(kept_leg)
    while ip < np and il < nl:
        if primary[ip][0] <= kept_leg[il][0]:
            merged.append(primary[ip])
            ip += 1
        else:
            merged.append(kept_leg[il])
            il += 1
    if ip < np:
        merged.extend(primary[ip:])
    if il < nl:
        merged.extend(kept_leg[il:])
    return merged


def user_option_analysis(text):
    """Single shared extractor returning (spans, exempt_spans) for every -u/--user user:secret option in text.
    `spans` is [(start, end, user, secret_val, flag), ...] to mask (recursive shlex/JSON tokeniser primary, verbatim
    3a47dbe _LEGACY_USEROPT fallback only for unrecognised occurrences); `exempt_spans` is coalesced sorted
    [(start, end), ...] covering ONLY the exact exempted numeric/placeholder value spans (e.g. `1000` in
    `--user=1000:1000`, `REDACTED` in `--user=alice:REDACTED`) for the generic user-field detector (#96)."""
    text = str(text or "")
    low = text.lower()
    if "-u" not in low and "--user" not in low:
        return [], []
    json_spans, json_occs, json_exempt = _json_user_option_spans(text) if '"' in text else ([], [], [])
    token_spans, token_occs, token_exempt = _scan_user_options_recursive(text, depth=0)
    legacy_spans = _legacy_user_option_spans(text)
    all_occs = json_occs + token_occs
    spans = _merge_user_option_spans(json_spans, token_spans, legacy_spans, all_occs, json_occs)
    raw_exempt = json_exempt + token_exempt
    exempt = []
    if raw_exempt:
        j, ns = 0, len(spans)
        for ea, eb in sorted(raw_exempt, key=lambda x: (x[0], x[1])):
            while j < ns and spans[j][1] <= ea:
                j += 1
            if j < ns and spans[j][0] < eb:
                continue
            if not exempt or ea > exempt[-1][1]:
                exempt.append([ea, eb])
            elif eb > exempt[-1][1]:
                exempt[-1][1] = eb
    return spans, [(a, b) for a, b in exempt]


def user_option_spans(text):
    """Single shared extractor returning [(start, end, user, secret_val, flag), ...] for every -u/--user user:secret
    option in text."""
    return user_option_analysis(text)[0]


def user_option_exempt_spans(text):
    """Sorted disjoint [(start, end), ...] spans of -u/--user occurrences recognised and exempted by the option pass."""
    return user_option_analysis(text)[1]


def mask_user_options(text, mark):
    """Replace every user_option_spans(text) secret span with mark."""
    text = str(text or "")
    spans = user_option_spans(text)
    if not spans:
        return text
    out, pos = [], 0
    for a, b, _, _, _ in spans:
        if a < pos:
            continue
        out.append(text[pos:a])
        out.append(mark)
        pos = b
    out.append(text[pos:])
    return "".join(out)


# a secret given to a command option after a space (the key=value and key: value forms are RE_SECRETS'). Each
# command (the text between newlines, ;, &, &&, | and ||, also JSON-escaped newlines) is read on its own, in one pass:
# - a long option naming a password, secret, token or key (--token val, --password=val, --api-key val): every one;
# - sshpass's own -p (among the options right after sshpass, before the command it wraps): always its password;
# - any other -p is a port as often as a password: a password only when the same command gives an account (-u, -U,
#   --user, --username, spaced or with =), in either order, and never a port spec (8080, 8080:80).
# An option takes its value after a space or an = alike. The value is the whole word: a quoted one whole ("...", '...',
# or JSON-escaped \"...\"), a bare one up to a space or a command separator (and a JSON string's end). A value starting
# with -, $ or ( is another option, a variable or an expression; one already masked stays. This runs before the
# key=value rules, so they never take a quoted value apart.
_SECRET_HINT = re.compile(r"(?i)(?<![\w-])-(?:p(?![\w-])|-?[a-z_-]*(?:pass|pwd|secret|token|key))")
_CMD_PART = re.compile(r"""(?P<sep>&&|\|\||[;&|]|\r?\n|(?<!\\)\\[rn])"""
                       r"""|(?P<word>(?:[^\s;|&\\"']|\\\\|\\(?![rn"']))+)""")
_OPT_VALUE = re.compile(r"""\\"(?:(?!\\").)*\\"|\\'(?:(?!\\').)*\\'|"[^"\n]*"|'[^'\n]*'"""
                        r"""|(?:[^\s;|&\\"]|\\\\|\\(?![rn"])|"(?![\s,:}\]]|$))+""")
_SECRET_FLAG = re.compile(r"(?i)--?(?:password|passwd|pass|pwd|secret|client[-_]?secret|token|auth[-_]?token"
                          r"|access[-_]?token|api[-_]?key|access[-_]?key)")
_USER_FLAG = re.compile(r"(?:-[uU]|--user(?:name)?)(?:=\S+)?")
_PORT_SPEC = re.compile(r"\d+(?::\d+)*")
# a value already masked: the whole value a placeholder, never a value that only starts like one (****secret)
_PLACEHOLDER = re.compile(r"\*+|REDACTED")


def _sshpass_options(vals):
    """The indexes of sshpass's own options and their values (before the command it wraps)."""
    own, i = set(), 0
    while i < len(vals):
        if vals[i].rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower() not in ("sshpass", "sshpass.exe"):
            i += 1
            continue
        i += 1
        while i < len(vals) and vals[i].startswith("-"):
            own.add(i)
            i += 2 if vals[i] in ("-p", "-f", "-d") else 1
    return own


def _quoted_end(text, start, open_pos):
    """If `open_pos` is preceded by an opening quote (" / ' / \\" / \\'), return the end index before the matching
    closing quote (on the same line), else None."""
    if open_pos >= 2 and text[open_pos - 2:open_pos] in ('\\"', "\\'"):
        q = text[open_pos - 2:open_pos]
        end = text.find(q, start)
        return end if end > start and "\n" not in text[start:end] else None
    if open_pos >= 1 and text[open_pos - 1] in ('"', "'"):
        q = text[open_pos - 1]
        end = text.find(q, start)
        return end if end > start and "\n" not in text[start:end] else None
    return None


def _command_secrets(text, words):
    """The value spans of one command's secret options (see above)."""
    vals = [w["word"] for w in words]
    account = any(_USER_FLAG.fullmatch(v) for v in vals)
    sshpass = _sshpass_options(vals)
    spans, covered = [], -1
    for i, w in enumerate(words):
        if w.start() < covered:
            continue
        name = vals[i].split("=", 1)[0]
        flag = _SECRET_FLAG.fullmatch(name)
        if not flag and name != "-p":
            continue
        assigned = len(name) < len(vals[i])
        pos = w.start() + len(name) + assigned
        span = None
        if assigned:
            qend = _quoted_end(text, pos, w.start())
            if qend is not None:
                val = text[pos:qend]
                if val and val[0] not in "-$(":
                    span = (pos, qend)
        if span is None:
            if pos == w.end():
                while pos < len(text) and text[pos] in " \t":
                    pos += 1
                # Adjacent JSON string element in an ARGV array: "--password","multi word"
                if pos == w.end():
                    for sep in ('","', '", "', '\\",\\"', '\\", \\"'):
                        if text.startswith(sep, pos):
                            pos += len(sep)
                            qend = _quoted_end(text, pos, pos)
                            if qend is not None:
                                val = text[pos:qend]
                                if val and val[0] not in "-$(":
                                    span = (pos, qend)
                            break
            if span is None:
                m = _OPT_VALUE.match(text, pos)
                if not m or not m.group() or m.group()[0] in "-$(":
                    continue
                span = m.span()
        inner = text[span[0]:span[1]].strip("\\\"'")
        if not inner or _PLACEHOLDER.fullmatch(inner):
            continue
        if not flag and i not in sshpass and not (account and not _PORT_SPEC.fullmatch(inner)):
            continue
        spans.append(span)
        covered = span[1]
    return spans


def _mask_user_cred(val, mark):
    """Mask user:secret in a single argv token via the shared _parse_user_arg rule."""
    parsed = _parse_user_arg(val, 0)
    if parsed is None:
        return None
    a, b, _, _ = parsed
    return val[:a] + mark + val[b:]


def mask_secret_argv(argv, mark):
    """Mask secret option values (and -u/--user user:secret) in an argument vector using the same flag policy as
    mask_secret_options, preserving argument boundaries (including multi-word values and adjacent flags)."""
    vals = [str(a).replace("\0", " ") for a in argv]
    account = any(_USER_FLAG.fullmatch(v) for v in vals)
    sshpass = _sshpass_options(vals)
    out = list(vals)
    i = 0
    while i < len(vals):
        v = vals[i]
        name, eq, assigned = v.partition("=")
        if _USER_CRED_FLAG.fullmatch(name):
            if eq:
                masked_u = _mask_user_cred(assigned, mark)
                if masked_u is not None:
                    out[i] = f"{name}={masked_u}"
                i += 1
                continue
            if i + 1 < len(vals):
                masked_u = _mask_user_cred(vals[i + 1], mark)
                if masked_u is not None:
                    out[i + 1] = masked_u
                    i += 2
                    continue
            i += 1
            continue
        flag = bool(_SECRET_FLAG.fullmatch(name))
        if not flag and name != "-p":
            i += 1
            continue
        if eq:
            inner = assigned.strip("\"'")
            if assigned and assigned[0] not in "-$(" and inner and not _PLACEHOLDER.fullmatch(inner):
                if flag or i in sshpass or (account and not _PORT_SPEC.fullmatch(inner)):
                    out[i] = f"{name}={mark}"
            i += 1
            continue
        if i + 1 < len(vals):
            nxt = vals[i + 1]
            inner = nxt.strip("\"'")
            if nxt and nxt[0] not in "-$(" and inner and not _PLACEHOLDER.fullmatch(inner):
                if flag or i in sshpass or (account and not _PORT_SPEC.fullmatch(inner)):
                    out[i + 1] = mark
                    i += 2
                    continue
        i += 1
    return out


def mask_secret_options(text, mark):
    """The text with each secret option's value (see above) replaced by mark; spans never overlap, one pass."""
    if not _SECRET_HINT.search(text):
        return text
    spans, words = [], []
    for m in _CMD_PART.finditer(text):
        if m["sep"]:
            spans += _command_secrets(text, words)
            words = []
        else:
            words.append(m)
    spans += _command_secrets(text, words)
    out, last = [], 0
    for a, b in sorted(set(spans)):
        if a >= last:
            out += [text[last:a], mark]
            last = b
    return "".join(out) + text[last:]


def redact(text):
    text = mask_secret_options(text, "REDACTED")
    text = mask_user_options(text, "REDACTED")
    text = RE_USERINFO.sub(r"\1REDACTED@", text)
    # a value already masked (by the option pass above, or in the log itself) stays as it is
    return RE_SECRETS.sub(lambda m: m.group(0) if _PLACEHOLDER.fullmatch(m.group(3).strip("\"'"))
                          else f"{m.group(1)}{m.group(2)}REDACTED", text)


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
def cmd_topup(args):
    """Auto top-up: the group searches' finished pulls read again for the named typed modules only (a module added
    or whose selection changed since), through the same searches, one pull and module at a time, all or nothing
    (_topup_pull). An interrupted top-up resumes its own replays; a pull not updated is said so and not retried."""
    from voyager import exportfiles, topup
    progress.stage("Updating for new modules")
    names = [n.strip() for n in (args.analyzers or "").split(",") if n.strip()]
    case = case_load(args.case)
    if case.get("recreate"):
        print("A discard-and-search-again run has not finished yet; it reads every module.", file=sys.stderr)
        sys.exit(1)
    rec = topup.Record(getattr(args, "record", None))
    pl = topup.plan(args.case, names)
    rec.reconcile(args.case, pl)
    rec.plan(pl, topup.windows(args.case, list(pl)))
    for rd in Path(args.case).glob(f"groups/*/raw/*/{exportfiles.REPLAY_DIR}"):     # a replay no plan resumes
        if rd.parent.relative_to(Path(args.case)).as_posix() not in pl and rd.is_dir():
            shutil.rmtree(rd, ignore_errors=True)
    if not pl:
        print("Nothing to read again.")
        return
    args.topup = {"names": names, "plan": pl, "record": rec}
    groups = case.get("groups") or {}
    gids = sorted({r.split("/")[1] for r in pl if r.count("/") >= 3} & set(groups))
    failed = sum(run_group(args, gid) for gid in gids)
    left = topup.left(args.case, names)
    if any(left.values()):
        print("\nLeft: " + ", ".join(f"{k.replace('_', ' ')} {v:,}" for k, v in left.items() if v))
    print("\nDone.")
    if failed:
        sys.exit(1)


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

    ex = sub.add_parser("extend", help="extend existing searches backwards to an earlier start time, pulling only "
                                       "the missing earlier interval while keeping existing results and end bound")
    ex.add_argument("case")
    ex.add_argument("--earliest", default=None, help="new earlier start time (omit to resume unfinished backfills)")
    ex.add_argument("--latest", default=None,
                    help="a later end time (epoch or ISO; read once) to extend towards, pulling only the newer interval")
    ex.add_argument("--update-inv-earliest", action="store_true",
                    help="update parent investigation.json earliest only after >=1 backfill completes cleanly")
    ex.add_argument("iocs", nargs="*", help="optional values (or password tags) to extend (default: all searches)")
    _exec_options(ex)

    tp = sub.add_parser("topup", help="read the group searches' finished pulls again for the named typed modules only "
                                      "(added or changed since): nothing is dropped, resumable")
    tp.add_argument("case")
    tp.add_argument("--analyzers", required=True, help="comma-separated typed module names")
    tp.add_argument("--record", help="the job's top-up record (replays, transport, units), kept across resumes")
    _exec_options(tp)

    t = sub.add_parser("status", help="show what the case holds")
    t.add_argument("case")

    a, rest = ap.parse_known_args()
    if rest:              # "seeds ... -- VALUE": iocs takes none after the options, so values after "--" come back here
        if a.cmd in ("seeds", "recreate", "extend") and rest[0] == "--":
            a.iocs = list(a.iocs) + rest[1:]
        else:
            ap.error("unrecognized arguments: " + " ".join(rest))
    {"seed": cmd_seed, "seeds": cmd_seeds, "recreate": cmd_recreate, "extend": cmd_extend, "topup": cmd_topup,
     "status": cmd_status}[a.cmd](a)


if __name__ == "__main__":
    main()
