"""Explicit, fenced discard and replay of one investigation's saved searches."""
import argparse
import json
import math
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import uuid
from contextlib import ExitStack, closing, contextmanager
from pathlib import Path

from voyager import jobrun, network_stream, owned_discard as owned, pivot_graph as pg, progress

MARK = ".rebuild.json"
# The last published report: kept through the rebuild (shown while it runs, and after a Stop or a failure), replaced
# by the report the rebuild writes.
PUBLISHED = ("incident_report.html", "incident_report.md", "incident_events.xlsx", "incident_facts.json",
             "credentials_found.json")
# In entities/: the rebuilt report, written whole here and only then published as one set (#109)
STAGE = ".report-stage"
# Readable while a rebuild holds the case (#110): the last published report, never a store
READABLE = ("incident_report.html", "incident_report.md")
REQUEST = ".rebuild-request.json"
UNKNOWN_HOLDER = "held by another process (unknown)"
CURSOR = ".rebuild-discard.json"
BUSY = "investigation rebuild in progress"
_admission = threading.local()
_result_guard = threading.Lock()
_result_readers = {}
_draining_results = set()


def _result_lock(inv):
    root = Path(inv).resolve()
    return root.with_name(f".{root.name}.result-access")


class ResultsBusy(RuntimeError):
    pass


class ResultAccessError(RuntimeError):
    """Result access failed for a reason other than lock contention."""


def requested_job(inv):
    owner = jobrun.optional(Path(inv) / REQUEST).get("job")
    if isinstance(owner, str) and re.fullmatch(r"rebuild-[\w-]+", owner):
        if jobrun.optional(Path(inv) / "jobs" / owner / "job.json").get("kind") == "rebuild":
            return owner
    return None


def pending_job(inv):
    owner = requested_job(inv)
    if owner and jobrun.active(jobrun.optional(Path(inv) / "jobs" / owner / "job.json"), owner):
        return owner
    return None


def local_result_holder(inv):
    with _result_guard:
        state = _result_readers.get(_result_lock(inv))
        return ", ".join(dict.fromkeys(state[1].values())) if state else None


@contextmanager
def result_access(inv, operation="reading investigation results"):
    """Share one result lease across app threads; across processes a competing lease fails fast."""
    path = _result_lock(inv)
    token = object()
    with _result_guard:
        if path in _draining_results or pending_job(inv):
            raise ResultsBusy(BUSY)
        if path not in _result_readers:
            lock = jobrun.locked(path, timeout=0)
            try:
                lock.__enter__()
            except jobrun.LockBusy:
                raise ResultsBusy(BUSY) from None
            except OSError as e:
                raise ResultAccessError(f"Could not acquire investigation result access (OS error {e.errno}).") from e
            _result_readers[path] = (lock, {})
        state = _result_readers[path]
        state[1][token] = operation
    try:
        if (Path(inv) / MARK).exists() or pending_job(inv):
            raise ResultsBusy(BUSY)
        yield
    finally:
        with _result_guard:
            del state[1][token]
            if not state[1]:
                del _result_readers[path]
                state[0].__exit__(None, None, None)


@contextmanager
def drain_results(inv, waiting):
    """The registered worker waits for exclusive use without blocking admission or Stop."""
    path = _result_lock(inv)
    with _result_guard:
        if path in _draining_results:
            raise ResultsBusy(BUSY)
        _draining_results.add(path)
    try:
        with ExitStack() as stack:
            reported = False
            while True:
                try:
                    stack.enter_context(jobrun.locked(path, timeout=0))
                    break
                except jobrun.LockBusy:
                    if not reported:
                        waiting()
                        reported = True
                    time.sleep(0.1)
                except OSError as e:
                    raise ResultAccessError(f"Could not acquire investigation result access (OS error {e.errno}).") from e
            yield
    finally:
        with _result_guard:
            _draining_results.remove(path)


@contextmanager
def admission(inv):
    root = Path(inv).resolve()
    root.parent.mkdir(parents=True, exist_ok=True)
    # Keep the lock outside the case: Windows cannot delete a case while its own lock file is open.
    p = root.with_name(f".{root.name}.job-admission")
    held = getattr(_admission, "held", None)
    if held is None:
        held = _admission.held = set()
    if p in held:
        yield
        return
    with jobrun.locked(p):
        held.add(p)
        try:
            yield
        finally:
            held.remove(p)


def pending_discard(inv):
    for jd in (Path(inv) / "jobs").glob("discard-*"):
        job = jobrun.optional(jd / "job.json")
        if job.get("kind") == "discard" and jobrun.active(job, jd.name):
            return jd.name
    return None


def require_available(inv, owner=None, archived_ok=False):
    from voyager import archive
    if not archived_ok:                     # deleting the case is the one change an archived case takes
        archive.check(inv, owner)           # an archived case starts nothing, whoever asks (its own compaction aside)
    discard = pending_discard(inv)
    if discard and discard != owner:
        raise RuntimeError("Conversion scratch cleanup has priority on this investigation.")
    p = Path(inv) / MARK
    pending = pending_job(inv)
    if (pending and pending != owner) or (p.exists() and (owner is None or jobrun.read(p).get("job") != owner)):
        raise RuntimeError(BUSY)


def _arg(args, name):
    values = [a.split("=", 1)[1] if a.startswith(name + "=") else args[i + 1]
              for i, a in enumerate(args) if a.startswith(name + "=") or (a == name and i + 1 < len(args))]
    if len(set(values)) > 1:
        raise ValueError(f"conflicting {name} options")
    return values[0] if values else None


def _transport(args, manifest):
    base, locale, max_jobs = (_arg(args, k) for k in ("--base", "--locale", "--max-jobs"))
    recorded_app = _arg(args, "--app")
    if recorded_app and manifest.get("app") and recorded_app != manifest["app"]:
        raise ValueError("original transport app disagrees with the manifest")
    app = recorded_app or manifest.get("app")
    if not base or not locale or not max_jobs or not app:
        raise ValueError("original transport (endpoint, locale, job limit or app) was not recorded")
    return {"base": base, "locale": locale, "app": app, "max_jobs": int(max_jobs),
            "poll": int(_arg(args, "--poll") or 15)}


_BINDING = ("base", "locale", "app", "max_jobs", "poll", "quota_mb")


def _transport_commands(job):
    """The steps of a network job that pulled its windows: a streamed pull, or an export-era export."""
    return [args for args in (step.get("argv") or [] for step in job.get("steps") or [])
            if ("voyager.network_feed" in args and "stream" in args) or (
                len(args) > 1 and ("voyager.splunk_export" in args or Path(args[1]).name == "splunk_export.py")
                and "run" in args)]


def _sound(t, what):
    if not isinstance(t, dict) or set(t) != set(_BINDING) \
            or not all(isinstance(t[k], str) and t[k].strip() for k in ("base", "locale", "app")) \
            or not all(type(t[k]) is int for k in ("max_jobs", "poll", "quota_mb")) \
            or not (t["max_jobs"] >= 1 and 1 <= t["poll"] <= 3600 and t["quota_mb"] >= 0):
        raise ValueError(f"{what} is invalid")
    return t


def run_transport(job, manifest):
    """Where a network run pulls from: the transport its recorded command used, and a rebuild's saved binding
    only when it agrees with that command and the manifest. None when the run recorded neither; ValueError
    when what it recorded is ambiguous, incomplete or contradictory (never replaced by current settings)."""
    commands = _transport_commands(job)
    if len(commands) > 1:
        raise ValueError("original transport job is missing or ambiguous")
    recorded = None
    if commands:
        args = commands[0]
        recorded = _transport(args, manifest)
        recorded["quota_mb"] = int(_arg(args, "--quota-mb") or 0) if "stream" in args else 0
        _sound(recorded, "recorded transport")
    binding = (job.get("meta") or {}).get("rebuild_transport")
    if binding is None:
        return recorded
    _sound(binding, "saved replay transport")
    if manifest.get("app") and binding["app"] != manifest["app"]:
        raise ValueError("saved replay transport app disagrees with the manifest")
    if recorded is not None and recorded != binding:
        raise ValueError("saved replay transport disagrees with its recorded command")
    return dict(binding)


def transport_args(t):
    """Command-line options of a transport, as the streamed pull reads them."""
    return ["--base", t["base"], "--locale", t["locale"], "--app", t["app"], "--max-jobs", str(t["max_jobs"]),
            "--poll", str(t["poll"])] + (["--quota-mb", str(t["quota_mb"])] if t["quota_mb"] else [])


def _absolute(spec):
    return spec and (spec.isdecimal() or spec.endswith("Z") or re.search(r"[+-]\d\d:\d\d$", spec))


def _entity_transport(jobs, folder, team, definition, *, slice_=False, label=None, added=None):
    bounds = definition["earliest"], definition["latest"]
    manifest = jobrun.optional(folder / "stage1" / "manifest.json")
    found = {}
    values = {s["value"] for s in team}
    for job in jobs:
        if job.get("kind") != "entities" or job.get("status") != "done":
            continue
        if added and job.get("started") and job.get("ended") and not job["started"] <= added <= job["ended"]:
            continue
        for step in job.get("steps") or []:
            parsed = pg.seed_command(step.get("argv") or [])
            if not parsed:
                continue
            cmd, named, args = parsed
            if slice_:
                if cmd != "extend" or ("--" in step["argv"] and not values.intersection(named)):
                    continue
                lo, hi = _arg(args, "--earliest"), _arg(args, "--latest")
                try:
                    matches = (lo and lo == label) or (_absolute(lo) and pg._parse_epoch(lo) == bounds[0]) \
                        or (_absolute(hi) and pg._parse_epoch(hi) == bounds[1])
                except (ValueError, SystemExit):
                    matches = False
                if not matches:
                    continue
            else:
                if cmd not in ("seed", "seeds") or not values.issubset(named) \
                        or (cmd == "seed" and (len(team) != 1 or team[0].get("group"))):
                    continue
                one = team[0]
                lo, hi = _arg(args, "--earliest"), _arg(args, "--latest")
                timed = bool(added and job.get("started") and job.get("ended"))
                if (lo, hi) != (one.get("earliest"), one.get("latest")) and (lo, hi) != tuple(map(str, bounds)) and not timed:
                    continue
                if any(_absolute(spec) and pg._parse_epoch(spec) != bound for spec, bound in zip((lo, hi), bounds)):
                    continue
                parser = argparse.ArgumentParser(add_help=False, exit_on_error=False)
                pg._seed_options(parser)
                try:
                    ns, _ = parser.parse_known_args(args)
                except (argparse.ArgumentError, SystemExit) as e:
                    raise ValueError("original search options could not be read") from e
                expected = pg.search_definition(ns, None, None)
                expected["no_variants"] = expected["no_variants"] or pg.as_given(folder.parent.parent, one)
                if any(definition[k] != v for k, v in expected.items() if k not in ("earliest", "latest")):
                    continue
            t = _transport(args, manifest)
            t.update({k: _arg(args, "--" + k) for k in ("db", "cookies", "exporter")})
            found[json.dumps(t, sort_keys=True)] = t
    if len(found) != 1:
        raise ValueError("original transport was not recorded unambiguously")
    return next(iter(found.values()))


def _entity_plan(ed, jobs):
    case = pg.case_load(ed)
    if case.get("recreate"):
        raise RuntimeError("Finish the pending selective recreate before rebuilding")
    mark = {"teams": [], "values": [], "slices": [], "drops": []}
    transports, errors, seen = [], [], set()
    for seed in case["seeds"]:
        if seed["value"] in seen:
            continue
        team = pg.search_team(case, seed)
        values = [s["value"] for s in team]
        seen.update(values)
        names = ", ".join(pg._shown(s) for s in team)
        try:
            old = seed.get("group")
            roots = [f"groups/{old}" if old else f"seeds/{seed['slug']}"]
            for rel in roots:
                owned.checked(ed, str(Path(rel) / "stage1" / "manifest.json"))
            definition, why = pg._team_definition(ed, case, team)
            if why:
                raise ValueError(why)
            base, extra, why = pg._recreate_slices(case, team, definition)
            if why:
                raise ValueError(why)
            slices = {tuple(g["search"][k] for k in ("earliest", "latest")): gid
                      for gid, g in case.get("groups", {}).items()
                      if gid in {e["group"] for e in seed.get("extra_groups", [])}}
            ts = []
            for i, d in enumerate([base] + [e["search"] for e in extra]):
                bounds = d["earliest"], d["latest"]
                if not all(isinstance(t, (int, float)) and math.isfinite(t) for t in bounds) or bounds[0] >= bounds[1]:
                    raise ValueError("invalid absolute bounds")
                if set(pg.search_definition(argparse.Namespace(), None, None)) - d.keys():
                    raise ValueError("incomplete recorded query options")
                if i:
                    roots.append(f"groups/{slices[bounds]}")
                folder = owned.checked(ed, roots[-1])
                owned.checked(ed, str(Path(roots[-1]) / "stage1" / "manifest.json"))
                g = case.get("groups", {}).get(Path(roots[-1]).name, {})
                saved = g.get("rebuild_transport")
                ts.append(saved if saved is not None else _entity_transport(
                    jobs, folder, team, d, slice_=bool(i), label=extra[i - 1].get("earliest_label") if i else None,
                    added=g.get("added")))
            for s in team:
                for key in ("group", "gi", "done", "variants", "extra_groups", "base_earliest", "base_latest"):
                    s.pop(key, None)
                s["search"] = dict(base)
            for rel in roots:
                if rel.startswith("groups/"):
                    case.get("groups", {}).pop(Path(rel).name, None)
            mark["teams"].append(values)
            mark["values"] += values
            mark["slices"].append(extra)
            mark["drops"] += roots
            transports.append(ts)
        except (KeyError, TypeError, ValueError, OSError, RuntimeError) as e:
            errors.append(f"{names}: {e}")
    remaining = set(case.get("groups", {}))
    errors.extend(f"{gid}: no matching saved search members" for gid in sorted(remaining))
    work = []
    if not errors:
        for gids, options in zip(pg._allocate_recreate(ed, case, mark), transports):
            if len(gids) != len(options):
                raise RuntimeError("Saved search could not be allocated without changing its members")
            for gid, option in zip(gids, options):
                case["groups"][gid]["rebuild_transport"] = option
                work.append((gid, option))
    roots = [ed / p for p in mark["drops"]]
    return case, work, roots, errors


def _manifest_windows(man):
    """Prove the exact half-open coverage of the original request and any pending extension."""
    def interval(obj):
        lo, hi = obj.get("earliest"), obj.get("latest")
        if type(lo) is not int or type(hi) is not int or lo >= hi:
            raise ValueError("saved windows have missing or invalid absolute bounds")
        return lo, hi

    def prove(windows, bounds):
        cur, end = bounds
        for _, lo, hi in sorted(windows, key=lambda w: w[1]):
            if lo != cur or hi > end:
                raise ValueError("saved windows have a hole, overlap or out-of-range interval")
            cur = hi
        if cur != end:
            raise ValueError("saved windows do not cover the recorded interval")

    original = interval(man)
    windows = [[w["n"], *interval(w)] for w in man["windows"]]
    if any(type(n) is not int for n, _, _ in windows):
        raise ValueError("invalid saved windows")
    ordered_ids = sorted(n for n, _, _ in windows)
    if not ordered_ids or ordered_ids[0] not in (0, 1) or any(b != a + 1 for a, b in zip(ordered_ids, ordered_ids[1:])):
        raise ValueError("missing or duplicate saved windows")
    pending = man.get("pending_backfill")
    ids = set()
    if pending is not None:
        if not isinstance(pending, dict):
            raise ValueError("invalid pending windows")
        lo, hi = interval(pending)
        direction = pending.get("direction", "earlier")
        ns = pending.get("window_ns")
        if not isinstance(ns, list) or not ns or any(type(n) is not int for n in ns):
            raise ValueError("missing or invalid pending windows")
        ids = set(ns)
        if (len(ids) != len(ns) or not ids <= {w[0] for w in windows}
                or not ((direction == "earlier" and hi == original[0]) or
                        (direction == "later" and lo == original[1]))):
            raise ValueError("pending windows do not match the recorded extension")
        prove((w for w in windows if w[0] in ids), (lo, hi))
    prove((w for w in windows if w[0] not in ids), original)
    return windows


def _network_plan(nd, job, jobs):
    from voyager import splunk_export

    meta = job.get("meta") or {}
    # low_memory only steered the export-era analysis (27 Nov on); a streamed replay does not use it
    if job.get("kind") != "network" or not {"base", "extract", "fields", "chunk", "spl"} <= meta.keys():
        raise ValueError("missing saved network definition")
    query = owned.checked(nd, "query.spl").read_text(encoding="utf-8")
    if not query.strip() or query != meta["spl"]:
        raise ValueError("query.spl disagrees with the saved definition")
    manifests = []
    for layout in ("pull", "export"):
        mp = owned.checked(nd, f"{layout}/manifest.json")
        tmp = owned.checked(nd, f"{layout}/manifest.json.tmp")
        if not (mp.exists() or tmp.exists()):
            continue
        candidate = splunk_export.Manifest(mp.parent).load()
        if not isinstance(candidate, dict) or not candidate.get("windows"):
            raise ValueError("manifest is missing the exact query or windows")
        digest = candidate.get("query_sha256")
        agrees = (splunk_export.query_hash(query) == digest if digest else
                  query.strip() == str(candidate.get("query") or "").strip())
        if not agrees:
            raise ValueError("manifest does not match the saved query")
        manifests.append((candidate, _manifest_windows(candidate)))
    if not manifests:
        raise ValueError("no saved network manifest")
    man, windows = manifests[0]
    if any(sorted(other) != sorted(windows) for _, other in manifests[1:]):
        raise ValueError("network manifests disagree on saved windows")
    # a streamed replay writes JSON Lines only: an older CSV export cannot be pulled again exactly
    if (man.get("format") or "jsonl") != "jsonl":
        raise ValueError("its export was saved as CSV, which a replay cannot pull again")
    transport = run_transport(job, man)
    if transport is None:
        raise ValueError("original transport job is missing or ambiguous")
    commands = _transport_commands(job)
    args = commands[0] if commands else []   # a binding alone, when the job kept no command
    legacy = bool(args) and "stream" not in args
    binding = meta.get("rebuild_transport")
    if legacy and any(_arg(args, k) not in (None, "jsonl") for k in ("-f", "--format")):
        raise ValueError("its export was saved as CSV, which a replay cannot pull again")
    if args and _arg(args, "--chunk") != meta["chunk"]:
        raise ValueError("saved chunk options disagree")
    if legacy:
        query_arg = args[args.index("run") + 1]
        dest = _arg(args, "--out-dir")
        if not dest or Path(dest).resolve() != (nd / "export").resolve():
            raise ValueError("original export destination does not belong to this run")
    elif args:
        query_arg = _arg(args, "--query")
        if Path(args[args.index("stream") + 1]).resolve() != nd.resolve():
            raise ValueError("original stream destination does not belong to this run")
    if args and (not query_arg or not query_arg.startswith("@")
                 or Path(query_arg[1:]).resolve() != (nd / "query.spl").resolve()):
        raise ValueError("original transport does not point to the saved query")
    # extensions of any run, an export-era one compaction converted included, pulled from the same endpoint
    for extender in jobs:
        m = extender.get("meta") or {}
        if m.get("target") != nd.name or not m.get("extend_network"):
            continue
        later_transport = [{**_transport(s["argv"], man), "quota_mb": int(_arg(s["argv"], "--quota-mb") or 0)}
                           for s in extender.get("steps", [])
                           if "stream" in s.get("argv", []) and "voyager.network_feed" in s["argv"]]
        if later_transport != [transport]:
            raise ValueError("extension transport differs or is missing")
    owner = uuid.uuid4().hex
    if any(os.path.lexists(nd / p) for p in (f".slices-analysis-rebuild-{owner}",
                                             f"requests.jsonl.gz.buckets-rebuild-{owner}")):
        raise ValueError("rebuild working directory already exists")
    return {"id": nd.name, "meta": meta, "transport": transport, "windows": windows, "legacy": False,
            "bind": legacy and binding is None, "search_level": man.get("search_level", "fast"), "format": man.get("format") or "jsonl",
            "args": args, "replay": owner}


# Exact temporary destinations of both replay layouts. Claim them only once they are all absent,
# after discard and before invoking a writer. The rebuild mark persists the claim across a stop.
_REPLAY_SCRATCH = (
    "report.html.tmp", "report.html.tmp.tmp", "analysis.json.tmp", "analysis.json.gz.tmp",
    "analysis.view.json.tmp", "analysis.determined.json.tmp", "analysis.json.units.tmp",
    "analysis.json.series.tmp", "analysis.json.slice-series.tmp", "credentials.jsonl.tmp",
    "attack.db.tmp", "attack.db.tmp-journal", "attack.db.tmp-wal", "attack.db.tmp-shm",
)


def _check_replay_destinations(nd, plan, allowed=(), *, resume=False):
    """Never let replay adopt retained files at its fixed scratch destinations."""
    from voyager import splunk_export

    def collision(path):
        raise RuntimeError(f"Replay destination would overwrite a retained file: {path.relative_to(nd.parent.parent)}")

    claimed = set(plan.get("scratch_claim", ())) if resume else set()
    for name in (*_REPLAY_SCRATCH, "requests.jsonl.gz.tmp"):
        path = owned.checked(nd, name)
        if os.path.lexists(path) and (name not in claimed or not path.is_file()):
            collision(path)
    token = plan["replay"]
    layout = "export" if plan["legacy"] else "pull"
    folder = owned.checked(nd, layout)
    man = splunk_export.Manifest(folder)
    recorded = None
    for name in ("manifest.json", "manifest.json.tmp"):
        path = owned.checked(folder, name)
        if not os.path.lexists(path) or path in allowed:
            continue
        if resume:
            try:
                candidate = jobrun.read(path)
                if candidate.get("rebuild_owner") == token and _manifest_windows(candidate) == plan["windows"]:
                    continue
            except (AttributeError, KeyError, TypeError, ValueError, OSError):
                pass
        collision(path)
    if resume and (man.exists() or man.path.with_suffix(".json.tmp").is_file()):
        recorded = man.load()
    if not plan["legacy"]:
        return recorded
    own_merge = owned.checked(nd, f"requests.jsonl.rebuild-{token}.gz.tmp")
    if not resume and os.path.lexists(own_merge):
        collision(own_merge)
    resumed = {(w["n"], w.get("file")) for w in recorded["windows"]} if recorded else set()
    merged = owned.checked(folder, "merged.jsonl")
    if os.path.lexists(merged) and merged not in allowed and not (
        resume and recorded and plan.get("step", 0) > 0 and "--merge" in plan["args"] and merged.is_file()
    ):
        collision(merged)
    for n, _, _ in plan["windows"]:
        for ext in ("jsonl", "csv"):
            part = f"part-{n:04d}.{ext}"
            own_pack = owned.checked(folder, f"{part}.zip.rebuild-{token}.tmp")
            if not resume and os.path.lexists(own_pack):
                collision(own_pack)
            for name in (part, part + ".zip", part + ".zip.tmp"):
                path = owned.checked(folder, name)
                if not os.path.lexists(path) or path in allowed:
                    continue
                if (n, part) in resumed and name != part + ".zip.tmp" and owned.export_file(path):
                    continue
                collision(path)
    return recorded


def _database_files(root, name):
    return [root / (name + s) for s in ("", "-wal", "-shm", "-journal")]


def _network_files(nd):
    from voyager import findings_store

    names = (network_stream._ASIDE - {"findings"}) | set(network_stream._REQUESTS) | {
        "attack.db-journal", "attack_map.html", "attack_map_export.zip", "findings.json.bak",
        "analysis.determined.json", "analysis.determined.json.gz",
        ".requests-analysis.jsonl", ".resolutions-analysis.jsonl.pax",
    }
    result = [nd / name for name in names]
    for name in ("export", "pull", "slices"):
        sub = owned.checked(nd, name)
        if sub.is_dir():
            result += [p for p in sub.iterdir() if p.name == "merged.jsonl" or owned.export_file(p)]
    sub = owned.checked(nd, "findings")
    if sub.is_dir():
        result += [p for p in sub.iterdir() if findings_store.owns(p.name)]
    sub = owned.checked(nd, ".slices-analysis")
    if sub.is_dir():
        result += [p for p in sub.iterdir() if p.name == "plan.json" or re.fullmatch(
            r"s\d{4,}\.(?:map|jsonl|summary\.json|analysis\.(?:json(?:\.gz)?|determined\.json(?:\.gz)?))", p.name)]
    return result


def _baselines(ed):
    db = owned.checked(ed, "mapper.db")
    if not db.is_file():
        return []
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as con:
        if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ws_baseline'").fetchone():
            return list(con.execute("SELECT key, at FROM ws_baseline ORDER BY key"))
    return []


def _unbound_mapper_runs(ed, roots):
    """Use run-level metadata; baseline-only and empty mapper stores do not imply missing searches."""
    db = owned.checked(ed, "mapper.db")
    if not db.is_file():
        return []
    bound = {p.relative_to(ed).as_posix() for p in roots}
    unbound = set()
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as con:
        have = {name for (name,) in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        for table in ("run_parsers", "window_parsers", "pull_window", "legacy_import", "pt"):
            if table not in have:
                continue
            for (run,) in con.execute(f"SELECT DISTINCT run FROM {table}"):
                parts = str(run or "").split("/")
                root = "/".join(parts[:2])
                if root not in bound:
                    unbound.add(root or "(unnamed mapper run)")
    return sorted(unbound)


def prepare(inv):
    """Under case admission and the compaction lock: preflight the complete case before creating a job."""
    from voyager import storage_compact
    ed = owned.checked(inv, "entities")
    pending, why = storage_compact._recovery_status(ed)
    if pending:
        raise RuntimeError(f"Resolve compaction recovery first: {why}")
    owned.checked(inv, "entities/case.json")
    jd = owned.checked(inv, "jobs")
    job_paths = [owned.checked(inv, p.relative_to(inv)) for p in jd.glob("*/job.json")]
    jobs = {p.parent.name: jobrun.read(p) for p in job_paths}
    case, entity, entity_roots, errors = _entity_plan(ed, list(jobs.values()))
    bound_roots = set(entity_roots)
    errors.extend(f"{run}: mapper results have no matching search definition"
                  for run in _unbound_mapper_runs(ed, entity_roots))
    for sub in ("groups", "seeds"):
        folder = owned.checked(ed, sub)
        for p in folder.iterdir() if folder.is_dir() else ():
            if p not in bound_roots and p.is_dir() and not owned.linked(p.lstat()) and owned.search_files(p):
                errors.append(f"{sub}/{p.name}: saved results have no matching search definition")
    networks, roots, stages = [], [], []
    ns = owned.checked(inv, "network")
    for nd in sorted(ns.iterdir()) if ns.is_dir() else ():
        if not nd.is_dir():
            continue
        job = jobs.get(nd.name, {})
        try:
            owned.checked(inv, nd.relative_to(inv))
            if any(os.path.lexists(nd / p) for p in (network_stream.JOURNAL, network_stream.OLD_DIR)):
                raise ValueError("pending conversion must be resolved first")
            stage = []
            if os.path.lexists(nd / network_stream.CONVERT_DIR):
                # Storage's own reading of the stage (#81). Its files are discarded only under a sound source
                # marker; without one (or once a discard took it, leaving unknown entries) all of it stays as unknown
                stage = network_stream.convert_scratch(nd, verify_source=False)[0]
                if not _stage_marker(nd):
                    stage = []
            networks.append(_network_plan(nd, job, list(jobs.values())))
            roots.append(nd)
            stages.append(stage)
        except (KeyError, TypeError, ValueError, OSError, RuntimeError) as e:
            errors.append(f"{job.get('title') or nd.name}: {e}")
    for jid, job in jobs.items():
        if job.get("kind") == "network" and not (ns / jid).is_dir():
            errors.append(f"{job.get('title') or jid}: missing network run directory")
    if errors:
        raise RuntimeError("Cannot rebuild; kept all results. " + "; ".join(errors))
    if not entity and not networks:
        raise RuntimeError("No saved searches to rebuild")
    marks = _baselines(ed)
    files = _database_files(ed, "mapper.db") + [ed / name for name in ("incident_events.xlsx.tmp", "report_check.json")]
    for root in entity_roots:
        files += owned.search_files(root)
    for root, plan, stage in zip(roots, networks, stages):
        owned_files = _network_files(root) + list(stage)
        _check_replay_destinations(root, plan, set(owned_files))
        files += owned_files
    entries = owned.inventory(inv, files)
    # a conversion stage's marker goes last, as Storage's own discard does: a stopped discard leaves it marked
    marker = {f"{network_stream.CONVERT_DIR}/source.json", f"{network_stream.CONVERT_DIR}/source.json.tmp"}
    entries.sort(key=lambda e: "/".join(e[0].split("/")[2:]) in marker if e[0].startswith("network/") else False)
    paths = {p for p, _ in entries}
    kept = paths | {(p / "query.spl").relative_to(inv).as_posix() for p in roots}
    unknown = sorted({p for root in entity_roots + roots for p in owned.unknown_files(inv, root, kept)})
    return {"phase": "discard", "case": case if (ed / "case.json").exists() else None, "entity": entity,
            "network": networks, "baseline": marks, "files": entries, "unknown": unknown,
            "parts": sum(bool(owned.PART.fullmatch(Path(p).name) or Path(p).name == "export.zip") for p in paths),
            "next_entity": 0, "next_network": 0}


def _retry_failed_windows(path):
    if not path.is_file():
        return
    manifest = jobrun.read(path)
    changed = False
    for w in manifest.get("windows", []):
        if w["state"] == "failed":
            w.update(state="pending", attempts=0, sid=None, marker=None)
            changed = True
    if changed:
        jobrun.write(path, manifest)


def replay_entity(ed, gid, transport):
    folder = ed / "groups" / gid
    _retry_failed_windows(folder / "stage1" / "manifest.json")
    for path in (folder / "raw").glob("*/manifest.json"):
        _retry_failed_windows(path)
    args = argparse.Namespace(case=str(ed), dry_run=False, **transport)
    args.exporter = args.exporter or str(pg.EXPORTER)
    pg._EXP = None  # a different slice may have a different original endpoint
    if pg.run_group(args, gid):
        raise RuntimeError(f"Entity replay did not finish: {gid}")


def replay_network(inv, plan, checkpoint):
    from voyager import splunk_export

    nd = owned.checked(inv, f"network/{plan['id']}")
    layout = "export" if plan["legacy"] else "pull"
    query = owned.checked(nd, "query.spl").read_text(encoding="utf-8")
    if query != plan["meta"]["spl"]:
        raise RuntimeError(f"Saved network query changed: {nd.name}")
    windows = plan["windows"]
    lo, hi = min(w[1] for w in windows), max(w[2] for w in windows)
    manifest = nd / layout / "manifest.json"
    recorded = _check_replay_destinations(nd, plan, resume=True)
    if plan.get("scratch_claim") != list(_REPLAY_SCRATCH):
        plan["scratch_claim"] = list(_REPLAY_SCRATCH)
        checkpoint()
    if recorded is None:
        jobrun.write(manifest, {"version": 1, "query": query, "query_sha256": splunk_export.query_hash(query),
                                "earliest": lo, "latest": hi, "chunk": plan["meta"]["chunk"],
                                "format": plan.get("format", "jsonl"), "rebuild_owner": plan["replay"],
                                "app": plan["transport"]["app"], "search_level": plan["search_level"],
                                "windows": [splunk_export._new_window(*w) for w in windows]})
    elif not manifest.is_file():
        jobrun.write(manifest, recorded)  # recover the exporter's last save when only its temp survived
    if not plan["legacy"]:
        _retry_failed_windows(manifest)
        rc = network_stream.stream(nd, "@" + str(nd / "query.spl"), str(lo), str(hi), plan["meta"]["chunk"],
                                   **plan["transport"])
        if rc:
            raise RuntimeError(f"Network replay did not finish: {nd.name}")
        if plan.get("bind"):
            _bind(inv, plan)
        return
    # Only a rebuild an earlier version committed still replays an export-era run with its original exporter and
    # analysis (no new one does): continued, never stranded behind its mark. The manifest fixes the window plan.
    from app.services.workbench import _analysis_steps
    args = plan["args"]
    prefix = [sys.executable, "-m", "voyager.splunk_export"]
    command_args = args[3:] if args[1] == "-m" else args[2:]
    commands = [prefix + command_args + ["--retry-failed"],
                [sys.executable, "-m", "voyager.network_feed", "merge", str(nd / "export"),
                 "-o", str(nd / "requests.jsonl.gz")]]
    commands += [s["argv"] for s in _analysis_steps(nd, low_memory=plan["meta"]["low_memory"])[:-1]]
    env = {**os.environ, "VOYAGER_REBUILD_RUN_OWNER": plan["replay"]}
    for i in range(plan.get("step", 0), len(commands)):
        subprocess.run(jobrun.resolve_argv(commands[i]), check=True, env=env)
        plan["step"] = i + 1
        checkpoint()


def _stage_marker(nd):
    """Whether a pre-install stage is the run's own: only a well-formed source marker says so, stage file names
    alone (stream.db and the like) prove nothing. Whether it still matches the export does not matter here: the
    whole run is discarded and pulled again."""
    marker = nd / network_stream.CONVERT_DIR / "source.json"
    try:
        if owned.linked(marker.lstat()) or not marker.is_file():
            raise ValueError
        src = json.loads(marker.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        src = None
    fp = src.get("source") if isinstance(src, dict) and set(src) == {"source"} else None
    return isinstance(fp, str) and len(fp) == 64 and all(c in "0123456789abcdef" for c in fp)


def _tidy_stage(inv, rel):
    """Remove the stage's folders when the discard left them empty; a link (junction) or anything not wholly
    the run's own is kept as it is and never stops the rebuild after its discard."""
    for sub in (f"{rel}/findings", rel):
        try:
            p = owned.checked(inv, sub)
            if os.path.lexists(p) and owned.linked(p.lstat()):
                continue
        except (RuntimeError, OSError):
            continue
        owned.empty_dirs(inv, [sub])


def _bind(inv, plan):
    """Record the streamed replay's transport on the export-era job; its historical command stays as provenance."""
    with admission(inv):
        jobrun.modify(owned.checked(inv, f"jobs/{plan['id']}/job.json"),
                      lambda job: job.setdefault("meta", {}).update(rebuild_transport=dict(plan["transport"])))


def _restore(ed, marks):
    if not marks:
        return
    ed.mkdir(exist_ok=True)
    with closing(sqlite3.connect(ed / "mapper.db")) as con, con:
        con.execute("CREATE TABLE IF NOT EXISTS ws_baseline(key TEXT PRIMARY KEY, at REAL)")
        con.executemany("INSERT OR REPLACE INTO ws_baseline VALUES (?,?)", marks)


def refresh(inv, out):
    """The report step, its outputs written to `out`: the keys of the episodes it found."""
    from app.services.workbench import _report_step
    from voyager.analyzers.incident import workspace
    subprocess.run(jobrun.resolve_argv(_report_step(inv)["argv"] + ["-o", str(out)]), check=True)
    snap = workspace.read(Path(inv) / "entities") or {}
    return {e["key"] for e in snap.get("episodes", [])}


def stage_report(inv):
    """Write the rebuilt report beside the published one (STAGE), never over it: (the names of the set it wrote,
    its episode keys). A failure or a Stop leaves the published set as it was; the next attempt starts afresh."""
    st = Path(inv) / "entities" / STAGE
    if st.exists():
        shutil.rmtree(st)
    st.mkdir(parents=True)
    keys = refresh(inv, st)
    return sorted(n for n in PUBLISHED if (st / n).is_file()), keys


def _swap(src, dst):
    """One staged file over its published one. A reader of the published report reads it whole and closes it; on
    Windows the move waits for that briefly."""
    for _ in range(50):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            time.sleep(0.1)
    os.replace(src, dst)


def publish(inv, names):
    """The staged set (`names`, all written) swapped in as one: each staged file over its published one, a published
    file the set lacks removed, then the stage. Resumable: a file already moved is not moved again."""
    ed = Path(inv) / "entities"
    st = ed / STAGE
    for name in PUBLISHED:
        if name not in names:
            (ed / name).unlink(missing_ok=True)
        elif (st / name).exists():
            _swap(st / name, ed / name)
    if st.exists():
        shutil.rmtree(st)


def replace_report(inv):
    """Write the rebuilt report whole, then publish it over the last published one as one set (#109)."""
    names, keys = stage_report(inv)
    publish(inv, names)
    return keys


def discard_file(p):
    owned.discard_file(p)


def run(inv, jid):
    inv = Path(inv).resolve()
    p = inv / MARK
    with jobrun.locked(inv / ".rebuild-worker", timeout=0):
        result_path = inv / "jobs" / jid / "rebuild-result.json"
        if not p.exists() and result_path.is_file():
            return  # the previous worker committed the result before its runner recorded success
        mark = jobrun.read(p)
        if mark["job"] != jid:
            raise RuntimeError("This job does not own the saved rebuild")
        ed = inv / "entities"
        if mark["phase"] == "discard":
            allowed = {inv / rel for rel, _ in mark["files"]}
            for plan in mark["network"]:
                _check_replay_destinations(owned.checked(inv, f"network/{plan['id']}"), plan, allowed)
            progress.stage("Discarding inventoried local results")
            owned.finish(inv, mark["files"], inv / CURSOR, jid, remove=discard_file)
            for plan in mark["network"]:
                _tidy_stage(inv, f"network/{plan['id']}/{network_stream.CONVERT_DIR}")
            jobrun.write(result_path.with_name("rebuild-discard.json"), {
                "files": [rel for rel, _ in mark["files"]], "deleted": len(mark["files"]), "legacy_parts": mark["parts"],
            })
            if mark["case"] is not None:
                pg.case_save(ed, mark["case"])
            mark["phase"] = "search"
            jobrun.write(p, mark)
        if mark["phase"] == "search":
            for i in range(mark["next_entity"], len(mark["entity"])):
                replay_entity(ed, *mark["entity"][i])
                mark["next_entity"] = i + 1
                jobrun.write(p, mark)
            for i in range(mark["next_network"], len(mark["network"])):
                progress.stage(f"Replaying network run {i + 1} of {len(mark['network'])}")
                replay_network(inv, mark["network"][i], lambda: jobrun.write(p, mark))
                mark["next_network"] = i + 1
                jobrun.write(p, mark)
            mark["phase"] = "report"
            jobrun.write(p, mark)
        if mark["phase"] == "report":
            progress.stage("Restoring baseline marks and writing the rebuilt report")
            _restore(ed, mark["baseline"])
            names, keys = stage_report(inv)
            mark.update(phase="publish", publish=names, keys=sorted(keys))
            jobrun.write(p, mark)
        progress.stage("Publishing the rebuilt report")
        publish(inv, mark["publish"])
        keys = set(mark["keys"])
        unmatched = [key for key, _ in mark["baseline"] if key not in keys]
        result = {"unmatched": unmatched, "unknown": mark["unknown"], "legacy_parts": mark["parts"]}
        jobrun.write(result_path, result)
        print(f"Rebuild complete: removed {mark['parts']} legacy part(s); retained {len(mark['unknown'])} unknown file(s).")
        for rel in mark["unknown"]:
            print(f"Retained unrecognised file: {rel}")
        for key in unmatched:
            print(f"Baseline mark did not match a rebuilt episode: {key}")
        with admission(inv):
            (inv / CURSOR).unlink(missing_ok=True)
            p.unlink()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("investigation", type=Path)
    args = ap.parse_args()
    stage = os.environ.get("VOYAGER_STAGE_FILE")
    if not stage:
        ap.error("Rebuild runs only as an admitted investigation job")
    jd = Path(stage).resolve().parent
    if jd.parent != args.investigation.resolve() / "jobs":
        ap.error("Rebuild job does not belong to this investigation")
    run(args.investigation, jd.name)


if __name__ == "__main__":
    main()
