"""Read-only status of an investigation's storage: sizes, parser freshness, what compaction could reclaim,
cached per generation of the investigation's files."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from pathlib import Path

from voyager.storage_compact.common import COMPACT_VERSION, FREE_RESERVE, LAST_FILE, MAX_KIND_EX_PER_SIG
from voyager.storage_compact.prune import CAND_TABLE
from voyager.storage_compact import common, network, recovery


MIN_VACUUM_FREELIST = 1_048_576  # 1 MiB of free pages is worth giving back


def _parsers_status(ed: Path) -> dict:
    """Per-run parser freshness with selective-refresh metadata: unknown/legacy runs are always
    stale and never hidden by one newer pull."""
    from voyager import families
    from voyager import mapper_store as ms
    cur = families.versions()
    db = ms.path(ed)
    empty = {"parsers_stale": False, "stale_runs": [], "unknown_runs": [], "current_runs": [], "runs": []}
    if not db.is_file():
        return empty
    seed_by_slug: dict[str, str] = {}
    group_seeds: dict[str, list[str]] = {}
    try:
        case = json.loads((ed / "case.json").read_text(encoding="utf-8"))
        for s in case.get("seeds") or ():
            if isinstance(s, dict) and s.get("value"):
                if s.get("slug"):
                    seed_by_slug[str(s["slug"])] = str(s["value"])
                if s.get("group"):
                    group_seeds.setdefault(str(s["group"]), []).append(str(s["value"]))
                for eg in (s.get("extra_groups") or ()):
                    if isinstance(eg, dict) and eg.get("group"):
                        group_seeds.setdefault(str(eg["group"]), []).append(str(s["value"]))
    except (OSError, ValueError, AttributeError):
        pass
    try:
        con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True, timeout=5)
        try:
            tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            runs: set[str] = set()
            run_events: dict[str, int] = {}
            for tbl in ("kind", "pt", "anom_run", "ent", "auth_block"):
                if tbl in tables:
                    for (r,) in con.execute(f"SELECT DISTINCT run FROM {tbl} WHERE run IS NOT NULL AND run != ''"):
                        runs.add(str(r))
            if "pt" in tables:
                for r, nev in con.execute("SELECT run, coalesce(sum(nev), 0) FROM pt GROUP BY run"):
                    run_events[str(r)] = int(nev or 0)
            if ed.is_dir():
                for pat in ("*/node.json", "seeds/*/raw/*/node.json", "groups/*/raw/*/node.json"):
                    for nf in ed.glob(pat):
                        try:
                            runs.add(nf.parent.relative_to(ed).as_posix())
                        except ValueError:
                            continue
            if not runs:
                return empty
            recorded: dict[str, dict] = {}
            if "run_parsers" in tables:
                for r, v_raw in con.execute("SELECT run, versions FROM run_parsers"):
                    try:
                        v = json.loads(v_raw)
                        if isinstance(v, dict):
                            recorded[str(r)] = v
                    except ValueError:
                        continue
            run_windows: dict[str, set[int]] = {}
            if "pull_window" in tables:
                for r, wn in con.execute("SELECT run, n FROM pull_window"):
                    run_windows.setdefault(str(r), set()).add(int(wn))
            win_parsers: dict[str, dict[int, dict]] = {}
            if "window_parsers" in tables:
                for r, wn, v_raw in con.execute("SELECT run, n, versions FROM window_parsers"):
                    try:
                        v = json.loads(v_raw)
                        if isinstance(v, dict):
                            win_parsers.setdefault(str(r), {})[int(wn)] = v
                    except ValueError:
                        continue
            stale, unknown, current, details = [], [], [], []
            for r in sorted(runs):
                meta = {}
                np = ed / r / "node.json"
                if np.is_file():
                    try:
                        meta = json.loads(np.read_text(encoding="utf-8"))
                    except (OSError, ValueError):
                        meta = {}
                parts = r.split("/")
                seeds = []
                if len(parts) >= 2 and parts[0] == "seeds" and parts[1] in seed_by_slug:
                    seeds = [seed_by_slug[parts[1]]]
                elif len(parts) >= 2 and parts[0] == "groups" and parts[1] in group_seeds:
                    seeds = list(group_seeds[parts[1]])
                wins = sorted(run_windows.get(r) or set())
                wmap = win_parsers.get(r) or {}
                all_wn = sorted(set(wins) | set(wmap))
                stale_wins: list[int] = []
                unknown_wins: list[int] = []
                current_wins: list[int] = []
                if all_wn and (wmap or r not in recorded):
                    for wn in all_wn:
                        if wn not in wmap:
                            unknown_wins.append(wn)
                        elif wmap[wn] != cur:
                            stale_wins.append(wn)
                        else:
                            current_wins.append(wn)
                    if stale_wins:
                        stale.append(r)
                        status = "stale"
                        changed_set = {k for wn in stale_wins for k, v in cur.items() if wmap[wn].get(k) != v}
                        if unknown_wins:
                            changed_set.update(cur)
                        changed = sorted(changed_set)
                    elif unknown_wins:
                        if current_wins:
                            stale.append(r)
                            status = "stale"
                        else:
                            unknown.append(r)
                            status = "unknown"
                        changed = sorted(cur)
                    else:
                        current.append(r)
                        status = "current"
                        changed = []
                elif r not in recorded:
                    unknown.append(r)
                    status = "unknown"
                    changed = sorted(cur)
                elif recorded[r] != cur:
                    stale.append(r)
                    status = "stale"
                    changed = sorted(k for k, v in cur.items() if recorded[r].get(k) != v)
                else:
                    current.append(r)
                    status = "current"
                    changed = []
                details.append({
                    "run": r,
                    "index": str(meta.get("index") or ""),
                    "sourcetype": str(meta.get("sourcetype") or ""),
                    "seeds": seeds,
                    "status": status,
                    "changed_families": changed,
                    "stale_windows": stale_wins,
                    "unknown_windows": unknown_wins,
                    "current_windows": current_wins,
                    "events": run_events.get(r, 0),
                })
            return {
                "parsers_stale": bool(stale or unknown),
                "stale_runs": stale,
                "unknown_runs": unknown,
                "current_runs": current,
                "runs": details,
            }
        finally:
            con.close()
    except sqlite3.Error:
        return empty


# The status of an investigation is worked out once per generation of its files. The generation is one directory walk
# (names, sizes and modification times, which the walk already returns) plus the parser versions; the mapper SQL, the
# part stats run only when it changes. Free disk space, which no file records, is read again on every answer (it decides
# whether freed pages can be returned to the disk).
_INSPECT_CACHE: dict[str, tuple[str, float, dict]] = {}
_INSPECT_CACHE_LOCK = threading.Lock()


_INSPECT_KEY_LOCKS: dict[str, threading.Lock] = {}
_REFRESHING: set[str] = set()


def _key_lock(key: str) -> threading.Lock:
    with _INSPECT_CACHE_LOCK:
        return _INSPECT_KEY_LOCKS.setdefault(key, threading.Lock())


def clear_inspection_cache() -> None:
    with _INSPECT_CACHE_LOCK:
        _INSPECT_CACHE.clear()


def invalidate_investigation_cache(inv_dir) -> None:
    prefix = f"{Path(inv_dir).resolve()}|"
    with _INSPECT_CACHE_LOCK:
        for k in [k for k in _INSPECT_CACHE if k.startswith(prefix)]:
            _INSPECT_CACHE.pop(k, None)


def _stat_entries(d: Path, root: Path, h, skip=None) -> list:
    """Feed the entries directly in d (relative name, size, modification time) into h; returns its sub-folders.
    skip(name) leaves an entry out."""
    try:
        entries = sorted(os.scandir(d), key=lambda e: e.name)
    except OSError:
        return []
    subs = []
    for e in entries:
        if skip is not None and skip(e.name):
            continue
        try:
            if e.is_dir(follow_symlinks=False):      # a folder by name only: NTFS updates its times lazily
                subs.append(Path(e.path))
                h.update(f"{os.path.relpath(e.path, root)}\0dir\n".encode("utf-8", "surrogatepass"))
                continue
            st = e.stat(follow_symlinks=False)
        except OSError:
            continue
        h.update(f"{os.path.relpath(e.path, root)}\0{st.st_size}\0{st.st_mtime_ns}\n".encode("utf-8", "surrogatepass"))
    return subs


def _generation(inv: Path, skip=None, *, skip_compact_jobs=False) -> str:
    """What the status depends on, from a handful of stats rather than a walk of every pulled file: the
    investigation's own files, the entity database and its write-ahead log, each network run's files, and every job's
    record. Pulled folders deep in the tree are written only by jobs (a pull, a backfill) or a compaction, and each
    updates its record (job.json, compact.last.json) when it ends, so their changes are seen then."""
    from voyager import families
    h = hashlib.sha256(json.dumps(families.versions(), sort_keys=True, default=str).encode())
    _stat_entries(inv, inv, h, skip)
    _stat_entries(inv / "entities", inv, h, skip)
    for run in _stat_entries(inv / "network", inv, h, skip):
        _stat_entries(run, inv, h, skip)
    job_skip = (lambda name: name.startswith("compact-")) if skip_compact_jobs else None
    for jd in _stat_entries(inv / "jobs", inv, h, job_skip):
        jf = jd / "job.json"
        try:
            st = jf.stat()
        except OSError:
            continue
        h.update(f"{jd.name}\0{st.st_size}\0{st.st_mtime_ns}\n".encode("utf-8", "surrogatepass"))
    return h.hexdigest()


def identity(inv) -> str:
    """The investigation's files as compaction sees them, leaving out what a compaction attempt or a read-only look
    writes by itself (its outcome record, its lock, SQLite's shared-memory index): equal before and after a failed
    attempt that changed nothing, different once a job or a person changed something."""
    own = {LAST_FILE, LAST_FILE + ".tmp", "compact.lock", ".job-admission.lock"}
    return _generation(Path(inv), skip=lambda n: n in own or n.endswith("-shm"), skip_compact_jobs=True)


def _is_legacy_part(rel: tuple, name: str) -> bool:
    """A pre-4.3 entity part file or archive: entity pulls since then are written into mapper.db, so a part file in
    a pull folder (seeds|groups/<x>/raw/<y>, or .../stage1) is legacy by its place and name."""
    if not (len(rel) >= 4 and rel[0] == "entities" and rel[1] in ("seeds", "groups")
            and ((len(rel) == 5 and rel[3] == "raw") or (len(rel) == 4 and rel[3] == "stage1"))):
        return False
    return name == "export.zip" or (name.startswith("part-") and name.endswith((".jsonl", ".csv", ".jsonl.zip",
                                                                                ".csv.zip")))


def _walk_facts(inv: Path) -> dict:
    """One walk of the investigation: its total size, the network runs' size, and the legacy part files."""
    total = net = 0
    legacy: dict[str, int] = {}
    stack = [(str(inv), ())]
    while stack:
        d, rel = stack.pop()
        try:
            entries = list(os.scandir(d))
        except OSError:
            continue
        for e in entries:
            try:
                if e.is_dir(follow_symlinks=False):
                    stack.append((e.path, rel + (e.name,)))
                    continue
                size = e.stat(follow_symlinks=False).st_size
            except OSError:
                continue
            total += size
            if rel[:1] == ("network",):
                net += size
            if _is_legacy_part(rel, e.name):
                legacy[d] = legacy.get(d, 0) + size
    return {"total": total, "network": net, "legacy_folders": len(legacy), "legacy_bytes": sum(legacy.values())}


def _cached_response(hit: tuple[str, float, str], ed: Path, *, stale: bool, refreshing: bool = False) -> dict:
    data = _apply_disk_room(json.loads(hit[2]), ed)
    data["cached_age_s"] = round(max(0.0, time.monotonic() - hit[1]), 1)
    if stale:
        data["stale"] = True
    if refreshing:
        data["refreshing"] = True
    return data


def _schedule_refresh(key: str, inv: Path, verify: bool, summary: bool) -> None:
    with _INSPECT_CACHE_LOCK:
        if key in _REFRESHING:
            return
        _REFRESHING.add(key)

    def _run() -> None:
        try:
            with _key_lock(key):
                gen = _generation(inv)
                with _INSPECT_CACHE_LOCK:
                    hit = _INSPECT_CACHE.get(key)
                if hit and hit[0] == gen:
                    return
                info = _inspect_investigation_now(inv, verify and not summary, summary=summary)
                with _INSPECT_CACHE_LOCK:
                    _INSPECT_CACHE[key] = (gen, time.monotonic(), json.dumps(info))
        except Exception:
            pass
        finally:
            with _INSPECT_CACHE_LOCK:
                _REFRESHING.discard(key)

    threading.Thread(target=_run, name=f"storage-inspect-{inv.name}", daemon=True).start()


def inspect_investigation(
    inv_dir,
    *,
    verify: bool = True,
    allow_stale: bool = False,
    summary: bool = False,
    background_refresh: bool = False,
) -> dict:
    """Read-only storage inspection for one investigation folder, computed again only when its files changed.
    verify=False never proves a network run's coverage: a run without a kept verdict is offered unchecked (Compact
    proves it before deleting anything). allow_stale returns the last answer even if files changed (a job writes them).
    background_refresh returns a warm cached answer immediately when stale and refreshes it on a background thread."""
    inv = Path(inv_dir)
    # The page must not queue behind a cold mapper scan by another request or the idle compactor.
    base_key = f"{inv.resolve()}|{int(verify)}"
    key = base_key + ("|summary" if summary else "")
    if allow_stale:
        with _INSPECT_CACHE_LOCK:
            hit = _INSPECT_CACHE.get(key) or (_INSPECT_CACHE.get(base_key) if summary else None)
        if hit:
            return _cached_response(hit, inv / "entities", stale=True)
    gen = _generation(inv)
    with _INSPECT_CACHE_LOCK:
        hit = _INSPECT_CACHE.get(key)
    if hit and hit[0] == gen:
        return _cached_response(hit, inv / "entities", stale=False)
    if hit and background_refresh:
        _schedule_refresh(key, inv, verify, summary)
        return _cached_response(hit, inv / "entities", stale=True, refreshing=True)
    with _key_lock(key):                 # a second request for the same investigation waits for this measurement
        with _INSPECT_CACHE_LOCK:
            hit = _INSPECT_CACHE.get(key)
        if hit and hit[0] == gen:
            return _cached_response(hit, inv / "entities", stale=False)
        info = _inspect_investigation_now(inv, verify and not summary, summary=summary)
        with _INSPECT_CACHE_LOCK:
            _INSPECT_CACHE[key] = (gen, time.monotonic(), json.dumps(info))
    return _apply_disk_room(info, inv / "entities")


def _apply_disk_room(info: dict, ed: Path) -> dict:
    """Fill in what depends on free disk space: freed database pages go back to the disk only in incremental mode, or
    by a one-time rewrite when the disk has room for it; otherwise they stay inside the file for new pulls to reuse."""
    if info.get("summary"):
        return info  # No estimate until the user asks for an inspection.
    m = info["mapper"]
    free = int(m.get("freelist_bytes") or 0)
    returnable = bool(m.get("incremental")) or not free or common._free_bytes(ed) >= 2 * int(m.get("live_bytes") or 0) + FREE_RESERVE
    rf = free if returnable else 0
    m["reusable_bytes"] = 0 if returnable else free
    pending = bool(info.get("recovery_pending"))
    m["reclaimable_est"] = min(rf + int(m.get("est_rest") or 0), max(0, int(m["bytes"]) - 65536)) if m.get("present") else 0
    m["needs_compaction"] = bool(m.get("present") and not pending and (rf >= MIN_VACUUM_FREELIST or m.get("needs_other")))
    info["reclaimable_bytes_est"] = 0 if pending else int(info.get("reclaim_other") or 0) + m["reclaimable_est"]
    info["needs_compaction"] = False if pending else bool(info.get("needs_other") or m["needs_compaction"])
    return info


def _inspect_investigation_now(inv: Path, verify: bool = True, *, summary=False) -> dict:
    ed = inv / "entities"
    nd_root = inv / "network"

    facts = _walk_facts(inv)
    total_bytes = facts["total"]
    mapper_db = ed / "mapper.db"
    mapper_db_bytes = common._dir_size(mapper_db) + common._dir_size(Path(str(mapper_db) + "-wal"))
    network_bytes = facts["network"]

    # 1. Inspect network runs for legacy bulk files that are verifiably covered (or convertible).
    from voyager import network_stream
    legacy_net = []
    not_covered = []
    reclaim_net = 0
    # #81: an export-era run's export is not reclaimable (a conversion first needs extra space), and a conversion's
    # stage and the earlier results it moved aside are told apart from savings
    conversion_runs = []
    conv_in = staging = old_b = 0
    settle = False
    if nd_root.is_dir():
        from voyager.storage_compact import staging as _staging
        for d in sorted(p for p in nd_root.iterdir() if p.is_dir()):
            sb, ob = network.staging_bytes(d)
            staging += sb
            old_b += ob
            if network_stream.export_run(d):
                ib = network._legacy_net_bytes(d)
                state = network.journal_state(d)
                run = {"run": d.name, "input_bytes": ib, "staging_bytes": sb, "old_bytes": ob,
                       "state": state or ("stage kept" if sb else "not started")}
                if not state and sb:
                    if summary:
                        # Only inspect the stage itself here. The confirmed POST always verifies the full source
                        # under the lock, including opening each ZIP directory, before removing a single file.
                        try:
                            owned, unknown = network_stream.convert_scratch(d, verify_source=False)
                            stamp = _staging.stage_stamp(d, owned) if not unknown else None
                            marked = (d / network_stream.CONVERT_DIR / "source.json") in owned
                            reason = "unknown files" if unknown else "" if marked else "missing source marker"
                        except (OSError, ValueError) as exc:
                            reason = str(exc) if isinstance(exc, ValueError) else "stage unavailable"
                        run["discard_preview"] = {"ok": not reason, "freed_bytes": sb, "reason": reason,
                                                  "stamp": stamp if not reason else None}
                    else:
                        run["discard"] = _staging.discard_convert_stage(d, check_only=True, lock_held=True)
                settle = settle or state in ("installing", "cleaning")     # recovery, or a proven removal to finish
                conversion_runs.append(run)
                conv_in += ib
                continue
            lb = network._legacy_net_bytes(d)
            if lb <= 0:
                continue
            has_analysis = (d / "analysis.json").is_file() or (d / "analysis.json.gz").is_file()
            verdict = network.network_run_verdict(d, compute=verify)
            if verdict is False and (not has_analysis or network._kept_no_op(d)):
                not_covered.append(d.name)
                continue
            if verdict is None and not (has_analysis or (d / "attack.db").is_file()):
                continue
            ready = bool(verdict)
            legacy_net.append({
                "run": d.name,
                "bytes": lb,
                "ready": ready,
                "checked": verdict is not None,
                "needs_convert": not ready and has_analysis,
            })
            reclaim_net += lb

    # 2. Legacy pre-4.3 entity part files, found in the same walk (Compact reads and verifies them before removing).
    legacy_parts_bytes = facts["legacy_bytes"]
    legacy_part_folders = facts["legacy_folders"]

    rec_pending, rec_reason = recovery._recovery_status(ed) if ed.is_dir() else (False, "")
    sizes = {
        "slug": inv.name, "total_bytes": total_bytes, "mapper_db_bytes": mapper_db_bytes,
        "network_bytes": network_bytes, "conversion_runs": conversion_runs,
        "conversion_input_bytes": conv_in, "staging_bytes": staging, "old_bytes": old_b,
        "recovery_pending": rec_pending, "recovery_reason": rec_reason,
        "network_runs_not_covered": not_covered,
    }
    if summary:
        return {**sizes, "summary": True, "can_compact": not rec_pending and bool(
            legacy_net or legacy_part_folders or settle or mapper_db_bytes)}

    # 3. Inspect mapper.db bloat indicators (seen/co_seen are NEVER dropped!).
    mapper_info = {
        "bytes": mapper_db_bytes,
        "compacted_version": 0,
        "compacted_at": None,
        "kind_ex_excess": 0,
        "freelist_bytes": 0,
        "auth_blocks": 0,
        "needs_compaction": False,
        "reclaimable_est": 0,
        "reusable_bytes": 0,
        "incremental": False,
    }
    if mapper_db.is_file():
        try:
            con = sqlite3.connect(f"file:{mapper_db.as_posix()}?mode=ro", uri=True, timeout=5)
            try:
                tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                cv = int(common._mapper_meta_get(con, "compacted_version") or 0)
                cat_s = common._mapper_meta_get(con, "compacted_at")
                mapper_info["compacted_version"] = cv
                mapper_info["compacted_at"] = float(cat_s) if cat_s else None

                page_size = int(con.execute("PRAGMA page_size").fetchone()[0] or 4096)
                freelist = int(con.execute("PRAGMA freelist_count").fetchone()[0] or 0)
                free_bytes = page_size * freelist
                mapper_info["freelist_bytes"] = free_bytes
                incremental = int(con.execute("PRAGMA auto_vacuum").fetchone()[0] or 0) == 2
                live = int(con.execute("PRAGMA page_count").fetchone()[0] or 0) * page_size - free_bytes
                # Freed pages go back to the disk only in incremental mode, or by a one-time rewrite when the disk
                # has room for it; otherwise they stay inside the file for new pulls to reuse.
                mapper_info["incremental"] = incremental
                mapper_info["live_bytes"] = live

                kex_excess = 0
                if "kind_ex" in tables:
                    row = con.execute(
                        "SELECT coalesce(sum(c - ?), 0) FROM "
                        "(SELECT count(*) AS c FROM kind_ex GROUP BY run, tag, sig HAVING c > ?)",
                        (MAX_KIND_EX_PER_SIG, MAX_KIND_EX_PER_SIG),
                    ).fetchone()
                    kex_excess = int(row[0] or 0)
                mapper_info["kind_ex_excess"] = kex_excess
                pending = 0
                if CAND_TABLE in tables:                 # events a stopped run had still to check and drop
                    pending = int(con.execute(f"SELECT count(*) FROM {CAND_TABLE}").fetchone()[0] or 0)

                ab_n = 0
                if "auth_block" in tables:
                    ab_n = int(con.execute("SELECT count(*) FROM auth_block").fetchone()[0] or 0)
                mapper_info["auth_blocks"] = ab_n

                est = kex_excess * 450
                if cv < COMPACT_VERSION and ab_n > 0:
                    ab_bytes = int(con.execute("SELECT coalesce(sum(length(data)), 0) FROM auth_block").fetchone()[0] or 0)
                    est += int(ab_bytes * 0.65)
                mapper_info["est_rest"] = est
                mapper_info["needs_other"] = bool(
                    kex_excess >= 100
                    or pending > 0
                    or (cv < COMPACT_VERSION and ab_n > 0 and mapper_db_bytes >= 5_000_000)
                )
                mapper_info["present"] = True
            finally:
                con.close()
        except sqlite3.Error:
            pass

    pstatus = _parsers_status(ed)
    return {
        **sizes,
        "legacy_network_runs": legacy_net,
        "checked_at": time.time(),
        "reclaim_other": reclaim_net + legacy_parts_bytes,
        "needs_other": bool(legacy_net or legacy_part_folders or settle),
        "legacy_part_folders": legacy_part_folders,
        "legacy_parts_bytes": legacy_parts_bytes,
        "mapper": mapper_info,
        "compact_failed": rec_pending,
        "parsers_stale": pstatus["parsers_stale"],
        "parser_status": pstatus,
    }
