"""Stage C2 selective historical process linkage recovery.

Uses the existing origin_process plan/run/_Actions/topup path on a separate linkage-only route
(`<parent>/origins/link-<token>`) following normal origin coverage. Never writes duplicate Actions,
never recurses, never infers routes from display source strings, and never repeats completed
windows (even empty or partial).
"""
from __future__ import annotations

import hashlib
import json
import math

from voyager import common, process_linkage, published

FOUND = 'lineage_recovery.json'
ROUTE_PREFIX = 'link-'


def run_hash(run: str) -> str:
    """Full SHA-256 hex digest of a local retained run name (keeps raw run paths out of snapshots)."""
    return hashlib.sha256(run.encode('utf-8')).hexdigest()


def _is_run_hash(val) -> bool:
    return isinstance(val, str) and len(val) == 64 and all(c in '0123456789abcdef' for c in val)


def is_recovery_route(run: str) -> bool:
    """True when `run` is a C2 linkage-only recovery route."""
    if not isinstance(run, str) or '/origins/' not in run:
        return False
    return run.rsplit('/', 1)[-1].startswith(ROUTE_PREFIX)


def recovery_route(origin_run: str) -> str:
    """Map `<parent>/origins/<token>` to `<parent>/origins/link-<token>`."""
    if is_recovery_route(origin_run):
        return origin_run
    parent, token = origin_run.rsplit('/', 1)
    return f'{parent}/{ROUTE_PREFIX}{token}'


def extract_requests(saved) -> list[dict]:
    """Extract C2 requests from a workspace snapshot dict, returning [] if absent or malformed."""
    if not isinstance(saved, dict):
        return []
    ce = saved.get('command_evidence')
    if not isinstance(ce, dict):
        return []
    pl = ce.get('process_lineage')
    if not isinstance(pl, dict):
        return []
    raw = pl.get('c2_requests')
    if not isinstance(raw, list):
        return []
    out = []
    for item in raw:
        if (isinstance(item, dict) and item.get('linked') is True
                and item.get('window_status') == 'historical_unmeasured' and _is_run_hash(item.get('_run'))):
            out.append(dict(item))
    return out


def _merge_intervals(intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Merge overlapping or adjacent half-open integer intervals."""
    cleaned = sorted((int(a), int(b)) for a, b in intervals if int(a) < int(b))
    if not cleaned:
        return []
    merged = [cleaned[0]]
    for lo, hi in cleaned[1:]:
        prev_lo, prev_hi = merged[-1]
        if lo <= prev_hi:
            merged[-1] = (prev_lo, max(prev_hi, hi))
        else:
            merged.append((lo, hi))
    return merged


def _clip_to_ranges(lo: int, hi: int, ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Clip [lo, hi) against in-case search_bounds ranges."""
    clipped = []
    for r_lo, r_hi in ranges:
        a = max(lo, int(r_lo))
        b = min(hi, int(r_hi))
        if a < b:
            clipped.append((a, b))
    return clipped


def _eligible_routes(ed, con, case, roots, blocked, targets, normal_todo, rows):
    from voyager import cred_seeds
    from voyager.origin_process import _computer, _sources

    # Build exact binding table from already-eligible one-hop 4648 origins & still-selected sources.
    # Only origins whose normal coverage has no pending windows are eligible ("following normal origin coverage").
    # Keyed by (sha256(run), host) so raw run paths never appear in exported snapshots.
    eligible_by_hash: dict[tuple[str, str], tuple[str, str, str, tuple, list]] = {}
    recovery_hashes: set[str] = set()
    for identity, (parent, ranges) in targets.items():
        host = identity[3]
        token = hashlib.sha256(json.dumps(identity).encode()).hexdigest()[:24]
        origin_run = f'{parent}/origins/{token}'
        rec_run = f'{parent}/origins/{ROUTE_PREFIX}{token}'
        recovery_hashes.add(run_hash(rec_run))
        if origin_run in normal_todo:
            continue
        eligible_by_hash[(run_hash(origin_run), host)] = (rec_run, origin_run, origin_run, identity, ranges)
        eligible_by_hash.setdefault((run_hash(parent), host), (rec_run, origin_run, parent, identity, ranges))

    # Also bind already-pulled one-hop origins whose normal coverage completed (so origin_process.json is now empty).
    all_sources = None
    for req in rows:
        if not isinstance(req, dict):
            continue
        origin = _computer(req.get('origin') or '')
        bound_hash = req.get('_run')
        if not origin or not _is_run_hash(bound_hash) or bound_hash in recovery_hashes:
            continue
        if (bound_hash, origin) in eligible_by_hash or cred_seeds.tag(origin) in blocked:
            continue
        if all_sources is None:
            all_sources = []
            for seed in roots.values():
                all_sources.extend(_sources(ed, case, seed, con))
        for parent, idx, st, app, bounds, _known in all_sources:
            identity = (idx, st, app, origin)
            token = hashlib.sha256(json.dumps(identity).encode()).hexdigest()[:24]
            origin_run = f'{parent}/origins/{token}'
            rec_run = f'{parent}/origins/{ROUTE_PREFIX}{token}'
            recovery_hashes.add(run_hash(rec_run))
            if bound_hash == run_hash(rec_run):
                continue
            origin_h, parent_h = run_hash(origin_run), run_hash(parent)
            if bound_hash not in (origin_h, parent_h) or origin_run in normal_todo:
                continue
            if not con.execute('SELECT 1 FROM pull_window WHERE run=? LIMIT 1', (origin_run,)).fetchone():
                continue
            if (origin_h, origin) not in eligible_by_hash:
                ranges_list = [bounds]
                eligible_by_hash[(origin_h, origin)] = (rec_run, origin_run, origin_run, identity, ranges_list)
                eligible_by_hash.setdefault((parent_h, origin), (rec_run, origin_run, parent, identity, ranges_list))
            else:
                eligible_by_hash[(origin_h, origin)][4].append(bounds)
    return eligible_by_hash, recovery_hashes


def plan_recovery(ed, con, case: dict, roots: dict, blocked: set, targets: dict, normal_todo: dict, *, display=None) -> dict:
    """Plan bounded C2 linkage-only recovery windows for eligible historical unmeasured requests."""
    from voyager.analyzers.incident.win_match import _norm_pid
    from voyager.origin_process import _computer, _missing

    rows = common.read_json(published.path(ed, FOUND), [])
    if not isinstance(rows, list) or not rows:
        return {}

    eligible_by_hash, recovery_hashes = _eligible_routes(ed, con, case, roots, blocked, targets, normal_todo, rows)
    if not eligible_by_hash:
        return {}

    by_rec: dict[str, tuple[str, set[str], tuple, list[tuple[int, int]]]] = {}
    for req in rows:
        if not isinstance(req, dict):
            continue
        if req.get('linked') is not True:
            continue
        if req.get('window_status') != 'historical_unmeasured':
            continue
        reason = req.get('reason')
        if not isinstance(reason, str) or not reason or reason == 'measured_empty_window':
            continue
        src = req.get('source')
        if not isinstance(src, str) or not src.strip() or any(ord(c) < 32 for c in src):
            continue
        src_l = src.strip().lower()
        if src_l.startswith(('linux', 'unix')):
            continue
        pid = _norm_pid(req.get('pid') or '')
        if not pid or pid == '0':
            continue
        origin = _computer(req.get('origin') or '')
        if not origin:
            continue
        bound_hash = req.get('_run')
        if not _is_run_hash(bound_hash) or bound_hash in recovery_hashes:
            continue
        match = eligible_by_hash.get((bound_hash, origin))
        if match is None:
            continue
        bounds = req.get('bounds')
        if not isinstance(bounds, dict):
            continue
        lo_raw, hi_raw = bounds.get('earliest'), bounds.get('latest')
        if not (isinstance(lo_raw, (int, float)) and isinstance(hi_raw, (int, float))):
            continue
        if isinstance(lo_raw, bool) or isinstance(hi_raw, bool):
            continue
        if not (math.isfinite(lo_raw) and math.isfinite(hi_raw)):
            continue
        req_lo, req_hi = int(math.floor(lo_raw)), int(math.ceil(hi_raw))
        if req_lo >= req_hi:
            continue
        rec_run, origin_run, bound_run, identity, ranges = match
        clipped = _clip_to_ranges(req_lo, req_hi, ranges)
        if not clipped:
            continue
        if rec_run not in by_rec:
            by_rec[rec_run] = (origin_run, {origin_run, bound_run}, identity, [])
        else:
            by_rec[rec_run][1].add(bound_run)
        by_rec[rec_run][3].extend(clipped)

    if not by_rec:
        return {}

    has_plw = bool(con.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='proc_link_win'"
    ).fetchone())

    rec_todo = {}
    for rec_run, (_origin_run, checked_runs, identity, raw_intervals) in by_rec.items():
        merged = _merge_intervals(raw_intervals)
        covered = [
            (float(a), float(b))
            for a, b in con.execute(
                'SELECT earliest,latest FROM pull_window WHERE run=? AND earliest IS NOT NULL AND latest IS NOT NULL',
                (rec_run,),
            )
        ]
        measured = []
        if has_plw:
            for r in checked_runs:
                measured.extend(
                    (float(a), float(b))
                    for a, b in con.execute(
                        'SELECT earliest,latest FROM proc_link_win '
                        'WHERE run=? AND ver=? AND earliest IS NOT NULL AND latest IS NOT NULL',
                        (r, process_linkage.LINKAGE_VERSION),
                    )
                )
        windows = []
        for lo, hi in merged:
            windows.extend(_missing(lo, hi, covered + measured + windows))
        if display is not None:
            display[0][rec_run] = identity[3], covered, windows
        if windows:
            rec_todo[rec_run] = identity, sorted(windows)
    return rec_todo
