"""The zero-lookahead read of the stored bin tables and the statistics on its counts."""
from __future__ import annotations

import bisect
import heapq
import itertools
import json
import sqlite3
import statistics
from collections import defaultdict
from pathlib import Path

from voyager.analyzers.incident.behaviour.thresholds import (
    PERIODIC_JITTER_FRACTION,
    PERIODIC_MIN_OCCURRENCES,
    RARE_PEER_MIN_COUNT,
)

def _median_mad(values: list[float]) -> tuple[float, float]:
    if not values:
        return 0.0, 0.0
    med = float(statistics.median(values))
    devs = [abs(v - med) for v in values]
    mad = float(statistics.median(devs)) if devs else 0.0
    return med, mad


def _sparse_median_mad(nonzero_vals: list[float], total_n: int) -> tuple[float, float]:
    """Exact median and MAD over `total_n` non-negative counts where `total_n - len(nonzero_vals)` entries are 0.
    Runs in O(len(nonzero_vals) log len(nonzero_vals)) regardless of how many zero windows exist."""
    if total_n <= 0:
        return 0.0, 0.0
    nz = sorted(float(v) for v in nonzero_vals if v > 0)
    z = max(0, int(total_n) - len(nz))

    def _val_at(sorted_nz: list[float], zeros: int, idx: int) -> float:
        if idx < zeros:
            return 0.0
        return sorted_nz[idx - zeros]

    mid = total_n // 2
    if total_n % 2 == 1:
        med = _val_at(nz, z, mid)
    else:
        med = 0.5 * (_val_at(nz, z, mid - 1) + _val_at(nz, z, mid))

    if med == 0.0:
        devs_nz = nz
        devs_z = z
    else:
        # Both zero entries (deviation = med) and nonzero entries (deviation = |v - med|)
        all_devs = [med] * z if z <= 64 else None
        if all_devs is not None:
            all_devs.extend(abs(v - med) for v in nz)
            return med, float(statistics.median(all_devs)) if all_devs else 0.0
        # Exact weighted median for large z: z copies of `med` plus `|v - med|` for each v in nz
        pairs = sorted([(med, z)] + [(abs(v - med), 1) for v in nz], key=lambda x: x[0])

        def _w_at(target_idx: int) -> float:
            acc = 0
            for val, w in pairs:
                acc += w
                if acc > target_idx:
                    return val
            return pairs[-1][0]

        if total_n % 2 == 1:
            return med, _w_at(mid)
        return med, 0.5 * (_w_at(mid - 1) + _w_at(mid))

    if total_n % 2 == 1:
        mad = _val_at(devs_nz, devs_z, mid)
    else:
        mad = 0.5 * (_val_at(devs_nz, devs_z, mid - 1) + _val_at(devs_nz, devs_z, mid))
    return med, mad


def _is_periodic_bins(bins_sorted: list[int]) -> tuple[bool, float]:
    if len(bins_sorted) < PERIODIC_MIN_OCCURRENCES:
        return False, 0.0
    gaps = [bins_sorted[i + 1] - bins_sorted[i] for i in range(len(bins_sorted) - 1) if bins_sorted[i + 1] > bins_sorted[i]]
    if len(gaps) < PERIODIC_MIN_OCCURRENCES - 1:
        return False, 0.0
    med_gap = float(statistics.median(gaps))
    if med_gap <= 0:
        return False, 0.0
    tol = med_gap * PERIODIC_JITTER_FRACTION
    within = sum(1 for g in gaps if abs(g - med_gap) <= tol)
    return (within / len(gaps)) >= 0.75, med_gap


def _scan_bins_ro(
    ed: str | Path | None,
    active_lows: set[str],
    cutoffs: list[int],
    active_pairs: set[tuple[str, str]] | None = None,
) -> dict:
    """Single-pass strictly read-only (`?mode=ro`) streaming scan over `ent_bin`, `co_bin`, `dir_bin`,
    `ent_kind_bin` (and run coverage metadata) using `WHERE b < max_cut` (zero `ORDER BY`, flat memory
    on dense entity x bin tables, zero look-ahead).

    Returns:
      - `active_ent_bins`:      {(typ_low, ent_low): {b: count}} (strictly b < max_cut)
      - `entity_real_typ`:      {ent_low: dominant_typ_low}
      - `peer_stats`:           {(typ_low, cutoff_b): (peer_count, median, mad)}
      - `co_first_bin`:         {ent_low: {neighbour_low: earliest_bin}} (strictly bin < max_cut)
      - `co_pair_bins`:         {(min_a, max_b): {bin: count}} for `active_pairs` ONLY (strictly bin < max_cut)
      - `dir_src_first`:        {src_low: {dst_low: earliest_bin}} (strictly b < max_cut)
      - `dir_dst_first`:        {dst_low: {src_low: earliest_bin}} (strictly b < max_cut)
      - `dir_src_counts`:       {src_low: {b: count}} for `active_lows` (strictly b < max_cut)
      - `dir_dst_counts`:       {dst_low: {b: count}} for `active_lows` (strictly b < max_cut)
      - `dir_pair_bins`:        {(min_a, max_b): {b: count}} for `active_pairs` ONLY (strictly b < max_cut)
      - `ent_kind_first_trans`: {(ent_low, run, sig_a, sig_b): earliest_bin_of_sig_b} (strictly b < max_cut)
      - `ent_kind_last_sigs`:   {(ent_low, run, cutoff_b): set[str]} last observed kind sig(s) for THAT entity in THAT run
      - `ent_kind_trans_cnt`:   {(ent_low, run, cutoff_b): int} prior transition count for THAT entity in THAT run
      - `ent_kind_runs_by_ent`: {ent_low: set[str]} runs with per-entity kind history for `ent_low` (< max_cut)
      - `run_source_labels`:    {run: friendly_source_label}
      - `unmeasured_role_sources`: list[str] sources with prior events (< max_cut) and NO canonical role rows in `dir_bin`
      - `unmeasured_seq_sources`:  list[str] sources with prior events (< max_cut) and NO per-entity order rows in `ent_kind_bin`
      - `errors`:               list[str] of any sqlite3 read errors (never silent)
    """
    out = {
        "active_ent_bins": defaultdict(lambda: defaultdict(int)),
        "entity_real_typ": {},
        "peer_stats": {},
        "co_first_bin": defaultdict(dict),
        "co_pair_bins": defaultdict(lambda: defaultdict(int)),
        "dir_src_first": defaultdict(dict),
        "dir_dst_first": defaultdict(dict),
        "dir_src_counts": defaultdict(lambda: defaultdict(int)),
        "dir_dst_counts": defaultdict(lambda: defaultdict(int)),
        "dir_pair_bins": defaultdict(lambda: defaultdict(int)),
        "ent_kind_first_trans": {},
        "ent_kind_last_sigs": {},
        "ent_kind_trans_cnt": {},
        "ent_kind_runs_by_ent": defaultdict(set),
        "run_source_labels": {},
        "dir_stats_rows": [],
        "unmeasured_role_sources": [],
        "unmeasured_seq_sources": [],
        "errors": [],
    }
    if not ed or not cutoffs:
        return out
    dbp = Path(ed) / "mapper.db"
    if not dbp.is_file():
        return out

    sorted_cuts = sorted(set(int(c) for c in cutoffs))
    max_cut = sorted_cuts[-1]
    n_cuts = len(sorted_cuts)
    act_pairs = active_pairs or set()

    def _run_friendly(run_str: str, anom_map: dict[str, str]) -> str:
        if run_str in anom_map:
            return anom_map[run_str]
        if ed and run_str:
            nj = Path(ed) / run_str / "node.json"
            if nj.is_file():
                try:
                    nd = json.loads(nj.read_text(encoding="utf-8"))
                    idx_s = str(nd.get("index") or "").strip()
                    st_s = str(nd.get("sourcetype") or "").strip()
                    if idx_s or st_s:
                        return f"{idx_s} · {st_s}" if (idx_s and st_s) else (idx_s or st_s)
                except (OSError, ValueError):
                    pass
        leaf = run_str.rsplit("/", 1)[-1] if run_str else ""
        if "__" in leaf:
            return leaf.replace("__", " · ", 1)
        return run_str

    con = None
    try:
        con = sqlite3.connect(f"file:{dbp.as_posix()}?mode=ro", uri=True, timeout=5.0)
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        anom_map: dict[str, str] = {}
        if "anom_run" in tables:
            for r_v, i_v, s_v in con.execute("SELECT run, idx, st FROM anom_run"):
                if r_v:
                    i_s = str(i_v or "").strip()
                    s_s = str(s_v or "").strip()
                    anom_map[str(r_v)] = f"{i_s} · {s_s}" if (i_s and s_s) else (i_s or s_s or str(r_v))

        all_prior_runs: set[str] = set()
        runs_with_dir: set[str] = set()
        runs_with_ent_kind: set[str] = set()
        runs_with_kind_bin: set[str] = set()

        if "pt" in tables:
            for (r_v,) in con.execute("SELECT DISTINCT run FROM pt WHERE tmin < ?", (float(max_cut),)):
                if r_v:
                    all_prior_runs.add(str(r_v))

        if "ent_bin" in tables:
            # Sparse delta map per (typ, cutoff_index) -> {ent_low: sum_n_in_interval}
            # Memory stays O(|entities_seen| * |active_cutoffs|), flat with respect to bin count!
            peer_deltas: dict[str, list[dict[str, int]]] = {}
            ent_typ_counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
            act_bins = out["active_ent_bins"]
            bisect_r = bisect.bisect_right
            for run_v, typ_v, low_v, b_v, n_v in con.execute(
                "SELECT run, typ, low, b, n FROM ent_bin WHERE b < ?", (max_cut,)
            ):
                if b_v is None or not low_v:
                    continue
                bi = int(b_v)
                ni = int(n_v or 0)
                if ni <= 0:
                    continue
                if run_v:
                    all_prior_runs.add(str(run_v))
                tl = str(typ_v or "").strip().lower()
                ll = str(low_v).strip().lower()
                if ll in active_lows:
                    act_bins[(tl, ll)][bi] += ni
                    if tl:
                        ent_typ_counts[ll][tl] += ni
                # First cutoff strictly greater than `bi`
                ci = bisect_r(sorted_cuts, bi)
                if ci < n_cuts:
                    t_slots = peer_deltas.get(tl)
                    if t_slots is None:
                        t_slots = [{} for _ in range(n_cuts)]
                        peer_deltas[tl] = t_slots
                    slot = t_slots[ci]
                    slot[ll] = slot.get(ll, 0) + ni

            for ll, tmap in ent_typ_counts.items():
                if tmap:
                    out["entity_real_typ"][ll] = max(tmap.items(), key=lambda kv: (kv[1], kv[0]))[0]

            # Streaming prefix-sum over cutoffs (frees each delta slot immediately)
            peer_stats = out["peer_stats"]
            for tl, t_slots in peer_deltas.items():
                running: dict[str, int] = {}
                for ci in range(n_cuts):
                    delta = t_slots[ci]
                    t_slots[ci] = {}
                    for ll, add_n in delta.items():
                        running[ll] = running.get(ll, 0) + add_n
                    cnt = len(running)
                    if cnt >= RARE_PEER_MIN_COUNT:
                        med, mad = _median_mad([float(v) for v in running.values()])
                    else:
                        med, mad = 0.0, 0.0
                    peer_stats[(tl, sorted_cuts[ci])] = (cnt, med, mad)

        if "co_bin" in tables and active_lows:
            co_first = out["co_first_bin"]
            co_pair_bins = out["co_pair_bins"]
            for a_v, b_ent, bin_v, n_v in con.execute(
                "SELECT a, b, bin, n FROM co_bin WHERE bin < ?", (max_cut,)
            ):
                if bin_v is None or not a_v or not b_ent:
                    continue
                al = str(a_v).strip().lower()
                bl = str(b_ent).strip().lower()
                if al == bl:
                    continue
                bi = int(bin_v)
                ni = int(n_v or 0)
                if al in active_lows:
                    m = co_first[al]
                    prev = m.get(bl)
                    if prev is None or bi < prev:
                        m[bl] = bi
                if bl in active_lows:
                    m = co_first[bl]
                    prev = m.get(al)
                    if prev is None or bi < prev:
                        m[al] = bi
                if act_pairs and ni > 0:
                    pk = (al, bl) if al < bl else (bl, al)
                    if pk in act_pairs:
                        co_pair_bins[pk][bi] += ni

        if "dir_bin" in tables:
            dir_src_first = out["dir_src_first"]
            dir_dst_first = out["dir_dst_first"]
            dir_src_counts = out["dir_src_counts"]
            dir_dst_counts = out["dir_dst_counts"]
            dir_pair_bins = out["dir_pair_bins"]
            for run_v, s_v, d_v, b_v, n_v in con.execute(
                "SELECT run, src, dst, b, n FROM dir_bin WHERE b < ?", (max_cut,)
            ):
                if b_v is None or not s_v or not d_v:
                    continue
                ni = int(n_v or 0)
                if ni <= 0:
                    continue
                if run_v:
                    runs_with_dir.add(str(run_v))
                sl = str(s_v).strip().lower()
                dl = str(d_v).strip().lower()
                if sl == dl:
                    continue
                bi = int(b_v)
                if active_lows:
                    if sl in active_lows:
                        m = dir_src_first[sl]
                        prev = m.get(dl)
                        if prev is None or bi < prev:
                            m[dl] = bi
                        dir_src_counts[sl][bi] += ni
                    if dl in active_lows:
                        m = dir_dst_first[dl]
                        prev = m.get(sl)
                        if prev is None or bi < prev:
                            m[sl] = bi
                        dir_dst_counts[dl][bi] += ni
                    if act_pairs:
                        pk = (sl, dl) if sl < dl else (dl, sl)
                        if pk in act_pairs:
                            dir_pair_bins[pk][bi] += ni

        if "kind_bin" in tables:
            for (r_v,) in con.execute("SELECT DISTINCT run FROM kind_bin WHERE b < ?", (max_cut,)):
                if r_v:
                    r_s = str(r_v)
                    runs_with_kind_bin.add(r_s)
                    all_prior_runs.add(r_s)

        # (entity, run) -> its kind rows in bin order: sorted lists from the older table, and (pair, low) id ranges of
        # seq_bin read through its primary key, so no entity's whole history is ever held (#16)
        by_ent_run: dict[tuple[str, str], dict[int, set[str]]] = defaultdict(lambda: defaultdict(set))
        seq_parts: dict[tuple[str, str], list[tuple[int, int]]] = {}
        if "ent_kind_bin" in tables:
            # Per-entity, same-source ordered kind transitions strictly for b < max_cut!
            # Only buffer rows for entities in `active_lows` (flat memory on dense tables!).
            for run_v, low_v, sig_v, b_v, n_v in con.execute(
                "SELECT run, low, sig, b, n FROM ent_kind_bin WHERE b < ?", (max_cut,)
            ):
                if b_v is None or not low_v or not sig_v or int(n_v or 0) <= 0:
                    continue
                r_s = str(run_v or "")
                if r_s:
                    runs_with_ent_kind.add(r_s)
                ll = str(low_v).strip().lower()
                if ll in active_lows:
                    by_ent_run[(ll, r_s)][int(b_v)].add(str(sig_v))
        if "seq_bin" in tables:
            # the same rows written since Stage E (d), the pull, entity and kind as ids: only the entities asked
            # about are named, the kinds looked up once each
            con.execute("BEGIN")            # one snapshot: names and bins as one commit left them
            pair_run = {i: str(r or "") for i, r in con.execute("SELECT id, run FROM seq_pair") if r}
            low_ask = {}
            for i, lv in con.execute("SELECT id, low FROM seq_low"):
                ll = str(lv or "").strip().lower()
                if lv and ll in active_lows:
                    low_ask[i] = ll
            sig_of = {i: str(s) for i, s in con.execute("SELECT id, sig FROM seq_sig") if s}
            # Group in primary-key order. Only present ranges get a cursor; qualifying inactive entities
            # still establish run-level coverage. Do not probe a Cartesian product of pulls and entities.
            for p_v, lo_v in con.execute(
                "SELECT pair, low FROM seq_bin WHERE b < ? AND n > 0 "
                "AND low IN (SELECT id FROM seq_low WHERE low != '') "
                "AND sig IN (SELECT id FROM seq_sig WHERE sig != '') GROUP BY pair, low", (max_cut,)
            ):
                r_s = pair_run.get(p_v)
                if r_s:
                    runs_with_ent_kind.add(r_s)
                    ll = low_ask.get(lo_v)
                    if ll is not None:
                        seq_parts.setdefault((ll, r_s), []).append((p_v, lo_v))

            def _seq_rows(p_v, lo_v):
                for b_v, s_v, n_v in con.execute("SELECT b, sig, n FROM seq_bin WHERE pair = ? AND low = ? AND b < ? "
                                                 "ORDER BY b", (p_v, lo_v, max_cut)):
                    if s_v in sig_of and int(n_v or 0) > 0:
                        yield int(b_v), sig_of[s_v]

        ek_first = out["ent_kind_first_trans"]
        ek_last = out["ent_kind_last_sigs"]
        ek_cnt = out["ent_kind_trans_cnt"]
        ek_runs = out["ent_kind_runs_by_ent"]
        for key in list(by_ent_run) + [k for k in seq_parts if k not in by_ent_run]:
            ll, r_s = key
            streams = [((b, s) for b, sigs in sorted(by_ent_run.pop(key, {}).items()) for s in sigs)]
            streams += [_seq_rows(p_v, lo_v) for p_v, lo_v in seq_parts.get(key, ())]
            prev_sigs: set[str] | None = None
            n_trans = 0
            ci = 0
            seen = False
            for b1, grp in itertools.groupby(heapq.merge(*streams, key=lambda r: r[0]), key=lambda r: r[0]):
                sigs1 = {s for _, s in grp}
                seen = True
                while ci < n_cuts and sorted_cuts[ci] <= b1:      # each cut sees the bins before it
                    c = sorted_cuts[ci]
                    if prev_sigs is not None:
                        ek_last[(ll, r_s, c)] = set(prev_sigs)
                    ek_cnt[(ll, r_s, c)] = n_trans
                    ci += 1
                if prev_sigs is not None:
                    n_trans += 1
                    for sa in prev_sigs:
                        for sb in sigs1:
                            ek_first.setdefault((ll, r_s, sa, sb), b1)    # bins ascend: the first is the earliest
                prev_sigs = sigs1
            if not seen:
                continue
            ek_runs[ll].add(r_s)
            for c in sorted_cuts[ci:]:
                ek_last[(ll, r_s, c)] = set(prev_sigs)
                ek_cnt[(ll, r_s, c)] = n_trans
        if "seq_bin" in tables:
            con.execute("COMMIT")

        run_labels = {r_s: _run_friendly(r_s, anom_map) for r_s in (all_prior_runs | runs_with_dir | runs_with_ent_kind)}
        out["run_source_labels"] = run_labels
        dir_stats_runs: set[str] = set()
        if "dir_stats" in tables:
            for r_v, tg_v, m_v, nr_v, pe_v, se_v, sk_v in con.execute(
                "SELECT run, tag, measured, no_role, parse_errors, stopped_early, skipped_after_stop FROM dir_stats"
            ):
                r_s = str(r_v or "")
                if not r_s or (all_prior_runs and r_s not in all_prior_runs and r_s not in runs_with_dir):
                    continue
                dir_stats_runs.add(r_s)
                lbl_s = run_labels.get(r_s) or _run_friendly(r_s, anom_map)
                out["dir_stats_rows"].append({
                    "run": r_s,
                    "tag": str(tg_v or ""),
                    "label": lbl_s,
                    "measured": int(m_v or 0),
                    "no_role": int(nr_v or 0),
                    "parse_errors": int(pe_v or 0),
                    "stopped_early": int(se_v or 0),
                    "skipped_after_stop": int(sk_v or 0),
                })
        # Legacy runs without dir_stats that have prior events and zero dir_bin rows
        unm_role = sorted({
            run_labels[r_s] for r_s in all_prior_runs
            if r_s not in runs_with_dir and r_s not in dir_stats_runs
        })
        # Report sequence unmeasured when a prior run has global kind_bin (or events) without per-entity ent_kind_bin
        unm_seq = sorted({
            run_labels[r_s] for r_s in (runs_with_kind_bin | all_prior_runs)
            if r_s not in runs_with_ent_kind
        })
        out["unmeasured_role_sources"] = unm_role
        out["unmeasured_seq_sources"] = unm_seq
    except sqlite3.Error as exc:
        out["errors"].append(f"behaviour baseline could not be fully read ({type(exc).__name__})")
    finally:
        if con is not None:
            con.close()
    return out
