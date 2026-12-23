"""The zero-lookahead read of the stored bin tables and the statistics on its counts."""
from __future__ import annotations

import bisect
import json
import sqlite3
import statistics
from collections import defaultdict
from pathlib import Path

from voyager.analyzers.incident.behaviour import sequences
from voyager.analyzers.incident.behaviour.thresholds import (
    PERIODIC_JITTER_FRACTION,
    PERIODIC_MIN_OCCURRENCES,
    RARE_PEER_MIN_COUNT,
)

class _Spread:
    """The median and the median absolute deviation of a set of counts that grow one at a time, kept sorted: asked at
    every minute of a period, they cost what changed since the last one, not a sort of every entity."""

    def __init__(self):
        self.of: dict[str, int] = {}
        self._sorted: list[int] = []

    def add(self, name: str, n: int):
        old = self.of.get(name)
        if old is not None:
            del self._sorted[bisect.bisect_left(self._sorted, old)]
        self.of[name] = new = (old or 0) + n
        bisect.insort(self._sorted, new)

    def median_mad(self) -> tuple[float, float]:
        s, n = self._sorted, len(self._sorted)
        med = float(statistics.median((s[(n - 1) // 2], s[n // 2])))
        return med, float(statistics.median((self._deviation(med, (n - 1) // 2), self._deviation(med, n // 2))))

    def _deviation(self, med: float, k: int) -> float:
        """The k-th smallest distance from `med`: of the k + 1 nearest counts, which are side by side, the farthest."""
        s = self._sorted
        lo, hi = 0, len(s) - k - 1                   # the start of those k + 1 counts
        while lo < hi:
            mid = (lo + hi) // 2
            if med - s[mid] > s[mid + k + 1] - med:
                lo = mid + 1
            else:
                hi = mid
        return max(abs(s[lo] - med), abs(s[lo + k] - med))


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
    *,
    queries: list[tuple] | None = None,
) -> dict:
    """Read only stored history before max_cut. For reports, stream the requested sequences and
    return sequence_flags by query index; without queries, expose full diagnostic ent_kind_* maps.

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
        "sequence_flags": {},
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
                running = _Spread()
                for ci in range(n_cuts):
                    delta = t_slots[ci]
                    t_slots[ci] = {}
                    for ll, add_n in delta.items():
                        running.add(ll, add_n)
                    cnt = len(running.of)
                    if cnt >= RARE_PEER_MIN_COUNT:
                        med, mad = running.median_mad()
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

        run_labels = {}

        def label(run):
            if run not in run_labels:
                run_labels[run] = _run_friendly(run, anom_map)
            return run_labels[run]

        sequences.scan(con, tables, active_lows, sorted_cuts, queries, label, runs_with_ent_kind, out)
        for run in all_prior_runs | runs_with_dir | runs_with_ent_kind:
            label(run)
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
