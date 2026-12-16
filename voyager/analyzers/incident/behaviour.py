"""Causal Behavioural Profiling, Independent Origins & Competing Explanations (Stage D).

Builds on Stage C (`temporal.py` stable content-addressed `obs_id`s and proof lineage) to:
  1. Compute strictly zero-lookahead behavioural baselines (`ev_behaviour`) from `mapper.db`
     60-second bin tables (`ent_bin`, `co_bin`, `kind_bin`) using `WHERE b < target_bin` ONLY
     so future events and future bins NEVER affect earlier behavioural rows.
  2. Deduplicate evidence into independent origins (`ev_origin`) referencing Stage C's stable
     `obs_id`s:
       - Forwarded duplicates `(host, second, event_sig)` collapse ONLY across DIFFERENT
         `(index, sourcetype)` pairs. Two real events in the same second on the SAME
         `(index, sourcetype)` stay two distinct origins.
       - Derived detections of a single raw event (same `proof_ref` on the same source)
         collapse to ONE origin.
       - Corroboration counts distinct independent sources (`index+sourcetype` or reporting
         `host`), NOT distinct telemetry planes (e.g., a domain controller and a VPN are both
         in the `auth` plane and still count as 2 independent sources; plane is context only).
  3. Evaluate competing explanations (`ev_explanation`: compromise, benign/operational,
     independent/alternative) using explicit, transparent rules (ZERO hidden scores), including
     weighing observed legitimate account unlock/enable/reactivation events before treating
     post-lockout logons as compromise evidence.

Explicit Outranking Order (strictly explainable, zero hidden scores):
  An explanation is `eliminated` if it has one or more fatal contradictions.
  Among non-eliminated explanations, candidate A **strictly outranks** candidate B iff A's
  ordered tuple is strictly better than B's on:
    1. Fatal contradictions (fewer is better: 0 beats >= 1)
    2. Missing prerequisites (fewer is better: 0 beats >= 1)
    3. Verified observed effects (more is better)
    4. Independent origins from distinct sources (more is better)
  If the top two non-eliminated explanations tie on this ordered comparison (or neither has
  decisive separating evidence), the verdict is `unknown`:
    "Unknown — the logs do not separate <A> from <B>".

Explicit Confidence Rule Table (zero hidden scores, one deciding-reason line):
  - `strong`:       0 fatal contradictions, 0 missing prerequisites, >= 1 observed effect,
                    >= 2 independent origins from distinct sources, and coverage is not
                    incomplete on critical evidence.
  - `moderate`:     0 fatal contradictions, 0 missing prerequisites, and either (>= 1 observed
                    effect on 1 source) OR (>= 2 independent origins from distinct sources).
  - `limited`:      0 fatal contradictions, but missing prerequisites exist, OR only
                    single-source non-effect/context evidence exists, OR incomplete coverage
                    limits verification.
  - `insufficient`: tied rivals (`unknown` verdict), all candidates eliminated, or zero
                    separating evidence.

Threshold Visibility:
  All behavioural thresholds are named constants below and listed in Scope and limits in plain
  words. None of them ever cuts evidence out of causal inference; they only decide which
  descriptive label applies.
"""
from __future__ import annotations

import bisect
import hashlib
import heapq
import itertools
import json
import re
import sqlite3
import statistics
from collections import defaultdict
from pathlib import Path

# ---------------------------------------------------------------- named behavioural thresholds (labels only)
BASELINE_MIN_PRIOR_BINS = 4             # minimum prior active time bins before a baseline is established
BASELINE_MIN_PRIOR_SPAN_S = 3600        # minimum prior activity span (1 hour) before comparing against baseline
RARE_PEER_MIN_COUNT = 3                 # minimum peer entities in the same type cohort for peer comparison
RARE_MAD_MULTIPLIER = 3.0               # median + 3*MAD volume threshold for describing unusually high activity
COMMUNITY_MIN_SHARED_NEIGHBOURS = 2     # minimum shared neighbours before grouping entities into one community
PERIODIC_JITTER_FRACTION = 0.20         # +/-20% interval tolerance around median gap for repeating schedules
PERIODIC_MIN_OCCURRENCES = 3            # minimum prior occurrences before describing activity as periodic
HUB_MIN_PRIOR_NEIGHBOURS = 8            # minimum prior distinct neighbours for describing a hub/shared host
ROLE_CHANGE_MIN_PRIOR_EVENTS = 2        # minimum prior directed events before flagging a role change
SEQUENCE_MIN_PRIOR_TRANSITIONS = 2      # minimum prior ordered transitions before flagging a novel transition
RATE_MIN_PRIOR_WINDOWS = 3              # minimum same-length prior windows before flagging a sudden rate change
RATE_MAD_MULTIPLIER = 3.0               # median + 3*MAD rate jump threshold across same-length prior windows

CALIBRATION_NOTE = (
    "No independently labelled cases are available, so confidence levels are not calibrated (gap); "
    "they reflect structured rule checks (observed effects, independent sources, contradictions, "
    "prerequisites, and coverage) rather than a numerical likelihood."
)

STAGE_D_TABLES = ("ev_behaviour", "ev_origin", "ev_explanation")

STAGE_D_SCHEMA = """
CREATE TABLE IF NOT EXISTS ev_behaviour (
    beh_id TEXT PRIMARY KEY,
    entity_typ TEXT NOT NULL,
    entity_val TEXT NOT NULL,
    target_typ TEXT NOT NULL DEFAULT '',
    target_val TEXT NOT NULL DEFAULT '',
    t REAL NOT NULL,
    regime TEXT NOT NULL,
    prior_bins INTEGER NOT NULL DEFAULT 0,
    prior_span_s REAL NOT NULL DEFAULT 0.0,
    peer_count INTEGER NOT NULL DEFAULT 0,
    is_novel INTEGER NOT NULL DEFAULT 0,
    is_rare INTEGER NOT NULL DEFAULT 0,
    is_periodic INTEGER NOT NULL DEFAULT 0,
    cross_community INTEGER NOT NULL DEFAULT 0,
    plain_summary TEXT NOT NULL DEFAULT '',
    meta_json TEXT
);
CREATE TABLE IF NOT EXISTS ev_origin (
    origin_id TEXT PRIMARY KEY,
    obs_id TEXT NOT NULL,
    source_key TEXT NOT NULL,
    host TEXT NOT NULL DEFAULT '',
    index_name TEXT NOT NULL DEFAULT '',
    sourcetype TEXT NOT NULL DEFAULT '',
    t REAL,
    event_sig TEXT NOT NULL DEFAULT '',
    plane TEXT NOT NULL DEFAULT '',
    proof_ref TEXT NOT NULL DEFAULT '',
    collapsed_count INTEGER NOT NULL DEFAULT 1,
    meta_json TEXT
);
CREATE TABLE IF NOT EXISTS ev_explanation (
    exp_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    verdict TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    confidence_reason TEXT NOT NULL,
    observed_effects INTEGER NOT NULL DEFAULT 0,
    independent_sources INTEGER NOT NULL DEFAULT 0,
    contradictions_json TEXT,
    missing_prereqs_json TEXT,
    supporting_eps_json TEXT,
    supporting_obs_json TEXT,
    plain_summary TEXT NOT NULL DEFAULT '',
    calibration_note TEXT NOT NULL DEFAULT '',
    meta_json TEXT
);
"""


def scope_criteria() -> list[tuple[str, str]]:
    """Plain-language behavioural threshold criteria and the single calibration note for Scope and limits."""
    from voyager.mapper_store import ROLE_PROBE_EARLY_STOP_MISSES
    span_hr = BASELINE_MIN_PRIOR_SPAN_S // 3600
    jitter_pct = int(round(PERIODIC_JITTER_FRACTION * 100))
    return [
        (
            "Criterion: Behavioural baseline",
            f"a baseline needs at least {'an hour' if span_hr == 1 else f'{span_hr} hours'} of earlier activity "
            f"across at least {BASELINE_MIN_PRIOR_BINS} prior time bins before an event; peer volume comparisons "
            f"need at least {RARE_PEER_MIN_COUNT} peer entities and flag activity above the median plus "
            f"{RARE_MAD_MULTIPLIER:g} median absolute deviations; working communities require at least "
            f"{COMMUNITY_MIN_SHARED_NEIGHBOURS} shared neighbours; repeating schedules need at least "
            f"{PERIODIC_MIN_OCCURRENCES} earlier occurrences within plus or minus {jitter_pct} percent of the "
            f"median interval; shared hosts with at least {HUB_MIN_PRIOR_NEIGHBOURS} prior neighbours are not "
            f"treated as routine shared infrastructure if they already showed an earlier compromise; role changes "
            f"require at least {ROLE_CHANGE_MIN_PRIOR_EVENTS} earlier directed observations; role probing stops "
            f"early per source tag after {ROLE_PROBE_EARLY_STOP_MISSES} consecutive unrecognised events and reports "
            f"early stops and read errors in coverage; novel sequences require at least "
            f"{SEQUENCE_MIN_PRIOR_TRANSITIONS} earlier ordered transitions; relationship rate changes compare "
            f"against at least {RATE_MIN_PRIOR_WINDOWS} earlier same-length windows and flag jumps above the median "
            f"plus {RATE_MAD_MULTIPLIER:g} median absolute deviations. "
            f"These criteria only choose descriptive labels and never remove evidence from inference.",
        ),
        (
            "Criterion: Explanation confidence",
            "explanations are ranked in fixed order by fewest fatal contradictions, fewest missing prerequisites, "
            "most observed effects, and most independent corroborating sources (distinct index and sourcetype or "
            "reporting host); forwarded copies across different index and sourcetype pairs collapse to one origin "
            "while separate events in the same second on the same source stay distinct; tied rivals are reported "
            "as unknown.",
        ),
        ("Calibration", CALIBRATION_NOTE),
    ]


def _stable_id(prefix: str, *parts) -> str:
    raw = "|".join(str(p if p is not None else "").strip().lower() for p in parts)
    return f"{prefix}:{hashlib.sha1(raw.encode('utf-8')).hexdigest()[:16]}"


def _split_source(source: str | None) -> tuple[str, str]:
    s = str(source or "").strip()
    if not s:
        return "", ""
    if " · " in s:
        idx, st = s.split(" · ", 1)
        idx_s, st_s = idx.strip(), st.strip()
        if idx_s.lower() == "logons" and st_s:
            return "", st_s
        return idx_s, st_s
    if " | " in s:
        idx, st = s.split(" | ", 1)
        return idx.strip(), st.strip()
    return "", s


def _infer_plane(source: str | None, kind: str | None) -> str:
    s = f"{source or ''} {kind or ''}".lower()
    if any(k in s for k in ("logon", "kerb", "auth", "vpn", "okta", "entra", "ldap", "revocation", "reactivation", "win · sec", "wineventlog:security")):
        return "auth"
    if any(k in s for k in ("http", "web", "access", "nginx", "apache", "iis", "proxy")):
        return "http"
    if any(k in s for k in ("sysmon", "audit", "exec", "powershell", "process", "os ·", "win · sys")):
        return "host"
    if any(k in s for k in ("suricata", "ids", "fw", "firewall", "net", "dns")):
        return "network"
    return "app"


def _human_interval(sec: float) -> str:
    s = max(1, int(round(sec)))
    if s < 90:
        return "every minute"
    if s < 2700:
        mins = max(1, int(round(s / 60.0)))
        return f"every {mins} minutes"
    if s < 5400:
        return "every hour"
    if s < 79200:
        hrs = max(1, int(round(s / 3600.0)))
        return f"every {hrs} hours"
    days = max(1, int(round(s / 86400.0)))
    return "every day" if days == 1 else f"every {days} days"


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


def _plain_behaviour_sentence(
    *,
    entity_typ: str,
    target_typ: str,
    regime: str,
    has_baseline: bool,
    is_novel: bool,
    is_novel_pair: bool,
    is_rare: bool,
    is_periodic: bool,
    periodic_gap_s: float,
    cross_community: bool,
    role_change: bool = False,
    novel_transition: bool = False,
    rate_change: bool = False,
) -> str:
    """Render purely plain-English behavioural context (ZERO enum names, %, or scores)."""
    clauses: list[str] = []
    if role_change:
        clauses.append("acted in a new role compared with earlier activity")
    if novel_transition:
        clauses.append("follows an event sequence not seen before")
    if rate_change:
        clauses.append("sudden change in activity rate compared with earlier windows of the same length")
    if is_novel_pair:
        if entity_typ == "account" and target_typ == "host":
            clauses.append("first time this account reached this host")
        elif target_typ == "host":
            clauses.append("seen on this host for the first time")
        else:
            clauses.append("first time these entities interacted")
    if is_novel and has_baseline:
        clauses.append("no earlier activity in the prior baseline")
    elif not has_baseline and not (role_change or novel_transition or rate_change):
        clauses.append("too little earlier activity to compare against a baseline")
    if is_periodic and periodic_gap_s > 0:
        clauses.append(f"runs about {_human_interval(periodic_gap_s)}, as before")
    if is_rare:
        clauses.append("unusually high activity compared with earlier hours and peers")
    if cross_community:
        clauses.append("connects hosts that had not communicated before")
    if regime == "compromised_hub":
        clauses.append("shared host that already showed an earlier compromise")
    elif regime == "shared_infra":
        clauses.append("shared host with no earlier compromise")
    if not clauses:
        clauses.append("consistent with earlier activity")
    return "; ".join(clauses)


def _build_origins(
    observations: list[dict],
    obs_entity_meta: dict[str, dict] | None = None,
) -> tuple[list[dict], dict[str, str]]:
    """Deduplicate observations into independent `ev_origin` rows referencing Stage C's stable `obs_id`s.

    Rules (Adjustment #3 + 18.93 origin dedup):
      - Derived detections of one raw event (same source_key + non-empty proof_ref) collapse to ONE origin.
      - Forwarded copies `(host, int(t), event_sig)` collapse ONLY across DIFFERENT `(index, sourcetype)` pairs.
      - Two real events in the same second on the SAME `(index, sourcetype)` stay TWO distinct origins.
    """
    origins: list[dict] = []
    obs_to_origin: dict[str, str] = {}
    by_proof: dict[tuple[str, str], dict] = {}
    by_fwd: dict[tuple[str, int, str], list[dict]] = defaultdict(list)
    meta_map = obs_entity_meta or {}

    for o in observations:
        oid = str(o.get("obs_id") or "").strip()
        if not oid or oid.startswith("ANCHOR:") or str(o.get("kind") or "").lower() == "anchor":
            continue
        src_raw = str(o.get("source") or "").strip()
        idx_n, st_n = _split_source(src_raw)
        rep_host = str(o.get("host") or "").strip()
        host_raw = str(
            rep_host
            or (o.get("target_val") if str(o.get("target_typ") or "").lower() in ("host", "domain", "site") else "")
            or (o.get("subject_val") if str(o.get("subject_typ") or "").lower() in ("host", "domain", "site") else "")
            or ""
        ).strip()
        host_l = host_raw.lower()
        rep_host_l = rep_host.lower()
        src_pair = (idx_n.lower(), st_n.lower())
        source_key = (
            f"{idx_n.lower()}|{st_n.lower()}"
            if (idx_n or st_n)
            else (f"host:{rep_host_l}" if rep_host_l else "unknown")
        )
        t_v = float(o["t0"]) if o.get("t0") is not None else None
        t_sec = int(t_v) if t_v is not None else None
        ev_sig = str(o.get("event_sig") or "").strip()
        prefs = o.get("proof_refs") or ()
        proof_ref = str(prefs[0]).strip() if prefs else ""
        if not proof_ref:
            occs = o.get("occurrences") or ()
            if occs and isinstance(occs[0], (list, tuple)) and len(occs[0]) >= 4 and occs[0][3]:
                proof_ref = str(occs[0][3]).strip()
        if not proof_ref:
            ep_m = (meta_map.get(oid) or {}).get("episodes") or ()
            if len(ep_m) == 1 and ep_m[0]:
                proof_ref = f"ep:{ep_m[0]}"
        plane = _infer_plane(src_raw, o.get("kind"))

        # 1. Derived detections of the SAME raw event on the same source -> ONE origin
        if proof_ref and (source_key, proof_ref) in by_proof:
            existing = by_proof[(source_key, proof_ref)]
            existing["collapsed_count"] += 1
            existing["_members"].append(oid)
            obs_to_origin[oid] = existing["origin_id"]
            continue

        # 2. Forwarded duplicates across DIFFERENT (index, sourcetype) pairs ONLY!
        collapsed_fwd = None
        if host_l and t_sec is not None and ev_sig:
            for cand in by_fwd.get((host_l, t_sec, ev_sig.lower()), ()):
                if cand["_src_pair"] != src_pair:
                    collapsed_fwd = cand
                    break
        if collapsed_fwd is not None:
            collapsed_fwd["collapsed_count"] += 1
            collapsed_fwd["_members"].append(oid)
            if src_raw and src_raw not in collapsed_fwd["_alt_sources"]:
                collapsed_fwd["_alt_sources"].append(src_raw)
            obs_to_origin[oid] = collapsed_fwd["origin_id"]
            continue

        # Distinct origin!
        orig_id = _stable_id("ORG", oid, source_key, host_l, t_sec if t_sec is not None else "", ev_sig, proof_ref)
        rec = {
            "origin_id": orig_id,
            "obs_id": oid,
            "source_key": source_key,
            "host": host_raw,
            "index_name": idx_n,
            "sourcetype": st_n,
            "t": t_v,
            "event_sig": ev_sig,
            "plane": plane,
            "proof_ref": proof_ref,
            "collapsed_count": 1,
            "_reporting_host": rep_host,
            "_src_pair": src_pair,
            "_members": [oid],
            "_alt_sources": [src_raw] if src_raw else [],
        }
        origins.append(rec)
        obs_to_origin[oid] = orig_id
        if proof_ref:
            by_proof[(source_key, proof_ref)] = rec
        if host_l and t_sec is not None and ev_sig:
            by_fwd[(host_l, t_sec, ev_sig.lower())].append(rec)

    out_rows = []
    for rec in origins:
        meta = {
            "member_obs_ids": rec["_members"],
            "sources": rec["_alt_sources"],
        }
        out_rows.append({
            "origin_id": rec["origin_id"],
            "obs_id": rec["obs_id"],
            "source_key": rec["source_key"],
            "host": rec["host"],
            "index_name": rec["index_name"],
            "sourcetype": rec["sourcetype"],
            "t": rec["t"],
            "event_sig": rec["event_sig"],
            "plane": rec["plane"],
            "proof_ref": rec["proof_ref"],
            "collapsed_count": rec["collapsed_count"],
            "_reporting_host": rec["_reporting_host"],
            "meta_json": json.dumps(meta, sort_keys=True),
        })
    return out_rows, obs_to_origin


def _independent_source_id(origin: dict | None = None, *, source: str = "", reporting_host: str = "") -> str:
    """Canonical independent-source key: distinct (index, sourcetype) ONLY.
    Falls back to reporting host ONLY when both index and sourcetype are unknown.
    NEVER includes target host (two target hosts logged by one sourcetype = 1 independent source).
    Telemetry plane is context only and NEVER required to differ for corroboration."""
    if origin is not None:
        idx = str(origin.get("index_name") or "").strip().lower()
        st = str(origin.get("sourcetype") or "").strip().lower()
        rep_h = str(origin.get("_reporting_host") or "").strip().lower()
        if not rep_h and not (idx or st):
            rep_h = str(origin.get("host") or "").strip().lower()
        fallback = str(origin.get("origin_id") or "")
    else:
        idx_s, st_s = _split_source(source)
        idx, st = idx_s.lower(), st_s.lower()
        rep_h = str(reporting_host or "").strip().lower()
        fallback = ""
    if idx or st:
        return f"src:{idx}|{st}"
    return f"host:{rep_h}" if rep_h else fallback


def _ep_sort_key(ep_id: str) -> tuple[int, str]:
    s = str(ep_id or "").strip()
    if len(s) >= 2 and s[0] in ("E", "e") and s[1:].isdigit():
        return (int(s[1:]), s)
    return (10**9, s)


def _coverage_summary(res: dict | None) -> tuple[str, str, bool]:
    """Return `(word, reason, is_incomplete)` for the compact status line."""
    from voyager.analyzers.incident import coverage as _cov
    cov_map = (res or {}).get("coverage") or {}
    lims = _cov.limitation_reasons(cov_map)
    unpulled_n = 0
    unpulled_err = False
    if isinstance(res, dict) and res.get("pulled") is not None:
        from voyager.analyzers import incident as inc
        try:
            unpulled = sorted(inc._unpulled(res, {"steps": [], "context": []}))
            unpulled_n = len(unpulled)
        except Exception as exc:                             # noqa: BLE001 - surface explicit error, never silent zero
            unpulled_err = True
            lims.append(f"unpulled source check failed ({type(exc).__name__})")
    if unpulled_n and not any("not pulled" in x for x in lims):
        lims.append(f"{unpulled_n} profiled source(s) not pulled")
    has_failed = unpulled_err or any(
        isinstance(c, dict) and str(c.get("status") or "") == "failed"
        for c in cov_map.values()
    )
    has_incomplete = has_failed or bool(lims) or any(
        isinstance(c, dict) and str(c.get("status") or "") in _cov.INCOMPLETE_STATES
        for c in cov_map.values()
    )
    if has_failed:
        return "incomplete", "; ".join(lims) or "stored evidence could not be fully read", True
    if has_incomplete:
        return "partial", "; ".join(lims) or "some sources unobserved or skipped", True
    return "complete", "pulled sources checked", False


def _confidence_for(
    *,
    fatal_contradictions: int,
    missing_prereqs: int,
    observed_effects: int,
    independent_sources: int,
    cov_incomplete: bool,
    cov_reason: str,
    is_unknown_tie: bool = False,
    tie_reason: str = "",
) -> tuple[str, str]:
    """Explicit Confidence Rule Table implementation (zero hidden scores)."""
    if is_unknown_tie:
        return "insufficient", tie_reason or "the logs do not separate the competing explanations"
    if fatal_contradictions > 0:
        return "insufficient", f"contradicted by {fatal_contradictions} observed fact(s)"
    if missing_prereqs == 0 and observed_effects >= 1 and independent_sources >= 2 and not cov_incomplete:
        return (
            "strong",
            f"observed effect across {independent_sources} independent sources, no contradiction",
        )
    if missing_prereqs == 0 and (observed_effects >= 1 or independent_sources >= 2):
        if observed_effects >= 1 and independent_sources >= 2 and cov_incomplete:
            return (
                "strong",
                f"observed effect across {independent_sources} independent sources, no contradiction",
            )
        if observed_effects >= 1:
            src_w = f"{independent_sources} independent source" if independent_sources == 1 else f"{independent_sources} independent sources"
            return "moderate", f"observed effect on {src_w}, no contradiction"
        return "moderate", f"corroborated across {independent_sources} independent sources, no contradiction"
    if observed_effects == 0 and independent_sources == 0:
        return "insufficient", "no separating evidence observed"
    if missing_prereqs > 0:
        return "limited", f"missing {missing_prereqs} prerequisite(s) for confirmation"
    if cov_incomplete:
        return "limited", f"coverage incomplete ({cov_reason})"
    return "limited", "single-source context without an observed effect"


def _rank_key(exp: dict) -> tuple[int, int, int, int]:
    """Lower tuple wins! Fixed outranking order (Adjustment #2):
    1. fewest fatal contradictions
    2. fewest missing prerequisites
    3. most observed effects (negated)
    4. most independent sources (negated)
    """
    return (
        len(exp["contradictions"]),
        len(exp["missing_prereqs"]),
        -int(exp["observed_effects"]),
        -int(exp["independent_sources"]),
    )


def build_behaviour_and_hypotheses(
    ed: str | Path | None,
    res: dict | None,
    model: dict | None,
    ev_model: dict | None,
    context: dict | None = None,
) -> dict:
    """Run the full Stage D pipeline (strictly read-only over `mapper.db`):
      1. Causal zero-lookahead behavioural profiling (`ev_behaviour`).
      2. Origin deduplication & source corroboration (`ev_origin`).
      3. Competing explanations with legitimate-reactivation weighing & non-account parity (`ev_explanation`).
      4. Compact report/workspace summary (`lead_line`, `status_line`, `contradictions`, `missing_prereqs`,
         `alternatives`, `episode_context`).
    """
    from voyager.analyzers.incident import temporal

    ctx = context or {}
    observations = list((ev_model or {}).get("observations") or ())
    inference = (ev_model or {}).get("inference") or {}
    hypotheses = inference.get("hypotheses") or {}
    post_reset_uses = list(inference.get("post_reset_uses") or ())
    steps = list((model or {}).get("steps") or ())
    creds = list((model or {}).get("creds") or ())
    episodes_list = list(ctx.get("episodes") or ())
    compromised_hosts = {
        str(k).strip().lower(): float(v)
        for k, v in (ctx.get("compromised_hosts") or {}).items()
        if k and v is not None
    }
    # Also incorporate earliest compromise observation timestamps from ev_model
    for o in observations:
        ok_l = str(o.get("kind") or "").lower()
        if ok_l in temporal._COMPROMISE_KINDS and str(o.get("outcome") or "").lower() in (temporal.OUTCOME_EFFECT, "success") and o.get("t0") is not None:
            ot = float(o["t0"])
            for tk, vk in (("target_typ", "target_val"), ("subject_typ", "subject_val")):
                if str(o.get(tk) or "").lower() in ("host", "domain", "site") and o.get(vk):
                    hl = str(o[vk]).strip().lower()
                    if hl not in compromised_hosts or ot < compromised_hosts[hl]:
                        compromised_hosts[hl] = ot

    # 1. Build independent origins (`ev_origin`) referencing Stage C's stable `obs_id`s
    obs_entity_meta = ctx.get("obs_entity_meta") or {}
    origins, obs_to_origin = _build_origins(observations, obs_entity_meta=obs_entity_meta)
    origin_by_id = {r["origin_id"]: r for r in origins}

    # 2. Collect strictly bounded query targets for causal behavioural profiling (`ev_behaviour`)
    beh_queries: list[tuple[str, str, str, str, float, float, str, tuple[str, ...], str]] = []
    seen_bq: set[tuple[str, str, str, str, int]] = set()
    active_lows: set[str] = set()
    active_pairs: set[tuple[str, str]] = set()
    cutoffs: list[int] = []

    def _add_bq(
        e_typ: str,
        e_val: str,
        t_typ: str,
        t_val: str,
        t_v,
        ep_ref: str = "",
        *,
        dur_s: float = 60.0,
        kind_sigs: tuple[str, ...] = (),
        src_scope: str = "",
    ):
        ev = str(e_val or "").strip()
        tv = str(t_val or "").strip()
        if not ev or t_v is None:
            return
        ft = float(t_v)
        b_cut = int(ft // 60) * 60
        k = (e_typ.lower(), ev.lower(), t_typ.lower(), tv.lower(), b_cut)
        if k in seen_bq:
            return
        seen_bq.add(k)
        beh_queries.append((
            e_typ.lower(), ev, t_typ.lower(), tv, ft, max(60.0, float(dur_s or 60.0)),
            ep_ref, kind_sigs, str(src_scope or "").strip(),
        ))
        el_k = ev.lower()
        active_lows.add(el_k)
        if tv:
            tl_k = tv.lower()
            active_lows.add(tl_k)
            if el_k != tl_k:
                active_pairs.add((el_k, tl_k) if el_k < tl_k else (tl_k, el_k))
        cutoffs.append(b_cut)

    # Queries from episodes (keeps inline episode behavioural context exact and bounded)
    ep_group_by_id: dict[str, int | None] = {}
    for ep_o in episodes_list:
        ep_id = str(ep_o.get("id") or ep_o.get("n") or "")
        if ep_id:
            ep_group_by_id[ep_id] = ep_o.get("group")
        ep_t = ep_o.get("t")
        if ep_t is None:
            continue
        ep_t1 = ep_o.get("t1")
        ep_dur = max(60.0, float(ep_t1) - float(ep_t)) if ep_t1 is not None else 60.0
        k_sigs_raw = list(ep_o.get("kind_sigs") or ())
        if not k_sigs_raw and isinstance(ep_o.get("kinds"), list):
            for ki in ep_o["kinds"]:
                if isinstance(ki, dict) and ki.get("sig"):
                    k_sigs_raw.append(str(ki["sig"]))
        k_sigs = tuple(dict.fromkeys(str(x) for x in k_sigs_raw if x))
        ep_hosts = [str(h).strip() for h in (ep_o.get("hosts") or ()) if str(h or "").strip()]
        ep_keys = [str(k).strip() for k in (ep_o.get("key_entities") or ()) if str(k or "").strip()]
        ep_src = str(ep_o.get("source") or "").strip()
        # Ensure all hosts & IPs referenced by episodes are in active_lows for hub neighbour checks
        for h_x in ep_hosts:
            active_lows.add(h_x.lower())
        for ent_x in (ep_o.get("ents") or ()):
            if isinstance(ent_x, dict) and ent_x.get("value"):
                active_lows.add(str(ent_x["value"]).strip().lower())
        if ep_keys and ep_hosts:
            _add_bq("entity", ep_keys[0], "host", ep_hosts[0], ep_t, ep_id, dur_s=ep_dur, kind_sigs=k_sigs, src_scope=ep_src)
        elif ep_hosts:
            _add_bq("host", ep_hosts[0], "host", ep_hosts[0], ep_t, ep_id, dur_s=ep_dur, kind_sigs=k_sigs, src_scope=ep_src)
        elif ep_keys:
            _add_bq("entity", ep_keys[0], "", "", ep_t, ep_id, dur_s=ep_dur, kind_sigs=k_sigs, src_scope=ep_src)

    # Also ensure hosts & IPs on steps are in active_lows for hub neighbour checks before chain linking
    for st in steps:
        f_s = st.get("f") or {}
        st_t0 = f_s.get("t0")
        if st_t0 is not None:
            cutoffs.append(int(float(st_t0) // 60) * 60)
        for h_x in list(st.get("hosts") or ()) + list(f_s.get("hosts") or ()):
            if h_x:
                active_lows.add(str(h_x).strip().lower())
        for addr_x in (f_s.get("addresses") or ()):
            if addr_x:
                active_lows.add(str(addr_x).strip().lower())
        for ek in (st.get("ents") or ()):
            if isinstance(ek, (list, tuple)) and len(ek) == 2 and ek[1]:
                active_lows.add(str(ek[1]).strip().lower())

    # Queries from causal/key observations (bounded deduplicated set by (subject, target, minute_bin))
    seen_obs_pair: set[tuple[str, str]] = set()
    for o in observations:
        ok = str(o.get("kind") or "").lower()
        if ok in ("anchor", "context"):
            continue
        t_v = o.get("t0")
        if t_v is None:
            continue
        t1_v = o.get("t1")
        o_dur = max(60.0, float(t1_v) - float(t_v)) if t1_v is not None else 60.0
        st_v = str(o.get("subject_typ") or "").lower()
        sv = str(o.get("subject_val") or "").strip()
        tt_v = str(o.get("target_typ") or "").lower()
        tv = str(o.get("target_val") or "").strip()
        if o.get("host"):
            active_lows.add(str(o["host"]).strip().lower())
        if not sv:
            continue
        pk = (sv.lower(), tv.lower())
        if ok in ("compromise_logon", "exploit", "execution", "cred_exposed", "revocation", "reactivation") or pk not in seen_obs_pair:
            seen_obs_pair.add(pk)
            _add_bq(st_v or "entity", sv, tt_v, tv, t_v, "", dur_s=o_dur, src_scope=str(o.get("source") or ""))

    # Also ensure post-reset accounts/hosts are in active_lows and cutoffs so prior-only history is checked!
    for pru in post_reset_uses:
        for p_ent in (pru.get("account"), pru.get("principal")):
            if p_ent:
                active_lows.add(str(p_ent).strip().lower())
        for ph in (pru.get("target_hosts") or ()):
            if ph:
                active_lows.add(str(ph).strip().lower())
        if pru.get("reset_at") is not None:
            cutoffs.append(int(float(pru["reset_at"]) // 60) * 60)
        if pru.get("used_at") is not None:
            cutoffs.append(int(float(pru["used_at"]) // 60) * 60)

    bin_scan = _scan_bins_ro(ed, active_lows, cutoffs, active_pairs=active_pairs)
    act_ent_bins = bin_scan["active_ent_bins"]
    entity_real_typ = bin_scan.get("entity_real_typ") or {}
    peer_stats = bin_scan["peer_stats"]
    co_first = bin_scan["co_first_bin"]
    co_pair_bins = bin_scan["co_pair_bins"]
    dir_src_first = bin_scan["dir_src_first"]
    dir_dst_first = bin_scan["dir_dst_first"]
    dir_src_counts = bin_scan["dir_src_counts"]
    dir_dst_counts = bin_scan["dir_dst_counts"]
    dir_pair_bins = bin_scan["dir_pair_bins"]
    ek_first_trans = bin_scan["ent_kind_first_trans"]
    ek_last_sigs = bin_scan["ent_kind_last_sigs"]
    ek_trans_cnt = bin_scan["ent_kind_trans_cnt"]
    ek_runs_by_ent = bin_scan["ent_kind_runs_by_ent"]
    run_source_labels = bin_scan.get("run_source_labels") or {}
    unmeasured_role_sources = list(bin_scan.get("unmeasured_role_sources") or ())
    unmeasured_seq_sources = list(bin_scan.get("unmeasured_seq_sources") or ())

    beh_rows: list[dict] = []
    episode_context: dict[str, str] = {}
    periodic_supporting_count = 0
    periodic_entities: set[str] = set()
    # Structured per-query supporting facts so each chain carries ONLY its own facts (zero global pooling!)
    beh_fact_records: list[dict] = []

    for e_typ, e_val, t_typ, t_val, ft, dur_s, ep_ref, kind_sigs, src_scope in beh_queries:
        b_cut = int(ft // 60) * 60
        el = e_val.lower()
        tl = t_val.lower()

        # Gather strictly-prior bins (b < b_cut!) for primary entity (and target host if present)
        prior_map: dict[int, int] = {}
        for (kt, kl), bmap in act_ent_bins.items():
            if kl == el and (e_typ in ("entity", "") or kt == e_typ):
                for bi, ni in bmap.items():
                    if bi < b_cut:
                        prior_map[bi] = prior_map.get(bi, 0) + ni
        prior_bins_sorted = sorted(prior_map.keys())
        prior_bins_n = len(prior_bins_sorted)
        prior_span_s = float(b_cut - prior_bins_sorted[0]) if prior_bins_sorted else 0.0
        has_baseline = (prior_bins_n >= BASELINE_MIN_PRIOR_BINS and prior_span_s >= BASELINE_MIN_PRIOR_SPAN_S)
        is_novel = (prior_bins_n == 0)

        # Pair novelty & community strictly before b_cut!
        is_novel_pair = False
        cross_community = False
        if tl and tl != el:
            nb_e = {nb for nb, fb in co_first.get(el, {}).items() if fb < b_cut}
            nb_t = {nb for nb, fb in co_first.get(tl, {}).items() if fb < b_cut}
            if nb_e or nb_t:
                is_novel_pair = (tl not in nb_e)
                if is_novel_pair and len(nb_e) >= COMMUNITY_MIN_SHARED_NEIGHBOURS and len(nb_t) >= COMMUNITY_MIN_SHARED_NEIGHBOURS:
                    shared_nb = nb_e & nb_t
                    if len(shared_nb) < COMMUNITY_MIN_SHARED_NEIGHBOURS:
                        cross_community = True
            elif has_baseline:
                is_novel_pair = True

        # Periodic cadence strictly from prior bins before b_cut
        is_periodic, med_gap_s = _is_periodic_bins(prior_bins_sorted)
        if is_periodic:
            periodic_supporting_count += 1
            periodic_entities.add(el)
            tgt_part = f" on {t_val}" if (t_val and tl != el) else ""
            gap_part = f" (about {_human_interval(med_gap_s)})" if med_gap_s > 0 else ""
            beh_fact_records.append({
                "ep_ref": ep_ref,
                "e_low": el,
                "t_low": tl,
                "e_val": e_val,
                "kind": "periodic",
                "text": f"{e_val}{tgt_part} matches an established repeating schedule{gap_part}",
            })

        # Peer comparison strictly before b_cut using the entity's real type from ent_bin (Minor 2)
        real_typ = entity_real_typ.get(el, "") if e_typ in ("entity", "") else e_typ
        p_typ = real_typ if (real_typ and (real_typ, b_cut) in peer_stats) else ""
        p_cnt, p_med, p_mad = peer_stats.get((p_typ, b_cut), (0, 0.0, 0.0)) if p_typ else (0, 0.0, 0.0)
        prior_total = float(sum(prior_map.values()))
        is_rare = False
        if p_cnt >= RARE_PEER_MIN_COUNT and prior_total > (p_med + RARE_MAD_MULTIPLIER * max(p_mad, 1.0)):
            is_rare = True

        # 3a. Role change strictly from prior canonical directional bins (`dir_bin`, b < b_cut) — NEVER reporting host!
        role_change = False
        role_measured = False
        if tl and tl != el:
            prior_src_tgts = {d for d, fb in dir_src_first.get(el, {}).items() if fb < b_cut}
            prior_dst_srcs = {s for s, fb in dir_dst_first.get(el, {}).items() if fb < b_cut}
            prior_dst_ev_n = sum(n for b_x, n in dir_dst_counts.get(el, {}).items() if b_x < b_cut)
            if prior_src_tgts or prior_dst_srcs:
                role_measured = True
            # Destination-only -> initiator flip (canonical src/dst role fields only)
            if prior_dst_srcs and not prior_src_tgts and prior_dst_ev_n >= ROLE_CHANGE_MIN_PRIOR_EVENTS:
                role_change = True

        # 3b. Per-entity, same-source ordered sequence strictly from `ent_kind_bin` (< b_cut) — NEVER global `kind_bin`!
        novel_transition = False
        seq_measured = False
        if kind_sigs:
            cand_runs = ek_runs_by_ent.get(el) or set()
            if src_scope:
                s_idx, s_st = _split_source(src_scope)
                s_pair_q = (s_idx.lower(), s_st.lower())
                matched_runs = {
                    r_v for r_v in cand_runs
                    if _split_source(run_source_labels.get(r_v, r_v)) == s_pair_q
                    or r_v.lower() == src_scope.lower()
                }
            else:
                matched_runs = set(cand_runs)
            for r_v in sorted(matched_runs):
                if ek_trans_cnt.get((el, r_v, b_cut), 0) >= SEQUENCE_MIN_PRIOR_TRANSITIONS:
                    seq_measured = True
                    prev_sigs = ek_last_sigs.get((el, r_v, b_cut)) or set()
                    if prev_sigs:
                        for ps in prev_sigs:
                            for cs in kind_sigs:
                                first_b = ek_first_trans.get((el, r_v, ps, cs))
                                if first_b is None or first_b >= b_cut:
                                    novel_transition = True
                                    break
                            if novel_transition:
                                break
                if novel_transition:
                    break

        # 3c. Relationship rate: count in [cut - W, cut) against same-length windows before it (W >= 60 s)
        rate_change = False
        W_s = max(60, int(((max(0.0, dur_s) + 59.0) // 60.0) * 60))
        if tl and tl != el:
            pk_r = (el, tl) if el < tl else (tl, el)
            rel_bins = co_pair_bins.get(pk_r) or dir_pair_bins.get(pk_r) or {}
        else:
            rel_bins = prior_map
        if rel_bins:
            curr_w_cnt = sum(ni for bi, ni in rel_bins.items() if (b_cut - W_s) <= bi < b_cut)
            prior_w_counts: dict[int, int] = defaultdict(int)
            min_prior_b = None
            for bi, ni in rel_bins.items():
                if bi < b_cut - W_s and ni > 0:
                    w_idx = (b_cut - W_s - 1 - bi) // W_s
                    prior_w_counts[w_idx] += ni
                    if min_prior_b is None or bi < min_prior_b:
                        min_prior_b = bi
            if min_prior_b is not None:
                total_prior_w = (b_cut - W_s - 1 - min_prior_b) // W_s + 1
                if total_prior_w >= RATE_MIN_PRIOR_WINDOWS:
                    med_r, mad_r = _sparse_median_mad(list(prior_w_counts.values()), total_prior_w)
                    if curr_w_cnt > (med_r + RATE_MAD_MULTIPLIER * max(mad_r, 1.0)) and curr_w_cnt >= max(3.0, 2.0 * med_r):
                        rate_change = True

        if role_change:
            beh_fact_records.append({
                "ep_ref": ep_ref, "e_low": el, "t_low": tl, "e_val": e_val, "kind": "role",
                "text": f"{e_val} acted in a new role compared with earlier activity",
            })
        if novel_transition:
            beh_fact_records.append({
                "ep_ref": ep_ref, "e_low": el, "t_low": tl, "e_val": e_val, "kind": "sequence",
                "text": f"{e_val} followed an event sequence not seen before",
            })
        if rate_change:
            beh_fact_records.append({
                "ep_ref": ep_ref, "e_low": el, "t_low": tl, "e_val": e_val, "kind": "rate",
                "text": f"{e_val} showed a sudden rate change compared with earlier windows",
            })

        # Hub regime check (Adjustment #1: a hub WITH a prior compromise before ft is NOT 'shared_infra'!)
        target_prior_nbs = {nb for nb, fb in co_first.get(tl or el, {}).items() if fb < b_cut}
        target_comp_t = compromised_hosts.get(tl) if tl else compromised_hosts.get(el)
        has_prior_comp = (target_comp_t is not None and target_comp_t < ft)
        if len(target_prior_nbs) >= HUB_MIN_PRIOR_NEIGHBOURS:
            regime = "compromised_hub" if has_prior_comp else "shared_infra"
        elif role_change:
            regime = "role_change"
        elif novel_transition:
            regime = "novel_sequence"
        elif rate_change:
            regime = "rate_change"
        elif not has_baseline:
            regime = "insufficient_baseline"
        elif is_periodic:
            regime = "periodic_cadence"
        elif is_rare:
            regime = "rare_volume"
        elif cross_community:
            regime = "cross_community"
        elif is_novel or is_novel_pair:
            regime = "novel"
        else:
            regime = "steady"

        plain_s = _plain_behaviour_sentence(
            entity_typ=e_typ, target_typ=t_typ, regime=regime, has_baseline=has_baseline,
            is_novel=is_novel, is_novel_pair=is_novel_pair, is_rare=is_rare,
            is_periodic=is_periodic, periodic_gap_s=med_gap_s, cross_community=cross_community,
            role_change=role_change, novel_transition=novel_transition, rate_change=rate_change,
        )
        beh_id = _stable_id("BEH", e_typ, el, t_typ, tl, b_cut)
        beh_rows.append({
            "beh_id": beh_id,
            "entity_typ": e_typ,
            "entity_val": e_val,
            "target_typ": t_typ,
            "target_val": t_val,
            "t": ft,
            "regime": regime,
            "prior_bins": prior_bins_n,
            "prior_span_s": prior_span_s,
            "peer_count": p_cnt,
            "is_novel": 1 if (is_novel or is_novel_pair) else 0,
            "is_rare": 1 if is_rare else 0,
            "is_periodic": 1 if is_periodic else 0,
            "cross_community": 1 if cross_community else 0,
            "plain_summary": plain_s,
            "meta_json": json.dumps({
                "ep_ref": ep_ref,
                "has_baseline": has_baseline,
                "is_novel_pair": is_novel_pair,
                "prior_neighbours": len(target_prior_nbs),
                "has_prior_compromise": has_prior_comp,
                "role_change": role_change,
                "role_measured": role_measured,
                "novel_transition": novel_transition,
                "sequence_measured": seq_measured,
                "rate_change": rate_change,
                "window_s": W_s,
            }, sort_keys=True),
        })
        if ep_ref and ep_ref not in episode_context and (
            regime != "insufficient_baseline" or role_change or novel_transition or rate_change
        ):
            episode_context[ep_ref] = plain_s

    # 3. Consume Stage C's per-witness, PrincipalResolver-scoped unlocked post-lockout records directly (B1).
    #    (Only if called directly in isolation without Stage C inference, fall back strictly by exact principal
    #    and per-occurrence timestamps — NEVER bare rsplit("\\") matching!)
    unlocked_post_lockout: list[dict] = []
    if "unlocked_post_lockout" in inference:
        unlocked_post_lockout = list(inference.get("unlocked_post_lockout") or ())
    else:
        lockouts_by_prin: dict[str, list[float]] = defaultdict(list)
        reactivations_by_prin: dict[str, list[tuple[float, str, str]]] = defaultdict(list)
        for o in observations:
            ok = str(o.get("kind") or "").lower()
            if o.get("t0") is None:
                continue
            ot = float(o["t0"])
            prin = str(o.get("subject_val") or "").strip().lower()
            if not prin:
                continue
            rk = str(o.get("revocation_kind") or "").lower()
            if ok == "revocation" and rk == "account_lockout":
                lockouts_by_prin[prin].append(ot)
            elif ok == "reactivation" or rk in temporal._REACTIVATION_KINDS:
                reactivations_by_prin[prin].append((ot, rk or "account_unlocked", str(o.get("obs_id") or "")))
        for k_p in lockouts_by_prin:
            lockouts_by_prin[k_p].sort()
        for k_p in reactivations_by_prin:
            reactivations_by_prin[k_p].sort()
        for o in observations:
            if str(o.get("kind") or "").lower() != "compromise_logon":
                continue
            if str(o.get("outcome") or "").lower() not in (temporal.OUTCOME_EFFECT, "success"):
                continue
            acct_disp = str(o.get("subject_val") or "").strip()
            acct_l = acct_disp.lower()
            lks_all = lockouts_by_prin.get(acct_l) or ()
            reacts = reactivations_by_prin.get(acct_l) or ()
            if not lks_all or not reacts:
                continue
            occs_o = temporal._obs_occurrences(o)
            occ_ts = sorted({t for o0, o1, _ in occs_o for t in (o0, o1)}) if occs_o else (
                [float(o["t0"])] if o.get("t0") is not None else []
            )
            if not occ_ts:
                continue
            all_unlocked = True
            last_hit = None
            for t_ok in occ_ts:
                lks = [t for t in lks_all if t < t_ok]
                if not lks:
                    continue
                t_lk = lks[-1]
                intervening = [(tr, rk, roid) for tr, rk, roid in reacts if t_lk <= tr <= t_ok]
                if intervening:
                    last_hit = (t_lk, intervening[-1], t_ok)
                else:
                    all_unlocked = False
                    break
            if all_unlocked and last_hit is not None:
                t_lk, (tr, rk, roid), t_ok = last_hit
                unlocked_post_lockout.append({
                    "account": acct_disp,
                    "host": str(o.get("host") or o.get("target_val") or ""),
                    "source": str(o.get("source") or ""),
                    "t_lock": t_lk, "t_unlock": tr, "t_ok": t_ok,
                    "kind": rk, "logon_obs_id": o["obs_id"], "react_obs_id": roid,
                })

    unlocked_obs_ids = {str(u.get("logon_obs_id") or "") for u in unlocked_post_lockout if u.get("logon_obs_id")}

    # 4. Canonical PrincipalResolver for chain-scoped entity linking (never raw/bare string matching!)
    alias_rows = list((ev_model or {}).get("aliases") or ())
    prin_resolver = temporal.PrincipalResolver(explicit_aliases=alias_rows)
    for o in observations:
        h_c = temporal._obs_host_context(o)
        if h_c:
            prin_resolver.register_host(h_c)
        d_c = str(o.get("domain") or "").strip()
        is_loc = bool(o.get("is_local_sam"))
        for tk, vk, sk in (("subject_typ", "subject_val", "subject_sid"), ("target_typ", "target_val", "target_sid")):
            if str(o.get(tk) or "").lower() in ("account", "user") and o.get(vk):
                prin_resolver.observe(
                    o.get(vk), domain=d_c, host=h_c,
                    sid=str(o.get(sk) or o.get("sid") or ""),
                    is_local_sam=is_loc, scope=str(o.get("source") or ""),
                )
    for st in steps:
        f_s = st.get("f") or {}
        hs_s = [str(h).strip() for h in (st.get("hosts") or f_s.get("hosts") or ()) if str(h or "").strip()]
        for h in hs_s:
            prin_resolver.register_host(h)
        for a in (f_s.get("accounts") or ()):
            if a:
                prin_resolver.observe(a, host=(hs_s[0] if len(hs_s) == 1 else ""), scope=str(f_s.get("source") or ""))
    prin_resolver.finalize()

    # Map episode ID -> accounts/hosts/ips from steps & episodes_list (including key_entities, since
    # story._step_ents separates seed key entities out of ep["ents"] into ep["key_entities"]!)
    ep_accounts: dict[str, set[str]] = defaultdict(set)
    ep_hosts_map: dict[str, set[str]] = defaultdict(set)
    ep_ips_map: dict[str, set[str]] = defaultdict(set)
    for st in steps:
        ep_n = str(st.get("n") or "").strip()
        if not ep_n:
            continue
        f_s = st.get("f") or {}
        hs_s = [str(h).strip() for h in (st.get("hosts") or f_s.get("hosts") or ()) if str(h or "").strip()]
        for h in hs_s:
            ep_hosts_map[ep_n].add(h.lower())
        for a in (f_s.get("accounts") or ()):
            cp = prin_resolver.resolve(a, host=(hs_s[0] if len(hs_s) == 1 else ""))
            if cp:
                ep_accounts[ep_n].add(cp)
        for addr in (f_s.get("addresses") or ()):
            if addr:
                ep_ips_map[ep_n].add(str(addr).strip().lower())
        for ek in (st.get("ents") or ()):
            if isinstance(ek, (list, tuple)) and len(ek) == 2:
                et_l = str(ek[0]).lower()
                ev_s = str(ek[1]).strip()
                if et_l in ("account", "user") and ev_s:
                    cp = prin_resolver.resolve(ev_s, host=(hs_s[0] if len(hs_s) == 1 else ""))
                    if cp:
                        ep_accounts[ep_n].add(cp)
                elif et_l == "ip" and ev_s:
                    ep_ips_map[ep_n].add(ev_s.lower())
    for ep_o in episodes_list:
        ep_id = str(ep_o.get("id") or ep_o.get("n") or "").strip()
        if not ep_id:
            continue
        for h in (ep_o.get("hosts") or ()):
            if h:
                ep_hosts_map[ep_id].add(str(h).strip().lower())
        for ent_x in (ep_o.get("ents") or ()):
            if isinstance(ent_x, dict) and ent_x.get("value"):
                et_l = str(ent_x.get("typ") or "").lower()
                if et_l in ("account", "user"):
                    cp = prin_resolver.resolve(ent_x["value"])
                    if cp:
                        ep_accounts[ep_id].add(cp)
                elif et_l == "ip":
                    ep_ips_map[ep_id].add(str(ent_x["value"]).strip().lower())
        for ke in (ep_o.get("key_entities") or ()):
            ks = str(ke or "").strip()
            if not ks:
                continue
            if "\\" in ks or "@" in ks:
                cp = prin_resolver.resolve(ks)
                if cp:
                    ep_accounts[ep_id].add(cp)
            elif all(ch in "0123456789.:" for ch in ks) and ("." in ks or ":" in ks):
                ep_ips_map[ep_id].add(ks.lower())
            elif "." in ks:
                ep_hosts_map[ep_id].add(ks.lower())
            else:
                cp = prin_resolver.resolve(ks)
                if cp:
                    ep_accounts[ep_id].add(cp)

    # 4a. Deduplicate observed effects by `origin_id` (18.93 1c: one origin counts AT MOST ONCE!)
    #     Collect benign sources, attempt-only obs, and deduplicated effect origin records.
    effect_by_origin: dict[str, dict] = {}
    attempt_only_obs: list[dict] = []
    benign_sources: set[str] = set()
    benign_effects = 0
    benign_notes: list[str] = []

    def _obs_eps_of(o: dict) -> list[str]:
        oid_k = str(o.get("obs_id") or "")
        meta_o = obs_entity_meta.get(oid_k) or {}
        out_e: list[str] = []
        for ep_x in list(meta_o.get("episodes") or ()) + list(o.get("episodes") or ()):
            sx = str(ep_x or "").strip()
            if sx and sx not in out_e:
                out_e.append(sx)
        return out_e

    def _register_effect_origin(o: dict, eff_kind: str, ind_src: str, orig_id: str):
        rec = effect_by_origin.get(orig_id)
        eps_o = _obs_eps_of(o)
        h_ctx = temporal._obs_host_context(o)
        d_ctx = str(o.get("domain") or "").strip()
        is_loc = bool(o.get("is_local_sam"))
        accts_c: set[str] = set()
        accts_disp: list[str] = []
        hosts_c: set[str] = set()
        hosts_disp: list[str] = []
        ips_c: set[str] = set()
        for tk, vk, sk in (("subject_typ", "subject_val", "subject_sid"), ("target_typ", "target_val", "target_sid")):
            t_o = str(o.get(tk) or "").lower()
            v_o = str(o.get(vk) or "").strip()
            if not v_o:
                continue
            if t_o in ("account", "user"):
                cp = prin_resolver.resolve(v_o, domain=d_ctx, host=h_ctx, sid=str(o.get(sk) or o.get("sid") or ""), is_local_sam=is_loc)
                if cp:
                    accts_c.add(cp)
                accts_disp.append(v_o)
            elif t_o in ("host", "domain", "site"):
                hosts_c.add(v_o.lower())
                hosts_disp.append(v_o)
            elif t_o == "ip":
                ips_c.add(v_o.lower())
        oh = str(o.get("host") or "").strip()
        if oh:
            hosts_c.add(oh.lower())
            hosts_disp.append(oh)
        for ep_x in eps_o:
            accts_c.update(ep_accounts.get(ep_x, ()))
            hosts_c.update(ep_hosts_map.get(ep_x, ()))
            ips_c.update(ep_ips_map.get(ep_x, ()))
        ot0 = float(o["t0"]) if o.get("t0") is not None else None
        ot1 = float(o["t1"]) if o.get("t1") is not None else ot0
        oid_k = str(o.get("obs_id") or "")

        if rec is None:
            effect_by_origin[orig_id] = {
                "origin_id": orig_id,
                "ind_src": ind_src,
                "kinds": {eff_kind},
                "obs_ids": [oid_k] if oid_k else [],
                "obs_by_kind": {eff_kind: [oid_k] if oid_k else []},     # (h) which observation shows which kind
                "obs_start_t": ({oid_k: ot0} if oid_k else {}),
                "eps": set(eps_o),
                "ep_groups": {ep_group_by_id[e] for e in eps_o if ep_group_by_id.get(e) is not None},
                "accts_canon": accts_c,
                "accts_disp": list(dict.fromkeys(accts_disp)),
                "hosts_canon": hosts_c,
                "hosts_disp": list(dict.fromkeys(hosts_disp)),
                "ips_canon": ips_c,
                "t0": ot0,
                "t1": ot1,
                "obs_list": [o],
            }
        else:
            rec["kinds"].add(eff_kind)
            if oid_k and oid_k not in rec["obs_ids"]:
                rec["obs_ids"].append(oid_k)
            by_k = rec["obs_by_kind"].setdefault(eff_kind, [])
            if oid_k and oid_k not in by_k:
                by_k.append(oid_k)
            if oid_k and (oid_k not in rec["obs_start_t"] or (ot0 is not None and (rec["obs_start_t"][oid_k] is None or ot0 < rec["obs_start_t"][oid_k]))):
                rec["obs_start_t"][oid_k] = ot0
            rec["eps"].update(eps_o)
            for e in eps_o:
                if ep_group_by_id.get(e) is not None:
                    rec["ep_groups"].add(ep_group_by_id[e])
            rec["accts_canon"].update(accts_c)
            for a_d in accts_disp:
                if a_d.lower() not in {x.lower() for x in rec["accts_disp"]}:
                    rec["accts_disp"].append(a_d)
            rec["hosts_canon"].update(hosts_c)
            for h_d in hosts_disp:
                if h_d.lower() not in {x.lower() for x in rec["hosts_disp"]}:
                    rec["hosts_disp"].append(h_d)
            rec["ips_canon"].update(ips_c)
            if ot0 is not None and (rec["t0"] is None or ot0 < rec["t0"]):
                rec["t0"] = ot0
            if ot1 is not None and (rec["t1"] is None or ot1 > rec["t1"]):
                rec["t1"] = ot1
            rec["obs_list"].append(o)

    # Build the single shared Stage C/D hop eligibility context FIRST so both `confirmed_downstream_from`
    # and the eligible-hop observation union-find evaluate every link through `temporal.hop_status`.
    max_cut_all = max(cutoffs) if cutoffs else 0

    def _hub_before(ent_l: str, t_ref: float | None) -> bool:
        b_c = int(t_ref // 60) * 60 if t_ref is not None else max_cut_all
        return sum(1 for fb in co_first.get(ent_l, {}).values() if fb < b_c) >= HUB_MIN_PRIOR_NEIGHBOURS

    base_hop_ctx = (ev_model or {}).get("hop_ctx")
    if isinstance(base_hop_ctx, dict) and "comp_host_t" in base_hop_ctx:
        hop_ctx = dict(base_hop_ctx)
        hop_ctx["hub_before_fn"] = _hub_before
    else:
        hop_ctx = temporal.build_hop_context(
            observations,
            aliases=alias_rows,
            compromised_hosts=compromised_hosts,
            witness_resolver=(ev_model or {}).get("witness_resolver"),
            hub_before_fn=_hub_before,
        )

    # Track which cred_exposed observations actually have an ELIGIBLE (`hop_status == "ok"`) outbound
    # `enables` hop to a CONFIRMED downstream post-exposure effect (never a hop-0 anchor entry, never
    # a pre-exposure normal logon, never a revoked/used_after_reset hop!).
    obs_by_id = {str(o.get("obs_id") or ""): o for o in observations if o.get("obs_id")}
    confirmed_downstream_from: set[str] = set()
    downstream_of: dict[str, list[str]] = {}         # exposure obs -> the confirmed effects it enables
    for lk in ((ev_model or {}).get("links") or ()):
        if str(lk.get("edge_kind") or "").lower() != "enables":
            continue
        f_o = str(lk.get("from_obs") or "")
        t_o = str(lk.get("to_obs") or "")
        if not f_o or not t_o or (hypotheses.get(t_o) or {}).get("status") != "confirmed":
            continue
        fo_rec = obs_by_id.get(f_o) or {}
        to_rec = obs_by_id.get(t_o) or {}
        if str(fo_rec.get("kind") or "").lower() != "cred_exposed":
            continue
        to_k = str(to_rec.get("kind") or "").lower()
        if to_k in ("exploit", "execution", "compromise_logon", "cred_access", "exfil"):
            st_cd, _ = temporal.hop_status(fo_rec, to_rec, lk, hop_ctx)
            if st_cd == "ok":
                confirmed_downstream_from.add(f_o)
                downstream_of.setdefault(f_o, []).append(t_o)

    for o in observations:
        oid = str(o.get("obs_id") or "")
        ok = str(o.get("kind") or "").lower()
        o_out = str(o.get("outcome") or "").lower()
        if ok in ("anchor", "context"):
            continue
        orig_id = obs_to_origin.get(oid) or f"obs:{oid}"
        org = origin_by_id.get(orig_id)
        ind_src = _independent_source_id(org) if org else _independent_source_id(
            source=str(o.get("source") or ""), reporting_host=str(o.get("host") or "")
        ) or f"obs:{oid}"

        if oid in unlocked_obs_ids:
            benign_sources.add(ind_src)
            continue

        if ok in ("exploit", "execution", "compromise_logon", "cred_access", "exfil") and o_out in (temporal.OUTCOME_EFFECT, "success"):
            _register_effect_origin(o, ok, ind_src, orig_id)
        elif ok == "cred_exposed" and o_out == temporal.OUTCOME_EFFECT:
            # 18.93 (2): cred_exposed is ONLY a compromise effect when an outbound confirmed enables link
            # leads to a confirmed downstream attack/compromise effect (NEVER on passive exposure alone
            # and NEVER on standalone 'used_after_reset'!).
            if oid in confirmed_downstream_from:
                _register_effect_origin(o, "cred_exposed", ind_src, orig_id)
        elif ok == "reactivation":
            benign_sources.add(ind_src)
        elif o_out in (temporal.OUTCOME_ATTEMPT_SENT, temporal.OUTCOME_TRANSPORT_SUCCESS):
            attempt_only_obs.append(o)

    for u in unlocked_post_lockout:
        u_oid = str(u.get("logon_obs_id") or u.get("react_obs_id") or "")
        org = origin_by_id.get(obs_to_origin.get(u_oid, ""))
        u_src = _independent_source_id(org) if org else _independent_source_id(source=str(u.get("source") or ""))
        if u_src:
            benign_sources.add(u_src)

    # 4b. Time-respecting witnessed-path graph (18.97):
    #     Corroboration and post-reset elimination NEVER use undirected union-find over individually
    #     eligible hops (which would falsely bridge A(20)->B(0,50)->C(30) or link a post-reset use
    #     to a pre-reset occurrence). Instead, build ONE static-gated directed adjacency using
    #     `temporal.build_gated_adj` and traverse with `temporal.reachable_from` propagating the
    #     exact arrival time `u_arr_t = t_next` through `temporal.hop_status` at every hop.
    non_anchor_adj = temporal.build_gated_adj(
        (ev_model or {}).get("links") or (), obs_by_id, hop_ctx, exclude_anchor=True,
    )
    links_by_pair: dict[tuple[str, str, str], dict] = {}
    for lk in ((ev_model or {}).get("links") or ()):
        u_id = str(lk.get("from_obs") or "")
        v_id = str(lk.get("to_obs") or "")
        ek = str(lk.get("edge_kind") or "").lower()
        if u_id and v_id:
            links_by_pair[(u_id, v_id, ek)] = lk

    # Verify Stage C accepted anchor paths (`confirmed` / `plausible`) reading the real `t0` key
    # written by `temporal.build_temporal_model` (`t0`, never `t`), propagating `prev_t = t_nx`.
    accepted_hop_arrivals: dict[tuple[str, str], float] = {}
    adj_pairs = {
        (u_id, str(lk.get("to_obs") or ""), str(lk.get("edge_kind") or "").lower())
        for u_id, lks in non_anchor_adj.items()
        for lk in lks
    }
    for hyp in hypotheses.values():
        if str(hyp.get("status") or "").lower() not in ("confirmed", "plausible"):
            continue
        prev_t: float | None = None
        for h in (hyp.get("hops") or ()):
            u_id = str(h.get("from_obs") or "")
            v_id = str(h.get("to_obs") or "")
            ek = str(h.get("edge_kind") or "").lower()
            raw_t0 = h.get("t0")
            t_hop = float(raw_t0) if raw_t0 is not None else None
            u_o = obs_by_id.get(u_id)
            v_o = obs_by_id.get(v_id)
            if (
                not u_id or not v_id or u_id.startswith("ANCHOR:")
                or (u_o is not None and str(u_o.get("kind") or "").lower() == "anchor")
            ):
                prev_t = t_hop
                continue
            lk_full = links_by_pair.get((u_id, v_id, ek)) or h
            if lk_full.get("anchor_entry"):
                prev_t = t_hop
                continue
            if u_o is None or v_o is None:
                break
            st_h, t_nx = temporal.hop_status(u_o, v_o, lk_full, hop_ctx, u_arr_t=prev_t)
            if st_h != "ok" or t_nx is None:
                break
            accepted_hop_arrivals[(u_id, v_id)] = t_nx
            prev_t = t_nx
            if (u_id, v_id, ek) not in adj_pairs:
                non_anchor_adj.setdefault(u_id, []).append(lk_full)
                adj_pairs.add((u_id, v_id, ek))

    def _build_same_origin_peers() -> dict[str, list[str]]:
        peers: dict[str, list[str]] = {}
        for rec in effect_by_origin.values():
            oids_m = rec["obs_ids"]
            if len(oids_m) > 1:
                for oid_i in oids_m:
                    peers[oid_i] = [x for x in oids_m if x != oid_i]
        return peers

    same_origin_peers = _build_same_origin_peers()

    # 4c. Strict time-respecting post-reset weighing (18.97):
    #     - A novel host or address after a password reset is a SUPPORTING ANOMALY (shown as such),
    #       NOT proof and NOT an effect.
    #     - Recovery is eliminated ONLY when a witnessed time-respecting path starting at the actual
    #       `used_at` of the post-reset use (as arrival time on `logon_obs_id`) reaches an independent,
    #       compatible effect from another source through `temporal.hop_status`.
    #     - Otherwise recovery stays credible (verdict benign or unknown with separating fact) and
    #       the Stage C "used after reset" badge stays intact.
    standalone_post_reset: list[dict] = []
    maintenance_post_reset: list[dict] = []
    corroborated_post_reset: list[dict] = []

    for pru in post_reset_uses:
        l_oid = str(pru.get("logon_obs_id") or "")
        orig_id = obs_to_origin.get(l_oid) or f"pru:{l_oid or pru.get('principal')}"
        org = origin_by_id.get(orig_id)
        pru_src = _independent_source_id(org) if org else _independent_source_id(
            source=str((obs_by_id.get(l_oid) or {}).get("source") or "")
        ) or f"pru:{pru.get('principal')}"
        pru_acct = str(pru.get("account") or pru.get("principal") or "").strip()
        pru_prin = prin_resolver.resolve(pru_acct) or str(pru.get("principal") or pru_acct).strip().lower()
        pru_hosts = [str(h).strip() for h in (pru.get("target_hosts") or ()) if str(h or "").strip()]
        pru_hosts_l = {h.lower() for h in pru_hosts}
        reset_at = float(pru["reset_at"]) if pru.get("reset_at") is not None else None
        used_at = float(pru["used_at"]) if pru.get("used_at") is not None else None
        reset_bin = int(reset_at // 60) * 60 if reset_at is not None else None

        # Collect prior hosts & source IPs used by this canonical principal STRICTLY BEFORE reset_at!
        prior_hosts_pre_reset: set[str] = set()
        prior_ips_pre_reset: set[str] = set()
        post_ips_after_reset: set[str] = set()
        if reset_at is not None:
            if reset_bin is not None:
                for al_cand in {pru_acct.lower(), pru_prin}:
                    for nb, fb in co_first.get(al_cand, {}).items():
                        if fb < reset_bin:
                            prior_hosts_pre_reset.add(nb)
                            prior_ips_pre_reset.add(nb)
                    for dst_h, fb in dir_src_first.get(al_cand, {}).items():
                        if fb < reset_bin:
                            prior_hosts_pre_reset.add(dst_h)
            for o in observations:
                ok_o = str(o.get("kind") or "").lower()
                if ok_o not in ("logon", "kerberos", "compromise_logon", "logon_source"):
                    continue
                if str(o.get("outcome") or "").lower() not in (temporal.OUTCOME_EFFECT, "success"):
                    continue
                o_accts = set()
                for tk, vk in (("subject_typ", "subject_val"), ("target_typ", "target_val")):
                    if str(o.get(tk) or "").lower() in ("account", "user") and o.get(vk):
                        cp_o = prin_resolver.resolve(o.get(vk), domain=str(o.get("domain") or ""), host=temporal._obs_host_context(o))
                        if cp_o:
                            o_accts.add(cp_o)
                if pru_prin not in o_accts:
                    continue
                occs_o = temporal._obs_occurrences(o)
                ts_o = [o0 for o0, _o1, _c in occs_o] if occs_o else ([float(o["t0"])] if o.get("t0") is not None else [])
                has_pre = any(t_x < reset_at for t_x in ts_o)
                has_post = any(t_x > reset_at for t_x in ts_o)
                if ok_o == "logon_source" and str(o.get("subject_typ") or "").lower() == "ip" and o.get("subject_val"):
                    ip_l = str(o["subject_val"]).strip().lower()
                    if has_pre:
                        prior_ips_pre_reset.add(ip_l)
                    if has_post:
                        post_ips_after_reset.add(ip_l)
                else:
                    th_l = str(o.get("target_val") or o.get("host") or "").strip().lower()
                    if th_l and has_pre:
                        prior_hosts_pre_reset.add(th_l)

        new_hosts_list = [h for h in pru_hosts if prior_hosts_pre_reset and h.lower() not in prior_hosts_pre_reset]
        new_ips_list = sorted(ip for ip in post_ips_after_reset if prior_ips_pre_reset and ip not in prior_ips_pre_reset)
        new_host_after_reset = bool(new_hosts_list)
        new_ip_after_reset = bool(new_ips_list)

        # Surface novel host/address strictly as a SUPPORTING ANOMALY (never an effect, never proof!)
        if new_host_after_reset or new_ip_after_reset:
            novel_parts = list(new_hosts_list) + [ip for ip in new_ips_list if ip not in {h.lower() for h in new_hosts_list}]
            novel_lbl = ", ".join(novel_parts)
            beh_fact_records.append({
                "ep_ref": "",
                "e_low": pru_acct.lower(),
                "t_low": "account",
                "e_val": pru_acct,
                "kind": "anomaly",
                "text": (
                    f"{pru_acct} logged on from a host or address not seen before the password reset "
                    f"({novel_lbl}) — supporting anomaly only, not proof of compromise"
                ),
            })

        # Witnessed time-respecting path starting strictly at `(l_oid, used_at)`:
        # An earlier pre-reset occurrence of `l_oid` can NEVER reach or eliminate post-reset recovery!
        reach_pru = (
            temporal.reachable_from([(l_oid, used_at)], non_anchor_adj, hop_ctx, same_origin_peers=same_origin_peers)
            if (l_oid and used_at is not None and l_oid in obs_by_id)
            else {}
        )
        has_linked_other_source_effect = bool(
            reach_pru
            and any(
                rec["ind_src"] != pru_src
                and bool(rec["kinds"] - {"used_after_reset", "cred_exposed"})
                and any(m_oid in reach_pru for m_oid in rec["obs_ids"])
                for rec in effect_by_origin.values()
            )
        )

        # Check established periodic cadence for this account (from prior ent_bin strictly before used_at)
        acct_periodic = (pru_acct.lower() in periodic_entities or pru_prin in periodic_entities)
        if not acct_periodic and used_at is not None:
            u_cut = int(used_at // 60) * 60
            p_bins = sorted({
                bi
                for (_kt, kl), bmap in act_ent_bins.items()
                if kl in (pru_acct.lower(), pru_prin)
                for bi in bmap
                if bi < u_cut
            })
            acct_periodic, _ = _is_periodic_bins(p_bins)

        if has_linked_other_source_effect:
            corroborated_post_reset.append(pru)
            pru_oid = l_oid or f"PRU:{pru_prin}"
            pru_obs = {
                "obs_id": pru_oid,
                "kind": "used_after_reset",
                "subject_typ": "account",
                "subject_val": pru_acct,
                "target_typ": "host",
                "target_val": pru_hosts[0] if pru_hosts else "",
                "host": pru_hosts[0] if pru_hosts else "",
                "source": str((obs_by_id.get(l_oid) or {}).get("source") or ""),
                "t0": used_at,
                "t1": used_at,
            }
            _register_effect_origin(pru_obs, "used_after_reset", pru_src, orig_id)
            if orig_id in effect_by_origin and pru_oid:
                effect_by_origin[orig_id]["obs_start_t"][pru_oid] = used_at
                if used_at is not None:
                    effect_by_origin[orig_id]["t0"] = used_at
        else:
            if acct_periodic and not (new_host_after_reset or new_ip_after_reset):
                maintenance_post_reset.append(pru)
                benign_effects += 1
                benign_sources.add(pru_src)
                h_lbl = pru_hosts[0] if pru_hosts else "its usual host"
                benign_notes.append(
                    f"scheduled administration / maintenance: {pru_acct} logged on to {h_lbl} after password change "
                    f"matching its established repeating schedule"
                )
            else:
                standalone_post_reset.append(pru)
                h_lbl = pru_hosts[0] if pru_hosts else "its usual host"
                if new_host_after_reset or new_ip_after_reset:
                    benign_notes.append(
                        f"recovery: {pru_acct} logged on to {h_lbl} after the password change with no linked independent attack effect"
                    )
                else:
                    benign_notes.append(
                        f"recovery: {pru_acct} logged on again to {h_lbl} after the password change (no new host or address)"
                    )

    # 4d. Witnessed time-respecting causal chains (18.97 — NO union-find over edges!).
    #     Process effect origins chronologically; for each unreached root, run `temporal.reachable_from`
    #     using `hop_status` with propagated arrival times. Unlinked observations stay as their own
    #     separate chains (`unrelated`) and are NEVER dropped.
    same_origin_peers = _build_same_origin_peers()
    effect_list = sorted(
        effect_by_origin.values(),
        key=lambda r: (r["t0"] if r["t0"] is not None else float("inf"), r["origin_id"]),
    )
    obs_to_eff_indices: dict[str, list[int]] = defaultdict(list)
    for idx_e, rec in enumerate(effect_list):
        for oid_m in rec["obs_ids"]:
            obs_to_eff_indices[oid_m].append(idx_e)

    chains_by_root: dict[int, list[dict]] = {}
    claimed_eff: set[int] = set()
    for idx_e, rec in enumerate(effect_list):
        if idx_e in claimed_eff:
            continue
        starts_e: list[tuple[str, float]] = []
        for oid_m in rec["obs_ids"]:
            st_m = rec["obs_start_t"].get(oid_m)
            if st_m is None and oid_m in obs_by_id:
                st_m = temporal._first_obs_t(obs_by_id[oid_m])
            if st_m is not None:
                starts_e.append((oid_m, st_m))
        reach_e = (
            temporal.reachable_from(starts_e, non_anchor_adj, hop_ctx, same_origin_peers=same_origin_peers)
            if starts_e
            else {}
        )
        chain_indices: list[int] = [idx_e]
        claimed_eff.add(idx_e)
        reached_eff_set: set[int] = set()
        for r_oid in reach_e:
            for j in obs_to_eff_indices.get(r_oid, ()):
                if j not in claimed_eff:
                    reached_eff_set.add(j)
        for j in sorted(reached_eff_set):
            claimed_eff.add(j)
            chain_indices.append(j)
        chains_by_root[idx_e] = [effect_list[k] for k in chain_indices]

    def _fmt_names(items: list[str], noun_plural: str) -> str:
        if not items:
            return ""
        if len(items) == 1:
            return items[0]
        if len(items) == 2:
            return f"{items[0]} and {items[1]}"
        return f"{items[0]} and {len(items) - 1} other {noun_plural}"

    def _fmt_list_display(items: list[str], limit: int = 8, sep: str = "; ") -> str:
        if not items:
            return ""
        if len(items) <= limit:
            return sep.join(items)
        return f"{sep.join(items[:limit])} (+{len(items) - limit} more)"

    def _chain_lead_sentence(ch: dict) -> str:
        """Build a concrete sentence naming this chain's principal(s), host(s), and episodes (B5)."""
        acct_s = _fmt_names(ch["accts_disp"], "accounts")
        host_s = _fmt_names(ch["hosts_disp"], "hosts")
        c_eps = ch["eps"]
        if c_eps:
            ep_tail = f" ({', '.join(c_eps)})" if len(c_eps) <= 8 else f" ({', '.join(c_eps[:8])}, +{len(c_eps) - 8} more)"
        else:
            ep_tail = ""
        ek = ch["eff_kinds"]
        if "used_after_reset" in ek and not (ek & {"execution", "exploit"}):
            return f"{acct_s or 'An account'} continued logging on{f' to {host_s}' if host_s else ''} after a password reset{ep_tail}."
        if "execution" in ek or "exploit" in ek:
            if "exploit" in ek and "execution" in ek:
                what = "Exploitation and host execution"
            elif "execution" in ek:
                what = "Unexpected host execution"
            else:
                what = "Exploitation activity"
            where = f" on {host_s}" if host_s else ""
            who = f" involving {acct_s}" if acct_s else ""
            return f"{what}{where}{who}{ep_tail}."
        if "compromise_logon" in ek:
            return f"{acct_s or 'An account'} logged on{f' to {host_s}' if host_s else ''} after a lockout with no unlock{ep_tail}."
        if "exfil" in ek:
            where = f" on {host_s}" if host_s else ""
            who = f" involving {acct_s}" if acct_s else ""
            return f"Data collection or exfiltration observed{where}{who}{ep_tail}."
        if "cred_access" in ek:
            where = f" on {host_s}" if host_s else ""
            who = f" involving {acct_s}" if acct_s else ""
            return f"Credential access observed{where}{who}{ep_tail}."
        if "cred_exposed" in ek:
            where = f" on {host_s}" if host_s else ""
            return f"Exposed credential for {acct_s or 'an account'} was followed by linked downstream activity{where}{ep_tail}."
        where = f" on {host_s}" if host_s else ""
        who = f" involving {acct_s}" if acct_s else ""
        return f"{ch['title']}{where}{who}{ep_tail}."

    sev_rank = {"high": 0, "medium": 1, "low": 2, "info": 3}
    top_sev = "low"
    for st in steps:
        s_sev = str((st.get("f") or {}).get("sev") or "low").lower()
        if sev_rank.get(s_sev, 3) < sev_rank.get(top_sev, 3):
            top_sev = s_sev

    cov_word, cov_reason, cov_incomplete = _coverage_summary(res)
    if bin_scan["errors"]:
        cov_word = "incomplete"
        cov_reason = "; ".join(bin_scan["errors"])
        cov_incomplete = True

    coverage_notes: list[str] = []
    from voyager.mapper_store import ROLE_PROBE_EARLY_STOP_MISSES
    for ds in (bin_scan.get("dir_stats_rows") or ()):
        lbl_d = ds["label"] + (f" [tag {ds['tag']}]" if ds["tag"] else "")
        if ds["stopped_early"]:
            coverage_notes.append(
                f"role probing stopped early for {lbl_d} after {ROLE_PROBE_EARLY_STOP_MISSES} unrecognised events "
                f"({ds['skipped_after_stop']} skipped, {ds['no_role']} without role fields, {ds['parse_errors']} could not be read)"
            )
        elif ds["measured"] == 0:
            coverage_notes.append(
                f"role not measured for {lbl_d}: {ds['no_role']} events without role fields, {ds['parse_errors']} could not be read"
            )
        elif ds["parse_errors"] > 0:
            coverage_notes.append(
                f"role partially measured for {lbl_d}: {ds['parse_errors']} event(s) could not be read ({ds['no_role']} without role fields)"
            )
    if unmeasured_role_sources:
        r_disp = _fmt_list_display(unmeasured_role_sources, limit=8, sep=", ")
        coverage_notes.append(f"role not measured for {r_disp} (no canonical source/destination role fields)")
    if unmeasured_seq_sources:
        s_disp = _fmt_list_display(unmeasured_seq_sources, limit=8, sep=", ")
        coverage_notes.append(f"sequence order not measured for {s_disp} (no per-entity event-kind history)")
    if coverage_notes:
        cov_reason = f"{cov_reason}; {'; '.join(coverage_notes)}" if cov_reason else "; ".join(coverage_notes)

    # Pre-resolve canonical principals for beh_fact_records so chain scoping is exact
    for fr in beh_fact_records:
        fr["e_prin"] = prin_resolver.resolve(fr["e_val"]) if fr.get("e_val") else ""

    def _facts_for_chain(ch: dict | None, kinds: tuple[str, ...]) -> list[str]:
        """Collect ALL deduplicated supporting facts belonging strictly to `ch` (never pooled across chains, zero [:3] cap!)."""
        out_f: list[str] = []
        seen_f: set[str] = set()
        if ch is not None:
            c_eps_s = set(ch["eps"])
            c_accts_c = ch["accts_canon"]
            c_accts_d = {a.lower() for a in ch["accts_disp"]}
            c_hosts_c = ch["hosts_canon"]
            c_ips_c = ch["ips_canon"]
            for fr in beh_fact_records:
                if fr["kind"] not in kinds:
                    continue
                ep_r = fr["ep_ref"]
                if ep_r:
                    belongs = ep_r in c_eps_s
                else:
                    belongs = (
                        (fr["e_prin"] and fr["e_prin"] in c_accts_c)
                        or fr["e_low"] in c_accts_d
                        or fr["e_low"] in c_hosts_c
                        or fr["e_low"] in c_ips_c
                    )
                if belongs and fr["text"] not in seen_f:
                    seen_f.add(fr["text"])
                    out_f.append(fr["text"])
        else:
            for fr in beh_fact_records:
                if fr["kind"] in kinds and fr["text"] not in seen_f:
                    seen_f.add(fr["text"])
                    out_f.append(fr["text"])
        return out_f

    # Build per-chain summary objects (ALL metrics & supporting facts scoped strictly to ONE chain!)
    chain_objs: list[dict] = []
    for _root, members in chains_by_root.items():
        c_sources = {m["ind_src"] for m in members}
        c_eps = sorted({ep_x for m in members for ep_x in m["eps"]}, key=_ep_sort_key)
        c_obs_ids = [oid_x for m in members for oid_x in m["obs_ids"]]
        c_kinds = sorted({k for m in members for k in m["kinds"]})
        c_accts_canon = {a for m in members for a in m["accts_canon"]}
        c_hosts_canon = {h for m in members for h in m["hosts_canon"]}
        c_ips_canon = {ip for m in members for ip in m["ips_canon"]}
        c_accts: list[str] = []
        seen_ca: set[str] = set()
        c_hosts: list[str] = []
        seen_ch: set[str] = set()
        for m in members:
            for a_d in m["accts_disp"]:
                if a_d.lower() not in seen_ca:
                    seen_ca.add(a_d.lower())
                    c_accts.append(a_d)
            for h_d in m["hosts_disp"]:
                if h_d.lower() not in seen_ch:
                    seen_ch.add(h_d.lower())
                    c_hosts.append(h_d)
        c_t0 = min((m["t0"] for m in members if m["t0"] is not None), default=float("inf"))
        c_obs_cnt = len(members)            # strictly deduplicated by origin_id!
        c_src_cnt = len(c_sources)          # strictly within this one chain!
        c_sev = "high" if any(k in ("exploit", "execution", "compromise_logon", "used_after_reset", "exfil", "cred_access") for k in c_kinds) else top_sev
        c_title = (
            "Confirmed compromise activity"
            if (c_obs_cnt >= 1 and c_src_cnt >= 2)
            else "Suspicious compromise activity"
        )
        c_conf, c_conf_reason = _confidence_for(
            fatal_contradictions=0,
            missing_prereqs=0,
            observed_effects=c_obs_cnt,
            independent_sources=c_src_cnt,
            cov_incomplete=cov_incomplete,
            cov_reason=cov_reason,
        )
        ch_rec = {
            "chain_id": _stable_id("CHN", ",".join(sorted(m["origin_id"] for m in members))),
            "members": members,
            "observed_effects": c_obs_cnt,
            "independent_sources": c_src_cnt,
            "eps": c_eps,
            "obs_ids": c_obs_ids,
            "eff_kinds": set(c_kinds),
            "eff_kinds_sorted": c_kinds,
            "accts_canon": c_accts_canon,
            "hosts_canon": c_hosts_canon,
            "ips_canon": c_ips_canon,
            "accts_disp": c_accts,
            "hosts_disp": c_hosts,
            "t0": c_t0,
            "severity": c_sev,
            "title": c_title,
            "confidence": c_conf,
            "confidence_reason": c_conf_reason,
        }
        ch_rec["supporting_facts"] = _facts_for_chain(ch_rec, ("role", "sequence", "rate", "anomaly"))
        ch_rec["summary_line"] = _chain_lead_sentence(ch_rec)
        chain_objs.append(ch_rec)

    # Strongest chain first: most observed effects, most independent sources, earliest t0, stable chain_id
    chain_objs.sort(key=lambda c: (-c["observed_effects"], -c["independent_sources"], c["t0"], c["chain_id"]))
    lead_chain: dict | None = chain_objs[0] if chain_objs else None
    unrelated_chains: list[dict] = chain_objs[1:] if len(chain_objs) > 1 else []

    comp_obs_cnt = lead_chain["observed_effects"] if lead_chain else 0
    comp_src_cnt = lead_chain["independent_sources"] if lead_chain else 0
    comp_eps = list(lead_chain["eps"]) if lead_chain else []
    eff_kinds = list(lead_chain["eff_kinds_sorted"]) if lead_chain else []
    lead_facts = list(lead_chain["supporting_facts"]) if lead_chain else _facts_for_chain(None, ("role", "sequence", "rate", "anomaly"))

    # Contradictions & missing prerequisites (scoped to lead chain ONLY!)
    comp_contradictions: list[str] = []
    comp_missing: list[str] = []
    benign_contradictions: list[str] = []
    benign_missing: list[str] = []
    # (h) each contradiction's own observations (same order as the texts; [] when it keeps none)
    comp_contra_obs: list[list[str]] = []
    benign_contra_obs: list[list[str]] = []

    if unlocked_post_lockout and lead_chain is None:
        u0 = unlocked_post_lockout[0]
        benign_effects += len(unlocked_post_lockout)
        host_part = f" before logging on to {u0['host']}" if u0.get("host") else " before the successful logon"
        benign_notes.append(
            f"account {u0['account']} was unlocked{host_part}; lockout alone does not show compromise"
        )
        comp_contradictions.append(
            f"account {u0['account']} was unlocked{host_part}"
        )
        comp_contra_obs.append([str(x) for x in (u0.get("react_obs_id"), u0.get("logon_obs_id")) if x])
    elif unlocked_post_lockout:
        u0 = unlocked_post_lockout[0]
        benign_notes.append(f"account {u0['account']} had a legitimate unlock before an earlier logon")

    if attempt_only_obs and lead_chain is None:
        comp_missing.append("no observed execution, compromise logon, or application effect after the request/probe")
    if standalone_post_reset and lead_chain is None:
        comp_missing.append("no independent execution or attack effect from another source linked to the post-reset session")

    # Chain-scoped periodic cadence facts support benign / maintenance (never counted as effects!)
    benign_facts = _facts_for_chain(lead_chain, ("periodic",))
    if benign_facts and lead_chain is None and not maintenance_post_reset:
        for bf in benign_facts:
            if bf not in benign_notes:
                benign_notes.append(bf)
    elif periodic_supporting_count > 0 and lead_chain is None and not maintenance_post_reset and not benign_facts:
        benign_notes.append("activity matches an established repeating schedule")

    # Contradictions for benign hypothesis: EVERY observed effect kind in lead_chain contradicts benign (B4),
    # citing ALL effect episodes of lead_chain with zero [:4] cap (B3)!
    if lead_chain is not None:
        ep_cite = f" ({', '.join(comp_eps)})" if comp_eps else ""
        obs_of_kind: dict[str, list[str]] = {}
        for m in lead_chain["members"]:
            for k, ids in (m.get("obs_by_kind") or {}).items():
                obs_of_kind.setdefault(k, []).extend(ids)
        # an exposure is not its own use: the use is witnessed by the effect it is linked to
        obs_of_kind["cred_exposed"] = [t for f in obs_of_kind.get("cred_exposed", ()) for t in downstream_of.get(f, ())]

        def _of(*kinds):
            return list(dict.fromkeys(x for k in kinds for x in obs_of_kind.get(k, ())))
        n_before = len(benign_contradictions)
        if "used_after_reset" in eff_kinds:
            benign_contradictions.append(f"corroborated post-reset logon activity{ep_cite}")
        if "execution" in eff_kinds or "exploit" in eff_kinds:
            benign_contradictions.append(f"observed exploitation or unexpected host execution{ep_cite}")
        if "compromise_logon" in eff_kinds:
            benign_contradictions.append(f"successful logon after account lockout with no intervening unlock{ep_cite}")
        if "cred_access" in eff_kinds:
            benign_contradictions.append(f"observed credential dumping or credential store access{ep_cite}")
        if "exfil" in eff_kinds:
            benign_contradictions.append(f"observed data collection or exfiltration activity{ep_cite}")
        if "cred_exposed" in eff_kinds:
            benign_contradictions.append(f"exposed credential was followed by linked downstream activity{ep_cite}")
        if not benign_contradictions:
            benign_contradictions.append(f"observed compromise effect ({', '.join(eff_kinds)}){ep_cite}")
        # the same order as the texts above
        for kinds in (("used_after_reset",), ("execution", "exploit"), ("compromise_logon",), ("cred_access",),
                      ("exfil",), ("cred_exposed",)):
            if any(k in eff_kinds for k in kinds):
                benign_contra_obs.append(_of(*kinds))
        if len(benign_contra_obs) < len(benign_contradictions) - n_before:
            benign_contra_obs.append(_of(*eff_kinds))

    temporal_contradictions: list[str] = []
    revoked_cnt = sum(1 for h in hypotheses.values() if h.get("status") == "impossible_revoked")
    if revoked_cnt and lead_chain is None and not standalone_post_reset and not maintenance_post_reset:
        temporal_contradictions.append("credential was reset or expired before attempted use")
        comp_contra_obs.append(sorted(str(h.get("target_id")) for h in hypotheses.values()
                                      if h.get("status") == "impossible_revoked" and h.get("target_id")))

    benign_src_cnt = len(benign_sources)

    comp_title = (
        "Confirmed compromise activity"
        if (comp_obs_cnt >= 1 and comp_src_cnt >= 2 and not comp_contradictions)
        else ("Suspicious compromise activity" if comp_obs_cnt >= 1 else "Possible unauthorized attempt")
    )
    comp_conf, comp_conf_reason = _confidence_for(
        fatal_contradictions=len(comp_contradictions),
        missing_prereqs=len(comp_missing),
        observed_effects=comp_obs_cnt,
        independent_sources=comp_src_cnt,
        cov_incomplete=cov_incomplete,
        cov_reason=cov_reason,
    )
    lead_facts_disp = _fmt_list_display(lead_facts, limit=8)
    lead_fact_tail = f"; supporting context: {lead_facts_disp}" if lead_facts_disp else ""
    if lead_fact_tail and comp_obs_cnt:
        comp_conf_reason = f"{comp_conf_reason}{lead_fact_tail}"
    exp_comp = {
        "exp_id": _stable_id("EXP", "compromise", comp_obs_cnt, comp_src_cnt, len(comp_contradictions)),
        "kind": "compromise",
        "title": comp_title,
        "verdict": "candidate",
        "severity": (lead_chain["severity"] if lead_chain else (top_sev if steps else "low")),
        "confidence": comp_conf,
        "confidence_reason": comp_conf_reason,
        "observed_effects": comp_obs_cnt,
        "independent_sources": comp_src_cnt,
        "contradictions": comp_contradictions + temporal_contradictions,
        "contradiction_obs": comp_contra_obs,
        "missing_prereqs": comp_missing,
        "supporting_eps": comp_eps,
        "supporting_obs": list(lead_chain["obs_ids"]) if lead_chain else [],
        "supporting_facts": lead_facts,
        "plain_summary": (
            f"{comp_title}: {comp_obs_cnt} observed effect(s) across {comp_src_cnt} independent source(s){lead_fact_tail}"
            if comp_obs_cnt else f"Request or anomaly seen with no confirmed downstream effect{lead_fact_tail}"
        ),
        "calibration_note": CALIBRATION_NOTE,
    }

    if unlocked_post_lockout and lead_chain is None:
        benign_title = "Authorized recovery after account unlock"
    elif maintenance_post_reset and lead_chain is None:
        benign_title = "Scheduled administration or maintenance after password change"
    elif standalone_post_reset and lead_chain is None:
        benign_title = "Authorized recovery after password change"
    else:
        benign_title = "Routine or authorized operational activity"

    benign_conf, benign_conf_reason = _confidence_for(
        fatal_contradictions=len(benign_contradictions),
        missing_prereqs=len(benign_missing),
        observed_effects=benign_effects,
        independent_sources=benign_src_cnt,
        cov_incomplete=cov_incomplete,
        cov_reason=cov_reason,
    )
    if unlocked_post_lockout and lead_chain is None:
        benign_conf_reason = f"account {unlocked_post_lockout[0]['account']} was unlocked before the successful logon, no contradiction"
    elif maintenance_post_reset and lead_chain is None:
        benign_conf_reason = "post-reset logon matches established repeating maintenance schedule on usual host, no contradiction"
    ben_facts_disp = _fmt_list_display(benign_facts, limit=8)
    if ben_facts_disp and not benign_contradictions:
        benign_conf_reason = f"{benign_conf_reason}; supporting context: {ben_facts_disp}"

    exp_benign = {
        "exp_id": _stable_id("EXP", "benign", benign_effects, benign_src_cnt, len(benign_contradictions)),
        "kind": "benign",
        "title": benign_title,
        "verdict": "candidate",
        "severity": "low",
        "confidence": benign_conf,
        "confidence_reason": benign_conf_reason,
        "observed_effects": benign_effects,
        "independent_sources": benign_src_cnt,
        "contradictions": benign_contradictions,
        "contradiction_obs": benign_contra_obs,
        "missing_prereqs": benign_missing,
        "supporting_eps": [],
        "supporting_obs": [u["react_obs_id"] for u in unlocked_post_lockout if u.get("react_obs_id")],
        "supporting_facts": benign_facts,
        "plain_summary": "; ".join(benign_notes) if benign_notes else "No confirmed attack effect contradicts routine activity",
        "calibration_note": CALIBRATION_NOTE,
    }

    # Build explicit `unrelated` explanation rows & summary items for EVERY other significant chain (zero cap!)
    # Each unrelated chain carries ONLY its own supporting facts!
    unrelated_exps: list[dict] = []
    unrelated_out: list[dict] = []
    for uch in unrelated_chains:
        u_facts = list(uch.get("supporting_facts") or ())
        u_facts_disp = _fmt_list_display(u_facts, limit=8)
        u_fact_tail = f"; supporting context: {u_facts_disp}" if u_facts_disp else ""
        u_reason = f"{uch['confidence_reason']}{u_fact_tail}"
        u_summary = f"{uch['summary_line'].rstrip('.')}{u_fact_tail}." if u_fact_tail else uch["summary_line"]
        u_exp = {
            "exp_id": _stable_id("EXP", "unrelated", uch["chain_id"]),
            "kind": "unrelated",
            "title": f"Unrelated: {uch['title']}",
            "verdict": "unrelated",
            "severity": uch["severity"],
            "confidence": uch["confidence"],
            "confidence_reason": u_reason,
            "observed_effects": uch["observed_effects"],
            "independent_sources": uch["independent_sources"],
            "contradictions": [],
            "missing_prereqs": [],
            "supporting_eps": list(uch["eps"]),
            "supporting_obs": list(uch["obs_ids"]),
            "supporting_facts": u_facts,
            "plain_summary": u_summary,
            "calibration_note": CALIBRATION_NOTE,
        }
        unrelated_exps.append(u_exp)
        unrelated_out.append({
            "chain_id": uch["chain_id"],
            "title": uch["title"],
            "severity": uch["severity"],
            "confidence": uch["confidence"],
            "observed_effects": uch["observed_effects"],
            "independent_sources": uch["independent_sources"],
            "accounts": list(uch["accts_disp"]),
            "hosts": list(uch["hosts_disp"]),
            "episodes": list(uch["eps"]),
            "reason": u_reason,
            "supporting_facts": u_facts,
            "summary": u_summary,
        })

    # Rank lead vs benign strictly via explicit outranking order (zero hidden scores!)
    candidates = [exp_comp, exp_benign]
    non_elim = [c for c in candidates if not c["contradictions"]]
    for c in candidates:
        if c["contradictions"]:
            c["verdict"] = "eliminated"

    verdict = "unknown"
    lead: dict | None = None
    alternatives: list[dict] = []

    if len(non_elim) == 1:
        lead = non_elim[0]
        lead["verdict"] = "lead"
        verdict = "benign" if lead["kind"] == "benign" else "lead"
    elif len(non_elim) >= 2:
        ranked = sorted(non_elim, key=_rank_key)
        best, second = ranked[0], ranked[1]
        best_k, sec_k = _rank_key(best), _rank_key(second)
        if best_k < sec_k and (best["observed_effects"] > 0 or best["independent_sources"] >= 2):
            lead = best
            lead["verdict"] = "lead"
            verdict = "benign" if lead["kind"] == "benign" else "lead"
            for r in ranked[1:]:
                if r["observed_effects"] >= 1 or r["independent_sources"] >= 1:
                    r["verdict"] = "credible_alternative"
                    alternatives.append({
                        "kind": r["kind"],
                        "title": r["title"],
                        "reason": r["plain_summary"] or r["confidence_reason"],
                    })
                else:
                    r["verdict"] = "unsupported"
        else:
            verdict = "unknown"
            for r in ranked:
                r["verdict"] = "unknown_rival"
                if r["observed_effects"] >= 1 or r["independent_sources"] >= 1:
                    alternatives.append({
                        "kind": r["kind"],
                        "title": r["title"],
                        "reason": r["plain_summary"] or r["confidence_reason"],
                    })
    else:
        verdict = "unknown"

    if verdict == "unknown":
        a_lbl = exp_comp["title"].lower()
        b_lbl = exp_benign["title"].lower()
        if standalone_post_reset:
            sep_fact = " An independent execution or attack effect from another source linked to the post-reset session would separate them."
        elif attempt_only_obs:
            sep_fact = " Host execution or post-request confirmation logs would separate them."
        elif cov_incomplete:
            sep_fact = f" Complete logs ({cov_reason}) would separate them."
        elif revoked_cnt:
            sep_fact = " Post-reset authentication or host execution logs would separate them."
        else:
            sep_fact = " Corroborating host execution or authentication logs would separate them."
        lead_line = f"Unknown — the logs do not separate {a_lbl} from {b_lbl}.{sep_fact}"
        lead_sev = top_sev if steps else "low"
        lead_conf, lead_conf_reason = _confidence_for(
            fatal_contradictions=0, missing_prereqs=0, observed_effects=0, independent_sources=0,
            cov_incomplete=cov_incomplete, cov_reason=cov_reason, is_unknown_tie=True,
            tie_reason=f"the logs do not separate {a_lbl} from {b_lbl}",
        )
    else:
        assert lead is not None
        if lead["kind"] == "benign" and (unlocked_post_lockout or maintenance_post_reset):
            lead_line = f"{lead['title']}: {benign_notes[0]}."
        elif lead["kind"] == "compromise" and lead_chain is not None:
            lead_line = lead_chain["summary_line"]
        else:
            lead_line = f"{lead['title']}."
        lead_sev = lead["severity"]
        lead_conf = lead["confidence"]
        lead_conf_reason = lead["confidence_reason"]

    # the verdict's line stays short: its supporting facts are the episodes and tables, and what the coverage left
    # out is told once, under Scope and limits (a status line naming them was withheld whole in the digest)
    conf_core = re.sub(r"coverage incomplete \(.*\)$", "coverage incomplete",
                       lead_conf_reason.split("; supporting context:", 1)[0])
    # an unknown verdict's line already says what the logs do not separate: the status line does not repeat it
    conf_core = "" if verdict == "unknown" else f" ({conf_core})"
    status_line = f"Severity {lead_sev} · confidence {lead_conf}{conf_core} · coverage {cov_word}"

    shown_contradictions = list(lead["contradictions"]) if lead else list(comp_contradictions + temporal_contradictions)
    shown_missing = list(lead["missing_prereqs"]) if lead else list(comp_missing)

    # Preserve un-eliminated post-reset recovery explanation even when an earlier unlinked pre-reset
    # chain exists (18.97 (y)): pre-reset effects stay as their own chain, and post-reset recovery is
    # NOT eliminated unless a time-respecting path from `used_at` reaches an independent effect.
    recovery_exps: list[dict] = []
    post_reset_recovery_out: list[dict] = []
    if (standalone_post_reset or maintenance_post_reset) and lead_chain is not None:
        is_maint = bool(maintenance_post_reset and not standalone_post_reset)
        rec_verdict = "benign" if is_maint else "unknown"
        rec_title = (
            "Scheduled administration or maintenance after password change"
            if is_maint
            else "Authorized recovery after password change"
        )
        rec_summary = "; ".join(benign_notes) if benign_notes else (
            "recovery after password change with no linked post-reset attack effect"
        )
        rec_reason = (
            "post-reset logon matches established repeating maintenance schedule on usual host, no post-reset contradiction"
            if is_maint
            else "no independent attack effect reached from post-reset logon time; an execution or attack effect from another source linked to the post-reset session would separate them"
        )
        rec_exp = {
            "exp_id": _stable_id("EXP", "recovery", len(standalone_post_reset), len(maintenance_post_reset)),
            "kind": "recovery",
            "title": rec_title,
            "verdict": rec_verdict,
            "severity": "low",
            "confidence": "moderate" if is_maint else "insufficient",
            "confidence_reason": rec_reason,
            "observed_effects": len(maintenance_post_reset),
            "independent_sources": len(maintenance_post_reset),
            "contradictions": [],
            "missing_prereqs": [],
            "supporting_eps": [],
            "supporting_obs": [str(p.get("logon_obs_id") or "") for p in (standalone_post_reset + maintenance_post_reset) if p.get("logon_obs_id")],
            "supporting_facts": [],
            "plain_summary": rec_summary,
            "calibration_note": CALIBRATION_NOTE,
        }
        recovery_exps.append(rec_exp)
        post_reset_recovery_out.append({
            "verdict": rec_verdict,
            "title": rec_title,
            "reason": rec_reason,
            "summary": rec_summary,
        })
        alternatives.append({
            "kind": "recovery",
            "title": rec_title,
            "reason": rec_summary,
        })

    all_exps = candidates + recovery_exps + unrelated_exps
    exp_rows = []
    for e in all_exps:
        exp_rows.append({
            "exp_id": e["exp_id"],
            "kind": e["kind"],
            "title": e["title"],
            "verdict": e["verdict"],
            "severity": e["severity"],
            "confidence": e["confidence"],
            "confidence_reason": e["confidence_reason"],
            "observed_effects": e["observed_effects"],
            "independent_sources": e["independent_sources"],
            "contradictions_json": json.dumps(e["contradictions"]),
            "missing_prereqs_json": json.dumps(e["missing_prereqs"]),
            "supporting_eps_json": json.dumps(e["supporting_eps"]),
            "supporting_obs_json": json.dumps(e["supporting_obs"]),
            "plain_summary": e["plain_summary"],
            "calibration_note": e["calibration_note"],
            "meta_json": json.dumps({
                "unlocked_post_lockout": unlocked_post_lockout if e["kind"] in ("compromise", "benign") else [],
                "supporting_facts": list(e.get("supporting_facts") or ()),
                "contradiction_obs": [list(x) for x in (e.get("contradiction_obs") or ())],
            }, sort_keys=True),
        })

    return {
        "verdict": verdict,
        "lead": {
            "kind": lead["kind"], "title": lead["title"], "severity": lead["severity"],
            "confidence": lead["confidence"], "confidence_reason": lead["confidence_reason"],
            "observed_effects": lead["observed_effects"], "independent_sources": lead["independent_sources"],
            "supporting_facts": list(lead.get("supporting_facts") or ()),
            "supporting_eps": list(lead.get("supporting_eps") or ()),
        } if lead else None,
        "lead_line": lead_line,
        "status_line": status_line,
        "contradictions": shown_contradictions,
        "missing_prereqs": shown_missing,
        "alternatives": alternatives,
        "unrelated": unrelated_out,
        "coverage_notes": coverage_notes,
        "episode_context": episode_context,
        "unlocked_post_lockout": unlocked_post_lockout,
        "post_reset_recovery": post_reset_recovery_out,
        "accepted_hop_arrivals": accepted_hop_arrivals,
        "behaviour": beh_rows,
        "origins": origins,
        "explanations": exp_rows,
        "errors": list(bin_scan["errors"]),
    }


def persist_behaviour(db_path: str | Path, result: dict) -> dict:
    """Write path ONLY: create Stage D ev_* tables if absent and persist `ev_behaviour`,
    `ev_origin`, and `ev_explanation` transactionally into `mapper.db`. Never call on read paths."""
    con = sqlite3.connect(str(Path(db_path)), timeout=30.0)
    try:
        behaviour_schema(con)
        with con:
            return write_behaviour(con, result)
    finally:
        con.close()


def behaviour_schema(con):
    """The Stage D tables, created if absent (outside any transaction: a script commits)."""
    con.executescript(STAGE_D_SCHEMA)


def write_behaviour(con, result: dict) -> dict:
    """Replace the Stage D rows with `result`'s, in the caller's transaction (its commit or rollback decides)."""
    beh_rows = result.get("behaviour") or []
    org_rows = result.get("origins") or []
    exp_rows = result.get("explanations") or []
    for tbl in STAGE_D_TABLES:
        con.execute(f"DELETE FROM {tbl}")
    con.executemany(
        "INSERT OR REPLACE INTO ev_behaviour VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (
                str(r["beh_id"]), str(r["entity_typ"]), str(r["entity_val"]),
                str(r.get("target_typ") or ""), str(r.get("target_val") or ""),
                float(r["t"]), str(r["regime"]),
                int(r.get("prior_bins") or 0), float(r.get("prior_span_s") or 0.0),
                int(r.get("peer_count") or 0),
                int(r.get("is_novel") or 0), int(r.get("is_rare") or 0),
                int(r.get("is_periodic") or 0), int(r.get("cross_community") or 0),
                str(r.get("plain_summary") or ""), str(r.get("meta_json") or ""),
            )
            for r in beh_rows
        ],
    )
    con.executemany(
        "INSERT OR REPLACE INTO ev_origin VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (
                str(r["origin_id"]), str(r["obs_id"]), str(r["source_key"]),
                str(r.get("host") or ""), str(r.get("index_name") or ""),
                str(r.get("sourcetype") or ""), r.get("t"),
                str(r.get("event_sig") or ""), str(r.get("plane") or ""),
                str(r.get("proof_ref") or ""), int(r.get("collapsed_count") or 1),
                str(r.get("meta_json") or ""),
            )
            for r in org_rows
        ],
    )
    con.executemany(
        "INSERT OR REPLACE INTO ev_explanation VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (
                str(r["exp_id"]), str(r["kind"]), str(r["title"]), str(r["verdict"]),
                str(r["severity"]), str(r["confidence"]), str(r["confidence_reason"]),
                int(r.get("observed_effects") or 0), int(r.get("independent_sources") or 0),
                str(r.get("contradictions_json") or "[]"), str(r.get("missing_prereqs_json") or "[]"),
                str(r.get("supporting_eps_json") or "[]"), str(r.get("supporting_obs_json") or "[]"),
                str(r.get("plain_summary") or ""), str(r.get("calibration_note") or ""),
                str(r.get("meta_json") or ""),
            )
            for r in exp_rows
        ],
    )
    return {
        "ev_behaviour": len(beh_rows),
        "ev_origin": len(org_rows),
        "ev_explanation": len(exp_rows),
    }


def read_behaviour_ro(db_path: str | Path) -> dict | None:
    """Read-only accessor for Stage D tables using SQLite `?mode=ro`.
    NEVER executes DDL or writes. Returns None cleanly on legacy databases without Stage D tables."""
    dbp = Path(db_path)
    if not dbp.is_file():
        return None
    con = None
    try:
        con = sqlite3.connect(f"file:{dbp.as_posix()}?mode=ro", uri=True, timeout=5.0)
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not set(STAGE_D_TABLES).issubset(tables):
            return None
        beh = [dict(zip(
            ("beh_id", "entity_typ", "entity_val", "target_typ", "target_val", "t", "regime",
             "prior_bins", "prior_span_s", "peer_count", "is_novel", "is_rare", "is_periodic",
             "cross_community", "plain_summary", "meta_json"),
            r,
        )) for r in con.execute("SELECT * FROM ev_behaviour ORDER BY t, beh_id")]
        org = [dict(zip(
            ("origin_id", "obs_id", "source_key", "host", "index_name", "sourcetype", "t",
             "event_sig", "plane", "proof_ref", "collapsed_count", "meta_json"),
            r,
        )) for r in con.execute("SELECT * FROM ev_origin ORDER BY t, origin_id")]
        exp = [dict(zip(
            ("exp_id", "kind", "title", "verdict", "severity", "confidence", "confidence_reason",
             "observed_effects", "independent_sources", "contradictions_json", "missing_prereqs_json",
             "supporting_eps_json", "supporting_obs_json", "plain_summary", "calibration_note", "meta_json"),
            r,
        )) for r in con.execute("SELECT * FROM ev_explanation ORDER BY exp_id")]
        return {"behaviour": beh, "origins": org, "explanations": exp}
    except sqlite3.Error:
        return None
    finally:
        if con is not None:
            con.close()
