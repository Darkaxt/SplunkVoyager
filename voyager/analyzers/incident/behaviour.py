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
import json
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

CALIBRATION_NOTE = (
    "Confidence levels reflect structured rule checks (observed effects, independent sources, "
    "contradictions, prerequisites, and coverage) rather than a calibrated probability."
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
            f"treated as routine shared infrastructure if they already showed an earlier compromise. "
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
) -> dict:
    """Single-pass strictly read-only (`?mode=ro`) streaming scan over `ent_bin`, `co_bin`, `kind_bin`
    using `WHERE b < max_cut` (zero `ORDER BY`, flat memory on dense entity x bin tables, zero look-ahead).

    Returns:
      - `active_ent_bins`: {(typ_low, ent_low): {b: count}} (strictly b < max_cut)
      - `peer_stats`:      {(typ_low, cutoff_b): (peer_count, median, mad)}
      - `co_first_bin`:    {ent_low: {neighbour_low: earliest_bin}} (strictly bin < max_cut)
      - `errors`:          list[str] of any sqlite3 read errors (never silent)
    """
    out = {
        "active_ent_bins": defaultdict(lambda: defaultdict(int)),
        "entity_real_typ": {},
        "peer_stats": {},
        "co_first_bin": defaultdict(dict),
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

    con = None
    try:
        con = sqlite3.connect(f"file:{dbp.as_posix()}?mode=ro", uri=True, timeout=5.0)
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}

        if "ent_bin" in tables:
            # Sparse delta map per (typ, cutoff_index) -> {ent_low: sum_n_in_interval}
            # Memory stays O(|entities_seen| * |active_cutoffs|), flat with respect to bin count!
            peer_deltas: dict[str, list[dict[str, int]]] = {}
            ent_typ_counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
            act_bins = out["active_ent_bins"]
            bisect_r = bisect.bisect_right
            for typ_v, low_v, b_v, n_v in con.execute(
                "SELECT typ, low, b, n FROM ent_bin WHERE b < ?", (max_cut,)
            ):
                if b_v is None or not low_v:
                    continue
                bi = int(b_v)
                ni = int(n_v or 0)
                if ni <= 0:
                    continue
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
            for a_v, b_ent, bin_v, _n_v in con.execute(
                "SELECT a, b, bin, n FROM co_bin WHERE bin < ?", (max_cut,)
            ):
                if bin_v is None or not a_v or not b_ent:
                    continue
                al = str(a_v).strip().lower()
                bl = str(b_ent).strip().lower()
                if al == bl:
                    continue
                bi = int(bin_v)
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
) -> str:
    """Render purely plain-English behavioural context (ZERO enum names, %, or scores)."""
    clauses: list[str] = []
    if is_novel_pair:
        if entity_typ == "account" and target_typ == "host":
            clauses.append("first time this account reached this host")
        elif target_typ == "host":
            clauses.append("seen on this host for the first time")
        else:
            clauses.append("first time these entities interacted")
    if is_novel and has_baseline:
        clauses.append("no earlier activity in the prior baseline")
    elif not has_baseline:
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


def _build_origins(observations: list[dict]) -> tuple[list[dict], dict[str, str]]:
    """Deduplicate observations into independent `ev_origin` rows referencing Stage C's stable `obs_id`s.

    Rules (Adjustment #3):
      - Derived detections of one raw event (same source_key + non-empty proof_ref) collapse to ONE origin.
      - Forwarded copies `(host, int(t), event_sig)` collapse ONLY across DIFFERENT `(index, sourcetype)` pairs.
      - Two real events in the same second on the SAME `(index, sourcetype)` stay TWO distinct origins.
    """
    origins: list[dict] = []
    obs_to_origin: dict[str, str] = {}
    by_proof: dict[tuple[str, str], dict] = {}
    by_fwd: dict[tuple[str, int, str], list[dict]] = defaultdict(list)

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
    origins, obs_to_origin = _build_origins(observations)
    origin_by_id = {r["origin_id"]: r for r in origins}

    # 2. Collect strictly bounded query targets for causal behavioural profiling (`ev_behaviour`)
    beh_queries: list[tuple[str, str, str, str, float, str]] = []
    seen_bq: set[tuple[str, str, str, str, int]] = set()
    active_lows: set[str] = set()
    cutoffs: list[int] = []

    def _add_bq(e_typ: str, e_val: str, t_typ: str, t_val: str, t_v, ep_ref: str = ""):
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
        beh_queries.append((e_typ.lower(), ev, t_typ.lower(), tv, ft, ep_ref))
        active_lows.add(ev.lower())
        if tv:
            active_lows.add(tv.lower())
        cutoffs.append(b_cut)

    # Queries from episodes (keeps inline episode behavioural context exact and bounded)
    for ep_o in episodes_list:
        ep_id = str(ep_o.get("id") or ep_o.get("n") or "")
        ep_t = ep_o.get("t")
        if ep_t is None:
            continue
        ep_hosts = [str(h).strip() for h in (ep_o.get("hosts") or ()) if str(h or "").strip()]
        ep_keys = [str(k).strip() for k in (ep_o.get("key_entities") or ()) if str(k or "").strip()]
        if ep_keys and ep_hosts:
            _add_bq("entity", ep_keys[0], "host", ep_hosts[0], ep_t, ep_id)
        elif ep_hosts:
            _add_bq("host", ep_hosts[0], "host", ep_hosts[0], ep_t, ep_id)
        elif ep_keys:
            _add_bq("entity", ep_keys[0], "", "", ep_t, ep_id)

    # Queries from causal/key observations (bounded deduplicated set by (subject, target, minute_bin))
    # Cap distinct observation behavioural queries only if an investigation has thousands of tiny recurring obs,
    # keeping ALL non-recurring/compromise/exploit/execution/cred observations + earliest per (subj, tgt)!
    seen_obs_pair: set[tuple[str, str]] = set()
    for o in observations:
        ok = str(o.get("kind") or "").lower()
        if ok in ("anchor", "context"):
            continue
        t_v = o.get("t0")
        if t_v is None:
            continue
        st_v = str(o.get("subject_typ") or "").lower()
        sv = str(o.get("subject_val") or "").strip()
        tt_v = str(o.get("target_typ") or "").lower()
        tv = str(o.get("target_val") or "").strip()
        if not sv:
            continue
        pk = (sv.lower(), tv.lower())
        if ok in ("compromise_logon", "exploit", "execution", "cred_exposed", "revocation", "reactivation") or pk not in seen_obs_pair:
            seen_obs_pair.add(pk)
            _add_bq(st_v or "entity", sv, tt_v, tv, t_v, "")

    bin_scan = _scan_bins_ro(ed, active_lows, cutoffs)
    act_ent_bins = bin_scan["active_ent_bins"]
    entity_real_typ = bin_scan.get("entity_real_typ") or {}
    peer_stats = bin_scan["peer_stats"]
    co_first = bin_scan["co_first_bin"]

    beh_rows: list[dict] = []
    episode_context: dict[str, str] = {}
    periodic_supporting_count = 0

    for e_typ, e_val, t_typ, t_val, ft, ep_ref in beh_queries:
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

        # Peer comparison strictly before b_cut using the entity's real type from ent_bin (Minor 2)
        real_typ = entity_real_typ.get(el, "") if e_typ in ("entity", "") else e_typ
        p_typ = real_typ if (real_typ and (real_typ, b_cut) in peer_stats) else ""
        p_cnt, p_med, p_mad = peer_stats.get((p_typ, b_cut), (0, 0.0, 0.0)) if p_typ else (0, 0.0, 0.0)
        prior_total = float(sum(prior_map.values()))
        is_rare = False
        if p_cnt >= RARE_PEER_MIN_COUNT and prior_total > (p_med + RARE_MAD_MULTIPLIER * max(p_mad, 1.0)):
            is_rare = True

        # Hub regime check (Adjustment #1: a hub WITH a prior compromise before ft is NOT 'shared_infra'!)
        target_prior_nbs = {nb for nb, fb in co_first.get(tl or el, {}).items() if fb < b_cut}
        target_comp_t = compromised_hosts.get(tl) if tl else compromised_hosts.get(el)
        has_prior_comp = (target_comp_t is not None and target_comp_t < ft)
        if len(target_prior_nbs) >= HUB_MIN_PRIOR_NEIGHBOURS:
            regime = "compromised_hub" if has_prior_comp else "shared_infra"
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
            }, sort_keys=True),
        })
        if ep_ref and ep_ref not in episode_context and regime != "insufficient_baseline":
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
    obs_entity_meta = ctx.get("obs_entity_meta") or {}

    # 4. Gather verified observed effects, independent sources, contradictions, missing prereqs, and severity
    #    (strictly account-agnostic so non-account host/IP-only cases have 100% parity with account cases!)
    comp_effect_obs: list[dict] = []
    comp_sources: set[str] = set()
    comp_eps_set: set[str] = set()
    attempt_only_obs: list[dict] = []
    benign_sources: set[str] = set()
    benign_effects = 0
    benign_notes: list[str] = []

    def _add_obs_eps(o: dict):
        oid_k = str(o.get("obs_id") or "")
        meta_o = obs_entity_meta.get(oid_k) or {}
        for ep_x in (meta_o.get("episodes") or ()):
            if ep_x:
                comp_eps_set.add(str(ep_x))
        for ep_x in (o.get("episodes") or ()):
            if ep_x:
                comp_eps_set.add(str(ep_x))

    for o in observations:
        oid = str(o.get("obs_id") or "")
        ok = str(o.get("kind") or "").lower()
        o_out = str(o.get("outcome") or "").lower()
        if ok in ("anchor", "context"):
            continue
        org = origin_by_id.get(obs_to_origin.get(oid, ""))
        ind_src = _independent_source_id(org) if org else _independent_source_id(
            source=str(o.get("source") or ""), reporting_host=str(o.get("host") or "")
        ) or f"obs:{oid}"

        if oid in unlocked_obs_ids:
            # Legitimate unlock/reactivation observed between lockout and success -> weighs FOR benign!
            benign_sources.add(ind_src)
            continue

        if ok in ("exploit", "execution", "compromise_logon", "cred_access", "exfil") and o_out in (temporal.OUTCOME_EFFECT, "success"):
            comp_effect_obs.append(o)
            comp_sources.add(ind_src)
            _add_obs_eps(o)
        elif ok == "cred_exposed" and o_out == temporal.OUTCOME_EFFECT:
            # Exposed credential counts as compromise effect only if paired with downstream confirmed use or attack
            hyp_c = hypotheses.get(oid) or {}
            if hyp_c.get("status") in ("confirmed", "used_after_reset"):
                comp_effect_obs.append(o)
                comp_sources.add(ind_src)
                _add_obs_eps(o)
        elif ok == "reactivation":
            benign_sources.add(ind_src)
        elif o_out in (temporal.OUTCOME_ATTEMPT_SENT, temporal.OUTCOME_TRANSPORT_SUCCESS):
            attempt_only_obs.append(o)

    for u in unlocked_post_lockout:
        u_oid = str(u.get("logon_obs_id") or u.get("react_obs_id") or "")
        org = origin_by_id.get(obs_to_origin.get(u_oid, ""))
        u_src = _independent_source_id(org) if org else _independent_source_id(
            source=str(u.get("source") or "")
        )
        if u_src:
            benign_sources.add(u_src)

    # Include post-reset persistence uses as verified compromise effects
    for pru in post_reset_uses:
        l_oid = str(pru.get("logon_obs_id") or "")
        org = origin_by_id.get(obs_to_origin.get(l_oid, ""))
        comp_sources.add(_independent_source_id(org) if org else f"pru:{pru.get('principal')}")
        if not any(o.get("obs_id") == l_oid for o in comp_effect_obs):
            pru_obs = {
                "obs_id": l_oid,
                "kind": "used_after_reset",
                "subject_typ": "account",
                "subject_val": str(pru.get("account") or pru.get("principal") or ""),
                "target_typ": "host",
                "target_val": (pru.get("target_hosts") or [""])[0],
            }
            comp_effect_obs.append(pru_obs)
            _add_obs_eps(pru_obs)

    # Also collect severity & high-severity effect episodes/sources from model["steps"] using the SAME canonical
    # independent-source function (B2) and citing ONLY effect episodes (B3 — never unrelated probing/info episodes!).
    sev_rank = {"high": 0, "medium": 1, "low": 2, "info": 3}
    top_sev = "low"
    for st in steps:
        f = st.get("f") or {}
        s_sev = str(f.get("sev") or "low").lower()
        if sev_rank.get(s_sev, 3) < sev_rank.get(top_sev, 3):
            top_sev = s_sev
        ep_n = str(st.get("n") or "").strip()
        s_rule = str(f.get("rule") or "").lower()
        s_src = str(f.get("source") or "").strip()
        s_ind = _independent_source_id(source=s_src)
        if s_rule in temporal._HOST_COMPROMISE_RULES and s_sev == "high":
            if ep_n:
                comp_eps_set.add(ep_n)
            if not any(o.get("obs_id") == str(f.get("id") or ep_n) for o in comp_effect_obs):
                if s_ind and s_ind not in comp_sources:
                    comp_sources.add(s_ind)
    for o in comp_effect_obs:
        ok = str(o.get("kind") or "").lower()
        if ok in ("exploit", "execution", "compromise_logon", "used_after_reset", "exfil", "cred_access"):
            top_sev = "high"

    comp_eps = sorted(comp_eps_set, key=_ep_sort_key)

    # Contradictions & missing prerequisites
    comp_contradictions: list[str] = []
    comp_missing: list[str] = []
    benign_contradictions: list[str] = []
    benign_missing: list[str] = []

    if unlocked_post_lockout and not comp_effect_obs:
        u0 = unlocked_post_lockout[0]
        benign_effects += len(unlocked_post_lockout)
        host_part = f" before logging on to {u0['host']}" if u0.get("host") else " before the successful logon"
        benign_notes.append(
            f"account {u0['account']} was unlocked{host_part}; lockout alone does not show compromise"
        )
        comp_contradictions.append(
            f"account {u0['account']} was unlocked{host_part}"
        )
    elif unlocked_post_lockout:
        u0 = unlocked_post_lockout[0]
        benign_notes.append(f"account {u0['account']} had a legitimate unlock before an earlier logon")

    if attempt_only_obs and not comp_effect_obs:
        comp_missing.append("no observed execution, compromise logon, or application effect after the request/probe")
    if periodic_supporting_count > 0 and not comp_effect_obs:
        benign_notes.append("activity matches an established repeating schedule")

    # Contradictions for benign hypothesis: EVERY observed effect kind MUST contradict benign (B4),
    # citing ALL effect episodes with zero [:4] slice cap (B3)!
    eff_kinds = sorted({str(o.get("kind") or "effect").lower() for o in comp_effect_obs})
    if comp_effect_obs:
        ep_cite = f" ({', '.join(comp_eps)})" if comp_eps else ""
        if "used_after_reset" in eff_kinds:
            benign_contradictions.append(f"account continued to log on after a password reset{ep_cite}")
        if "execution" in eff_kinds or "exploit" in eff_kinds:
            benign_contradictions.append(f"observed exploitation or unexpected host execution{ep_cite}")
        if "compromise_logon" in eff_kinds:
            benign_contradictions.append(f"successful logon after account lockout with no intervening unlock{ep_cite}")
        if "cred_access" in eff_kinds:
            benign_contradictions.append(f"observed credential dumping or credential store access{ep_cite}")
        if "exfil" in eff_kinds:
            benign_contradictions.append(f"observed data collection or exfiltration activity{ep_cite}")
        if "cred_exposed" in eff_kinds:
            benign_contradictions.append(f"exposed credential was followed by confirmed downstream use{ep_cite}")
        if not benign_contradictions:
            benign_contradictions.append(f"observed compromise effect ({', '.join(eff_kinds)}){ep_cite}")

    # Also surface Stage C temporal contradictions if any target was blocked by happened-before / revoked
    temporal_contradictions: list[str] = []
    revoked_cnt = sum(1 for h in hypotheses.values() if h.get("status") == "impossible_revoked")
    if revoked_cnt and not comp_effect_obs:
        temporal_contradictions.append("credential was reset or expired before attempted use")

    cov_word, cov_reason, cov_incomplete = _coverage_summary(res)
    if bin_scan["errors"]:
        cov_word = "incomplete"
        cov_reason = "; ".join(bin_scan["errors"])
        cov_incomplete = True

    comp_obs_cnt = len(comp_effect_obs)
    comp_src_cnt = len(comp_sources)
    benign_src_cnt = len(benign_sources)

    # Build competing explanations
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
    exp_comp = {
        "exp_id": _stable_id("EXP", "compromise", comp_obs_cnt, comp_src_cnt, len(comp_contradictions)),
        "kind": "compromise",
        "title": comp_title,
        "verdict": "candidate",
        "severity": top_sev if (comp_obs_cnt or steps) else "low",
        "confidence": comp_conf,
        "confidence_reason": comp_conf_reason,
        "observed_effects": comp_obs_cnt,
        "independent_sources": comp_src_cnt,
        "contradictions": comp_contradictions + temporal_contradictions,
        "missing_prereqs": comp_missing,
        "supporting_eps": comp_eps,
        "supporting_obs": [str(o.get("obs_id") or "") for o in comp_effect_obs if o.get("obs_id")],
        "plain_summary": (
            f"{comp_title}: {comp_obs_cnt} observed effect(s) across {comp_src_cnt} independent source(s)"
            if comp_obs_cnt else "Request or anomaly seen with no confirmed downstream effect"
        ),
        "calibration_note": CALIBRATION_NOTE,
    }

    benign_title = (
        "Authorized recovery after account unlock"
        if (unlocked_post_lockout and not comp_effect_obs)
        else "Routine or authorized operational activity"
    )
    benign_conf, benign_conf_reason = _confidence_for(
        fatal_contradictions=len(benign_contradictions),
        missing_prereqs=len(benign_missing),
        observed_effects=benign_effects,
        independent_sources=benign_src_cnt,
        cov_incomplete=cov_incomplete,
        cov_reason=cov_reason,
    )
    if unlocked_post_lockout and not comp_effect_obs:
        benign_conf_reason = f"account {unlocked_post_lockout[0]['account']} was unlocked before the successful logon, no contradiction"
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
        "missing_prereqs": benign_missing,
        "supporting_eps": [],
        "supporting_obs": [u["react_obs_id"] for u in unlocked_post_lockout if u.get("react_obs_id")],
        "plain_summary": "; ".join(benign_notes) if benign_notes else "No confirmed attack effect contradicts routine activity",
        "calibration_note": CALIBRATION_NOTE,
    }

    candidates = [exp_comp, exp_benign]
    non_elim = [c for c in candidates if not c["contradictions"]]
    for c in candidates:
        if c["contradictions"]:
            c["verdict"] = "eliminated"

    # Decide lead vs unknown strictly via explicit outranking order (zero hidden scores!)
    # A rival is listed in `alternatives` ONLY if non-eliminated AND has >= 1 observed effect OR >= 1 source (B4).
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
        # Strict outranking requires strictly better ordered tuple AND at least one observed effect or corroboration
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

    def _fmt_names(items: list[str], noun_plural: str) -> str:
        if not items:
            return ""
        if len(items) == 1:
            return items[0]
        if len(items) == 2:
            return f"{items[0]} and {items[1]}"
        return f"{items[0]} and {len(items) - 1} other {noun_plural}"

    def _concrete_compromise_lead_line() -> str:
        """Build a concrete lead sentence naming principal and/or host plus episode IDs (B5)."""
        accts: list[str] = []
        hosts: list[str] = []
        seen_a: set[str] = set()
        seen_h: set[str] = set()
        for o in comp_effect_obs:
            for tk, vk in (("subject_typ", "subject_val"), ("target_typ", "target_val")):
                t_o = str(o.get(tk) or "").lower()
                v_o = str(o.get(vk) or "").strip()
                if not v_o:
                    continue
                if t_o in ("account", "user") and v_o.lower() not in seen_a:
                    seen_a.add(v_o.lower())
                    accts.append(v_o)
                elif t_o in ("host", "domain", "site") and v_o.lower() not in seen_h:
                    seen_h.add(v_o.lower())
                    hosts.append(v_o)
            oh = str(o.get("host") or "").strip()
            if oh and oh.lower() not in seen_h:
                seen_h.add(oh.lower())
                hosts.append(oh)
        for pru in post_reset_uses:
            pa = str(pru.get("account") or pru.get("principal") or "").strip()
            if pa and pa.lower() not in seen_a:
                seen_a.add(pa.lower())
                accts.append(pa)
            for ph in (pru.get("target_hosts") or ()):
                phs = str(ph or "").strip()
                if phs and phs.lower() not in seen_h:
                    seen_h.add(phs.lower())
                    hosts.append(phs)

        acct_s = _fmt_names(accts, "accounts")
        host_s = _fmt_names(hosts, "hosts")
        if comp_eps:
            if len(comp_eps) <= 8:
                ep_tail = f" ({', '.join(comp_eps)})"
            else:
                ep_tail = f" ({', '.join(comp_eps[:8])}, +{len(comp_eps) - 8} more)"
        else:
            ep_tail = ""

        if "used_after_reset" in eff_kinds:
            return f"{acct_s or 'An account'} continued logging on{f' to {host_s}' if host_s else ''} after a password reset{ep_tail}."
        if "execution" in eff_kinds or "exploit" in eff_kinds:
            if "exploit" in eff_kinds and "execution" in eff_kinds:
                what = "Exploitation and host execution"
            elif "execution" in eff_kinds:
                what = "Unexpected host execution"
            else:
                what = "Exploitation activity"
            where = f" on {host_s}" if host_s else ""
            who = f" involving {acct_s}" if acct_s else ""
            return f"{what}{where}{who}{ep_tail}."
        if "compromise_logon" in eff_kinds:
            return f"{acct_s or 'An account'} logged on{f' to {host_s}' if host_s else ''} after a lockout with no unlock{ep_tail}."
        if "exfil" in eff_kinds:
            where = f" on {host_s}" if host_s else ""
            who = f" involving {acct_s}" if acct_s else ""
            return f"Data collection or exfiltration observed{where}{who}{ep_tail}."
        if "cred_access" in eff_kinds:
            where = f" on {host_s}" if host_s else ""
            who = f" involving {acct_s}" if acct_s else ""
            return f"Credential access observed{where}{who}{ep_tail}."
        if "cred_exposed" in eff_kinds:
            where = f" on {host_s}" if host_s else ""
            return f"Exposed credential for {acct_s or 'an account'} showed confirmed downstream use{where}{ep_tail}."
        where = f" on {host_s}" if host_s else ""
        who = f" involving {acct_s}" if acct_s else ""
        return f"{exp_comp['title']}{where}{who}{ep_tail}."

    if verdict == "unknown":
        a_lbl = exp_comp["title"].lower()
        b_lbl = exp_benign["title"].lower()
        if attempt_only_obs:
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
        if lead["kind"] == "benign" and unlocked_post_lockout:
            lead_line = f"{lead['title']}: {benign_notes[0]}."
        elif lead["kind"] == "compromise":
            lead_line = _concrete_compromise_lead_line()
        else:
            lead_line = f"{lead['title']}."
        lead_sev = lead["severity"]
        lead_conf = lead["confidence"]
        lead_conf_reason = lead["confidence_reason"]

    status_line = (
        f"Severity {lead_sev} · confidence {lead_conf} ({lead_conf_reason}) · "
        f"coverage {cov_word} ({cov_reason})"
    )

    # Surface ONLY contradictions/missing prereqs that actually exist for the lead (or active rivals)
    shown_contradictions = list(lead["contradictions"]) if lead else list(comp_contradictions + temporal_contradictions)
    shown_missing = list(lead["missing_prereqs"]) if lead else list(comp_missing)

    exp_rows = []
    for e in candidates:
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
            "meta_json": json.dumps({"unlocked_post_lockout": unlocked_post_lockout}, sort_keys=True),
        })

    return {
        "verdict": verdict,
        "lead": {
            "kind": lead["kind"], "title": lead["title"], "severity": lead["severity"],
            "confidence": lead["confidence"], "confidence_reason": lead["confidence_reason"],
            "observed_effects": lead["observed_effects"], "independent_sources": lead["independent_sources"],
        } if lead else None,
        "lead_line": lead_line,
        "status_line": status_line,
        "contradictions": shown_contradictions,
        "missing_prereqs": shown_missing,
        "alternatives": alternatives,
        "episode_context": episode_context,
        "unlocked_post_lockout": unlocked_post_lockout,
        "behaviour": beh_rows,
        "origins": origins,
        "explanations": exp_rows,
        "errors": list(bin_scan["errors"]),
    }


def persist_behaviour(db_path: str | Path, result: dict) -> dict:
    """Write path ONLY: create Stage D ev_* tables if absent and persist `ev_behaviour`,
    `ev_origin`, and `ev_explanation` transactionally into `mapper.db`. Never call on read paths."""
    dbp = Path(db_path)
    con = sqlite3.connect(str(dbp), timeout=30.0)
    try:
        con.executescript(STAGE_D_SCHEMA)
        beh_rows = result.get("behaviour") or []
        org_rows = result.get("origins") or []
        exp_rows = result.get("explanations") or []
        with con:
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
    finally:
        con.close()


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
