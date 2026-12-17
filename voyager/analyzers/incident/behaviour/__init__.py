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
       - Corroboration counts distinct independent sources (the sourcetype, whatever index holds it;
         else the index or the reporting `host`), NOT distinct telemetry planes (e.g., a domain controller and a VPN are both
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
                    incomplete on critical evidence (the stored evidence the chain's links and
                    the other explanations rest on); a gap elsewhere does not cap.
  - `moderate`:     0 fatal contradictions, 0 missing prerequisites, and either (>= 1 observed
                    effect on 1 source) OR (>= 2 independent origins from distinct sources).
  - `limited`:      0 fatal contradictions, but missing prerequisites exist, OR only
                    single-source non-effect/context evidence exists, OR incomplete coverage
                    limits verification (a critical gap caps strong and moderate here, the
                    reason naming what could not be checked).
  - `insufficient`: tied rivals (`unknown` verdict), all candidates eliminated, or zero
                    separating evidence.

Threshold Visibility:
  All behavioural thresholds are named constants below and listed in Scope and limits in plain
  words. None of them ever cuts evidence out of causal inference; they only decide which
  descriptive label applies.

Module map, dependency order and patch targets: docs/components/behaviour.md.
"""
from __future__ import annotations

from voyager.analyzers.incident.behaviour.thresholds import (  # noqa: F401
    BASELINE_MIN_PRIOR_BINS, BASELINE_MIN_PRIOR_SPAN_S, CALIBRATION_NOTE, COMMUNITY_MIN_SHARED_NEIGHBOURS,
    HUB_MIN_PRIOR_NEIGHBOURS, PERIODIC_JITTER_FRACTION, PERIODIC_MIN_OCCURRENCES, RARE_MAD_MULTIPLIER,
    RARE_PEER_MIN_COUNT, RATE_MAD_MULTIPLIER, RATE_MIN_PRIOR_WINDOWS, ROLE_CHANGE_MIN_PRIOR_EVENTS,
    SEQUENCE_MIN_PRIOR_TRANSITIONS, scope_criteria,
)
from voyager.analyzers.incident.behaviour.store import (  # noqa: F401
    STAGE_D_SCHEMA, STAGE_D_TABLES, behaviour_schema, persist_behaviour, read_behaviour_ro, write_behaviour,
)
from voyager.analyzers.incident.behaviour.origins import (  # noqa: F401
    _build_origins, _ep_sort_key, _independent_source_id, _infer_plane, _split_source, _stable_id,
)
from voyager.analyzers.incident.behaviour.bins import (  # noqa: F401
    _is_periodic_bins, _median_mad, _scan_bins_ro, _sparse_median_mad,
)
from voyager.analyzers.incident.behaviour.wording import _human_interval, _plain_behaviour_sentence  # noqa: F401
from voyager.analyzers.incident.behaviour.coverage import _coverage_summary  # noqa: F401
from voyager.analyzers.incident.behaviour.verdict import _confidence_for, _rank_key  # noqa: F401
from voyager.analyzers.incident.behaviour.build import build_behaviour_and_hypotheses  # noqa: F401

__all__ = [
    "BASELINE_MIN_PRIOR_BINS", "BASELINE_MIN_PRIOR_SPAN_S", "CALIBRATION_NOTE", "COMMUNITY_MIN_SHARED_NEIGHBOURS",
    "HUB_MIN_PRIOR_NEIGHBOURS", "PERIODIC_JITTER_FRACTION", "PERIODIC_MIN_OCCURRENCES", "RARE_MAD_MULTIPLIER",
    "RARE_PEER_MIN_COUNT", "RATE_MAD_MULTIPLIER", "RATE_MIN_PRIOR_WINDOWS", "ROLE_CHANGE_MIN_PRIOR_EVENTS",
    "SEQUENCE_MIN_PRIOR_TRANSITIONS", "scope_criteria",
    "STAGE_D_SCHEMA", "STAGE_D_TABLES", "behaviour_schema", "persist_behaviour", "read_behaviour_ro", "write_behaviour",
    "_build_origins", "_ep_sort_key", "_independent_source_id", "_infer_plane", "_split_source", "_stable_id",
    "_is_periodic_bins", "_median_mad", "_scan_bins_ro", "_sparse_median_mad",
    "_human_interval", "_plain_behaviour_sentence", "_coverage_summary", "_confidence_for", "_rank_key",
    "build_behaviour_and_hypotheses",
]
