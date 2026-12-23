"""Temporal Evidence Model (Stage C): unified production evidence store and dual-projection causal engine.

ONE engine drives:
  - Report / workspace compromise chains (`workspace._compute_compromise_chains`),
  - Permissive canvas projection (retains all observations and `context`/`mention`/`change` links),
  - Constrained directed causal inference (traverses ONLY directed `enables` and explicitly scoped
    `precedes` edges; never `context`, `mention`, `change`, `same_entity`, unscoped co-occurrence, or
    reverse edges), and
  - Persisted `ev_*` SQLite tables (`ev_obs`, `ev_obs_occ`, `ev_alias`, `ev_link`, `ev_hypothesis`) in
    `entities/mapper.db` (DDL/writes on analysis write paths ONLY; zero DDL on read/render paths).

Core invariants:
  - Time kinds: `point`, `recurring` (per-occurrence times in `ev_obs_occ`, never collapsed `[min, max]`),
    `valid_interval` (bounded validity with TTL / revocation), and `unknown` (never orders causally).
  - Per-source clock uncertainty (`source_clock_skew_s`): same source has 0s skew; cross-source events
    whose uncertainty intervals overlap yield "order unclear (clocks overlap)", never "shown by the logs".
  - Real revocation / TTL bounds: password reset, account disable, lockout, and logoff events read
    generically through family canonical fields attach `revoked_at` to matching credentials/sessions so
    post-revocation use yields "credential was reset/expired before use".
  - Shared infrastructure without degree thresholds: a host/proxy bridges from account A to another
    account B ONLY when that host has a compromise or credential-access observation strictly before
    B's exposure or use (no `acct_deg > N` cap).
  - Scoped `precedes` only: `precedes` requires an explicit scope (`session`, `credential`, or
    compromised `host`); unscoped co-occurrence is `context`.
  - Provider/family-scoped process event IDs (never bare ambiguous IDs such as "1").
  - Distinct transport success (`transport_success`) vs. observed effect (`effect`).
  - Mixed `sent`/`ran` steps split into separate observations.
  - Exact earliest-arrival search with no hop, frontier, or score cutoffs (and plain-words reporting
    "chain search was not finished" if explicitly interrupted).
"""
from __future__ import annotations

from voyager.analyzers.incident.temporal.vocab import (  # noqa: F401
    OUTCOME_EFFECT, OUTCOME_TRANSPORT_SUCCESS, OUTCOME_ATTEMPT_SENT, OUTCOME_FAILED, OUTCOME_INFO, OUTCOME_UNKNOWN,
    INFERENCE_EDGE_KINDS, NON_CAUSAL_EDGE_KINDS, NON_ENABLING_OUTCOMES, VALID_PRECEDES_SCOPES,
    DEFAULT_SOURCE_CLOCK_SKEW_S, STATUS_TEXT, _SCOPED_PROCESS_EVENT_IDS, _SCOPED_REVOCATION_EVENT_IDS,
    _SCOPED_REACTIVATION_EVENT_IDS, _REV_EIDS, _PASSWORD_RESET_KINDS, _PASSWORD_INVALIDATING_KINDS,
    _TEMP_BLOCK_KINDS, _REACTIVATION_KINDS, _TOKEN_SESSION_REV_KINDS, _LOGON_KINDS, _REV_PRECHECK_TOKENS,
    _has_rev_token, _REVOCATION_ACTION_RE, _HOST_PROCESS_RULES, _HOST_COMPROMISE_RULES, _PROCESS_CATS,
    _NEGATIVE_OUTCOMES, _LOGON_ANALYSER_RULES, _COMPROMISE_KINDS, _normalize_provider_family, is_process_event,
    _WINDOWS_LOGS, revocation_kind_from_fields, source_clock_skew_s,
)
from voyager.analyzers.incident.temporal.principals import (  # noqa: F401
    _LOCAL_DOMAIN_MARKERS, _LOCAL_BARE_ACCTS, _IGNORED_DOMAINS, _IGNORED_ACCTS, _bare_acct, _host_short,
    _parse_account_parts, PrincipalResolver, auth_event_revocation_kind, _cached_auth_revocation, _auth_revocation,
    classify_lockout_at, build_auth_lockout_context, _AuthLockoutCollector, _auth_identity,
)
from voyager.analyzers.incident.temporal.observations import (  # noqa: F401
    _seen_channel, _pattern_span, _time_kind, observations_from_step, _stable_obs_id, compact_occurrences, _canon_ent_str,
    _canon_val, _obs_host_context, _obs_accounts, _obs_hosts, _obs_occurrences_with_proof, _obs_occurrences,
    _is_successful_logon_obs, _first_obs_t, _norm_session_id,
)
from voyager.analyzers.incident.temporal.validity import (  # noqa: F401
    _pair_clock_skew, _check_revocation_at, _eval_hop_time,
)
from voyager.analyzers.incident.temporal.traversal import (  # noqa: F401
    _link_scope, build_hop_context, hop_gate_ok, hop_status, build_gated_adj, reachable_from, Covered,
)
from voyager.analyzers.incident.temporal.model import (  # noqa: F401
    build_temporal_model,
)
from voyager.analyzers.incident.temporal.stored import (  # noqa: F401
    _extract_rev_from_raw, _add_to_bucket, _AuthProjection, _scan_mapper_db_ro, _AuthWitnessResolver,
    _make_auth_witness_resolver,
)
from voyager.analyzers.incident.temporal.auth_obs import (  # noqa: F401
    _preferred_spelling, auth_observations,
)
from voyager.analyzers.incident.temporal.links import (  # noqa: F401
    causal_links, written_out,
)
from voyager.analyzers.incident.temporal.extract import (  # noqa: F401
    extract_production_evidence,
)
from voyager.analyzers.incident.temporal.persist import (  # noqa: F401
    EV_TABLES, EV_SCHEMA, persist_evidence, evidence_schema, write_evidence, read_evidence_ro,
)

__all__ = [
    "OUTCOME_EFFECT", "OUTCOME_TRANSPORT_SUCCESS", "OUTCOME_ATTEMPT_SENT", "OUTCOME_FAILED", "OUTCOME_INFO",
    "OUTCOME_UNKNOWN", "INFERENCE_EDGE_KINDS", "NON_CAUSAL_EDGE_KINDS", "NON_ENABLING_OUTCOMES",
    "VALID_PRECEDES_SCOPES", "DEFAULT_SOURCE_CLOCK_SKEW_S", "STATUS_TEXT", "_SCOPED_PROCESS_EVENT_IDS",
    "_SCOPED_REVOCATION_EVENT_IDS", "_SCOPED_REACTIVATION_EVENT_IDS", "_REV_EIDS", "_PASSWORD_RESET_KINDS",
    "_PASSWORD_INVALIDATING_KINDS", "_TEMP_BLOCK_KINDS", "_REACTIVATION_KINDS", "_TOKEN_SESSION_REV_KINDS",
    "_LOGON_KINDS", "_REV_PRECHECK_TOKENS", "_has_rev_token", "_REVOCATION_ACTION_RE", "_HOST_PROCESS_RULES",
    "_HOST_COMPROMISE_RULES", "_PROCESS_CATS", "_NEGATIVE_OUTCOMES", "_LOGON_ANALYSER_RULES", "_COMPROMISE_KINDS",
    "_WINDOWS_LOGS",
    "_normalize_provider_family", "is_process_event", "revocation_kind_from_fields", "source_clock_skew_s",
    "_LOCAL_DOMAIN_MARKERS", "_LOCAL_BARE_ACCTS", "_IGNORED_DOMAINS", "_IGNORED_ACCTS", "_bare_acct",
    "_host_short", "_parse_account_parts", "PrincipalResolver", "auth_event_revocation_kind",
    "_cached_auth_revocation", "_auth_revocation", "classify_lockout_at", "build_auth_lockout_context",
    "_AuthLockoutCollector", "_auth_identity", "_seen_channel", "_pattern_span", "_time_kind", "observations_from_step",
    "_stable_obs_id", "compact_occurrences", "_canon_ent_str", "_canon_val", "_obs_host_context", "_obs_accounts",
    "_obs_hosts", "_obs_occurrences_with_proof", "_obs_occurrences", "_is_successful_logon_obs", "_first_obs_t",
    "_norm_session_id", "_pair_clock_skew", "_check_revocation_at", "_eval_hop_time", "_link_scope",
    "build_hop_context", "hop_gate_ok", "hop_status", "build_gated_adj", "reachable_from", "Covered", "build_temporal_model",
    "_extract_rev_from_raw", "_add_to_bucket", "_AuthProjection", "_scan_mapper_db_ro", "_AuthWitnessResolver",
    "_make_auth_witness_resolver", "_preferred_spelling", "auth_observations", "causal_links", "written_out",
    "extract_production_evidence", "EV_TABLES", "EV_SCHEMA", "persist_evidence", "evidence_schema",
    "write_evidence", "read_evidence_ro",
]
