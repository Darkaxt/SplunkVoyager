# Temporal evidence model (`voyager/analyzers/incident/temporal/`)

One engine turns a case into observations (what happened, when, to which entity, with which outcome), the links
between them, and the hypotheses built on them. It feeds the workspace's compromise chains, the canvas (every
observation and `context`/`mention`/`change` link) and the directed causal search (only `enables` and scoped
`precedes`), and persists its result in the `ev_*` tables of `entities/mapper.db`. The package docstring lists the
engine's invariants; the rules below are how the code keeps them.

## Module map

Dependencies run top to bottom (no cycles): a module imports only modules above it.

| Module | Owns |
| --- | --- |
| `vocab` | the engine's words: outcomes, edge kinds, `STATUS_TEXT`, scoped process/revocation/reactivation event IDs, kind sets (`_LOGON_KINDS`, `_COMPROMISE_KINDS`, ...), `is_process_event`, `revocation_kind_from_fields`, `source_clock_skew_s` |
| `principals` | accounts: parsing and short forms, `PrincipalResolver`, auth revocation kinds, lockout classification (`classify_lockout_at`, `build_auth_lockout_context`, `_AuthLockoutCollector`), `_auth_identity` |
| `observations` | one step to observations (`observations_from_step`), stable ids, occurrences (`_obs_occurrences`, `_with_proof`, `compact_occurrences`), an observation's accounts, hosts and first time |
| `validity` | whether one hop holds in time: clock skew of a pair, revocation before use, `_eval_hop_time` |
| `traversal` | the gated graph: `build_hop_context`, `hop_gate_ok`, `hop_status`, `build_gated_adj`, `reachable_from` (earliest arrival, no cutoffs) |
| `model` | `build_temporal_model`: anchor, hypotheses, chains and their statuses for the report |
| `stored` | reading the stored case read-only: `_scan_mapper_db_ro` (one pass), revocations in raw text, `_AuthProjection` (auth blocks per host and source), the exact lockout witness resolver |
| `auth_obs` | `auth_observations`: logon observations from the auth blocks, split at lockouts by their witnesses, or from account profiles when the case has none |
| `links` | `causal_links`: anchor links, observation-to-observation links through a shared entity (`enables`, scoped `precedes`, `context`), same-account follow-ons |
| `extract` | `extract_production_evidence`: the extraction in order (scan, steps, revocations, auth, credentials, process and host compromise, aliases, links, coverage) |
| `persist` | the `ev_*` tables: `EV_TABLES`, `EV_SCHEMA`, `persist_evidence`, `write_evidence`, `evidence_schema`, `read_evidence_ro` |
| `__init__` | the engine's docstring and re-exports of every name above (`__all__`) |

## Rules

- A name lives in exactly one module; siblings import it from its owner by full path. `__init__` re-exports them, so
  `from voyager.analyzers.incident import temporal; temporal.X` keeps working for workspace, behaviour, claims,
  entry, collect, logons, auth/report and the tests. Keep those names stable.
- Tests patch a name where it is looked up: in its owner's caller for calls made inside the package
  (`temporal.extract._scan_mapper_db_ro`), on the package for callers that go through it (workspace calls
  `temporal.write_evidence` and `temporal.evidence_schema`).
- Reading is read-only and one pass: `_scan_mapper_db_ro` is the only full read of a stored case; DDL and writes
  happen only on analysis write paths (`write_evidence`), never on read or render paths.
- Revocation event IDs come from one place (`_SCOPED_REVOCATION_EVENT_IDS`, `_SCOPED_REACTIVATION_EVENT_IDS`;
  `_REV_EIDS` is derived from them). Bare event IDs never count without their provider family, and a record's own
  log outranks the Windows family's default (#47): Security and System read as themselves, any other channel as its
  own name (no scoped match); with no channel, or only `ForwardedEvents`, the event's native `<Provider Name>`
  (the windows family's `provider`: only in an XML payload, the exact sibling of the one `System/EventID` classified;
  none when another System carries an EventID) decides; with neither, the family's reading stands.
- Encoded whole records (explicit Base64, URL) are prechecked on the families' shared bounded decoder's views
  (`decoded_records`), which the family reader then reuses (#45).
- A stored read error marks the evidence coverage `failed` and keeps the unread part out of enabling hops; it never
  turns into "not seen".
- No numeric caps: no hop, frontier, degree or score cutoffs. An interrupted search says "chain search was not
  finished".

## Time kinds

Every observation carries `time_kind`, one of:

| Kind | Meaning | Set by |
| --- | --- | --- |
| `point` | one time, `t0` | `observations_from_step` (step and payload observations), revocations, the anchor |
| `recurring` | several occurrences, each with its own time (`ev_obs_occ`), never collapsed to `[min, max]` | `auth_obs` (logons per host/source, lockout segments) |
| `valid_interval` | `t0` plus a bound: an expiry/TTL or a revocation (`revoked_at`) | `extract` (credentials exposed, credentials used) |
| `unknown` | no usable time; never orders anything causally | wherever `t0` is missing |

Inside the engine, readers only test for `unknown` (`model`, `_first_obs_t`); ordering otherwise uses `t0`/occurrences and the
per-source clock skew.

### A finding's own `time_kind` (ruling for slice 4i)

`observations_from_step` derives the kind from `t0` alone (`point` if `t0`, else `unknown`). When a step's finding
carries its own `time_kind` (a module finding does), `_time_kind` takes it over the derived one only when it names one
of the four kinds above and the finding's own time data supports it:

- `unknown`: always accepted. A finding may say its time is not to be trusted; it then never orders causally.
- `point`: needs `t0`.
- `recurring`: needs per-occurrence times kept per occurrence, never collapsed; a step carries none of its own, so a
  module step's `recurring` is never taken.
- `valid_interval`: needs `t0` and an explicit bound after it (`t1 > t0`; `module_step` keeps an absent `t1` absent).

Otherwise (absent, an unknown word, or a kind its own times do not support) the derived kind stays. A finding never
turns `unknown` into a timed kind without a `t0`.
