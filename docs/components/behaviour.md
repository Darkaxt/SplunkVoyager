# Behaviour, origins and competing explanations (`voyager/analyzers/incident/behaviour/`)

Stage D on top of the temporal engine: zero-lookahead behaviour rows (`ev_behaviour`), independent origins
(`ev_origin`) and competing explanations with the verdict (`ev_explanation`), plus the report's lead, status and
coverage lines. The package docstring holds the confidence rule table and the outranking order (a test reads it there).

## Module map

Dependencies run top to bottom (no cycles): a module imports only modules above it.

| Module | Owns |
| --- | --- |
| `thresholds` | the named thresholds (labels only), `CALIBRATION_NOTE`, `scope_criteria` (their plain words for Scope and limits) |
| `store` | `STAGE_D_TABLES`, `STAGE_D_SCHEMA`, `persist_behaviour`, `behaviour_schema`, `write_behaviour`, `read_behaviour_ro` |
| `origins` | `_stable_id`, `_split_source`, `_infer_plane`, `_build_origins` (forwarded copies and derived detections collapse), `_independent_source_id`, `_ep_sort_key` |
| `sequences` | run coverage and ordered per-entity histories across both stores; answer each sequence query before its minute |
| `bins` | `_scan_bins_ro` (the one read-only pass over the bin tables, `b < cutoff` only), `_median_mad`, `_sparse_median_mad`, `_is_periodic_bins` |
| `wording` | `_human_interval`, `_plain_behaviour_sentence`, `_fmt_names`, `_fmt_list_display`, `_chain_lead_sentence`, `_facts_for_chain` |
| `coverage` | `_coverage_summary` (stored coverage and unpulled sources; module coverage rows lower it), `behaviour_coverage` (plus bin read errors and unmeasured role/sequence) |
| `profile` | `collect_queries` (what to profile, what the scan must read), `profile_queries` (each query's regime, sentence and supporting facts) |
| `effects` | `compromised_hosts_of`, `unlocked_after_lockout`, `principal_resolver`, `episode_entities`, `_register_effect_origin`, `hop_context`, `confirmed_downstream`, `classify_effects`, `witnessed_adjacency`, `weigh_post_reset`, `effect_chains` |
| `verdict` | `_confidence_for`, `_rank_key`, `top_severity`, `chain_summaries`, `explain` (compromise vs benign, unrelated chains, ranking, lead/status lines, recovery, rows) |
| `build` | `build_behaviour_and_hypotheses`: the pipeline in order, and the result dict's shape |
| `__init__` | the docstring and re-exports of every name above (`__all__`) |

## Rules

- A name lives in exactly one module; siblings import it from its owner. `__init__` re-exports, so
  `from voyager.analyzers.incident import behaviour as _beh; _beh.X` keeps working. Names read from outside the package:
  `build_behaviour_and_hypotheses`, `behaviour_schema`, `write_behaviour` (workspace), `scope_criteria` (answers),
  `_coverage_summary` (the 4i module seam: module coverage rows reach the coverage word through it), and in tests also
  `persist_behaviour`, `read_behaviour_ro`, `STAGE_D_TABLES`, `CALIBRATION_NOTE`, the thresholds, `_scan_bins_ro`.
- Tests patch a name where it is looked up: `build` calls `bins._scan_bins_ro`, so patch `behaviour.bins`; workspace
  calls `_beh.write_behaviour`, so patch the package.
- Zero look-ahead: every behaviour fact for a minute reads only bins strictly before it. `_scan_bins_ro` is the only
  read of the stored case here; it is read-only (`?mode=ro`) and one pass. Writes happen only through `store` on the
  analysis write path.
- Each origin counts once as an effect; corroboration counts distinct `(index, sourcetype)` (reporting host only when
  both are unknown), never the plane or the target host.
- Chains are witnessed time-respecting paths through `temporal.hop_status`; unlinked effects stay their own
  (`unrelated`) chains. Thresholds only pick labels; no numeric caps cut evidence.
- A post-reset use is an effect only when a witnessed path from its `used_at` reaches another source's effect; a new
  host or address after the reset is a supporting anomaly, never proof.
- Confidence follows the rule table in `__init__`. A critical coverage gap (`coverage.critical_gap`: the temporal
  evidence or the behaviour bins not fully read) caps strong and moderate at limited in every chain summary, the
  compromise, benign and maintenance explanations, and the reason names what could not be checked (#48). A save
  failure alone and module coverage (case-wide, not per source) never cap; they stay on the coverage word.
