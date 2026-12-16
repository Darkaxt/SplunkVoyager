# Investigation workspace (`voyager/analyzers/incident/workspace/`)

The workspace backend: one structured snapshot of an analysis in `entities/mapper.db` (tables `ws_snapshot`,
`ws_baseline`) that feeds the entity canvas, the timeline, the report pane, the self-contained HTML export and the
printable report. `snapshot()` builds it, `save()` writes it with the report and the Credentials found rows, the
read-only readers serve the web app, the digest and the printable report. Split from one 4929-line module in
refactor slice 4f; the code moved verbatim.

## Module map

Dependencies run top to bottom (no cycles): a module imports only modules above it.

| Module | Owns |
| --- | --- |
| `labels` | entity type of a value (`infer_type`), key entities a value names (`keys_named`), K-placeholder patterns (`_K_PLACEHOLDER_RE`, `_K_IN_LABEL_RE`, `_is_k_placeholder`), `_NUM_ARRAY_RE`, `_clean_who_text`, `_short_list`, `_fmt_utc_short` |
| `interpret` | a raw record to one readable line plus fields: `_interpret_event` (families), `_interpret_json_event` (IDS, auditd, cloud API/OCSF, generic JSON), auditd argv decoding, embedded Base64 in shell commands, `_WIN_EVENTS` |
| `episode_view` | one episode as shown: `_ep_headline`, `_ep_summary`, `_structured_kinds`, `_structured_detections`, `_all_indicators`, `_structured_actions` |
| `accounts` | account spellings (`_bare_acct`, `_same_acct`), account activity in the stored logs, `_account_profiles` |
| `answers` | `_structured_answers` |
| `assessment` | tiers and host rule sets, `_AUTH_SRC_HINT`, `_assess_exposure_and_compromise` (exposure versus compromise, blast radius) |
| `chains` | `_compute_compromise_chains` from the temporal model, `_chain_status_label` |
| `commands` | targets named by commands, `_correlate_commands_and_ids` |
| `relations` | `creds_payload` (Credentials found rows), `_sources_graph`, `_build_relations` |
| `narrative` | `what_happened_narrative` |
| `assemble` | `snapshot`, `VERSION`, `episode_key` |
| `store` | `SCHEMA`, connections (`_connect` for writes, `_connect_ro` read-only), `save`, `read`, `read_creds`, `read_bundle`, `read_report`, report and workbook stamps, `mark`, `clear` |
| `__init__` | the module docstring (security invariant) and re-exports of every name above |

`_short_proc` is owned by `win_match` and `_is_external_ip` by `logons` (they were byte-identical copies here);
the package re-exports both.

## Rules

- A name lives in exactly one module; siblings import it from its owner. `__init__` re-exports every name, so
  `from voyager.analyzers.incident import workspace; workspace.X` keeps working for the routes, the workbench
  services, `incident.analyze`, `rebuild`, the digest and the tests.
- Names other modules read: `pdf_report` imports `_K_PLACEHOLDER_RE`, `_K_IN_LABEL_RE`, `_is_k_placeholder`,
  `_NUM_ARRAY_RE` and `_clean_who_text` from the package path; tests import `_AUTH_SRC_HINT`. Keep them stable.
- Tests patch a name where it is looked up. Callers outside the package go through the package (`workspace.read`,
  `workspace.snapshot`), so patching the package works for them; a call inside the package uses the owner's name,
  so patch the owner (`workspace.store._connect_ro`).
- The digest's report words (`digest._report_words`) read the string literals of every module of this package:
  a new module here is read without change there.
- Reading never writes: the readers open `mapper.db` with `_connect_ro` (no DDL, no write lock); only `save`,
  `mark`, `mark_workbook` and `clear` write.
- No clear credential value in `snapshot`: only `creds_clear` and the report's Credentials found table hold them.
