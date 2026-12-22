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

`_short_proc` is owned by `win_match` (positionally equivalent to the copy that was here, not signature-identical:
its parameter `p` is `path: str` there, so a call by keyword `p=` would fail) and `_is_external_ip` by `logons` (a
byte-identical copy); the package re-exports both.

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

## Opening the live workspace

`?view=live` streams a read-only overview and the exact episode count, then ordered batches and a
completion line from the same snapshot. The graph uses `relations`, not the episode `links` that
remain in the normal JSON API and export. The browser only installs a complete view after the
separate Credentials found request matches its ETag. A changed report invalidates that attempt;
a truncated stream offers Retry. The conditional poll checks running jobs after opening, returning
`X-Workspace-Jobs` on a 304. Legacy views track the saved row rather than unrelated writes to the
same database. Their write time and marks distinguish content changes from metadata-only updates.
The two-minute timeout restarts on each received chunk; closing a stream is not a read failure.

The status line separates server time from the last successful visible view, in whole seconds:
`shell` to the first request, `wait` to headers on the successful attempt, `receive` for the stream
including preview and yields but excluding JSON `parse`, `details` for the matching rows, and `render`
through the next frame after layout. These are elapsed browser stages, not pure network or CPU time.

## Workspace script (`app/static/js/workspace/`)

The canvas, inspector, dock and timeline of the page and of the self-contained export. Split from one 6262-line
`workspace.js` (one strict IIFE) in refactor slice 4g; the code moved verbatim, as line ranges, in file order.

| Part (load order) | Owns |
| --- | --- |
| `core` | DOM and SVG builders (`el`, `svgEl`, `$`, `$$`), time and number formatting, client-side event interpretation (`clientInterpretEvent`, `WIN_EV_NAMES`, `LINUX_SYSCALLS`) |
| `state` | entity colours and palette groups, `META`/`OFFLINE`/`SLUG`, the state object `S`, undo/redo, saved positions |
| `graph` | `buildGraph` from the snapshot, `synthRelations` for old snapshots, visibility, edge bundling, focus filtering |
| `layout` | `runLayout` presets, camera and geometry (`fitGraph`, `worldToScreen`) |
| `overlays` | vector icons, log-source areas, compromise-chain computation and overlay |
| `canvas` | `renderCanvas`, hit testing, selection with cross-pane sync, `wireCanvas` |
| `menus` | drop-and-expand popover with live expansion, context menus, toolbar button state, `setStatus` |
| `palette` | left sidebar palette and log sources, graph filters popover |
| `inspector` | right sidebar context inspector |
| `dock` | dock tabs, answer cards, assessment panel, attack chain |
| `dock-events` | claims with witnesses, key events, HTTP and PowerShell tabs |
| `dock-creds` | Kerberos and credentials tabs |
| `dock-entities` | account drilldown, entities tab |
| `timeline` | multi-lane timeline, playhead, episode stepping, baseline drawer |
| `controls` | splitters, toolbar wiring |
| `live` | snapshot loading, live polling and the boot code; it runs last |

- The order lives in one place, `pages.WS_JS`. The page loads the parts in that order as plain scripts (each
  starts with `"use strict";`); their top-level names share the page's global scope, as they shared the IIFE's
  scope before (no other script on the page declares globals: `main.js` keeps its own in `window.Voyager`).
- Only the last part runs code at load. The other parts declare functions and constants; a top-level constant's
  initializer may use only names of an earlier part (today they use `$` of `core`).
- The export inlines `pages.workspace_js()`: the parts after their `"use strict"` line, joined in order inside the
  original strict IIFE. It is byte-identical to the old `workspace.js`; tests read the script through it.
- A new part goes into `WS_JS` (page and export follow); a new top-level name must not clash with a name of
  another part or a `window` property.
