# Stage 7: findings lists and polling at scale, Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans (chosen: native, inline) to implement
> this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A network run's findings, the legacy query results and the investigation polling stay cheap in CPU and
RAM however large a run is, with every item reachable, and Release 4 investigations and app databases still work.

**Architecture:** Findings become one JSON record per line per list under `network/<run>/findings/` with a small
`summary.json` written last; the page and the full lists are read by streaming with offset/limit (large files in
the existing low-priority worker, answered asynchronously). Legacy query results move to a rows table read in
pages. The attack store's group figures come from one aggregation per side. Investigation polling gets an ETag
built from file stat signatures. The Payload Analyzer's quadratic IOC regexes are fixed upstream and re-vendored.

**Tech Stack:** Python 3.11 standard library, Flask, SQLite, vanilla JS (no build step), openpyxl (write-only).

**Spec:** `docs/MATURATION.md`: H3-H5 (section H), C1-C5 (section C), U1 (section U); stage row 7.

## Global Constraints

- AppLocker-compatible: Python only, no new native dependency; low-mid end laptop friendly (stream, never load a
  whole large file in the web server).
- No count caps (N): paging and collapsing are fine; every item stays reachable.
- U1: readers accept every earlier released layout (Release 4 `findings.json`, Release 4 app DB with results as
  one JSON string); new layouts carry a version; conversion is offered, not forced (H5); nothing deletes
  investigation data except a re-analysis the owner confirmed.
- Never touch the real `data/`; tests run through `t.sh` (pipeline gate); one commit per task on `maturation`.
- Public repo: no corporate names, hosts or data; the anonymiser stays default-deny.

## Review Focus

- A findings list of millions of lines: the investigation page and each page of a list never block a server
  thread on the whole file; a loading list says so and retries, it never waits 30 minutes.
- The blocklist edited while a run is shown: hidden/kept counts and pages follow the new blocklist without
  rewriting any findings file.
- A Release 4 investigation (only `findings.json`, indent 1) and a Release 4 app DB (results JSON with inline rows):
  the page, the lists, the execution page and the XLSX export show everything as before; Convert leaves an
  identical view.
- A re-analysis replacing findings while the page polls: the page never shows a mix of old and new lists as final
  (summary.json is the completeness marker).
- Polling: a 304 is never answered while something the payload shows has changed (a job's log or progress, a
  findings worker finishing, settings, an analyzer output appearing).

---

### Task 1: H3/H5 findings layout (writer, streaming reader, legacy reader, conversion)

**Files:**
- Create: `voyager/findings_store.py`
- Modify: `voyager/network/report.py` (`iocs`), `voyager/network_stream.py:307`, `app/services/workbench.py`
  (reanalysis argv, impact list), `voyager/findings_worker.py`
- Test: `tests/test_findings_store.py`, fixture `tests/fixtures/release4/findings.json` (indent 1, Release 4 shape)

**Interfaces:**
- Produces:
  - `findings_store.LISTS = ("sources", "callbacks", "targets", "credentials")`; `VERSION = 1`
  - `findings_store.write(fdir: Path, res: dict) -> None`: removes `summary.json` first, writes each list as
    `<list>.jsonl` (via `.tmp` + replace), then `summary.json` = `{"version", "categories", "counts": {list: n},
    "credential_sites": [every distinct site, in order]}`.
  - `findings_store.location(nd: Path) -> ("dir", path) | ("legacy", path) | None`: `findings/summary.json` wins
    over `findings.json`.
  - `findings_store.page(nd, bl, which, offset, limit) -> {"rows", "total", "offset"}` for `which` in
    `sources | callbacks | hidden-sources | hidden-callbacks`: one streamed pass, hidden decided by `bl.match`
    now (hidden rows carry `rule`); legacy: from the whole loaded file (worker only).
  - `findings_store.overview(nd, bl, n) -> dict`: same keys as today's `findings_worker.page` (`categories`,
    `sources`, `sources_total`, `callbacks`, `callbacks_total`, `hidden`, `hidden_total`, `credentials_total`,
    `credential_sites`) plus `"layout": "dir" | "legacy"`.
  - `findings_store.convert(nd) -> dict`: legacy `findings.json` → `findings/` (summary written last), then
    `findings.json` renamed `findings.json.bak` (the one-time backup, U1); returns the new overview counts.
  - `report.iocs(analysis_path, out)`: `out` is the findings folder; an `out` ending in `.json` (a Release 4 job's
    stored argv) means its sibling `findings/` folder; a stale `findings.json` beside it is removed after the new
    summary is written (the re-analysis confirmation already says it is replaced).
  - `findings_worker.overview(nd, bl, n)` and `findings_worker.page(nd, bl, which, offset, limit)` delegate to
    findings_store (run in the worker process).

- [ ] **Step 1: Write the failing tests** in `tests/test_findings_store.py`:
  `test_iocs_writes_lists_and_summary_last` (a small analysis fixture → `findings/` holds the four `.jsonl` and
  `summary.json`; `summary["version"] == 1`; counts equal line counts; no `findings.json`);
  `test_page_streams_offset_limit_and_hidden_follow_the_blocklist` (1 200 sources, a blocklist hiding every
  10.9.x address: pages 0/500/1000 of `sources` concatenate to the kept list in order; `hidden-sources` rows carry
  `rule`; a second Blocklist with no rules → nothing hidden, same files untouched (mtimes equal));
  `test_release4_findings_json_reads_the_same` (the Release 4 fixture: overview and every page equal the old
  `findings_worker.page`/`one_list` results computed from the fixture);
  `test_convert_keeps_the_view_and_a_backup` (overview and pages before == after; `findings.json.bak` exists;
  `location` is `dir`);
  `test_missing_summary_means_not_ready` (lists present, no summary → `location` is None);
  `test_reanalysis_argv_from_release4_writes_the_folder` (`iocs(a, nd/"findings.json")` → `nd/findings/summary.json`).
- [ ] **Step 2: Run** `t.sh 1024 "S7 T1 RED" tests/test_findings_store.py`. Expected: FAIL (no module
  `findings_store`).
- [ ] **Step 3: Implement** findings_store and the writer change; callers in network_stream and the workbench
  reanalysis step pass the `findings` folder; `impact("reanalyze")` lists `findings/` too.
- [ ] **Step 4: Run** the new tests plus `tests/test_network_package.py tests/test_network_stream*.py
  tests/test_workbench*.py`. Expected: PASS.
- [ ] **Step 5: Commit** "Stage 7 T1: findings written one record per line per list (H3), Release 4 findings.json
  still read and convertible (H5)".

### Task 2: C1 findings served in pages, never a blocking wait

**Files:**
- Modify: `app/services/workbench.py` (`findings_page`, `findings_list` → `findings_rows`, new `convert_findings`),
  `app/routes/workbench.py:445`, `app/static/js/workbench.js` (findings section, ~297-376)
- Test: `tests/test_findings_paging.py`, `tests/test_page_scripts.py` (if it pins globals)

**Interfaces:**
- Consumes: Task 1 `overview`, `page`, `convert`, `location`.
- Produces:
  - `wb.findings_page(nd, bl)`: overview with `FINDINGS_TOP = 50` rows per list; new layout read in the server when
    the run's lists total ≤ `FINDINGS_SYNC_BYTES`, otherwise in the worker (`{"loading": True, "size"}` until ready),
    as today; cache key = stat of `summary.json` (or `findings.json`) + the blocklist.
  - `wb.findings_rows(slug, jid, which, offset, limit) -> {"rows", "total", "offset"} | {"loading": True}`:
    `limit` ≤ `FINDINGS_PAGE = 500`; large files go to the worker with `apply_async` and are answered
    `{"loading": True}` until ready (results cached by key + which + offset + limit); never `.get(timeout=…)`.
  - Route `GET /api/inv/<slug>/network/<jid>/findings/<which>?offset=&limit=` returns that dict.
  - `wb.convert_findings(slug, jid)` + route `POST /api/inv/<slug>/network/<jid>/findings/convert` (runs in the
    worker; answers `{"loading": True}` while converting); the overview carries `layout` so the page shows
    "Convert to the new findings layout" for legacy runs.
  - JS: "Show all N" opens a paged view: 500 per page, "Rows a-b of N", Previous/Next, retry every 2 s while the
    answer is `loading`; hidden lists the same. `fullLists` goes.
- [ ] **Step 1: Failing tests**: `test_list_page_answers_loading_then_rows_without_waiting` (patch
  `FINDINGS_SYNC_BYTES = 0`, a fake pool whose job is not ready → first call returns `{"loading": True}` at once;
  ready → rows); `test_pages_cover_every_item_once` (route, offsets 0/500/1000 over 1 200 sources);
  `test_limit_is_clamped_to_the_page_size`; `test_convert_route_turns_a_legacy_run_into_the_folder_layout`.
- [ ] **Step 2: Run** → FAIL (route ignores offset; `findings_rows` missing).
- [ ] **Step 3: Implement**; JS edits through a python script (security hook on innerHTML edits).
- [ ] **Step 4: Run** the new tests and `tests/test_page_scripts.py tests/test_workbench*.py` → PASS; check the
  page in the isolated harness (a seeded run with 1 200 sources and a legacy run: paging, hidden lists, Convert),
  no console error.
- [ ] **Step 5: Commit** "Stage 7 T2: findings lists paged by the server, no request waits for a whole list (C1)".

### Task 3: H4/H5 legacy query results stored as rows; app DB versioned (U1)

**Files:**
- Modify: `app/models/database.py` (schema, `user_version`, `update_status`, `_decode_results`, new row API),
  `app/routes/api.py` (execute cached hit, refresh, XLSX export, new rows/export/convert routes),
  `app/routes/views.py` (`execution_detail`, debug endpoint), `app/templates/execution_detail.html:137`,
  `app/static/js/execution_detail.js`, `app/static/js/query.js` (~402, ~900)
- Test: `tests/test_query_rows.py`, fixture: a Release 4 app DB built by a helper from the Release 4 schema SQL

**Interfaces:**
- Produces:
  - Table `query_result_rows(definition_id INTEGER, seq INTEGER, row TEXT, PRIMARY KEY (definition_id, seq)) WITHOUT
    ROWID`; `PRAGMA user_version = 1` set by `init_db` (0 = Release 4; a version above 1 is refused with a clear
    error, as `check_version` does).
  - `QueryDefinition.update_status(id, status, results)`: when `results` holds a `rows` list, the rows go to the
    table (old rows of the definition deleted) and the column keeps `results` without `rows` plus
    `"row_count": n, "rows_table": true`, in one transaction. Moving to `running` deletes the rows.
  - `QueryDefinition.rows(id, offset, limit) -> list`, `QueryDefinition.iter_rows(id)` (chunks of 1 000),
    `QueryDefinition.row_count(id)`; a Release 4 definition (inline `rows`, no `rows_table`) is served from its
    decoded JSON.
  - `QueryDefinition.convert_results(id) -> bool` (inline rows → table, H5); route
    `POST /api/query/definition/<id>/convert`.
  - `GET /api/query/definition/<id>/rows?offset=&limit=` (limit ≤ 1 000) → `{"fields", "rows", "offset", "total"}`.
  - `GET /api/query/execution/<id>/export/json` and `/export/tsv`: streamed responses of every row; the XLSX export
    iterates `iter_rows`.
  - API answers (cached hit, run, refresh) carry `results` = meta + the first 1 000 rows + `row_count`; the
    execution page embeds meta + first page and pages the rest (Prev/Next, "Rows a-b of N", filtering/sorting say
    "this page"); Copy and JSON export use the server exports.
- [ ] **Step 1: Failing tests**: `test_completed_results_are_stored_as_rows_and_paged`;
  `test_release4_inline_results_still_page_and_export` (Release 4 DB: page, XLSX rows, JSON export equal the
  inline rows); `test_convert_moves_inline_rows_and_keeps_the_view`; `test_init_db_sets_user_version_and_refuses_newer`;
  `test_rerun_clears_old_rows`; `test_execution_page_embeds_only_the_first_page` (5 000 rows → the page HTML holds
  1 000 rows and the total).
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the new tests and `tests/test_app_db.py tests/test_xlsx*.py tests/test_api*.py
  tests/test_page_scripts.py` → PASS; check the execution page in the isolated harness with a seeded definition.
- [ ] **Step 5: Commit** "Stage 7 T3: query results stored as rows and paged; app database versioned (H4, U1)".

### Task 4: C3 group figures from one aggregation per side

**Files:** Modify `voyager/attack_store.py` (`ring`); Test `tests/test_attack_store_ring.py`

**Interfaces:** `ring(db, log)` unchanged; `node_fig` rows identical.
- [ ] **Step 1: Failing test** `test_ring_runs_one_query_per_side_with_the_same_figures`: build a store from the
  existing network fixture; compute the expected `node_fig` with a copy of the per-node queries kept in the test;
  assert equal, and (via `db.set_trace_callback`) that no statement in `ring` runs once per group node (count of
  statements touching `grp` ≤ 4).
- [ ] **Step 2: Run** → FAIL on the statement count.
- [ ] **Step 3: Implement**: compute each group node's leaves in Python; temp tables `srcset_node(srcset, node)`
  (DISTINCT, via `srcset_ip`) and `site_node_leaf(site, node)`; one `GROUP BY node` per side over `grp` joined to
  `payload` (`attack = 1`); level and members from the leaves as now; group nodes with no rows get `0, NULL...`
  exactly as the per-node query returned (`count` 0, `sum` NULL).
- [ ] **Step 4: Run** the test and `tests/test_attack_*.py` → PASS.
- [ ] **Step 5: Commit** "Stage 7 T4: attack store group figures from one aggregation per side (C3)".

### Task 5: C2 characterization and C5 polling ETag

**Files:** Modify `app/services/workbench.py` (new `investigation_etag`), `app/routes/workbench.py:353`,
`app/static/js/workbench.js` (`refresh`/`api` call for the investigation); Test `tests/test_polling_etag.py`,
`tests/test_attack_map_store_only.py`

**Interfaces:**
- `wb.investigation_etag(slug) -> str | None`: sha1 over the stat (mtime_ns, size) of `investigation.json`; each
  `jobs/<id>/` `job.json` and `log.txt`; the files matched by a running/interrupted job's progress globs and the
  liveness of each running/waiting job's pid; each `network/<id>/` top-level entry and `findings/` entry; the
  entities outputs listed in `get_investigation` and `entities/case.json`; `settings.json`; the `analyzer_path`
  folder's entries. `None` while any findings overview of the investigation is loading.
- Route: GET with `If-None-Match` equal to the current tag → 304, empty body; otherwise the payload with `ETag`
  (no tag while loading) and `Cache-Control: no-store`. JS keeps the last render on 304.
- [ ] **Step 1: Failing tests**: `test_unchanged_investigation_answers_304`; `test_each_change_gives_a_new_tag`
  (subtests: job.json rewritten, log appended, a progress manifest touched, settings saved, a findings summary
  written, an analyzer output created, a running job's pid dying); `test_no_tag_while_findings_load`;
  C2: `test_map_served_from_attack_db_alone` (a run folder holding only `attack.db` built from the fixture: map
  summary and a detail route answer 200 with the store's figures).
- [ ] **Step 2: Run** → the ETag tests FAIL; the C2 test is expected to PASS at once (characterization: C2 is
  already met; ledger it).
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the tests, `tests/test_workbench*.py tests/test_page_scripts.py` → PASS; harness: the page
  polls, gets 304s while idle and updates when a job file changes.
- [ ] **Step 5: Commit** "Stage 7 T5: investigation polling answers 304 when nothing changed (C5); map served from
  attack.db (C2)".

### Task 6: C4 linear IOC patterns upstream, re-vendored

**Files:** upstream `Darkaxt/payload-analyzer` `payload_analyzer.py` (~2243 `ent`, `main_re` url, `sub` ~2296),
its tests; here `payload_analyzer/` (vendored copy, `UPSTREAM_COMMIT`)

**Interfaces:** the sanitizer's output is unchanged for every input.
- [ ] **Step 1: Failing tests upstream**: `test_ioc_patterns_are_linear` (200 KB inputs of long `a.a.a...`,
  `aaaa...@`, `a+a+...://` shapes each under 2 s); `test_sanitize_output_unchanged` (old vs new on a corpus:
  the test-suite samples plus generated emails/URLs/IPs next to prefixes).
- [ ] **Step 2: Run** → the timing test FAILS.
- [ ] **Step 3: Implement**: email prefixed with `(?<![\w.+-])`; url alternative
  `(?P<url>(?<![\w+.-])(?P<pre>[\d_+.-]*)[A-Za-z][\w+.-]*://[^\s<>"']*)`, its handler sanitizes `pre` with the
  entity pass and handles the rest as before.
- [ ] **Step 4: Run** upstream suite → PASS; scan the diff for incident names and AV tokens; commit as Darkaxt,
  release (`gh release create vX.Y.Z`), comment on XSoar-MDR#35; re-vendor here (update `UPSTREAM_COMMIT`), run
  `payload_analyzer/tests` and `tests/test_network*.py`.
- [ ] **Step 5: Commit** "Stage 7 T6: Payload Analyzer vX.Y.Z re-vendored: IOC patterns linear (C4)".

### Closure

Full suite through the gate; `data/` unchanged; whole-branch review (fresh Opus reviewer, Review Focus above,
ledger rulings); one fix pass; MATURATION row 7 and "Stage 7 evidence"; secret scan; push; **Release 4.1** merge
to `main` with notes listing Stages 5-7, their rulings, deferred minors and migrations (app DB `user_version` 1;
findings folder layout; both read-compatible with Release 4, conversion offered).
