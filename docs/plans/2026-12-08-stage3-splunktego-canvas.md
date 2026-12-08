# Stage 3: Splunktego canvas, implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax.

**Goal:** A live, graph-first investigation page: right-click an entity, run a transform or machine, and watch
facts from Splunk arrive newest first while raw data is dropped after each window.

**Architecture:** A per-investigation SQLite facts store (`graph.db`) fed by a transform job. The job runs the
existing exporter as a subprocess (newest-first, quota-aware windows) and ingests every downloaded window at
once with the existing generic extractor, then deletes its raw file. Flask routes serve "changes since N" to a
canvas page whose renderer is moved out of `pivot_graph_template.html`.

**Tech Stack:** Python 3.11 stdlib (`sqlite3`), Flask/waitress already in `requirements.lock`, vanilla JS. No new
dependencies, nothing native (AppLocker).

**Spec:** `docs/MATURATION.md` requirements G1-G8 and U1; design `docs/SPLUNKTEGO_DESIGN.md`.

## Global Constraints

- Python only; no new package in `requirements.lock`; no downloads; no Node at runtime.
- New code lives in the `voyager/` package; it imports existing helpers where they are (`pivot_graph`,
  `splunk_export`, `app.services.workbench`, `voyager_settings`, `htmlsafe`).
- SQLite with WAL and a busy timeout for `graph.db`; nothing holds the whole graph in server memory.
- Values in SPL go through `pivot_graph.spl_quote`; values on command lines after `--` or as `--opt=VALUE`;
  values in HTML through `htmlsafe.json_for_script` or `textContent`.
- Every new route sits behind the Stage 2 token and Origin guards (nothing to add, but tests must prove it).
- Quota margin default 1,500 MB (`splunk_quota_mb` in settings); cluster threshold 50 neighbours of one kind.
- No truncation: clusters and pages, never top-N.
- U1: `graph.db` carries `schema_version`; an investigation without `graph.db`, or written by Release 1, still
  opens; old entity-mapper files are never deleted by this stage.
- Tests never touch the checkout's `data/` (use `create_app(data_dir=...)` and patch `workbench.INV_ROOT`).
- Tests and scripts run through pipeline-gate; LF line endings.

## Review Focus

1. A window ingested twice (job killed after commit, before the manifest says so) must not double counts:
   pinned in Task 1 (`test_ingest_twice_is_idempotent`) and Task 5 (`test_resume_after_kill`).
2. A value with quotes, `|`, `</script>` or a leading `-` used as a transform input must stay one SPL term and
   render as text: Task 4 (`test_hostile_value_one_term`) and Task 6 (`test_hostile_labels_escaped`).
3. A transform returning thousands of neighbours must cluster, not freeze the tab or drop members: Task 6
   (`test_cluster_paging_covers_all`).
4. Splunk jobs piling up disk usage while windows download slowly must hold new submits, not hit the 2 GB
   quota: Task 3 (`test_quota_holds_submit`).
5. An investigation from Release 1 (entity-mapper files, no `graph.db`) must open on the graph page and offer
   an import without deleting anything: Task 8 (`test_release1_investigation_opens`).

---

### Task 1: Facts store

**Files:**
- Create: `voyager/__init__.py`, `voyager/graph/__init__.py`, `voyager/graph/store.py`,
  `voyager/graph/entities.py`
- Test: `tests/test_graph_store.py`

**Interfaces:**
- Produces:
  - `entities.canonical(kind: str, value: str) -> str | None` (None = not a valid value of that kind;
    kinds: ip, cidr, host, account, email, domain, url, hash, process, file).
  - `store.Fact` dataclass: `src: tuple[str, str]`, `dst: tuple[str, str]`, `rel: str`, `count: int`,
    `first: float`, `last: float`, `index: str`, `sourcetype: str`, `parser: str`, `parser_version: str`,
    `excerpt: str`.
  - `store.open_store(path: Path) -> Store` (creates schema v1; raises `StoreVersionError` on a newer version).
  - `Store.ingest_window(run_id: str, window: dict, spl_hash: str, facts: Iterable[Fact], summary: dict) -> int`
    (window = `{"n", "earliest", "latest"}`; returns the new change version; one transaction; replaces earlier
    rows of the same `(run_id, window n)`).
  - `Store.window_done(run_id: str, n: int) -> bool`, `Store.version() -> int`,
    `Store.changes_since(v: int) -> dict` (`{"version", "entities": [...], "relations": [...]}`, relations with
    totals computed from provenance), `Store.node(kind, key) -> dict | None`,
    `Store.neighbours(kind, key, nkind: str | None, offset: int, limit: int) -> list[dict]`,
    `Store.provenance(rel_id: int) -> list[dict]`, `Store.runs() -> list[dict]` (with window summaries).

- [ ] **Step 1: Write the failing tests** in `tests/test_graph_store.py`:
  `test_order_independent` (windows 1-3 ingested 3,2,1 and 1,2,3 give equal `changes_since(0)` content apart
  from version numbers), `test_ingest_twice_is_idempotent` (same window twice: counts unchanged, first/last
  unchanged), `test_totals_from_provenance` (two windows, count = sum, first = min, last = max),
  `test_reader_during_commit` (second connection reads a consistent version while a window commits),
  `test_newer_schema_refused`, `test_canonical` (table: `"EXAMPLE.com."` -> `example.com`; `"010.1.2.3"` ->
  None; `"DOM\\User"` stays `dom\\user`; URL scheme/host lower-cased, path kept).
- [ ] **Step 2: Run** `venv/Scripts/python.exe -m pytest -q tests/test_graph_store.py` through pipeline-gate:
  FAIL (module missing).
- [ ] **Step 3: Implement** the schema (`meta(schema_version)`, `entities`, `relations`, `provenance`,
  `runs`, `windows`, `changes`), WAL + `busy_timeout=5000`, indexes on `(kind,key)` and relation endpoints.
  Totals are a SQL aggregate over provenance.
- [ ] **Step 4: Run** the tests: PASS.
- [ ] **Step 5: Commit** "G1: per-investigation facts store, totals from provenance".

### Task 2: Facts from raw events

**Files:**
- Create: `voyager/graph/extract.py`
- Test: `tests/test_graph_extract.py`

**Interfaces:**
- Consumes: `pivot_graph.extract(raw, host)`, `pivot_graph.redact(text)`, `entities.canonical`, `store.Fact`.
- Produces: `facts_from_event(event: dict, seeds: list[tuple[str, str]]) -> list[Fact]` (event keys `_time`,
  `_raw`, `index`, `sourcetype`, `host`; one `seen-with` fact from each seed found in the event to every other
  entity; structural facts `url -on-host-> domain|host|ip` and `email -in-domain-> domain`; parser
  `"generic"`, version `"1"`; excerpt = redacted raw, first 240 characters), and
  `summarize(events_by_sourcetype: Counter, parsed: int) -> dict`.

- [ ] **Step 1: Write the failing tests:** `test_seen_with_from_seed`, `test_structural_url_and_email`,
  `test_excerpt_redacted_and_short` (a password in `_raw` is not in the excerpt; length <= 240),
  `test_generic_counts_as_unparsed` (`summarize` reports parsed 0 for generic-only events).
- [ ] **Step 2: Run:** FAIL.
- [ ] **Step 3: Implement** `facts_from_event` and `summarize` in `voyager/graph/extract.py`.
- [ ] **Step 4: Run:** PASS.
- [ ] **Step 5: Commit** "G4: facts from raw events with the generic extractor".

### Task 3: Newest-first, quota-aware exporter

**Files:**
- Modify: `splunk_export.py` (`plan()` around line 630, the submit loop in `_run()` around 723-760, `main()`
  options around 1068)
- Test: `tests/test_export_reliability.py` (reuse `FakeSplunk`, `args_for`)

**Interfaces:**
- Produces: `run` options `--newest-first`, `--grow` (first window = `--chunk`, each next window doubles up to
  `--max-chunk`, default `1d`), `--quota-mb N` (default 0 = off). Window dicts gain nothing new; the manifest
  keeps them in submission order.

- [ ] **Step 1: Write the failing tests:** `test_newest_first_plan` (range 3 days, chunk 1h, grow, max 1d:
  first window ends at `latest` and is 1 h long, sizes double, windows tile the range with no gap or overlap,
  order is newest first), `test_quota_holds_submit` (FakeSplunk jobs report `diskUsage` 800 MB each, quota
  1,500: a third window isn't submitted until one job is deleted), `test_default_plan_unchanged`.
- [ ] **Step 2: Run:** FAIL.
- [ ] **Step 3: Implement** in `plan()` and the submit loop; the quota sum uses `sp.job(sid)` `diskUsage` of
  this run's running/downloading windows, read at most once per poll.
- [ ] **Step 4: Run** the new tests and the whole `tests/test_export_reliability.py`: PASS.
- [ ] **Step 5: Commit** "G3: newest-first growing windows and a search-disk quota margin".

### Task 4: Transforms and machines registry

**Files:**
- Create: `voyager/transforms/__init__.py`, `voyager/transforms/builtin.json`
- Modify: `voyager_settings.py` (keys `transforms_dir`, `splunk_quota_mb`, defaults)
- Test: `tests/test_transforms.py`

**Interfaces:**
- Produces: `load() -> Registry`; `Registry.for_kind(kind: str) -> {"transforms": [...], "machines": [...]}`;
  `Registry.spl(name: str, kind: str, values: list[str]) -> str` (raises `KeyError` for an unknown transform
  or a kind it doesn't take); `Registry.machine(name) -> dict` (`{"name","label","kinds","steps":[{"transform",
  "kinds"}],"depth"}`).
- Built-ins: `anywhere` (all kinds: `index=* (<v1> OR <v2> ...)` with `pivot_graph.seed_terms` variants),
  `same-host` (host: `index=* host=<v>`), machine `two-hops` (anywhere, then anywhere on new ip/host/account,
  depth 2). JSON files in `transforms_dir` add or override by name.

- [ ] **Step 1: Write the failing tests:** `test_builtins_by_kind`, `test_hostile_value_one_term` (the
  HOSTILE list of `tests/test_sinks.py`), `test_unknown_refused`, `test_inhouse_folder_overrides`.
- [ ] **Step 2: Run:** FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run:** PASS.
- [ ] **Step 5: Commit** "G2/G6: transform and machine registry".

### Task 5: Transform job

**Files:**
- Create: `voyager/transform_job.py` (`python -m voyager.transform_job`)
- Modify: `app/services/workbench.py` (add `start_transform`, `start_machine` next to `start_entities`)
- Test: `tests/test_transform_job.py` (uses `tests/mock_splunk.py`)

**Interfaces:**
- Consumes: Tasks 1-4; `workbench._new_job`, `_spawn`, `_common_export_args`, `inv_dir`.
- Produces: `start_transform(slug, kind, key, transform, earliest=None, latest=None) -> str` and
  `start_machine(slug, kind, key, machine) -> str` (job ids; job kind `transform`, lock `transform`, meta
  `{"kind","key","transform"|"machine","run"}`). The step runs `voyager.transform_job --inv DIR --run RUN
  --kind K --transform T [--machine M] --earliest=E --latest=L -- VALUE`; it starts `splunk_export.py run` with
  `--newest-first --grow --no-pack -f jsonl --quota-mb Q` into `graph/runs/<run>/export`, polls the manifest
  every 2 s, ingests each done window not yet `window_done`, deletes its part file, and ends when the exporter
  exits and every done window is ingested. A machine runs its steps in order, each over the new entities of the
  previous step that match its kinds, up to its depth.

- [ ] **Step 1: Write the failing tests:** `test_windows_ingested_while_running` (mock Splunk delays the last
  window; facts from earlier windows are in `graph.db` before the job ends), `test_no_raw_left`,
  `test_resume_after_kill` (kill after a window's commit, rerun the step: counts equal a clean run),
  `test_machine_depth_and_filters`, `test_job_values_are_not_options` (value `--base-search=x`).
- [ ] **Step 2: Run:** FAIL.
- [ ] **Step 3: Implement** `voyager/transform_job.py` and the two `workbench` functions.
- [ ] **Step 4: Run:** PASS.
- [ ] **Step 5: Commit** "G4/G6: transform and machine jobs ingest each window as it arrives".

### Task 6: Graph API

**Files:**
- Modify: `app/routes/workbench.py` (routes), `app/services/workbench.py` (`graph_store(slug)` helper)
- Test: `tests/test_graph_routes.py`

**Interfaces:**
- Produces:
  - `GET /api/inv/<slug>/graph?since=N` -> `changes_since(N)` with neighbour groups above 50 per
    `(node, kind, run)` replaced by cluster entries `{"cluster": id, "of": [kind,key], "kind", "size"}`;
    `ETag: "<version>"`, 304 when `If-None-Match` matches.
  - `GET /api/inv/<slug>/graph/cluster/<id>?offset=&limit=` -> members page (limit max 200).
  - `GET /api/inv/<slug>/graph/node?kind=&key=` -> attributes, relations (paged), provenance with
    `{spl, earliest, latest, excerpt}` per row.
  - `GET /api/transforms?kind=` -> `Registry.for_kind`.
  - `POST /api/inv/<slug>/transform` JSON `{kind, key, transform}` or `{kind, key, machine}` -> `{job}`.

- [ ] **Step 1: Write the failing tests:** `test_needs_token`, `test_since_and_304`,
  `test_cluster_paging_covers_all` (120 neighbours: one cluster; pages of 50 return all 120 once),
  `test_hostile_labels_escaped` (JSON only; no HTML built server-side), `test_transform_post_starts_job`
  (patched `_spawn`), `test_unknown_transform_400`.
- [ ] **Step 2: Run:** FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run:** PASS.
- [ ] **Step 5: Commit** "G5: graph API with change feed and clusters".

### Task 7: Canvas page

**Files:**
- Create: `app/templates/graph.html`, `app/static/js/graph.js`, `app/static/css/graph.css`
- Modify: `app/routes/views.py` (route `/investigations/<slug>/graph`), `app/templates/investigation.html` (a
  "Graph" link), `pivot_graph_template.html` only if shared drawing code is moved (keep its output identical)
- Test: `tests/test_graph_routes.py` (page route), real-browser check

**Interfaces:**
- Consumes: Task 6 endpoints; the drawing, layout and timeline code of `pivot_graph_template.html`.
- Produces: the page. Behaviour: polls `?since=` every 2 s while a transform job of the investigation runs,
  every 30 s otherwise, only while the tab is visible; new nodes are placed near their neighbour without moving
  placed ones; right-click menu lists `GET /api/transforms?kind=`; side panel per node; cluster nodes expand
  into paged members; "open in Splunk" links use the instance base and the provenance SPL and window. All text
  goes in with `textContent`.

- [ ] **Step 1: Write the failing test:** `test_graph_page_serves` (200, CSP intact, page data through
  `json_for_script`).
- [ ] **Step 2: Run:** FAIL.
- [ ] **Step 3: Implement** the page and script.
- [ ] **Step 4: Run** the test: PASS. Then the real-browser check in an isolated instance (scratch data paths,
  `tests/mock_splunk.py` as Splunk): run a transform, see windows arrive newest first, expand a cluster, open the
  side panel, check "open in Splunk" URL, right-click menu; screenshot evidence in the ledger.
- [ ] **Step 5: Commit** "G5: Splunktego canvas page".

### Task 8: Existing cases, export, update safety

**Files:**
- Create: `voyager/graph/legacy.py`, `voyager/graph/export.py`
- Modify: `app/routes/workbench.py` (`POST /api/inv/<slug>/graph/import`, `GET .../graph/export?sanitize=1`)
- Test: `tests/test_graph_legacy.py`

**Interfaces:**
- Produces: `import_entity_case(inv_dir: Path, store: Store) -> dict` (reads the entity-mapper raw parts with
  `pivot_graph.read_parts`/`seed_raw`, ingests them as run `legacy-<date>`, deletes nothing);
  `export_graph(store, sanitize: bool) -> dict` (sanitize drops excerpts and provenance and redacts values as
  `pivot_graph build --sanitize` does).

- [ ] **Step 1: Write the failing tests:** `test_release1_investigation_opens` (fixture investigation with
  entity-mapper files and no `graph.db`: page 200, API reports `importable: true`),
  `test_import_keeps_files`, `test_sanitized_export_has_no_excerpts`.
- [ ] **Step 2: Run:** FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run:** PASS.
- [ ] **Step 5: Commit** "G5/G7/U1: open Release 1 cases, import without deleting, sanitised export".

### Task 9: Measurement and stage closure

**Files:**
- Create: `tools/measure_transform.py` (mock Splunk with 200,000 events, one transform, samples the peak and
  idle working set of the server and job process trees with `psutil`)
- Modify: `docs/MATURATION.md` (ledger), `docs/RELEASE_NOTES.md` (Release 2)

- [ ] **Step 1:** Run `tools/measure_transform.py` through pipeline-gate; record peak and idle (G8 target:
  < 1 GiB working, < 200 MiB idle). Over target: profile and fix before closing.
- [ ] **Step 2:** Full suite through pipeline-gate; real `data/` unchanged.
- [ ] **Step 3:** One review agent over the stage diff; fix findings; rerun affected tests.
- [ ] **Step 4:** Ledger row and "Stage 3 evidence"; refactoring assessment; Release 2 notes (including U1:
  no migration of Release 1 data, import is optional).
- [ ] **Step 5:** Commit, push `maturation`, merge to `main` as Release 2.
