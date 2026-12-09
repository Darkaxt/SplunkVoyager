# Stage 8: tests, UX, docs, Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans (chosen: native, inline) to implement
> this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The test suite is organised per module and covers the remaining untested modules; Settings shows the
session bridge (userscript) state; long runs warn without a keep-alive tab and every step reports its stage and
elapsed time; the design notes describe the current architecture and the code is lint-clean; the last Release 4
compatibility bootstrap is removed.

**Architecture:** The userscript reports its version, its `@match` list and whether the cookie API works with each
cookie post; the server keeps the last report per origin in memory and Settings reads it. Job steps write their
current stage to `jobs/<id>/stage.json` through one helper (`voyager.progress.stage`), whose path `jobrun` passes in
the environment; the job view adds stage and elapsed time, and the investigation payload says whether a keep-alive
tab posted recently. Tests move out of `tests/test_voyager.py` class by class with no assertion changed.

**Tech Stack:** Python 3.11 standard library, Flask, SQLite, vanilla JS (no build step), Tampermonkey userscript.

**Spec:** `docs/MATURATION.md`: T1-T3 (section T), A5 (section A), U1 (section U); stage row 8; the tracked deferral
carried from Stage 5 (A1/U1: remove the by-path bootstrap of five job scripts).

## Global Constraints

- AppLocker-compatible at runtime: Python only, no new native runtime dependency; low-mid end laptop friendly.
  (ruff is a developer tool only, never imported by the app.)
- No count caps (N); every item stays reachable.
- U1: readers accept every earlier released layout; a Release 4.1 job running during the update finishes or
  resumes; an old userscript (0.5, no state report) keeps posting cookies and is shown as "reinstall".
- Never touch the real `data/`; tests run through `t.sh` (pipeline gate); one commit per task on `maturation`.
- Public repo: no corporate names, hosts or data.
- Front-end: DOM methods for new dynamic content (no new dynamic innerHTML).

## Review Focus

- An old userscript (no `script` field in its post) and a post from a tab of an origin no longer configured: Settings
  says "reinstall" and never errors; cookies still accepted as before.
- Keep-alive state across several instances: the warning is about the instance the running job uses only if that
  is known; otherwise any keep-alive post counts. A stale post (older than the 30 s post period x3) is "no tab".
- `stage.json` written by a step while the page polls: a half-written file never breaks the job view (atomic write),
  and the ETag changes when the stage changes.
- A Release 4.1 job resumed after the update: the jobrun of Release 5 starts its steps with `-m` (the `_modern`
  rewrite), so removing the by-path bootstrap breaks nothing that Release 4.1 started.
- Moved tests: the number of tests and subtests before and after the split is equal (no test lost).

---

### Task 1: Stage 5 deferral: remove the by-path bootstrap (A1/U1)

**Files:** Modify `voyager/graph/legacy.py`, `voyager/sources/github.py`, `voyager/sources/profiler.py`,
`voyager/sources/structure_job.py`, `voyager/transform_job.py` (the guarded `sys.path.insert` marked U1);
`tests/test_package_layout.py` (drop the `Release4LaunchTest.SCRIPTS` exception; `Release4LaunchTest` becomes a
test that a Release 4 by-path step argv is rewritten to `-m` by `jobrun._modern` and runs).

- [ ] Step 1: change `test_no_sys_path_edits_in_library_code` to allow only `voyager/vendored.py`; run → FAIL on the
  five files.
- [ ] Step 2: delete the five guarded blocks (and `ROOT` where it becomes unused); run the layout and job tests →
  PASS (`tests/test_package_layout.py tests/test_job_state.py tests/test_transform_job.py`).
- [ ] Step 3: commit.

### Task 2: T1 test split and new coverage

**Files:** Create `tests/test_network_feed.py` (NetworkFeedTest), `tests/test_webapp.py` (WebAppTest),
`tests/test_exportfiles.py` (ExportFilesTest), `tests/test_auth_analysis.py` (AuthNoCapsTest, AuthAnalysisTest),
`tests/test_jobrun.py` (JobLockTest), `tests/test_updater.py` (UpdaterTest), `tests/test_end_to_end.py`
(EndToEndTest), shared helpers in `tests/voyager_helpers.py`; delete `tests/test_voyager.py`. New:
`tests/test_findings_worker.py`, `tests/test_attack_map_routes.py`, `tests/test_splunk_export.py`,
`tests/test_payload_assessor.py`.

- [ ] Step 1: record the collected count of `tests/test_voyager.py` (`pytest --collect-only -q`).
- [ ] Step 2: move each class verbatim (imports and helpers shared through `voyager_helpers.py`); collected count of
  the new files equals Step 1; run them → PASS.
- [ ] Step 3: new tests, each written to pin current behaviour and checked to fail against a deliberate mutation
  (the RED for coverage-only tests is the mutation run, ledgered):
  - findings_worker: `overview`, `page` (offset/limit, hidden by blocklist), `convert` on a Release 4 fixture;
  - attack-map routes: `summary`, `summary2` (409 without store), `act2`, `detail2`, `db`, the SQL console
    (`sql`: SELECT answers rows; INSERT/ATTACH/PRAGMA write refused; `sql.xlsx` streams every row), unknown `what` →
    404, a run folder outside the investigation → 404;
  - splunk_export: table-driven `parse_time` (absolute, relative `-7d@d`, `now`, epoch), `parse_chunk`, `snap`,
    `query_hash` stability, `mask_text`, and `plan()`'s SPL for a marker/time range (quoting via `common`);
  - payload_assessor as Voyager calls it: the network report step on the network fixture produces assessed
    findings (category and sanitized IOC values).
- [ ] Step 4: commit.

### Task 3: T2 session bridge state on Settings

**Files:** `app/static/voyager.user.js.tmpl` (version 0.6; each post adds `script: {version, matches, cookie_api}`
where `cookie_api` is `"gm"` when GM.cookie/GM_cookie listed at least one HTTP-only cookie, `"gm-no-httponly"`,
or `"document"`), `app/routes/api.py` (`receive_cookies` records `bridge_seen(origin, script, keepalive)`),
new `app/services/bridge.py` (in-memory, thread-safe: `seen(origin, script, keepalive)`, `state() -> dict`,
`keepalive_open(max_age=90) -> bool`), `app/routes/workbench.py` (`GET /api/settings` adds `bridge`),
`app/templates/settings.html` + `app/static/js/workbench.js` (Bridge panel), `tests/test_bridge.py`.

`state()` = `{"script_version": USERSCRIPT_VERSION, "instances": [{origin, connected (post within 90 s), last_seen,
version (None for an old script), version_ok, matches_ok (script matches == configured origins, as sets),
cookie_api, keepalive}], "reinstall": any(not version_ok or not matches_ok)}` over every configured origin
(an origin never seen: connected false). The panel shows each row and, when `reinstall`, a "Reinstall the
userscript" button linking `/voyager.user.js`; cookie reading is labelled BETA.

- [ ] Step 1: tests: a post with a 0.6 script block → connected, version_ok, matches_ok; an old post (no `script`)
  → version None, reinstall true, cookies still stored; a changed instance list → matches_ok false; no post for an
  origin → connected false; a post older than 90 s → connected false (clock injected); the template's `@version`
  equals `bridge.USERSCRIPT_VERSION`. Run → FAIL.
- [ ] Step 2: implement; run → PASS; isolated-harness page check of the panel (stubbed state, no real data/).
- [ ] Step 3: commit.

### Task 4: T3 keep-alive warning and step progress

**Files:** new `voyager/progress.py` (`stage(text: str, done: int | None = None, total: int | None = None)`:
writes `{"stage", "done", "total", "t"}` atomically to `$VOYAGER_STAGE_FILE` if set, else no-op);
`voyager/jobrun.py` (sets `VOYAGER_STAGE_FILE=jobs/<id>/stage.json` per step and removes the file at each step
start); calls in the analysis and store steps: network report/assess (`voyager/network/report.py`), store build
(`voyager/attack_store.py` update), graph build (`voyager/graph/*` main), analyzer run (`voyager/analyzers/run.py`),
mapper store, transform job, profiler; `app/services/workbench.py` (`job_status` adds `stage` and `elapsed` =
now − `step_started` for running jobs; `investigation_etag` includes `stage.json`; the investigation payload adds
`keepalive: bridge.keepalive_open()`); `app/static/js/workbench.js` (job row shows "stage · 12m 03s"; a banner
"No keep-alive tab is open: a long run stops when the Splunk session expires. Open any Splunk page with #voyager
at the end of the URL." while any job is running and `keepalive` is false); `tests/test_progress.py`.

- [ ] Step 1: tests: `progress.stage` writes the file atomically and is a no-op without the env var; a jobrun step
  sees `VOYAGER_STAGE_FILE` and its stage shows in `job_status` with `elapsed`; a stale stage file from an earlier
  step is gone at the next step's start; the ETag changes when `stage.json` changes; the payload's `keepalive`
  follows `bridge.seen(..., keepalive=True)`; each instrumented step module calls `progress.stage` at least once
  (run on fixtures with the env var set). Run → FAIL.
- [ ] Step 2: implement; run → PASS; harness check of the banner and the stage line.
- [ ] Step 3: commit.

### Task 5: A5 design notes and lint

**Files:** `docs/DESIGN_NOTES.md` (rewritten: processes — web server, job runner, step modules, findings worker;
data folders — `data/`, investigations, run folders, stores; data flow — newest-first windows → analyzers →
SQLite stores → reports; plugin layer; storage and versions (U1); security boundaries), `pyproject.toml`
(`[tool.ruff]` selecting F401, F811, E402, excluding `payload_analyzer/` (vendored) and `venv/`; ruff in an
optional `dev` group), code fixes for every finding, `tests/test_lint.py` (runs ruff when installed, else skipped
with the reason).

- [ ] Step 1: install ruff into `venv` (dev only); run `ruff check --select F401,F811,E402` → record findings (RED).
- [ ] Step 2: fix each (dead imports and redefinitions removed; E402 where an import must follow code gets a
  reasoned `# noqa: E402`); `ruff check` → clean; full suite → PASS.
- [ ] Step 3: rewrite `docs/DESIGN_NOTES.md`; check every path it names exists (`tests/test_docs_paths.py`).
- [ ] Step 4: commit.

### Closure

Full suite, `data/` unchanged, whole-branch review, MATURATION row 8 and evidence, README/RELEASE_NOTES,
**Release 5**.
