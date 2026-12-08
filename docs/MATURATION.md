# Maturation program

The authoritative specification, staged plan and reconciliation ledger for making SplunkVoyager mature enough to
grow into an in-house power tool. Source: the 2026-12-08 audits (security, reliability, architecture, UX/tests,
CPU/RAM) and the owner's decisions of the same day.

## Owner decisions (2026-12-08)

- **D1 Analyzer plugin layer.** Authentication analysis (Oracle audit/listener/alert, Windows Security, Linux
  auth) leaves the core. It becomes one optional plugin behind a small analyzer interface over entity-mapper
  dumps, with each log format as its own parser module. The core no longer knows about Oracle.
- **D2 Hot/cold storage.** Logs are stored split: relevant events in a hot store that every view and analysis
  reads; noise in a separate high-ratio compressed cold file, plus aggregate counts. Nothing is lost. Cold data
  is read only for a full re-analysis or on explicit request.
- **D3 Release.** Work happens on the `maturation` branch, one commit per finding, with the full suite per
  stage. It is merged to `main` (which auto-updates installs) at milestones, each with a release note.
- Standing Payload Analyzer rules: `payload_analyzer/` is vendored from Darkaxt/payload-analyzer and is fixed
  upstream, then re-vendored. Reports have no caps (no truncated values, no top-N lists), so performance fixes
  there must not truncate.

## Direction after the core: knowledge, not logs (owner, 2026-12-08)

This is not a requirement of this program; it is the goal the core has to make possible. Splunk logs should
turn into reliable knowledge of the company:
- which systems exist;
- what each normally talks to;
- its network ranges and roles.
That knowledge is kept as a dynamic graph small enough to hold the key facts of a very large company. Logs are
then processed and only the intelligence is stored, not the logs.

The design choices in this program should lead there and not away from it:
- Plugins (P) emit structured facts (entities, relations with time ranges and counts), not only reports.
- The hot/cold split (H) is a step toward processing logs into facts, with raw data kept only as evidence.
- The store schemas (attack store, entity-mapper case) keep entities and relations explicit and
  time-bounded, so a later knowledge graph can merge them.

## Requirements and acceptance criteria

### R: reliability and data integrity
- **R1** The app database (`app/models/database.py`) uses WAL and a busy timeout. A failed write is surfaced,
  never swallowed: a query can no longer stay "running" forever because a status update hit a lock.
  *Accept:* concurrent-writer test; no `except Exception` returns None on writes.
- **R2** A window whose Splunk job expired or vanished (sleep, TTL) is resubmitted without using one of its
  `max_attempts`. *Accept:* exporter test where a job expires more times than `max_attempts` and the run completes.
- **R3** No Splunk job is orphaned. A window is recorded as `submitting` with a run marker before `create`; on
  resume, jobs carrying the marker that the manifest doesn't own are cancelled; a fatal exit cancels active
  SIDs; expired or vanished jobs are cancelled. *Accept:* mock-Splunk test of a crash between create and save.
- **R4** `job.json` has one writer at a time. Web-side edits while a runner lives go through a lock (or a
  request file the runner applies); no lost step or meta updates. *Accept:* concurrent update test.
- **R5** Stopping a job on Windows leaves no stale lock and logs the stop.
- **R6** `attack_store.update` can't corrupt `attack.db` on a crash: it works on a copy and replaces it.
- **R7** Results truncated at the web app's row cap are flagged `partial` and shown as such.
- **R8** JSON state reads and writes: atomic writes only (no in-place fallback); a torn read isn't retried in
  a sleep loop on the request path.
- **R9** The investigation page shows when the server can't be reached (last update time), and job actions
  report errors inline, not with `alert()`.

### S: security
- **S1** The `/api/*` routes need a per-install token (random, kept in `data/`) that the served pages and the
  generated userscript carry. A non-loopback `VOYAGER_HOST` refuses to start without it. *Accept:* tests: no
  token gives 403, the page and userscript flows work, and the DNS-rebinding test still passes.
- **S2** Session cookies are encrypted at rest (DPAPI on Windows; elsewhere owner-only file permissions and a
  documented limit). This covers the database and `<domain>_latest.json`. Old dated plaintext copies are removed
  on start, with a log line.
- **S3** The updater installs dependencies only from a hash-pinned lock file (`pip --require-hashes`). It can
  require signed commits (`update_require_signed`, off by default; documented).
- **S4** `receive_cookies` files cookies under the instance matching the checked request Origin, not a
  client-supplied domain.
- **S5** The areas the first audit didn't finish are audited and fixed: every place where log or payload data
  goes into generated HTML (report templates, `attack_map_app.html`, network map, pivot graph, auth report);
  every SPL built from values (quoting); every file-serving and export route (path containment).
  *Accept:* tests with hostile values (`</script>`, quotes, `..`) for each sink found.

### A: architecture and maintainability
- **A1** Library code lives in a `voyager/` package with no `sys.path` edits. Root scripts remain as thin
  command-line entry points, so documented commands keep working. Background steps start with `python -m`,
  and their output goes to the job log, not DEVNULL.
- **A2** One shared implementation of: timestamp parsing to epoch, SPL quoting and atomic JSON writes, used
  everywhere. *Accept:* table-driven tests over the input formats seen in the code.
- **A3** Settings and environment variables are read in one place (`voyager_settings`), with only file and
  JSON errors caught. Every variable is listed in the README.
- **A4** `setup.py` is replaced by a `pyproject.toml`, plus the lock file from S3. The README install steps are
  unchanged or simpler.
- **A5** `docs/DESIGN_NOTES.md` is rewritten as a current architecture overview (processes, data folders, data
  flow, plugin and storage layers). Dead code and leftovers are removed (`ruff F401,F811,E402` clean).
- **A6** `network_feed.py` is split by responsibility (query, runner/memory, merge, report steps), with no
  behaviour change.
- **A7** Front-end page scripts sit in a single `window.Voyager` namespace, and the root report templates move
  under `templates/reports/`.

### P: analyzer plugin layer (D1)
- **P1** An analyzer interface: a name, the event selector it needs (sourcetypes and/or patterns), a streaming
  `analyze(events, out_dir, options)` and the outputs it declares (HTML report, CSV, facts JSON, CLI summary).
  The facts output has one documented shape for all plugins: entities (kind, id, attributes) and relations
  (source, target, kind, first/last seen, count, evidence reference). It is the future knowledge graph's input.
  Plugins are discovered from `voyager/analyzers/` and an optional settings path for in-house plugins.
- **P2** Authentication analysis becomes the `auth` plugin. Oracle (audit db, audit text, listener, alert),
  Windows Security and Linux auth are separate parser modules registered with it. `bf_check` and
  `auth_samples` become its CLI subcommands. Outputs are unchanged (same report, CSV, counts on the existing
  test fixture).
- **P3** The entity mapper offers the installed analyzers instead of a hard-wired step, and the UI lists them.
  The core imports nothing Oracle-specific (grep-verified).
- **P4** The plugin interface is documented with a minimal example plugin used by the tests.

### H: hot/cold storage (D2)
- **H1** Network runs: after the analysis, merged request lines are split into a hot file and a cold file.
  - Hot holds lines referenced by non-benign units, plus lines from attacking sources (the report's "related
    crawling").
  - Cold holds the rest, compressed at a high ratio, with counts per site/path/status/hour.
  - Views, the store and findings read only hot. Full re-analysis reads hot + cold and gives the same result
    as before the split.
  *Accept:* end-to-end test showing an identical analysis from hot + cold, and the store built from hot only.
- **H2** Entity-mapper pulls: events consumed by a graph relation or an analyzer selector are hot; the rest are
  cold, with counts per index/sourcetype/hour. The graph and analyzers read hot; "include noise" reads both.
- **H3** Findings are written as one record per line per list (sources, callbacks, hidden, credentials), plus
  a small summary file. The page and the full lists stream and page from these with offset/limit; the worker
  never loads a whole findings file. Old `findings.json` is still read (converted once).
- **H4** Query results (the legacy query page) are stored as rows, not one JSON string; display and XLSX
  export stream them (openpyxl write-only).
- **H5** Existing investigations keep working: readers accept the old layouts, and a one-time conversion is
  offered rather than forced.

### C: CPU and RAM at scale
- **C1** Full findings lists load asynchronously (no request waits up to 30 minutes); "show all" pages or
  virtualises in the browser.
- **C2** The network map is built from `attack.db`, not by loading the whole analysis.
- **C3** Store per-node figures come from one bottom-up aggregation, not a near-full scan per node.
- **C4** Upstream Payload Analyzer: the IOC email/domain patterns (`payload_analyzer.py` ~2243) run in linear
  time on long input without truncating values. Fixed upstream with a timing test, then re-vendored.
- **C5** Investigation polling returns "unchanged" when no job file changed since the client's last version
  (ETag/304).

### T: tests and UX
- **T1** `tests/test_voyager.py` is split per module. New tests cover `findings_worker`, the attack-map
  routes and the SQL console, `splunk_export` time parsing and SPL building, and `payload_assessor`.
- **T2** Settings shows the userscript state: connected or not, its version, whether its instance list
  matches, whether it can read cookies (BETA), and a reinstall button when needed.
- **T3** A long run warns when no keep-alive tab is open. Analysis and store steps report progress (step
  stage and elapsed time), not just exporter windows.

## Staged plan

One ACTIVE stage at a time. Full suite at each stage's closure, plus a review agent over the stage diff.

| Stage | Objective | Requirements | Milestone |
| --- | --- | --- | --- |
| 1 | Reliability and data integrity | R1-R9 | |
| 2 | Security | S1-S5 | **Release 1** (stages 1-2) |
| 3 | Package structure and shared helpers (prerequisite for 4-5) | A1-A4, A6, A7 | |
| 4 | Analyzer plugin layer | P1-P4 | **Release 2** |
| 5 | Hot/cold storage and the scaling it enables | H1-H5, C1-C3, C5 | |
| 6 | Upstream analyzer performance | C4 | **Release 3** (stages 5-6) |
| 7 | Tests, UX, docs | T1-T3, A5 | **Release 4** |

Dependencies: 4 and 5 build on 3's package and helpers. H2 uses P1's selectors. A5's docs describe the final
architecture, so they come last.

## Reconciliation ledger

| Stage | Status | Satisfied | Blockers | Tracked deferrals | Evidence |
| --- | --- | --- | --- | --- | --- |
| 1 | COMPLETE (2026-12-08) | R1-R9 | 0 | 0 | See "Stage 1 evidence" below |
| 2 | COMPLETE (2026-12-08) | S1-S5 | 0 | 0 | See "Stage 2 evidence" below |
| 3 | planned | | | | |
| 4 | planned | | | | |
| 5 | planned | | | | |
| 6 | planned | | | | |
| 7 | planned | | | | |

### Stage 1 evidence (2026-12-08)

- Tests: R1 and R7 in `tests/test_app_db.py` (WAL, concurrent writers, forced and locked write failures,
  atomic cookie replace, partial results). R2 and R3 in `tests/test_export_reliability.py` (expiry beyond
  `max_attempts`, the expiry cap, a crash between create and save, a fatal 400, a refused cancel kept until it
  goes through). R4-R6 and R8 in `tests/test_job_state.py` (concurrent job.json changes, a killed lock holder,
  stop of a runner killed mid-change, no in-place write fallback, no sleep loop on a torn read, store update on
  a copy).
- Full suite: 179 passed (pipeline-gate ticket 15ae31a5, 2:51). One earlier full run failed once:
  `test_gui_jobs` hit its 120 s wait while the host was at about 60% CPU from other work. The test passed alone
  (77 s) and in the next two full runs.
- R9 in the real UI: an isolated instance (scratch data paths, no Splunk) in Chrome. An empty base search
  reports inline. With the server stopped, the banner reads "Voyager can't be reached (last update ...)". The
  check found that the notice box showed empty while connected; fixed and rechecked.
- Review (one agent over 7e7fe0f..HEAD). Fixed:
  - The lock-file takeover could hand one lock to two owners. Locks are now operating-system locks on a held
    file (msvcrt/flock), freed when the holder dies. This also removes the 30 s wait after Stop kills a runner
    mid-change.
  - A refused cancel of a leftover job lost its marker.
  - One session's database error stopped the restore of the others at start.
  - Web writes shared one temp file name, and `update_investigation` was not locked.
- Refactoring assessment: the duplicated JSON state helpers in `jobrun.py` and `app/services/workbench.py`
  belong to A2 (Stage 3). No other consolidation is needed.
- Known residuals, accepted as rare:
  - A SIGBREAK that arrives while the runner itself is inside a job.json change makes its stop handler wait for
    its own lock and fail. The job then shows as interrupted, not stopped. On Windows, Stop is a hard kill, so
    the handler doesn't run.
  - If both the final status write and the mark-failed write of a query fail, the query stays "running" until
    startup recovery.
- Upgrade note for Release 1: runners started before the update still use the old lock files. Let running jobs
  finish, or restart them, after updating.

### Stage 2 evidence (2026-12-08)

- Tests: S1 and S4 in `tests/test_access.py` (no token gives 403 on API, settings, debug and userscript routes;
  a wrong token says to reinstall the userscript; the page cookie is HttpOnly and SameSite=Strict; the
  userscript flow with CORS preflight; cookies filed under the Origin's instance, not the body's domain; the
  account switch is a POST; DNS rebinding still refused with a token; a non-loopback bind needs the token
  everywhere and `?token=` redirects to the clean URL). S2 and S3 in `tests/test_secrets.py`. S5 in
  `tests/test_sinks.py`: `</script>`, quotes and `..` through the report pages, the vendored Payload
  Analyzer report (exactly its two script elements, CSP present), SPL quoting, values after `--`, relative times
  (`-7d@d`) as `--opt=VALUE`, the pivot graph copy command run through node, job-id and path containment, XLSX
  text cells.
- Tests no longer touch the checkout's `data/`: `create_app(data_dir)` moves the database and cookie folder
  too. The real `data/` was compared before and after the full runs: unchanged.
- Full suite: 206 passed (pipeline-gate ticket 7dd33bd5, 2:47), and 206 passed after the review fixes below (ticket 0c4017ec, 2:50).
- Found and fixed along the way: relative times starting with `-` were read as options, so the entity mapper
  and network jobs failed with them.
- Review (one agent over 0bd987d..HEAD): no critical or important defects. Fixed: the copy command left `@` and
  `,` unquoted (PowerShell splat and array syntax); `?token=` stayed in the address bar and history; the README
  now says the token stops web pages, not local programs, and that the signature check covers the newest
  commit (`git verify-commit` on the tip, as the reviewer noted).
- The Payload Analyzer report builder (vendored 1.9.6) was already safe; no upstream change.
- Refactoring assessment: no consolidation needed. The cookie handling now has one owner per concern
  (`cookie_crypt.py` at rest, `session.py` files, `database.py` rows) and the HTML embedding goes through
  `htmlsafe.py`.
- Open owner questions, outside S1-S5: CSV formula injection in the auth and pivot CSV exports (a value starting
  with `=` runs in Excel; the usual fix prefixes `'`, which changes values), and whether the no-caps rule also
  covers Voyager's own reports (network map 300 payloads, auth report 30/5 per account, pivot side panel 40/6).
- Residuals, noted for later stages: the userscript still sends a `domain` the server ignores; `setup.py` still
  reads `requirements.txt` (A4); non-text cookie values can't be DPAPI-encrypted; `monitors/session_monitor.py`
  has CRLF line endings.

Already shipped to main before this program (2026-12-08, 6a299e8 and a378b40): the Host check against DNS
rebinding, no cookies in API answers, one cookie file, the refresh crash, short-download notes, the zip handle
leak, the CRLF log tail, cached manifest counts, polling only while visible, and compact size samples.
