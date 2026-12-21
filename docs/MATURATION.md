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
- **D4 Splunktego (2026-12-08, replaces D2).** Voyager becomes a graph-first, Maltego-style tool over Splunk:
  transforms search newest first, results are analysed as they arrive and raw logs are dropped once their facts
  are stored. Unparsed sources are reported as shape-only issues to a private repo. The approved design is
  `docs/SPLUNKTEGO_DESIGN.md`; the owner put the canvas and the source reporting first. D2 was a maintenance
  request and is superseded: raw data is not kept in a cold store.
- **D5 Auto-update safety (owner, 2026-12-08).** Every merge to `main` reaches installed copies by itself, so
  every stage must keep stored investigations working across the update (requirement U1).
- **D6 No dumps (owner, 2026-12-09).** "The objective was to move away from dumping to disk and to analyze and
  collect what matters on each dump." Every Splunk pull is analysed window by window as it streams in, and only
  what matters (facts, findings and their evidence events) is kept, in SQLite. No raw results are written to
  disk, not even for one window. This supersedes H6 and moves the streaming work ahead of stages 5-6 (stage 4.3).
  The owner's reasons: report generation was too slow because it downloads from oldest to newest, analyses
  everything only after the whole download, and keeps useful and useless log entries alike (the `.gz` merge).
  Pulls go from newest to oldest and every window is analysed as soon as it arrives.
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

## Archive index

Closed-stage requirements and evidence were moved verbatim into docs/maturation/:

- [closed-stage-requirements.md](maturation/closed-stage-requirements.md) — requirements G, Q, P, H, W, N, X, K, L, M, V, E, F, I, J, K, L, O, Y (closed stages 3–11.7)
- [2026-12-08-stages-1-to-4-evidence.md](maturation/2026-12-08-stages-1-to-4-evidence.md) — Stages 1–4 evidence
- [2026-12-09-stages-4.1-to-11-evidence.md](maturation/2026-12-09-stages-4.1-to-11-evidence.md) — Stages 4.1–11 and V11 evidence
- [2026-12-10-releases-9.1-to-11.22-evidence.md](maturation/2026-12-10-releases-9.1-to-11.22-evidence.md) — Release 9.1 through Release 11.22 evidence
- [2026-12-11-releases-11.23-to-13.2-evidence.md](maturation/2026-12-11-releases-11.23-to-13.2-evidence.md) — Release 11.23 through Release 13.2 evidence

## Requirements and acceptance criteria

### U: updates and stored data (D5, every stage)
- **U1** Each stored format (investigation and job JSON, `graph.db`, attack store, app database, settings)
  carries a version. Readers accept every earlier released version. Migrations are forward-only, run on a copy
  that replaces the original atomically, and keep a one-time backup until the next release. An update never
  deletes investigation data: the "discard raw" rule applies to jobs started by the new code only, and older
  investigations keep their exported files until the owner deletes them. A job running during an update
  finishes on the code it started with, or is shown as interrupted and resumable by the new code. Each release
  note lists any migration. *Accept:* per stage, tests that open fixtures written by the previous release and
  resume a job whose state the previous release wrote.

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

### Z: forest to tree, the owner's method (owner, 2026-12-11)

Owner: "Forest to Tree. We look for the key entities return all the logs, auto-detect sensible entities worth
expanding to (like leaked passwords). Then we analyze the timeline understanding when the entity started to have a
weird behavior (present on new logs not seen until them or usage spikes). We must understand the content of those
logs, how they link to the entity and what do they mean. All that backed into a single report providing the more
likely potential scenario for the attack chain." Also (shapes #1, 2026-12-10): the report "should be focused in the
anomalous activity", "the activity should naturally be focused around these 4 events" (the new log sources and the
very active windows of the timeline), and the timeline is the analyst's view (it was its own page until 13.2).

This **supersedes I2's order and its rule that new sources and spikes are context, not steps**: that rule inverted
the owner's method. Pattern detections (I3-I6, L, Y) stay as evidence inside the onsets.
- **T1** The timeline is its own page, opened from the investigation page and from the report (13.2 had put it in a
  frame of the report).
- **Z1** Onsets are the report's spine: for each key entity (a mapped value) and each source, the moments its
  behaviour changes: its first events in a source that held none of its events before, its return after a silence,
  a spike of its events (the criteria of E, per entity). In time order.
- **Z2** What an onset holds: the key entity's events in that source and window, grouped by kind (the message with
  its values replaced), each kind with its count, first and last time, the field or position that links it to the
  key entity, the entities it carries, and one raw example (credentials masked as L/Y). Kinds are counted at pull
  time; an investigation pulled before shows its sample events instead and says so.
- **Z3** Entities worth expanding: those that first appear in the investigation inside an onset, together with a key
  entity (accounts, hosts, addresses, credentials in clear). Passwords in clear are searched automatically (Y); the
  others are listed with the onset that found them and searched automatically too, as Y's loop does, until none is
  new.
- **Z4** Pattern detections (I, L) are placed in the onset whose window holds them. Activity of the key entities
  that began before their first onset is the **baseline**: one line (what, where, how much over the period), never
  the entry point, unless it shares an entity (other than the key entities) with an onset, which the line then names.
- **Z5** Onsets link only through a shared entity other than the key entities, or through the same events; the link
  names it. Time order alone links nothing: an onset with no shared entity says so.
- **Z6** The report opens with the most likely scenario: the linked onsets as sentences, in order (when, which
  source, what the events say, through which shared entity), each marked as shown (a shared entity or the same
  events) or inferred (time only), then the baseline line. Nothing else comes before it.
- **Z7** Generic: no wording of a particular source or attack; an investigation without changes in behaviour says
  that no onset was found, and the report lists what was searched.
*Accept:* an invented case with a known story (web scanning of a front end over the whole period; a password in clear
in one web request; days later, a source never seen before holds the account of that password from an address never
seen before, with a spike; then commands on a host from that address) gives a report whose first section names, in
order, the new source and its spike, the address and account that link it to the password's request, and the
commands on the host, each through its shared entity; the scanning is the baseline line, not the entry; every event
kind of the onsets has its count, link field and example; the address and account are searched as Z3 entities;
nothing capped; full suite green. The report is read as an analyst would, against that story, before each release.

## Staged plan

One ACTIVE stage at a time. Full suite at each stage's closure, plus a review agent over the stage diff.

| Stage | Objective | Requirements | Milestone |
| --- | --- | --- | --- |
| 1 | Reliability and data integrity | R1-R9 | |
| 2 | Security | S1-S5 | **Release 1** (stages 1-2), shipped |
| 3 | Splunktego canvas | G1-G8, U1 | **Release 2** |
| 4 | Source reporting | Q1-Q7, U1 | **Release 2.1** (Q2, Q3, Q7), **Release 3** |
| 4.1 | No count caps in reports (owner, 2026-12-08) | N1-N6 | **Release 3.1** |
| 4.2 | Excel workbooks instead of CSV (owner, 2026-12-09) | X1-X7 | **Release 3.2** |
| 4.3 | Analyse each window, keep what matters, dump nothing (owner, 2026-12-09) | W0-W8, U1 | **Release 4** |
| 5 | Package structure and shared helpers | A1-A4, A6, A7, U1 | |
| 6 | Parser and analyzer plugin layer | P1-P5, U1 | |
| 7 | Findings lists and polling at scale | H3-H5, C1-C5, U1 | **Release 4.1** |
| 8 | Tests, UX, docs | T1-T3, A5, U1 | **Release 5** |
| 9 | Shape reports that can be parsed (owner, 2026-12-09) | K1-K7 | **Release 6** |
| 10 | Source families, parsers with metrics in the issues (owner, 2026-12-09) | L1-L5, U1 | **Release 7** |
| 10.1 | The feedback loop runs by itself (owner, 2026-12-09) | M1-M3 | **Release 7.1** |
| 10.2 | Every reported source is read (owner, 2026-12-09) | V1-V9, L2 deferral | **Release 8** |
| 11 | The entity mapper reports anomalies; resizable, polished graph (owner, 2026-12-09) | E1-E9, L6 (http injection and command payloads), U1 | **Release 9** |
| 11.1 | Investigations report back: digest issues and the feedback-autoupgrade loop (owner, 2026-12-10) | F1-F7, U1 | **Release 10** |
| 11.2 | The incident report, from the forest to the trees (owner, 2026-12-10) | I1-I6 | **Release 11** |
| 11.3 | One report, built on the timeline (owner, 2026-12-11) | J1-J5, U1 | **Release 12** |
| 11.4 | A single report with everything (owner, 2026-12-11) | K1-K5, U1 | **Release 13** |
| 11.5 | Credentials the reader can check (owner, 2026-12-11) | L1-L6, U1 | **Release 13.1** |
| 11.6 | One output: the Report and the Workbook (owner, 2026-12-11) | O1-O4, U1 | **Release 13.2** |
| 11.7 | Passwords found in clear searched again (owner, 2026-12-11) | Y1-Y4 | **Release 13.3** |
| 11.8 | Forest to tree, the owner's method (owner, 2026-12-11) | T1, Z1-Z7 | **Release 14** |
| 12 | Family detections and the chain view | L6 (the rest), L7, U1 | |

Order (owner, 2026-12-08): the canvas and the source reporting come first. Then (D6, 2026-12-09) stage 4.3,
which removes every raw dump. New code lives in `voyager/` from
stage 3 on and imports the existing helpers where they are; stage 5 moves and consolidates those. Stage 6
needs the facts model of stage 3. A5's docs describe the final architecture, so they come last. The task plan
of the active stage is in `docs/plans/`.

## Reconciliation ledger

| Stage | Status | Satisfied | Blockers | Tracked deferrals | Evidence |
| --- | --- | --- | --- | --- | --- |
| 1 | COMPLETE (2026-12-08) | R1-R9 | 0 | 0 | See "Stage 1 evidence" below |
| 2 | COMPLETE (2026-12-08) | S1-S5 | 0 | 0 | See "Stage 2 evidence" below |
| 3 | COMPLETE (2026-12-08) | G1-G8, U1 (Stage 3 scope) | 0 | 1 (U1 versions of investigation and job JSON, Stage 5) | See "Stage 3 evidence" below |
| 4 | COMPLETE (2026-12-08) | Q1-Q7, U1 (Stage 4 scope) | 0 | 1 (U1 versions of investigation and job JSON, Stage 5, carried from Stage 3) | **Release 2.1**, **Release 3**; see "Stage 4 evidence" below |
| 4.1 | COMPLETE (2026-12-09) | N1-N6 | 0 | 1 (U1 versions of investigation and job JSON, Stage 5, carried) | **Release 3.1**; see "Stage 4.1 evidence" below |
| 4.2 | COMPLETE (2026-12-09) | X1-X7 | 0 | 1 (U1 versions of investigation and job JSON, Stage 5, carried) | **Release 3.2**; see "Stage 4.2 evidence" below |
| 4.3 | COMPLETE (2026-12-09) | W0-W8, U1 | 0 | 1 (U1 versions of investigation and job JSON, Stage 5, carried) | **Release 4**; see "Stage 4.3 evidence" below |
| 5 | COMPLETE (2026-12-09) | A1-A4, A6, A7, U1 (incl. the Stage 3 deferral: versions of investigation and job JSON) | 0 | 1 (A1/U1: remove the by-path bootstrap of five job scripts, Stage 8) | No release (ships with **Release 4.1**); see "Stage 5 evidence" below |
| 6 | COMPLETE (2026-12-09) | P1-P5, U1 (Stage 6 scope) | 0 | 1 (A1/U1: the by-path bootstrap of five job scripts, Stage 8, carried from Stage 5) | No release (ships with **Release 4.1**); see "Stage 6 evidence" below |
| 7 | COMPLETE (2026-12-09) | H3-H5, C1-C5, U1 (Stage 7 scope) | 0 | 1 (A1/U1: the by-path bootstrap of five job scripts, Stage 8, carried from Stage 5) | **Release 4.1**; see "Stage 7 evidence" below |
| 8 | COMPLETE (2026-12-09) | T1-T3, A5, U1 (incl. the Stage 5 deferral A1/U1: the by-path bootstrap) | 0 | 0 | **Release 5**; see "Stage 8 evidence" below |
| 9 | COMPLETE (2026-12-09) | K1-K7 | 0 | 0 | **Release 6**; see "Stage 9 evidence" below |
| 10 | COMPLETE (2026-12-09) | L1-L5, U1 (Stage 10 scope) | 0 | 1 (L2: write the family facts into graph.db, Stage 10.2 V8) | **Release 7**; see "Stage 10 evidence" below |
| 10.1 | COMPLETE (2026-12-09) | M1-M3 | 0 | 0 | **Release 7.1**; see "Stage 10.1 evidence" below |
| 10.2 | BLOCKED (2026-12-09; Release 8.1 shipped) | V1-V6, V8-V10 (incl. the Stage 10 deferral L2 as V8) | 1 (V7: external, the issues' metrics after the owner's installs re-profile; resumes when they arrive); V11 (owner, 2026-12-09) done in Release 9.1, see "V11 evidence" | 0 | **Release 8**, **Release 8.1**; see "Stage 10.2 evidence" below |
| 11 | COMPLETE (2026-12-09) | E1-E9, L6 (http injection and command payloads), U1 | 0 | 0 | **Release 9**; see "Stage 11 evidence" below |
| 11.1 | COMPLETE (2026-12-10) | F1-F7, U1 | 0 | 0 | **Release 10**; see "Stage 11.1 evidence" below (Stage 10.2 stays BLOCKED on V7) |
| 11.2 | DONE (2026-12-10) | I1-I6 | 0 | 0 | **Release 11**; full suite 793 passed, 1983 subtests, 0 failed; see "Stage 11.2 evidence" below |
| 11.3 | COMPLETE (2026-12-11) | J1-J5, U1 | 0 | 0 | **Release 12**; see "Release 12 evidence" below |
| 11.4 | COMPLETE (2026-12-11) | K1-K5, U1 | 0 | 0 | **Release 13**; see "Release 13 evidence" below |
| 11.5 | COMPLETE (2026-12-11) | L1-L6, U1 | 0 | 0 | **Release 13.1**; see "Release 13.1 evidence" below |
| 11.6 | COMPLETE (2026-12-11) | O1-O4, U1 | 0 | 0 | **Release 13.2**; see "Release 13.2 evidence" below |
| 11.7 | SHIPPED with Release 14 (0220cfb, 2026-12-11): targeted tests per change; owner ruling 2026-12-11 "tests are not deliverables" replaced the full suite and reviewer | Y1-Y4 | | | |
| 11.8 | SHIPPED as Release 14 (0220cfb, 2026-12-11): T1, Z1-Z7; field fixes c71c542; digest published as files b43210f. Acceptance is read on the next real run | T1, Z1-Z7 | | | |
| 12 | PLANNED | | | | L6 windows and directory detections and L7, once the family facts show in the field |

## Spec R: one investigation workspace on one episode model (authorized 2026-12-11)

Source: an external review of Releases 14.2-14.5 and its two follow-ups. The owner asked for it to be carried out
in full, with no shortcuts or partial substitutes. Ambiguities go back to the reviewer; nothing below is narrowed
without the owner.

### Requirements

| ID | Requirement | Acceptance |
| --- | --- | --- |
| R1 | Per-entity behavioural drift: new source, back after a silence, busy window and spike computed per key entity and source (not all seeds merged); first-seen hosts, addresses and actions per entity inside a change; the entity's active-hour profile and off-hours shifts; short periods (< 24 h) and sparse sources read in 5- and 15-minute bins, never skipped for few active hours | each drift finding names its key entity and states its criterion; a 6-hour investigation finds its peaks |
| R2 | `voyager/families/` read at pull time: each event kind keeps its family and canonical fields (user, source, destination, host, action, outcome ...) | the map holds them; roles come from fields, the word heuristic only for events no family reads |
| R3 | Family-driven semantic detections on canonical fields, beside or instead of the raw-text regexes: Windows/AD (4648, 4672, 4720, 4728, 4769 RC4, 4698, 7045, a web process spawning a shell), Unix (sudo, a reverse shell on its own, execution from /tmp), HTTP (4xx/5xx bursts, response-size outliers), Vault/secret read spikes, Authorization Basic/Bearer and token leaks | each rule states its criterion; invented events of each kind are found |
| R4 | Logons keep their whole context: logon type (via), OS users, failure codes, success after a lockout, the raw evidence | the report and workbook show them |
| R5 | Cross-source corroboration: an episode another source's episode confirms through a shared entity in time says so; an unlinked high-severity finding is never baseline: it is listed as "not linked to the scenario" | shown in the report |
| R6 | ONE episode model: every detection and every change is an episode E1..En (credentials K1..Kn), with four zoom levels, one shared-entity linker (the I3 host/time linker retired), folded event kinds with in-window examples, no Steps / Anomalous activity / Changes split | one ID scheme in the report and the workspace |
| R7 | The report is rebuilt on the episodes: forest to tree, What happened folded and hyperlinked, baseline collapsed | read on the real #153 report |
| R8 | One store API serving entities, episodes, links and series from mapper.db | the workspace and the export read only it |
| R9 | The investigation workspace: Maltego-style signal canvas (left, ~50%): key entities, episodes, linking and driving entities; drop or add a key entity and watch it expand live; baseline hidden; right-click "Mark as baseline/expected" silences a node in the canvas and the report | usable on the real investigation |
| R10 | A full-width, resizable video-editor timeline under both panes: playhead scrubbing, play / pause / step, cumulative or sliding window, zoom into peaks | synced with the canvas and the report |
| R11 | The live report on the right (~50%, resizable), synced: a click or scrub in any pane selects the same episode in the other two | |
| R12 | Export: one self-contained HTML report (scripts and data inside) plus the Excel workbook | opens offline |
| R13 | Retire the entities/graph.html build, the graph.db seen-with hairball page and the dead Time resolution / Source nodes controls | nothing links to them |
| R14 | The self-improving loop is canonical parser extraction only, not report regex or prose patches | process rule |
| R15 | Installed copies auto-update: stored investigations keep opening (REPORT_VERSION, older maps read with stated limits) | |

### Stages

| Stage | Covers | Verification |
| --- | --- | --- |
| A1 per-entity drift | R1 | test file for drift; the next real report |
| A2 families in the map, semantic detections, auth context | R2, R3, R4 | rule tests on invented events; real report |
| A3 episode model, one linker, corroboration, report rebuilt | R5, R6, R7, R15 | report tests; real report |
| B1 store API | R8 | API tests |
| B2 workspace: canvas, timeline, live report, sync, mark as baseline | R9, R10, R11 | the page driven in the isolated harness |
| B3 export, retirements | R12, R13 | export opens offline; no links left |

R14 applies throughout.

### Answers from the reviewer (2026-12-11)

The four zoom levels (R6, R7, R12) are four levels of one report, the same in the live pane and the export, drawn by
ONE renderer so the two never drift:

1. Forest, one screen: a key-figure strip (key entities, period, sources covered and the sources not pulled, onsets
   and peaks, high-severity findings, credentials in clear); the most likely scenario as one line per episode with
   E/K chips and "shown via <entity>" marks, no raw kinds; one-line answers (initial access, commands ran vs sent,
   credentials in clear vs tokens, risky logons, data out, IDS alerts); the visible "not linked to the scenario"
   list; a collapsed Baseline drawer.
2. Time and peaks: the swimlane timeline (the workspace scrubber; in the export an interactive scrubber with a
   static print fallback) and one chronological episode table with filters: All, Scenario chain, New sources and
   peaks, Attack detections, Unlinked high, Baseline.
3. One card per episode (replaces Steps and Anomalous activity): why it stood out (new, back, peak, off-hours,
   drivers, first-seen entities); event context (the family's role, folded kinds with count, span, entities and an
   in-window example; the rest under a fold, no caps); the detections inside it, payloads grouped by pattern.
4. Evidence: Credentials found (K), logons with their whole context, indicators cross-linked to episodes,
   recommended actions, scope, criteria and coverage limits, folded raw events, the workbook.

Mark as baseline/expected (R9): per investigation only, kept in the investigation's own store, reversible from the
Baseline drawer. Never carried to other investigations; an organisation-wide suppression would be a separate,
explicit setting beside the blocklist.

### Ledger

| Stage | State | Evidence |
| --- | --- | --- |
| A1 | DONE (Release 15.0) | tests/test_drift.py (per-entity new source, shared change merged, first seen with the key entity, 15/5-minute bins, sparse source, off hours, report line); report-affected tests pass |
| A1 gap | closed in A2 (Release 15.1) | first_actions per change from kind_fam.action; tests/test_semantic.py FirstActionsTest |
| A2 | DONE (Release 15.1) | R2: kind_fam (family, role, action, fields) per kind, roles from fields (tests/test_semantic.py, tests/test_roles.py); R3: semantic rules with criteria on invented events (tests/test_semantic.py); R4: Logons table, step detail, raw events in report and workbook (tests/test_logon_context.py); regression fix: late key entity is a change (tests/test_drift.py LateKeyEntityTest); real-report reading pending the next #153 run |
| A3 | DONE (Release 15.2) | R5: corroboration lines and unlinked high never baseline (tests/test_episodes.py, tests/test_one_report.py); R6: episodes.build is the one model and linker (E/K ids, change links only through drivers, first-seen values and inside detections; second pass for an episode alone; host only across sources), story.build retired (tests/test_episodes.py, tests/test_story.py, tests/test_drift.py); R7: report rebuilt in four levels by one renderer (doc.py), external review's 6 items fixed, How it started counts the scenario's group and names an entry detection inside a change, table word for other linked groups (tests/test_incident_report.py, tests/test_one_report.py, tests/test_single_report.py, tests/test_creds_table.py, tests/test_attribution.py, tests/test_logon_context.py); digest masks every episode entity, docstrings are not report words (tests/test_sources_digest.py, tests/test_one_report.py); R15: REPORT_VERSION 13. Report-affected set 400 passed. Real-report reading pending the next #153 run. Minor, not fixed: Recommended actions are not in kill-chain order; Sources read omits a logons-only source |
| A review | external review of stage A: green light for B. Its points: What happened clickable with episode hooks (done in 15.3, tests/test_one_report.py test_what_happened_links_its_episodes_and_credentials); stray file in the checkout (removed); B2 renders the live report pane with the same doc.py blocks as the export, data-ep hooks on all four levels (assigned to B2) |
| B1 | DONE (Release 15.3) | R8: voyager/analyzers/incident/workspace.py keeps one snapshot per analysis in mapper.db (keys, period, series, episodes with group/state/entities/detections/K refs, signal entities, links link/also/corr) and per-investigation baseline marks by a stable key; GET /api/inv/<id>/workspace, POST /api/inv/<id>/workspace/baseline (tests/test_workspace.py: store, masks, marks across analyses, routes) |
| B2 | DONE (Release 15.4) | R9-R11: GET /investigations/<slug>/workspace (app/templates/workspace.html, app/static/js/workspace.js, css/workspace.css): canvas of episodes by group rows in time-rank columns with signal entities and labelled links, context menus (select, mark/unmark baseline, zoom, add/drop key entity with the in-page confirm); report pane = the report body stored at analysis time (workspace.save report_html, GET /api/inv/<slug>/workspace/report) in a shadow root, in-report timechart hidden there (kept in the file); timeline with lanes, play/pause/step, cumulative/sliding window, zoom to peak; selection and playhead synced across the three panes; jobs_running drives live polling; workspace.clear when the last mapped value is dropped. Evidence: tests/test_workspace.py and the report HTML tests (135 passed); driven in the isolated harness (invented fixture): canvas→report→timeline sync, report E link → all panes, mark/unmark baseline, step and play, 6 h sliding window, drop key entity → confirm → empty workspace and polling stops; no console errors. |
| B3 | DONE (Release 15.5) | R12: GET /api/inv/<slug>/workspace/export (one self-contained page: incident.export_page, marks shown; no external script or stylesheet, checked in the browser: 76 KB, no src/href to the server) and ?what=workbook (xlsx); Export HTML / Workbook buttons. Reviewer fixes: key-entity episodes from the steps' values and accounts (harness: key entity in E1-E7, E10); entity menu 'Mark its episodes as baseline/expected (n)' / 'Unmark its episodes (n)' (browser: marked and unmarked on an account). R13: graph page, its APIs, graph.html build (pivot_graph build), voyager/graph, transform_job and transforms removed; workbook Entities sheet from mapper.db ent; coverage and profiler from mapper.db (graph.db read only when present); a family exception no longer loses a pull. Tests: affected set 452 passed + the 3 failures fixed and rerun; test_gui_jobs teardown lock (pre-existing on 15.4: the K1 report job started by delete_job outlived the test) fixed by waiting for it; ruff clean; no console errors. |
