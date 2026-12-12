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

### G: Splunktego canvas (D4, stage 3)
- **G1** Facts store: one SQLite `graph.db` per investigation holding entities (kind, canonical key, attributes),
  relations (source, target, kind) and provenance rows (relation, run, window, index, sourcetype, parser id and
  version, SPL hash, window range, count, first/last seen, one masked excerpt). Relation totals are computed
  from provenance (count = sum within a search, the largest over searches, per the Stage 3 ruling C1; first = min,
  last = max), so ingest is idempotent per window and independent of
  order. A change counter supports "changes since N". *Accept:* the same windows ingested newest-first,
  oldest-first and twice give identical graphs; readers see consistent data while a window commits.
- **G2** Transforms: a registry of per-kind transforms (input kind, SPL template, parsers to run), shipped in
  `voyager/` plus an optional in-house folder from settings. Values go through the shared SPL quoting.
  *Accept:* hostile values stay one quoted term; unknown kinds are refused.
- **G3** Newest-first, quota-aware export: the exporter can plan windows from `latest` backwards, growing from
  a small first window, and before submitting a window it keeps its live jobs' reported disk use under a
  margin (default 1,500 MB of the 2 GB quota, a setting), waiting otherwise. *Accept:* window-plan order test;
  a mock where live jobs report high disk use holds the next submit until they are deleted.
- **G4** Transform jobs: one job runs the exporter and ingests each window as soon as it is downloaded:
  extract entities from `_raw` (the existing generic extractor), upsert facts, then delete the window's raw
  file. Each window records events, events per sourcetype and how many a specific parser handled (none yet:
  generic extraction counts as unparsed). *Accept:* mock-Splunk end-to-end: facts appear per window while
  later windows are still running; no raw file remains; a killed and resumed job doesn't double-count.
- **G5** Graph page: the investigation's live graph on a canvas (the pivot graph's renderer, no new library).
  Right-click an entity: the transforms and machines for its kind. Side panel: attributes, relations with
  counts and first/last seen, provenance with "open in Splunk" (exact SPL and window) and the excerpt. While a
  job runs the page asks for changes since its last version (304 when unchanged) and adds them without a full
  re-layout. More than 50 new neighbours of one kind from one node arrive as an expandable, paged cluster;
  nothing is truncated. Existing entity-mapper cases open on this page too (read from their current files).
  *Accept:* route tests (token, hostile labels escaped, since/304, cluster paging) and a real-browser check in
  an isolated instance.
- **G6** Machines: named chains of transforms with kind filters and a depth limit, shipped or from settings,
  run as one job with each step's results appearing as they come. *Accept:* chain order, filters and depth
  limit in tests.
- **G7** The sanitised graph export leaves out excerpts and provenance and redacts values as the pivot graph's
  `--sanitize` does. *Accept:* hostile-value test.
- **G8** Memory: peak and idle of the server and job processes are measured for a reference transform (mock
  Splunk, 200,000 events) and recorded in the ledger; later releases may not regress it. Target: under 1 GiB
  while working, under 200 MiB idle.

### Q: source reporting (D4, stage 4)
- **Q1** Profiler: an inventory (`index=* | stats count by index, sourcetype`), then per sourcetype, largest
  first and one search at a time, a `fieldsummary` and a sample of up to 1,000 recent `_raw` events (last 24
  h), within the G3 quota margin. Sourcetypes that transforms returned unparsed are profiled first; profiles are
  refreshed weekly. Splunk's fields are recorded as "Splunk says", never trusted.
- **Q2** Shape profile per sourcetype: format (JSON, key=value, CSV, syslog, XML, free text), key names, a shape
  token per value, length and timestamp statistics, counts.
- **Q3** Anonymiser, default-deny: only shape tokens and key names passing a strict test are emitted; index,
  sourcetype and source names become stable pseudonyms kept locally; a final check against every raw value and
  name in the sample blocks the post on any match. *Accept:* hostile fixtures (secrets, IPs, user and host names,
  company strings in key names, values shaped like keys, JSON with data in its keys): no fixture value or real
  name in any output.
- **Q4** Posting: every body goes to a local outbox; posting is off until the owner turns it on. Transport: the
  GitHub REST API with `requests` through the configured authenticated proxy; one issue per sourcetype found by
  a hidden marker (comment on change, nothing when unchanged); a pause between creations and `Retry-After` on
  403/429; long bodies split across comments, never cut; a failed post never fails the job and is retried
  next run; the token is never in a URL or log.
- **Q5** Settings -> Source reporting: repo, token (paste-only, DPAPI, shown only as set with Replace/Clear),
  proxy URL/user/password (password like the token), "Test connection", posting on/off, the outbox.
- **Q6** Coverage page: per transform and rolling over recent transforms (event-weighted), the unparsed
  sourcetypes ranked by events hit, and the owner's threshold (setting, 60-80%) for phase b.
- **Q7** (owner, 2026-12-08) "Analyse log structure" on an investigation: profile the raw events the
  investigation already holds (entity-mapper pulls and network exports), with no Splunk search, through the
  same shape profile (Q2) and anonymiser (Q3) into the outbox (Q4), one entry per sourcetype. Ships early, as
  Release 2.1, with posting not yet possible. Proxy authentication is Basic with the proxy's own user and
  password (owner, 2026-12-08: not the Windows account); an empty user means none, and a 407 reports that the
  proxy rejected or needs credentials.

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
- **P5** Parsers work on `_raw`. Splunk's extracted fields are used only for sources on a settings allowlist.
  Events that only the generic extractor handled count as unparsed for coverage (Q6).

### H: storage (D2 superseded by D4)
H1 and H2 are replaced by H6. H3-H5 stand.
- **H1** Network runs: after the analysis, merged request lines are split into a hot file and a cold file.
  - Hot holds lines referenced by non-benign units, plus lines from attacking sources (the report's "related
    crawling").
  - Cold holds the rest, compressed at a high ratio, with counts per site/path/status/hour.
  - Views, the store and findings read only hot. Full re-analysis reads hot + cold and gives the same result
    as before the split.
  *Accept:* end-to-end test showing an identical analysis from hot + cold, and the store built from hot only.
- **H2** Entity-mapper pulls: events consumed by a graph relation or an analyzer selector are hot; the rest are
  cold, with counts per index/sourcetype/hour. The graph and analyzers read hot; "include noise" reads both.
- **H6** Network runs and entity-mapper pulls move onto the streaming engine: newest first, each window analysed
  as it arrives (the Payload Analyzer per window on network runs), then its raw data deleted. Re-analysis
  re-queries Splunk from provenance. *Accept:* the same findings as the batch path on the existing fixtures; no
  raw files left after a run.
- **H3** Findings are written as one record per line per list (sources, callbacks, hidden, credentials), plus
  a small summary file. The page and the full lists stream and page from these with offset/limit; the worker
  never loads a whole findings file. Old `findings.json` is still read (converted once).
- **H4** Query results (the legacy query page) are stored as rows, not one JSON string; display and XLSX
  export stream them (openpyxl write-only).
- **H5** Existing investigations keep working: readers accept the old layouts, and a one-time conversion is
  offered rather than forced.

### W: newest first, analyse each window, keep what matters, dump nothing (D6, stage 4.3)
H6 is replaced by W. A "raw file" below is any file holding Splunk result events or a copy of them (export parts,
merged request files, temporary buckets, event dumps beside reports).
- **W0** Every pull (network runs, entity mapper, pivot graph, auth analysis, profiler, transforms) requests its
  windows from newest to oldest, small first and growing while windows come back sparse.
- **W1** The exporter hands each window's results, as they stream from Splunk, to the run's analyzer in the same
  process; no raw file is written. The analyzer commits what it keeps and the window's completion in one SQLite
  transaction. A killed run resumes at the first window not committed, which is fetched again; nothing is
  counted twice. The 2 GB quota rules (results deleted on Splunk once read) stay.
- **W2** Network runs (attack map): each window's requests are merged into `attack.db` (one row per site, path
  and query, with counts, times and sample events), and requests new to the run go through the Payload Analyzer
  in that window. No `export/` parts and no `requests.jsonl(.gz)`. *Accept:* the same findings and map as the
  batch path on the existing fixtures. The attack map and its report show the findings of the windows done so far
  while later windows run (progress says how much of the range is covered); no wait for the whole download.
- **W3** Entity-mapper pulls and the pivot graph (stages 1 and 2): counts, entities and relations go straight
  into the case's SQLite store per window; sample events are kept whole as evidence (N4).
- **W4** Authentication analysis: per window, authentication events become rows in SQLite; the report, the
  attack map's auth summary and the "Auth events (Excel)" workbook are built from those rows. No
  `auth_events.jsonl` (added in Release 3.2) and no event dump.
- **W5** Transform jobs (Splunktego) and the source profiler read the stream in-process too: no part file per
  window.
- **W6** What is kept: every fact and finding with its counts and time range, and the whole raw events a report
  shows as evidence (N1, N4). Everything else in a window is dropped once the window commits. Re-analysis
  queries Splunk again from provenance.
- **W7** Memory and disk do not grow with the number of events, only with what is kept: peak working set and the
  run folder's size measured on the N6 dump against Release 3.2.
- **W8** U1: investigations from before keep working: their parts, merged files and CSV/JSONL are still read
  where they exist, removable, and never rewritten.

*Accept (W0-W8):* windows are requested newest first; after a run of each kind on a mocked Splunk stream, the run folder holds no raw file; a run
killed mid-window and resumed gives the same store as an uninterrupted one; the findings, graph, auth report and
attack map equal the batch path on the existing fixtures; the N6 measurement is recorded.

### C: CPU and RAM at scale
- **C1** Full findings lists load asynchronously (no request waits up to 30 minutes); "show all" pages or
  virtualises in the browser.
- **C2** The network map is built from `attack.db`, not by loading the whole analysis.
- **C3** Store per-node figures come from one bottom-up aggregation, not a near-full scan per node.
- **C4** Upstream Payload Analyzer: the IOC email/domain patterns (`payload_analyzer.py` ~2243) run in linear
  time on long input without truncating values. Fixed upstream with a timing test, then re-vendored.
- **C5** Investigation polling returns "unchanged" when no job file changed since the client's last version
  (ETag/304).

### N: no count caps in Voyager's reports (owner, 2026-12-08)
Owner: "which type of security report can be trusted if the information is capped using numbers instead of
severity criteria?" A report never drops findings or evidence because a count was reached. It may leave something
out only by a stated criterion (dedup, severity, confidence), and then it says what was left out and how much.
Display paging, collapsed values and "show all" are fine as long as every item stays reachable in the report.
- **N1** Authentication report (`auth_analysis.py`, `auth_report_template.html`): every client OS user, path
  (via), target and client host of an account or source; every connection, outbound failure and alert logon.
  An account's events are grouped by what they say (result, code, source, client user, program, via), each group
  with its count, first and last time and one whole raw event; every event is in a group. Raw events are kept whole.
- **N2** Credentials (`credentials.py`): every credential in the report and in `findings.json`, every source and
  attack source of each, all reachable on the page.
- **N3** Attack map (`app/services/attack_map.py`, `attack_store.py`): every injection point, resource and source
  address of a selection is listed or reachable by paging; the auth summary of a database lists every account,
  source and event; an exported copy holds the details of every address and site with every payload; values of
  resources (commands, callback URLs) are stored whole.
- **N4** Network map and pivot graph: payload values, summaries and sample raw events are kept whole (shown
  collapsed). Sample events of an edge say they are samples, and of how many events.
- **N5** Console output and confirmations (`bf_check.py`, the workbench's remove/reset dialogs): every account,
  code and value they concern is listed.
- **N6** Memory stays bounded by aggregation, streaming and paging, never by dropping: the auth analysis of a
  200,000-event synthetic dump peaks at most 10% above Release 3's on the same dump. *Accept (N1-N6):* for each cap, a test with more items
  than the old cap shows the item past it in the report; full suite green.

### X: Excel workbooks instead of CSV (owner, 2026-12-09)
Owner: "don't use csv and instead export to xlsx directly". A CSV opened in Excel runs a logged value such as
`=HYPERLINK(...)` as a formula; a workbook written as text cannot. Voyager writes no CSV any more; files people open
are `.xlsx`. Reading CSV stays where it is input (Splunk responses, CSV-shaped log lines, older exports and
investigations, U1).
- **X1** One writer, `voyager/xlsx.py`, standard library only, streaming (rows go straight into the zip; memory does
  not grow with rows). Every string is stored as text, never a formula. Characters XML cannot hold are written as
  Excel's `_xHHHH_` escapes (a literal `_xHHHH_` is escaped too), so every character survives. Nothing is cut: a
  value over Excel's 32,767-character cell limit shows its start and continues whole in a "Long values" sheet; past
  Excel's 1,048,576 rows a sheet continues in "<name> (2)" with its header. Header row bold and frozen.
- **X2** Authentication analysis writes `entities/auth_events.xlsx` instead of `auth_events.csv`. The attack map
  reads the events from `entities/auth_events.jsonl` (a data file, not opened by people), or from an older
  investigation's `auth_events.csv`.
- **X3** Pivot graph writes `<graph>_entities.xlsx` instead of `_entities.csv`.
- **X4** The investigation page links the workbooks ("All entities (Excel)", "Auth events (Excel)"), and an older
  investigation's CSVs while they exist; the files route serves `.xlsx` as a download; removing or resetting mapped
  values removes the new and the old files.
- **X5** Query results: "Export CSV" is gone; "Export XLSX" uses the X1 writer. Unused CSV code in the page scripts
  is removed.
- **X6** Attack map SQL console: "Excel" downloads every row of the query (not only the rows shown), through X1.
- **X7** `splunk_export.py` writes JSONL only (`-f jsonl`, the default). The pivot graph's stage 1 pulls, which used
  CSV, pull JSONL. Older CSV exports stay readable: a finished older pull is read as it is, an unfinished one is
  started again (the pivot graph) or refused with how to start it again (`splunk_export.py run`).
*Accept (X1-X7):* a value starting with `=` reads back from the workbook as that text with no formula; an XML-illegal
character and a literal `_x0041_` read back unchanged; a value over the cell limit and a sheet over the row limit
(limits lowered in the test) keep every character and row; no production code writes CSV; full suite green.

### T: tests and UX
- **T1** `tests/test_voyager.py` is split per module. New tests cover `findings_worker`, the attack-map
  routes and the SQL console, `splunk_export` time parsing and SPL building, and `payload_assessor`.
- **T2** Settings shows the userscript state: connected or not, its version, whether its instance list
  matches, whether it can read cookies (BETA), and a reinstall button when needed.
- **T3** A long run warns when no keep-alive tab is open. Analysis and store steps report progress (step
  stage and elapsed time), not just exporter windows.

### K: shape reports that can be parsed (owner, 2026-12-09)
Owner, after the first issues were posted: "even the keys are masked, how can that be useful to parse anything?",
"I thought you were going to parse the raw instead", and "shipping the first 5 raw results doing our best to mask
the IPs and similar will give information regarding the sourcetype shape, we can just iterate the parser
identifying issues after each revision". A report must let a parser be written without the data leaving. Masking is
allow-list: what is not known to be structure or generic vocabulary becomes its shape token.
- **K1** Bodies carry nothing from Splunk's own field extraction ("Splunk says" is gone). Its values still widen the
  leak check.
- **K2** A key parsed from the raw is shown in the clear when it is structural: the key test of Q3 passes, or its
  name is made of letters, `_.-@[]` and at most 2 digits, at most 40 characters, every part a word (not shaped like
  an address, hash or number), no part from a real name of the inventory, seen in at least 10 events and 5% of the
  sample, and no piece of it equal to a sample value or name. Otherwise it stays `<key#N>`.
- **K3** Masked samples: the first 5 events of the sample, each whole (every line), with their exact structure
  (keys, punctuation, quoting, nesting, order). A key in a sample is shown as K2 decided for it; a word is kept
  only when it is generic vocabulary (the key word list or a short list of English function words) and not a
  sample value or name; every other value or word becomes its shape token.
- **K4** Line templates: for key=value, syslog and free-text events, the first line of each event as a K3 template
  with lengths dropped (`<int>`, `<text>`) and runs of masked words joined (`<words>`), with the number of events of
  each. Every template is listed; past 500 distinct templates the rest is counted (a stated criterion).
- **K5** Parse coverage: per format, how many events the raw parser read whole, and how many it could not read
  (key=value events with text outside the pairs, XML that does not parse).
- **K6** No raw value is stored: a profile keeps key names (as before), generic words, punctuation and shape tokens.
  The leak check of Q3 still runs on every body.
- **K7** Profiles made before K are made again on the next run, whatever "Re-profile after" says, and their issues
  get the new body as a comment. Samples do not change a shape's hash; templates of at least 5% of the sample do.
*Accept (K1-K7):* every hostile fixture's body has no sensitive string (samples and templates included); a
key=value fixture's sample keeps its keys and `=` with values as shapes; a free-text fixture gives a template that
keeps its generic words; a structural key seen in 10+ events is in the clear, one seen in 2 is not; no "Splunk says";
an old profile is profiled again; full suite green.

### L: source families, parsers that measure themselves, detections (owner, 2026-12-09)
Owner: "implement heuristics for each source type, then the parser and within the parser you can implement a
metrics generator to update the issue and give you more feedback", and "heuristics to detect the source type: http
log, active directory...". The detection target is the usual web-to-directory chain: a web application taken over
(RCE or SQL injection) leaks credentials or runs as its service account, which then reads many accounts from Active
Directory. The sanitising of what is posted stays best effort (owner, 2026-12-09); issues can be trimmed by hand.
- **L1** Family detection. Each profiled source is scored against source families from its profile only (format,
  key names, value shapes, line templates; never Splunk's fields): `http` (web server, proxy, WAF access logs),
  `windows` (Windows event logs, including the Security log of domain controllers), `network` (firewall and flow
  logs), else `unknown`. A family is a plugin: a detector, a parser and a version. The detector returns a score
  and the evidence it matched (key names, template features). A source can be bound to a family by its pseudonym in
  a setting when detection is wrong.
- **L2** Family parsers read `_raw` into canonical fields. `http`: time, client_ip, user, method, host, uri, status,
  bytes_in, bytes_out, user_agent, referrer, action. `windows`: event_id, computer, account (target and subject),
  logon_type, process, parent_process, command_line, src_ip, service, ticket_encryption, object (directory object
  or share). A parser maps the source's own key names to these from aliases (`c_ip`, `src_ip`, `clientip` ->
  client_ip), and also reads a request line (`GET /x HTTP/1.1`) or an XML or key=value Windows rendering. Facts
  (P1) follow from the fields: client_ip requested host, account logged on to computer from src_ip, process
  started process.
- **L3** Metrics generator. When a source has a family, the profiler runs the family's parser over the same sample
  and the report gains "Parser metrics": family and parser version with the detection score and evidence; events
  read whole, partly, not at all; for every canonical field its fill rate and value shapes; the key-to-field
  mapping used and the keys left unmapped; the K4 templates of the events not read; for `windows` the count of
  each event ID (public codes, shown in the clear); parse time per 1,000 events. Counts, shapes and key names only.
  A source with no family gets its best three scores, so a missed family shows.
- **L4** Feedback loop. A source whose family or parser version changed since its last report is profiled again on
  the next run, whatever "Re-profile after" says, and its issue gets the new report as a comment.
- **L5** Coverage counts an event as parsed when a family parser read it whole (P1's "parsed").
- **L6** Detections (stage 11, detailed when the L3 metrics show the parsers read the sources): `http`: injection
  and command payloads (the Payload Analyzer), error bursts per client, responses far larger than usual for a URL,
  first requests to script paths, scanner agents. `windows`: a web server process starting a shell or a directory
  tool, the service account logging on interactively or from a new host, logons with explicit credentials, AppLocker
  blocks; on domain controllers bursts of Kerberos service tickets (weak encryption) and one account reading many
  directory objects. Each detection is a fact in the graph with its provenance.
- **L7** Chain view (stage 11): from a detection, pivot through host, service account and the accounts and objects it
  touched, on one timeline.
*Accept (L1-L5):* invented fixtures of an access log (key=value and request-line), a Windows Security log
(key=value and XML) and a firewall log are each detected as their family with the evidence listed, an unrelated
fixture is `unknown` with its best scores; each parser fills the canonical fields of its fixture; the report of a
family source has "Parser metrics" with fill rates, mapping, unread templates and (windows) event ID counts and no
sample value; a parser version bump re-profiles the source and comments on its issue; the leak check still runs on
every body; full suite green.

### M: the feedback loop runs by itself (owner, 2026-12-09)

Owner: with the GitHub integration in place, waiting for someone to click *Profile sources now* is a self-imposed
restriction; discovery of unsupported sources and tracking of parser updates are automatic.
- **M1** Discovery. While a Splunk session is active, the app inventories Splunk's sourcetypes at least once a day
  (not only every "Re-profile after" days). A run profiles only new sources, those older than "Re-profile after"
  and those a changed parser reads (L4), so a new sourcetype gets its issue within a day.
- **M2** Parser updates. Each finished profiler run records the family parser versions it used; when the installed
  versions differ (an update), the next hourly check runs the profiler, which re-profiles the sources those parsers
  read and comments their metrics. An installation that never recorded versions counts as changed.
- **M3** Triage labels. Every posted report labels its issue with the family that read the source (`family:http`)
  or `unsupported`; an earlier family label is removed and labels set by hand stay. A failed label call is logged and
  does not fail the post.
*Accept (M1-M3):* the hourly check starts the profiler after 24 hours without an inventory and after a parser
version change, and not otherwise; a run records the versions; labels follow the family across posts and keep
manual labels; a refused label call leaves the entry posted; full suite green.

### V: every reported source is read (owner, 2026-12-09)

Owner: "focus on adding support to cover all the reported issues including whatever side feature is needed for
their proper integration". The reported sources (the shapes issues, surveyed 2026-12-09 from their latest reports)
are web and proxy access logs in key=value, JSON and many text layouts; one Windows Security source; firewall and
flow logs in key=value and text; Linux and Unix host logs (sshd, PAM, sudo, auditd, hypervisor host agents); an LDAP
directory server's access log; application logs (timestamp, level, thread or component, message) in text, JSON and
XML; syslog relays that wrap any of these; two CSV exports; one source with no events. Detection stays parsing (L1).
- **V1** Envelopes. A family reads the payload of an event wrapped in a syslog header (RFC 3164 or RFC 5424, with
  or without a relay's own leading timestamp and address) as it reads the bare payload; the header's time and host
  fill `time` and `host` (or the family's equivalent) when the payload has none. One shared reader, before every
  family; the "Readings" line names it (`envelope`).
- **V2** http variants. The combined and common log formats are read with leading fields (an X-Forwarded-For list,
  a virtual host, a `name;address` pair) and trailing extra fields; a squid-style native line (time, elapsed, client,
  action/status, bytes, method, URL); JSON keys of access logs. `client_ip`, `status` and `bytes_out` are filled
  for these, not only the request line.
- **V3** network variants. Text renderings of connections: `from A[:p] to B[:p]`, `A[p] to B[p]`, `client=A:p`
  with `local=B:p`, `src A sport p dst B dport q`, allow/deny wording as `action`, byte counts.
- **V4** Family `unix`: host logs of Linux and Unix. Fields: time, host, program, pid, user, src_ip, src_port,
  action (accepted, failed, opened, closed, command, changed), command, process, audit_type, uid. Readers: sshd,
  PAM session, sudo and su lines, logind, sssd; auditd records (`type=... msg=audit(...)` with uid/auid/exe/comm and
  key=value); hypervisor and agent lines with `user=` or `from <addr>`. Recognised: a program or audit type plus a
  user, address, action or command. Facts: account logged on to host from IP; account ran command on host.
- **V5** Family `directory`: directory server access logs. Fields: time, conn, op, operation (BIND, SRCH, MOD, ADD,
  DEL, MODRDN, CMP, EXT, UNBIND, ABANDON, RESULT, connection), dn, base, scope, filter, attrs, result, entries,
  elapsed, client_ip, server_ip. Readers: `conn=N op=N OPERATION key=value...` lines (also `fd=`/`slot=`
  connection lines), the same keys in key=value renderings, Windows directory-service search events (1644) through
  key aliases. Recognised: conn plus an operation or a result. Facts: client IP bound as DN; DN searched base
  (with entries returned, for enumeration).
- **V6** Family `app`: application logs. Fields: time, level, thread, component, message, user, client_ip, url,
  session, error (an exception or error class). Readers: a level word (TRACE, DEBUG, INFO, NOTICE, WARN, WARNING,
  ERROR, SEVERE, FATAL, CRITICAL) in the level position of a text line (bracketed, after the timestamp, or after
  a thread or component), JSON and XML keys (level, severity, logger, thread, msg, message...), and inside the
  message generic patterns (`user=`, `User: `, `IP=`, a URL, an exception class). Recognised: a level plus a
  component, thread or message. The family is the last one tried for the choice: when another family reads at
  least as many events, the other one is chosen (a web server's error log is http if http reads it).
- **V7** Every reported source accounted for. After the next automatic profile run (M1/M2), each source issue's
  latest metrics show a family that recognises at least 80% of its events, or the issue says why none can (no
  events; no structure a parser can use, with the templates as the evidence). An issue whose source is read is
  labelled with its family (M3); one that cannot be is answered with the reason. The issues are reviewed against
  their metrics and the parsers fixed from them until this holds. (Owner, 2026-12-09: "normally the tendency is
  towards 80%"; the bar was 50%. Family detection keeps its 50% threshold: it only chooses which parser reads a
  source, so a source read 50-79% keeps its family label and counts as under the bar.)
- **V8** Integration: family facts in graph.db (the L2 deferral). A transform window adds the facts of every event a
  family recognises, with the family as parser and its version, the event's redacted excerpt and time, folded like
  the other facts (one row per relation). Kinds outside graph.db's are mapped: service to account, object to file;
  a value that is not a valid entity of its kind is dropped. The bounded per-sourcetype family check (L5) stays.
- **V9** Cost. Every family together stays within about 60 microseconds per event on the fixtures (the profile reads
  at most 10,000 events; the transform tries one family per sourcetype after its first 1,000 rows).
- **V10** Family `mail` (added 2026-12-09 from the survey: one "CSV export" is a mail server's message tracking log,
  whose rows a quoted line break in a subject splits, so the same source also shows as key=value and syslog). Fields:
  the documented 30 message tracking columns (time, client and server IP and host, source, event, message IDs,
  recipient, recipient status, bytes, subject, sender, return path, direction, original client and server IP, log ID,
  schema version...). Readers: a row read by column (time first, an event ID ninth); the head of a split row up to
  the break; the tail of a split row from its end (log ID, schema version last); the same field names as keys.
  Recognised: an event ID or the row's schema tail, plus a sender, recipient or message ID. Facts: sender sent mail
  to each recipient; the (original) client IP sent mail as the sender.
*Accept (V1-V10):* invented fixtures (never data from the issues) for each variant above are read by their family
with the fields listed; the envelope fixtures read the same as the bare ones; each new family's metrics appear in
the report; an unrelated fixture stays `unknown`; a transform over a fixture window writes family facts with the
family as parser; the benchmark holds; full suite green; then the issues' metrics meet V7.
- **V11** Coverage measured in Splunk (owner, 2026-12-09: "define a set of regex... and run an open search over the
  sourcetype in splunk to report the number of matches"). Each family has a Splunk-side signature, a few regular
  expressions that select the events its parser reads. The profiler runs one stats-only search per profiled source
  over a stated window (events counted, none returned, so the search disk stays small) and the report's Parser
  metrics gain, per family, the events matched out of the events in the window. *Accept:* each family's signature
  matches its fixtures and not an unrelated one; the search string is stats-only with the window stated; the
  metrics carry the counts; full suite green.

### E: the entity mapper reports anomalies, in a layout that can be resized (owner, 2026-12-09)

Owner: "expand the entity mapper with: resizable sections, I cannot make an screenshot of the timeline because I am
forced to scroll; dangerous/suspicious event detections", and "it looks very PoC, the UI is not polished like the
other reports... It would be very useful if it could create a report on anomalous events based on the timeline.
Like source detected for the first time, high spike of number of events over otherwise constant behaviours, data
leak patterns detected, web attack pattern detected... maybe even cross check suricata alert (we have a sudden new
log source related to suricata and spike in the current investigation) with the rest of recorded events".
Every detection states its criterion; none is dropped by a count (N). All of it reads only what the mapper's pulls
already hold: the events containing the mapped values.
- **E1** Resizable layout. The evolution graph has splitters between the graph and the side panel and between the
  graph and the timeline. They move by mouse drag and by arrow keys when focused; a double click restores the
  default. Sizes persist per browser (localStorage). The graph keeps its view and the timeline redraws to the new
  width.
- **E2** Whole timeline. A "Fit lanes" toggle sizes the timeline to every lane, so nothing scrolls inside it. A
  "Save timeline" button writes the whole timeline (every lane, full width) as a PNG on the user's click.
- **E3** Polish. The graph page uses the reports' palette (the auth report's colours, with dark mode), groups its
  controls, and keeps every current function.
- **E4** Capture at pull time. A built-in analyzer `anomalies` checks every raw event of a pull against stated
  rules: web attack (SQL injection, command injection, path traversal, script injection, JNDI and template
  injection, web shell requests), data leak (private keys and credentials in clear, dump, archive and upload
  tooling) and IDS alert (Suricata EVE alerts, Snort/Suricata fast-log alerts). Each rule has an id, a category, a
  severity and its criterion as text. A matching event is kept whole once (time and raw hash) with its rule ids.
  For every source and 60-s bin it keeps the events and, when the event states a byte count, the bytes. The check
  costs no more than about 25 microseconds per event on the fixtures.
- **E5** Timeline anomalies, from what the store holds. *New source*: a source whose first event comes after the
  mapped values were seen in other sources for at least max(24 hours, 10% of the period). *Event spike*: per value
  and source, an hour (adjacent hours merged) with at least 10 events, at least 3 times the median hour and a
  robust z-score (median, MAD) of at least 5, over at least 24 hours of history. *Volume spike*: the same rule on a
  source's hourly bytes with at least 1 MB in the hour (data leaving or entering far above the usual). A series is
  "otherwise constant" when the source has events in at least half of its hours; a sparse or bursty source gives
  no spike (a late one is a new source). *New source with a spike*: a new source whose busiest hour within 24
  hours of its first event has at least 10 events and either 3 times its median active hour or the source has
  fewer than 24 active hours (it arrived as a burst); raised to high.
- **E6** IDS cross-check. Alerts are grouped by signature, source and destination address. Each group lists the
  other recorded events of its addresses within 15 minutes of an alert: per source the count with its first and
  last time (from the mapper's entity bins), and the other detections on those addresses.
- **E7** Report. `anomalies_report.html`, styled like the auth report: summary cards per category, an hourly
  timeline of the sources with every finding marked, the findings (severity, category, criterion, source, value,
  first and last time, events), each opening to every event it holds (paged, whole), and the IDS cross-check.
  `anomalies_events.xlsx` has every kept event and every finding; `anomalies_facts.json` gives each detection as a
  fact (P1) with its addresses and source.
- **E8** Graph. The built graph carries the detections: a timeline lane per category and an overview list of every
  detection; a click moves the cursor to its time and selects its source. A sanitised build keeps the category,
  criterion, time and count only.
- **E9** U1. A store from an earlier version has no capture tables: the timeline anomalies (E5 except the volume
  spike) are still found, and the report says that pattern and IDS detections need a pull made by Release 9 or
  later. Nothing is re-pulled by itself.
*Accept (E1-E9):* a template test finds the splitters, the persisted sizes, Fit lanes and Save timeline, and no
fixed timeline height; invented fixture events trigger each rule (and benign look-alikes do not); a synthetic hourly
series with one burst gives one spike with its criterion while a steady or a too-short series gives none; a source
starting late in a fixture case is a new source; an IDS alert fixture lists the other source holding its address
within 15 minutes; the report and the workbook hold an item past any former display limit; the graph data carries
the detections, sanitised without raw text; an earlier store gives the timeline anomalies and the stated note; the
per-event cost holds; full suite green.

### F: investigations report back so the logic improves (owner, 2026-12-10)

Owner: "make the current investigation provide feedbacks so that the reports can be analyzed and the logic
improved", "translate the entity report masking each source type to the current hash, the log entries to their
sanitized versions and allow you to look at what was discovered", and "create an issue per report and create a
feedback-autoupgrade loop". The same rules as the source reports hold: shape only, values replaced, a leak check
over every line, the private shapes repository, posting only while it is on.
- **F1** Digest. Each investigation with an entity map gets a sanitised digest (`voyager/sources/digest.py`) made
  from its `entities/` case (mapper.db, case.json, the anomalies analysis). It holds:
  - the mapped values as `SEED_N (type)`;
  - every source as its index and sourcetype pseudonyms (`ix-…`, `st-…`, the shapes issues' own), with its stage-1
    and pulled events, the entity types found (distinct values and events per type) and the family read share over
    its kept sample events;
  - the values found together in one event (`SEED_1 <-> SEED_2`, events);
  - the detections: rule, category, severity, criterion, source, count and time, and the templates of their events;
  - the kept sample events of each source as masked templates: values masked as in the shape reports, the mapped
    values and the extracted entities written as their placeholders (`{SEED_1}`, `{IP_3}`) where they stood, each
    with the family that read it and the canonical fields it filled.
  Times are offsets from the investigation's first event. No value, host, index, sourcetype, search or path leaves.
- **F2** Leak check. Every line is checked against the mapped values, the extracted entity values, the hosts and
  the index and sourcetype names; a line with one is withheld, and the digest says how many and where.
- **F3** No caps (N). Distinct templates are the only grouping, each with its count; every one is in the digest. A
  digest over GitHub's limit goes out as continuation comments, nothing cut.
- **F4** One issue per investigation. The digest is queued in the source outbox under the investigation's
  pseudonym `inv-…` and posted as the issue `Investigation inv-…` with the label `investigation`. It is made while
  posting is off too (the Sources page shows it) and leaves only while posting is on.
- **F5** The feedback-autoupgrade loop. An hourly check digests each investigation again when its entity map
  changed or a release changed the digest, the family parsers or the detection rules (versions stated in the
  digest). An investigation whose entity jobs are running waits. An unchanged digest adds nothing; a changed one
  is a comment on the same issue, so a release made from a digest shows its effect there without a click. The
  check starts the poster when it queued something and posting is on.
- **F6** The watch tasks wake the maintainer thread for a new or changed investigation issue; its analysis turns
  into parser and rule fixes, released like any other.
- **F7** Cost (C). The digest reads the store with streamed queries; memory grows with distinct templates, not
  events. No Splunk search.
*Accept (F1-F7):* an invented fixture case gives a digest with the pseudonyms, placeholders inline in the
templates, the family reading, entity counts, the seed pair and a detection with its criterion, and none of the
fixture's values, hosts, index or sourcetype names; a line that still holds a value is withheld and counted; a
digest past the limit splits with nothing lost; the outbox posts it as `Investigation inv-…` with the label
`investigation`; the tick queues it once, adds nothing when nothing changed, re-digests after a version change,
skips a busy investigation and starts the poster only while posting is on; full suite green.

### I: the incident report, from the forest to the trees (owner, 2026-12-10)

Owner: analysts and AI tooling look at single events and miss the whole; the report goes the other way, from the
forest to the trees, adding abstraction layers that explain the chain of events, and is fit to share.
- **I1** A new analyzer, `incident` ("Incident report"), writes `incident_report.html` (self-contained, readable
  without scripts, prints cleanly) and `incident_report.md` with the same content, from the investigation's
  entity-mapper store and its anomalies.
- **I2** Layers, top down; each summarises the one beneath and points to it (revised 2026-12-10, Release 11.5, from
  the owner's goal: "The purpose is clarity, less is better. We need to be able to tell how the account was
  compromissed, if it leaked the passwords or was only using remote command calls, what suspicious actities it
  triggered and so on", and "the approach should try to be as generic as possible, so the next investigation that
  is not about a compromissed account won't get penalized"): (1) **Summary**: labelled answers, each present only
  when a detection gives it, each naming its steps: how it started (the probable entry point, or the earliest sign
  and that nothing links to it), commands run (with the most common command), credentials in clear (by name or
  kind, and whether before or after the first command), data taken out, IDS alerts (signatures and counts), other
  attack patterns, one "not seen" line for the absent questions, and one line pointing to the context table.
  (2) **Timeline**: one row per attack step: time, phase and ATT&CK technique, what, where, amount. (3) **Steps**:
  every attack detection in time order with its source, hosts and its link to an earlier step. (4) **Evidence**:
  under each step, every distinct payload (URL-decoded; the request or command, or the IDS signature with its
  addresses) with its count and first time, and in the HTML its events. New sources and spikes are **context**
  (changes in the period, not attack patterns): a table of their own, not steps.
- **I3** Links state their evidence. Steps that matched the same events (several rules on one request) say so ("N of these events also matched step k", revised 2026-12-10, Release 11.6). Otherwise a later step "most likely led to" from an earlier one only when both hold the
  same indicator (address, domain, URL, account or email) other than the investigated values; "then, on the same
  host" when they share only a host; otherwise "followed by", with the time between. The probable entry point is
  the earliest probing, access, execution or persistence step that a later step links to by indicator or host; when
  none, the report names the earliest sign of attack instead and says that no link was found.
- **I4** Credentials in clear and private key material are masked everywhere in the report (the key or name and
  the separator stay).
- **I5** Indicators (every address, domain, URL, account, email and host of the attack steps' events, other than the
  investigated values, with first and last time and the steps that hold it; since Release 11.6 one row per group of values held by the same steps, every value kept), recommended actions for the phases
  found, and scope and limits (period, sources read, each criterion used, notes of the anomalies analysis, and that
  links are inferred from time and shared indicators, not proven).
- **I6** Nothing is capped (N): every detection, payload and indicator is in both files.
*Accept:* an invented case (SQL injection, then a command injection that downloads from an external address, then
an upload to the same address from another source, then a new source) gives a summary naming the SQL injection
date and the entry point, a timeline in kill-chain order, "most likely led to" between the command injection and the
upload via the external address, the decoded SQL payload, a masked credential, no unmasked secret, the same steps in
the Markdown; full suite green.

### J: one report, built on the timeline (owner, 2026-12-11)

Owner: "combining all 3 reports into a single one" (the anomalies, authentication and incident reports), and "make
it focus on the timeline and explain what can be found in the spike. We could also highlight what the report
considers anomalus activities (spikes and loads)".
- **J1** The entity mapper offers one report: the `incident` analyzer ("Incident report"). The `anomalies` and `auth`
  analyzers keep collecting at pull time (the incident report and the attack map read their tables) but are no
  longer listed as reports of their own (`listed = False`); their earlier files stay where they are.
- **J2** The incident report carries what the three reports told: the attack steps and evidence (I1-I6), every
  anomaly detection, and the logons. One workbook, `incident_events.xlsx`, holds every finding, every matched event,
  every logon event and every value of every anomalous window (nothing capped, N); `incident_facts.json` holds the
  facts of both analyzers for the shared graph.
- **J3** The timeline is the spine: one table, in time order, of every attack step and every anomalous window (new
  source, back after a silence, busy window, event spike, volume spike), each row marked as an attack step or as
  anomalous activity, with why it is anomalous in a few words (the peak against the median hour, the silence, the
  share of active hours).
- **J4** Anomalous activity has a section of its own: for each anomalous window, what it holds. Its events and
  their source; the values (address, account, host, domain, URL, email) that drive it, a driver being a value with
  at least 10 events in the window at a rate per hour at least 3 times its rate per active hour outside it in the
  same source (a value never seen outside it counts with any rate); how many other values were in it and how many
  of them were first seen there (every one listed in the workbook); and the attack steps and logons that fall in
  it. The investigated values are not drivers (they are in every event).
- **J5** Logons: the summary says how many logons succeeded and failed, of how many accounts from how many sources,
  which accounts were locked, and which account logged on after failed attempts (when, from where, after how many).
  Two kinds of attack step come from the logons: "Password guessing" (credential access, T1110), a source with at
  least 10 failed logons within 10 minutes; and "Logon after failed attempts" (initial access, T1078), an account's
  first success after its failures. A Logons section lists every account with its results, sources and those times.
*Accept:* an invented case with an event spike driven by one new address among steady traffic, a source with 12
failed logons in 5 minutes then a success for the same account, and a SQL injection step: the entities page lists
only the incident report; the timeline shows the spike marked as anomalous activity and the two logon steps in
time order with the SQL injection; the spike's section names the new address as its driver and the steps inside
it; the summary names the account that logged on after failures; the workbook holds the spike's every value; the
Markdown says the same; full suite green.

### K: a single report with everything (owner, 2026-12-11)

Owner, after Release 12: "why yet again after requesting you to merge the 3 reports into one, we still have rebuild
graph button and similar?" and "I want a single report with everything". J kept the graph and the network analysis
apart; K brings them in.
- **K1** One report, written by itself: the incident report is written again as the last step of every job that
  changes what it tells (Search and map, a change of the graph options, removing mapped values, a network analysis
  run and its re-analysis). The page has no "Incident report" and no "Rebuild graph" button: changing the graph
  options (time resolution, source nodes) redraws the graph and rewrites the report without querying Splunk. The
  page's toolbar links the report when it exists. An analyzer that writes the report by itself (`automatic`) has no
  button; its files are linked.
- **K2** The report holds the evolution graph: in HTML an "Evolution graph" section after the timeline shows it
  (graph.html of the same folder); in Markdown the section names the file.
- **K3** The report holds the network analysis: each run's attack payloads become attack steps, one per attack
  category and stage (probing, enumeration, extraction, exploitation) with its requests, first and last time, source
  addresses and target sites; probing is "Probing and reconnaissance" (T1595), command execution past probing is
  "Execution" (T1059), the rest "Initial access" (T1190). Evidence: the payloads by pattern. Every payload of the
  extraction and exploitation stages is listed; the probing and enumeration stages give each pattern with its count
  and one example (a stated criterion: what the attack did is listed in full, what it tried is counted); every
  payload of every stage is in the run's attack map, which the step links. Credentials seen in a run's request URLs
  are a step "Credentials in request URLs" (T1552) with their count and sites, the values masked. The run's own report
  is no longer linked from the page; its attack map is.
- **K4** "Share structure" (the shapes reports, not a report to read) moves into a "Diagnostics" fold. The
  Splunktego canvas (Graph) stays: it is the pivot workspace, not a report.
- **K5** An investigation with network runs and no mapped values still gets the report.
*Accept:* an invented case with mapped values and a network run whose store holds an SQL injection extraction payload
and probing payloads: the page has no Incident report or Rebuild graph button and the Search and map job ends with
the report step; the report shows the graph section and network steps with the extraction payload listed and the
probing pattern counted with the attack map named; a network-only investigation gets the report; full suite green.

### L: credentials the reader can check (owner, 2026-12-11)

Owner, reading the Release 12 report of a real case: "a security report must be able to validate that the
afirmation is indeed valid" and "I would go as far as too providing a table with the clear passwords instead". A
masked "password=****" cannot be checked: a hash, a redaction or a variable reference reads the same.
- **L1** Every credential value the report masks gets a verdict with its reason: *in clear*; *hashed* (an
  algorithm-prefixed digest such as hmac-sha256:..., a crypt string $1$/$2b$/$5$/$6$/$argon2..., an LDAP {SSHA}-style
  value); *redacted* (only mask characters, or a redaction word); *placeholder* (a variable reference such as ${X},
  $X, %X%, {{x}}, %s); *key ID* (an access key ID names a key, it is not its secret); *private key*. Only values in
  clear are leaks.
- **L2** The report has a "Credentials found" section: one row per distinct value and account, with the value as
  found (a private key by its header and length), the verdict and why, its shape (length and character
  classes), the account it belongs to when the record names one, the field or option that carried it, where it was
  disclosed (log record, process command line, request URL, request body), sources, hosts, first and last time,
  events, the steps it appears in, and where the raw events are (rows of the workbook's Events sheet, or the network
  run). Values in clear appear only in this section: steps, summary, timeline and indicators stay masked and name the
  section's rows. Every value is listed (no cap).
- **L3** A credential step (Credential in clear) whose values are none in clear is not an attack step; its values stay
  in the section with their verdict. The summary's "Credentials in clear" counts only values in clear.
- **L4** A network run's credentials in request URLs (K3) come from its credentials.jsonl: same rows, same verdicts.
- **L5** The digest carries the section with each value replaced by a placeholder (the same placeholder wherever the
  same value appears) and its verdict and shape, never the value; accounts named in credentials (a command's
  user:password, a user field next to a secret, a domain\account) are account placeholders everywhere; times in the
  report's text (step details included) are offsets like every other time.
- **L6** A report kept up to date without a button (owner: "I just see the button Search & Map and the rest are
  buttons to open the reports"): the report records its report format (raised only when a release changes what
  the report says, not on every app update: owner, 2026-12-11, on the CPU a rewrite costs); opening an investigation whose
  report is missing or older, with values mapped or a network run, queues the report job (no Splunk search) unless
  an entities job is already queued or running; once per report format, even if that job fails.
*Accept:* an invented case whose events hold a password in clear in a command's -u option, an hmac-sha256 digest in a
password field, a masked password and an access key ID: the report's section lists the four with verdicts in clear,
hashed, redacted and key ID, the clear one in clear with its account, shape and workbook rows; the hashed and redacted
ones make no "Credential in clear" step; the digest shows placeholders and shapes, no value and no account name; a
step detail's time is an offset in the digest; opening an investigation with an older report queues one report job, opening it again does not; full suite green.

### O: one output (owner, 2026-12-11)

Owner, on the investigation page after Release 13: "you have combined the report generation pipeline but not the
output"; "Why do I have an anomaly, a graph, a incident report and so on?" (shapes issue #1 shows ten buttons). The
page offers two things to open, the Report and the Workbook; the Graph tool (a pivot tool, not a report) and each
network run's attack map (a drill-down from the report's network steps) stay.
- **O1** The Report is one self-contained file: the evolution graph is inside it (the graph page as the frame's
  content), not a link to graph.html beside it. The Markdown copy names the graph as part of the HTML report.
- **O2** The Workbook is one Excel file: the findings, the events, the anomalous windows and the logon events (J2),
  plus every entity of the mapped values (the graph's entity list, every value whole, no cap) and every network run's
  findings (attack sources, callbacks, targets and credentials as each run's findings hold them: the credentials
  masked; their values are in the report's Credentials found).
- **O3** The page shows Report and Workbook in the toolbar, the Graph tool, and each network run's attack map. It
  links no other file: not the graph page, the graph's entity list, an analyzer's own report or workbook, a run's
  own report, nor any file an earlier release wrote. Those files stay on disk, unlinked (removed with their values
  as before).
- **O4** The report format is raised (REPORT_VERSION 3), so opening an investigation rewrites its report and workbook
  once (L6).
*Accept:* an investigation holding every file earlier releases wrote (anomalies, auth, graph, entity list, incident
outputs) and a network run with its own report: the page data and script name only the report, the workbook and
the run's attack map; the report holds the graph and no graph.html reference; the workbook has Entities (a value
longer than an Excel cell whole) and Network findings sheets; full suite green.

### Y: passwords found in clear searched again (owner, 2026-12-11)

Owner: "take all the clear text password and fill them back into the investigation as a way to detect other time
references. And generate a combined report." A password the report shows in clear is a value of the incident: where
else and when else it appears tells how far the leak went. Searching it writes it into the search engine's own
search history; the owner accepted that.
- **Y1** Every job that writes the report again under the entities lock (mapping values, redrawing the graph, the
  report on its own) ends with one step: each value the report's Credentials found lists as in clear, 6 characters
  or more, not yet a mapped value and not unmapped by the user, is searched as a mapped value of the kind credential
  over the investigation's range; the graph and report are written again; new values found the same way are searched
  in turn until none is left. The values reach the search from the investigation's files, never a command line. Opening
  an investigation with such a value pending queues that job once (L6).
- **Y2** A credential value is shown only in the report's Credentials found table. Everywhere else (the page's
  mapped values, the job titles and logs, the search folders' names, the logged searches, the graph, the report's
  other sections) it is named by its row (K-ref) and shape. Unmapping it from the page works by that name and keeps
  it from being searched again.
- **Y3** The report's scope says that passwords found in clear were searched as mapped values and are shown by their
  Credentials found row.
- **Y4** The digest carries no credential value: a credential mapped value is a placeholder with its shape.
*Accept:* an invented investigation whose report lists a clear password of 6 characters or more, one shorter and a
hashed one: the step searches only the first, with the credential kind and the value read from the file; a second
pass with nothing new stops; an unmapped one is not searched again; the page data, the job log, the folder names,
the graph and the report outside Credentials found hold no credential value; the digest holds none; full suite green.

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

### Stage 3 evidence (2026-12-08)

- Commits ef74e35..HEAD on `maturation`, one per finding (G1, G4, G3, G2/G6, G4/G6, G5 API, G5 page,
  G5/G7/U1, the mock fix, G8, then the review fixes below). Task plan: `docs/plans/2026-12-08-stage3-splunktego-canvas.md`.
- Tests: G1 in `tests/test_graph_store.py` (newest-first, oldest-first and twice give one graph; a reader during
  a commit sees the old graph; a search repeated or widened counts once; newer schema refused). G2 and G6 in
  `tests/test_transforms.py` (hostile values stay one quoted term, unknown kinds and placeholders refused, chain
  order, filters, depth limit). G3 and G4 in `tests/test_transform_job.py` (window-plan order, the quota hold
  released when live jobs are deleted, facts per window while later windows run, no raw file left, a killed and
  resumed job doesn't double-count). G4 extraction in `tests/test_graph_extract.py`. G5 in
  `tests/test_graph_routes.py` (token, escaped hostile labels, since/304, cluster paging, node details with
  provenance) and `tests/test_graph_view.py` (clusters over shared hubs). G7 and U1 in
  `tests/test_graph_legacy.py` (a Release 1 entity-mapper case opens, imports without any file changing,
  resumes an interrupted import, a second import is refused; sanitised export with hostile values). Release 1
  exports resume through the unchanged manifest (version 1) in `tests/test_export_reliability.py`.
- G8 (`tools/measure_transform.py`, mock Splunk, 200,000 events, pipeline-gate): after the review fixes (ticket e67172fc): transform done in 70.8 s; server 56.4 MiB at start, 56.8 MiB peak, 78.1 MiB idle after the page's full read; job process peak 215.1 MiB; total peak 271.9 MiB. Target (under 1 GiB working, under 200 MiB idle) met. The page's full read now shows 301 entities, 300 relations and 303 clusters: each of the 300 domains' ~97 URLs link only to the seed and that domain, so I3 folds them (before I3: 29,374 entities, 58,446 relations, 3 clusters, 92.0 s, total peak 272.2 MiB, idle 79.3 MiB, ticket 3f6a3bc3). The stored graph is the same; only what the page draws changed.
- Full suite: 250 passed, 1190 subtests (pipeline-gate ticket bf973aa3, 3:21), after the review fixes. The
  real `data/` was listed before and after: unchanged. An earlier full run (ticket aa7f56ec, 239 passed, 2
  failed) found that the mock Splunk's new transform branch also answered the entity mapper's searches; fixed
  in da44915. The full suite was not run during Tasks 1-8, which let that regression through to the closure run.
- Real browser (Claude in Chrome, isolated harness: scratch data, mock Splunk, 127.0.0.1:5077): facts arrive
  newest window first during a transform; right-click transforms; side panel with provenance and "Open in
  Splunk"; a 120-member cluster paged onto the canvas 50 at a time; a Release 1 case imported from its button;
  Export and Export sanitised. After I3: a cluster shared by two hubs draws one edge to each, and its members
  join the canvas linked to both (105 edges for 50 members, no console errors). Fixed during the check: the
  empty-canvas overlay ignored `hidden`, label halos were unreadable under a dark-mode extension, and expanded
  clusters settled into a lattice.
- Review (one agent over ef74e35..8096a2e), re-graded by effect. Fixed, each with a test seen failing first:
  - C1: counts were summed across searches, so running a transform again, or over a wider range, doubled them.
    `test_repeat_run_counts_once`, `test_reverse_seen_with_is_one_relation`, `test_two_seeds_one_pair`.
  - C2: an interrupted Release 1 import counted as done. `test_interrupted_import_resumes`.
  - I4: the import held every event hash in a Python set and re-read each pull once per seed value.
    `test_shared_pulls_count_once`; hashes now live in a temporary SQLite table.
  - I3: only degree-1 leaves were clustered, so a machine's group or a two-hop's second step drew hundreds of
    shared neighbours one by one. `test_shared_neighbours_cluster`, `test_incremental_feed_reports_whole_group`.
  - I5: importing the app bound a log file handler to the real `data/logs` (pytest's logging plugin hid it;
    plain unittest wrote there). `test_no_file_handler_into_real_data`, `test_log_to_file_once`.
- Rulings (each with what it costs if wrong):
  - Task 1: the windows table's change column is `version` (the plan said `done_version`): one name for the
    change counter. Cost: a rename migration.
  - Task 3: with a quota, at most one new search per poll, and only while this run's jobs use less than the
    margin (a job's size is unknown before it runs; the overshoot is at most one job). Cost: a slower ramp-up.
  - Task 4: SPL templates take values only through `{terms}` and `{field:NAME}`; anything else is refused.
    Cost: in-house transforms needing other shapes wait for a new placeholder.
  - Task 4: tests and code were written together, RED not observed; the tests were checked by reading that they
    pin the quoting.
  - Task 5: a machine's next frontier is read back from `graph.db`, so a resumed machine computes the same next
    step; values are searched in groups of 40 (one exporter child per group), none dropped. Cost: one more
    query per step.
  - Task 6: clusters span all runs (the plan said per run). The degree-1-only rule of Task 6 is superseded by
    the I3 fix. Cost: the feed is incremental, so a cluster changed by a later run shows its new size when the
    page next reads it.
  - Task 6: the `graph.db` opening helper is in `app/routes/workbench.py` (it only maps HTTP errors); every
    response now has `X-Content-Type-Options: nosniff`.
  - Task 7: the page route is in `workbench_bp` (the plan said `views.py`); the running indicator is the
    `X-Graph-Running` header, also on 304. `test_graph_page_serves` was written after the route (RED not
    observed). The first harness run appended about 59 KB of its own log lines to the real
    `data/logs/splunkvoyager.log`; no secrets, truncated back to its prior 5,611 bytes; the cause is fixed by I5.
  - Task 8: the Release 1 import runs as a transform-locked job, not inside the request (pulls can be GBs).
    Cost: a slower first view of small cases.
  - Task 8: untyped Release 1 seeds take the kind the extractor reads for the whole value, else `account`
    (Release 1 stored no kind). Cost: an unusual seed is drawn as an account.
  - Task 8: each seed counts as present in its own pull's events, even where the extractor can't see it.
    Cost: a relation inferred from a search hit that the raw text doesn't show.
  - Task 8: a second import returns 409; the case files are never modified (the transform lock file aside,
    which is app state).
  - Task 8: legacy windows span the observed event times with an empty SPL hash (Release 1 kept no SPL), so
    imported provenance has no "Open in Splunk" link; after I4 there is one window per pull folder.
  - Task 8: the Import button, Export links and the empty-canvas import hint were added (G5: Release 1 cases
    open on the page).
  - Final, C1: a relation's count is the largest over its searches (a search is one run and SPL hash; its count
    is the sum over its windows); first and last span every search; `seen-with` is one relation for both
    directions. This revises G1's "count = sum" to keep G1's own acceptance (ingest repeated gives one graph).
    Cost: two different searches with disjoint evidence show the larger count, not the sum.
  - Final, I3: a cluster is the values of one kind linked to exactly the same hubs (each with more than 50
    links) and nothing else; a value linked to more than 8 hubs stays a node. Cost: a group spread over hub
    sets that differ by one entity is not folded.
  - Final, declined to judge by the reviewer: the sanitised export keeps first/last timestamps and relation
    kinds (needed for timelines, no identifiers; cost: timing correlation with an outside timeline), stands.
    Untyped seeds default to `account`, stands (above). Helper and route placement: structure only, stands.
    G8 numbers were not rerun by the reviewer: rerun after the fixes (above). `spl_quote`, `variants` and
    `redact` are older helpers outside the diff, covered by Stage 2's tests, stand. The layout `settle()`:
    browser-checked, stands.
- Deferred minors (from the review):
  - The quota bookkeeping is empty on resume (the first poll may submit over the margin), and it isn't shared
    across investigations (two transforms at 1,500 MB each pass 2 GB).
  - A relation that drops to count 0 can leave an end node with no edges; hub degrees count empty relations.
  - `view.feed` reads degrees outside the `changes_since` snapshot.
  - `start_machine` ignores a requested earliest/latest.
  - `legacy.importable()` lists the case folder on every 2 s poll.
  - Entity attributes are never written (G1's attributes are always `{}`).
  - A queued transform whose runner died stays queued, so the page keeps showing "running".
- Tracked deferral: U1's "each stored format carries a version" holds for `graph.db` (`schema_version` 1, newer
  refused) and the export manifest (version 1); the investigation and job JSON still have no version field.
  Stage 3 changed neither format. Destination: Stage 5 (A2 consolidates those helpers): add the field, read a
  missing one as Release 1. Verify: a test opening Release 1 fixtures through the new readers.
- U1 for this release: no stored format changed, nothing is migrated; `graph.db` is new; settings gain
  `transforms_dir` and `splunk_quota_mb` (default 1,500). The import is optional and deletes nothing.
- Refactoring assessment: `extract.fold()` is shared by transform jobs and the import; `store.totals()` is the
  one aggregation behind the store, the export and the view. The duplicated JSON state helpers in `jobrun.py`
  and `app/services/workbench.py` stay with A2 (now Stage 5). No consolidation stage is needed.

### Stage 4 evidence (Release 2.1 part, 2026-12-08)

- Q2 shape tokens and profiles: `tests/test_sources_shape.py`. Q3 default-deny anonymiser and leak check:
  `tests/test_sources_anonymise.py` over the hostile fixtures (secrets, company keys, value-shaped and data keys,
  syslog, Windows XML including a realistic 4624, free text). Q7 saved-log analysis to the local outbox:
  `tests/test_sources_saved.py` (200,000 events under a 64 MiB traced peak; case files unchanged; routes need
  the token; outbox API carries no real names).
- Full suite (pipeline gate): 273 passed, 1221 subtests. Real `data/` unchanged before and after.
- Browser check on an isolated copy (127.0.0.1): the button ran the job to "done"; the Sources page listed three
  pending reports; a body held shape tokens and generic keys only; the pseudonym table showed real names
  locally; Discard worked.
- Whole-branch review: 3 Important findings fixed by test (Windows XML false blocks, unbounded keys, value table
  on C:), 6 minors deferred in the plan ledger. Q1, Q4-Q6 and the rest of U1 remain for Release 3.

### Stage 4 evidence (Release 3 part, 2026-12-08)

- Q1 profiler: `tests/test_sources_profiler.py` against mock Splunk (inventory, unparsed first, refresh skip,
  quota margin passed to the exporter, results deleted, app job and weekly tick, route needs the token).
- Q5 settings and secrets: `tests/test_sources_settings.py` (DPAPI store, secrets never returned by a route or
  page, proxy URL without credentials, Test connection through an authenticated proxy).
- Q4 posting: `tests/test_sources_github.py` against a mock GitHub with a Basic-auth forward proxy: new issue
  then comment, marker dedup, a 170,000-character body split and joined back exactly, Retry-After within and
  over the 900 s cap, the pause between creations, 407, an unreachable proxy, a reply echoing the token (no
  secret in the outbox, reasons or logs), the jobs posting only with `--post`, a failed post leaving the job
  done; after the review, a deleted issue, a half-done post and a shape refreshed during a post.
- Q6 coverage: `tests/test_sources_coverage.py` (event weighting, last runs, ranking with and without
  per-sourcetype parsed counts, empty install, unreadable databases) and the `/coverage` route.
- U1: no stored format changed. `secrets.json` is versioned and refuses a newer version; new settings have
  defaults; window summaries gain an optional `parsed_sourcetypes` that older readers ignore and the coverage
  page does without. The deferral of investigation and job JSON versions to Stage 5 stands.
- Full suite (pipeline gate): 309 passed, 1221 subtests. Real `data/` unchanged before and after.
- G8 (pipeline ticket 009ed581): 200,000 events in 65.1 s; server 55.8 MiB at start, 78.4 MiB idle; job peak
  218.9 MiB; total peak 275.1 MiB (target met, as at Stage 3). A first run read 247 MiB at start because the
  tool counted its own process, which holds the mock's events, as the server when given `--scratch`; fixed.
- Browser check on the isolated copy: Settings' Source reporting section (Release 3 Task 5), the Sources page
  with the outbox and "Post pending now" disabled while posting is off, and the Coverage page empty state.
  "Profile sources now" and "Test connection" were not clicked: they would contact the configured hosts.
- Whole-branch review (one agent over ca65ac5..b8d9f5e): 0 Critical. Fixed by test: a deleted issue stopping
  every later post, a half-done post making a duplicate issue, a shape refreshed during a post marked posted
  unsent, and the "Post reviewed reports" label (there is no review step). Deferred minors in the plan ledger:
  403 secondary limits without headers read as a permission error, `/api/sources/test` 500 on a newer
  `secrets.json`, `tstats` for the inventory, a failed post un-blocking a refreshed entry until the next run.
- Refactoring assessment: `github.py` replaced the Task 5 urllib client instead of keeping two; the profiler
  and the structure job share the shape, anonymiser and posting code. Job-state helpers remain for A2 (Stage
  5). No consolidation stage is needed.

### Stage 4.1 evidence (Release 3.1, 2026-12-09)

- N1-N5: for each cap, a test with more items than the old cap finds the item past it: `tests/test_voyager.py`
  (auth report groups, users, paths, targets, connections), `tests/test_credentials.py`, `tests/test_attack_map_nocaps.py`
  (points, resources, addresses, DB accounts and events, exported copy), `tests/test_sinks.py` (values whole),
  `tests/test_confirm_nocaps.py` and the bf_check tests (every row and account).
- N6: 200,000-event synthetic `oracle:audit:db` dump, peak working set: Release 3 890 MB; after N1-N5 1,364 MB
  (failed); with the report streamed to its file 520 MB (-42%), same report apart from its generated time.
- Whole-branch review: three Gemini Neon (medium) threads (performance, usability, design). 13 findings re-graded
  Critical/Important (two Critical: export scale and the offline map's single blob), all fixed by test
  (`tests/test_qa41.py`, RED then GREEN): export in one pass per node and bounded parts, per-node figures, every
  source set of a payload, missed caps in the network map and `target_host`, grouping keys, the auth report table
  (first-column sort, paging, debounce, +N hosts), credentials (+N more keeps decoded secrets, one matcher), the
  attack map page (paging, folding, offline wording), the pivot sample header, the confirmation dialog and
  bf_check wrapping. Export of a 2,000-address map: 18.8 s / 84 MB before, 10.1 s / 69 MB after.
- Browser check of synthetic pages (offline attack map, credentials, pivot, auth report): every page reached its
  last item, no console errors. Not exercised in the browser: the Sources "+N" and the attack map's database
  event paging (structural tests).
- Full suite (pipeline gate): 340 passed, 1221 subtests. Real `data/` unchanged before and after.
- Deferred minors (plan ledger): pivot samples re-rendered on "all connections", bf_check buffering its table,
  `impact` sizing per seed, lone surrogates in `write_report`, an unused raw in alert logons, duplicated
  grouping in `_groups`/`db_detail`, and keyboard/sticky/title polish on the report tables.
- Refactoring assessment: the export no longer has its own paging path; `_groups` and `db_detail` share a grouping
  idea in two places, to be merged with the Stage 5 job helpers (A2). No consolidation stage is needed.

### Stage 4.2 evidence (Release 3.2, 2026-12-09)

- X1: `voyager/xlsx.py`, a standard-library writer that streams rows into the zip (inline strings, no formulas,
  no shared-strings table). `tests/test_xlsx.py`: formula-looking values stay text, odd characters and literal
  `_xHHHH_` read back exactly, a value longer than a cell continues whole in "Long values" (each piece decodes on its
  own), a sheet past the row limit continues in "<name> (2)" with its header.
- X2-X6: auth events, the pivot entity list, the workbench links, the execution export and the attack map's SQL
  console all write `.xlsx`; the attack map reads its auth events from JSONL; older investigations' CSV files stay
  readable, linked and removable (U1).
- X7: Voyager writes no CSV (`tests/test_jsonl_only.py`): the exporter is JSONL only, refuses a `.csv` output and an
  unfinished older CSV run, and pivot stage 1 pulls JSONL while still reading a finished older CSV pull.
- N6: 200,000-event synthetic dump, peak working set and time: Release 3.1 519 MB / 22.3 s; Stage 4.2 519 MB /
  21.9 s (workbook write 13.0 s with the first writer, 4.1 s after the per-cell fast paths at compression level 1).
  Reports identical apart from the generated time.
- Whole-branch review (one Opus reviewer): one Important finding, a long value split inside the lookalike escape
  after a protected `_x005F_`, fixed by test (`test_split_pieces_each_read_back_exactly`, RED then GREEN). Four
  minors deferred in the plan ledger: the SQL export deadline also counts workbook writing, the attack map's Excel
  download is buffered in the browser, `_auth_events` reads its JSONL whole, the reserved sheet name "History".
- Browser check (isolated harness, synthetic investigation): the attack map's SQL console shows "Excel" after a
  query; its export returns a workbook (200, spreadsheet content type) and a write statement is refused. The button
  itself was not clicked, to avoid saving a download.
- Full suite (pipeline gate) after the review fix: 364 passed, 1313 subtests. Real `data/` unchanged before and after.
- Refactoring assessment: CSV writing is gone from every production module; the one remaining reader per format
  sits beside its writer. No consolidation stage is needed.

### Stage 4.3 evidence (Release 4, 2026-12-09)

Plan: `docs/plans/2026-12-09-stage4.3-no-dumps.md`; its rulings are listed in the Release 4 report.
- W0-W1: `voyager/pull.py` (WindowSink: what a window keeps and its completion in one SQLite transaction) and the
  exporter's sink seam, newest first by default (`--oldest-first` for a hand export). `tests/test_pull.py`: newest
  window first, a run killed after a commit does not fetch or count that window again, one killed mid-window rolls
  back and fetches it again, a failing sink still cancels the Splunk job (quota).
- W2: network runs are `network_feed.py stream` into `stream.db`, analysed per window and rebuilt while windows run.
  `tests/test_network_stream.py`: findings and attack map equal the batch path on the fixtures, no `export/` and no
  `requests.jsonl(.gz)`, an aborted window keeps nothing, the same group in several windows is merged, findings are
  shown while a later window is held, an attacking source's "related crawling" is kept whether its window came
  before or after the attack's, and a run made before this stage is still re-analysed from its export.
- W3-W4: entity mapper, pivot graph and auth analysis from `entities/mapper.db`. `tests/test_mapper_stream.py`
  and the one-off oracle (pre-4.3 code at 3e4ddd3 against this stage, on the legacy fixture and on its stream
  copy): graph nodes, edges and sample counts equal; auth events, stats and analysis equal. No
  `auth_events.jsonl`; the attack map reads `mapper.db`.
- W5: transforms and the source profiler read the stream in-process (`tests/test_transform_job.py`,
  `tests/test_sources_profiler.py`). "Analyse log structure" profiles a 4.3 pull from the raw events it kept of
  each shape (`tests/test_sources_saved.py::test_saved_events_stage43`).
- W6: what is kept is stated in the README and the release notes. *Re-analyse* of a 4.3 network run rebuilds from
  `stream.db` without querying Splunk; *Search again* queries Splunk from the run's provenance (search, field
  names, range, window size) as a new run (`tests/test_network_stream.py::WorkbenchTest`).
- W7: measured on the N6-sized 200,000-event replay through the mocked Splunk, Release 3.2 against this stage.
  Network run: 434.8 MB to 21.8 MB on disk, peak 1,284 MB to 179 MB, 209 s to 27 s, same 20 attack sources.
  Entity mapper (pull, auth analysis, graph build): folder 285.8 MB to 277.4 MB, auth analysis peak 519 MB to
  387 MB, time 72.5 s to 97.3 s (the extraction moved from the graph build into the pull). The first measurement
  of this stage found `mapper.db` at 345 MB and the auth analysis at 774 MB: fixed by compressed time-sorted
  blocks of authentication events and shared strings on read (`tests/test_mapper_compact.py`, RED then GREEN).
- W8/U1: `tests/test_no_dumps.py`: a Release 3.2 investigation (part files, `auth_events.jsonl`, a network run
  with its export) opens, lists, re-analyses from its export and keeps its files unchanged; removing a value, the
  entity mapping or a run removes what the new stores kept.
- Whole-branch review (fresh Opus reviewer): With fixes. C1 and I1-I4 fixed with RED then GREEN tests, plus *Search again* (W6) and the sampled-profile note; 7 minor findings deferred and listed in the release report.
- Full suite (pipeline gate): 400 passed, 1313 subtests passed in 365 s.
- Refactoring assessment: the batch network path (`merge`, `analyse`) and the part-file readers stay only for
  older investigations and hand exports, each beside its stream counterpart; one store per consumer (`stream.db`,
  `mapper.db`, `graph.db`) owns its windows. No consolidation stage is needed.

### Stage 5 evidence (2026-12-09, no release: ships with Release 4.1)

Plan: `docs/plans/2026-12-09-stage5-package-structure.md`; its 25 rulings are in `docs/decisions/release-4.1.md`.
- A2/U1: `voyager/common.py` holds the one timestamp parser (`to_epoch`, each caller's old handling of times
  without an offset kept), `spl_quote`, `write_json_atomic`/`read_json` and `check_version`. Investigation and
  job JSON carry `version` 1; a file without one reads as Releases 1-4, a newer one is refused with a clear
  message (listing shows it with the error). This closes the Stage 3 tracked deferral (`tests/test_common.py`,
  Release 1-4 fixtures through the new readers).
- A3: environment variables are read only through `voyager_settings.env`, all listed in the README
  (`tests/test_settings_env.py`).
- A1/A7 templates/U1: the library is the `voyager/` package (run as `python -m voyager.<module>`); every root
  script is a shim that aliases itself to the package module, so `import network_feed`, `python network_feed.py`
  and a Release 4 job's stored argv reach the same code; `jobrun` maps Release 4 script paths to `-m`; the report
  templates are in `templates/reports/` and found from any working directory; `voyager/vendored.py` is the only
  `sys.path` edit (`tests/test_package_layout.py`).
- A6: `voyager/network/` (query, merge, report, runner; no import cycle); `network_feed.py` is the command line.
  Fixed on the way: a slice loop that never ended when a slice failed with others still queued
  (`tests/test_network_package.py`).
- A4: `pyproject.toml` (version 4.1, dependencies from `requirements.txt`) replaces `setup.py`.
- A7: `main.js` puts the shared helpers in `window.Voyager`; each page script is one IIFE that takes what it uses
  from it; the investigations pages keep `WB` (= `Voyager.workbench`); the detail templates pass their values as
  JSON (`|tojson`, which also fixes HTML-escaped values inside JS strings). `tests/test_page_scripts.py`: added
  globals per script, inline template scripts, bare helper use, the rendered configuration with quotes, `&` and
  `</script>`. Every page loaded in the isolated harness without a console error.
- Whole-branch review (fresh Opus reviewer): one critical (`workbench.js` called `vConfirm` as a global, so every
  confirmed action failed closed) and one important (a Release 4 runner alive at the update starts five job
  scripts by path without `PYTHONPATH`) fixed with RED then GREEN tests; 5 minors deferred (`docs/decisions/release-4.1.md`).
- Full suite (pipeline gate): 441 passed, 1313 subtests passed in 342 s; `data/` unchanged.
- Tracked deferral: `voyager/transform_job.py`, `voyager/graph/legacy.py`, `voyager/sources/{structure_job,github,
  profiler}.py` put the repository root on `sys.path` when started by path (`__main__` without a package), for a
  Release 4 runner still alive at the update (U1). Destination: Stage 8 (after Release 4.1 has shipped): remove
  the five guarded lines and their exception in `test_no_sys_path_edits_in_library_code`. Verify: that test
  without the exception.
- Refactoring assessment: the helpers duplicated between `jobrun.py` and `app/services/workbench.py` are one
  implementation now; the batch and stream network paths stay side by side for older runs (as in Stage 4.3). No
  consolidation stage is needed.

### Stage 6 evidence (2026-12-09, no release: ships with Release 4.1)

Plan: `docs/plans/2026-12-09-stage6-analyzer-plugins.md`; its rulings are in `docs/decisions/release-4.1.md`.
- P1: `voyager/analyzers/` holds the interface (`base.Analyzer`: name, title, sourcetypes, patterns, outputs,
  pull-time hooks, a streaming `analyze`), the registry (built-ins plus the `analyzer_path` folder; a file that
  fails to load is listed as broken, the others still work) and the facts file (`facts.write_facts`, validated)
  (`tests/test_analyzers.py`, `tests/test_analyzer_core.py`).
- P2: the authentication analysis is the `auth` plugin (`voyager/analyzers/auth/`); its report, Excel rows, `bf`
  and samples output equal Release 4's (golden digests computed from the Release 4 code), and old command names
  and `mapper.db` tables still work (`tests/test_auth_plugin.py`).
- P3: the entity mapper hands every pulled event to the installed analyzers through guarded hooks (a failing hook
  keeps nothing of its pull; a failing drop rolls the removal back); the investigation page lists the analyzers
  with a run button each and links their outputs (`tests/test_analyzer_core.py`, isolated-harness page check).
- P4: `docs/analyzers.md` documents the interface; its example is `tests/fixtures/analyzers/example_count.py`,
  which the tests pull and run (`tests/test_analyzer_example.py`).
- P5: analyzers see Splunk's extracted fields only for sourcetypes on the `field_sourcetypes` allowlist
  (Settings > Analyzers); otherwise `_raw`, `_time`, `host`, `index`, `source`, `sourcetype`
  (`tests/test_analyzer_fields.py`).
- U1: `mapper.db` gains the `an_event` table and an index, never changes an existing one; a Release 4 store
  without the table is read and extended (`tests/test_analyzer_core.py`).
- Whole-branch review (fresh Opus reviewer): 2 important fixed with RED then GREEN tests (an event two pulls kept
  was counted twice; a hook failing half way left partial writes), one docstring host name replaced, and a
  re-graded minor fixed (test subprocesses read the real `data/settings.json`: `VOYAGER_SETTINGS` and the root
  `conftest.py` now point every test and its subprocesses at a temporary file); 8 minors deferred in the plan
  ledger (listed in the Release 4.1 notes).
- Full suite (pipeline gate): 473 passed, 1313 subtests passed in 339 s; `data/` unchanged.
- Tracked deferral carried from Stage 5 (Stage 8): the five guarded by-path bootstrap lines.
- Refactoring assessment: the auth-specific code left in `mapper_store` is the Release 4 alias layer (U1); the
  analyzer loop is the single pull path. No consolidation stage is needed.

### Stage 7 evidence (2026-12-09, Release 4.1)

Plan: `docs/plans/2026-12-09-stage7-findings-polling.md`; its rulings are in `docs/decisions/release-4.1.md`.
- H3: a run's findings are a `findings/` folder with one record per line per list (sources, callbacks,
  credentials masked) and a small `summary.json`; the hidden lists are computed at read time from the current
  blocklist; readers stream with offset/limit and never load a whole list (`tests/test_findings_store.py`).
- H4: legacy query results are stored as rows in their own table (the app database is versioned,
  `user_version` 1); the execution page pages them and the XLSX/JSON/TSV exports stream every row
  (`tests/test_query_rows.py`).
- H5: Release 4 `findings.json` and Release 4 query results (one JSON string) are still read; a one-time Convert
  is offered on the page, never forced (`findings.json` is kept as `findings.json.bak`)
  (`tests/test_findings_store.py`, `tests/test_query_rows.py`).
- C1: the overview carries the top 50 rows per list; "Show all" pages from the server; no request waits for a
  whole list (`tests/test_findings_paging.py`).
- C2: the network map is built from `attack.db` alone (`tests/test_attack_map_store_only.py`).
- C3: the attack store's per-node figures come from one bottom-up aggregation per side through temporary tables
  (`tests/test_attack_store_ring.py`, same figures as the per-node queries on a seeded fixture).
- C4: upstream Payload Analyzer v1.9.10 (Darkaxt/payload-analyzer 77ddae1) makes the email and URL/domain IOC
  patterns linear (200 000-character shapes under 2 s; a frozen corpus of 1.9.8's output, 9 620 inputs including
  IOCs touching each other, proves the same writes), re-vendored with `UPSTREAM_COMMIT`
  (`payload_analyzer/tests/test_ioc_linear.py`). v1.9.9 had left the local part of an email, or a URL, in clear
  when it touched a preceding IOC; the review found it and 1.9.10 fixes it (`test_touching_iocs_leave_nothing_in_clear`).
- C5: `GET /api/inv/<slug>` carries an ETag over what the payload is built from (job files, logs, progress
  globs, run and findings entries, settings, analyzers, a server boot token) and answers 304 when unchanged; no
  tag while a findings overview is still loading (`tests/test_polling_etag.py`; isolated-harness page check:
  idle polls 304, a changed job shows on the page).
- U1: Release 4 findings and query results still read; app database migrations only add; the store gains only
  temporary tables.
- Test isolation: a test that called `create_app()` without `data_dir` had applied the schema migration to the
  real `data/` database (no rows; harmless). The root `conftest.py` now points the app database, cookies, token
  folder and investigations at a temporary folder for every test (`tests/test_test_isolation.py`).
- Whole-branch review (fresh Opus reviewer): 1 critical (the 1.9.9 sanitizer regression above, fixed upstream as
  1.9.10 and re-vendored), 3 important fixed with tests that failed first (stale worker jobs stacking; a findings
  rewrite failing on Windows while a reader holds a list open, now generation-named files named by summary.json;
  Convert racing a re-analysis), 1 minor re-graded important and fixed (an export during a re-run ended early
  silently; it now fails loudly), 6 minors deferred and 6 rulings (ledger, Release 4.1 notes).
- Full suite (pipeline gate): 505 passed, 1 405 subtests; `data/` unchanged.
- Tracked deferral carried from Stage 5 (Stage 8): the five guarded by-path bootstrap lines.
- Refactoring assessment: the Release 4 findings and query-result readers are the U1 compatibility layer; one
  write path each. No consolidation stage is needed.

### Stage 8 evidence (2026-12-09, Release 5)

Plan: `docs/plans/2026-12-09-stage8-tests-ux-docs.md`; its rulings are in `docs/decisions/release-5.md`.
- A1/U1 (Stage 5 deferral): the five guarded by-path bootstrap blocks are gone; only `voyager/vendored.py` edits
  `sys.path`. A Release 4 job's by-path step runs as the package module (`Release4LaunchTest`, a real run), and
  each module's usage line says `python -m` (`tests/test_package_layout.py`).
- T1: `tests/test_voyager.py` is split into seven files per module with the same 29 tests and identical class
  bodies. New: `tests/test_findings_worker.py`, `tests/test_attack_map_routes.py` (routes and the SQL console:
  writes, ATTACH and VACUUM INTO refused, the Excel export streams every row), `tests/test_splunk_export.py`,
  `tests/test_payload_assessor.py`; each new test was run against a deliberate fault and failed (26 faults). The
  console's ATTACH created files anywhere; it is refused now (`connect_ro` authorizer).
- T2: Settings shows each instance's userscript state (connected, version, instance list, cookie reading, keep-alive
  tab) and a reinstall button when the script is old, covers other instances, or posts from an instance no longer
  configured; an old script's cookies are still accepted (`tests/test_bridge.py`; isolated-harness page check).
- T3: steps report their stage to `jobs/<id>/stage.json` (`voyager/progress.py`, through `voyager_settings.env`);
  the job row shows stage and time in the step and the ETag follows the file; the investigation page warns while
  a job runs and no keep-alive tab of its instance posted for 90 s (`tests/test_progress.py`; isolated-harness
  page check). A stage file held open by the server never stops the job runner.
- A5: `docs/DESIGN_NOTES.md` describes the current architecture and every path it names exists
  (`tests/test_docs_paths.py`); `ruff` F401/F811/E402 is clean (`tests/test_lint.py`, ruff in the `dev` group).
- U1: no stored format changed; Release 4.1 jobs resume (their steps start with `-m`); userscript 0.5/0.6 keep
  posting cookies.
- Whole-branch review (fresh Opus reviewer): 0 critical, 2 important fixed (keep-alive of the investigation's own
  instance; a script on a replaced instance asks for a reinstall), 4 minors re-graded important and fixed, each with
  a test that failed first; 3 minors deferred, 4 rulings (ledger, Release 5 notes).
- Full suite (pipeline gate): 562 passed, 1 514 subtests; `data/` unchanged.
- Refactoring assessment: the progress helper is one write path and one reader; the bridge state is one in-memory
  owner. No consolidation stage is needed.

Release 5.1 (2026-12-09): the three minors deferred by the Stage 8 review are fixed, and two faults reported from
the field (shapes issue 1: a multi-line CSV event stopped Profile sources; the issue lookup used the search API,
refused with 422) are fixed. Details and rulings: `docs/decisions/release-5.md`, section "Release 5.1".

### Stage 9 evidence (2026-12-09, Release 6)

Rulings and review outcomes: `docs/decisions/release-6.md`. Tests: `tests/test_sources_samples.py` (new) and the
Q3 tests of `tests/test_sources_anonymise.py`.
- K1: no "Splunk says" in any body; Splunk's values still reach the leak check (`test_no_splunk_says`,
  `test_splunk_says_values_not_leaked`).
- K2: a word key in 10+ of 20 events is clear, one in 2 is not; a key that is also a value never is; one event with
  an array of the same key does not count as 10 (`test_structural_key_needs_enough_events`,
  `test_structural_key_never_a_value`, `test_one_event_cannot_make_a_key_structural`).
- K3: key=value and JSON samples keep keys, `=`, quoting and nesting with values as shapes; an event is whole
  (every line); masked word runs are `<words:N>`; words with digits are masked (`test_kv_sample_*`,
  `test_json_sample_*`, `test_whole_event_in_sample`, `test_masked_words_joined`, `test_words_with_digits_masked`).
- K4: a free-text template keeps its generic words; a key=value value is not joined with the text after it
  (`test_freetext_template_keeps_generic_words`, `test_masked_words_joined`).
- K5: "Parsed:" per format with whole / text outside key=value / template only / not parsed (`test_parse_coverage`).
- K6: samples and templates of the hostile fixtures hold no sensitive string; `<...>` in free text is not stored as
  a key (`test_profile_keeps_no_raw_value`, `test_angle_brackets_in_free_text_are_not_keys`); every hostile
  fixture's whole body has none (`test_no_fixture_value_in_body`).
- K7: profiles carry `"v": 2`; older ones are not "recent" whatever their age; samples do not change the hash,
  templates of 5% do (`test_old_profile_profiled_again`, `test_shape_hash`); a changed hash comments on the posted
  issue (`test_changed_shape_gives_comment`).
- GitHub's body limit: a body stays under 65,536 characters and names what it left out
  (`test_body_stays_under_github_limit`, seen failing with the limit removed).
- Laptops: templates cost about 24 microseconds per event; the leak check of a 53,000-character body of compact
  JSON samples takes 0.04 s (48.7 s before the review fix; `test_large_json_sample_checked_quickly`).
- Whole-branch review (fresh reviewer): 1 critical and 3 important fixed with tests that failed first (a minor
  re-graded important); 1 important ruled (K2 word keys, residual risk recorded); 2 minors deferred.
- Full suite (pipeline gate): 584 passed, 1 521 subtests; `data/` unchanged.
- Refactoring assessment: the vocabulary and key helpers moved to `shape.py` (one owner, re-exported); the leak
  check has one core (`_found`). No consolidation stage is needed.

### Stage 10 evidence (2026-12-09, Release 7)

Rulings: `docs/decisions/release-7.md`. Tests: `tests/test_families.py` (new; invented fixtures in
`tests/fixtures/families/`), plus `--families` argv and the `source_families` setting in
`tests/test_sources_profiler.py`, `tests/test_sources_saved.py` and `tests/test_sources_settings.py`.
- L1: each fixture (proxy key=value, combined log, IIS, Windows key=value, XML and classic text, CEF and key=value
  firewall) is detected as its family; the unrelated fixture is `unknown` with every score below 50%; an owner
  binding wins; bindings are validated (`DetectionTest`). Evidence: the per-field "From" column and "Readings".
- L2: canonical fields of every fixture, including the request line, IIS line, combined log and classic sections;
  facts per family (`ParserTest`). Writing facts into graph.db: tracked deferral to Stage 11.
- L3: "Parser metrics" with read states, readings, fill counts, value shapes and source keys, unmapped keys, the
  event IDs in the clear, templates of unread events, parse time, the stated 10,000-event bound; no sensitive
  fixture string in any body (`MetricsReportTest`).
- L4: the family version is in the shape hash; stale families, unknowns after any parser change, and profiles made
  before families are profiled again (`LoopTest`).
- L5: a transform window counts a family-recognised event as parsed with no analyzer installed (`CoverageTest`).
- U1: profiles without families still load and are re-profiled; no investigation or job format changed.
- Cost: 1,120 mixed events profiled with families in 0.3 s; the transform check about 33 microseconds per row
  for a sourcetype's first 1,000 rows, then one family or none.
- Whole-branch review (fresh reviewer): 1 critical and 3 important fixed with tests that failed first; 4 minors
  deferred (`docs/decisions/release-7.md`). The Source families field was taken off the Settings page (owner:
  the issues are reviewed and the parsers adjusted, nothing set by hand).
- Refactoring assessment: one mechanism detects and parses (`Family.parse`/`recognised`); the metrics section
  reuses the K2/K3 helpers and the leak check. No consolidation stage is needed.

### Stage 10.1 evidence (2026-12-09, Release 7.1)

Tests (each seen failing first): `test_run_records_parser_versions`, `test_tick_discovers_new_sources_daily`,
`test_tick_after_a_parser_update` (`tests/test_sources_profiler.py`); `test_issue_labelled_with_its_family`,
`test_no_family_no_label`, `test_label_failure_does_not_fail_the_post` (`tests/test_sources_github.py`, with label
endpoints in `tests/mock_github.py`).
- M1: `DISCOVERY_HOURS = 24` in `profiler_tick`; the run still skips sources profiled recently by current parsers.
- M2: `parser_versions` in the sources store's meta, written at the end of a run; `profiler.parsers_changed`.
- M3: `github.set_family_label` after each post, from `SourcesStore.family_of`.
- Refactoring assessment: no new mechanism; the tick and the poster gained one check each. No consolidation needed.


### Stage 10.2 evidence (2026-12-09, Release 8; V7 open until the re-profile metrics)

Rulings: `docs/decisions/release-8.md`. Tests: `tests/test_family_httpnet.py`, `tests/test_family_app.py`,
`tests/test_family_unix.py`, `tests/test_family_mail.py`, `tests/test_family_directory.py` (one invented fixture per
reported layout in `tests/fixtures/families/`), `tests/test_families_integration.py` (envelopes, robustness, the
choice, graph facts) and `tests/test_families_cost.py` (V9).
- V1: one envelope reader before every family: RFC 5424 with or without a relay's time, date, name or address (or
  only its address), RFC 3164 with a BSD or ISO time, a 3164 time and host before the writer's `level prog[pid]:`,
  and 5424 without its version when the message has its own time; up to three nested headers. Families read
  wrapped fixtures as the bare ones (`EnvelopeTest`); "Readings" names `envelope + <reading>`.
- V2/V3: http reads prefixed combined lines, W3C and tabular rows, proxy native lines, JSON access keys and pipe
  access rows; network reads the text connection renderings and firewall session records.
- V4-V6, V10: the unix, directory, app and mail families with a fixture for each reported layout; app is tried
  last and a tie goes to the other family (`ChoiceTest`).
- V8: a transform window writes the facts of family-recognised events into graph.db with the family as parser,
  its version and the redacted excerpt; kinds are mapped or dropped (`GraphFactsTest`).
- V9: 52 microseconds per event over 2,860 fixture events and 7 families (best of twenty, collector off). A full
  suite under load first measured 62.7 with the best of five: the parse time is now timed on every 16th event and
  scaled (two clock reads per family and event cost more than the estimate they serve), and the check takes the
  best of twenty runs, as load only ever adds time. The budget stays at 60.
- V7 (per issue, from the latest reports): every source issue is either read by a family through a reading added
  or checked from its templates, or answered with why no parser can read it: #19 (masked words, no level, method,
  status or address), #47 (pipe columns with no method or URI, the words masked), #48 (identity daemon diagnostics
  with no account, address or outcome) and #57 (key-exchange diagnostics; network reads its packet lines). #22's
  error-only lines carry no entity; its connection lines are read. V7 holds only when the issues' next automatic
  profile (the family versions changed, M2) shows it; the parsers are fixed from those metrics until it does.
- Whole-branch review (fresh reviewer): no critical. Important, fixed with tests seen failing first
  (`RobustnessTest`):
  - `Final: fixed` a JSON array or list-shaped audit record raised in the app and unix readers, and one failing
    family lost the whole profile: `test_odd_json_shapes_do_not_raise`, `test_a_failing_family_does_not_lose_the_profile`.
  - `Final: fixed` directory bracket keys and the http JSON request ignored the envelope:
    `test_wrapped_bracket_keys_and_json_request_read_like_bare`.
  - `Final: fixed` (Minor regraded Important: one hostile line stalls a profile for seconds) the unix level-line
    pattern took 6 s on a 7,000-timestamp JSON line, and the directory record line and the Windows tab item 10-18 s
    on a 50,000-space run; each is linear now: `test_long_compact_lines_are_read_quickly`.
- `Final: minor (deferred)`: pipe columns are not stripped (`| GET |`); the envelope can take `TS thread Word: msg`
  lines with no level as 3164; `_DETAIL` values are not validated (`unknown`, `localhost:80`, `0(root)`); the
  directory extra pairs miss the key-layout cache. Each shows in the metrics if it matters.
- The unix agent fixture and the host-program list use a generic program name instead of a vendor's.
- Full suite (pipeline gate, at 0b528bf): 697 passed, 1 869 subtests.
- Refactoring assessment: one envelope reader, one `extra_pairs` hook for readings outside the key pairs, one
  guard in `Metrics.add`. No consolidation stage is needed.

### Stage 10.2 field fix (2026-12-09, Release 8.1)

After Release 8, new shape issues arrived without a "Parser metrics" section: the owner's profiler run had started
before Release 7 and went on with that code (jobs outlive the app's restart), and while it ran `profiler_tick`
could not start a run with the new parsers, so M2 never re-profiled. Fix: profiler jobs record the parser versions
they read with; the tick stops a busy run started by other versions (or by a release that did not record them) and
starts a new one (`test_tick_replaces_a_run_started_by_older_parsers`, seen failing first). Ruling: the first tick
comes five minutes after start instead of an hour, so an update's re-profile starts soon; the thread loop in
`run.py` has no test harness, so this timing is not covered by a test. Cost if wrong: a restart loop would start a
profiler check every five minutes; the check is cheap and the run itself is single.

Owner's ruling (2026-12-09): "the queue should clean after every finished task... it is a queue not a ledger". The
outbox held every entry ever made (the page showed entry #260 after a day of re-profiles). Fix: `sources.db` schema 2
keeps each source's issue and posted/discarded dates in a `reports` table; a posted or discarded entry is deleted from
the outbox, which holds only pending, failed and blocked entries; the page numbers rows by position. Opening a
schema 1 database moves the issue numbers to `reports` and drops the finished rows in one transaction (U1:
`test_v1_database_migrated`). Tests: `tests/test_sources_queue.py`, seen failing first.

Owner's request (2026-12-09): a "beaconing" issue the program updates periodically with its resource usage and the
status of its areas. `voyager/sources/beacon.py` builds the body (numbers, fixed words and pseudonyms only) and
rewrites one issue per install (`GitHub.edit_issue`, its number in the store's meta; remade when deleted);
`workbench.beacon_tick` sends it while posting is on, from a `run.py` thread five minutes after start and then
hourly. Tests: `tests/test_sources_beacon.py`. Process note: `beacon.py` was drafted before its tests; it was moved
out of the tree, the tests were seen failing without it (and failing on the missing `edit_issue`, `beacon_tick` and
job end time), then restored. Ruling: the beacon goes to the shapes repository with the reports rather than a
separate one, since it carries the same kind of data and uses the same token. Cost if wrong: one more issue there.

### Stage 11 (2026-12-09, Release 9)
Ruling: Stage 10.2 is parked BLOCKED on V7, an external condition (the owner's installs must re-profile and post
metrics; the watch task wakes this thread when they do); Stage 11 becomes the one ACTIVE stage. The owner's entity
mapper requests define Stage 11 as E1-E9, which carry the http part of L6 (injection and command payloads); the
rest of L6 (windows and directory detections) and L7 move to a new Stage 12. Cost if wrong: L6 windows detections
come one release later.

### Stage 11 evidence (2026-12-09, Release 9)
- E1, E2, E3: `TemplateTest.test_resizable_fit_and_save` finds both splitters, the persisted sizes, Fit lanes, Save
  timeline and no fixed timeline height. Browser check on an invented case (Chrome, served from 127.0.0.1): the
  splitters move by drag and arrow keys and reset on double click, Fit lanes shows every lane without inner scroll,
  Save timeline produced a 1.1 MB PNG of the whole timeline (the download intercepted, not written), the page
  follows dark mode, no console errors.
- E4: the built-in analyzer `anomalies` (`voyager/analyzers/anomalies`) captures at pull time through the mapper's
  streaming ingest (`anom_run`, `anom_hit`, `anom_vol`). `RulesTest`: every rule triggers on its invented fixture,
  benign look-alikes match nothing, every rule states its criterion, Suricata EVE and fast-log alerts, byte counts,
  and the per-event cost (min of 3 runs) within 25 us.
- E5: `SpikeTest` (one burst over a steady series; steady, short and sparse series give none; volume needs 1 MB);
  `CaseTest` (event spike with its criterion, the late source is new and high, the volume spike).
- E6: `CaseTest.test_ids_alert_cross_checked` lists the web source holding the alert's address within 15 minutes and
  its SQL injection detection.
- E7: `CaseTest.test_report_workbook_and_facts`; `NoCapTest` (1,200 hits: the report holds the 1,199th, the workbook
  has every event row); `NoCapTest.test_report_timeline_draws_the_sources_hourly`. Browser check: summary cards,
  category and per-source hourly lanes with their findings marked, the findings table with filters, sorting and
  expandable rows, the IDS cross-check; no console errors.
- E8: `CaseTest.test_graph_carries_detections` (raw text absent from the sanitised build). E9:
  `CaseTest.test_earlier_store_still_gives_timeline_anomalies` (timeline anomalies found, the stated note).
- Full suite run 1: 728 passed, 2 failed. (1) `EndToEndTest.test_entity_mapper`: two values searched together gave
  a different graph from the same values searched alone, because a pattern finding named every value of the
  search that pulled its events ("A + B"). Fixed: it names the mapped values its events contain, as given or
  url-encoded (`GroupTest`, RED then GREEN; the end-to-end test passes). (2) `CostTest` (V9 families, untouched
  here) at 69 us against 60: under the same host load (45-59% CPU from other processes) the unchanged Release 8.1
  checkout measured 67.6 us and this branch 64.0 us, so the load, not the change; rerun on a quieter host.
  Lint clean (ruff).
Ruling: a pattern finding whose events contain none of the mapped values as given or url-encoded (another
encoding) keeps the values of the searches that pulled them. Cost if wrong: such a finding can differ between a
grouped and a separate search.
Ruling: a volume spike stays per pull: its byte bins are counted per search, so values searched together give
one series for the group. Cost if wrong: a grouped search can show one volume spike where separate searches show
one per value.
Ruling: the sanitised graph keeps each detection's criterion, severity, title and an opaque node id besides the
category, time and count that E8 names: the criterion and title are fixed rule text (no event data) and the node id is
the sanitised graph's own pseudonym, and without them the lane cannot say what was detected. The test checks that raw
event text (a request path) is absent rather than a rule keyword. Cost if wrong: drop severity and title from the
sanitised detections.
Ruling: over a flat byte series the MAD is 0 and the 1-byte floor gives huge z-scores; the detail shows them as
"z >= 1,000" instead of an exponent. The rule itself is unchanged. Cost if wrong: a cosmetic bound.
Ruling: event and volume spikes are per value and source, so an event holding two mapped values counts for each; the
report's Findings note says so. Cost if wrong: a spike can be listed once per value.
Stage-closure refactoring assessment: the analyzer reuses the mapper's ingest hooks, `facts.write_facts`,
`write_xlsx` and `write_json_for_script`; the graph reads detections through `detect.analyse` only. No duplicated
logic or obsolete path found; no consolidation stage.

### V11 evidence (2026-12-09, Release 9.1)
- Each family has a Splunk-side signature (`Family.signature`): a few regular expressions both PCRE and Python
  read (no named groups). `SignatureTest`: every family has one and it compiles; over the family fixtures the
  signature selects at least 95% of the events its parser reads (each family); the unrelated fixture matches no
  signature.
- `families.signature_spl`: `index=* sourcetype=<quoted> earliest=-24h latest=now | eval sig_<family>=if(match(_raw,
  ...) OR ..., 1, 0), ... | stats count AS events, sum(sig_<family>) AS <family>, ...`: stats only, one row back, the
  window stated (`SearchTest`).
- The profiler runs it after the sample and the summary; a failed signature search leaves the counts out and the
  report still goes. The report's Parser metrics open with "Splunk-side signatures over the last 24 hours: N events;
  <family> n (p%), ..." (`ProfilerTest.test_signature_search_counts_in_the_report`, against the mock Splunk, which
  evaluates each signature on its events).
- Profile version 3: a source profiled before the counts is profiled again however recent, so its issue gets them
  (`ProfilerTest.test_profiles_before_signature_counts_are_made_again`, RED at version 2).
Ruling: the counts are not part of a shape's hash, so a later run with other counts but the same shape sends nothing
new; the version bump sends them once. Cost if wrong: the counts in an issue are those of its last shape change.
Ruling: a signature selects candidates, not what the parser reads (Splunk cannot run the parsers); the report names
it "signatures" and the beacon keeps the parsers' own measure. Cost if wrong: a reader takes the Splunk-side share
for the parsers' coverage.
Ruling: Release 9 ships together with 9.1 in one milestone merge after the full suite on the final commit: the
separate release would only repeat the merge. Cost if wrong: none for installs (they update to the latest main).

### Field fix: reports made by an earlier version wait for the re-profile (2026-12-10, Release 9.1)
- Field evidence: shapes issues #65 onwards, opened within minutes on 2026-12-09, had no "Family:" line and no Parser
  metrics. The outbox still held reports queued by profilers older than the families; the first report of the 8.1
  re-profile flushed them (`post_after_job` posts every pending entry).
- `SourcesStore.stale(pseudonym, versions)`: a Splunk-made profile whose version is not the current
  `Profile.VERSION`, or whose family parser versions differ from the current ones, is stale. `post_pending` leaves stale
  entries pending (the re-profile replaces them) and logs how many wait
  (`PostTest.test_a_shape_made_by_older_parsers_waits_for_its_re_profile`, RED 2 != 0 before the fix).
Ruling: a stale entry stays pending rather than being dropped, so a failed re-profile loses nothing. Cost if wrong:
the outbox count includes entries that wait for their source's re-profile.
- Full suite on 909018d (2026-12-10): 739 passed, 0 failed, 1931 subtests, 621 s, CostTest within its 60 us budget.

### Stage 10.2 offline triage of the new source issues (2026-12-10, Release 9.2)
- The source issues opened since Release 8 (the old outbox, see the field fix above) were triaged offline: each
  report's line templates, weighted by their counts, were filled with invented values (valid ones after keys such as
  level, method, status, port, user) and run through the family parsers. A triage aid, not V7's measure: the reports
  mask words, so a level or operation word becomes `<text>` and text sources cannot be judged this way. Key=value
  sources keep their key names and the estimate matched the field metrics where both exist (four issues, 98-100%).
- Read by the current parsers once the words are valid: the access-key proxy rows (http), logfmt and upper-case-key
  service logs (app), OpenLDAP access lines (directory), an identity service's bracketed-level lines with a quoted user and an
  address (app, user and address read), and the audit records (unix).
- Gap fixed: audit records in text with `log_format=ENRICHED` (six reported sources). The reader lower-cased every
  key, so the resolved `UID="root"` replaced the raw `uid=0`, and it never named the login user, so a text audit
  record gave no graph fact. Now the login user (resolved `AUID`, else `acct`, else resolved `UID`) is the user, the
  raw ids stay numeric, EXECVE's arguments, PROCTITLE's hex and USER_CMD's hex `cmd` give the command, and `success`
  gives the outcome (`UnixTest.test_enriched_audit_text_names_the_login_user_and_command`,
  `test_audit_text_without_names_keeps_the_numeric_ids`, both RED first). unix parser version 2, so these sources
  are profiled again. V9: 44.2 us per event over 2,940 fixture events.
- #7 (app, 797 of 1,000 read, 79.7%): the events not read are fragments of multi-line object dumps that the relay
  split into separate events (`}`, `name = "..."` lines), with no level, component or entity; answered on the issue.
- Gap fixed: container logs shipped as the runtime's JSON record (`log`, `stream`, `time` and orchestrator
  metadata; one reported source, no family above 1%) were read by no family, since the event is the `log` string.
  The record is an envelope now: every family reads its `log` as the bare event, the header gives the time, node
  and container, and an event no family reads shows its own template in the report
  (`ContainerEnvelopeTest`, RED first). Whether the contained lines reach 80% shows in the re-profile.
- Gap fixed: a cloud control plane's audit trail in the OCSF schema (API activity; one reported source, 0% for every
  family) is read by app: action = the operation, component = the service, the actor's user, the source address
  when it is one, the response error (`AppTest.test_cloud_api_activity_records`, RED first; the user and address of
  a JSON audit record come from its own reading only).
- Release 9.2 evidence: full suite on 4c5f1d6, 748 passed, 1,956 subtests (tests and payload_analyzer/tests).
- Coverage label (owner request): each shapes issue carries `coverage:80-100`, `coverage:50-79` or `coverage:0-49`
  beside its family label, the share of events the chosen family reads (the best family's when none is chosen);
  older coverage labels go, hand labels stay, a profile without family scores gets none
  (`test_issue_labelled_with_its_coverage`, RED first). Issues get it at their next report post.
- Gap fixed: a record-change audit exported as key="value" columns (table, field, old and new value, user; one
  reported source) was read by no family. app reads it now: the action `changed <table>.<field>` and the user; the
  old and new values are not fields (`AppTest.test_record_change_audit`, RED first; a row without a user is not
  read). app parser version 2, and its signature selects the layout (`SignatureTest`).
- Answered on their issues, no family can read them: record tables with no activity (asset rows, user directory
  rows, a dependency map, platform job-queue rows) and two Splunk-generated summaries (risk scores, licence usage),
  whose entities come from the sources they summarise.
Ruling: mapping `action`/`operation`/`src` as app aliases was tried and reverted: aliases take precedence over the
audit readers' own fields and five app readings regressed, for about 55 events of one issue. Cost if wrong: those
events keep no action or address.
Ruling: V7 stays BLOCKED on the field metrics: only the re-profile (now with Release 9.2's parsers) measures text
sources. Cost if wrong: none; the triage only chose what to fix first.
### Stage 11.1 evidence (2026-12-10, Release 10)
- F1: `voyager/sources/digest.py` builds the digest from the case's `entities/` folder: the mapped values as
  `SEED_N (type)`, every source under its index and sourcetype pseudonyms with stage-1/pulled events, entity counts
  by type and the family read share, values seen together, detections with rule, criterion, source, count and
  offset, and the kept sample events as masked templates with the mapped and extracted values as placeholders
  where they stood (`{SEED_1}`, `{IP_3}`), each with the family that read it and the fields it filled
  (`DigestTest`, RED first). A pull's source is its node.json's, as in the graph build.
- Placeholders are carried through the shape masker as private-use sentinels (`shape.KEEP_OPEN/KEEP_CLOSE`,
  `pieces(keep=...)`), so a JSON event keeps its quote pairing around them
  (`test_placeholders_keep_the_event_structure`, RED first).
- F2: every line is checked against the mapped values, entity values, hosts and index/sourcetype names; a line with
  one is withheld and counted by section (`WithholdTest`). This program's own rule titles and criteria are left out
  of the check (`test_our_own_rule_text_is_not_withheld`, RED first: the IDS criterion names a product that was also
  a sourcetype of the fixture).
- F3: templates are grouped only by being equal, each with its count; a long digest splits into continuation
  comments with nothing lost (`test_a_long_digest_is_split_with_nothing_lost`).
- F4: the outbox posts `Investigation inv-…` with the label `investigation` instead of family labels
  (`test_investigation_issue_title_and_label`); the digest is queued while posting is off too.
- F5: `workbench.digest_tick`, run by the hourly beacon thread, queues a digest once, adds nothing when the map and
  the versions (digest, families, rules hash) are unchanged, re-digests after a version change (a comment on the
  same issue), skips an investigation whose entity jobs run, and starts the poster only while posting is on
  (`TickTest`). The mark stored is taken after the build, so the build's own store open is not a change.
- F6: both readiness tasks (`splunktego-shapes-reports`, `splunktego-shapes-readiness-daily-from-week-2`) list new
  or updated investigation issues as INVESTIGATION and wake the maintainer thread.
- F7: the digest reads mapper.db with streamed queries; memory follows distinct templates. No Splunk search.
- A detection's count is in bytes for the volume rules, events otherwise (`test_a_volume_detection_counts_bytes`,
  RED first).
- Stage 10.2 (same release): a file server's access audit as flat JSON (one reported source, no family read it) is
  read by app: the event word, the first Windows path as the object, the client address, the user (SID or name),
  whatever the key names; the signature selects the layout (`AppTest.test_file_access_audit_records`, RED first).
  app parser version 3.
- Release 10 evidence: full suite on fce17fc, 766 passed, 1,965 subtests; 1 failed: the V9 cost test at 61.8 us under host load. Alone it passed (58.0, 51.7 us), and an A/B the same hour measured Release 9.2 at 56.0 and 59.8 us against this branch's 49.6 and 55.3 us, so the change adds no measurable cost. ruff clean.
Ruling: a sourcetype that shares a word with a rule's own text does not withhold the rule's line: the check skips
this program's rule titles and criteria. Cost if wrong: a case value equal to a rule's whole criterion text would
pass; criteria are sentences, not values.
Ruling: the file access reader needs the event, a Windows path and a client address; a record without an address is
not read. Cost if wrong: local-only audit records stay unread and show as such in their report.

### Release 10.1 evidence (2026-12-10): the app's CPU grew with its uptime

- Field report: the app process at 100% CPU after hours of running. The hourly beacon showed the app's CPU
  average rising every hour since the Release 10 start (2.1% to 37.4% of 16 CPUs in eight hours) and its memory
  from 88 to 180 MB.
- Root cause: the userscript posts the session cookies every 30 s, and each post calls `start_beacon`, which
  "stopped" the session's keep-alive thread by clearing its flag and then set the same flag again. The old thread
  never saw the stop, so every post added a keep-alive thread (about 120 an hour per Splunk tab), each pinging
  Splunk every 4 minutes. Reproduced: five posts left five threads (`test_every_cookie_post_keeps_the_one_thread`,
  RED 5 != 1). Fix: one thread per session; a post while it lives keeps it (GREEN, with the existing
  `test_keepalive` loop test).
- Self-diagnosis: the beacon now lists the app's threads by name with their count and CPU since the last beacon,
  and the busy code from a 2 s stack sample of the threads using at least a fifth of a CPU (this program's
  module:function only). A running profiler shows its stage and position. Job start dates given as ISO dates
  showed as "started unknown"; they are ages now. Tests in `tests/test_sources_beacon.py`, RED first.
- Full suite on d18dc11: 774 passed, 1,965 subtests, 0 failed. ruff clean.
- Open: the profiler run started at 01:27 UTC has finished no profile since (coverage unchanged across beacons).
  Not yet diagnosed; the next beacon shows its position.
Ruling: the beacon's busy-code sample costs 2 s of the hourly beacon thread. Cost if wrong: none to the user; the
sample may miss a short burst.

### Release 10.2 evidence (2026-12-10): the profiler made no progress

- Field report (shapes #1): about 90 outbox rows "blocked" with size 0. Beacon at 10:59 UTC: profiler running for
  9.6 h, "at Profiling sourcetypes 12 of 2301", coverage unchanged since Release 9.1.
- Root cause: `families.signature_spl` ran every family's regexes over every event of the source's last 24 hours,
  and the profiler orders the biggest sources first, so each took close to an hour (12 in 9.6 h). The blocked rows
  are reports from before Release 6.1's per-line withholding; `profiled_since` re-profiles them only when the run
  reaches them, which it never did.
- Fix: the signature search reads the newest 100,000 events of the window (`| head 100000` before the evals, so
  Splunk stops early), and the window is stated in the report (`SearchTest.test_stats_only_with_the_window_stated`,
  `ProfilerTest.test_signature_search_counts_in_the_report`, RED first). Sources with a blocked report come first
  in the run (`ProfilerTest.test_blocked_sources_profiled_first`, RED 'access_combined' != 'squid').
- The owner asked why everything runs in run.py. It does not: jobs (profiler, rebuilds, exports) are separate
  processes at below-normal priority, and the app process was 65 MB with little CPU at 10:59; Task Manager groups
  the job processes under run.py. The beacon now lists each job process by program and job kind with CPU, memory
  and age (`BeaconTest.test_each_job_process_is_listed_by_its_program`,
  `test_a_job_runner_is_named_by_its_job_kind`, RED first).
Ruling: signature counts over the newest 100,000 events of the last 24 h. The whole-day regex search ran for hours
on big sources and no profile finished since Release 9.1. This is a stated criterion, not a hidden cap. Cost if
wrong: the counts describe the newest part of the day; a source whose writers vary by time of day may read
differently.
Ruling: blocked sources are profiled first, before the unparsed and biggest ones. Cost if wrong: the unparsed
sources wait for about 90 profiles.
Ruling: a job process is named by its module or script file name and its job's kind, never its arguments. Cost if
wrong: none known; these are this program's fixed words.

### Release 10.3 evidence (2026-12-10): the first field digest was 12 MB

- Field: the first investigation digest (shapes #153) came to 12.1 MB in 262 parts. 9.0 MB of it was detections,
  3.1 MB samples. Template lines ran to 53 KB, and one placeholder stood 336,505 times in the digest (1,842 in one
  line), glued inside words and base64 payloads (`<text>{HOST_1}<text>=`).
- Root cause: `_Masker.template` replaced each value wherever it occurred, with no word boundary. A short value
  matched inside longer words and encoded runs, so events that differed only in payload bytes became distinct
  templates. Reproduced: `MaskerTest.test_a_value_inside_a_longer_word_is_not_a_placeholder`, RED 4 != 1. Fix:
  a value is replaced only when no letter or digit touches it (GREEN). `test_a_value_between_separators_still_is`
  guards `_`, `\` and `/`.
- Estimate from the posted text (merging the glued fragments): 1,095 template lines to 782 distinct, 12.1 to about
  2.3 MB. The next field digest gives the actual size. The digest version is now 2, so each issue gets the
  corrected digest as a comment.
Ruling: a value inside a longer word is left to the masking and the withhold check, not replaced. Cost if wrong: a
value glued to letters or digits shows masked as text rather than as its placeholder, and the line is withheld
only if the withhold check finds it.

### Stage 11.2 evidence (Release 11, the incident report)

- I1: `voyager/analyzers/incident/__init__.py`, found by `analyzers.discover()` like the other analyzers. It keeps
  nothing at pull time, reads `detect.analyse(entities)`, and writes `incident_report.html` and
  `incident_report.md`. The app's file route now serves `.md` as a download (`test_route_serves_the_markdown_report`,
  RED 404 then GREEN).
- I2-I6: `tests/test_incident_report.py` uses an invented case built on the anomalies fixture. The chain is a SQL
  injection on web-01, a command injection on web-01 that downloads from 203.0.113.9, a credential in clear, an
  upload to 203.0.113.9 from db-01 in another source, a private key, 25 distinct SQL payloads and a new source.
  Twelve tests ran RED (`KeyError: 'incident'`) and then GREEN. A second RED/GREEN round added what the entry point
  reached to the Situation, and volume spikes shown in MB instead of "events".
- Reading the produced report: entry point step 4 (SQL injection, web-01); "most likely led to" only between the
  command injection and the upload (both hold 203.0.113.9); "on the same host" between the SQL and command
  injections; credentials and key material masked.

Ruling: the phase of an IDS alert comes from its signature and category words: scan or recon means probing;
trojan, malware or C2 means command and control; exploit, attack or injection means initial access; anything else
is other network alerts. Cost if wrong: an alert sits in the wrong phase of the chain; its step, evidence and links
are unchanged.
Ruling: a step links to the latest earlier step that shares an indicator; failing that, to the latest earlier step
on the same host; failing that, to the step just before it in time. Cost if wrong: a step that shares indicators
with several earlier steps names only the nearest one. The indicators table still lists every step that holds each
indicator.
Ruling: the payload list opens by itself when it holds 10 payloads or fewer, and starts folded when longer. All
payloads are in the file either way, so this is display only, not a cap.

### Release 11.1 evidence (a stuck profiler, beacon blind spot, digest size)

Found from the field beacon and the first version 2 digest, not from a user request; fixed as project manager.

- Stuck profiler: the beacon showed a profiler run 11.2 hours old at sourcetype 12 of 2301 with "Parsers changed
  since the last run: yes", and no job processes. `_stop_stale_profiler` compared only parser versions, so a run
  started by pre-10.2 code was never replaced. `start_profiler` now stores the app version in the job's meta, and a
  run whose parser versions or app version differ is stopped (`tests/test_sources_profiler.py`, RED then GREEN).
- Beacon blind spot: `resources()` walked only the app's own child processes. It now also lists live job runners
  from the jobs folder that are not the app's children, marked as started by an earlier app run
  (`test_a_job_runner_left_by_an_earlier_app_is_listed`, RED then GREEN).
- Digest size: version 2 was 6.3 MB in 135 parts; 1,049 template rows held 784 distinct templates (6.1 MB against
  2.4 MB). A template text that appears in more than one row is written once under Templates and the rows say
  `see T<n>` (`test_each_template_written_once`, RED then GREEN). Digest version 3.

Ruling: a profiler run without a recorded app version counts as from another version and is stopped. Cost if
wrong: one healthy run started by 11 is restarted once after the update.
Ruling: templates are shared by their text; family and fields stay on each row. Cost if wrong: none for content;
the digest is lossless either way.
Ruling: repeated placeholders inside a template are not squeezed; that would only reach 2.1 MB. Cost if wrong: a
digest a little larger than it could be.

### Release 11.2 evidence (incident report: relevant evidence, not every event)

Owner, 2026-12-10, on the incident report: "the report contains a blurb with all the related events, not the
relevant ones". An event that was not a web request had its whole text as its evidence, and each step held all its
events in full, which a printout unfolds.

- `excerpt()` in `voyager/analyzers/incident/__init__.py`: the rule's match with 40 characters each side, cut at
  whole words, masked. `test_evidence_is_what_matched_not_the_whole_event` (a long log line around an upload
  command; RED, the noise was in the step, then GREEN).
- The whole events are in a folded appendix after Scope and limits, one block per step, linked from it, hidden in
  print. `test_whole_events_in_a_folded_appendix` (RED then GREEN).

Ruling: 40 characters of context each side. Cost if wrong: an excerpt too short to read a command's target, or
longer than needed; the whole event is one link away either way.
Ruling: the appendix is not printed. Every event stays in the HTML file, so nothing is unreachable; a printed
report is the narrative and its evidence. Cost if wrong: someone who needs the raw events on paper has to open
the HTML file for them.

### Release 11.3 evidence (payloads first; the report fed back in the digest)

Owner, 2026-12-10: "when the report provides evidences, it should isolate first the payloads, not show the full
raw event and hope that I can see the pattern", and the generated report should be fed back, sanitised, "to tell
how it reads", replacing the entity map's subentities with typed references "like IP_0 or domain_9".

- `isolate()`, `pattern()` and `patterns()` in `voyager/analyzers/incident/__init__.py`.
  `test_payloads_isolated_and_grouped_by_pattern` (RED: the request line and 25 separate rows; then GREEN).
- `_incident()`, `_known()` and `_Masker.values()` in `voyager/sources/digest.py`; digest version 4.
  `test_the_incident_report_as_it_reads`, `test_an_entity_map_value_reads_as_its_typed_placeholder` and
  `test_known_keeps_only_the_maps_values_the_report_holds` (each RED, then GREEN).

Ruling: a web payload is the value of the query parameter the rule matched; the whole query or the path only when
no single parameter holds the match. Cost if wrong: a payload split across parameters shows as the whole query.
Ruling: a pattern is the payload with every digit run as N. Cost if wrong: payloads that differ in letters only
(random strings) stay separate rows; nothing is hidden either way.
Ruling: the excerpt starts at the match, with 40 characters after it. Cost if wrong: context before the match is
one link away, in the appendix.
Ruling: the digest's copy of the report masks values only (entity map, hosts, extracted addresses), not words, so
payloads read as written; the withhold check still runs over every line. Cost if wrong: a value the map never saw
and that does not look like an address stays in a payload; the sanitiser is best effort and issues can be trimmed.

### Release 11.4 evidence (the first fed-back report, read)

The #153 digest v4 carried the incident report. Reading it showed: an `Authorization: Basic` credential in clear
(45 times; the shapes issue comments were redacted the same hour), a 16,590-event "Path traversal" made of Windows
logon events naming System32 processes, command injection evidence reduced to `/bin/bash`, and words such as
"and" and "event" replaced as accounts ("Scope {ACCOUNT_n} limits").

- `pivot_graph.RE_SECRETS` and `incident._SECRET` skip an auth scheme word and mask what follows; `incident._SCHEME`
  masks `Basic|Bearer <credential>` anywhere. `test_auth_header_credential_redacted_not_its_scheme`,
  `test_the_credential_after_an_auth_scheme_is_masked` (RED, then GREEN).
- `web.traversal`: system32 only in a request's path or query value or after `../`. Fixtures in
  `test_anomalies.py` (two Windows event look-alikes, two request forms; RED, then GREEN).
- `excerpt()`: hard cut at CONTEXT when no space follows. `test_context_kept_when_no_space_follows_the_match`.
- `isolate()`: a web event whose match is in neither a parameter, the path nor the request target falls back to
  the excerpt. `test_a_match_outside_the_request_line_is_not_the_request` (RED, then GREEN).
- `digest._known` drops keywords, stopwords and values without a letter or digit; `_Masker.values` keeps a map
  value or host that is a Windows path segment. Two MaskerTest tests (RED, then GREEN). Digest version 5.

Ruling: the system32 criterion needs a request context (`?x=`, `/`, `../`) before `c:`. Cost if wrong: a request
for system32 written another way is missed; ../ sequences and win.ini still match.
Ruling: common words are the app's own keyword list and stopwords. Cost if wrong: an account named like a common
word shows in the digest's report; best effort, issues can be trimmed.
Ruling: the long indicator lists in link sentences stay in full (no numeric caps). Cost if wrong: long lines.
Note: the first full run failed only `test_every_family_within_budget` (65.8 us under full-suite load); alone it
measured 41.4 and 41.2 us (budget 60); the families do not call the changed redact.

### Release 11.5 evidence

Owner's goal (2026-12-10): clarity, less is better; tell how the account was compromised, whether credentials
leaked or only remote commands ran, and what suspicious activity it triggered; generic, so an investigation that
is not about a compromise is not penalised. I2 revised accordingly (above). The #153 digest v4 had 28 steps, 16 of
them new sources labelled "Spread and follow-on activity", and link sentences listing 30+ shared addresses.

- `build()` splits findings into attack steps (1..) and context (C1..); links, phases, indicators and actions use
  the attack steps; IDS steps carry their signature counts.
- `summary()` replaces the Situation paragraph; `cred_kinds()` names credentials from the masked evidence;
  `_top()` shows the most common command; `_range()` gives one time for a single moment.
- Markdown and HTML: Summary, Timeline, Steps, Context, Indicators, Recommended actions, Scope and limits.
- Tests (each RED, then GREEN): `test_summary_names_the_entry_point`, `test_summary_answers_what_ran_leaked_and_left`,
  `test_summary_shows_the_command_that_ran`, `test_a_single_moment_is_one_time_not_a_range`,
  `test_spikes_and_new_sources_are_context_not_steps`, `SummaryPartsTest` (link naming, credential kinds), the
  layers, phases and no-link tests reworked; the digest's report headings.

Ruling: a link names the indicator the fewest steps hold and counts the rest. This revises the 11.4 ruling that
link lists stay in full. Every value stays in the indicators table with its steps, so nothing is dropped; the count
is a summary, not a cap. Cost if wrong: the reader opens the table to see the rest.
Ruling: the summary shows a question only when a detection answers it, plus one "not seen" line for commands,
credentials, data taken out and IDS alerts when some attack step exists. Cost if wrong: an absent answer reads as
"not looked for"; the scope lists each criterion used.
Ruling: "data taken out" says "possibly": a dump tool or a volume spike shows an attempt or a transfer, not what
left. Cost if wrong: understatement, which the steps correct.

### Release 11.6 evidence

Reading the #153 v4 report (real data) again with 11.4 and 11.5 in mind: steps 13-16 (IDS alert, command
injection, upload tool, credential in clear) were the same requests matched by four rules, told as each leading to
the next "0 s later" with dozens of shared addresses; the commands sat in POST bodies to an API, and since 11.4 the
evidence no longer named the request that carried them; the indicators table had 665 rows, 261 held by the same two
steps.

- `build()`: a step whose events also matched an earlier step links to it as "same" ("N of these events also
  matched step k"), before indicator, host and time links. `SameEventsTest` (RED, then GREEN).
- `isolate()`: a match outside a request's URL says "outside the URL of METHOD path"; the summary's most common
  command carries where it sat. `test_a_match_outside_the_request_line_is_not_the_request`,
  `test_summary_shows_the_command_that_ran` (RED, then GREEN).
- `indicator_groups()`: one row per (steps, type) with every value. `IndicatorGroupsTest` and the md row check (RED,
  then GREEN). Digest version 7.

Ruling: same events outrank shared indicators as a link. Cost if wrong: a step that also had an earlier cause is
told as the same activity; its indicators are still in the table.
Ruling: grouped indicator rows give the group's first and last time, not each value's. Cost if wrong: a value's own
times need its steps' evidence.

### Release 11.7 evidence

A real report's evidence carried JSON escapes (a literal backslash-n between two commands), which read as noise.
`excerpt()` reads one or more backslashes before n, r or t as a space unless a lowercase letter or digit follows.
`test_escaped_line_breaks_read_as_spaces` (RED, then GREEN); `test_windows_paths_keep_their_backslashes` guards
`C:
ew	ools
1` (passes before and after).

Ruling: an escape followed by a lowercase letter or digit is kept, so `C:
ew` stays a path. Cost if wrong: an
escaped break before a lowercase word stays visible as `
`.

### Release 11.8 evidence

Read on real data (an investigation digest made by 11.5, version 6). The report still opened with a 16,590-event
"Path traversal" step of Windows audit events, although 11.4 had fixed the rule: the rule ids are stored with each
event at pull time, and `detect.analyse` grouped by the stored ids. A command injection step built on audit records of
a shell read `… /bin/bash","pid":N}},"EXECVE":{"argc":N,"A …`, and the digest replaced report words that equal an
account or host name ("which {ACCOUNT} have used them").

- `detect.analyse` matches each kept event again with the current rules (stored ids are a pre-filter only):
  `test_kept_hits_are_judged_by_the_current_rules` (RED: a retired rule id raised KeyError; GREEN).
- `incident.isolate`: an event that is not a web request and that a family parser reads with a `command` or
  `command_line` shows that command line, "run as a process": `test_a_process_record_shows_the_command_line_it_ran`.
- `digest._known` keeps the string-literal words of the incident report, rules and detections modules as words:
  `test_the_reports_own_words_stay_words`. `detect.count` gives singular counts: `test_one_reads_singular`.

- `incident.mask`: an Authorization header masks the credential after any scheme word, and a 16+ character token
  right after `****` is masked (the digest showed `Authorization: **** <credential>` for an API key scheme; the
  three posted comments were redacted the same hour): `test_the_credential_after_an_auth_scheme_is_masked` (RED for
  `ApiKey` and a custom scheme, then GREEN).

Ruling: stored rule ids are not trusted; only events a pull kept can be re-judged, so a rule widened later reaches
earlier investigations only after they are pulled again. Cost if wrong: an older investigation misses a new rule's
matches until re-pulled; the scope's criteria lines still state what the current rules look for.
Ruling: a process record's command line is the payload, whichever part of the record the rule matched. Cost if
wrong: the exact matched text is not highlighted; the whole event stays in the report's appendix.
Ruling: words in the report's own text modules are never placeholders. Cost if wrong: an account or host named like
one of those words ("admin" is not among them; "windows", "pass" are) shows in the clear in a private digest
(best-effort sanitiser, owner 2026-12-10).

### Release 11.9 evidence

Read on real data (an investigation digest made by 11.7, version 8, before 11.8 reached the laptop). The three IDS
signatures after the first command (a web shell command, a runtime exec in a POST, a cmdlet in a response body) read
"Other network alerts"; the context table repeated each new source's first-event time; the digest still showed
"which {ACCOUNT} have used them", and `_report_words` read only tokenizer STRING tokens, which miss f-string text from
Python 3.12 on (checked with 3.14: "may" missing; 3.11: present).

- `incident.phase_of`: web shell -> persistence; exploit words and "remote code execution" -> access; `exec`,
  command, cmdlet, powershell -> execution: `test_an_alert_names_the_phase_its_signature_describes` (RED, GREEN).
- `incident._context_detail` drops the leading "first event ...;" clause in both renderers:
  `test_context_detail_does_not_repeat_the_when_column` (RED in html and md, GREEN).
- `digest._report_words` walks the syntax tree's string constants: same 701 words on 3.11 and 3.14.

Ruling: an alert's phase is read from its signature words, web shell first, then exploitation, then execution. Cost
if wrong: an alert naming both an exploit and a command reads Initial access, not Execution; its signature still
shows in the summary's IDS line.

### Release 11.10 evidence (Stage 10.2)

A new source (a sign-in service's audit as flat JSON, 31 keys) read by no family: "Family: unknown", every score 0%.
It holds the event category, the remote address and a proxy address, the user agent, and the user as an e-mail, a
submitted name or a uid (each on 12-65% of the records), with a request id under a key containing "login". A
second new source (device statistics: device number, metric key, value, error word, node) has no account, address,
request or process and was answered on its issue.

- `app._sign_in`: `test_sign_in_audit_records` with invented key names (RED: none read; GREEN), then RED/GREEN for a
  login request id taken as the user, a uid-only record, a record with no user but a description, and a message id
  taken as the description. Checked locally (not committed) against the source's own key names: all five record
  shapes read with the description, the remote address (not the proxy's) and the right user.
- The two file-audit signatures now also take category keys and remote and source addresses:
  `test_signature_selects_what_its_parser_reads` stays at or above 95%, `test_other_fixture_family_is_unchanged`.

Ruling: a sign-in record is read without a user when it has a description (an attempt before anyone typed a name).
Cost if wrong: a JSON record with an action, a source address and a message from another kind of source is read by
the app family; families are still chosen by their share of a source's events.
Ruling: the user is the first of: a user key (not a user agent), an e-mail, a login or account name, a uid. Cost if
wrong: a record holding both an e-mail and a different user id shows the e-mail.

### Release 11.11 evidence (report clarity)

Read the incident report the current code writes for the test suite's attack chain (injection, commands,
credentials, an upload, IDS alerts and two context rows) for clarity, as no field digest from 11.8 on exists yet.

- One SQL injection pattern listed all 25 payloads under its line in the Markdown, though the line already counts
  them: `test_a_patterns_payloads_are_folded_in_the_markdown` (RED: no fold; GREEN: a `<details>` fold holding all 25).
- The context rows' action was labelled "Spread and follow-on activity", and an investigation with only context rows
  was asked about "the steps above": `test_context_action_names_the_context_table` and
  `test_context_only_action_does_not_point_at_steps` (RED; GREEN).
- `test_scope_lines_end_with_a_period` (RED; GREEN).
- Field digest v9 (Voyager 11.8, 2026-12-10) showed `curl --ntlm -u <domain user>:<password>` command lines with the
  investigated account's password in clear (11 times, one comment; redacted on the issue, every other comment
  scanned clean). Neither the shared redaction nor the report mask knew a command's `-u`/`--user` option, and the
  credential rule did not match it, so the report showed the commands but never said the account's password was
  used. `test_command_line_password_redacted_not_its_user` (redaction, also in an argument list),
  `test_a_command_line_password_is_masked_and_named_by_its_account` (report mask, "password of <account>") and two
  credential-rule fixtures with three look-alikes (`docker run -u 1000:1000`, a masked password, `sort -u`): RED, then
  GREEN.
Ruling: a value after -u/--user is a credential only when it holds a colon and is not uid:gid digits. Cost if wrong:
a tool whose -u takes another user:value pair has that value masked and reported as a credential.

### Release 11.12 evidence (report clarity)

From the field digest v9 (Voyager 11.8) detection sections and templates: the command injection and upload steps of
#153 were HTTP records logged as JSON (method and uri fields), their matches in a long text field of the request.

- 12 of 14 command patterns had no location, so commands sent in a request body read as commands run:
  `test_a_structured_request_record_names_the_request_that_carried_a_match` (RED: no location; GREEN).
- The summary's "Commands run" mixed processes a host ran with commands carried by requests:
  `test_commands_are_told_apart_by_how_they_were_seen`, `test_summary_shows_the_command_and_whether_it_ran` (RED;
  GREEN). Label now "Commands"; "Not seen" says "commands".
- The upload evidence of one step was a whole field of commands: `test_an_upload_match_is_one_command` and the
  look-alike `curl -s https://example.org/a; ls -T /tmp` (RED: matched; GREEN).
Ruling: a command injected in a request parameter counts as sent, not run, like one in a body. Cost if wrong: an
injection that did run reads as an attempt until a process record of it is found.

### Release 11.13 evidence (report clarity)

From the synthetic incident report rendered on 11.12 (`build_chain`), read as a reader would:

- "Credentials in clear: db_password, private key, on db-01, web-01" listed kinds and hosts apart, so db_password read
  as on db-01, where only the key appeared: `test_credentials_are_named_with_the_host_they_appeared_on` (RED; GREEN).
- "Data taken out" named the rule ("Dump, archive or upload tool") and put a hostless volume spike "on db-01"; it now
  shows the payload of each step, which says how and where data went, with that step's hosts:
  `test_data_taken_out_shows_what_left_and_where` (RED; GREEN).
- "Sources read" listed only profiled sources, not os · shell where three steps were found:
  `test_sources_read_include_the_sources_of_every_step` (RED; GREEN).
- "SQL Injection Attempt (1) (step 1)": the count now says "1 alert"; criteria and notes end with a period
  (`test_summary_answers_what_ran_leaked_and_left`, `test_scope_lines_end_with_a_period`, RED; GREEN).

### Release 11.14 evidence (report clarity, field digest v12)

The first field digest from 11.12 code (Voyager 11.12, #153 digest v12) read as a reader would:

- The summary's Commands and Credentials in clear lines were withheld, with a link line: the digest's leak check
  looked for the report's own words, which `_known` keeps as prose when a value of the case is spelled like one.
  `test_the_incident_reports_own_words_are_not_withheld` (RED; GREEN); values of the case are still withheld there,
  and samples are checked as before.
- IDS alerts of the execution and persistence phases were counted under Commands as commands seen in logs:
  `test_ids_alerts_are_not_commands` (RED; GREEN).
- An upload match ran across a JSON body's escaped line breaks (code naming curl, a later -T):
  the `tar -T` look-alike in BENIGN (RED: leak.tool; GREEN).
- Evidence showed 16 backslashes for one in a doubly nested JSON body: `test_escaping_backslashes_read_as_one`
  (RED; GREEN).
Ruling: the report's own words are not looked for in the digest's incident report part only. Cost if wrong: a value
of the case spelled exactly like a report word ("first", "sent") is shown there as that word.
- The credential criterion in the digest's scope read "a user:{ACCOUNT_130} given to a command's -u option": the
  generic extractor read the report's own "user:password" as an account. `test_the_reports_own_words_are_not_
  extracted_as_entities` (RED; GREEN).

### Release 11.15 evidence (2026-12-10)

Read on field digest v13 (11.13 code): the investigated account's password, given to curl -u in processes of a
"Command injection" step, did not reach "Credentials in clear", which listed credential steps only.
- `test_a_password_in_a_command_step_is_a_credential_in_clear` (RED: KeyError, then "appeared 0 s after the first
  command"; GREEN).
- `test_an_account_named_in_two_cases_is_one_credential` (RED; GREEN).
Ruling: a step of any phase whose masked evidence names a credential feeds the Credentials line (IDS alerts excepted).
Cost if wrong: a command step quoting a masked field name (a log line saying "password=****") reads as a credential
in clear; it was masked because a value was there.

### Release 11.16 evidence (2026-12-10)

Read on a synthetic render with 11.15 code (build_chain plus an audit record running curl -u through /bin/sh on
another host): "password of CORP\jdoe on app-01, web-01, db_password on app-01, web-01"; each credential took every
host of its step.
- `test_a_pattern_keeps_the_hosts_of_each_payload` (RED: unpack error; GREEN).
- `test_a_credential_is_named_with_the_hosts_of_its_own_evidence` (RED; GREEN). The render now reads "password of
  CORP\jdoe on app-01, db_password on web-01".

### Release 11.17 evidence (2026-12-10)

Read on field digest v13: step 2's 11 payloads were all audit process records of curl run through /bin/sh (the
command injection rule matched the shell path), and the summary read "How it started: Command injection on ...".
- `test_commands_only_seen_as_processes_are_not_called_injection` (RED; GREEN; the fixture first lacked the audit
  record's ID, which the family parser needs to read it as a process).
Ruling: the title is set in the incident report only; the anomalies analyzer's finding keeps the rule's title. Cost if
wrong: the anomalies report still says "Command injection" for these processes.

### Release 11.18 evidence (2026-12-10)

Read on field digest v15: the indicators listed accounts has, and, files, pass, sent, profile and one made of
backslashes, and hosts n, nt, x, 10, windows; step 7's link read "both hold has and 9 other shared indicators".
- `test_prose_about_a_user_names_no_account` (RED: has, profile, and; GREEN).
- `test_an_escaped_path_names_no_host` (RED: nt, windows, 10 and a backslash run; GREEN).
- The first fix (upper-case USER only) failed the full suite: two transform-job tests wait for sshd's "Failed
  password for invalid user admin". The sshd case was added to the prose test (RED: admin missing, invalid present;
  GREEN).
Ruling: in free text, "user X" is an account only after invalid/illegal/for (sshd, PAM) or as upper-case USER (FTP).
Cost if wrong: another product's lower-case "user X" phrase loses that account unless a field (user=, login=) names
it.
Ruling: a share path must start a value (not follow a word character, a colon or a backslash). Cost if wrong: a
share path glued to a preceding word gives no host.

### Release 11.19 evidence (2026-12-10)

Read on the full synthetic render with 11.18 code: the SLEEP pattern's fold repeated "1x, first 2026-10-21 17:06:00
UTC" on all 25 lines, and Scope listed the command rule's criterion twice (Command injection, Shell command).
- `test_a_fold_does_not_repeat_what_its_payloads_share` (RED; GREEN).
- `test_one_rule_is_one_criterion_under_both_titles` (RED: two lines; GREEN).
Ruling: the per-payload count and time are dropped only when every payload of the pattern shares them. Cost if wrong:
none known; the pattern line states the shared first time and the total.

### Release 11.20 evidence (2026-12-10)

Owner feedback on shapes issue 1: the activity centres on when new logs appeared and on a very active new source,
while the summary said only "16 sources started or spiked; they are not attack patterns". Digest 17 showed the steps
came from those new sources (step 1 from one, steps 2 and 3-8 from a later burst) and one new source had events in
161 hours.
- `test_changes_are_told_as_bursts_holding_the_steps` (RED: the old count line; GREEN), with the Scope criterion
  (RED: KeyError; GREEN).
- `test_late_source_is_new_and_high` asserts the finding's active hours.
Ruling: a burst gap of 12 hours and a busy source as events in at least half its remaining hours (and 24). Cost if
wrong: changes a little more than 12 hours apart are told as two bursts; both stay listed.

### Release 11.21 evidence (2026-12-10)

Owner feedback on shapes issue 1: "the initial entry makes no sense" for a Path traversal step seen over weeks (thousands
of events) told as the probable entry point. The code still allowed it: the first entry-phase step that later steps
link back to won, and a step spanning the period links to everything on its host.
- `test_a_detection_spread_over_the_period_is_not_how_it_started` (RED: "Path traversal ... is the probable entry
  point"; GREEN: Command injection, with the Scope criterion).
Ruling: a step whose first-to-last span covers at least half the period is not an entry candidate (unless every step
is). Cost if wrong: a real attack that ran over most of the period is not named as how it started; it stays a step
and Scope names it.

### Release 11.22 evidence (2026-12-10)

Field digest 21 (shapes issue 153, on 11.21) read right for 11.20-11.21 but showed three gaps: host "n" among the
indicators of steps 3-8 (escaped newlines in request bodies), "password on <hosts>" with the account written beside
the password in the same record, and recommended actions that named no step or host.
- `test_an_escaped_path_names_no_host` (RED: host n; GREEN).
- `test_a_password_field_is_named_by_the_account_beside_it` (RED: bare password, passwd; GREEN).
- `test_each_action_names_its_steps_and_hosts` (RED: bare phase labels; GREEN).
Ruling: a share host needs one backslash after \\host or two after \\\\host. Cost if wrong: a share written with
mixed escaping is not a host indicator. Ruling: an account field joined to a masked secret by , & or ; names it.
Cost if wrong: a record pairing one account's name with another's secret names the wrong owner.

### Release 11.23 evidence (2026-12-11)

Owner screenshots (shapes issue 1) showed four kinds of change around the moment of interest: many sources with
their first event at once, a new source then active nearly every hour, a known source returning after a long
silence, and a known source turning busy without a single spiking hour. The first two were handled (11.20); the
last two were not: timeline.new fires only on a first event and a spike needs 10 events, 3 times the median and
z 5 in one hour.
- `test_a_known_source_back_after_a_silence`, `test_a_regular_schedule_is_not_a_return` (RED: no
  back_after_silence; GREEN).
- `test_a_known_source_turned_busy`, `test_always_busy_or_a_short_burst_is_no_busy_window` (RED: no busy_window;
  GREEN).
- `test_changes_of_several_kinds_are_counted_by_kind` (RED: "appeared or spiked"; GREEN).
- `test_changes_are_told_as_bursts_holding_the_steps` adds "events every hour since it appeared" (RED; GREEN).
Ruling: a return is the source's longest silence, at least the new-source lead and 3 times its median gap. Cost if
wrong: a source with irregular but legitimate pauses (maintenance) reads as a return; it is context, not a step.
Ruling: a busy window is the hours covered by 24-hour windows with at least 12 active hours, trimmed to active
hours, with the rest of the period at most a third as active. Cost if wrong: a slow ramp below half the hours is
not told.

### Release 11.24 evidence (2026-12-11)

Field digest 23 (shapes issue 153, on 11.23) showed the new change kinds ("1 came back after a silence") and a
secret joined to the account in a username field, unmasked (redacted from the comment). The owner asked for events
in the context of their source: a credential in clear is not the same depending on where it was disclosed; the
digest's line merged an account's password seen on command lines and in request bodies into one host list.
- `test_a_secret_joined_to_the_account_in_a_user_field_is_masked` (RED: secret kept; GREEN).
- `test_credentials_are_told_by_where_they_were_disclosed` (RED: one merged list; GREEN).
Ruling: the disclosure is read from the record's shape (process, request URL, request body, log), not the source's
name or family, which are pseudonyms or untrusted. Cost if wrong: a log that records a request in free text reads as
a log record. Ruling: a user field value "a:b" masks b. Cost if wrong: a user field holding a URL or a
domain:account pair loses its tail in the evidence.

### Release 11.25 evidence (2026-12-11)

Shapes report 161: a JSON source of per-request records (method, path, status, params as key/value pairs, client
address, user, agent) read 594 of 1,000 events as app audit records and none as access.
- `test_an_application_request_record_reads_as_access` (RED: family app; then query missing; GREEN).
Ruling: "path" is a URI alias of the access parser. Cost if wrong: a JSON record with a file path, a status code and
an HTTP method word reads as access; the method or a 3-digit status is still required. Ruling: params are read only
when the record contains "params" (cost at scale).

### Release 11.26 evidence (2026-12-11)

Shapes report 162: a findings export in the OCSF schema (class_uid, severity_id, finding_info, compliance,
resources) read 0% by every family, though the Splunk-side signature selected it as app.
- `test_security_findings_in_the_ocsf_schema` (RED: not recognised, no component or message; GREEN).
Ruling: only a record with class_uid and severity_id takes the OCSF severity as its level; elsewhere severity words
stay no log level. Cost if wrong: an OCSF class whose severity means something else reads with a log level.

### Release 12 evidence (2026-12-11)

Stage 11.3 (J1-J5). `tests/test_one_report.py` holds the Accept case (an event spike driven by one new address among
steady traffic, 12 failed logons in 5 minutes then a success, a SQL injection step); each test was seen failing before
its part was built. Older tests changed where the report changed: "Context" became "Anomalous activity", the incident
analyzer lists four outputs, and the auth and anomalies analyzers are not offered.
Ruling: a volume spike stays an attack step (exfiltration) and also gets an Anomalous activity block and a "why
anomalous" cell. Cost if wrong: it is told twice, as a step and as a window.
Ruling: an unlisted analyzer (J1) is still in the analyzer list, with listed false and no button, when an earlier run
left its files, so they stay linked (auto-update must not break stored investigations). Cost if wrong: an old file
shown beside the new report.
Ruling: logon events carry no index, so the logon steps' source reads "logons · <sourcetypes>". Cost if wrong: none
beyond the label.
Ruling: steps "inside" a window are those whose start falls in it, whatever their source. Cost if wrong: a long window
(a new source's first day) lists unrelated steps; they are still in time order in the timeline.
Ruling: a host value can be a driver by the definition (J4). Cost if wrong: the window's own host is named among its
drivers.
- Whole-branch review (fresh reviewer): no critical. Fixed with tests seen failing first: a window's display values
  read the source's whole map once per window, now only its own values (`test_window_values_are_named_from_the_windows_own_rows`);
  every authentication event was held in memory, now only the logons, the workbook streams the rest
  (`test_only_logons_stay_in_memory_and_every_auth_event_reaches_the_workbook`); the digest kept logon accounts
  shorter than 3 letters and named logon sources as they read (`test_short_accounts_and_named_sources_of_logons_are_placeholders`);
  failures with no named source were pooled into one guessing source, now counted per account
  (`test_failures_without_a_source_are_not_pooled_into_one`); a guessing step spanned all of a source's failures, now
  its burst, the rest told in its detail (`test_a_guessing_step_spans_its_burst_and_tells_the_rest`).
  Deferred minors: a window with no time or no matching pull reads "the pulls kept no events in it" rather than why it
  was not read; steps with the same start sort "10" before "2" in the timeline.
  Ruling: a source's pulls go into one SQL statement (no chunking); SQLite allows 32,766 variables. Cost if wrong: a
  source with more pulls than that has no Anomalous activity contents.

### Release 13 evidence (2026-12-11)

Stage 11.4 (K1-K5). `tests/test_single_report.py` holds the Accept case (mapped values and a network run whose store
holds an SQL injection extraction payload and probing payloads; a network-only investigation; a run with credentials
in its request URLs), each test seen failing before its part was built: `NetworkInReportTest` (K3, K5),
`GraphSectionTest` (K2), `JobsEndWithReportTest` (K1: Search and map, graph options, network run, analysis steps,
removing every value, stream re-analysis), `PageTest` (K1, K4: no report or rebuild button, toolbar link, Share
structure in Diagnostics, incident automatic, no run report link), `DigestTest` (U1: run titles and sites are
placeholders). Older tests changed where the page changed: the incident analyzer is listed false and automatic,
re-analysis and resumed network jobs end with the report step, and removing a value queues a report-only job.
Ruling: a network run's steps are per category and stage; probing and enumeration patterns are counted with one
example (the pattern's first payload), extraction and exploitation listed in full; every payload is in the attack map,
linked relatively from the report. Cost if wrong: a probing payload that mattered is only in the map.
Ruling: a network step's sites count as its hosts, so steps on the same site are linked. Cost if wrong: unrelated
steps on a busy site linked.
Ruling: a network-only investigation's period is the span of its findings. Cost if wrong: none beyond the heading.
Ruling: removing values without a Splunk instance, or removing all values while network runs remain, queues a
report-only job. Cost if wrong: a second removal is refused while that job runs.
Ruling: the credentials step shows field names only ("password=****"), never masked fragments. Cost if wrong: the
reader opens the attack map to see which value.
Ruling: a network job resumed from an older layout (its last step "Attack map"), and an old stream-only job without a
Payload analysis step, end without the report step. Cost if wrong: the report is written by the next job instead.
Ruling: "Redraw graph and report" replaces the "Rebuild graph" job title. Cost if wrong: none.
- Full suite before review: 899 passed, 1 failed, 1 error: removing the last mapped value queued a report job for an
  investigation with nothing left (it blocked the next removal and, unmocked, started a real job). Fixed with tests
  seen failing first (`ReviewFixTest` in `tests/test_single_report.py`): a report job is queued only while values are
  mapped or a network run remains, otherwise the report files are removed
  (`test_removing_the_last_value_alone_queues_nothing`).
- Whole-branch review (fresh reviewer): no critical. Fixed with tests seen failing first: deleting a network run left
  the report telling it, now the report is written again or removed
  (`test_deleting_a_network_run_rewrites_the_report`, `test_deleting_the_last_run_with_nothing_mapped_removes_the_report`);
  one unreadable attack store failed the whole report, now its run is left out and the job log says so
  (`test_an_unreadable_store_skips_its_run`); report files were written through one fixed temporary name, so a network
  job's report step and an entities job could clobber each other, now each process has its own
  (`test_writers_do_not_share_a_temporary_file`).
  Ruling: a step's source addresses and sites are listed in full, not capped (owner: no numeric caps, every item
  reachable). Cost if wrong: a distributed scan makes a long Indicators table and timeline cell.
  Deferred minors: a run with only a legacy findings.json has no credentials step; the report period ignores network
  steps outside the mapped values' period.
- Final full suite: 905 passed, 1 failed: the families cost budget (a timing test, 69 against 60 under the suite's
  load; this release does not touch the families); it passed alone right after, and in the first full run.

### Release 13.1 evidence (2026-12-11)

- Tests seen failing first (`tests/test_creds_table.py`: missing module, no section, the hmac step kept, no
  `refresh_report`), then green with `tests/test_incident_report.py`, `tests/test_single_report.py`,
  `tests/test_sources_digest.py`: 134 passed.
- `test_credentials_and_keys_masked` changed on purpose by L2: a value in clear is now in "Credentials found" and
  nowhere else; private key material is still nowhere in the report.
- Tests that open an investigation page with mapped values now mock the job start: opening it queues the report (L6).
  Ruling: a private key's row shows its header and length, not the block; the block is in the workbook rows the row
  names. Cost if wrong: the reader opens the workbook to see the key.
  Ruling: a user field whose whole value is a hash ("username":"hmac-sha256:...") is a hashed account name, not a
  credential; it is not listed. Cost if wrong: a hashed user value is missing from the section.
  Ruling: the report format is a number of its own (REPORT_VERSION), not the app version (owner, on the CPU cost).
- Fresh whole-branch review: no critical. Re-graded important by effect and fixed RED to GREEN: a real password
  read as a placeholder ("$Summer2024") or a digest ("md5-Secret123") would drop its step and hide a leak (only
  upper-case $NAME is a reference; a digest needs a hex or base64 body); finished jobs no longer checked for life on
  every page open; a step's value list deduplicated with a set.
- Full suite on the reviewed branch: 926 passed, 2081 subtests, 0 failed.

### Release 13.2 evidence (2026-12-11)

- Root cause of the owner's ten buttons (shapes issue #1 screenshot): the page listed every file an analyzer had
  written (the automatic incident's four, the anomalies and auth analyzers' files left by earlier releases) plus the
  graph page and its entity list. The Release 13 tests used fresh investigations, so they missed it.
- Tests seen failing first (`tests/test_one_output.py`: no workbook link, the run's own report and the analyzers'
  files listed, `src="graph.html"`, no Entities or Network findings sheet, no reader), then green with the affected
  tests: 98 passed.
- Changed on purpose by O1/O3: `GraphSectionTest` (the graph is the frame's content), `test_xlsx` `test_links` (the
  entity list and auth lists are not linked), `test_end_to_end` (the graph page is checked on disk).
  Ruling: the entity list goes in the workbook (Entities sheet), not in the report; the report keeps Indicators.
  A list of every entity is a table to filter, and the report stays readable. Cost if wrong: the reader opens the
  workbook for an entity the report does not name.
  Ruling: the Entities sheet is copied from the graph's own workbook (graph_entities.xlsx, or an older
  investigation's CSV), streamed, long values whole; the graph step is not changed. Cost if wrong: an investigation
  whose graph has not been rebuilt since the list was written shows that list.
- Full suite on 6d259c1: 938 passed, 2081 subtests, 0 failed.
- Fresh whole-branch review: no critical. Important, fixed RED to GREEN (`test_memory_flat_over_rows`: 16 MB peak
  over 200,000 rows before): the workbook reader kept every row read attached to the parsed tree; each row is now
  removed once read. Minor fixed with it (`test_damaged_entity_list_leaves_the_sheet_empty`): a damaged entity list
  (an XML parse error) left the report job failing; the Entities sheet is left empty and the reason printed.
  Deferred minors: the reader holds the Long values pieces of the workbook it reads (bounded by the over-long
  cells); the graph page is held while the report is written (a few copies of a page that is already bounded).
- Full suite on the reviewed branch: 940 passed, 2081 subtests, 0 failed.
- Full suite before review: 924 passed.
- Whole-branch review (fresh reviewer): no critical. Re-graded important by effect: a real password read as a
  reference ("$Summer2024", ":admin2024") or a digest ("md5-Secret123") would drop its step and hide a leak (L3); now
  only upper-case $NAME is a reference and a digest needs a hex or base64 body
  (`test_real_passwords_are_not_taken_for_references_or_hashes`). Fixed with it: opening the page checked every
  finished entities job's process (`test_finished_jobs_are_not_checked_for_life`), and a step's credential rows were
  deduplicated by a list scan (now a set; no behaviour change, no test).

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
