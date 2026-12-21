# Closed-stage requirements (archived verbatim from docs/MATURATION.md)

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

