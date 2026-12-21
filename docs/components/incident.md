# Incident report analyzer (`voyager/analyzers/incident/`)

The incident report: one page with what happened, the summary, the timeline, the episodes and the credentials found,
plus the print/PDF page, the self-contained export, the workbook and the digest's text. `Incident.analyze` (in
`__init__`) collects, builds, renders and writes them. Sibling modules that predate the split (`creds`, `episodes`,
`network`, `story`, `timechart`, `workspace`, `pdf_report/`, ...) are not covered here.

## Module map

Dependencies run top to bottom (no cycles): a module imports only modules above it.

| Module | Owns |
| --- | --- |
| `fmt` | plain formatting: times (`when`, `gap`, `_range`, `_span`), counts and plurals, host lists, `_clip` |
| `phases` | the attack phases (`PHASES`, `PHASE`, `RULE_PHASE`, `ENTRY`, `SEV_ORDER`) and `phase_of` |
| `evidence` | event text and payloads: `mask`, `isolate`, `pattern(s)`, `excerpt`, channels (`_channel`, `_step_channel`) |
| `model` | the report model: `build` (steps, changes, phases, indicators, credentials found), `episodes_of` |
| `lines` | one-line references to episodes, entities and credentials (`_line`, `_ref`, `_refs`, `_by_verdict`) |
| `entry` | how it started: `entry_assessment`, `how_it_started` |
| `answers` | the report's answers: `summary`, `scope`, `actions`, credential groupings, indicators, `_unpulled` |
| `cards` | an episode's card (`_card`), drivers, logons, folded kinds |
| `report` | the report body: `report_blocks`, `markdown`, key figures, the credentials table |
| `pages` | the HTML pages: `render_html`, `print_report_page`, `export_page`, `body_of`, their CSS/JS |
| `exports` | the workbook and facts files (`write_workbook`, `write_facts`) |
| `collect` | reading the case: `prepare`, the progress log, auth preparation |
| `__init__` | `REPORT_VERSION`, `Incident`, `ANALYZER`, and re-exports of every name above (`__all__`) |

## Rules

- A name lives in exactly one module; siblings import it from its owner by full path. `__init__` re-exports them so
  `from voyager.analyzers import incident; incident.X` keeps working for other packages and the app.
- `REPORT_VERSION` stays in `__init__`; `pages._report_version()` reads it through the package at call time, so a
  test that patches `incident.REPORT_VERSION` still changes the page.
- Tests patch a name where it is looked up: in its owner module for calls made inside the package
  (`incident.report.summary`, `incident.report._key_figures`), on the package for callers that go through it
  (`Incident.analyze` calls `prepare`/`markdown` from `__init__`; `behaviour` calls `incident._unpulled`).
- Output is deterministic apart from the written time, the export's generation id and the digest's pseudonyms.
  Values are masked everywhere but "Credentials found" (I4); no numeric caps (I6).

## Common analyzer interface (4i)

Goal: the six new modules (Identity/SSO/MFA, DNS & flows, Secrets & privileged access, Linux execution, Cloud &
SaaS, cross-application tracing) plug into the pass that already reads every pulled event, and their results reach
the incident report like the network runs' findings do. Without a new scan, a second registry or another decode.

### Boundaries (Auditor, binding)

- One registry: the existing `Analyzer` (`voyager/analyzers/base.py`) gains optional members, and `discover()`
  (`voyager/analyzers/__init__.py`) keeps loading `ANALYZER` from built-in packages and the `analyzer_path` folder.
- Plain and encoded forms of an event select the same way at the base select, for every mode, and each event is
  decoded at most once per pull, whatever the number of analyzers.
- Existing plugins (anomalies, auth, incident, in-house ones) keep their hooks and tables unchanged.
- A typed consumer does not get the default copy of every selected raw event (`an_event`).
- The SV Temporal and SV Behaviour owners review the seams below with their code, separately from the deployment
  audit.

### Three modes

| Mode | Declares | Pull time | Report time |
| --- | --- | --- | --- |
| legacy | `sourcetypes`, `patterns` (nothing below) | `selects` + `ingest` as before: the selected raw event goes to `an_event` | `analyze()` as before |
| consumes (typed) | `consumes = {family: {event types} or None}`, `observe()`, `keeps` | no `ingest`, no `an_event` row; `observe(con, run, reading)` for each event whose reading it consumes (`wants`) | `findings()`, `facts()`, `coverage()` |
| joins-only | `joins` (scoped keys: `session`, `request`, `object`, `principal`), `keeps` | nothing: it receives no events | `findings()`, `facts()` over the other modules' `observations()` |

- `module` (property): typed or joins-only. `analyzers.modules()` lists the installed modules, broken ones left out,
  in name order. That is how the report reaches them, never by name.
- `discover()._take` validates the declaration (`base.consumes_error`, its containers checked before any is
  iterated): `consumes` not a dict, an unknown family, both `consumes` and `joins`, event types not given as a
  collection of names (`{"windows": 4624}` included), a typed analyzer without a callable `observe()`
  (`observe = None` included), `joins` or `keeps` not a collection of names (`keeps = None` included), or a
  non-callable report hook makes the plugin a `BrokenAnalyzer` with that reason, as a missing `ANALYZER` does now.
  The name is checked first, before it is hashed or sorted: nonempty text. A module may not take the name of one
  of the report's own coverage rows (`coverage.MODULE_LABELS`: `logons`, `kerberos`, `splunk_export`, ...); such a
  plugin is broken with "reserved", and a valid sibling is still discovered (#40).
  A declaration that cannot even be checked (the check raises) breaks that plugin only; discovery goes on (#40).
- The hooks `open`/`begin`/`commit`/`close`/`drop` keep their meaning. `open` creates the module tables (lazily: a
  store with no module installed never gets them).

### One reading per event, view first

`families.read_view(event, family=None)` is the one reader (#29 moved whole-record decoding into the family
dispatch; this extends its result once). It returns `(family, fields, src, view, status)`:

1. The plain record is tried by every family (only `family` when given) with no family decoding anything itself
   (`families.base.plain_pass`: a context variable, so `decoded_records` yields nothing in that pass and notes the
   families that would have decoded), before any decoded view, so a record a family reads as it is never becomes a
   decoded reading, and a reading that came from a decoded form is never labelled plain (#41).
2. Then the shared bounded views of `alternate_records(raw)` in order (`shared_views`, an `lru_cache` of one
   record: decoded once however many callers ask). The first view a family recognises wins.
3. Last, only the families that wanted to decode in step 1 parse the record with their own decoding (an encoded
   payload inside an envelope, which the whole-record views do not open).
4. `view`: `plain`, `decoded:<n>` (the n-th alternate view) or `decoded:family` (step 3). `status`: `read`, `empty`
   (no `_raw`), `oversized` (an encoded record over `encoded.MAX_TEXT`, so not decoded) or `not_read`.

Direct `family.parse` calls (profiling, `Sampler`, envelope handling) decode as before: the switch is set only
inside `read_view`. The forwarded Windows XML, the forwarded DNS header and App key=value, Base64 and URL, now read
`decoded:1` with one decode each.

`families.read` keeps its external `(family, fields)` tuple as a wrapper over it. `base.reading(event)` turns a read
view into the dict a typed analyzer gets: `t`, `idx`, `st`, `host`, `raw`, `eid`, `ref`, `family`, `event_type`,
`fields`, `src`, `view` (`idx` and `st` say where the event was logged, for a finding's source). `event_type` is the family's `event_type(fields)` as text, `UNKNOWN_TYPE` (`""`) when it names none.
A consumer with `None` for a family takes the unknown type too; one listing types does not.
`base.reading_status(event)` gives `(reading or None, status)`, so the sink can tell an event no family reads
(`not_read`, an ordinary non-match) from one that could not be read.

Selection parity per mode:
- typed: `selects` is `wants(reading(event))`, so plain, Base64 and URL forms of one record select alike;
- legacy: sourcetype first, then `patterns` over `_raw`, then over the shared `decoded_records(raw)` views (same
  cache, no extra decode). No built-in analyzer declares `patterns`, so no current output changes;
- joins-only: never selects.

The sink (`voyager/mapper_store.py`, `_Sink`): `_dispatch()` splits the open analyzers into `legacy` (get `ingest`
for every event, as today) and `typed`. Wanted first (#49): no family is known before `read_view`, so a typed module
may declare `prefilter`, a case-insensitive regular expression every record it could keep matches, as written or in
one of the shared decoder's views (`may_keep`; the decoder is cached, so the reading after it decodes nothing again;
a JSON `\u` escape or a record too large to decode passes). An event no typed module may keep (and no legacy module
ingests) gets no trusted view and no reading. Otherwise `_observe(e, cand)` builds the event's one reading (a family
error makes it unread for all, reported once) and hands it to each candidate that `wants` it. `seen` counts only the
events a module consumes. An event a family raised on (`error`) or too large to decode (`oversized`) is counted for
each candidate as its own `an_cov` row, never as a clean scan (#37); so is one no family reads (`not_read`) that
matches the module's `unread_hint` (its own records' format), so a format the module cannot read is not measured,
never a verified zero, and so is a record the module's `observe` returns an `UNREAD` key for (`lacking`: its own
record without a field it needs). A module overrides `wants` to make only its own records eligible; its prefilter must
match every record it wants (whatever the layout), so every wanted record is kept and read. A declaration attribute that raises when read
rejects the module once at discovery, and it is never read again (#56).
Both regular expressions are compiled at discovery: one that does not compile rejects the module there, logged, and
its coverage row reads failed, "unavailable" (#56). Each module's hooks in the sink (`may_keep`, `unread_is_mine`,
`wants`, `observe`) run isolated: one that raises takes out that module for the pull (failed coverage) and the others
and the pull go on. Measured on the identity/DNS/secrets prep fixtures (41 records, 200 passes, through the pipeline gate):
1.0 decode per encoded event and 0 per plain one, with two typed analyzers open; `read` costs about 41 us per plain
event and 92 (Base64) to 101 (URL) us per encoded one (main 7d74410: 41, 86 and 88 us; the plain-first order tries
every family on the plain text before decoding; accepted by the manager).

Limitation: `encoded.views` stops silently at its depth/count limits in non-strict mode, so a decode limit shows
only as `oversized` or `not_read`, not as its own reason.

### Kept tables (persist less)

| Table | Rows | Key / notes |
| --- | --- | --- |
| `an_obs(analyzer, kind, run, t, eid, ref, view, principal, session, request, object, cites, body)` | one per observation a module keeps with `keep()`; `kind` must be in its `keeps` (`ValueError` otherwise), so only kinds a module's findings, facts or joins read are stored | indexes by `(analyzer, run)`, `(kind, principal, t)`, `session`, `request`, cited `eid` |
| `an_evidence(eid PRIMARY KEY, ref, t, st, host, raw)` | the raw text of an event only when an observation cites it (`keep(..., cite=True)`) | `INSERT OR IGNORE`: two modules or two runs citing one event keep it once |
| `an_cov(analyzer, run, family, event_type, view, n)` | per analyzer and run: events seen (`view = 'seen'`), observed per family/type/view, could not be read (`error`, `oversized`), or `failed` | written in the window's transaction (`RawSink.on_commit`) |
| `an_win(analyzer, run, n)` `WITHOUT ROWID` | one per committed window a typed analyzer was in the pull for, empty windows included | written in the window's transaction; a `window_parsers` window with no row was read without the module |
| `an_key(id = 1, k)` | one row: the investigation's random key for `Analyzer.scoped(con, kind, value)`, an HMAC-SHA256 reference (16 hex) a module keeps instead of a session or token identifier | made on first use, never leaves `mapper.db`; not a run table, so pull deletion leaves it (it holds no event value). Read in the caller's transaction on every call, never cached (#50): a key made in a window that rolls back goes with it, and every kept reference is under the committed key |

Evidence identity: `eid = sha1(sourcetype, host, t, raw)[:12]`. Identical lines from two hosts or two sources are two
evidence rows, each with its own host. `ref = sha1(t|raw)[:12]` is the anomaly hits' hash, kept as a column so
observations join with them. Occurrence and run ownership follow `base.events`: `observations()` reads an
observation several pulls kept once and one a pull kept twice as often as the most any pull kept it. One
observation is its kind, event, body and scoped keys (`principal`, `session`, `request`, `object`) together, at
both levels (#46): two keys of one event are two observations, each with its own citation. It is cited when any
pull cited it, and its `run` is the first pull that kept it so (a citing pull first), so citation and run come
from the same row. Only a store without the module tables reads as none; any other database error in
`observations()` or `evidence()` goes up and makes the module's coverage failed (#37).

Dropping a pull (#36): `mapper_store.drop` owns the module tables itself, whether the module is installed, broken
or gone. `an_obs`, `an_cov` and `an_win` are in its run tables (`base.MODULE_TABLES`) and go in its committed
batches like every other run table; the eids the removed observations cited are collected in `an_drop_cand` in the
same batches, and `_drop_evidence` then removes, in batches, only the `an_evidence` rows no remaining cited
observation (any pull, any module) points to. A stopped drop finishes next time. A module's own `drop` (used for
its rows of one run when it fails in a pull) does the same for that module only. Only a missing table counts as
"nothing kept": any other database error goes up.

Bodies and keys carry the module's vocabulary and investigation-scoped references, never credential or bearer
values. Credentials stay masked outside "Credentials found" (I4).

### Failure, replay and rebuild

- A module whose `observe` raises is reported once and leaves the pull: `_fail` removes it from the analyzers, the
  dispatch (`legacy`/`typed`) and this window's coverage counts, then calls its `close` and `drop` for the run
  (shared evidence still cited elsewhere stays), then `failed()` writes an `an_cov` row with `view = 'failed'`. Its
  coverage then reads "failed", which the report's limitation reasons render as "Not fully checked": never a clean
  negative.
- Rollback (#38): the failed analyzer stays in the sink's `dead` list, and every later commit of the pull writes its
  `drop` and `failed()` again in that window's transaction (both idempotent). A window aborted and retried on the
  same sink (`splunk_export` does this after a short download) therefore ends with the failure recorded and none of
  its rows of that pull, never half. Legacy analyzers that fail get the same re-drop. If the pull stops after the
  abort, nothing of the aborted window was committed and the committed windows stay consistent with `an_win`.
- Resume (#38): a sink opened on a pull reads that pull's `failed` markers first (`_Sink._failed_before`). A module
  that failed in it stays out of the resumed pull (in `dead`: its drop and marker are written again), so a later
  window never adds rows the failure says are not there. A new pull has no marker, and the module works in it.
- At report time `collect._modules` turns a module whose results fail or do not have the shapes into failed
  coverage the same way (below).
- Replay and resume: `an_obs`, `an_cov` and `an_win` are written in the window's transaction, so a rolled-back
  window leaves none of them, and a resumed pull continues after the last committed window.
- Report-only regeneration (`Incident.analyze` / `prepare`, a report version bump) reads the kept tables and
  rescans nothing. An explicit Rebuild investigation pulls again, and those fresh pulls call `observe`.
- "Not measured" (#37) is decided per committed window from compact metadata, never a rescan: a `window_parsers`
  window with no `an_win` row for the module (read while it was not installed or not working), plus a run in
  `run_parsers` with no window rows at all (older stores; each table is read on its own and the represented runs
  are subtracted in memory, so a store from before `window_parsers` counts its pulls too), counts as skipped. An empty pull made after the module
  was installed has its `an_win` row: measured empty, not "before install". Windows of a pull the module failed in
  count as failed, not skipped.

### Reaching the report

`collect._modules(ed, res)`, called in `prepare` after `res["coverage"]` is built and before the findings sort.
Each module's findings, facts and coverage are read and checked whole (`_module_result`) before any part is merged;
a module that raises or returns a wrong shape becomes failed coverage with a reason naming only the error type
(the plugin's text goes to stderr), beside the modules that worked (#39):
- module finding (what `findings(entities_dir)` returns): `rule`, `title`, `severity` (`high`, `medium`, `low`) and
  `t0` required (an epoch from 1970 to 9999, or an explicit None when it has no time; infinite, NaN or out of
  range is a wrong shape) (#39); `t1`, `idx` and `st` (where its evidence was logged), `accounts`, `hosts`,
  `addresses` (lists of names), `count`, `criterion`, `detail`, `time_kind` optional, and `proof` optional: groups
  of {`what`, `source`, `count`, `t0`, `t1`, `records`: [{`eid`, `ref`}]}, the pull's own references in hex (never raw
  text or a host; any other shape is a wrong shape) (#62); anything else is not carried.
  An absent `t1` stays absent, so an unbounded finding never reads as bounded; a `time_kind` that is not one of
  temporal's words (or not text) is dropped and the derived kind applies, and the finding is kept (SV Temporal's
  rulings D3c, D2);
- `collect.module_step` turns it into the incident step the episode model, attribution, report and exports read
  (the Kerberos steps' shape): `cat` = module name, `sev`, `source` = `idx · st` (or `st`, or "<title> analysis"),
  `related` = the proof groups, each with the `hits` (indices into `res["hits"]`) its records' `ref` reaches, and
  the step's `hits` their union (an anomaly hit carries its `ref` for this), `detections` empty, `time_kind`,
  `module`, and a unique `id` `m<n>`. The card shows the detail and "proof: ..." with the Events sheet rows reached;
- `coverage(entities_dir, found)` goes to `res["coverage"][name]` (`coverage.make`: eligible = seen, scanned = seen
  less unread, skipped = not-measured windows, failed = failed pulls); joins-only modules return None and add no
  row. The record is checked whole (`_module_cov`: a known status, non-negative whole counts, text reason) and
  rebuilt with `coverage.make` before it is merged (#39);
- `facts(entities_dir)` (`(entities, relationships)` in the auth `FactCollector` shape, checked with
  `facts.validate`) go to `res["module_facts"]`, which `exports.write_facts` adds to `incident_facts.json`. The key exists only when a
  module is installed, so today's outputs are unchanged.

### Seams for SV Temporal and SV Behaviour (their owners review these)

- Temporal: a module finding carries `time_kind` (`point`, `recurring`, `valid_interval`, `unknown`).
  `observations_from_step` (`temporal/observations.py`, `_time_kind`) honours it where the finding's own times support
  it and otherwise derives point if `t0` else unknown: `unknown` always (it then orders nothing), `point` with `t0`,
  `valid_interval` with `t1 > t0` (an explicit bound), `recurring` never (a module step has no per-occurrence times).
  The temporal owner's ruling is in `docs/components/temporal.md`.
- Behaviour: `_coverage_summary` (`behaviour/coverage.py:4`, reading `res["coverage"]` at `:7`) sees module coverage
  rows, so a failed or not-measured module lowers the coverage word. Hypotheses that need observations read them
  through `Analyzer.observations(entities_dir, kind, analyzer)` of the module, never the store directly.

### Module preps onto the interface

| Module | Mode, consumes (family: event types) | Kept kinds, keys | Relationships / findings |
| --- | --- | --- | --- |
| Identity, SSO, MFA (docs/modules/identity.md), wired (`voyager/analyzers/identity`) | typed; app: the provider's MFA factor activity and session start, end and use with an explicit `outcome.result` (`consumes = {"app": None}`, `prefilter`); Windows authentication is left to the logons and Kerberos analysis | `authentication` (MFA steps, session start/end), `session_use`; principal, scoped session; proof by the pull's record, no copy | findings per source, account and episode: MFA accepted after denied attempts, MFA denied, a session used after its observed open from new addresses; MFA bypass only on explicit evidence (none read today); no facts yet |
| Secrets & privileged access (docs/modules/secrets.md), wired (`voyager/analyzers/secrets`) | typed; app: a secrets store's audit request/response (also wrapped whole in `event.original`) and role grants; windows: 4672, 4728, 4732, 4756, 4624 elevated (`consumes = {"app", "windows"}`, `prefilter`); sudo and su are Module 4's | `store_op` (request/response paired by store and request id), `privilege`; principal, masked object, session (accessor or host-scoped logon id), request; proof by the pull's record, no copy | findings per source, actor and episode: secrets read, changed or denied (by mount, with the sign-in strictly before by the same session), role and group grants, special-privilege and elevated logons; no facts yet |
| DNS & flows (docs/modules/dns.md), wired (`voyager/analyzers/dns`) | typed; network: resolver records with their own DNS keys, flows with a policy, lifecycle or traffic key (`consumes = {"network": None}`, `prefilter`) | `dns_answer` (client, name, answer time, addresses with TTL and chain), `flow` (addresses, outcome, bytes each way); principal = client; proof by the pull's record, no copy | findings per DNS source and client: a name resolved, then reached, attempted, allowed with no reply or denied within the answer's TTL, with bytes each way; flows to answered addresses no single name can be tied to, with their alternatives; no facts yet |
| Linux execution (docs/modules/linux.md), wired (`voyager/analyzers/linux`) | typed; unix: multi-record Linux auditd events (reassembled via `unix_audit.AuditAssembler`), coalesced audit JSON, sudo, su/PAM, cron, sshd (`consumes = {"unix": None}`, `prefilter`) | `audit_group` (actor login/effective IDs, process/cwd, masked command, session, action, outcome, paths, connect destination), `exec_cmd`, `priv_change`, `session_auth`; principal, scoped audit session; proof by the pull's record, no copy | findings per host and event: observed process execution, explicit privilege changes (sudo request, su/PAM, setuid), persistence path touches (PATH CREATE/DELETE on cron, systemd, authorized_keys, shell profiles), and socket connect attempts (never called traffic); session origin linked only on explicit audit session ID or same-record sshd, never PID/time; no facts yet |
| Cloud & SaaS (docs/modules/cloud.md) | typed; app: envelope-JSON audit actions | `authentication`, `secret_operation`, `admin_change`; principal per tenant | as identity/secrets |
| Cross-application tracing (docs/modules/tracing.md) | joins-only; `joins = ("session", "request")` | none of its own | links across the modules' observations |

### Storage hook (for the storage owner)

The module tables are created lazily by a module's `open`. Storage changes:
- `voyager/storage_compact/parity.py` `_invariant_counts` counts `an_obs`, `an_evidence`, `an_cov` and `an_win`, so
  the proof snapshot shows compaction leaves them untouched. Compaction prunes only `kind_ex`, `sample_ev` and
  `auth_block`, so the module tables are never prune candidates, and `_kind_keeps`/`_auth_keep` are unchanged.
- Pull deletion (`mapper_store.drop`): `an_obs`, `an_cov` and `an_win` are run tables of its batched loop, and the
  evidence they cited is reclaimed in batches through `an_drop_cand` (created only in stores that have `an_obs`),
  independent of which modules are installed (#36).

### Tests (`tests/test_analyzer_interface.py`)

Legacy unchanged (same `an_event` rows) and its patterns see decoded views; typed keeps no `an_event` row and
joins-only gets no events; wrong declarations listed as broken; one decode per encoded event with two typed
analyzers; the identity/DNS/secrets prep fixtures through the sink give equal observations (semantic body and keys)
across plain, Base64 and URL; evidence across two hosts, two runs, two modules, then drops; a failing module drops
its rows, reads failed and spares shared evidence; older pulls not measured; `prepare` unchanged without modules,
fed with them. Auditor blockers: absent-module drop and reinstall (#36); a family error, an oversized record, a
window read before install in the same pull and an empty pull after install (#37); a failure, abort and retry on
one sink (#38); a module finding through the real `prepare`, the rendered report and `incident_facts.json`, and a
bad module beside a working one, and unusable times and coverage records beside a working one through the real
report (#39); non-iterable and non-callable declarations, and bad or reserved names, beside a valid plugin (#40);
two scoped keys of one event over pulls and drops (#46); an older store with `run_parsers` only and an
incompatible module table (#37); a resumed pull a module failed in, then a new pull (#38);
the forwarded Windows, DNS header and App key=value fixtures labelled decoded with one decode (#41). Module logic
(the modules themselves) is not part of 4i.

### Explicit-credential command link (`kerberos.py`; #105 #106 #107, agreed with the Auditor)

A 4648 with no command line of its own is linked to the launch of the process that wrote it (host + ProcessId).
The report always shows the command masked. Whatever below is not proven gives a qualification or a gap, never an
arbitrary launch.

**Process lifetime.**
- Records per host+PID, from the stored examples and the kept actions alike:
  - Launches: 4688 (NewProcessId), Sysmon 1 (ProcessId).
  - Ends: 4689 (ProcessId), Sysmon 5 (ProcessId).
  - The actions selection keeps ends since `selection_version` 2.
- A launch at `lt` opens a lifetime. It closes at the first end of that PID at or after `lt`, or at its next
  launch, with or without a command line (PID reuse).
- A 4648 at t is in the lifetime of the latest launch at or before t, unless an end at or after that launch and
  before t closed it. An end at exactly t does not close it: a process writes before it exits.
- With no running launch, the reason comes from the coverage since the last end:
  - ENDED when a closing end exists, else NO_MATCH;
  - NO_COVERAGE first when no pulled window holds t.

**Coverage for an unqualified link** (launch at `lt`, 4648 at t).
- A window bears on `[lt, t]` when it starts at or before t and ends after `lt`. A half-open window ending exactly
  at `lt` does not.
- Rules, in priority order across distinct windows:
  - REBUILD: a window bearing on the interval is old. Old means:
    - the store is legacy (no an_win, or an_win without ver);
    - or the window has no actions an_win row and its pull is not known to have failed;
    - or its an_win.ver differs from `selection_version` (the coverage() rule).
  - INCOMPLETE: a window bearing on the interval comes from a known failed pull (failed, error or oversized in
    an_cov). Such a pull often has no an_win row, and is still never old. Any failed read of the store's coverage
    (an an_cov query, an operational error) also gives INCOMPLETE, never an exception.
  - HOLE: the windows' union does not cover `[lt, t]`.
- Gaps before the launch, and unrelated windows, never qualify a link.
- Each check is a bisect over the windows sorted by start, using the prefix-max of the ends of old and of partial
  windows plus the merged spans: no rescan, no pairwise sweep.

**Identity.**
- Fingerprint: `scoped(con, "command", cmd)`, the investigation-keyed HMAC (an_key), 16 hex.
  - `cmd` is the command as the family read it, already wire-decoded, and trimmed only. Whitespace inside
    arguments is kept, and encodings inside arguments are not re-read.
  - The kept action stores `command_fp` next to its masked command. Examples read from the store use the same key,
    read-only. Events given directly use an in-memory key that is never written.
- Launch: (host, pid, lt, session, fingerprint, program).
  - One launch read twice is one launch: wire copies, an example plus a kept action, or two sources that agree.
  - Launches at the same `lt` that differ in any of these are ambiguous, including ones differing only in a masked
    argument.
- Proof (one report line):
  - for a launch: (host, pid, lt, session, fingerprint) and the way;
  - for a command on the event itself: (host, pid, caller session, fingerprint).
  - Its count is the number of 4648s linked to it. The record of the launch is the proof.
  - Shown: the masked command, way, host, source, time and record ref. Never the fingerprint.

**States and report wording** (the command column of the 4648 row).
- Linked, way:
  - `same event`;
  - `process launch` when the 4648's caller (subject) session equals the launch's effective session;
  - `process launch, logon session not confirmed` when either session is unknown.
  - If coverage fails, the way gets `; not confirmed: ` and then one of:
    - `incomplete launch history between the two events` (saved rows from before v97 say "the data between the launch and this event needs a rebuild of this investigation" and are shown with these words)
    - `the data between the launch and this event could not all be read`
    - `part of the time between the launch and this event has no process-launch coverage`
- Gap (`no command: …`, with host and time span except for REBUILD):
  - `ambiguous: N launches at the same time`
  - `launch in another logon session` (the caller session contradicts the launch's)
  - `launch of another program` (the 4648's program contradicts the launch's image)
  - `launch without a command line`
  - `the process with this ID had ended before this event and no later launch is in the pulled data`
  - `no matching launch in the pulled data`
  - `no process-launch coverage for this host and time in the collected data`
  - `incomplete process launch history` (saved rows from before v97: "command evidence needs a rebuild of this investigation", shown with these words)
  - `the collected data for this time could not all be read`

### Telling linked groups (v101, v113; SV Incident)

- Key entities in a chain come from `episodes.KeyEntities`, the one matcher. A searched password (credential seed)
  is a key entity: matched by its whole value (a detection's credential rows) or by its label (a change's value, as
  detect names it), and `keyed_by` shows its label ("password of jdoe (K1)"), never the value. A password change
  window holds that password's credential rows (`_window_credentials`, `model["cred_labels"]` from collect).
- Linked groups a key entity takes part in rank before those it doesn't; a keyless group is context. The opening
  then names the key entity taking part, never "appears independent of" it.
- The opening (`narrative._chronology`) tells a change by what changed, naming its source only when the same change
  comes from two sources; the same step in sequence, or among overlapping windows, once with "(N times)".
- `report._group_lines` tells a recurring rhythm (changes of one source with the same what and the same detections
  inside) once, at its first occurrence, with "recurs N times, from <first> to <last> (E.., E..)"; every episode
  keeps its own table row and card.
- Scopes read the saved workspace snapshot, never analysing again: `scenario_keys` (v101) and `linked_wording`
  (v113: a linked group holding a change or the same step twice).
