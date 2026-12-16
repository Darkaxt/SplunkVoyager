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
- `discover()._take` validates the declaration (`base.consumes_error`): an unknown family, both `consumes` and
  `joins`, event types not given as a set of names, a typed analyzer without `observe()`, a join on an unknown key
  or a malformed `keeps` makes the plugin a `BrokenAnalyzer` with that reason, as a missing `ANALYZER` does now.
- The hooks `open`/`begin`/`commit`/`close`/`drop` keep their meaning. `open` creates the module tables (lazily: a
  store with no module installed never gets them).

### One reading per event, view first

`families.read_view(event, family=None)` is the one reader (#29 moved whole-record decoding into the family
dispatch; this extends its result once). It returns `(family, fields, src, view, status)`:

1. The plain record is tried by every family (only `family` when given) before any decoded view, so a record a family
   reads as it is never becomes a decoded reading.
2. Then the shared bounded views of `alternate_records(raw)` in order (`decoded_records`, an `lru_cache` of one
   record: decoded once however many callers ask). The first view a family recognises wins.
3. `view`: `plain` or `decoded:<n>` (the n-th alternate view). `status`: `read`, `empty` (no `_raw`), `oversized`
   (an encoded record over `encoded.MAX_TEXT`, so not decoded) or `not_read`.

`families.read` keeps its external `(family, fields)` tuple as a wrapper over it. `base.reading(event)` turns a read
view into the dict a typed analyzer gets: `t`, `st`, `host`, `raw`, `eid`, `ref`, `family`, `event_type`, `fields`,
`src`, `view`. `event_type` is the family's `event_type(fields)` as text, `UNKNOWN_TYPE` (`""`) when it names none.
A consumer with `None` for a family takes the unknown type too; one listing types does not.

Selection parity per mode:
- typed: `selects` is `wants(reading(event))`, so plain, Base64 and URL forms of one record select alike;
- legacy: sourcetype first, then `patterns` over `_raw`, then over the shared `decoded_records(raw)` views (same
  cache, no extra decode). No built-in analyzer declares `patterns`, so no current output changes;
- joins-only: never selects.

The sink (`voyager/mapper_store.py`, `_Sink`): `_dispatch()` splits the open analyzers into `legacy` (get `ingest`
for every event, as today) and `typed`. When at least one typed analyzer is open, `_observe(e)` builds the event's
one reading (a family error makes it unread for all, reported once) and hands it to each typed analyzer that
`wants` it. Measured on the identity/DNS/secrets prep fixtures (41 records, 200 passes, through the pipeline gate):
1.0 decode per encoded event and 0 per plain one, with two typed analyzers open; `read` costs about 50 us per plain
event and 130-145 us per encoded one (2d30ee3: 55 and 105 us; the plain-first order tries every family on the plain
text before decoding).

Limitation: `encoded.views` stops silently at its depth/count limits in non-strict mode, so a decode limit shows
only as `oversized` or `not_read`, not as its own reason.

### Kept tables (persist less)

| Table | Rows | Key / notes |
| --- | --- | --- |
| `an_obs(analyzer, kind, run, t, eid, ref, view, principal, session, request, object, cites, body)` | one per observation a module keeps with `keep()`; `kind` must be in its `keeps` (`ValueError` otherwise), so only kinds a module's findings, facts or joins read are stored | indexes by `(analyzer, run)`, `(kind, principal, t)`, `session`, `request`, cited `eid` |
| `an_evidence(eid PRIMARY KEY, ref, t, st, host, raw)` | the raw text of an event only when an observation cites it (`keep(..., cite=True)`) | `INSERT OR IGNORE`: two modules or two runs citing one event keep it once |
| `an_cov(analyzer, run, family, event_type, view, n)` | per analyzer and run: events seen (`view = 'seen'`), observed per family/type/view, or `failed` | written in the window's transaction (`RawSink.on_commit`) |

Evidence identity: `eid = sha1(sourcetype, host, t, raw)[:12]`. Identical lines from two hosts or two sources are two
evidence rows, each with its own host. `ref = sha1(t|raw)[:12]` is the anomaly hits' hash, kept as a column so
observations join with them. Occurrence and run ownership follow `base.events`: `observations()` reads an
observation several pulls kept once and one a pull kept twice as often as the most any pull kept it. `drop(prefix)`
removes the module's `an_obs`/`an_cov` rows of those runs, then only the `an_evidence` rows no remaining cited
observation (any run, any module) points to.

Bodies and keys carry the module's vocabulary and investigation-scoped references, never credential or bearer
values. Credentials stay masked outside "Credentials found" (I4).

### Failure, replay and rebuild

- A module whose `observe` raises is reported once and leaves the pull: `_fail` removes it from the analyzers, the
  dispatch (`legacy`/`typed`) and this window's coverage counts, then calls its `close` and `drop` for the run
  (shared evidence still cited elsewhere stays), then `failed()` writes an `an_cov` row with `view = 'failed'`. Its
  coverage then reads "failed", which the report's limitation reasons render as "Not fully checked": never a clean
  negative.
- At report time `collect._modules` turns a module whose `findings`/`facts`/`coverage` raise into failed coverage
  the same way.
- Replay and resume: `an_obs` and `an_cov` are written in the window's transaction, so a rolled-back window
  leaves none of them, and a resumed pull continues after the last committed window.
- Report-only regeneration (`Incident.analyze` / `prepare`, a report version bump) reads the kept tables and
  rescans nothing. An explicit Rebuild investigation pulls again, and those fresh pulls call `observe`.
- "Not measured": a run in `run_parsers` with no `an_cov` row for the module (pulled before the module existed)
  counts as skipped in its coverage. No store scan reads those pulls again.

### Reaching the report

`collect._modules(ed, res)`, called in `prepare` after `res["coverage"]` is built and before the findings sort:
- `findings(entities_dir)` are added to `res["findings"]` (the dict `network.findings` already gives: `rule`,
  `title`, `cat`, `t0`, `t1`, `hosts`, `accounts`, `addresses`, `raw_events`, `refs`, `severity`, `time_kind`), so
  the episode model, attribution and report take them with no report-side change;
- `coverage(entities_dir, found)` goes to `res["coverage"][name]` (`coverage.make`: eligible/scanned = seen,
  skipped = not-measured runs, failed = failed runs); joins-only modules return None and add no row;
- `facts(entities_dir)` (`(entities, relationships)` in the auth `FactCollector` shape) go to
  `res["module_facts"]`, which `exports.write_facts` adds to `incident_facts.json`. The key exists only when a
  module is installed, so today's outputs are unchanged.

### Seams for SV Temporal and SV Behaviour (their owners review these)

- Temporal: a module finding carries `time_kind` (`point`, `recurring`, `valid_interval`, `unknown`). Today
  temporal derives the time kind of its observations itself in `observations_from_step` (`temporal.py:342`, set at
  `:397` and `:481` from `t0` alone; `recurring` at `:2972`, `valid_interval` read at `:1104`). Whether a module
  finding's own `time_kind` overrides that derivation is the temporal owner's call; until then a module finding is a
  `point` when it has `t0`.
- Behaviour: `_coverage_summary` (`behaviour.py:863`, reading `res["coverage"]` at `:866`) sees module coverage
  rows, so a failed or not-measured module lowers the coverage word. Hypotheses that need observations read them
  through `Analyzer.observations(entities_dir, kind, analyzer)` of the module, never the store directly.

### Module preps onto the interface

| Module | Mode, consumes (family: event types) | Kept kinds, keys | Relationships / findings |
| --- | --- | --- | --- |
| Identity, SSO, MFA (docs/modules/identity.md) | typed; windows: logon, ticket, validation, explicit-credential, 4627; app: authentication actions; directory | `authentication`, `session_assignment`; principal per realm, scoped session | actor -> target account, account -> application; fresh vs reused authentication, MFA deny/bypass only on explicit evidence, delegation followed by an assignment |
| Secrets & privileged access (docs/modules/secrets.md) | typed; app: audit request/response; unix: sudo, su; windows: 4624 elevated, 4648, 4672, 4728, 4732 | `secret_operation` (request/response paired in the pull by store and request key), `privilege`; masked object, scoped session, request | actor -> masked object (operation, outcome), actor -> effective account; who gained or used privileges, linked to the secret operation only by the same scoped session or direct evidence |
| DNS & flows (docs/modules/dns.md) | typed; network: resolver, flow state, allow, deny | `dns_query`, `flow`; client, resolved name | client -> name -> address, source -> destination; new destinations of a key entity |
| Linux execution (no prep yet) | typed; unix: program, command, audit records | `process_exec`; principal, session | account -> command on host |
| Cloud & SaaS (docs/modules/cloud.md) | typed; app: envelope-JSON audit actions | `authentication`, `secret_operation`, `admin_change`; principal per tenant | as identity/secrets |
| Cross-application tracing (no prep yet) | joins-only; `joins = ("session", "request")` | none of its own | links across the modules' observations |

### Storage hook (for the storage owner)

The module tables are created lazily by a module's `open`. The only storage change is in
`voyager/storage_compact/parity.py` `_invariant_counts`: it now counts `an_obs`, `an_evidence` and `an_cov`, so the
proof snapshot shows compaction leaves them untouched. Compaction prunes only `kind_ex`, `sample_ev` and
`auth_block`, so the module tables are never prune candidates, and `_kind_keeps`/`_auth_keep` are unchanged. Pull
deletion goes through each analyzer's `drop` as before.

### Tests (`tests/test_analyzer_interface.py`)

Legacy unchanged (same `an_event` rows) and its patterns see decoded views; typed keeps no `an_event` row and
joins-only gets no events; wrong declarations listed as broken; one decode per encoded event with two typed
analyzers; the identity/DNS/secrets prep fixtures through the sink give equal observations (semantic body and keys)
across plain, Base64 and URL; evidence across two hosts, two runs, two modules, then drops; a failing module drops
its rows, reads failed and spares shared evidence; older pulls not measured; `prepare` unchanged without modules,
fed with them. Module logic (the modules themselves) is not part of 4i.
