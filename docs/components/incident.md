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

## Common analyzer interface (4i design, before code)

Goal: the six new modules (Identity/SSO/MFA, DNS & flows, Secrets & privileged access, Linux execution, Cloud &
SaaS, cross-application tracing) plug into the pass that already reads every pulled event, and their results reach
the incident report like the network runs' findings do. Without a new scan, a second registry or another decode.

### Boundaries (Auditor, binding)

- One registry: the existing `Analyzer` (`voyager/analyzers/base.py`) gains optional members, and `discover()`
  (`voyager/analyzers/__init__.py`) keeps loading `ANALYZER` from built-in packages and the `analyzer_path` folder.
- Plain and encoded forms of an event select the same way at the base select, and each event is decoded at most
  once per pull, whatever the number of analyzers.
- Existing plugins (anomalies, auth, incident, in-house ones) keep their hooks and tables unchanged.
- A typed consumer does not get the default copy of every selected raw event (`an_event`).
- The SV Temporal and SV Behaviour owners review the seams with their code (time kinds, hypotheses) separately
  from the deployment audit.

### Declaring what an analyzer consumes

```python
class Identity(Analyzer):
    name = "identity"
    consumes = {"windows": {"4624", "4625", "4648", "4768", "4769", "4771", "4776", "4627"},
                "app": {"authentication"}, "directory": None}      # family -> event types (None: all it reads)
    def observe(self, con, run, reading): ...                       # one recognised event, typed
```

- `consumes` empty (the default): a legacy analyzer. Selection stays `sourcetypes`/`patterns` over `_raw` and
  `ingest` is called as now. Non-empty: a typed analyzer. Its `sourcetypes`/`patterns` are not used and `ingest`
  is not called. The sink calls `observe` only for events whose chosen family and event type it lists. That is
  how a module activates only on relevant evidence.
- `discover()` validates `consumes` against `families.FAMILIES` in `_take`. An unknown family or a non-callable
  `observe` makes the plugin a `BrokenAnalyzer` with that error, as a missing `ANALYZER` does now.
- The hooks `open`/`begin`/`commit`/`close`/`drop` keep their meaning. A typed analyzer uses them for its own
  per-pull state (request/response pairing, session joins) and its own tables.

### One reading per event, plain and decoded

`_Sink.on_rows` (`voyager/mapper_store.py`) builds a `Reading` lazily, once per event, only when a typed analyzer
is open in the pull:

1. Views: the plain record, then the decoded whole-record views of the shared bounded helper (the
   `decoded_records` the app and windows families use today). Fields are never decoded as records. Malformed or
   oversized wrappers give no view.
2. `families.read` over the views in order. The first view a family recognises wins, and its view name is kept.
   One event gives at most one reading: a decoded copy is never a second event.
3. Once the DNS fix (#29) puts whole-record decoding inside the shared family dispatch, step 1 moves there and
   `Reading` just calls `families.read`. Either way the decode lives in one place. The prep fixtures' plain,
   Base64 and URL forms must then give equal readings apart from `view`, through the sink (public path), not
   through `family.parse`.
4. The sink keeps a dispatch index `(family, event type) -> typed analyzers`, built at open. An event no typed
   analyzer consumes costs one dict lookup after its reading. Legacy analyzers get the event exactly as today.

### Typed shapes (plain dicts, documented in `base.py`)

| Shape | Fields | Notes |
| --- | --- | --- |
| `Reading` | `ref`, `t`, `st`, `host`, `family`, `event_type`, `fields` {canonical: value}, `src` {canonical: source key}, `view` (`plain`, `base64`, `url`, ...) | What `observe` receives. `ref` is the 12-byte `sha1(t|raw)` key the anomalies hits already use. |
| Observation | `kind` (module vocabulary, e.g. `authentication`, `secret_operation`, `privilege`, `dns_query`, `flow`, `process_exec`), `t`, `ref`, `view`, `fields` (the module's vocabulary of docs/modules), `src` (provenance per field), `keys` {`principal`, `session`, `request`, `object`}: investigation-scoped keyed references, never bearer values | One per evidence-bearing event per module, kept in `an_obs(analyzer, kind, run, t, ref, principal, session, request, object, body)`, indexed by `(kind, principal, t)` and by `session`/`request`. Only evidence-bearing rows are indexed. |
| Relationship | `source`, `target` (`kind:id`), `kind`, `first`, `last`, `count`, `evidence` | Exactly the auth `FactCollector` shape, so `*_facts.json` and the pivot graph read it unchanged. |
| Finding | `rule`, `title`, `cat`, `t0`, `t1`, `hosts`, `accounts`, `addresses`, `raw_events` [(t, host, raw)], `refs`, `severity`, `time_kind` | The dict `incident.prepare` already merges from `network.findings` (`res["findings"]`), so the episode model, attribution and report take module findings with no report-side change. `time_kind` uses temporal's `point`/`recurring`/`valid_interval`/`unknown` (SV Temporal seam). |
| Coverage | per analyzer, run and source: `seen`, `read`, `observed`, `unread` {`decode_limit`, `malformed`, `oversized`}, `by_view`, `not_measured` [fields] | Feeds the report's coverage words ("partial", "not measured", "could not be read"). A pull read before a module existed says "not measured for earlier pulls" rather than scanning the store again. |

Raw evidence: a typed analyzer stores the raw text only for an observation it cites as finding evidence, in one
shared `an_evidence(ref PRIMARY KEY, t, st, host, raw)` with `INSERT OR IGNORE`. Two modules citing one event keep
it once. Nothing else of the event is copied. Credentials stay masked outside "Credentials found" (I4).

### Reaching the report

- `Analyzer.findings(entities_dir)` (default: nothing) and `Analyzer.facts(entities_dir)` (default: nothing).
  `incident.prepare` adds the findings of every installed typed analyzer next to `network.findings`, by
  iterating `analyzers.installed()`, never by name. Behaviour hypotheses read observations through the same
  call (SV Behaviour seam).
- Cross-application tracing consumes no events. Its `consumes` is empty, and it declares `joins = ("session",
  "request")`. At report time it reads the `an_obs` indexes the other modules wrote and turns shared scoped keys
  into relationships and findings. It does no raw read and no store scan.
- Re-analysis (`rebuild`) replays nothing. Typed tables are written at pull time, and a version bump marks older
  pulls "not measured" in coverage until they are pulled again.

### Module preps onto the interface

| Module | Consumes (family: event types) | Observation kinds, keys | Relationships / findings |
| --- | --- | --- | --- |
| Identity, SSO, MFA (docs/modules/identity.md) | windows: logon, ticket, validation, explicit-credential, 4627; app: authentication actions; directory | `authentication`, `session_assignment`; principal per realm, scoped session | actor -> target account, account -> application; fresh vs reused authentication, MFA deny/bypass only on explicit evidence, delegation followed by an assignment |
| Secrets & privileged access (docs/modules/secrets.md) | app: audit request/response; unix: sudo, su; windows: 4624 elevated, 4648, 4672, 4728, 4732 | `secret_operation` (request/response paired in the pull by store and request key), `privilege`; masked object, scoped session, request | actor -> masked object (operation, outcome), actor -> effective account; who gained or used privileges, linked to the secret operation only by the same scoped session or direct evidence |
| DNS & flows (docs/modules/dns.md, after #29) | network: resolver, flow state, allow, deny | `dns_query`, `flow`; client, resolved name | client -> name -> address, source -> destination; new destinations of a key entity |
| Linux execution (no prep yet) | unix: program, command, audit records | `process_exec`; principal, session | account -> command on host |
| Cloud & SaaS (no prep yet) | app: envelope-JSON audit actions | `authentication`, `secret_operation`, `admin_change`; principal per tenant | as identity/secrets |
| Cross-application tracing (no prep yet) | nothing; joins `session`, `request` | none of its own | links across modules' observations |

### Size and order of work

`base.py` (optional members, shape docs) and `discover()` validation come first, then `Reading` and the dispatch
index in the sink, then the `an_obs`/`an_evidence` tables and `findings()` in `incident.prepare`. Tests: the prep
fixtures through the sink (plain, Base64 and URL give equal observations), a legacy plugin unchanged (same
`an_event` rows), a typed plugin keeping no `an_event` rows, a bad `consumes` listed as broken, and decode count
per event = 1 with two typed analyzers.
