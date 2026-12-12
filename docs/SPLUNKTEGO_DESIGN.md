# Splunktego: design

> Superseded in part (2026-12-12): spec R in `docs/MATURATION.md` replaced the graph page, its transforms and
> machines with the investigation workspace (Release 15.5). Expanding an entity now adds it as a key entity of the
> entity mapper; the sections below on transforms, machines and graph.db are history.

Status: draft for the owner's approval (2026-12-08). When approved, it revises stages 3-7 of
`docs/MATURATION.md` (now stages 3-8) (see "Effect on the maturation plan"). Stages 1-2 (R, S) are done and shipped as Release 1.

## Intent

Voyager becomes a Maltego for Splunk ("Splunktego"). The owner, a single analyst, picks an entity on a graph and
runs a transform. Voyager writes the SPL, searches newest first, and analyses results as they arrive: entities,
relations and payload findings stream onto the graph within minutes instead of after hours of export. Raw logs
are dropped once analysed; Voyager keeps the knowledge.

The long-term aim is that the owner doesn't have to write queries. Transforms and chained transforms
("machines") write them.

Why: response speed, and the "knowledge, not logs" direction already recorded in `docs/MATURATION.md`. The
corporate infrastructure is large and poorly documented, so the shared company graph (phase b) waits until the
parsers understand most of what searches return (phase a first, see Phasing).

## Goals

- G1 Graph-first investigation: entities on a canvas; right-click an entity to see the transforms for its kind;
  results arrive as new nodes and edges while the search is still running.
- G2 Newest first: every transform searches from `latest` backwards, so the most recent activity shows first.
- G3 Analyse as it comes, then discard: each window of results is parsed, turned into facts, has its payloads
  analysed, and its raw events are dropped. Only facts, findings and short excerpts are stored.
- G4 Order-independent context: arriving older data correctly updates first seen, counts, "new since" and other
  context. Nothing depends on arrival order.
- G5 Our own parsers over `_raw`. Splunk's extracted fields are not trusted, except on an explicit allowlist of
  QA'd main sources.
- G6 Coverage is measured on real searches: the share of returned raw events that a specific parser handles
  (format recognised, entities extracted). Every transform reports it; a rolling figure is the gate to phase b.
- G7 Unparsed sourcetypes are reported automatically as shape-only issues (no event text) in a new private repo,
  ranked by how often searches hit them. These issues are the parser backlog.
- G8 Machines: named chains of transforms run without manual steps.
- G9 Light on a mid-range laptop that also runs Firefox, Outlook and Teams.

## Non-goals (for now)

- Team use: shared cases, several analysts, permissions. Single user only; nothing here should block it later.
- The shared company knowledge graph (phase b). Phase a must make it a merge, not a rewrite.
- Replacing Splunk as the evidence store: Splunk keeps the raw logs for its retention period.

## Anti-goals (failure even if it works)

- A confident "normal" built from biased or unparsed data.
- Any event text, or values from it, leaving the machine.
- Hidden data: lists silently cut to a top N. Large results are grouped (clusters, pages), never truncated.
- A tool that needs a native executable, a build step, or Node at runtime.
- A laptop that slows down while a transform runs.

## Constraints

- **AppLocker: Python only.** Stdlib plus the packages already in `requirements.lock`. No new dependency with
  compiled extensions without the owner's check that it loads under AppLocker. No `gh`, no Node, no other
  native helper at runtime. JavaScript inside the browser page is fine (it is not an AppLocker-controlled host).
- **Memory budget** (proposal, adjustable): Voyager's server plus its workers stay under 1 GiB combined while a
  transform with payload analysis runs, and under 200 MiB idle. The graph tab stays responsive at 5,000 visible
  elements. RAM use doesn't grow with the size of the search, only with the size of one window.
- **Splunk search-disk quota: 2 GB per user.** Going over gets the account rate-limited for hours (the reason
  the exporter already splits by hours or days). Every search Voyager starts, transforms and profiling alike, is
  quota-aware: it reads the disk use Splunk reports for its own jobs, deletes each job's results on Splunk once
  downloaded, and never starts a search that would take its live jobs past a safety margin (about 1.5 GB,
  a setting). The owner's account has the rights for `index=* | stats count by index, sourcetype`.
- **SQLite for everything stored** (`sqlite3`, WAL), no in-memory whole-graph structures on the server.
- **Security** from Stage 2 applies: access token, Origin checks, DPAPI for credentials (the GitHub token for
  issues included), quoting rules for SPL, command lines and HTML.
- **Public repo:** the code and this document are public. Corporate names, sourcetype names and data never go
  into the public repo.

## Approaches considered

1. **Grow the existing Flask app (chosen).** A live graph page using one vendored, pure-JS graph library served
   as a static file. Transforms run in the existing low-priority job runner (`jobrun.py`). A SQLite graph store
   per case. Reuses sessions, exporter, runner and the Stage 2 security work. Cost: the UI is a browser tab.
2. Python desktop GUI. Tkinter is AppLocker-safe but its canvas is slow and has no graph layout at a few
   thousand nodes; PySide/Qt brings hundreds of MB of native DLLs that AppLocker may block. Rejected.
3. Keep generating static graph HTML (today's `pivot_graph.py build`). No live streaming; reload to see
   expansions. Defeats G1-G2. Rejected.

The owner chose 1, with SQLite wherever possible.

## Design

### Facts model (shared by phase a and phase b)

- **Entity**: `kind` + canonical `key` + attributes. Kinds to start: ip, cidr, host, account, email, domain, url,
  hash, process, file, payload-finding. Canonical keys are normalised so the same thing is one node in every
  case (lower-cased domains and hosts, canonical IP text, URL with scheme and host normalised). Different
  spellings of one thing (`DOM\user`, `user@dom`) are linked by an `alias` relation rather than merged blindly.
- **Relation**: source entity, target entity, `kind` (e.g. connected-to, logged-on-from, requested, resolved-to,
  sent-payload, seen-with), `first_seen`, `last_seen`, `count`.
- **Provenance** on every relation, one row per contribution: case, index, sourcetype, parser id and version,
  the window's time range, the transform and a hash of the SPL that produced it, and one short excerpt (secrets
  masked, trimmed to a fixed size). Within Splunk's retention the exact SPL and window reopen the real events;
  after it, the excerpt and counts remain.
- **Order independence (G4):** every stored aggregate is commutative: `first_seen = min`, `last_seen = max`,
  `count = sum`, sets as unions. Derived context ("first seen in this case", "new in the last 24 h", "rare for
  this host") is computed at read time from these, never frozen at insert time. So newest-first and
  oldest-first give the same final graph.
- The same shape is P1's facts output in `docs/MATURATION.md`: parsers and analyzer plugins emit exactly these
  entities and relations.

### Store

- One SQLite file per case: `data/investigations/<slug>/graph.db`, the same schema for every case and for the
  future shared graph. Phase b merges case files into one `knowledge.db` by canonical key; provenance tells
  where each fact came from.
- Tables: entities, relations, provenance, transforms run (status, windows, coverage numbers), unparsed shape
  profiles. Indexes on (kind, key) and on relation endpoints.
- A monotonically increasing change counter per case lets the page ask for "changes since N" (see Canvas).

### Transform engine

- A **transform** is: input entity kind, an SPL template (values quoted with the shared SPL quoting), the
  fields pulled (`_time _raw index sourcetype source host`), and which parsers/analyzers run on the results.
  Templates ship with Voyager; in-house ones can live in a settings path.
- A transform runs as a job in the existing runner. The time range is cut into windows **from latest
  backwards**: small first (fast first results), growing while windows come back sparse, like
  `pack_windows` does today. Each window:
  1. is fetched through the existing exporter path (cookies, retries, resumable manifest);
  2. is parsed event by event, streaming, never loaded whole;
  3. becomes facts upserted into `graph.db` in one transaction;
  4. has its web-request events run through the Payload Analyzer, findings stored as entities;
  5. has its raw data deleted; only excerpts stay.
- Stop conditions: the range is done, the owner stops it, or an optional event budget per transform is
  reached. Hitting the budget is shown ("stopped at 200,000 events, 3 days of 14 covered; continue?"), never
  silent.
- Each finished window reports coverage: events returned, events handled by a specific parser, and the
  unparsed count per sourcetype.

### Parsers

- A parser plugin (P1's interface) declares what it handles (sourcetype names and/or a format detector over
  `_raw`), parses one raw event into entities and relations, and has an id and version.
- The generic regex extractor (today's `pivot_graph.extract`) stays as the fallback so nothing is invisible, but
  events that only it handled count as **unparsed** for coverage: it finds values, not their roles.
- A settings allowlist names the QA'd sources whose Splunk fields may be trusted; everything else is parsed
  from `_raw`.

### Coverage and the phase b gate

- Per transform: share of returned events a specific parser handled, with a breakdown by sourcetype.
- Rolling: over the last N transforms (event-weighted), shown on a coverage page with the unparsed sourcetypes
  ranked by events hit.
- The gate: the owner's target is that most raw events an `index=* "<entity>"` search returns are parsed,
  60-80%. The threshold is a setting; phase b starts when the owner decides, with the figure on screen.

### Shape-only issues (private repo)

- **Source profiler** (proactive, independent of investigations): an inventory search
  (`index=* | stats count by index, sourcetype`, known to work for the owner's account) lists the sources and their volumes. For each
  index/sourcetype, a cheap profiling search runs over a sample of recent events (sampling, not a full scan):
  `| fieldsummary` for what Splunk extracts (field names, counts, distinct counts, numeric ranges), plus a set of
  sampled `_raw` events for our own format analysis. Splunk's fields are not trusted and not reported (K1); the
  fieldsummary `values`, `min` and `max` columns only widen the leak check. Sources are profiled largest first and re-profiled periodically to
  catch format changes.
- Searches feed the same queue: sourcetypes that transforms return but no parser handles are profiled first.
- For each profiled sourcetype, Voyager builds a **shape profile** from the sampled events: format
  (JSON, key=value, CSV, syslog, XML, free text), key names, a shape token per value (`<ipv4>`, `<int:5>`,
  `<hex:40>`, `<word>`, `<ts:ISO8601>`...), line-length and timestamp statistics, event counts.
- **Anonymiser**, which nothing posted can bypass. Not leaking anything unsanitised is the owner's one hard
  requirement for this stage, so it is default-deny: only shape tokens and key names that pass a strict test are
  emitted; anything else is dropped.
  - Values never appear, only shape tokens.
  - A key name is kept only if it looks like a field name (short identifier, no digits-heavy or
    entity-shaped content); otherwise it becomes a shape token too. A key made of words that most events carry
    is structural and kept too (K2).
  - Reports carry masked samples (the first 5 events, structure kept, values as shape tokens, only generic words
    kept), line templates with their event counts and the parse coverage per format (K3-K5), so a parser can be
    written and checked from the issues alone.
  - Index, sourcetype and source names are replaced by stable pseudonyms; the mapping stays local in
    `data/`.
  - The profile is checked against all values seen in the sample: any match blocks posting.
- Acceptance for the anonymiser: tests with hostile fixtures (secrets, IPs, user and host names, company
  strings inside key names, values that look like keys, JSON with data in its keys) where no fixture value or
  pseudonymised name appears in any output.
- Posting starts off. The first issues go only to the local outbox; the owner reviews them and switches posting
  on in settings.
- One issue per sourcetype in a new private repo (proposed name `Darkaxt/SplunkVoyager-sources`), created over
  the GitHub REST API from Python with a DPAPI-stored token. The owner creates the repo and a fine-grained
  token limited to its issues at the start of stage 4.
- **Transport** (proven on the work laptop by the owner's XSoar pipeline, which posts the same way under
  AppLocker): plain `requests` to the GitHub REST API (`X-GitHub-Api-Version` header, `Authorization: Bearer`).
  `api.github.com` is reachable only through the corporate proxy, which needs authentication. The token is never
  in a URL or a log line.
- **Settings → Source reporting** (a new section of the existing Settings page) is where the owner configures it:
  - target repo (`owner/name`);
  - GitHub API token: paste-only; stored DPAPI-encrypted under `data/`; the page shows only "set" with
    Replace and Clear, never the value;
  - proxy URL, proxy user and proxy password (the password stored like the token, the user can stay empty to
    use the Windows user); a 407 marks the proxy credentials as rejected on the page;
  - "Test connection": one authenticated read of the repo through the proxy, showing the result;
  - posting on/off (off until the owner turns it on) and the outbox with its "not posted" entries.
  Nothing from this section is sent anywhere but the proxy and `api.github.com`, and none of it is in the repo.
- **Dedup:** each issue carries a hidden marker with the sourcetype's pseudonym. Before posting, Voyager looks the
  marker up; an existing issue gets a comment (shape changed) or nothing (unchanged), never a duplicate.
- **Rate limits:** a pause between creations, and 403/429 handled with `Retry-After`.
- **Failure:** a failed post never fails the profiling job; it stays in the outbox marked "not posted" with the
  reason, and is retried on the next run. Bodies stay under GitHub's 65,536-character limit (split into
  comments if needed, never truncated). When a shape changes (new keys, new format), a
  comment is added instead of a new issue. Every post is also written to a local outbox log; a dry-run setting
  only writes the outbox.
- Parsers written from these issues ship as normal Voyager updates.

### Canvas (phase a)

- A Flask page drawing with the pivot graph's own canvas renderer (`pivot_graph_template.html`), moved into a
  static script and made incremental. It needs no download or new library; a library stays an option if the
  renderer can't hold 5,000 elements in Firefox.
- The page polls "changes since N" while a transform runs (a cheap 304 when nothing changed, as in C5) and adds
  nodes and edges incrementally without re-laying out the whole graph.
- Large expansions arrive as **clusters** ("312 ip in 10.20.0.0/16", "1,204 url on host X"), expandable and
  paged. Nothing is truncated; the canvas just doesn't draw every member until asked.
- Right-click on an entity: the transforms for its kind, and machines. Side panel: attributes, relations with
  first/last seen and counts, provenance with "open in Splunk" (the exact SPL and window) and the excerpt.
- The existing pivot graph features carry over: timeline, sanitised export.

### Machines

- A machine is a named chain of transforms with filters and a depth limit (for example: ip, then accounts that
  logged on from it, then their other source IPs, then payloads sent from those). Defined in settings or
  shipped with Voyager; run as one job; each step's results appear as they come.

### What stays

Sessions, settings, the exporter, the job runner, the network runs with the Payload Analyzer report and attack
map, the auth analysis (as the `auth` plugin), and the legacy query page. Network runs move onto the
streaming engine (newest first, discard after analysis) rather than export-everything-then-analyse.

## Phasing

- **Phase a (this design):** single-user Splunktego with per-case graphs, streaming transforms, parsers,
  coverage, shape-only issues, machines.
- **Gate:** rolling coverage at the owner's threshold.
- **Phase b (later, separate design):** merge cases into one shared knowledge graph; baselines of normal
  behaviour, which need a deliberate sample of ordinary traffic, not only investigation data (investigations
  look at suspicious things and would bias "normal").

## Effect on the maturation plan

The owner's order: the Maltego-style UI and the auto-sanitised source reporting come first. New code goes into
the `voyager/` package from the start (A1), so the first stages don't add to the root scripts.

| Stage | Revised content | Requirements kept / changed |
| --- | --- | --- |
| 3 | Splunktego canvas: facts model and `graph.db`, the graph page, transforms and machines. First version runs transforms through the existing exporter and `pivot_graph.extract`, window by window newest first, discarding raw after each window | new; uses the existing exporter and runner |
| 4 | Source profiler (inventory, `fieldsummary` and sampling), anonymiser, private-repo issues, coverage page | new |
| 5 | Package and shared helpers for the existing code | A1-A4, A6, A7 kept |
| 6 | Parser and analyzer plugin layer emitting facts; `auth` plugin; generic fallback counted as unparsed | P1-P4 kept |
| 7 | Streaming engine for everything: network runs and payload analysis per window, discard raw | H1-H2 replaced by "discard raw, keep facts, findings and excerpts"; H3-H5, C1-C5 kept |
| 8 | Tests, UX, docs | T1-T3, A5 kept |

Releases: after stage 3 (Release 2, first usable Splunktego), after stage 4 (Release 3, source reporting),
after stage 7 (Release 4), after stage 8 (Release 5). Each still merges `maturation` to `main` with notes.

## Settled after the builder review (assistant's calls, open to the owner's correction)

- **What Release 2 shows.** Stage 3 graphs come from the generic extractor, so most edges are co-occurrence
  (`seen-with`, as the pivot graph today) plus structural ones it can infer (url to domain/host, email to
  domain, alias). Typed relations (logged-on-from, connected-to) arrive with the role-aware parsers of stage 6.
  The first release is therefore today's pivot graph made live, newest first and expandable in place; that is
  already the owner's daily tool, so it is useful without waiting for parsers.
- **Payload analysis per window.** The vendored `payload_analyzer/` is standard-library only (AppLocker-safe).
  Today it runs as a subprocess over a whole export file. Per-window payload analysis comes with the streaming
  engine in stage 7 (H6): picking the web-request events out of a transform's results needs the role-aware
  parsers of stage 6, so stage 3 transforms don't run it. In stage 7 it runs per window, imported in-process
  from the vendored copy, or as a per-window subprocess if its memory per window doesn't fit the budget. Any
  upstream change goes through Darkaxt/payload-analyzer as before.
- **Auto-update safety** (owner, 2026-12-08): installed copies update themselves from `main`, so stored
  investigations must survive every release: versioned formats, forward-only migrations on a copy with a
  backup, no deletion of existing investigation data, and jobs started before an update finish or resume
  cleanly (`docs/MATURATION.md` U1).
- **Memory budget** is a target, not a release gate: each release note reports the measured peak and idle
  figures for a reference transform, and a regression against the previous release is a blocker.
- **Dropping raw.** A window's raw data is deleted only after its facts are committed. Re-analysis after a
  parser upgrade re-queries Splunk (the provenance holds the SPL and window); outside Splunk's retention only
  facts and excerpts remain. That is the owner's "analyse and discard" direction. Existing investigations keep
  their exported files until the owner deletes them.
- **Excerpts stay local.** Excerpts are stored masked (secrets) but are event text: the sanitised graph export
  leaves them and all provenance out and keeps today's value redaction. Nothing but the shape-only issue path
  sends anything off the machine, and that path goes through the anonymiser.
- **Helpers before the package refactor.** Stage 3 code lives in `voyager/` and imports the existing helpers
  (SPL quoting, exporter, sessions, runner) where they are; stage 5 moves and consolidates them without changing
  stage 3 code beyond import paths.

## Left to the builder

- The exact schema columns and indexes, the window-growth rule, the change-feed format.
- Canonicalisation details per entity kind, beyond the rules above.
- A graph library, only if the existing renderer turns out too slow at 5,000 elements in Firefox.
- The shape-token vocabulary and the key-name test, provided the anonymiser rules above hold.
- How the existing pivot graph cases are converted or read (a one-time conversion offered, as in H5).
