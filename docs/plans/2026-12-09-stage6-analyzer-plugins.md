# Stage 6: parser and analyzer plugin layer, implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans (the owner's chosen method for this
> program: native execution, one final review). Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Analyses are plugins. The authentication analysis becomes the `auth` plugin with its Oracle, Windows and
Linux parsers as separate modules; the entity mapper offers whatever analyzers are installed; the core knows
nothing Oracle-specific; parsers read `_raw`, and Splunk's own fields reach a parser only for allowlisted
sourcetypes (P1-P5, U1).

**Architecture:** `voyager/analyzers/` holds the registry (`discover`, `get`, `installed`), the `Analyzer` base
class and the facts shape. An analyzer declares a name, a title, an event selector (sourcetypes and/or regex
patterns over `_raw`), its outputs, optional pull-time hooks (`open(con)`, `ingest(con, run, event)`) and a
streaming `analyze(events, out_dir, options)`. Raw events are not kept after a pull (W, Stage 4.3), so what an
analyzer analyses is what its `ingest` kept while the entity mapper pulled: the base class keeps the selected
events whole (N1) in one generic table of `mapper.db`; `auth` keeps its existing `auth_*` tables (U1, no
migration). `mapper_store` loops over the installed analyzers instead of calling the auth code. One runner,
`python -m voyager.analyzers.run <name> <case> [-o OUT] [--title T]`, is the job step for every analyzer.

**Tech Stack:** Python 3.11 standard library; no new dependency.

**Spec:** `docs/MATURATION.md` "P: analyzer plugin layer", "U: updates and stored data", Q6 (coverage) and N1
(raw kept whole).

## Global Constraints

- AppLocker: plugins are Python files only (`voyager/analyzers/` and the optional settings path); nothing compiled.
- Low-mid laptop: discovery once per process; the per-event selector check is cached per sourcetype (one regex
  pass only for analyzers that declare patterns); analyze() streams, never loads all events.
- U1: a Release 4 job step `python -m voyager.auth_analysis <case> -o ... --title ...` (and `bf_check`,
  `auth_samples`) still runs; an investigation's existing `auth_*` tables, `auth_report.html` and
  `auth_events.xlsx` are read as they are. `mapper.db` gains a table, never changes an existing one.
- Outputs of `auth` are unchanged: same report, Excel and counts on `tests/auth_fixture.py`'s fixture.
- Tests never touch the real `data/`. LF line endings; one commit per task.
- No caps on reported items (N); only stated criteria may omit.

## Review Focus

- An investigation whose entity mapper ran under Release 4 (auth tables, no `an_event` table) lists `auth` as
  available, re-runs it, and gets the same report.
- An in-house plugin in the settings path that fails to import is listed as broken with its error, and the
  other analyzers still load (a bad plugin never stops a pull or the page).
- Two analyzers selecting the same sourcetype each get every matching event; an event no analyzer selects costs
  only the cached sourcetype lookup.
- A sourcetype not on the allowlist reaches a parser with only `_raw`, `_time`, `host`, `index`, `source`,
  `sourcetype`, whatever Splunk extracted.
- The coverage page counts an event as parsed only when an analyzer parser (not the generic extractor) read it.

---

### Task 1: the analyzer interface, registry and facts shape (P1)

**Files:** Create `voyager/analyzers/__init__.py`, `voyager/analyzers/base.py`, `voyager/analyzers/facts.py`.
Modify `voyager/voyager_settings.py` (settings `analyzer_path`: "" and `field_sourcetypes`: []). Test:
`tests/test_analyzers.py`.

**Produces:**
- `class Analyzer` (base.py): `name: str`, `title: str`, `sourcetypes: tuple[str, ...]` (lower-case substrings),
  `patterns: tuple[str, ...]` (regexes over `_raw`), `outputs: tuple[str, ...]` (file names it writes),
  `selects(event) -> bool`, `open(con)`, `ingest(con, run, event) -> bool` (default: keep a selected event in
  `an_event(analyzer TEXT, run TEXT, t REAL, st TEXT, host TEXT, raw TEXT)`), `events(entities_dir)` (default:
  stream that table in time order), `analyze(events, out_dir, options) -> dict` (summary for the CLI).
- `discover(extra_path: str | None = None) -> dict[str, Analyzer | BrokenAnalyzer]`, `get(name)`, `installed()`
  (cached; `extra_path` from settings `analyzer_path`). `BrokenAnalyzer(name, path, error)` for a module that
  fails to import or defines no analyzer.
- `trusted_view(event, field_sourcetypes) -> dict`: the event as a parser may see it (only `_raw`, `_time`,
  `host`, `index`, `source`, `sourcetype` unless its sourcetype matches the allowlist).
- facts.py: `write_facts(out_dir, name, entities, relations) -> Path` writing `<name>_facts.json`
  `{"version": 1, "analyzer": name, "entities": [{"kind", "id", "attributes"}], "relations": [{"source",
  "target", "kind", "first", "last", "count", "evidence"}]}`; `validate(doc)` raises on a wrong shape.

- [ ] RED: discovery finds a module in a temp `extra_path`; a module raising on import is a `BrokenAnalyzer` with
  its error and the others load; `selects` by sourcetype and by pattern; `trusted_view` strips extracted fields
  for an unlisted sourcetype and keeps them for a listed one; `write_facts` output passes `validate`, a missing
  key fails it; base `ingest`/`events` round-trip through an in-memory SQLite in time order.
- [ ] Implement; GREEN; commit.

### Task 2: the `auth` plugin and its parser modules (P2, P5 for auth)

**Files:** Create `voyager/analyzers/auth/__init__.py` (the plugin), `.../auth/parsers/__init__.py`
(`parser_for(st)` built from the modules' `SOURCETYPES` lists), `.../parsers/oracle.py` (audit db, audit text,
listener, alert), `.../parsers/windows.py`, `.../parsers/linux.py`, `.../auth/report.py` (analyse, render,
write_events, write_report, template), `.../auth/store.py` (the `auth_*` tables: open, ingest, events, stats,
samples, moved from `mapper_store`), `.../auth/cli.py` (subcommands `report`, `bf`, `samples`). Modify
`voyager/auth_analysis.py`, `voyager/bf_check.py`, `voyager/auth_samples.py` into aliases of the new modules
whose `main()` keeps the old argv. Test: `tests/test_auth_plugin.py`.

**Consumes:** Task 1's `Analyzer`, `write_facts`, `trusted_view`.

- [ ] RED (golden first): with the current code, write the fixture's report HTML hash-free text, Excel rows,
  stats and facts totals to a test-owned expectation (in the test file, computed from the fixture), then assert
  the plugin's `analyze` gives the same; `python -m voyager.auth_analysis <case> -o X --title T`,
  `python -m voyager.bf_check ...`, `python -m voyager.auth_samples ...` give the same outputs as
  `python -m voyager.analyzers.auth.cli report|bf|samples ...`; `auth_facts.json` passes `validate`.
- [ ] Implement; GREEN; commit.

### Task 3: the core uses the registry; the entity mapper lists analyzers (P3)

**Files:** Modify `voyager/mapper_store.py` (loop over `installed()`: `open` once per db, `ingest` per event via
the per-sourcetype cache), `app/services/attack_map.py` (auth events through `get("auth").events`),
`app/services/workbench.py` (`analyzers(slug)`, `start_analyzer(slug, name)`; `start_auth` = 
`start_analyzer(slug, "auth")`), `app/routes/workbench.py` (`GET /api/inv/<slug>/analyzers`,
`POST /api/inv/<slug>/analyzers/<name>`; the old `/entities/auth` route stays), `app/static/js/workbench.js` and
`app/templates/investigation.html` (the entity mapper's actions list the analyzers, broken ones with their
error; each output listed when present). Create `voyager/analyzers/run.py`. Test: `tests/test_analyzer_core.py`.

- [ ] RED: grep test — no file under `voyager/` (outside `voyager/analyzers/`), `app/` or `monitors/` contains
  `oracle`, `ora_`, `tns`, `listener`, `p_audit` (case-insensitive, word-bounded); the analyzers API lists
  `auth` and a test plugin from `analyzer_path`; starting one creates a job whose step is
  `-m voyager.analyzers.run <name> <case>`; a Release 4 mapper.db (auth tables only) still yields the same auth
  events; a broken plugin does not stop `mapper_store` ingest.
- [ ] Implement; GREEN; check the investigation page in the isolated harness (patch
  `app.services.workbench.INV_ROOT`); commit.

### Task 4: trusted fields and parsed coverage (P5)

**Files:** Modify `voyager/mapper_store.py` and `voyager/transform_job.py` (events go to parsers through
`trusted_view` with settings `field_sourcetypes`; the window summary's `parsed`/`parsed_sourcetypes` count the
events an analyzer parser read), `app/templates/settings.html` + `workbench.js` settings page (edit the
allowlist), README settings table. Test: `tests/test_analyzer_fields.py`.

- [ ] RED: an event with extracted fields from an unlisted sourcetype reaches the parser without them, a listed
  one with them; a transform window over a fixture with one auth-parsable and one generic-only event summarises
  `parsed` 1, `unparsed` 1, and the coverage page ranks the generic-only sourcetype as unparsed.
- [ ] Implement; GREEN; commit.

### Task 5: plugin documentation and the example plugin (P4)

**Files:** Create `docs/analyzers.md` (the interface, the facts shape, the selector, the allowlist, where to put
in-house plugins, how a job runs one) and `tests/fixtures/analyzers/example_count.py` (counts selected events per
host; writes `example_count.html` and facts). Modify README (link). Test: `tests/test_analyzer_example.py`.

- [ ] RED: with `analyzer_path` pointing at the fixture folder, a mapper pull of a two-sourcetype fixture keeps
  only the selected events, `python -m voyager.analyzers.run example_count <case>` writes the HTML and a valid
  facts file with the expected counts; every code block in `docs/analyzers.md` that defines a plugin is the
  fixture's code (the test compares them).
- [ ] Implement; GREEN; commit.

### Closure

- [ ] Full suite through the pipeline gate; whole-branch review of the stage diff; fix pass; MATURATION Stage 6
  row and evidence. No release: Stage 6 ships with Release 4.1 (Stage 7).
