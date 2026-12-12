# Voyager design notes

How Voyager is built as of Release 5: which processes run, where data lives, how a search turns into a report,
and where the boundaries are. The plan this grew from is `docs/MATURATION.md`; the Splunktego direction is
`docs/SPLUNKTEGO_DESIGN.md`; writing an analyzer is `docs/analyzers.md`; release history is
`docs/RELEASE_NOTES.md`, and the rulings of each release are under `docs/decisions/`.

Two constraints shape everything: it runs where only Python may run (AppLocker: no compiled helpers, no
Electron, no services), on low to mid-range laptops (memory and CPU are budgeted, large data is streamed, never
loaded whole). Splunk's search disk quota (2 GB) is the third: searches are split into windows that fit it.

## Processes

| Process | Started by | Code | Does |
| --- | --- | --- | --- |
| Web server | `run.py` | `app/` (Flask, served by waitress on 127.0.0.1) | pages and the JSON API; reads job and store files, never runs a long step itself |
| Updater | thread of `run.py` | `voyager/updater.py` | fast-forwards the checkout from `main` (auto-update) and restarts the server |
| Job runner | the server, detached (`python -m voyager.jobrun <job folder>`) | `voyager/jobrun.py` | runs a job's steps one after the other; survives the server closing or restarting |
| Step | the job runner (`python -m voyager.<module> ...`) | `voyager/network_feed.py`, `voyager/attack_store.py`, `voyager/pivot_graph.py`, `voyager/analyzers/run.py`, `voyager/sources/profiler.py`, ... | one unit of work; its output goes to the job log |
| Findings worker | the server, on demand | `voyager/findings_worker.py` | reads a large findings list at low priority and exits, so the server keeps only the page shown |

The server and the job runner share state only through files: `job.json` (modified under a file lock,
`voyager/jobrun.py`), the job log, `stage.json` (what the step is doing now, written by `voyager/progress.py`)
and the stores. A job runner that died (reboot, killed) shows as *interrupted*; Resume continues at its step.
Jobs that write the same store take a named lock per investigation, so a second one waits.

The page polls `/api/inv/<slug>` every few seconds; the answer carries an ETag over the stat of every file it is
built from, so an unchanged investigation answers 304 without being read.

The root modules (`attack_store.py`, `pivot_graph.py`, `network_feed.py`, ...) are thin command-line entry points
kept for documented commands and older job files; the code is in the `voyager/` package. A Release 4 job that
names a script by path runs as the package module (`jobrun._modern`).

## Data folders

Everything a user owns is under `data/` (git-ignored; never part of an update):

| Path | Holds |
| --- | --- |
| `data/settings.json` | Splunk instances, analyzer folder, blocklist, posting switches (`voyager/voyager_settings.py`) |
| `data/splunkvoyager.db` | the query workbench: saved queries, results, sessions (`app/models/database.py`) |
| `data/cookies/` | Splunk session cookies from the browser bridge, encrypted with DPAPI (`voyager/cookie_crypt.py`) |
| `data/secrets.json` | the GitHub token and proxy password, DPAPI-protected, never shown (`voyager/secret_store.py`) |
| `data/sources/sources.db` | source profiles and the outbox of shape reports (`voyager/sources/store.py`) |
| `data/investigations/<slug>/` | one investigation (below) |

An investigation folder:

| Path | Holds |
| --- | --- |
| `<inv>/investigation.json` | name, range, instance, format version |
| `<inv>/jobs/<id>/` | `job.json` (steps, state), `log.txt`, `stage.json` |
| `<inv>/network/<id>/` | one network run: `stream.db` (what each Splunk window kept), the analysis, `attack.db`, `findings/`, `report.html`, `attack_map.html` |
| `<inv>/entities/` | the entity mapper: `case.json` (values), `mapper.db` (stage-1 counts, entities, kinds read by the families, kept events of analyzers: the one store the workspace and the report read), the incident report, its workbook and `workspace.json` |
| `<inv>/graph.db` | an older release's transform graph: still read for parser coverage, nothing writes it any more |

## Data flow

1. **Search, newest first.** A search is split into time windows that fit the Splunk disk quota and requested
   newest first (`voyager/pull.py`, `voyager/splunk_export.py`). Each window's pages go to a sink in the same
   process; no raw export is written to disk.
2. **Keep what matters, per window.** The sink keeps only what its analysis needs and commits the window in the
   same SQLite transaction that marks it done, so a killed run resumes after the last committed window:
   network runs keep request groups with payloads in `stream.db` (`voyager/network_stream.py`), the entity mapper
   keeps stage-1 counts, entities, kinds and the events analyzers asked for in `mapper.db`
   (`voyager/mapper_store.py`). Raw logs are discarded once their facts are extracted.
3. **Analyse.** Network runs: Payload Analyzer (vendored in `payload_analyzer/`, run by
   `voyager/network/runner.py` within a memory plan, in slices when large) gives the analysis; the attack store
   (`voyager/attack_store.py`) aggregates it into `attack.db` for the map. Entity mapper: analyzers
   (`voyager/analyzers/`) read their kept events as a stream.
4. **Report.** HTML reports, the attack map, Excel workbooks (`voyager/xlsx.py`, streamed, every value as text)
   and findings lists (`voyager/findings_store.py`, paged) are built from the stores. Nothing in a report is cut
   by a count: only stated criteria may leave items out, and every item stays reachable by paging or folding.

## Plugin layer

- **Analyzers**: `*.py` files in the folder set under Settings that define `ANALYZER` (a subclass of
  `voyager/analyzers/base.py`), loaded beside the built-in authentication analysis. A file that fails to load is
  listed with its error; the others still run. See `docs/analyzers.md`.
- **Families**: the parsers that read each source's events into canonical fields (`voyager/families/`); the
  entity mapper records which family reads each kind of event, and parser coverage counts them.

## Storage and versions

`investigation.json` and `job.json` carry a format version (`voyager/common.py`); one written by a newer Voyager
is refused, never misread. Stores carry their own version or `PRAGMA user_version`. An update must open every
investigation an earlier release wrote (U1): older layouts are read where they are (part files, Release 4
findings, by-path job steps), and the few in-place migrations keep a backup of what they replace.

## Security boundaries

- The server listens on 127.0.0.1 only; every API call needs the per-run access token, and the browser bridge
  accepts cookies only from the configured Splunk origins.
- Splunk credentials never reach Voyager: it uses the browser's session cookies, posted by the userscript
  (`app/static/voyager.user.js.tmpl`), stored encrypted.
- Only shape leaves the machine: source reports are anonymised default-deny (`voyager/sources/anonymise.py`),
  queued in the outbox, and posted only when the owner turned posting on, through the owner's proxy.
- Secrets are pasted, DPAPI-protected and never shown, logged or put in a URL.
