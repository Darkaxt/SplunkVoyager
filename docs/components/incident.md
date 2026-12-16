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
