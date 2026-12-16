# Printable report (`voyager/analyzers/incident/pdf_report/`)

The printable Executive & Technical report: one self-contained HTML page (opened for browser Print / Save as PDF,
or turned into PDF bytes by `pdf_binary.generate_pdf_report`) built from the workspace snapshot and the
Credentials found rows. Entry point: `render_pdf_report(title, snap, creds, marked, slug, report_version,
positions, options)`. `pdf_binary.build_pure_python_pdf` (no browser) reuses `checks`, `section_counts`,
`_exec_relevant`, `_filter_exec_answers` and `_make_scrubber` from here.

## Module map

Dependency order, each module only imports the ones before it:

| Module | Owns |
| --- | --- |
| `fmt` | escaping `_e`, UTC times and spans, `_num`, `_trunc`, episode links `_ep_link(s)`, severity colours `_SEV_COL` |
| `scrub` | `_make_scrubber`: clear credential values to `password (<account>)` labels, never over known entity names |
| `graph_layout` | deterministic geometry: `_components`, `_layout_force_py`, `_compact_components_py`, source areas and hulls |
| `graph` | `_build_pdf_graph_data` (same node ids as `workspace/graph.js:buildGraph()`, saved positions honoured) and `_render_graph_svg` |
| `charts` | `_render_timeline_svg` (lanes per source) and `_render_spike_chart_svg` (one change against its source) |
| `summary` | cover, table of contents, executive summary, chain / tier badges and the chain trail |
| `episodes` | forest to trees (map, timeline, explained spikes), attack chain cards, key interpreted events |
| `accounts` | `Credentials found` (the only section with clear values) and logons / account activity |
| `analyses` | HTTP payloads, PowerShell & Windows execution, Kerberos, indicators & scope, claims |
| `checks` | `CHECKS`, `CHECK_STATES`, `checks`, `section_counts`, `finding_counts`, the checks table, `_exec_relevant` |
| `assets` | the static `PDF_CSS` and `PDF_JS` |
| `render` | `render_pdf_report`: every section rendered once, what to show, table of contents, page assembly |

`__init__` re-exports every name the single module had, so `pdf_report.<name>` keeps working. The K-placeholder
patterns, `_NUM_ARRAY_RE` and `_clean_who_text` belong to `workspace` and are imported from there. A test that
patches a function must patch it in the module that looks it up (for example `pdf_report.render._sec_executive`).

## Section order

Cover (with Checks performed) · Table of Contents · 1 Executive Summary · Forest to Trees · Attack Chain & Signal
Episodes · Credentials found · Logons & account activity · Key Interpreted Events · HTTP & network payloads ·
PowerShell & Windows execution · Kerberos & Windows authentication · Claims and their evidence · Signal Indicators &
Investigation Scope. Section numbers follow what is shown.

## Invariants

- Clear credential values appear only from `<h2>Credentials found</h2>` on; every earlier section goes through the
  scrubber, and graph labels never carry `K##` placeholders.
- A section with nothing relevant is left out; the checks table says for each kind of finding whether it was found,
  checked clear, partly checked, failed, had no logs, did not run or is unknown. Missing logs are never an all-clear.
- Each section is rendered once; its count feeds both the table of contents and the checks (`finding_counts`).
- Links to sections or episodes the report left out become plain text (`_unlink_missing`).
- Output is deterministic for a given snapshot, except the cover's "Report generated" time, which is the snapshot's
  `written` time (and the browser PDF's creation date).
- Every `id` and `href` anchor (`sec-*`, `ep-E*`) is stable: the print toolbar script and the workspace link to them.
- No row a reader needs to check a claim is dropped by a count: logon actions, targets and busy hours, key-event
  rows and events per episode, change drivers, indicators, HTTP payloads, blast-radius assets and touched entities
  are all printed. Only text inside a cell may be shortened (`_trunc`, command excerpts).

## Kept layout limits

These limits keep one drawing legible on a printed page. Each picks its members by criteria, never by order of
arrival, and the page says how many it left out.

| Constant | Module | Value | Members drawn first | Note on the page |
| --- | --- | --- | --- | --- |
| `_MAP_NODES` | `graph` | 48 | the anchor and every entity of the drawn chain paths (reserved first), then other chain entities, key entities, severity, links, label | "Not drawn on this map: N entities, …" under the map |
| `_MAP_EDGES` | `graph` | 80 | links between drawn entities by severity (hard, high, medium, low) | same note, "N links" |
| `_OVERLAY_PATHS` | `graph` | 8 | confirmed chain paths, then high likelihood, then fewest hops (`_reached_paths`), only whole paths whose entities all fit; one `drawn` flag per path in the graph data is what the SVG, the print script and the note use, so a path is counted drawn only when all its entities and hops are on the map | same note, "N chain paths" |
| `_TIMELINE_LANES` | `charts` | 12 | log sources with the most severe episodes, then most episodes and events | "N more log sources are not drawn as lanes" under the timeline |

Why: beyond about 48 nodes and 80 links the force layout of one A4 landscape map overlaps labels; more than 8
overlaid chain paths hide each other; more than 12 lanes shrink below a readable row height. The graph data keeps
every reached chain path, and the workspace graph shows every entity and link.

The pure-Python fallback (`pdf_binary`) has no count or layout limits: its tables and paragraphs wrap and run on
to the next page, so every key entity, episode, asset, credential, account and claim row is printed. Only cell text
is shortened.

Chain paths on the map: every end of a path (anchor, each hop's ends, target) is resolved once to a map node
(`_resolve_end`): its own id, or for older chains the only map node with that name and a compatible type. A name
never stands for an entity of another type. The resolved nodes travel in the graph data (`anchor_map_id`,
`map_hops`, `map_target`) and both renderers draw only those; a path that does not resolve, or any path when the
anchor does not resolve, is not drawn and is counted once in the note.
