# Release 7 decisions (Stage 10: source families and parser metrics)

Owner, 2026-12-09: heuristics per source type, a parser per type, and a metrics generator inside the parser that
updates the source's issue as feedback. Also: "a family can have radical variations depending on how and what each
source reports". Rulings, each with what it costs if wrong.

## Rulings

- **One mechanism detects and parses.** A family is detected by running its parser: the score is the share of the
  sample's events whose core fields the parser filled (http: uri and method or status; windows: a numeric event ID
  and a Windows field; network: two IP addresses and a port, action or protocol). The family is chosen at 50%.
  There is no separate keyword detector to drift from the parser. The evidence is the parser's own: which key or
  text reading filled each field, and how events were read ("Readings"). Cost if wrong: a source that matches
  under half of its events is `unknown` until its parser is fixed from the issue's metrics (owner: the issues are
  reviewed and the parsers adjusted, nothing is set by hand). A binding by pseudonym (`source_families` in
  settings.json, not on the Settings page) remains as an internal fallback.
- **Variants are the norm.** Each family reads several renderings: alias lists per field (proxy, ECS, IIS,
  Apache, Windows key names), the request line anywhere in the event, IIS W3C default lines, the combined log, and
  classic multi-line Windows text (section and item labels). The report says per field which keys or readings
  filled it, and per event which kind of reading it took, so a variant the parser misses shows as empty fields,
  unmapped keys and templates of the events not read.
- **Metrics are computed for every family, shown for the chosen one.** The cost is three parses per event over at
  most the first 10,000 events of a profile (stated in the report when it applies); `unknown` shows every
  family's score.
- **Family key names show in the clear when they are aliases.** A source key that is one of the parser's own
  alias names (public code) is shown by name in the "From" column unless it is a sample value; other keys follow
  K2 (`<key#N>`). Cost if wrong: an alias name shows that a numbered key of the key table is that alias; alias
  names are generic field names.
- **"Partly" excludes a timestamp alone.** An event whose only field read is `time` counts as not read.
- **Re-profiling (L4).** A stored profile is stale if its family's parser version changed, if it has no family
  and any parser version changed, or if it was made before families; such sources are profiled again whatever
  "Re-profile after" says. The family and its version are part of the shape hash, so the new report becomes a
  comment on the issue. Every source therefore gets one metrics report after this update.
- **Coverage (L5).** A transform window counts an event as parsed when an analyzer or a family parser recognises
  it. Every family reads a sourcetype's first 1,000 rows of a search (about 33 microseconds per row, measured on
  the fixtures); after them only the family that read the most is tried, and a sourcetype none read is not tried
  again. A failing row counts as not parsed and the window goes on. Cost if wrong: a sourcetype whose first rows
  are unlike the rest is under- or over-counted in coverage; coverage is guidance, not a finding.
- **Facts (L2).** Each family gives facts from its fields (client IP requested host; account logged on to computer
  from IP; process started process; account requested a ticket for a service; account accessed an object). They
  are tested; writing them into graph.db is a tracked deferral to Stage 11, where the detections that use them
  are built.

## Whole-branch review (fresh reviewer)

- Critical, fixed: a raw line ending in `:` in a classic Windows event was taken as a section and shown in the
  "From" column. Labels are now only the parser's own (`text_labels`); anything else shows `text: (other)`
  (`test_free_section_line_never_in_labels`, seen failing first).
- Important, fixed: a key that only normalised to an alias (`X-Corp[user]`) was shown by name. Only an alias
  name as written is (`test_odd_key_with_alias_inside_not_clear`).
- Important, fixed: the transform ran every family on every row; now bounded per sourcetype as above
  (`test_family_check_bounded_per_sourcetype`).
- Important, fixed: a family parser error would have lost the window (`test_family_check_failure_does_not_lose_the_window`).
- Minor, deferred: the family vocabulary widens TEMPLATE_WORDS for every source (generic words, best effort by
  owner decision); a share near 50% can flip the family between runs (one extra comment each time); coverage
  does not consult the stored family or binding (the dominant family of the first rows is used instead);
  an unknown source is re-profiled when any parser version changes (intended).

