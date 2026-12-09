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
  under half of its events is `unknown`; the owner binds it in Settings (`source_families`), and its scores
  show how close it came.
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
  it. Measured cost: about 33 microseconds per event for the family check (fixtures, 18,000 events), only for
  events no analyzer parsed.
- **Facts (L2).** Each family gives facts from its fields (client IP requested host; account logged on to computer
  from IP; process started process; account requested a ticket for a service; account accessed an object). They
  are tested; writing them into graph.db is a tracked deferral to Stage 11, where the detections that use them
  are built.
