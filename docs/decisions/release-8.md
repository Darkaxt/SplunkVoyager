# Release 8 decisions (Stage 10.2: every reported source is read)

Owner, 2026-12-09: "focus on adding support to cover all the reported issues including whatever side feature is
needed for their proper integration". Also: "a family can have radical variations depending on how and what each
source reports", and nothing is set by hand: the parsers are fixed from the issues' metrics. Rulings, each with
what it costs if wrong.

## Rulings

- **One envelope reader before every family (V1).** RFC 5424 (with or without a relay's time, date, name or address
  before it, or only its address), RFC 3164 (BSD or ISO time), a 3164 time and host before the writer's own
  `level prog[pid]:`, and 5424 without its version when the message carries its own time. Up to three nested
  headers; the innermost names the writer. A header is taken only when its shape is unambiguous (a level word or a
  level code is never a host or a program). Cost if wrong: a non-syslog line that happens to have that shape loses
  its first tokens to the header; the families then read the rest, as they would the payload.
- **Four new families: unix, directory, app and mail (V4-V6, V10).** The app family is tried last and a tie goes to
  the other family, so a web server's error log stays http. The app family reads a level only in a level slot
  (after the time, in brackets, after a thread, a process, a state-and-thread bracket, an angle-bracket server
  header), never a severity word inside the message. Cost if wrong: an application log whose level is somewhere
  else is `unknown` until its layout is added from its issue.
- **Readings from the reported layouts, with invented fixtures.** Each layout an issue's templates showed (relayed
  application logs, host agent logs, directory change records, keyed audit trails, pipe-separated access rows,
  token-service logs on an application server, angle-bracket server logs, platform audit logs) has its own reading
  and an invented fixture. Where the templates hid the words (masked shapes), the layout was inferred from the key
  names and the structure, and the issue says so; the next profile's metrics confirm it or show what to fix.
- **Family versions drive re-profiling (M2).** http, network and windows are at version 2 (envelopes and the new
  readings); the new families start at 1, and a source with no family is profiled again because the set of
  versions changed. Every reported source therefore gets new metrics after this update without anyone clicking.
- **Facts go into graph.db (V8, the Stage 10 L2 deferral).** A transform window adds the facts of each event a
  family recognises, with the family as parser and its version and the event's redacted excerpt; kinds outside
  graph.db's are mapped (service to account, object to file) or dropped when the value is not a valid entity.
- **Cost (V9).** Every family together stays under 60 microseconds per event on the fixtures (measured best of
  twenty with the cyclic collector off; load only ever adds time). The per-event work every family repeats
  (envelope, key layout, value shape) is done once per event, and each family's parse time is measured on every
  16th event and scaled. Cost if wrong: the reported parse time is an estimate, off by the variance of one event in
  sixteen; a slower machine can fail the check on unchanged code.
- **Sources no parser can read are answered, not forced (V7).** A source whose events carry no structure a parser
  can use (masked words without a level, method, status or address; protocol diagnostics with nothing to read) is
  answered on its issue with the templates as the evidence, instead of a reading guessed from masked shapes.
