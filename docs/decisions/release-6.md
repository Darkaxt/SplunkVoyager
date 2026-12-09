# Release 6 decisions (Stage 9, K1-K7)

Rulings made while implementing spec K (`docs/MATURATION.md`), each with what it costs if wrong.

## Rulings

- **A sample or template that fails the leak check is withheld, not the whole body.** The spec runs the Q3 check
  on every body; a hit in one sample used to block every report of the source. Each sample and each template
  line is checked on its own and dropped with a note ("withheld: the leak check found..."); the whole body is still
  checked after. Cost if wrong: a source whose samples all hit shows only its key table and templates.
- **A body keeps under GitHub's limit (65,536 characters; budget 60,000).** Samples come first, then templates by
  event count; what does not fit is named with its size or its event count. This is a stated criterion (GitHub
  refuses longer bodies), not a count cap. Cost if wrong: a source with very long events shows no sample; the
  templates and key table still describe it.
- **XML element names are keys.** A run right after `<` is shown as K2 decided for the key paths (`Event.System`
  makes `System` clear), not as a word; otherwise a tag equal to a value (`<System>` with a SYSTEM user) was masked.
  Cost if wrong: an element name that is data (rare in XML) is shown only when its path was cleared by K2.
- **`syslog` is a generic key word.** The parser's own keys `syslog.host` and `syslog.program` were masked.
- **Masked word runs.** In samples a run of masked words separated by single spaces is one `<words:N>` (a
  45,000-character free-text event became 105,000 characters word by word); in templates it is `<words>`. A
  key=value value is never joined with the text after it, so text outside the pairs stays visible.
- **Key names stay in the stored profile (K6).** Samples keep keys as pieces, including JSON keys that are data
  (a user name as a key), as the key table always did; only `render` decides what leaves (`<key>` / `<key#N>`).
  Cost if wrong: the local `sources.db` holds such keys, as before Release 6; nothing more leaves.
- **Residual K2 risk.** A per-entity JSON key (an object keyed by user) in a source where one entity makes most
  events can pass K2. Mitigations: at least 10 events and 5% of the sample, every part a plain word, no part a
  sample value or name, and the repository is private. Cost if wrong: one such name in a private issue.
- **The leak check looks values up in batches** (`ValueSet.hits`, 500 per query) and filters generic candidates
  only on hits: bodies with samples are larger, and a laptop must not pay one SQLite query per candidate run.
- **Test change:** `test_company_key_replaced` counts distinct masked keys; samples and templates repeat them.

## Whole-branch review

- Fixed, critical: K2 counted occurrences, so one event with an array of 10 objects made a data key "structural".
  Keys now count the events that carry them (`test_one_event_cannot_make_a_key_structural`).
- Fixed, important: a free-text `<name@host>` was stored in the profile as a key (it never left: rendered `<key>`).
  Element names are keys only in XML events (`test_angle_brackets_in_free_text_are_not_keys`).
- Fixed, important: the leak check built every substring of each whitespace-free chunk; five compact JSON samples
  took 48.7 s and 440 MB. Shape tokens now end a chunk and each distinct chunk is looked at once: 0.04 s
  (`test_large_json_sample_checked_quickly`).
- Fixed, minor re-graded important (it is a leak class): words with digits (`web01`, `proxy02`) were kept in free
  text as generic words; a kept word has no digits now (`test_words_with_digits_masked`).
- **Ruling (important, not changed):** K2 shows a non-vocabulary word key (`sessions.someuser.count`) that 10+
  events and 5% of the sample carry and that is never a value or name of the sample. A user name used only as a
  key in a source one user dominates can pass. Kept as specified because parsers need real key names (the owner's
  point of Stage 9); in most logs a user name is also a value somewhere in the sample, which masks it. Cost if
  wrong: such a name in a private issue. If the owner wants it closed, the change is to mask non-vocabulary
  segments one by one (`sessions.<seg#1>.count`).
- **Owner, 2026-12-09: risks accepted.** "We assume those risks, private repo and we are not reporting malicious
  activity per se, just standard activity during a malicious time window." The K2 word-key ruling and the deferred
  minors stand; do not reopen them in later reviews.
- Deferred minor: a template near 5% of the sample can move in and out of the shape hash between runs and queue
  a comment each time.
- Deferred minor: the notes after the templates block (at most three short lines) are outside the size budget;
  the 5,500-character margin covers them.
