# Stage 4: source reporting, implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans (the owner's chosen method for this
> program: native execution, one final review agent). Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn the logs Voyager sees into shape-only, anonymised descriptions of each sourcetype: first from the
logs an investigation already holds, then from a quota-aware Splunk profiler, kept in a local outbox and posted
to the owner's private repo only when he turns posting on.

**Architecture:** A new package `voyager/sources/`: `shape.py` (tokens, format, per-sourcetype profile),
`anonymise.py` (key-name test, pseudonyms, issue body, final leak check), `store.py` (`data/sources/sources.db`:
pseudonym key, profiles, outbox), `saved.py` (events already saved in an investigation), `profiler.py` (the Splunk
profiler job), `github.py` (posting). Secrets go in `voyager/secrets.py` (`data/secrets.json`, DPAPI). Jobs run
through `jobrun.py` like every other job.

**Tech Stack:** Python 3.11 standard library, `requests` (already locked), SQLite, Flask pages, plain JavaScript.

**Spec:** `docs/MATURATION.md` requirements Q1-Q7 and U1; design `docs/SPLUNKTEGO_DESIGN.md` ("Shape-only issues",
"Coverage and the phase b gate").

## Global Constraints

- AppLocker: Python only, stdlib plus `requirements.lock`; no new dependency.
- Nothing leaves the machine except through the anonymiser, and only to the configured proxy and `api.github.com`.
- Default-deny: only shape tokens from the fixed vocabulary and key names passing the key test are emitted.
- Posting is off until the owner turns it on (`posting_enabled`, default False); every body goes to the outbox first.
- The GitHub token and proxy password: paste-only, DPAPI under `data/`, never returned by any API, never in a URL,
  log line, exception text or job log.
- Splunk searches stay under the G3 quota margin (`splunk_quota_mb`), one profiling search at a time, results
  deleted on Splunk after download.
- No caps: profiles and issue bodies are never truncated; long bodies split across comments (GitHub's limit 65,536
  characters; split at 60,000 on line boundaries).
- Public repo: no corporate names, sourcetype names, proxy host or data in code, tests or docs. Fixtures use
  `example` names and documentation IP ranges.
- U1: no existing stored format changes; `sources.db` and `secrets.json` are new and carry a version.
- Tests never touch the checkout's `data/`; everything takes a data directory. Tests run through pipeline-gate; LF endings.

## Review Focus

1. A value that is also used as a key somewhere in the sample (`user=admin ... admin=1`): the key must not be
   emitted. Test `test_value_shaped_key_dropped` (Task 2).
2. JSON whose keys are data (`{"203.0.113.9": 4, "jdoe": {...}}`): keys become `<key#N>`, never the text. Test
   `test_json_data_keys` (Task 2).
3. A body that would exceed 65,536 characters (thousands of keys): split into issue plus comments, nothing cut,
   every key present once. Test `test_long_body_split_not_cut` (Task 6).
4. A proxy that answers 407, or a network error whose message holds the proxy URL with its password: the page
   shows "proxy credentials rejected" / a category, and no secret appears in the outbox, job log or response.
   Test `test_secrets_never_in_errors` (Task 6).
5. A saved investigation of several GB: the structure job streams events and keeps per-sourcetype state bounded
   (reservoir of 1,000 events per sourcetype), memory stays under 300 MiB. Test `test_saved_profile_bounded`
   (Task 3) on 200,000 generated events.

---

### Task 1: Shape tokens and profiles (Q2)

**Files:** Create `voyager/sources/__init__.py`, `voyager/sources/shape.py`. Test `tests/test_sources_shape.py`.

**Interfaces:**
- Produces: `token(value: str) -> str` (one of `TOKENS`); `TOKENS` (frozenset of allowed token patterns as
  regexes); `detect_format(raw: str) -> str` in `("json", "kv", "csv", "syslog", "xml", "text")`;
  `fields(raw: str, fmt: str) -> list[tuple[str, str]]` (key, value; free text gives none);
  `class Profile` with `add(event: dict)` (keys `_raw`, `_time` optional) and `to_dict() -> dict`:
  `{"events", "formats": {fmt: n}, "keys": {key: {"n", "tokens": {tok: n}}}, "length": {"min","p50","p95","max"},
  "timestamps": {tok: n}, "lines": {"min","max"}}`. Keys here are still real; Task 2 anonymises them.

- [ ] **Step 1: Tests.** `test_tokens`: `198.51.100.23`→`<ipv4>`, `2001:db8::1`→`<ipv6>`, `12345`→`<int:5>`,
  `-3.5`→`<float>`, `a`*40 hex→`<hex:40>`, a UUID→`<uuid>`, `2026-12-08T10:00:00Z`→`<ts:iso8601>`,
  `Dec  8 10:00:00`→`<ts:syslog>`, `1796731386`→`<ts:epoch>` only when within 2001-2100 else `<int:10>`,
  `jdoe@example.com`→`<email>`, `https://x.example/p?q=1`→`<url>`, `cb.attacker.example`→`<domain>`,
  `C:\Windows\x.exe`→`<path:win>`, `/var/log/x`→`<path:unix>`, `allowed`→`<word>`, `Allowed`→`<Word>`,
  `two words here`→`<words:3>`, `""`→`<empty>`, anything else→`<text:L>` with L the length bucket
  (`1-8`, `9-32`, `33-128`, `129+`). Every output matches `TOKENS`. `test_formats`: one fixture line per format.
  `test_profile`: 3 kv events give keys with token counts, length stats and timestamp tokens.
- [ ] **Step 2:** Run; expect ImportError.
- [ ] **Step 3:** Implement. `fields`: JSON flattened with dotted paths (lists as `[]`), kv by
  `(\w[\w.\-]*)=("[^"]*"|\S*)`, CSV only when the line has 3+ commas and a header is unknown: columns `col1..N`,
  XML by element/attribute names, syslog: header tokens then the kv of the message.
- [ ] **Step 4:** Run; PASS. **Step 5:** Commit "Q2: shape tokens, format detection and per-sourcetype profiles".

### Task 2: Anonymiser and issue body (Q3)

**Files:** Create `voyager/sources/anonymise.py`, `voyager/sources/keywords.txt`, `voyager/sources/store.py`.
Test `tests/test_sources_anonymise.py` with fixtures in `tests/fixtures/sources/hostile/*.log`.

**Interfaces:**
- Consumes: Task 1 `Profile.to_dict()`, `token`, `TOKENS`.
- Produces: `open_sources(data_dir) -> SourcesStore` (`data_dir/sources/sources.db`, `schema_version` 1; tables
  `meta`, `profiles(pseudonym, kind, profiled_at, source, shape_hash, profile_json)`, `outbox(id, pseudonym,
  action, body, status, reason, created, posted_at, issue)`); `SourcesStore.pseudonym(kind, name) -> str`
  (`kind` in `index|sourcetype|source`; `"st-"`/`"ix-"`/`"src-"` + first 10 hex of HMAC-SHA256 with a random
  key created once and kept DPAPI-protected in the meta table); `key_ok(key: str, values: set[str], extra: set[str]) -> bool`;
  `render(pseudonym: str, profile: dict, splunk_says: dict | None, values: set[str], names: set[str], extra: set[str]) -> str`
  (Markdown body starting with `<!-- splunktego:<pseudonym> -->`); `leaks(body: str, values: set[str], names: set[str]) -> list[str]`
  (categories found, empty when clean); `class Blocked(Exception)`; `anonymised_body(...)` = render then leaks,
  raising `Blocked(categories)` on any hit.

- [ ] **Step 1: Tests**, hostile fixtures: secrets (`password=Hunter2Secret`, `Authorization: Bearer eyJ...`),
  IPs, user and host names, a company string inside key names (`examplecorp_user_id=7`), values shaped like keys,
  JSON with data in its keys, a sourcetype named `examplecorp:fw`. For each: `test_no_fixture_value_in_body`
  (no value of length ≥ 3 from the sample and no real index/sourcetype/source/host name appears in the body,
  case-insensitive), `test_value_shaped_key_dropped`, `test_json_data_keys`, `test_company_key_replaced`
  (`examplecorp_user_id` → `<key#N>`), `test_pseudonym_stable` (same name, same store → same pseudonym; another
  store key → different), `test_leak_check_blocks` (a body with a planted sample value raises `Blocked`).
- [ ] **Step 2:** Run; expect failures.
- [ ] **Step 3:** Implement. Key test: 1-40 chars, `^[A-Za-z_@][A-Za-z0-9_.\-@\[\]]*$`, at most 2 digits, split
  into segments on `_ . - [] @` and camelCase; every lowercased segment in `keywords.txt` (generic field-name
  words: src, dst, user, action, status, bytes, port, proto, method, uri, agent, ...) or the owner's
  `shape_key_words` setting; and the key is not equal to any value in the sample. Others become `<key#N>`
  numbered by first appearance. Splunk-says fieldsummary: field names through the same test; its
  `values`/`min`/`max` only as tokens; counts as numbers. Leak check: every sample value of length ≥ 3 matched
  as a whole word (`\b`-bounded, case-insensitive) and, for values with non-word characters, as a substring;
  every name as a case-insensitive substring.
- [ ] **Step 4:** Run; PASS. **Step 5:** Commit "Q3: default-deny anonymiser, pseudonyms and issue bodies".

### Task 3: Analyse the logs an investigation already holds (Q7), outbox page

**Files:** Create `voyager/sources/saved.py`, `voyager/sources/structure_job.py`, `app/templates/sources.html`,
`app/static/js/sources.js`. Modify `app/services/workbench.py` (job start), `app/routes/workbench.py` (routes),
`app/templates/investigation.html` (button), `app/templates/base.html` (nav link "Sources").
Test `tests/test_sources_saved.py`.

**Interfaces:**
- Consumes: Tasks 1-2.
- Produces: `saved_events(inv_dir) -> Iterator[dict]` over every raw event file the investigation holds
  (entity-mapper pulls `entities/seeds/*/raw/*` and `entities/groups/*/raw/*` through the readers `legacy.py` uses;
  network exports `network/*/export` parts through `network_feed`'s reader); each event keeps `_raw`, `_time`,
  `index`, `sourcetype`, `source`, `host`. `structure_job.main(["--inv", DIR, "--data-dir", D])`: streams the
  events, keeps one `Profile` plus a 1,000-event reservoir sample (values for the leak check come from all
  events' parsed values, kept as a set capped per sourcetype by hashing into a SQLite temp table, not memory)
  per sourcetype, then for each sourcetype writes the profile and one outbox entry (`action` "issue",
  `status` "pending" or "blocked" with the categories). `workbench.start_structure(slug) -> job id`.
  Routes: `POST /api/inv/<slug>/structure` (409 while running), `GET /sources` page, `GET /api/sources/outbox`
  (entries without bodies), `GET /api/sources/outbox/<id>` (body), `POST /api/sources/outbox/<id>/discard`.
  All behind the access token.

- [ ] **Step 1: Tests.** `test_saved_events_both_layouts` (a Release 1 case fixture plus a network export
  fixture); `test_structure_job_outbox` (fixture case → one pending entry per sourcetype, bodies carry the
  marker and no fixture value, the case files unchanged byte for byte); `test_saved_profile_bounded` (200,000
  generated events through the job in a subprocess under pipeline-gate's cap: finishes, one entry);
  `test_routes_need_token`; `test_outbox_api_has_no_secrets_or_names` (real sourcetype names absent from list
  and body responses).
- [ ] **Step 2:** Run; expect failures. **Step 3:** Implement; the button reads "Analyse log structure" and
  says no Splunk search runs; the Sources page lists outbox entries (pseudonym, status, reason, size) with
  "View" and "Discard", and a local-only table mapping pseudonyms to real names (rendered server-side, never in
  the outbox body).
- [ ] **Step 4:** Run; PASS; browser check in the isolated harness with a fixture case. **Step 5:** Commit
  "Q7: analyse an investigation's saved logs into anonymised structure reports".

**Milestone after Task 3:** full suite, `data/` unchanged, a short review agent over Tasks 1-3, then merge to
`main` as **Release 2.1** (owner's request 2026-12-08: needed for a live investigation). Release note: local
only, nothing is sent.

### Task 4: Splunk profiler (Q1)

**Files:** Create `voyager/sources/profiler.py`. Modify `app/services/workbench.py`, `app/routes/workbench.py`,
`sources.html`. Test `tests/test_sources_profiler.py` (mock Splunk gains `stats count by index, sourcetype`,
`fieldsummary` and `head` answers).

**Interfaces:**
- Produces: `profiler.main(["--data-dir", D, "--quota-mb", N])`: the inventory search
  `index=* earliest=-24h | stats count by index, sourcetype`, then per sourcetype, queue order: sourcetypes
  that transforms returned unparsed (window summaries in every investigation's `graph.db`, most events
  first), then by inventory count, skipping those profiled less than `profile_refresh_days` (7) ago; two
  searches each, one at a time, both through `splunk_export.py run` (one window, `--quota-mb`, results deleted):
  `index=* sourcetype=<quoted> earliest=-24h | head 1000 | fields _time _raw index sourcetype source host` and
  the same `| head 1000 | fieldsummary`. Profiles and outbox entries as Task 3; an unchanged shape (same
  `shape_hash`) adds nothing; a changed one adds an outbox entry with `action` "comment".
  `workbench.start_profiler() -> job id`; `POST /api/sources/profile`; a check every hour in the app starts it
  when the last inventory is older than 7 days and a Splunk session is active.
- [ ] Steps: tests first (queue order, refresh skip, quota flag passed, changed shape gives a comment entry,
  sourcetype quoted with `spl_quote`), RED, implement, GREEN, commit "Q1: quota-aware source profiler".

### Task 5: Secrets and the Settings section (Q5)

**Files:** Create `voyager/secrets.py`. Modify `voyager_settings.py` (`source_repo` "", `proxy_url` "",
`proxy_user` "", `posting_enabled` False, `coverage_target` 70, `profile_refresh_days` 7, `shape_key_words` ""),
`app/templates/settings.html`, `app/static/js/workbench.js`, `app/routes/workbench.py`. Test `tests/test_sources_settings.py`.

**Interfaces:**
- Produces: `secrets.set_secret(data_dir, name, value)`, `secrets.get_secret(data_dir, name) -> str | None`,
  `secrets.has_secret(data_dir, name) -> bool`, `secrets.clear_secret(data_dir, name)`; names `github_token`,
  `proxy_password`; file `data/secrets.json` `{"version": 1, "values": {name: protected}}`, owner-only.
  `POST /api/settings/secret` `{name, value}` (value never echoed; empty clears); `GET /api/settings` gains
  `secrets: {name: bool}`; `POST /api/sources/test` → `{ok, status, message}` from one `GET /repos/{repo}`.
- [ ] Steps: tests first (round trip, settings API never contains the token or password, the page HTML never
  contains them, clear works, `coverage_target` clamped to 50-95), RED, implement, GREEN, commit
  "Q5: Source reporting settings with DPAPI secrets".

### Task 6: Posting to GitHub (Q4)

**Files:** Create `voyager/sources/github.py`, `tests/mock_github.py`. Modify `profiler.py` and `structure_job.py`
(post after writing the outbox when enabled), the Sources page ("Post pending now"). Test `tests/test_sources_github.py`.

**Interfaces:**
- Produces: `GitHub(repo, token, proxy_url, proxy_user, proxy_password, base="https://api.github.com")`;
  `.find_issue(marker) -> int | None` (search `repo:<repo> in:body "<marker>"` then confirm in the body);
  `.create_issue(title, body) -> int`; `.comment(number, body)`; `post_pending(store, gh, pause_s=10) -> dict`
  (counts). Headers `Authorization: Bearer`, `Accept: application/vnd.github+json`,
  `X-GitHub-Api-Version: 2022-11-28`; proxies `{"https": proxy}` with the credentials quoted into the proxy URL;
  403/429 honour `Retry-After` (cap 900 s, then leave pending); 407 → "proxy credentials rejected"; any other
  failure → entry stays "pending" with a category reason; errors are mapped to categories, never `str(exc)`.
- [ ] Steps: tests against `mock_github.py` (marker dedup: existing issue gets a comment, unchanged shape posts
  nothing; `test_long_body_split_not_cut`; Retry-After honoured; `test_secrets_never_in_errors` with a planted
  token and proxy password checked against outbox, job log and API responses; posting disabled → nothing sent;
  a failed post leaves the job `done`), RED, implement, GREEN, commit "Q4: post shape issues through the proxy".

### Task 7: Coverage page (Q6)

**Files:** Create `voyager/sources/coverage.py`, `app/templates/coverage.html`. Modify routes, nav.
Test `tests/test_sources_coverage.py`.

**Interfaces:**
- Produces: `coverage(inv_root, last_n=20) -> {"runs": [{"inv","run","events","parsed","share"}], "rolling":
  {"events","parsed","share"}, "unparsed": [{"sourcetype","events","pseudonym"}], "target"}` from the window
  summaries in every investigation's `graph.db` (event-weighted over the last `last_n` runs). Page `/coverage`
  with the target from settings and the gap to it.
- [ ] Steps: tests first (weighting, ranking, empty install), RED, implement, GREEN, commit "Q6: coverage page".

### Task 8: Closure and Release 3

- [ ] G8 numbers unchanged (`tools/measure_transform.py`), full suite, `data/` unchanged.
- [ ] One review agent over the stage diff with this plan's Review Focus; fix pass by TDD.
- [ ] Ledger "Stage 4 evidence", refactoring assessment, Release 3 notes; secret scan; push; merge to `main`.
