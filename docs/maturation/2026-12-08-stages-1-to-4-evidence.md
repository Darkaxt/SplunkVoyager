# Stage 1 to Stage 4 evidence (2026-12-08)

### Stage 1 evidence (2026-12-08)

- Tests: R1 and R7 in `tests/test_app_db.py` (WAL, concurrent writers, forced and locked write failures,
  atomic cookie replace, partial results). R2 and R3 in `tests/test_export_reliability.py` (expiry beyond
  `max_attempts`, the expiry cap, a crash between create and save, a fatal 400, a refused cancel kept until it
  goes through). R4-R6 and R8 in `tests/test_job_state.py` (concurrent job.json changes, a killed lock holder,
  stop of a runner killed mid-change, no in-place write fallback, no sleep loop on a torn read, store update on
  a copy).
- Full suite: 179 passed (pipeline-gate ticket 15ae31a5, 2:51). One earlier full run failed once:
  `test_gui_jobs` hit its 120 s wait while the host was at about 60% CPU from other work. The test passed alone
  (77 s) and in the next two full runs.
- R9 in the real UI: an isolated instance (scratch data paths, no Splunk) in Chrome. An empty base search
  reports inline. With the server stopped, the banner reads "Voyager can't be reached (last update ...)". The
  check found that the notice box showed empty while connected; fixed and rechecked.
- Review (one agent over 7e7fe0f..HEAD). Fixed:
  - The lock-file takeover could hand one lock to two owners. Locks are now operating-system locks on a held
    file (msvcrt/flock), freed when the holder dies. This also removes the 30 s wait after Stop kills a runner
    mid-change.
  - A refused cancel of a leftover job lost its marker.
  - One session's database error stopped the restore of the others at start.
  - Web writes shared one temp file name, and `update_investigation` was not locked.
- Refactoring assessment: the duplicated JSON state helpers in `jobrun.py` and `app/services/workbench.py`
  belong to A2 (Stage 3). No other consolidation is needed.
- Known residuals, accepted as rare:
  - A SIGBREAK that arrives while the runner itself is inside a job.json change makes its stop handler wait for
    its own lock and fail. The job then shows as interrupted, not stopped. On Windows, Stop is a hard kill, so
    the handler doesn't run.
  - If both the final status write and the mark-failed write of a query fail, the query stays "running" until
    startup recovery.
- Upgrade note for Release 1: runners started before the update still use the old lock files. Let running jobs
  finish, or restart them, after updating.

### Stage 2 evidence (2026-12-08)

- Tests: S1 and S4 in `tests/test_access.py` (no token gives 403 on API, settings, debug and userscript routes;
  a wrong token says to reinstall the userscript; the page cookie is HttpOnly and SameSite=Strict; the
  userscript flow with CORS preflight; cookies filed under the Origin's instance, not the body's domain; the
  account switch is a POST; DNS rebinding still refused with a token; a non-loopback bind needs the token
  everywhere and `?token=` redirects to the clean URL). S2 and S3 in `tests/test_secrets.py`. S5 in
  `tests/test_sinks.py`: `</script>`, quotes and `..` through the report pages, the vendored Payload
  Analyzer report (exactly its two script elements, CSP present), SPL quoting, values after `--`, relative times
  (`-7d@d`) as `--opt=VALUE`, the pivot graph copy command run through node, job-id and path containment, XLSX
  text cells.
- Tests no longer touch the checkout's `data/`: `create_app(data_dir)` moves the database and cookie folder
  too. The real `data/` was compared before and after the full runs: unchanged.
- Full suite: 206 passed (pipeline-gate ticket 7dd33bd5, 2:47), and 206 passed after the review fixes below (ticket 0c4017ec, 2:50).
- Found and fixed along the way: relative times starting with `-` were read as options, so the entity mapper
  and network jobs failed with them.
- Review (one agent over 0bd987d..HEAD): no critical or important defects. Fixed: the copy command left `@` and
  `,` unquoted (PowerShell splat and array syntax); `?token=` stayed in the address bar and history; the README
  now says the token stops web pages, not local programs, and that the signature check covers the newest
  commit (`git verify-commit` on the tip, as the reviewer noted).
- The Payload Analyzer report builder (vendored 1.9.6) was already safe; no upstream change.
- Refactoring assessment: no consolidation needed. The cookie handling now has one owner per concern
  (`cookie_crypt.py` at rest, `session.py` files, `database.py` rows) and the HTML embedding goes through
  `htmlsafe.py`.
- Open owner questions, outside S1-S5: CSV formula injection in the auth and pivot CSV exports (a value starting
  with `=` runs in Excel; the usual fix prefixes `'`, which changes values), and whether the no-caps rule also
  covers Voyager's own reports (network map 300 payloads, auth report 30/5 per account, pivot side panel 40/6).
- Residuals, noted for later stages: the userscript still sends a `domain` the server ignores; `setup.py` still
  reads `requirements.txt` (A4); non-text cookie values can't be DPAPI-encrypted; `monitors/session_monitor.py`
  has CRLF line endings.

Already shipped to main before this program (2026-12-08, 6a299e8 and a378b40): the Host check against DNS
rebinding, no cookies in API answers, one cookie file, the refresh crash, short-download notes, the zip handle
leak, the CRLF log tail, cached manifest counts, polling only while visible, and compact size samples.

### Stage 3 evidence (2026-12-08)

- Commits ef74e35..HEAD on `maturation`, one per finding (G1, G4, G3, G2/G6, G4/G6, G5 API, G5 page,
  G5/G7/U1, the mock fix, G8, then the review fixes below). Task plan: `docs/plans/2026-12-08-stage3-splunktego-canvas.md`.
- Tests: G1 in `tests/test_graph_store.py` (newest-first, oldest-first and twice give one graph; a reader during
  a commit sees the old graph; a search repeated or widened counts once; newer schema refused). G2 and G6 in
  `tests/test_transforms.py` (hostile values stay one quoted term, unknown kinds and placeholders refused, chain
  order, filters, depth limit). G3 and G4 in `tests/test_transform_job.py` (window-plan order, the quota hold
  released when live jobs are deleted, facts per window while later windows run, no raw file left, a killed and
  resumed job doesn't double-count). G4 extraction in `tests/test_graph_extract.py`. G5 in
  `tests/test_graph_routes.py` (token, escaped hostile labels, since/304, cluster paging, node details with
  provenance) and `tests/test_graph_view.py` (clusters over shared hubs). G7 and U1 in
  `tests/test_graph_legacy.py` (a Release 1 entity-mapper case opens, imports without any file changing,
  resumes an interrupted import, a second import is refused; sanitised export with hostile values). Release 1
  exports resume through the unchanged manifest (version 1) in `tests/test_export_reliability.py`.
- G8 (`tools/measure_transform.py`, mock Splunk, 200,000 events, pipeline-gate): after the review fixes (ticket e67172fc): transform done in 70.8 s; server 56.4 MiB at start, 56.8 MiB peak, 78.1 MiB idle after the page's full read; job process peak 215.1 MiB; total peak 271.9 MiB. Target (under 1 GiB working, under 200 MiB idle) met. The page's full read now shows 301 entities, 300 relations and 303 clusters: each of the 300 domains' ~97 URLs link only to the seed and that domain, so I3 folds them (before I3: 29,374 entities, 58,446 relations, 3 clusters, 92.0 s, total peak 272.2 MiB, idle 79.3 MiB, ticket 3f6a3bc3). The stored graph is the same; only what the page draws changed.
- Full suite: 250 passed, 1190 subtests (pipeline-gate ticket bf973aa3, 3:21), after the review fixes. The
  real `data/` was listed before and after: unchanged. An earlier full run (ticket aa7f56ec, 239 passed, 2
  failed) found that the mock Splunk's new transform branch also answered the entity mapper's searches; fixed
  in da44915. The full suite was not run during Tasks 1-8, which let that regression through to the closure run.
- Real browser (Claude in Chrome, isolated harness: scratch data, mock Splunk, 127.0.0.1:5077): facts arrive
  newest window first during a transform; right-click transforms; side panel with provenance and "Open in
  Splunk"; a 120-member cluster paged onto the canvas 50 at a time; a Release 1 case imported from its button;
  Export and Export sanitised. After I3: a cluster shared by two hubs draws one edge to each, and its members
  join the canvas linked to both (105 edges for 50 members, no console errors). Fixed during the check: the
  empty-canvas overlay ignored `hidden`, label halos were unreadable under a dark-mode extension, and expanded
  clusters settled into a lattice.
- Review (one agent over ef74e35..8096a2e), re-graded by effect. Fixed, each with a test seen failing first:
  - C1: counts were summed across searches, so running a transform again, or over a wider range, doubled them.
    `test_repeat_run_counts_once`, `test_reverse_seen_with_is_one_relation`, `test_two_seeds_one_pair`.
  - C2: an interrupted Release 1 import counted as done. `test_interrupted_import_resumes`.
  - I4: the import held every event hash in a Python set and re-read each pull once per seed value.
    `test_shared_pulls_count_once`; hashes now live in a temporary SQLite table.
  - I3: only degree-1 leaves were clustered, so a machine's group or a two-hop's second step drew hundreds of
    shared neighbours one by one. `test_shared_neighbours_cluster`, `test_incremental_feed_reports_whole_group`.
  - I5: importing the app bound a log file handler to the real `data/logs` (pytest's logging plugin hid it;
    plain unittest wrote there). `test_no_file_handler_into_real_data`, `test_log_to_file_once`.
- Rulings (each with what it costs if wrong):
  - Task 1: the windows table's change column is `version` (the plan said `done_version`): one name for the
    change counter. Cost: a rename migration.
  - Task 3: with a quota, at most one new search per poll, and only while this run's jobs use less than the
    margin (a job's size is unknown before it runs; the overshoot is at most one job). Cost: a slower ramp-up.
  - Task 4: SPL templates take values only through `{terms}` and `{field:NAME}`; anything else is refused.
    Cost: in-house transforms needing other shapes wait for a new placeholder.
  - Task 4: tests and code were written together, RED not observed; the tests were checked by reading that they
    pin the quoting.
  - Task 5: a machine's next frontier is read back from `graph.db`, so a resumed machine computes the same next
    step; values are searched in groups of 40 (one exporter child per group), none dropped. Cost: one more
    query per step.
  - Task 6: clusters span all runs (the plan said per run). The degree-1-only rule of Task 6 is superseded by
    the I3 fix. Cost: the feed is incremental, so a cluster changed by a later run shows its new size when the
    page next reads it.
  - Task 6: the `graph.db` opening helper is in `app/routes/workbench.py` (it only maps HTTP errors); every
    response now has `X-Content-Type-Options: nosniff`.
  - Task 7: the page route is in `workbench_bp` (the plan said `views.py`); the running indicator is the
    `X-Graph-Running` header, also on 304. `test_graph_page_serves` was written after the route (RED not
    observed). The first harness run appended about 59 KB of its own log lines to the real
    `data/logs/splunkvoyager.log`; no secrets, truncated back to its prior 5,611 bytes; the cause is fixed by I5.
  - Task 8: the Release 1 import runs as a transform-locked job, not inside the request (pulls can be GBs).
    Cost: a slower first view of small cases.
  - Task 8: untyped Release 1 seeds take the kind the extractor reads for the whole value, else `account`
    (Release 1 stored no kind). Cost: an unusual seed is drawn as an account.
  - Task 8: each seed counts as present in its own pull's events, even where the extractor can't see it.
    Cost: a relation inferred from a search hit that the raw text doesn't show.
  - Task 8: a second import returns 409; the case files are never modified (the transform lock file aside,
    which is app state).
  - Task 8: legacy windows span the observed event times with an empty SPL hash (Release 1 kept no SPL), so
    imported provenance has no "Open in Splunk" link; after I4 there is one window per pull folder.
  - Task 8: the Import button, Export links and the empty-canvas import hint were added (G5: Release 1 cases
    open on the page).
  - Final, C1: a relation's count is the largest over its searches (a search is one run and SPL hash; its count
    is the sum over its windows); first and last span every search; `seen-with` is one relation for both
    directions. This revises G1's "count = sum" to keep G1's own acceptance (ingest repeated gives one graph).
    Cost: two different searches with disjoint evidence show the larger count, not the sum.
  - Final, I3: a cluster is the values of one kind linked to exactly the same hubs (each with more than 50
    links) and nothing else; a value linked to more than 8 hubs stays a node. Cost: a group spread over hub
    sets that differ by one entity is not folded.
  - Final, declined to judge by the reviewer: the sanitised export keeps first/last timestamps and relation
    kinds (needed for timelines, no identifiers; cost: timing correlation with an outside timeline), stands.
    Untyped seeds default to `account`, stands (above). Helper and route placement: structure only, stands.
    G8 numbers were not rerun by the reviewer: rerun after the fixes (above). `spl_quote`, `variants` and
    `redact` are older helpers outside the diff, covered by Stage 2's tests, stand. The layout `settle()`:
    browser-checked, stands.
- Deferred minors (from the review):
  - The quota bookkeeping is empty on resume (the first poll may submit over the margin), and it isn't shared
    across investigations (two transforms at 1,500 MB each pass 2 GB).
  - A relation that drops to count 0 can leave an end node with no edges; hub degrees count empty relations.
  - `view.feed` reads degrees outside the `changes_since` snapshot.
  - `start_machine` ignores a requested earliest/latest.
  - `legacy.importable()` lists the case folder on every 2 s poll.
  - Entity attributes are never written (G1's attributes are always `{}`).
  - A queued transform whose runner died stays queued, so the page keeps showing "running".
- Tracked deferral: U1's "each stored format carries a version" holds for `graph.db` (`schema_version` 1, newer
  refused) and the export manifest (version 1); the investigation and job JSON still have no version field.
  Stage 3 changed neither format. Destination: Stage 5 (A2 consolidates those helpers): add the field, read a
  missing one as Release 1. Verify: a test opening Release 1 fixtures through the new readers.
- U1 for this release: no stored format changed, nothing is migrated; `graph.db` is new; settings gain
  `transforms_dir` and `splunk_quota_mb` (default 1,500). The import is optional and deletes nothing.
- Refactoring assessment: `extract.fold()` is shared by transform jobs and the import; `store.totals()` is the
  one aggregation behind the store, the export and the view. The duplicated JSON state helpers in `jobrun.py`
  and `app/services/workbench.py` stay with A2 (now Stage 5). No consolidation stage is needed.

### Stage 4 evidence (Release 2.1 part, 2026-12-08)

- Q2 shape tokens and profiles: `tests/test_sources_shape.py`. Q3 default-deny anonymiser and leak check:
  `tests/test_sources_anonymise.py` over the hostile fixtures (secrets, company keys, value-shaped and data keys,
  syslog, Windows XML including a realistic 4624, free text). Q7 saved-log analysis to the local outbox:
  `tests/test_sources_saved.py` (200,000 events under a 64 MiB traced peak; case files unchanged; routes need
  the token; outbox API carries no real names).
- Full suite (pipeline gate): 273 passed, 1221 subtests. Real `data/` unchanged before and after.
- Browser check on an isolated copy (127.0.0.1): the button ran the job to "done"; the Sources page listed three
  pending reports; a body held shape tokens and generic keys only; the pseudonym table showed real names
  locally; Discard worked.
- Whole-branch review: 3 Important findings fixed by test (Windows XML false blocks, unbounded keys, value table
  on C:), 6 minors deferred in the plan ledger. Q1, Q4-Q6 and the rest of U1 remain for Release 3.

### Stage 4 evidence (Release 3 part, 2026-12-08)

- Q1 profiler: `tests/test_sources_profiler.py` against mock Splunk (inventory, unparsed first, refresh skip,
  quota margin passed to the exporter, results deleted, app job and weekly tick, route needs the token).
- Q5 settings and secrets: `tests/test_sources_settings.py` (DPAPI store, secrets never returned by a route or
  page, proxy URL without credentials, Test connection through an authenticated proxy).
- Q4 posting: `tests/test_sources_github.py` against a mock GitHub with a Basic-auth forward proxy: new issue
  then comment, marker dedup, a 170,000-character body split and joined back exactly, Retry-After within and
  over the 900 s cap, the pause between creations, 407, an unreachable proxy, a reply echoing the token (no
  secret in the outbox, reasons or logs), the jobs posting only with `--post`, a failed post leaving the job
  done; after the review, a deleted issue, a half-done post and a shape refreshed during a post.
- Q6 coverage: `tests/test_sources_coverage.py` (event weighting, last runs, ranking with and without
  per-sourcetype parsed counts, empty install, unreadable databases) and the `/coverage` route.
- U1: no stored format changed. `secrets.json` is versioned and refuses a newer version; new settings have
  defaults; window summaries gain an optional `parsed_sourcetypes` that older readers ignore and the coverage
  page does without. The deferral of investigation and job JSON versions to Stage 5 stands.
- Full suite (pipeline gate): 309 passed, 1221 subtests. Real `data/` unchanged before and after.
- G8 (pipeline ticket 009ed581): 200,000 events in 65.1 s; server 55.8 MiB at start, 78.4 MiB idle; job peak
  218.9 MiB; total peak 275.1 MiB (target met, as at Stage 3). A first run read 247 MiB at start because the
  tool counted its own process, which holds the mock's events, as the server when given `--scratch`; fixed.
- Browser check on the isolated copy: Settings' Source reporting section (Release 3 Task 5), the Sources page
  with the outbox and "Post pending now" disabled while posting is off, and the Coverage page empty state.
  "Profile sources now" and "Test connection" were not clicked: they would contact the configured hosts.
- Whole-branch review (one agent over ca65ac5..b8d9f5e): 0 Critical. Fixed by test: a deleted issue stopping
  every later post, a half-done post making a duplicate issue, a shape refreshed during a post marked posted
  unsent, and the "Post reviewed reports" label (there is no review step). Deferred minors in the plan ledger:
  403 secondary limits without headers read as a permission error, `/api/sources/test` 500 on a newer
  `secrets.json`, `tstats` for the inventory, a failed post un-blocking a refreshed entry until the next run.
- Refactoring assessment: `github.py` replaced the Task 5 urllib client instead of keeping two; the profiler
  and the structure job share the shape, anonymiser and posting code. Job-state helpers remain for A2 (Stage
  5). No consolidation stage is needed.

