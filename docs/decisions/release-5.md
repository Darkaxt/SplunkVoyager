# Release 5: implementation ledger (Stage 8)

The executor's ledger, kept as written: task completions, every ruling (`Ruling:` lines, with what each costs if wrong), the final review's fixes and its deferred minors (`minor (deferred)`).

## stage8-tests-ux-docs

# SDD ledger — plan: docs/plans/2026-12-09-stage8-tests-ux-docs.md
Spec: docs/MATURATION.md T1-T3, A5, U1 (+ the Stage 5 A1/U1 by-path bootstrap deferral). Authorization: owner goal "Finish everything that is planned so tomorrow when I start working in the corporate laptop there are no surprises of features still missing" (2026-12-09); inline execution.
Pre-flight: T3 produces bridge.seen/state/keepalive_open consumed by T4 (keepalive in the investigation payload) — same names in both tasks, no conflict. T2 moves tests that T1/T3/T4 do not edit except tests/test_package_layout.py (T1 only). No other shared interfaces.
Task 3: Ruling: main already shipped userscript 0.6 (6abc7be: @updateURL, per-port token cookie) — the state report goes into 0.7, and a 0.6 script (no `script` block) is the "old script" case the plan gave to 0.5 — cost if wrong: one version string.
Task 1: Ruling: the by-path bootstrap is removed while a machine could in theory still run a live Release 4 runner across a direct 4->5 update (the updater has no running-job guard) — the deferral is assigned to this stage, and the failure is recoverable: that step fails with ModuleNotFoundError and Resume runs it under the Release 5 jobrun, which rewrites it to -m — cost if wrong: one failed step to resume.
Task 1: complete (commit 197962c, tests: test_package_layout test_job_state test_transform_job → 27 passed, 5 subtests; RED: 5 sys.path edits found)
Task 3: complete (commit 68a3c65, tests: test_bridge test_access -> 19 passed, 4 subtests; isolated harness page check: current/old/never-seen rows and reinstall banner render)
Task 4: Ruling: the instrumented-module test is an AST check that each of the ten step modules calls progress.stage, plus one runtime run (attack_store update on the ring fixture writes an "Attack store" stage); running every module on fixtures would need Splunk-shaped fixtures for each — cost if wrong: a call placed on a dead path passes the AST check (the harness and the runtime case cover the common path).
Task 4: Ruling: investigation_etag also hashes bridge.keepalive_open() — the plan put keepalive in the payload only, and a cached 304 would hide the banner flipping — cost if wrong: one extra 200 when a keep-alive tab opens or closes.
Task 4: Ruling: job_status gives elapsed at answer time and the page keeps the clock running from it (data-since + 1 s timer) — a 304 answer otherwise freezes it — cost if wrong: none beyond a client clock drift of seconds.
Task 4: Ruling: progress.stage skips a write identical to its last one and names its temp file per process and thread (the slice loop reports every 2 s; the stream's refresh thread reports beside the pull) — cost if wrong: none.
Task 4: Finding: the Bash tool heredoc turns a doubled backslash into one (cause of the Stage 8 escape slips); patch scripts now use chr(92).
Task 4: complete (commit 49ec167, tests: test_progress (10 tests) RED(ImportError)→GREEN; 26 affected files → 180 passed, 27 subtests; isolated harness: banner shows while running without keep-alive, row "Payload analysis: slices (3/8) · 12m 25s" ticking)
Task 5: Ruling: docs half first (commit 9d5ef85; test_docs_paths RED on the old notes → GREEN, 50 paths), lint after Task 2 is integrated — the lint fixes touch test files the Task 2 agent is moving — cost if wrong: none (order only).
Task 5: lint RED: 64 findings (51 F401, 11 F811, 2 E402). Non-test fixes committed in 57c78da (ruff --fix for F401/F811 after checking that no test patches or module re-exports reach the names; the two E402 imports moved to the top, none had to follow code). 16 findings in tests wait for the Task 2 integration. test_lint RED without config, test_ruff_is_configured passes now.
Task 5: Ruling: ruff is installed in venv only (optional `dev` group); test_lint skips with the reason where ruff is absent (the corporate laptop) — cost if wrong: lint is not enforced on a machine without ruff.
Task 2: complete (delegated agent, commits 8b7b3e8..7b0db54 cherry-picked from stage8-t2; verified: test_voyager.py collected 29 → split files 29, class bodies identical; 26 mutation REDs + 1 real RED; agent full suite 530 passed, 1450 subtests)
Task 2: Ruling: fixed a production bug found by the new tests: the SQL console accepted ATTACH DATABASE '<path>' (created a file anywhere); connect_ro denies ATTACH by a SQLite authorizer — cost if wrong: an attached-store feature would need another connection.
Task 2: Ruling: test_gui_jobs (failing at baseline: unclosed export response locked the zip on Windows) closes the response and restores SPLUNK_COOKIE with patch.dict — no assertion changed — cost if wrong: none.
Task 2: Ruling: plan() builds no SPL; pinned plan() windows/masking/hash, Splunk.create's request with a common.spl_quote value, and an spl_quote table — cost if wrong: an SPL builder elsewhere stays unpinned.
Task 2: Ruling: summary2 without store: a pre-ring store answers 409, a run without attack.db answers 404 (current behaviour) — cost if wrong: one assertion.
Task 2: Ruling: Payload Analyzer sanitized values = credential `masked` and callback `display`; callback `value` keeps user:password@ (attack store's documented design), pinned — cost if wrong: masking `value` is a product change.
Task 2: Ruling: split files keep the usual ROOT/sys.path header; voyager_helpers holds ROOT and _count_rows — cost if wrong: none.
Task 5: complete (commits 9d5ef85..HEAD; ruff check clean; tests: test_lint, test_docs_paths and the 10 lint-touched files → 107 passed, 73 subtests)
Closure: full suite 1 failed (test_settings_env: progress.py read os.environ directly, a Task 4 slip) → fixed: VOYAGER_STAGE_FILE registered in voyager_settings.ENV and the README, progress uses env(); test_settings_env RED (the suite run) → GREEN
Final review: fresh Opus reviewer (a3a1afc..85ef0a6): 0 critical, 2 important, 7 minor; "With fixes".
Final: fixed I1 keep-alive warning ignored the investigation's instance — test_progress::test_keepalive_of_another_instance_does_not_count + test_bridge::test_keepalive_of_one_instance RED→GREEN, suite 562/562
Final: fixed I2 a tab on an origin no longer configured never led to "reinstall" — test_bridge::test_a_refused_origin_is_not_recorded + test_a_refused_preflight_asks_for_a_reinstall RED→GREEN, suite 562/562
Final: Ruling: I2 recorded in the origin guard (a refused preflight or post to /api/receive_cookies that carries or asks for the token header), not in the route as the reviewer proposed — a browser's fetch preflight is refused before the route runs, so the route never sees it — cost if wrong: a web page faking such a preflight can make Settings show the Reinstall hint (only the time is kept).
Final: fixed (re-graded minor→important: an overnight runner could die at a step boundary) jobrun unlink of a stage.json the server holds open — test_progress::test_a_locked_stage_file_does_not_stop_the_job RED→GREEN, suite 562/562
Final: fixed (re-graded minor→important: the stage line showed wrong progress on every resumed import) mapper_store counts folders already read — test_mapper_stream::test_resumed_read_counts_the_folders_already_read RED→GREEN, suite 562/562
Final: fixed (re-graded minor→important: documented commands failed, A1) five module usage lines now `python -m voyager.<module>` — test_package_layout::test_usage_lines_start_modules_with_m RED→GREEN, suite 562/562
Final: fixed (re-graded minor→important for its unescaped values) stage done/total are integers or null in job_status — test_progress::test_stage_counts_are_numbers_only RED→GREEN, suite 562/562
Final: Ruling: the stage line stays inside the jobs table's existing innerHTML template (text escaped, counts now integers only) instead of DOM methods — it is one cell of a template the table already renders that way — cost if wrong: a later field added to that cell unescaped.
Final: Ruling: VACUUM INTO in the SQL console was already refused by the ATTACH authorizer (the new test passed at once); kept as a pin — cost if wrong: none.
Final: minor (deferred): the keep-alive banner also shows while only local jobs run (attack store build, legacy import), which need no Splunk session.
Final: minor (deferred): progress.stage drops a one-off stage when os.replace fails on a reader's open handle (Windows); the next stage overwrites it.
Final: minor (deferred): unneeded `# noqa: E402` on top-of-file progress imports (attack_store, network/report, network/runner, network_stream), double blank lines where the bootstrap blocks were, `saved ={` spacing in tests/test_webapp.py.

## Release 5.1

Fixes for shapes issue 1 (reported from the field) and the three minors deferred above.

5.1: fixed shape.fields csv.Error on a line break in an unquoted field (stopped Profile sources) — test_sources_shape::test_a_multi_line_csv_event_never_fails RED (the reported csv.Error)→GREEN
5.1: Ruling: no catch-all around each event in the profiler — fields() is made total for every format instead (json/xml already caught their parse errors), so a real bug still shows — cost if wrong: another malformed format could stop a run until fixed.
5.1: fixed every post refused with 422 — the existing-issue lookup used the search API, which answers 422 to a token that may read the repository but not search it; issues are now found by listing /repos/{repo}/issues (paged by 100, state=all, oldest first, pull requests skipped, once a run and only when needed) — test_sources_github::test_existing_issues_found_without_the_search_api RED (all 12 posting tests failed against a search-refusing mock)→GREEN
5.1: Ruling: the mock now refuses the search API with GitHub's real 422 body, so no future code can depend on search — cost if wrong: none for posting; a search-based feature would need its own mock switch.
5.1: Ruling: cause inferred, not observed on the corporate token — reproduced with a token that cannot search a repository (identical 422 "cannot be searched"); the 422 now logs GitHub's reason, so a different cause would name itself on the next run — cost if wrong: posting still fails, but the log says why.
5.1: fixed a 422 logged only "GitHub refused the body" — the stored reason now carries GitHub's message and errors (control characters removed, token and proxy credentials replaced by [hidden], at most 300 characters) — test_sources_github::test_a_refused_request_says_why RED→GREEN
5.1: fixed minor: keep-alive warning while only local jobs run — job_status needs_session (a remaining step whose argv has --base before any "--") — test_progress::test_only_steps_that_search_splunk_need_a_session RED→GREEN
5.1: fixed minor: a one-off stage dropped when os.replace meets a reader's handle — one retry after 50 ms — test_progress::test_a_stage_survives_one_refused_replace RED→GREEN
5.1: fixed minor: needless noqa and doubled blank lines removed (ruff clean; the noqa in mapper_store and pivot_graph stay, they are needed); the `saved ={` spacing was already gone.

5.1: Final review: fresh reviewer (a815683..bbb43d8): 0 critical, 0 important, 7 minor.
5.1: minor (deferred): github._reason and issue_numbers trust GitHub's JSON shape (a non-list `errors` or a row without `number` would raise outside PostError and end that posting run).
5.1: minor (deferred): a very short proxy user/password masked in a reason mangles the reason text; URL-encoded secrets are not masked (GitHub does not echo them).
5.1: minor (deferred): test gaps: listing page numbers / exactly 100 issues, the `known` sync on the deleted-issue and create paths, a failing listing, proxy secrets in 422 reasons, the csv.Error branch (a field over 131072 chars), needs_session after the search step.
5.1: minor (deferred): mock_github has a duplicate issues-path match and does not cap per_page.

## Release 5.2

5.2: owner (2026-12-09): "it only needs the session token" — reloading every tab to clear a version warning is too much. bridge.state: "reinstall" only when a seen script's @match list lacks a configured instance, or a refused origin posted recently; an older version is "update_available" (information) — test_bridge::test_an_older_script_that_delivers_the_session_needs_no_reinstall RED→GREEN
5.2: Ruling: a script whose instance list is unknown (before 0.7) counts as covering the instances (it posts, so it runs there); one that also covers removed instances is fine (superset) — cost if wrong: an old script missing a newly added instance is flagged only by that instance staying "never seen".

