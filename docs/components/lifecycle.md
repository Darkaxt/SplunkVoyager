# Investigation lifecycle service (`app/services/workbench/`)

Investigations, their jobs and the app's background ticks, for the web GUI (`app/routes/workbench.py`) and `run.py`.
Jobs run detached in `voyager.jobrun`; this package creates, queues, launches, stops and reports on them.

## Module map

| Module | Owns |
| --- | --- |
| `core` | `INV_ROOT`, `ROOT`, `PY`, `inv_dir`, state-file reads/writes (`_read`, `_write`, `_modify_job`), `_case_writer`, the Splunk instance and export arguments, step builders (`_report_step`, `_cred_step`, `_analysis_steps`, `_entity_progress`) |
| `jobs` | job creation (`_new_job`), the runner launch (`_spawn`: launch id, `_watch_runner`/`_record_runner_exit` early-exit observer), `start_job`/`_queue_job` (resume), `stop_job`, `delete_job`, `job_status`, busy checks (`_inv_busy`, `_busy_reason`, `_entities_busy`, `is_app_idle`), the rebuild queue (`start_rebuild`, `prepare_rebuild_job`) |
| `investigations` | list, create, open (`get_investigation`, `investigation_shell`), edit, delete, `impact` of destructive actions, the polling tags (`investigation_etag`, `workspace_etag`) |
| `summaries` | background page summaries (`_summary`), seed event counts, suggested entities, their caches and `_DB_CACHE_LOCK` |
| `findings` | a network run's findings for the page, the single findings worker process (`_pool`), legacy conversion |
| `network` | network runs: start, re-analyse, search again, extend, attack store and map export |
| `entities` | entity searches (map, recreate, extend), analyzers, removing values, the report job (`_report_job`) |
| `reports` | report freshness: `refresh_report(_async)` with bounded retries, `retry_report`, `report_status`, `COMPACT_FIRST` |
| `compaction` | the Compact job, recovery, `storage_info`, the automatic idle pass (`compact_idle_tick`, `_COMPACT_LOCK`, `_COMPACT_PASS`) |
| `sources` | the source profiler, poster and structure jobs, the hourly `profiler_tick`, `beacon_tick` and `digest_tick` |

## Rules

- A name lives in exactly one module. Other modules reach it through that module at call time (`_core.inv_dir`,
  `_jobs.job_status`); core helpers that no test patches are imported by name. Module-level state (caches, locks,
  events) is never copied.
- `__init__` re-exports the names other modules use, so `from app.services import workbench as wb; wb.X` keeps
  working for calls. A value that is rebound is read through its owner: `wb.core.INV_ROOT` (conftest sets it there).
- Tests patch a name in its owner (`mock.patch.object(wb.jobs, "_spawn")`, `wb.core, "inv_dir"`); the routes call
  the names tests patch for them through the owner too (`wb.core.inv_dir`, `wb.sources.sources_data_dir`). Patch
  the package only for names only the routes call: `get_investigation`, `refresh_report_async`, `start_rebuild`.
- Locking is unchanged by the split: every case write runs under `rebuild.admission` and `require_available`
  (`_case_writer`, `_new_job`, `_spawn`); page reads run under `rebuild.result_access`; compaction holds
  `storage_compact._InvCompactLock`; `_SPAWN_LOCK` serializes launches; one automatic compaction pass at a time
  (`_COMPACT_LOCK`).

## Rebuild replay (`voyager/rebuild.py`, #82)

- A confirmed rebuild validates every saved definition before it discards anything. When a definition cannot be
  proven it refuses and keeps everything, naming the blocker.
- Export-era network runs are pulled again **once, as a stream**: `pull/` gets the export's exact windows, query
  and app, and the endpoint comes from the original command. `low_memory` is not needed, which covers the 26 Nov
  jobs that have none. The original exporter, merge and old analysis are never re-created, so compaction has
  nothing to convert again. After success the job gets `meta.rebuild_transport`, and its historical argv stays as
  provenance. `rebuild.run_transport` is the one check both rebuild and `extend_network` use: the recorded
  command's transport, and a binding only when it is complete and sound (non-empty base/locale/app,
  `max_jobs >= 1`, `1 <= poll <= 3600`, `quota_mb >= 0`), matches the manifest's app and equals the recorded
  command. Anything else refuses; `extend_network` checks it before the manifest changes and uses current
  settings only for a run that recorded no transport at all. Every extension of a run, a converted export-era one
  included, must have pulled from that same transport.
- Export-era runs without a recorded endpoint/locale (25 Nov 14:00 shape) are refused, and so are CSV exports
  (manifest `format` or the argv's `-f`): a stream pulls JSON Lines only. Both refuse before any discard.
- An old in-flight mark with `legacy` plans is continued on the old path, never stranded.
- An owned pre-install `.convert` (no `.convert.json`, no `.convert-old`) is part of the discard. Its files come
  from Storage's `network_stream.convert_scratch(nd, verify_source=False)` and are deleted through the rebuild's
  own cursor. Its files are discarded only under a well-formed `source.json` marker (`{"source": <sha256>}`; file
  names alone prove nothing, and it need not match the export, since the whole run is pulled again). An unmarked
  stage, including what an earlier discard kept once its marker was gone, stays whole as unknown and never blocks
  the rebuild. Unknown files are kept and listed. Afterwards empty stage folders are removed; a linked one is kept and never stops
  the rebuild. A journal or
  `.convert-old` refuses the rebuild, and the journal is never touched. Standalone stage recovery is Storage's.
- Mapper steps are read in every recorded shape (`pivot_graph.seed_command`):
  - root `pivot_graph.py seed <case> <value>` until 30 Nov;
  - `seeds <case> <values...>` from 1 to 4 Dec;
  - `seeds ... -- values` by the root script and, since 9 Dec, by `-m voyager.pivot_graph`.

  A root `seed` job searched one value alone, so it never vouches for a group's stage (only `seeds` made
  groups). Single seeds started before variants were recorded (`pivot_graph.as_given`) are replayed as given. Window-size
  options absent before 1 Dec only partition the raw pull. A search with no surviving job or saved definition is
  left alone.

## Archive (`voyager/archive.py`)

- One action, Archive / Unarchive, on the investigation toolbar and on each row of the list. Archive asks the usual
  confirmation (`impact(slug, "archive")`); Unarchive asks nothing.
- Archive writes `"archived": {"at", "report_version", "token"}` into the case's `investigation.json` first
  (atomic, under the file's own lock only, never the case's admission: a rebuild inventory or a discard may hold
  that for long), then stops every job of the case through its own Stop and compacts it (`_after_archive`, in the
  background for the route). It never refuses because the case is busy.
- The stops target the job launches active when the flag was written (job id plus its queuing and start stamps),
  each only while the same archive (`token`) is still read positively: a late stop never touches a case unarchived
  or archived anew meanwhile, nor a job launched after that.
- A Stop whose processes have not exited after its wait keeps the job's pid and status, logs the survivors and
  says so (`stop_job` raises): "stopped" means the processes exited.
- Once every stopped job's processes have actually exited (the runner and its children, taken before the Stop;
  `psutil.Process` identity, not the number), no job is active and nothing writes the case, the case is compacted
  once through the existing Compact (`compaction.compact_archived`): the job id goes into the flag (`"job"`) before
  the job is launched, and that job alone passes the freeze. Unarchiving (or archiving anew) meanwhile cancels it.
  When it cannot start or fails, the flag keeps the case archived and the page shows it (`"compaction": "failed"`,
  with its reason); nothing reopens. A process still there after 30 s is shown on the flag (`"waiting"`) while the
  wait goes on. Every change to the record names its archive's token.
- At a start, `resume_archives` re-drives an archive cut short by the last stop, from the flag on disk: it stops the
  jobs still active and, when the compaction never started, waits for their exit and compacts.
- `archive.frozen(inv)` is the one guard. `rebuild.require_available` calls it, so every admission point refuses with
  `archive.REFUSED`: queue entry (`_new_job`), launch (`_spawn`), Resume (`start_job`), Rebuild, case writers
  (`_case_writer`), and the runner's claim at dequeue (a job queued before the archive ends `stopped` without
  running). The runner also checks it before each step, so a job that missed its Stop starts no further step and
  its follow-up jobs are refused at admission. Nor does it respawn a step that asks to reload on updated code.
- The routes refuse every changing request of an archived case before its handler runs (409, `archive.REFUSED`),
  except Stop, Archive, Unarchive, the workspace exports and deleting the case. Deleting goes through with its own
  confirmation and safeguards (`require_available(archived_ok=True)`: a rebuild, a discard or a compaction still
  refuses it). Reads (report, workspace, workbook, file links) are served as usual. Past a stopped rebuild's
  checkpoint, which bars the stores, the last standalone report (`incident_report.html` / `.md`) stays readable
  and linked (`archived_report`, the narrow #110 exception); the stores stay closed.
- Metadata edits (`update_investigation`) and the backfill's start-time update check the flag under the file's
  lock, at the write. The export packer (`pack_finished_windows`) and the page poll's report refresh (no thread is
  started) skip the case.
- The background work skips the case on the flag alone: the report refresh (`refresh_report`,
  `refresh_stale_reports`, the page poll's refresh), the automatic compaction pass, the digest tick and the GitHub
  poster (`post_pending(frozen=...)`: its digest stays pending until Unarchive). The report is not rewritten on a
  version bump while archived.
- The scoped refresh writes nothing on an archived case: no rebuild need or check mark (`report_scope.flag_rebuild`,
  `save_rebuilds`, the scope's `report_check.json`), and a report run reaching the publish refuses before its
  generation folder and again before the pointer moves (`published.begin` / `commit`). The flag is written before
  the Stops, so a step can meet it in between: a step that exits non-zero on an archived case ends `stopped`, never
  `failed`.
- Unarchive removes the flag and starts nothing; the next open or action follows the usual rules. The flag is a
  file, so it holds across restarts and updates.
- Every writer of `investigation.json` (create, edit, the backfill's start time, the archive) and every archive read
  holds its lock (`jobrun.locked`), so a read never meets a file being replaced. A file that still cannot be read is
  damaged: admission refuses it (`archive.UNREADABLE`) and the schedulers skip the case, but a job already running
  stops only on a flag positively read (`archive.archived`), never on a read error.

## Scoped report refresh (`voyager/report_scope.py`)

- A report-format bump (`incident.REPORT_VERSION`) rewrites only the investigations it applies to. Both the
  background refresh after a start or update (`refresh_stale_reports`) and opening a case (`refresh_report` from
  the page, `report_status`) decide through the same `reports._report_current`.
- **Every bump adds its own `incident.REPORT_SCOPE` entry**: `"families"` (the families whose records the change
  reads, analyzers built on them included), `"network": True` (the network-run analysis changed), `"unread": True`
  (a family learns to read records it did not read before; a record wrapped in data: or URL encoding is decoded
  before its family is recorded, so only records no view reads count). A version with no entry, `"all"`, or an entry the rule
  cannot read rewrites every investigation, as before scopes.
- A case is regenerated when the union of the entries in (its report's version, current] matches the SOURCE
  RECORDS it holds, never its earlier findings: the families its mapped kinds were read as (`mapper.db`
  `kind_fam`), records no family read (`kind` rows without `kind_fam`), and network runs. These are read from
  table rows and file stats only; no event, parser run or Splunk query. Facts that cannot be read regenerate the
  case: a mapping from before `kind_fam`, an unreadable `mapper.db`, mapped seeds without one.
- A case out of scope keeps its report, which opens as current, and gets `entities/report_check.json`:
  `{"checked": current, "from": report version, "state": fingerprint}`. The fingerprint is file stats only (size,
  mtime), so checking a mark reads no table on the status path: `mapper.db` and its `-wal`, `case.json` (its
  seeds), each network run's `stream.db` and manifests, plus `families.versions()`. A new pull or extension, a
  re-parse, added seeds or a family version change invalidates it, and the next start or open checks again;
  otherwise nothing is evaluated again. Only the refresh (a start, opening a case) evaluates; the status read
  (`report_status`, the storage summary) trusts a valid mark or reports the case not current, and never reads
  the mapper. Facts that prove nothing never skip: a blank or unknown stored family, an entry with no positive
  selector (it counts as `"all"`). A later
  bump in scope regenerates the case. A rebuild discards the mark.
- **Rebuild for new modules**: an entry may add `"rebuild": True` and `"module": "<name>"` when its module needs
  records discarded at ingest, which only the investigation's rebuild brings back. Each version's own scope decides
  (unknown facts count as affected). The need is never decided from the report file, which may be missing, cut
  short or already rewritten (#111). When the entry names its typed analyzer (`"analyzer": "<name>"`, installed),
  that analyzer's own window record decides: the case needs it while it holds committed windows the analyzer did not
  measure, or measured under an older `selection_version` (its `coverage()` skipped count, from `an_win`). Otherwise
  the version whose code mapped the case's oldest records decides (`mapper_meta.mapped_by_report`, kept at its
  minimum by every mapping; a store from before that record, including one whose first stamp comes from a later
  pull beside earlier windows, counts as `report_scope.UNSTAMPED`, version 90); a case mapped once the module
  existed is never flagged. The check is marked in `entities/rebuild_mark.json` (version, the evidence fingerprint
  `report_scope.state`, the named analyzers' selection versions): an unchanged case is not read again on each
  open; a new pull, re-parse or version change checks it again. Such a case is still
  regenerated with what its stored records allow, and the need is recorded first, on every refresh, in
  `entities/rebuild_check.json` (`{version: {"version", "job", "state"}}`). The case
  shows "Rebuild needed for <module>"; nothing is queued automatically, because a rebuild deletes local results,
  some maybe past Splunk retention. The owner's click opens the existing confirmation and `start_rebuild`, whose
  job is recorded for every version waiting. A failed or refused rebuild shows its error and is never retried by
  itself; a completed one settles the record and clears the badge.
- **Auto top-up** (`voyager/topup.py`, `reports.queue_topup`): a needed version whose scope names a typed module
  installed here is not rebuilt; the report refresh queues one background job (kind `entities`, runner-owned locks,
  `meta.topup`) for one case at a time, admitted through `rebuild.require_available`, so a case the guard refuses
  never tops up. Its `pivot_graph topup` step takes one group pull at a time: if a committed window lacks the current
  selection (`an_win`), it exports all committed windows of that pull once, outside SQLite, into the pull's replay
  (`.topup/<key>`, never enumerated as a pull nor counted in coverage or sync), then reads it for each pending
  module in one transaction per module and pull (`TopUpSink`; the graph, manifest, `pull_window` and parser
  history are not touched). At the swap the query, run and windows are checked again and every count and identity
  held must be found again; otherwise nothing is written and the pull is recorded in `an_gap` with its reason
  ("not updated in N pull(s)"; never "verified zero" for Kerberos). The case record (`entities/topup/<id>/topup.json`)
  holds its pulls, replays, units and non-secret transport: its progress is read from it and Stop cancels only its
  own replays' searches. Every start and resume is admitted like the queueing (same instance and options, a module
  still wanted, no other case updating; a module that dropped out is planned out, otherwise it pauses with the
  reason). Stop, a refusal, a failure or a partial result is never retried by itself. Each version settles on its
  own: done, or partial with what is left by kind (windows, earlier versions' pulls, pulls not updated and why,
  records not read, failures), which the badge says. Deleting a log removes neither the Stop nor its Resume
  action. A dead runner without an outcome is replanned from remaining work; three deaths without store progress
  pause the update. Each committed unit or changed gap advances `topup_rev` in the same transaction. The runner
  publishes a local report; if interrupted, the next refresh compares the published revision and catches up.
  The manual Rebuild keeps its confirmation.
- **Published report generations** (`voyager/published.py`, #109, #113): every report run in place writes its
  whole set (`published.NAMES`: the report, workbook, facts and `credentials_found.json`; its credential labels
  are read from the rows it writes) into a fresh folder of its own, `entities/report/<gen>/`, and publishes it with
  one atomic replace of `entities/report/current.json` (`{"gen": <gen>}`). Every reader (file links and routes, the
  workbook download, the credential rows, the report stamp, the overview, cache signatures) resolves through the
  pointer, so a late failure or a Stop leaves the previous set readable as one; a case with no pointer (from
  before) reads its flat files in `entities/` until its next report, which then removes them. The previous
  generation is cleared only after the pointer moved. A run refuses, before changing anything, when
  `entities/report` is not a plain folder (a file or a link) or its new generation's name is already taken.
  Clearing never follows a link and removes only the report's own files (and their writers' temporary files) from
  a generation that is not published; any other file stays, and so does its folder. Same volume, nothing copied.
- A rebuild keeps the published report (`rebuild.PUBLISHED` = `published.NAMES`, and `entities/report/`) out of its
  discard; its report step publishes a generation as above.
- While a rebuild holds the case (running, or stopped or failed part-way), only the published report
  (`rebuild.READABLE`: HTML and Markdown, read whole from the published generation), the overview's Report link
  (a file check only; the workbook is not offered) and the storage summary's status with the rebuild badge
  (`rebuild_summary`, small files only) are served; every store stays closed (409) (#110).
