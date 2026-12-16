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
