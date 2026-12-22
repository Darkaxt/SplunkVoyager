"""Investigations and their jobs (network analysis, entity mapping) for the web GUI.

Layout under data/investigations/<slug>/:
  investigation.json
  network/<job id>/   stream.db (what matters of each Splunk window: groups with a payload, size samples,
                      credentials), pull/manifest.json, analysis.json(.gz), analysis.view.json, attack.db,
                      report.html, findings/ (one file per list, summary.json; Release 4: findings.json);
                      runs made before Stage 4.3: export/ and requests.jsonl.gz
  entities/           one pivot case shared by all entity jobs: case.json, mapper.db, the incident report
  jobs/<job id>/      job.json (steps, status), log.txt
Jobs run in voyager.jobrun, detached from the web app.

The package re-exports what other modules use; each name is owned (and patched in tests) in one submodule:
docs/components/lifecycle.md. INV_ROOT lives in core: set and read it as workbench.core.INV_ROOT.
"""
import subprocess  # noqa: F401 - tests patch subprocess.Popen through this name
import time  # noqa: F401 - tests patch time.time through this name

from voyager import rebuild, voyager_settings  # noqa: F401 - used through this package by tests
from . import hold, core, findings, summaries, investigations, jobs, network, entities, reports, compaction, sources
from .core import (INV_ROOT, PY, _analysis_steps, _keepalive, _keepalive_url, _modify_job, _now, _read, _report_step,
    _tail, _write, check_job_id, get_investigation_meta, inv_dir, job_title)
from .findings import (FINDINGS_PAGE, FINDINGS_TOP, _findings_cache, _findings_jobs, _rows_cache, _rows_jobs,
    convert_findings, findings_page, findings_rows)
from .summaries import (_SUMMARIES, _seed_stats, _seed_stats_cache, _suggested_cache, _suggested_sig,
    _summaries_loading, discard_suggested, suggested_entities)
from .investigations import (archive_investigation, bump_workspace_rev, create_investigation, delete_investigation,
    get_investigation, impact, investigation_etag, investigation_shell, list_investigations, resume_archives, archived_report,
    unarchive_investigation, update_investigation, workspace_etag)
from .jobs import (_alive, _entities_busy, _new_job, _refresh_analysis_steps, _spawn, _watch_runner, delete_job,
    is_app_idle, job_status, jobs_running, prepare_rebuild_job, read_log, start_job, start_rebuild, stop_job)
from .network import (extend_network, map_export_running, reanalyze_network, search_network_again, start_map_export,
    start_network, start_store)
from .entities import (_analyzer_list, _drop_report, _report_job, analyzers, delete_entities, entity_outputs,
    extend_entities, extend_info, recreate_info, start_analyzer, start_auth, start_entities, start_recreate,
    start_selective_parser_refresh)
from .reports import (COMPACT_FIRST, _REFRESH_INFLIGHT, _report_is_valid_current, _slug_refresh_lock, refresh_report,
    refresh_report_async, refresh_stale_reports, report_status, retry_report)
from .compaction import (_COMPACT_LOCK, _request_compact_yield, compact_idle_tick, compaction_running,
    discard_convert_stage, pack_finished_windows, parser_refresh_preview, rebuild_summary, resolve_compact_recovery,
    start_compact, storage_info)
from .sources import (_profiler_dir, beacon_tick, digest_tick, profiler_jobs, profiler_tick, sources_data_dir,
    start_poster, start_profiler, start_structure)

__all__ = ["hold", "core", "findings", "summaries", "investigations", "jobs", "network", "entities", "reports", "compaction",
    "sources", "COMPACT_FIRST", "FINDINGS_PAGE", "FINDINGS_TOP", "INV_ROOT", "PY", "_COMPACT_LOCK",
    "_REFRESH_INFLIGHT", "_SUMMARIES", "_alive", "_analysis_steps", "_analyzer_list", "_drop_report",
    "_entities_busy", "_findings_cache", "_findings_jobs", "_keepalive", "_keepalive_url", "_modify_job", "_new_job",
    "_now", "_profiler_dir", "_read", "_refresh_analysis_steps", "_report_is_valid_current", "_report_job",
    "_report_step", "_request_compact_yield", "_rows_cache", "_rows_jobs", "_seed_stats", "_seed_stats_cache",
    "_slug_refresh_lock", "_spawn", "_suggested_cache", "_suggested_sig", "_summaries_loading", "_tail",
    "_watch_runner", "_write", "analyzers", "archive_investigation", "beacon_tick", "bump_workspace_rev", "check_job_id", "compact_idle_tick",
    "compaction_running", "convert_findings", "create_investigation", "delete_entities", "delete_investigation",
    "delete_job", "digest_tick", "discard_suggested", "entity_outputs", "extend_entities", "extend_info",
    "extend_network", "findings_page", "findings_rows", "get_investigation", "get_investigation_meta", "impact",
    "inv_dir", "investigation_etag", "investigation_shell", "is_app_idle", "job_status", "job_title", "jobs_running",
    "list_investigations", "map_export_running", "parser_refresh_preview", "prepare_rebuild_job", "profiler_jobs",
    "profiler_tick", "read_log", "reanalyze_network", "recreate_info", "refresh_report", "refresh_report_async",
    "rebuild_summary", "refresh_stale_reports", "report_status", "resolve_compact_recovery", "retry_report", "search_network_again",
    "discard_convert_stage", "sources_data_dir", "start_analyzer", "start_auth", "start_compact", "start_entities", "start_job",
    "start_map_export", "start_network", "start_poster", "start_profiler", "start_rebuild", "start_recreate",
    "start_selective_parser_refresh", "start_store", "start_structure", "stop_job", "storage_info",
    "resume_archives", "archived_report", "unarchive_investigation", "pack_finished_windows",
    "suggested_entities", "update_investigation", "workspace_etag"]
