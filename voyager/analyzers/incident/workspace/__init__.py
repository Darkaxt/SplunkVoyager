"""The investigation workspace store (v2): one structured snapshot of the analysis in mapper.db feeding the
Maltego-style entity canvas, the video-editor timeline, the native focused attack report pane, and the
self-contained offline HTML export.

Security invariant (Y2/L2): no clear-text credential value is ever stored in the main snapshot ('snapshot').
Every string in 'snapshot' passes through mask(), cred_seeds.masker(), and _hider(). Clear-text credential
values live solely in the dedicated 'creds_clear' entry (rendered exclusively inside Credentials found) and
in the standalone report's Credentials found table.

Analyst marks of episodes as baseline/expected are stored per investigation in ws_baseline by a stable key
(rule|source|t0) that survives re-analysis and are reversible.

Module map: docs/components/workspace.md. Every name below is re-exported, so
`from voyager.analyzers.incident import workspace; workspace.X` keeps working; patch a name in its owner module.
"""
from voyager.analyzers.incident.workspace.labels import (  # noqa: F401
    _DOMAIN_RE, _EMAIL_RE, _HOST_RE, infer_type, keys_named, _NUM_ARRAY_RE, _clean_who_text, _short_list,
    _fmt_utc_short, _K_PLACEHOLDER_RE, _K_IN_LABEL_RE, _is_k_placeholder)
from voyager.analyzers.incident.workspace.interpret import (  # noqa: F401
    _WIN_EVENTS, _LINUX_SYSCALLS, _decode_audit_hex, _PTR_TOKEN_RE, _is_ptr_argv, _format_argv,
    _audit_cmd_from_execve, _interpret_json_event, _SHELL_B64_RE, _decode_shell_b64, _interpret_event)
from voyager.analyzers.incident.workspace.episode_view import (  # noqa: F401
    _CHANGE_TRIGGER, _ep_headline, _SUMMARY_FIELD_PRIO, _compact_field_val, _ep_summary, _structured_kinds,
    _structured_detections, _all_indicators, _structured_actions)
from voyager.analyzers.incident.workspace.accounts import (  # noqa: F401
    _LOGON_ONLY_ACTIONS, _OBJECT_FIELDS, _GENERIC_BARE_ACCTS, _bare_acct, _same_acct, _mask_excerpt,
    _query_account_activity, _account_profiles)
from voyager.analyzers.incident.workspace.answers import (  # noqa: F401
    _structured_answers)
from voyager.analyzers.incident.workspace.assessment import (  # noqa: F401
    _TIER_LABELS, _HOST_COMPROMISE_RULES, _HOST_AT_RISK_RULES, _AUTH_SRC_HINT, _AUTO_PARENT_HINT,
    _assess_exposure_and_compromise)
from voyager.analyzers.incident.workspace.chains import (  # noqa: F401
    _chain_status_label, _compute_compromise_chains)
from voyager.analyzers.incident.workspace.commands import (  # noqa: F401
    _CMD_URL_RE, _CMD_BIN_RE, _CMD_METHOD_RE, _extract_cmd_targets, _correlate_commands_and_ids)
from voyager.analyzers.incident.workspace.relations import (  # noqa: F401
    _cred_excerpt, creds_payload, _sources_graph, _build_relations)
from voyager.analyzers.incident.workspace.narrative import (  # noqa: F401
    what_happened_narrative)
from voyager.analyzers.incident.workspace.assemble import (  # noqa: F401
    VERSION, episode_key, _ent, snapshot)
from voyager.analyzers.incident.workspace.store import (  # noqa: F401
    SCHEMA, _db, _connect, _connect_ro, save, read, read_creds, read_bundle, _file_id, _REPORT_STAMP,
    report_file_stamp, report_generation, mark_workbook, workbook_current, read_report, clear, mark)
from voyager.analyzers.incident.win_match import _short_proc  # noqa: F401  (owned there; kept resolvable here)
from voyager.analyzers.incident.logons import _is_external_ip  # noqa: F401  (owned there; kept resolvable here)
