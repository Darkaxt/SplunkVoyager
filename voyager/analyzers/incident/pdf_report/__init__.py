"""Workspace-powered printable Executive & Technical PDF Report (Release 18.18).

Builds a structured, print-ready HTML report (opened via browser Print / Save as PDF, 100% pure Python +
inline vector SVGs, zero external dependencies) directly from the Workspace snapshot (`snap`) and
Credentials payload (`creds`):

  Cover — Executive title block, period, key entities, KPI tiles, baseline notice
  Index — Clickable Table of Contents with live section item counts (new page)
  1. Executive Summary — Attack Chain structured answer cards as protagonist, priority actions (new page)
  2. Forest to Trees — Vector Entity/Attack Topology SVG (+ optional Live Workspace Canvas capture),
     Multi-Lane Activity Timeline SVG, and Focused Spike & Sudden-Source Mini-Charts with explanations (new page)
  3. Attack Chain & Signal Episodes — Chronological cards with `#ep-E##` anchors & baseline marks (new page)
  4. Credentials found — Prioritized by type (Clear Passwords → API Keys/Tokens/JWTs → Hashes/Redacted) (new page)
  5. Suspicious Logon & Compromised Account Activity — Per-account cross-log actions, targets, rates (new page)
  6. Key Interpreted Events — Full commands with arguments (e.g. curl/execve) + untruncated raw events (new page)
  7. HTTP & Network Payload Analysis — Stage breakdown and matched attack payloads (new page)
  8. Signal Indicators & Investigation Scope — Audit trail of indicators, sources, and criteria (new page)

Security invariant (Y2/L2): clear-text credential values NEVER appear anywhere before
`<h2>Credentials found</h2>`. Any mapped password key appearing in earlier sections or diagrams
is scrubbed to a clean descriptive label (`password (<account>)`, never `K##` references on the graph).
"""
# Split by responsibility (docs/components/pdf.md has the module map). Every name the single module had is
# re-exported here, so `pdf_report.<name>` keeps resolving for pdf_binary, the incident package and the tests.
from voyager.analyzers.incident.pdf_report.accounts import (  # noqa: F401
    _cred_priority_group, _sec_credentials, _sec_logons_and_activity)
from voyager.analyzers.incident.pdf_report.analyses import (  # noqa: F401
    _sec_claims, _sec_http_network, _sec_indicators_and_scope, _sec_kerberos_auth, _sec_windows_powershell)
from voyager.analyzers.incident.pdf_report.assets import PDF_CSS, PDF_JS  # noqa: F401
from voyager.analyzers.incident.pdf_report.charts import (  # noqa: F401
    _TIMELINE_LANES, _render_spike_chart_svg, _render_timeline_svg)
from voyager.analyzers.incident.pdf_report.checks import (  # noqa: F401
    _COV_RANK, _EV, _NEGATIVE_ANSWERS, CHECK_STATES, CHECKS, _exec_relevant, _relevant_logons, _sec_checks, checks,
    finding_counts, section_counts)
from voyager.analyzers.incident.pdf_report.episodes import (  # noqa: F401
    _change_eps, _clean_summary_text, _group_corr_html, _is_explainable_change, _n_changes, _sec_attack_chain,
    _sec_forest_to_trees, _sec_key_events, _spikes)
from voyager.analyzers.incident.pdf_report.fmt import (  # noqa: F401
    _SEV_COL, _e, _ep_link, _ep_links, _num, _span_bounds, _trunc, _utc, _utc_short, _utc_span)
from voyager.analyzers.incident.pdf_report.graph import (  # noqa: F401
    _MAP_EDGES, _MAP_NODES, _NODE_COL, _OVERLAY_PATHS, _SRC_PALETTE, _build_pdf_graph_data, _map_omissions, _reached_paths,
    _render_graph_svg, _src_color)
from voyager.analyzers.incident.pdf_report.graph_layout import (  # noqa: F401
    _compact_components_py, _components, _convex_hull, _group_source_clusters, _layout_force_py, _source_area_path)
from voyager.analyzers.incident.pdf_report.render import _LINK_RE, _unlink_missing, render_pdf_report  # noqa: F401
from voyager.analyzers.incident.pdf_report.scrub import _make_scrubber, _protected_entities  # noqa: F401
from voyager.analyzers.incident.pdf_report.summary import (  # noqa: F401
    _chain_badge_pdf, _chain_trail_pdf, _filter_exec_answers, _sec_cover, _sec_executive, _sec_index, _tier_badge_pdf)
from voyager.analyzers.incident.workspace import (  # noqa: F401
    _K_IN_LABEL_RE, _K_PLACEHOLDER_RE, _NUM_ARRAY_RE, _is_k_placeholder)
from voyager.htmlsafe import json_for_script  # noqa: F401
