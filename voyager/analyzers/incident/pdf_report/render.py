"""The rendering entry point: builds every section once, chooses what to show, and assembles the page."""
import re

from voyager.analyzers.incident.pdf_report.accounts import _sec_credentials, _sec_logons_and_activity
from voyager.analyzers.incident.pdf_report.analyses import (
    _sec_claims, _sec_http_network, _sec_indicators_and_scope, _sec_kerberos_auth, _sec_windows_powershell)
from voyager.analyzers.incident.pdf_report.assets import PDF_CSS, PDF_JS
from voyager.analyzers.incident.pdf_report.checks import _exec_relevant, _sec_checks, checks, finding_counts
from voyager.analyzers.incident.pdf_report.episodes import (
    _sec_attack_chain, _sec_forest_to_trees, _sec_key_events)
from voyager.analyzers.incident.pdf_report.fmt import _e
from voyager.analyzers.incident.pdf_report.graph import _build_pdf_graph_data
from voyager.analyzers.incident.pdf_report.scrub import _make_scrubber
from voyager.analyzers.incident.pdf_report.summary import (
    _filter_exec_answers, _sec_cover, _sec_executive, _sec_index)
from voyager.htmlsafe import json_for_script


_LINK_RE = re.compile(r'<a ([^>]*?)href="#([^"]+)"([^>]*)>(.*?)</a>', re.S)


def _unlink_missing(page):
    """A reference to a section or episode the report left out is shown as text, never as a dead link."""
    ids = set(re.findall(r'\bid="([^"]+)"', page))
    return _LINK_RE.sub(lambda m: m.group(0) if m.group(2) in ids else
                        f'<span {(m.group(1) + m.group(3)).strip()}>{m.group(4)}</span>', page)


def render_pdf_report(title, snap, creds=None, marked=None, slug="", report_version=None, positions=None, options=None):
    """Build the complete Workspace-powered printable PDF report HTML with Cover, Index,
    per-section page breaks, hyperlinked uncollapsed E## references, and full command/raw detail."""
    if report_version is None:
        from voyager.analyzers import incident as _inc
        report_version = _inc.REPORT_VERSION
    marked_list = list(marked or [])
    marked_set = set(marked_list)
    scrub = _make_scrubber(creds, snap=snap)
    opts = options or {}
    show_raw = bool(opts.get("show_raw", True))
    mask_creds = bool(opts.get("mask_creds", False))
    include_base = bool(opts.get("include_base", False))

    bar = (
        '<div class="ws-print-bar">'
        f'<span><strong>SplunkVoyager Executive &amp; Technical Report</strong> · {_e(title)}</span>'
        '<div class="ws-print-ctrls">'
        '<button type="button" id="pdf-toggle-shot" class="sec" hidden>Graph: Vector SVG</button>'
        f'<label><input type="checkbox" id="pdf-chk-raw"{" checked" if show_raw else ""}> Raw excerpts</label>'
        f'<label><input type="checkbox" id="pdf-chk-mask"{" checked" if mask_creds else ""}> Redact clear creds</label>'
        f'<label><input type="checkbox" id="pdf-chk-base"{" checked" if include_base else ""}> Include baseline</label>'
        '<button type="button" id="ws-download-pdf">Download .PDF</button>'
        '<button type="button" id="ws-do-print" class="sec">Browser Print</button>'
        '</div></div>'
    )

    graph_data = _build_pdf_graph_data(snap, scrub, positions=positions)
    shown_answers = _filter_exec_answers(snap.get("answers") or [], creds=creds)
    sec_exec = _sec_executive(snap, scrub, creds=creds)
    sec_forest, n_spikes = _sec_forest_to_trees(snap, marked_set, scrub, graph_data)
    sec_chain, n_sig, n_base = _sec_attack_chain(snap, marked_set, scrub, include_base=include_base)
    sec_creds, (n_pw, n_tok, n_oth) = _sec_credentials(creds, snap=snap, mask_creds=mask_creds)
    sec_logons, n_accts = _sec_logons_and_activity(snap)
    sec_events, n_events = _sec_key_events(snap, marked_set)
    sec_http, n_http = _sec_http_network(snap)
    sec_ps, n_ps = _sec_windows_powershell(snap, scrub)
    sec_kerb, n_kerb = _sec_kerberos_auth(snap, scrub)
    sec_scope, n_inds = _sec_indicators_and_scope(snap)
    sec_claims, n_claims = _sec_claims(snap, scrub)

    # the owner (2026-12-15): a section with nothing relevant in it is pointless; the checks say what was looked at
    counts = finding_counts(snap, creds, marked_set, n_sig, n_events, n_http, n_ps)
    check_rows = checks(snap, counts)
    if not _exec_relevant(snap, check_rows):
        sec_exec = ""
    chains = graph_data.get("chains") or {}
    reached = [p for p in (chains.get("paths") or []) if p.get("status") in ("confirmed", "plausible")]
    if not (n_sig or n_spikes or (chains.get("anchor") and reached)):
        sec_forest = ""
    if not counts["logons"]:
        sec_logons = ""
    if not counts["kerberos"]:
        sec_kerb = ""
    if not n_events:
        sec_events = ""
    if not n_http:
        sec_http = ""
    if not n_ps:
        sec_ps = ""
    findings_shown = any(x for x in (sec_exec, sec_forest, sec_chain, sec_creds, sec_logons, sec_events, sec_http,
                                     sec_ps, sec_kerb))
    if not (n_inds or findings_shown):
        sec_scope = ""

    toc = []
    if sec_exec:
        toc.append((str(len(toc) + 1), "sec-exec", "Executive Summary",
                    "Attack Chain executive cards (How it started, Commands, Logons, IDS) & priority response actions.",
                    f"{len(shown_answers)} summary cards"))
    if sec_forest:
        toc.append((str(len(toc) + 1), "sec-forest", "Forest to Trees: Topology, Timeline & Activity Spikes",
                    "Entity & attack relationship diagram, multi-lane activity timeline, and focused spike mini-charts.",
                    f"{n_spikes} spike(s) / peaks"))
    if sec_chain:
        toc.append((str(len(toc) + 1), "sec-chain", "Attack Chain & Signal Episodes",
                    "Chronological investigation storyline with linked detections, hosts, and baseline annotations.",
                    f"{n_sig} signal" + (f" · {n_base} baseline" if n_base else "")))
    if sec_creds:
        toc.append((str(len(toc) + 1), "sec-creds", "Credentials found",
                    "Exposed secrets prioritized by type: clear-text passwords first, then API keys/tokens/JWTs, then hashes.",
                    f"{n_pw} password(s) · {n_tok} token(s)"))
    if sec_logons:
        toc.append((str(len(toc) + 1), "sec-logons", "Suspicious Logon & Compromised Account Activity",
                    "Consolidated per-account logon targets, cross-log actions checked, client programs, and hourly rates.",
                    f"{n_accts} account(s)"))
    if sec_events:
        toc.append((str(len(toc) + 1), "sec-events", "Key Interpreted Events",
                    "Chronological human-readable events with full executed commands (arguments intact) and raw records.",
                    f"{n_events:,} event(s)"))
    if sec_http:
        toc.append((str(len(toc) + 1), "sec-http", "HTTP & Network Payload Analysis",
                    "Attack-stage classification and matched web/network payloads across targeted sites.",
                    f"{n_http} match(es)"))
    if sec_ps:
        toc.append((str(len(toc) + 1), "sec-powershell", "PowerShell & Windows Execution Analysis",
                    "Deduplicated PowerShell payloads with Base64/obfuscation decoding, intent classification, and LogonId chains.",
                    f"{n_ps} item(s)"))
    if sec_kerb:
        toc.append((str(len(toc) + 1), "sec-kerberos", "Kerberos & Windows Authentication Analysis",
                    "TGT/TGS ticket profile, RC4/AES encryption, SPNs accessed, 4648 explicit credential destinations, decoded 4771 failures, and protocol/logon-type breakdown.",
                    f"{n_kerb} item(s)"))
    if sec_claims:
        toc.append((str(len(toc) + 1), "sec-claims", "Claims and their evidence",
                    "Each claim with the observations that support or oppose it and what would settle it.",
                    f"{n_claims} claim(s)"))
    if sec_scope:
        toc.append((str(len(toc) + 1), "sec-scope", "Signal Indicators & Investigation Scope",
                    "Extracted signal indicators, log sources read/unpulled, and detection criteria.",
                    f"{n_inds} indicator group(s)"))

    sec_index = _sec_index(toc) if toc else ""
    present = {a for _, a, _, _, _ in toc}
    sec_cover = _sec_cover(title, snap, marked_list, scrub, checks_html=_sec_checks(check_rows, present),
                           report_version=report_version)

    sections = [
        sec_cover,
        sec_index,
        sec_exec,
        sec_forest,
        sec_chain,
        sec_creds,
        sec_logons,
        sec_events,
        sec_http,
        sec_ps,
        sec_kerb,
        sec_claims,
        sec_scope,
    ]

    meta_json = json_for_script({"slug": slug, "title": str(title)})
    marks_json = json_for_script(marked_list)
    graph_json = json_for_script(graph_data)
    body_cls = "" if show_raw else ' class="hide-raw"'
    return "\n".join([
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta name="color-scheme" content="light"><meta name="darkreader-lock">',
        f'<meta name="voyager-report" content="{int(report_version)}">',
        f"<title>{_e(title)} · Executive PDF Report</title>",
        f"<style>{PDF_CSS}</style>",
        f"</head><body{body_cls}>",
        bar,
        '<main class="pdf-page">',
        _unlink_missing("\n".join(s for s in sections if s)),
        "</main>",
        f'<script type="application/json" id="pdf-meta">{meta_json}</script>',
        f'<script type="application/json" id="pdf-graph-data">{graph_json}</script>',
        f'<script type="application/json" id="ws-marks">{marks_json}</script>',
        f"<script>{PDF_JS}</script>",
        "</body></html>",
    ]) + "\n"
