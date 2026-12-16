"""Episode sections: forest to trees (map, timeline, spikes), the attack chain cards and the key events table."""
import re

from voyager.analyzers.incident.pdf_report.charts import _render_spike_chart_svg, _render_timeline_svg
from voyager.analyzers.incident.pdf_report.fmt import _e, _ep_link, _ep_links, _num, _trunc, _utc
from voyager.analyzers.incident.pdf_report.graph import _map_omissions, _render_graph_svg
from voyager.analyzers.incident.workspace import _NUM_ARRAY_RE, _clean_who_text


def _clean_summary_text(text, scrub):
    """Scrub secrets, remove synthetic 'password K##' text, and compact giant debug/token-ID arrays
    (e.g. LLM prompt_token_ids=[8506, ...]) so episode cards stay crisp and never sprawl across a page."""
    s = _clean_who_text(scrub(text))
    s = _NUM_ARRAY_RE.sub("[…numeric array…]", s)
    # Cap multi-KB `message=...` debug dumps inside top activity summaries without touching real `command=...`
    m_msg = re.search(r"(\bmessage=)(.+)", s)
    if m_msg and len(m_msg.group(2)) > 240:
        s = s[:m_msg.start(2)] + m_msg.group(2)[:240].rstrip() + "…)"
    return s


def _group_corr_html(ids_m, cmd_m):
    """Aggregate identical Command <-> Suricata correlation matches by (binary/signature, via) so 9 identical
    curl matches render as ONE crisp group pill with ALL clickable E## hyperlinks instead of 9 duplicate rows."""
    out = []
    if ids_m:
        by_i = {}
        for m in ids_m:
            k = (m.get("via") or "", m.get("signature") or "")
            by_i.setdefault(k, []).append(m["ep"])
        for (via, _sig), eids in by_i.items():
            uniq = list(dict.fromkeys(eids))
            if len(uniq) == 1:
                out.append(_ep_link(uniq[0], cls="pdf-badge b-high", label=f"⚡ Suricata {uniq[0]} ({via})"))
            else:
                out.append(
                    f'<span class="pdf-corr-grp grp-ids"><span class="pdf-badge b-high">⚡ {len(uniq)}× Suricata</span> '
                    f'<span class="small mono">({_e(via)})</span> {_ep_links(uniq)}</span>'
                )
    if cmd_m:
        by_c = {}
        for m in cmd_m:
            k = (m.get("binary") or "cmd", m.get("via") or "")
            by_c.setdefault(k, []).append(m["ep"])
        for (binary, via), eids in by_c.items():
            uniq = list(dict.fromkeys(eids))
            if len(uniq) == 1:
                out.append(_ep_link(uniq[0], cls="pdf-badge b-chain", label=f"⚡ Command {uniq[0]} ({binary} · {via})"))
            else:
                out.append(
                    f'<span class="pdf-corr-grp grp-cmd"><span class="pdf-badge b-chain">⚡ {len(uniq)}× {binary}</span> '
                    f'<span class="small mono">({_e(via)})</span> {_ep_links(uniq)}</span>'
                )
    return " ".join(out)


def _is_explainable_change(ep):
    """True when a drift/change episode (spike, new source, busy window) has concrete forensic explanation
    (high severity, embedded detections, correlated commands/IDS, logon breakdown, or meaningful parsed activity
    like command/Windows EventID/HTTP URI/status). Pure unexplained volume drifts are omitted from primary PDF."""
    if ep.get("kind") != "change":
        return True
    if ep.get("sev") == "high":
        return True
    if ep.get("det_items") or ep.get("detections") or ep.get("inside"):
        return True
    if ep.get("ids_matches") or ep.get("cmd_matches"):
        return True
    if ep.get("logons_in"):
        return True
    kinds = ep.get("kinds")
    if isinstance(kinds, list) and kinds:
        for k in kinds[:3]:
            kf = k.get("fields") or {}
            # Real forensic context: executed command, Windows Event ID, HTTP URI/status (not just cache MISS + bytes)
            if kf.get("command") or kf.get("event_id") or kf.get("uri") or kf.get("url") or kf.get("status"):
                return True
            if kf.get("process") or kf.get("target_account"):
                return True
            # Non-DEBUG application error/warning
            if str(kf.get("level") or "").upper() in ("WARN", "WARNING", "ERROR", "CRITICAL", "FATAL"):
                return True
    return False


def _change_eps(snap, marked_set):
    """(the signal episodes, the spikes and sudden sources among them)."""
    all_eps = [e for e in (snap.get("episodes") or []) if e.get("state") != "base" and e.get("id") not in marked_set]
    return all_eps, [e for e in all_eps if e.get("kind") == "change" or str(e.get("rule") or "").startswith("timeline.")]


def _spikes(snap, marked_set):
    """(the spikes and sudden sources the report explains, how many low-context ones were left out)."""
    all_eps, raw_spikes = _change_eps(snap, marked_set)
    # Only include spikes/new-sources in the PDF when we can explain what happened inside them
    spikes = [e for e in raw_spikes if _is_explainable_change(e)]
    omitted_spikes = len(raw_spikes) - len(spikes)
    # every one that meets the criteria is drawn, never the first N (issue #30)
    if not spikes:
        spikes = [e for e in all_eps if e.get("sev") in ("high", "medium") and _is_explainable_change(e)]
    else:
        sev_ord = {"high": 0, "medium": 1, "low": 2}
        spikes.sort(key=lambda e: (sev_ord.get(e.get("sev"), 2), e.get("t") or 0))
    return spikes, omitted_spikes


def _n_changes(snap, marked_set):
    """Spikes and sudden sources the report can explain."""
    return sum(1 for e in _change_eps(snap, marked_set)[1] if _is_explainable_change(e))


def _sec_forest_to_trees(snap, marked_set, scrub, graph_data):
    out = ['<section class="pdf-sec pdf-break" id="sec-forest">'
           '<h2>Forest to Trees: Topology, Timeline &amp; Activity Spikes</h2>']

    if graph_data.get("nodes"):
        out.append(
            '<div class="pdf-vis-block">'
            '<div class="pdf-vis-hdr"><h3>Entity &amp; Attack Relationship Map</h3>'
            '<div class="pdf-legend">'
            '<span><i style="background:#dc2626"></i>High severity</span>'
            '<span><i style="background:#d97706"></i>Medium / logon anomaly</span>'
            '<span><i style="background:#7c3aed"></i>User ↔ Password</span>'
            '<span><i style="background:#64748b"></i>Context</span>'
            '<span><i style="background:rgba(2,132,199,.18);border:1px dashed #0284c7"></i>Log source area</span>'
            '<span><i style="background:#e11d48;border:1px dashed #881337"></i>Time-ordered chain</span>'
            '</div></div>'
            '<div id="pdf-live-shot" class="pdf-live-shot" hidden>'
            '<img id="pdf-live-img" alt="Live Workspace Graph Snapshot">'
            '<div class="pdf-caption">Exact viewport captured directly from the active Workspace Maltego canvas.</div>'
            '</div>'
            f'<div id="pdf-vec-graph">{_render_graph_svg(graph_data)}</div>'
            + (f'<p class="pdf-muted small">{_e(_map_omissions(graph_data))}</p>' if _map_omissions(graph_data) else "")
            + '</div>'
        )

    tl_svg = _render_timeline_svg(snap, marked_set)
    if 'class="pdf-empty"' not in tl_svg:
        out.append('<div class="pdf-vis-block"><h3>Multi-Lane Activity &amp; Episode Timeline</h3>' + tl_svg + '</div>')

    series = snap.get("series") or {}
    spikes, omitted_spikes = _spikes(snap, marked_set)

    if spikes:
        out.append('<h3>Focused Spike &amp; Sudden-Source Breakdown</h3>')
        if omitted_spikes:
            out.append(f'<p class="pdf-muted" style="margin-top:0">Showing {len(spikes)} explained spike(s)/peak(s); '
                       f'{omitted_spikes} low-context volume drift(s) without suspicious detections or parsed activity were omitted (available in Baseline / Excel workbook).</p>')
        out.append('<div class="pdf-spike-grid">')
        for ep in spikes:
            pts = series.get(ep.get("source") or "") or []
            sev = ep.get("sev") or "low"
            drivers = ep.get("drivers") or []
            inside = ep.get("inside") or []
            d_chips = "".join(
                f'<span class="pdf-chip{" is-new" if d.get("new") else ""}">'
                f'{_e(scrub(d.get("value") or ""))} ({_e(_num(d.get("inn")))}{" NEW" if d.get("new") else ""})</span>'
                for d in drivers
            )
            in_txt = (f'<div class="pdf-spike-meta"><strong>Detections inside window:</strong> '
                      f'{_ep_links(inside)}</div>' if inside else "")
            corr_html = _group_corr_html(ep.get("ids_matches") or [], ep.get("cmd_matches") or [])
            if corr_html:
                corr_html = f'<div class="pdf-spike-meta">{corr_html}</div>'
            ep_id = ep["id"]
            ep_badge = _ep_link(ep_id, cls=f"pdf-badge b-{sev}", label=f"{ep_id} · {sev.upper()}")
            out.append(
                f'<div class="pdf-spike-card sev-{_e(sev)}" data-spike-ep="{_e(ep_id)}">'
                f'<div class="pdf-spike-chart">{_render_spike_chart_svg(pts, ep)}</div>'
                '<div class="pdf-spike-body">'
                f'<div class="pdf-card-top">'
                f'{ep_badge}'
                f'<span class="pdf-badge b-src">{_e(ep.get("source") or "—")}</span>'
                f'</div>'
                f'<div class="pdf-spike-title">{_e(_clean_summary_text(ep.get("headline") or ep.get("what") or "", scrub))}</div>'
                f'<div class="pdf-spike-time">{_e(_utc(ep.get("t")))}'
                f'{(" → " + _e(_utc(ep.get("t1")))) if ep.get("t1") and ep.get("t1") != ep.get("t") else ""}</div>'
                f'<div class="pdf-spike-sum">{_e(_clean_summary_text(ep.get("summary") or ep.get("why") or "", scrub))}</div>'
                + (f'<div class="pdf-chips"><span class="pdf-muted">Drivers:</span> {d_chips}</div>' if d_chips else "")
                + in_txt
                + corr_html
                + '</div></div>'
            )
        out.append('</div>')

    out.append('</section>')
    return "\n".join(out), len(spikes)


def _sec_attack_chain(snap, marked_set, scrub, include_base=False):
    eps = snap.get("episodes") or []
    sig_all = [e for e in eps if e.get("state") != "base" and e.get("id") not in marked_set]
    sig = [e for e in sig_all if _is_explainable_change(e)]
    omitted_changes = [e for e in sig_all if not _is_explainable_change(e)]
    base = [e for e in eps if e.get("state") == "base" or e.get("id") in marked_set] + omitted_changes
    out = [f'<section class="pdf-sec pdf-break" id="sec-chain"><h2>Attack Chain &amp; Signal Episodes ({len(sig)})</h2>']
    if omitted_changes:
        out.append(f'<p class="pdf-muted" style="margin-top:0">{len(omitted_changes)} unexplained low-context volume/source drift(s) '
                   'with no embedded detections were moved to the optional Baseline section (toggle <em>Include baseline</em> to view).</p>')
    if not sig and not (include_base and base):
        return "", 0, len(base)
    if sig:
        for ep in sig:
            sev = ep.get("sev") or "low"
            chain_b = '<span class="pdf-badge b-chain">CHAIN</span>' if ep.get("state") == "chain" else ""
            hosts = ", ".join(ep.get("hosts") or [])
            lk = ep.get("link") or {}
            lk_s = (f'Linked to {_ep_link(lk["to"])} via {_e(scrub((lk.get("via") or {}).get("value") or ""))}'
                    if lk.get("to") else "")
            corr_html = _group_corr_html(ep.get("ids_matches") or [], ep.get("cmd_matches") or [])
            out.append(
                f'<div class="card pdf-ep sev-{_e(sev)}" id="ep-{_e(ep["id"])}" data-ep="{_e(ep["id"])}">'
                '<div class="pdf-card-top">'
                f'<span class="pdf-badge b-{_e(sev)}">{_e(ep["id"])} · {_e(sev.upper())}</span>'
                f'{chain_b}'
                f'<span class="pdf-badge b-src">{_e(ep.get("source") or "—")}</span>'
                f'<span class="pdf-ep-title">{_e(_clean_summary_text(ep.get("headline") or ep.get("what") or "", scrub))}</span>'
                f'<span class="pdf-ep-time">{_e(_utc(ep.get("t")))}</span>'
                '</div>'
                f'<div class="pdf-ep-sum">{_e(_clean_summary_text(ep.get("summary") or ep.get("why") or "", scrub))}</div>'
                '<div class="pdf-ep-foot">'
                + (f'<span><strong>Hosts:</strong> {_e(hosts)}</span>' if hosts else "")
                + (f'<span>{lk_s}</span>' if lk_s else "")
                + (f'<span><strong>Events:</strong> {_e(_num(ep.get("count")))}</span>' if ep.get("count") else "")
                + '</div>'
                + (f'<div class="pdf-chips" style="margin-top:5px">{corr_html}</div>' if corr_html else "")
                + '</div>'
            )
    if base:
        out.append(f'<div class="pdf-baseline-wrap" id="pdf-baseline-wrap"{"" if include_base else " hidden"}>'
                   f'<h3>Baseline, Analyst-Marked &amp; Low-Context Drift Episodes ({len(base)})</h3>')
        for ep in base:
            out.append(
                f'<div class="card pdf-ep ws-marked" id="ep-{_e(ep["id"])}" data-ep="{_e(ep["id"])}">'
                f'<div class="pdf-card-top"><span class="pdf-badge b-low">{_e(ep["id"])}</span>'
                f'<span class="pdf-badge b-src">{_e(ep.get("source") or "—")}</span>'
                f'<span class="pdf-ep-title">{_e(_clean_summary_text(ep.get("headline") or ep.get("what") or "", scrub))}</span>'
                f'<span class="pdf-ep-time">{_e(_utc(ep.get("t")))}</span></div>'
                '</div>'
            )
        out.append('</div>')
    out.append('</section>')
    return "\n".join(out), len(sig), len(base)


def _sec_key_events(snap, marked_set):
    from voyager.analyzers import incident as inc_mod
    from voyager.analyzers.incident import workspace as ws_mod
    rows = []
    for ep in (snap.get("episodes") or []):
        if ep.get("state") == "base" or ep.get("id") in marked_set:
            continue
        for ev in (ep.get("events") or []):
            t = ev[0] if len(ev) > 0 else ep.get("t")
            h = ev[1] if len(ev) > 1 else ""
            raw = ev[2] if len(ev) > 2 else ""
            summary = ev[3] if len(ev) > 3 else ""
            fields = dict(ev[4]) if len(ev) > 4 and isinstance(ev[4], dict) else {}
            # Re-interpret raw JSON/auditd/Suricata/Cloud OCSF events on the fly when older snapshots lacked
            # full `command` or stored SYSCALL.ARGV pointer addresses (`0x55bf...`)
            is_ptr_cmd = bool(fields.get("command") and re.fullmatch(r"(?:0x[0-9a-fA-F]{4,}\s*)+", str(fields["command"]).strip()))
            if raw and (is_ptr_cmd or not fields.get("command")) and (
                '"EXECVE"' in raw or '"PROCTITLE"' in raw or '"SYSCALL"' in raw or '"event_type"' in raw
                or "CommandLine" in raw or "ExecuteCommand" in raw or '"category_name"' in raw
                or ('"api"' in raw and "command" in raw)
            ):
                new_sum, new_f = ws_mod._interpret_event(raw, h or "", ep.get("headline") or "")
                if new_sum:
                    summary = new_sum
                if new_f:
                    fields = {**fields, **new_f}
                if is_ptr_cmd and not (new_f and new_f.get("command")):
                    fields.pop("command", None)
            if fields.get("command"):
                fields["command"] = inc_mod.mask(str(fields["command"]))
            rows.append((t or 0, ep["id"], ep.get("sev") or "low", ep.get("source") or "", h or "—",
                         inc_mod.mask(summary or ep.get("headline") or ""), fields, inc_mod.mask(raw) if raw else "",
                         ep.get("ids_matches") or [], ep.get("cmd_matches") or []))
    if not rows:
        return "", 0
    rows.sort(key=lambda r: r[0])
    # Aggregate identical repeated events (same episode, host, interpreted summary, and command) with exact count & span
    agg = {}
    agg_order = []
    for t, eid, sev, src, host, summary, fields, raw, ids_m, cmd_m in rows:
        cmd_k = str(fields.get("command") or "").strip()
        key = (eid, host, summary, cmd_k)
        cur = agg.get(key)
        if cur is None:
            cur = agg[key] = {
                "t0": t, "t1": t, "count": 1, "eid": eid, "sev": sev, "src": src, "host": host,
                "summary": summary, "fields": fields, "raw": raw, "ids_m": ids_m, "cmd_m": cmd_m,
            }
            agg_order.append(cur)
        else:
            cur["count"] += 1
            if t and (not cur["t0"] or t < cur["t0"]):
                cur["t0"] = t
            if t and t > (cur["t1"] or 0):
                cur["t1"] = t
    shown = agg_order
    hdr_cnt = f"{len(shown)} distinct" + (f" ({len(rows):,} total)" if len(rows) > len(shown) else "")
    out = [f'<section class="pdf-sec pdf-break" id="sec-events"><h2>Key Interpreted Events ({hdr_cnt})</h2>',
           '<table class="pdf-tbl"><thead><tr>'
           '<th>Time (UTC)</th><th>Ep</th><th>Sev</th><th>Log Source</th><th>Host</th><th>Interpreted Event &amp; Full Command</th>'
           '</tr></thead><tbody>']
    for item in shown:
        t0, t1, cnt = item["t0"], item["t1"], item["count"]
        eid, sev, src, host = item["eid"], item["sev"], item["src"], item["host"]
        summary, fields, raw = item["summary"], item["fields"], item["raw"]
        cmd_val = str(fields.get("command") or "").strip()
        cmd_html = (f'<div class="pdf-cmd-box"><span class="pdf-cmd-lbl">CMD</span><code>{_e(cmd_val)}</code></div>'
                    if cmd_val else "")
        corr_chips = _group_corr_html(item["ids_m"], item["cmd_m"])
        f_chips = "".join(
            f'<span class="pdf-chip"><b>{_e(k)}=</b>{_e(v)}</span>'
            for k, v in list(fields.items())
            if k != "command"
        )
        all_chips = (corr_chips + " " + f_chips).strip()
        # Keep full raw commands/events untruncated while compacting giant numeric token-ID arrays (e.g. LLM debug logs)
        clean_raw = _NUM_ARRAY_RE.sub("[…numeric array omitted…]", raw) if raw else ""
        raw_html = (f'<div class="pdf-raw-snip"><code>{_e(clean_raw)}</code></div>' if clean_raw else "")
        time_txt = _utc(t0, True) + (f"<br><span class='pdf-muted'>→ {_e(_utc(t1, True))}</span>" if cnt > 1 and t1 and t1 != t0 else "")
        cnt_badge = f' <span class="pdf-badge b-chain">{cnt:,}×</span>' if cnt > 1 else ""
        out.append(
            f'<tr><td class="mono small">{time_txt}</td>'
            f'<td class="mono">{_ep_link(eid)}</td>'
            f'<td><span class="pdf-badge b-{_e(sev)}">{_e(sev.upper())}</span>{cnt_badge}</td>'
            f'<td class="mono small">{_e(_trunc(src, 28))}</td>'
            f'<td class="mono small">{_e(host)}</td>'
            f'<td><div class="pdf-ev-sum">{_e(summary)}</div>'
            + cmd_html
            + (f'<div class="pdf-chips">{all_chips}</div>' if all_chips else "")
            + raw_html + '</td></tr>'
        )
    out.append('</tbody></table></section>')
    return "\n".join(out), len(rows)
