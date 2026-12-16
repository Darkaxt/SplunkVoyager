"""Cover, table of contents and executive summary, with the chain and assessment badges they share."""
import re

from voyager.analyzers.incident.pdf_report.fmt import _e, _ep_links, _num, _trunc, _utc, _utc_short


def _sec_cover(title, snap, marked, scrub, checks_html="", report_version=None):
    k = snap.get("kpis") or {}
    p0, p1 = (snap.get("period") or [None, None])[:2]
    keys = [scrub(x) for x in (snap.get("keys") or [])]
    start_ans = next((a for a in (snap.get("answers") or []) if a.get("key") == "how_it_started"), None)
    cover_blurb = scrub((start_ans or {}).get("headline") or snap.get("how_it_started") or "")

    kpis = [
        (_num(k.get("episodes_signal", 0)), "Signal Episodes", "hi" if k.get("high_sev_count") else "ac"),
        (_num(k.get("high_sev_count", 0)), "High Severity", "hi" if k.get("high_sev_count") else ""),
        (_num(k.get("sources_read", 0)), "Log Sources Read", "ac"),
        (_num(k.get("clear_creds_count", 0)), "Clear Credentials", "hi" if k.get("clear_creds_count") else ""),
        (_num(k.get("http_matches_count", 0)), "HTTP Payloads", "hi" if k.get("http_matches_count") else ""),
        (_num(k.get("logons_total", 0)), "Logon Events", ""),
    ]
    kpi_html = '<div class="pdf-kpi-grid">' + "".join(
        f'<div class="pdf-kpi {cls}"><div class="pdf-kpi-v">{v}</div><div class="pdf-kpi-l">{lbl}</div></div>'
        for v, lbl, cls in kpis
    ) + '</div>' if any(v not in ("0", "") for v, _, _ in kpis) else ""
    version = f" · Report version {int(report_version)}" if report_version is not None else ""

    keys_html = "".join(f'<span class="pdf-chip">{_e(x)}</span>' for x in keys) or '<span class="pdf-muted">—</span>'
    marks_html = (
        f'<p class="ws-marks-note">Marked as baseline/expected in this investigation: '
        f'{_ep_links(marked)} (dimmed/excluded from primary attack chain).</p>'
        if marked else ""
    )

    return (
        '<section class="pdf-sec pdf-cover-page" id="sec-cover">'
        '<div class="pdf-cover-top">'
        '<div class="pdf-brand">splunk&gt;<b>voyager</b></div>'
        '<div class="pdf-eyebrow">SECURITY INCIDENT INVESTIGATION REPORT</div>'
        f'<h1 class="pdf-cover-title">{_e(title)}</h1>'
        + (f'<p class="pdf-cover-lead">{_e(cover_blurb)}</p>' if cover_blurb else "")
        + '</div>'
        '<div class="pdf-cover-meta-grid">'
        f'<div class="pdf-cover-meta-card"><div class="pdf-meta-k">Investigation period</div>'
        f'<div class="pdf-meta-v mono">{_e(_utc(p0))} → {_e(_utc(p1))}</div></div>'
        f'<div class="pdf-cover-meta-card"><div class="pdf-meta-k">Report generated</div>'
        f'<div class="pdf-meta-v mono">{_e(_utc(snap.get("written")))}{version}</div></div>'
        f'<div class="pdf-cover-meta-card pdf-span-2"><div class="pdf-meta-k">Mapped Key Entities ({len(keys)})</div>'
        f'<div class="pdf-chips">{keys_html}</div></div>'
        '</div>'
        + kpi_html
        + marks_html
        + checks_html
        + '<div class="pdf-cover-foot">CONFIDENTIAL — FOR INCIDENT RESPONSE &amp; SECURITY OPERATIONS USE</div>'
        '</section>'
    )


def _sec_index(toc_entries):
    rows = []
    for num, anchor, title_txt, desc, count_badge in toc_entries:
        rows.append(
            f'<li class="pdf-toc-item">'
            f'<a class="pdf-toc-link" href="#{_e(anchor)}">'
            f'<span class="pdf-toc-num">{_e(num)}</span>'
            f'<span class="pdf-toc-main"><strong>{_e(title_txt)}</strong>'
            f'<span class="pdf-toc-desc">{_e(desc)}</span></span>'
            f'<span class="pdf-toc-badge">{_e(count_badge)}</span>'
            '</a></li>'
        )
    return (
        '<section class="pdf-sec pdf-break" id="sec-index">'
        '<div class="pdf-sec-kicker">NAVIGATION</div>'
        '<h2>Table of Contents</h2>'
        '<p class="pdf-muted" style="margin-top:0">Click any section below or any <code>E##</code> episode badge '
        'throughout this report to jump directly to its forensic detail.</p>'
        '<ol class="pdf-toc">' + "".join(rows) + '</ol>'
        '</section>'
    )


def _chain_badge_pdf(lk, label):
    t = str(lk or "").lower()
    if t == "anchor":
        return "b-chain", "★ Main Anchor"
    if t == "independent":
        return "b-medium", f"⚡ {label or 'independent activity'}"
    if t in ("high", "confirmed"):
        return "b-high", f"⛓ {label or 'shown by the logs'}"
    if t in ("moderate", "possible", "plausible"):
        return "b-medium", f"⛓ {label or 'possible'}"
    if t == "ambiguous":
        return "b-low", f"⛓ {label or 'order unclear (clocks overlap)'}"
    if t == "used_after_reset":
        return "b-high", label or "the account was used after its password was reset"
    if t in ("impossible_before", "impossible_revoked"):
        return "b-low", label or "not possible: happened before"
    if t == "search_incomplete":
        return "b-low", label or "chain search was not finished"
    if t == "weak":
        return "b-low", f"⛓ {label or 'possible'}"
    return "b-low", label or "not linked"


def _chain_trail_pdf(hops, scrub):
    if not hops:
        return ""
    parts = [scrub(hops[0].get("from") or "")]
    for h in hops:
        t_s = f" @{_utc_short(h.get('t0'))}" if h.get("t0") else ""
        parts.append(f"→ [{_trunc(scrub(h.get('label') or ''), 22)}{t_s}] → {scrub(h.get('to') or '')}")
    return " ".join(parts)


def _tier_badge_pdf(tier):
    t = str(tier or "").lower()
    if t == "compromise":
        return "b-high", "Likely Compromise"
    if t == "at_risk":
        return "b-medium", "At Risk — Verify"
    if t == "log_leak":
        return "b-leak", "Log Leak (Hygiene)"
    return "b-low", "Verification Only"


def _filter_exec_answers(answers, creds=None):
    """Hide empty/stale 'Credentials in clear' (0 clear credential(s) disclosed) cards when no credentials were disclosed."""
    c_rows = list(creds or [])
    has_clear = any(str(c.get("verdict") or "").lower() in ("in clear", "clear") for c in c_rows)
    out = []
    for a in (answers or ()):
        if a.get("key") == "result":            # "No detections were found": the checks summary says what was not found
            continue
        if a.get("key") == "credentials_in_clear":
            if not c_rows:
                continue
            if not has_clear and re.match(r"(?i)^0\s+clear\s+credential", str(a.get("headline") or "").strip()):
                continue
        out.append(a)
    return out


def _sec_executive(snap, scrub, creds=None):
    answers = _filter_exec_answers(snap.get("answers") or [], creds=creds)
    actions = snap.get("actions") or []
    out = ['<section class="pdf-sec pdf-break" id="sec-exec"><h2>Executive Summary</h2>']
    beh = snap.get("behaviour") if isinstance(snap, dict) else None
    if isinstance(beh, dict) and beh.get("lead_line"):
        out.append(f'<p class="pdf-callout"><strong>{_e(scrub(beh["lead_line"]))}</strong>'
                   + (f'<br><span class="pdf-muted">{_e(scrub(beh.get("status_line") or ""))}</span>' if beh.get("status_line") else '')
                   + '</p>')
        c_items = (
            [f'<li><strong>Contradiction:</strong> {_e(scrub(c))}.</li>' for c in (beh.get("contradictions") or ())]
            + [f'<li><strong>Missing prerequisite:</strong> {_e(scrub(m))}.</li>' for m in (beh.get("missing_prereqs") or ())]
        )
        if c_items:
            out.append('<ul class="pdf-ans-list">' + "".join(c_items) + '</ul>')
        alts = beh.get("alternatives") or []
        if alts:
            out.append('<ul class="pdf-ans-list">' + "".join(
                f'<li><strong>Alternative ({_e(scrub(a.get("title") or ""))}):</strong> {_e(scrub(a.get("reason") or ""))}.</li>'
                for a in alts
            ) + '</ul>')
        # said once: activity the scenario or another linked group tells is not called unrelated as well
        told = {e.get("id") for e in (snap.get("episodes") or []) if e.get("state") == "chain"}
        unrels = [u for u in beh.get("unrelated") or [] if not told & set(u.get("episodes") or ())]
        if unrels:
            out.append('<ul class="pdf-ans-list">' + "".join(
                f'<li><strong>Unrelated ({_e(scrub(u.get("title") or ""))}):</strong> {_e(scrub(u.get("summary") or ""))}</li>'
                for u in unrels
            ) + '</ul>')
    if answers:
        out.append('<div class="pdf-ans-grid">')
        for a in answers:
            sev = a.get("sev") or "info"
            lbl = _e(a.get("label") or "")
            head = _e(scrub(a.get("headline") or ""))
            metrics = a.get("metrics") or []
            bullets = a.get("bullets") or []
            # Never collapse E## references: include ALL episodes + extra_episodes as clickable hyperlinks
            all_eps = list(a.get("episodes") or []) + list(a.get("extra_episodes") or [])
            card = [f'<div class="pdf-ans sev-{_e(sev)}">', f'<div class="pdf-ans-lbl">{lbl}</div>']
            if head:
                card.append(f'<div class="pdf-ans-head">{head}</div>')
            if metrics:
                card.append('<div class="pdf-chips">' + "".join(
                    f'<span class="pdf-chip">{_e(scrub(m))}</span>' for m in metrics
                ) + '</div>')
            if bullets:
                card.append('<ul class="pdf-ans-list">' + "".join(
                    f'<li>{"<b>" + _e(scrub(b["k"])) + ":</b> " if b.get("k") else ""}{_e(scrub(b.get("v") or ""))}</li>'
                    for b in bullets
                ) + '</ul>')
            elif not head:
                card.append(f'<p class="pdf-txt">{_e(scrub(a.get("text") or ""))}</p>')
            if all_eps:
                card.append('<div class="pdf-chips">' + _ep_links(all_eps) + '</div>')
            card.append('</div>')
            out.append("".join(card))
        out.append('</div>')

    # 1.1 Compromise vs. Passive Log Leaks & Blast-Radius Ledger (Release 18.23)
    assess = snap.get("assessment") or {}
    sm = assess.get("summary") or {}
    if sm.get("has_findings"):
        br = assess.get("blast_radius") or []
        gaps = assess.get("blind_spots") or []
        leaks = [c for c in (assess.get("credentials") or []) if c.get("tier") == "log_leak"]
        out.append('<h3>Compromise vs. Passive Log Leaks &amp; Blast-Radius Assessment</h3>')
        out.append(
            '<div class="pdf-chips" style="margin-bottom:8px">'
            f'<span class="pdf-badge b-high">{int(sm.get("compromise_count") or 0)} Likely Compromise</span>'
            f'<span class="pdf-badge b-medium">{int(sm.get("at_risk_count") or 0)} At Risk — Verify</span>'
            f'<span class="pdf-badge b-leak">{int(sm.get("log_leak_count") or 0)} Passive Log Hygiene Leak(s)</span>'
            '</div>'
        )
        if br:
            anc_lbl = ((assess.get("chains") or {}).get("anchor") or {}).get("label") or ""
            chain_hdr = f"Chain from {_e(_trunc(anc_lbl, 18))}" if anc_lbl else "Compromise Chain"
            out.append(
                '<h4>What Could Have Been Compromised (Blast Radius)</h4>'
                '<table class="pdf-tbl"><thead><tr>'
                f'<th>Asset</th><th>Assessment</th><th>{chain_hdr}</th><th>Exposure &amp; Evidence</th><th>Episodes</th>'
                '</tr></thead><tbody>'
            )
            for b in br[:16]:
                bcls, btxt = _tier_badge_pdf(b.get("tier"))
                ccls, ctxt = _chain_badge_pdf(b.get("chain_likelihood"), b.get("chain_label"))
                trail_s = _chain_trail_pdf(b.get("chain_hops") or [], scrub)
                chain_html = (
                    f'<span class="pdf-badge {ccls}">{_e(ctxt)}</span>'
                    + (f'<div class="pdf-assess-sub mono">{_e(trail_s)}</div>' if trail_s else "")
                )
                reasons_s = " · ".join(scrub(r) for r in (b.get("reasons") or []))
                exp_s = f'<div class="pdf-muted">{_e(b.get("exposure_vector"))}</div>' if b.get("exposure_vector") else ""
                post_s = (f'<div class="pdf-assess-sub" style="color:#b45309"><b>Post-exposure:</b> {_e(scrub(b["post_use"]))}</div>'
                          if b.get("post_use") else "")
                touched_list = list(b.get("touched") or [])
                touched_more = (
                    f'<span class="pdf-chip">+{len(touched_list) - 5} more</span>'
                    if len(touched_list) > 5 else ""
                )
                touched_html = (
                    '<div class="pdf-chips">' + "".join(
                        f'<span class="pdf-chip">{_e(scrub(t))}</span>' for t in touched_list[:5]
                    ) + touched_more + '</div>'
                    if touched_list else ""
                )
                ep_html = _ep_links(b.get("episodes") or []) or '<span class="pdf-muted">—</span>'
                out.append(
                    '<tr>'
                    f'<td class="mono"><strong>{_e(scrub(b.get("asset") or ""))}</strong>'
                    f'<div class="pdf-muted">{_e(b.get("kind") or "")}</div></td>'
                    f'<td><span class="pdf-badge {bcls}">{_e(btxt)}</span></td>'
                    f'<td class="small">{chain_html}</td>'
                    f'<td class="small">{exp_s}<div>{_e(reasons_s or "—")}</div>{post_s}{touched_html}</td>'
                    f'<td class="mono small"><div class="pdf-chips">{ep_html}</div></td>'
                    '</tr>'
                )
            if len(br) > 16:
                out.append(
                    f'<tr><td colspan="5" class="small pdf-muted">+{len(br) - 16} more asset(s) in workspace</td></tr>'
                )
            out.append('</tbody></table>')
        if leaks:
            leak_srcs = list(dict.fromkeys(s for c in leaks for s in (c.get("sources") or [])))
            leak_refs = ", ".join(c.get("ref") or "" for c in leaks if c.get("ref"))
            more_l = f" (+{len(leaks) - 10} more)" if len(leaks) > 10 else ""
            out.append(
                f'<p class="pdf-callout"><strong>Passive Information Leaks in Logs (Hygiene Only):</strong> '
                f'{len(leaks)} secret(s)/token(s) ({_e(leak_refs)}{more_l}) appeared in internal telemetry'
                + (f' ({_e(", ".join(leak_srcs[:4]))})' if leak_srcs else '')
                + ' with no correlated attack, external exposure, or logon abuse seen. Remediate logging/redaction and rotate as routine hygiene.</p>'
            )
        if gaps:
            out.append(
                '<div class="pdf-gap-box"><strong>Verification Blind Spots (cannot fully confirm or rule out compromise without these):</strong>'
                '<ul>' + "".join(f'<li>{_e(scrub(g))}</li>' for g in gaps) + '</ul></div>'
            )

    if actions:
        out.append('<h3>Priority Response Actions</h3><ol class="pdf-act-list">')
        for act in actions:
            tech = f' <span class="pdf-chip">{_e(act["tech"])}</span>' if act.get("tech") else ""
            eps_html = f' {_ep_links(act.get("episodes") or [])}' if act.get("episodes") else ""
            out.append(f'<li><strong>{_e(scrub(act.get("label") or ""))}</strong>{tech}{eps_html} — '
                       f'{_e(scrub(act.get("text") or ""))}</li>')
        out.append('</ol>')
    out.append('</section>')
    return "\n".join(out)
