"""Analysis tables: HTTP payloads, PowerShell and Windows execution, Kerberos, indicators and scope, claims."""
from voyager.analyzers.incident.pdf_report.fmt import _e, _ep_links, _num, _span_bounds, _utc, _utc_span


def _sec_http_network(snap):
    ha = snap.get("http_analysis") or {}
    items = ha.get("items") or []
    if not items:
        return "", 0
    st = ha.get("stats") or {}
    stages = st.get("stages") or {}
    h_lo, h_hi = (st.get("t0"), st.get("t1")) if (st.get("t0") is not None or st.get("t1") is not None) else _span_bounds(items)
    h_win = f'<p class="ws-marks-note">Activity Window (UTC): {_e(_utc_span(h_lo, h_hi))}</p>' if (h_lo is not None or h_hi is not None) else ""
    out = [f'<section class="pdf-sec pdf-break" id="sec-http"><h2>HTTP &amp; Network Payload Analysis ({len(items)})</h2>',
           '<div class="pdf-chips" style="margin-bottom:10px">'
           f'<span class="pdf-badge b-high">Exploitation: {_num(stages.get("exploitation", 0))}</span>'
           f'<span class="pdf-badge b-high">Extraction: {_num(stages.get("extraction", 0))}</span>'
           f'<span class="pdf-badge b-medium">Enumeration: {_num(stages.get("enumeration", 0))}</span>'
           f'<span class="pdf-badge b-low">Probing: {_num(stages.get("probing", 0))}</span>'
           '</div>',
           h_win,
           '<table class="pdf-tbl"><thead><tr>'
           '<th>Stage</th><th>Sev</th><th>Category</th><th>Window (UTC)</th><th>Target / Pattern</th><th>Source IP</th><th>Count</th>'
           '</tr></thead><tbody>']
    for it in items:
        sev = it.get("sev") or "low"
        site = it.get("site") or it.get("target") or it.get("url") or ""
        uri_path = it.get("uri_path") or ""
        tgt = (site + uri_path) or "—"
        pat = it.get("decoded") or it.get("pattern") or it.get("sample") or ""
        if it.get("param") and pat:
            pat = f"{it['param']} = {pat}"
        cat_lbl = it.get("category_label") or it.get("category") or "—"
        src_ips = ", ".join(it.get("source_ips") or []) or it.get("src_ip") or "—"
        reqs = it.get("requests") if it.get("requests") is not None else (it.get("count") or 1)
        out.append(
            f'<tr><td><span class="pdf-badge b-src">{_e(it.get("stage") or "—")}</span></td>'
            f'<td><span class="pdf-badge b-{_e(sev)}">{_e(sev.upper())}</span></td>'
            f'<td class="mono small">{_e(cat_lbl)}</td>'
            f'<td class="mono small">{_e(_utc_span(it.get("t0"), it.get("t1")))}</td>'
            f'<td class="mono small"><strong>{_e(tgt)}</strong>'
            + (f'<div class="pdf-raw-snip"><code>{_e(pat)}</code></div>' if pat else "")
            + '</td>'
            f'<td class="mono small">{_e(src_ips)}</td>'
            f'<td class="mono">{_num(reqs)}</td></tr>'
        )
    out.append('</tbody></table></section>')
    return "\n".join(out), len(items)


def _sec_windows_powershell(snap, scrub):
    wa = snap.get("windows_analysis") or {}
    groups = wa.get("powershell_groups") or []
    chains = wa.get("logon_chains") or []
    al_rows = wa.get("applocker") or []
    if not groups and not chains and not al_rows:
        return "", 0
    st = wa.get("stats") or {}
    ps_lo, ps_hi = (st.get("t0"), st.get("t1")) if (st.get("t0") is not None or st.get("t1") is not None) else _span_bounds(groups + chains + al_rows)
    ps_win = f' · Window: {_e(_utc_span(ps_lo, ps_hi))}' if (ps_lo is not None or ps_hi is not None) else ""
    out = ['<section class="pdf-sec pdf-break" id="sec-powershell">'
           '<h2>PowerShell &amp; Windows Execution Analysis</h2>']
    out.append(
        f'<p class="ws-marks-note">Scanned {int(st.get("total_windows_events") or 0):,} Windows events · '
        f'{int(st.get("ps_events") or 0):,} PowerShell events grouped into {len(groups):,} templates · '
        f'{int(st.get("decoded_payloads") or 0):,} decoded · '
        f'{len(chains):,} LogonId → execution chains ({int(st.get("remote_ps_sessions") or 0):,} remote) · '
        f'{int(st.get("applocker_blocked") or 0):,} AppLocker blocked/audit{ps_win}.</p>'
    )
    if groups:
        out.append('<h3>PowerShell Payloads (Deduplicated by Template · Signal First)</h3>')
        out.append('<table class="pdf-tbl"><thead><tr>'
                   '<th>Sev</th><th>Runs</th><th>Window (UTC)</th><th>Intent &amp; Summary</th>'
                   '<th>Decoded / Effective Payload</th><th>Accounts &amp; Hosts</th></tr></thead><tbody>')
        for g in groups:
            sev = str(g.get("severity") or "info")
            cats = ", ".join(c.replace("_", " ") for c in (g.get("categories") or []))
            summ = scrub(g.get("summary") or "PowerShell execution")
            eff = scrub((g.get("effective_text") or g.get("sample_cmd") or "")[:900])
            dec_tag = f' <strong>[DECODED ×{len(g.get("decoded") or [])}]</strong>' if g.get("decoded") else ""
            al_tag = ' <strong>[APPLOCKER BLOCK]</strong>' if g.get("applocker_blocked") else ""
            accts_hosts = _e(scrub(", ".join(g.get("accounts") or []) or "—")) + "<br>" + _e(scrub(", ".join(g.get("hosts") or []) or "—"))
            out.append(
                f'<tr><td><span class="pdf-b {sev}">{_e(sev.upper())}</span></td>'
                f'<td class="mono">{int(g.get("count") or 1)}×</td>'
                f'<td class="mono small">{_e(_utc_span(g.get("t0"), g.get("t1"), sec=True))}</td>'
                f'<td>{_e(cats)}{dec_tag}{al_tag}<br>{_e(summ)}</td>'
                f'<td class="mono" style="word-break:break-all">{_e(eff)}</td>'
                f'<td class="mono">{accts_hosts}</td></tr>'
            )
        out.append('</tbody></table>')
    if chains:
        out.append('<h3>Logon → Execution Chains (Correlated by LogonId)</h3>')
        out.append('<table class="pdf-tbl"><thead><tr>'
                   '<th>Sev</th><th>Account &amp; Host</th><th>Logon Origin</th><th>Commands Executed</th></tr></thead><tbody>')
        for ch in chains:
            sev = str(ch.get("max_sev") or "info")
            origin = _e(scrub(ch.get("src_ip") or "local"))
            if ch.get("logon_type_label"):
                origin += f" ({_e(ch['logon_type_label'])})"
            cmds_parts = []
            for ex in (ch.get("executions") or []):
                ex_t = f"[{_utc(ex.get('t'), True)}] " if ex.get("t") is not None else ""
                cmds_parts.append(_e(ex_t + scrub((ex.get("effective_text") or ex.get("command") or "")[:360])))
            cmds_html = "<br>".join(cmds_parts)
            logon_t = f"<br>Logon: {_e(_utc(ch.get('t_logon'), True))}" if ch.get("t_logon") is not None else ""
            out.append(
                f'<tr><td><span class="pdf-b {sev}">{_e(sev.upper())}</span></td>'
                f'<td class="mono">{_e(scrub(ch.get("account") or "—"))} @ {_e(scrub(ch.get("host") or "—"))}<br>'
                f'LogonId {_e(ch.get("logon_id") or "—")}{logon_t}</td>'
                f'<td class="mono">{origin}</td>'
                f'<td class="mono" style="word-break:break-all">{cmds_html}</td></tr>'
            )
        out.append('</tbody></table>')
    if al_rows:
        out.append('<h3>AppLocker Script &amp; Blocked Executions</h3>')
        out.append('<table class="pdf-tbl"><thead><tr>'
                   '<th>Verdict</th><th>Policy</th><th>Window (UTC)</th><th>File Path</th><th>Rule</th><th>Count</th>'
                   '</tr></thead><tbody>')
        for r in al_rows:
            v = str(r.get("verdict") or "")
            bcls = "high" if v == "blocked" else ("medium" if v == "would_block" else "low")
            out.append(
                f'<tr><td><span class="pdf-b {bcls}">{_e(v.upper() or "—")}</span></td>'
                f'<td class="mono">{_e(r.get("policy") or "—")}</td>'
                f'<td class="mono small">{_e(_utc_span(r.get("t0"), r.get("t1"), sec=True))}</td>'
                f'<td class="mono small">{_e(scrub(r.get("file_path") or "—"))}</td>'
                f'<td>{_e(scrub(r.get("rule") or "—"))}</td>'
                f'<td class="mono">{int(r.get("count") or 1):,}</td></tr>'
            )
        out.append('</tbody></table>')
    out.append('</section>')
    return "\n".join(out), len(groups) + len(chains) + len(al_rows)


def _link_proof(c):
    if not c.get("pid"):
        return ""
    pid = f' · PID {_e(c["pid"])}'
    if c.get("how") != "same event":
        pid += f' · same host and PID at 4648 {_e(_utc(c.get("event_t"), True))}'
    return pid


def _unmatched(u, scrub):
    parts = [scrub(u["host"]), f'PID {u["pid"]}', f'4648 {_utc(u["event_t"], True)}']
    if u.get("launch_t") is not None:
        parts.extend([f'launch {_utc(u["launch_t"], True)}', scrub(u["command"])])
    parts.append(u["reason"])
    if u["count"] > 1:
        parts.append(f'{u["count"]} events (first shown)')
    return '<span class="small">Unmatched — not linked: ' + " · ".join(_e(p) for p in parts if p) + '</span>'


def _sec_kerberos_auth(snap, scrub):
    ka = snap.get("kerberos_analysis") or {}
    st = ka.get("stats") or {}
    findings = ka.get("findings") or []
    spns = ka.get("spn_targets") or []
    exps = ka.get("explicit_targets") or []
    fails = ka.get("kerb_failures") or []
    pkgs = ka.get("auth_packages") or []
    ltypes = ka.get("logon_types") or []
    encs = ka.get("encryption_breakdown") or []
    cmd_ev = snap.get("command_evidence") or {}
    cmd_groups = cmd_ev.get("groups") or []
    has_auth = bool(st.get("total_auth_events") or findings or spns or exps or fails)
    if not has_auth and not cmd_groups:
        return "", 0
    k_lo, k_hi = (st.get("t0"), st.get("t1")) if (st.get("t0") is not None or st.get("t1") is not None) else _span_bounds(
        findings + spns + exps + fails + (ka.get("account_summary") or [])
    )
    k_win = f' · Window: {_e(_utc_span(k_lo, k_hi))}' if (k_lo is not None or k_hi is not None) else ""
    sec_title = "Kerberos &amp; Windows Authentication Analysis" if has_auth else "Command Evidence Analysis"
    out = [f'<section class="pdf-sec pdf-break" id="sec-kerberos"><h2>{sec_title}</h2>']
    if has_auth:
        out.append(
            f'<p class="ws-marks-note">Analyzed {int(st.get("total_auth_events") or 0):,} Windows auth events · '
            f'TGT (4768): {int(st.get("tgt_requests") or 0):,} · TGS (4769): {int(st.get("tgs_requests") or 0):,} · '
            f'Renewals (4770): {int(st.get("ticket_renewals") or 0):,} · '
            f'Pre-Auth Fail (4771): {int(st.get("preauth_failures") or 0):,} · '
            f'RC4: {int(st.get("rc4_tickets") or 0):,} · AES: {int(st.get("aes_tickets") or 0):,} · '
            f'Kerberos logons: {int(st.get("kerb_logons") or 0):,} · NTLM: {int(st.get("ntlm_logons") or 0):,} · '
            f'Explicit 4648: {int(st.get("explicit_4648") or 0):,} · Elevated: {int(st.get("elevated_logons") or 0):,}{k_win}.</p>'
        )
    for bs in (ka.get("blind_spots") or []):
        out.append(f'<p class="pdf-note"><strong>Visibility note:</strong> {_e(scrub(bs))}</p>')
    if findings:
        out.append(f'<h3>Kerberos &amp; Auth Attack Findings ({len(findings)})</h3>')
        out.append('<table class="pdf-tbl"><thead><tr>'
                   '<th>Sev</th><th>Finding</th><th>Window (UTC)</th><th>Count</th><th>Summary</th><th>Accounts &amp; IPs</th><th>Services / Targets</th>'
                   '</tr></thead><tbody>')
        for f in findings:
            sev = str(f.get("severity") or "medium").lower()
            accts_ips = _e(scrub(", ".join(f.get("accounts") or []) or "—")) + "<br>" + _e(scrub(", ".join(f.get("src_ips") or []) or "—"))
            svcs = _e(scrub(", ".join(f.get("services") or f.get("hosts") or []) or "—"))
            atk_tag = f' · <span class="mono">{_e(f["attack_id"])}</span>' if f.get("attack_id") else ""
            priv_tag = ("<br><strong>" + _e(", ".join(f["priv_rids"])) + "</strong>") if f.get("priv_rids") else ""
            out.append(
                f'<tr><td><span class="pdf-b {sev}">{_e(sev.upper())}</span></td>'
                f'<td><strong>{_e(f.get("title") or f.get("rule") or "")}</strong><br>'
                f'<span class="mono">{_e(f.get("rule") or "")}</span>{atk_tag}{priv_tag}</td>'
                f'<td class="mono small">{_e(_utc_span(f.get("t0"), f.get("t1"), sec=True))}</td>'
                f'<td class="mono">{int(f.get("count") or 0):,}</td>'
                f'<td>{_e(scrub(f.get("summary") or ""))}</td>'
                f'<td class="mono">{accts_ips}</td><td class="mono">{svcs}</td></tr>'
            )
        out.append('</tbody></table>')
    if pkgs or ltypes:
        if pkgs:
            out.append('<h3>Authentication Packages (4624 / 4625)</h3>')
            out.append('<table class="pdf-tbl"><thead><tr><th>Package</th><th>OK</th><th>Fail</th><th>Share</th></tr></thead><tbody>')
            for r in pkgs:
                out.append(
                    f'<tr><td class="mono">{_e(r.get("package") or "—")}</td>'
                    f'<td class="mono">{int(r.get("ok") or 0):,}</td>'
                    f'<td class="mono">{int(r.get("fail") or 0):,}</td>'
                    f'<td class="mono">{_e(str(r.get("pct")) + "%" if r.get("pct") is not None else "—")}</td></tr>'
                )
            out.append('</tbody></table>')
        if ltypes:
            out.append('<h3>Logon Types &amp; Elevation</h3>')
            out.append('<table class="pdf-tbl"><thead><tr><th>Type</th><th>OK</th><th>Fail</th><th>Kerberos</th><th>NTLM</th><th>Elevated</th></tr></thead><tbody>')
            for r in ltypes:
                out.append(
                    f'<tr><td class="mono">{_e(str(r.get("code") or "?"))} · {_e(r.get("label") or "Other")}</td>'
                    f'<td class="mono">{int(r.get("ok") or 0):,}</td>'
                    f'<td class="mono">{int(r.get("fail") or 0):,}</td>'
                    f'<td class="mono">{int(r.get("kerberos") or 0):,}</td>'
                    f'<td class="mono">{int(r.get("ntlm") or 0):,}</td>'
                    f'<td class="mono">{int(r.get("elevated") or 0):,}</td></tr>'
                )
            out.append('</tbody></table>')
    if encs:
        out.append('<h3>Kerberos Ticket Encryption Profile (4768 / 4769)</h3>')
        out.append('<table class="pdf-tbl"><thead><tr><th>Code</th><th>Algorithm</th><th>Risk</th><th>TGT</th><th>TGS</th><th>Total</th></tr></thead><tbody>')
        for r in encs:
            rk = str(r.get("risk") or "unknown")
            bcls = "high" if rk in ("critical", "weak") else "low"
            out.append(
                f'<tr><td class="mono">{_e(r.get("code") or "—")}</td>'
                f'<td class="mono">{_e(r.get("label") or "—")}</td>'
                f'<td><span class="pdf-b {bcls}">{_e(rk.upper())}</span></td>'
                f'<td class="mono">{int(r.get("tgt") or 0):,}</td>'
                f'<td class="mono">{int(r.get("tgs") or 0):,}</td>'
                f'<td class="mono">{int(r.get("total") or 0):,}</td></tr>'
            )
        out.append('</tbody></table>')
    if spns:
        out.append(f'<h3>Kerberos Service Tickets / SPNs Accessed (4769 · {len(spns)})</h3>')
        out.append('<table class="pdf-tbl"><thead><tr><th>SPN / Service</th><th>Account</th><th>Window (UTC)</th><th>Count</th><th>RC4</th><th>AES</th><th>Source IPs</th></tr></thead><tbody>')
        for r in spns:
            out.append(
                f'<tr><td class="mono">{_e(scrub(r.get("service") or "—"))}</td>'
                f'<td class="mono">{_e(scrub(r.get("account") or "—"))}</td>'
                f'<td class="mono small">{_e(_utc_span(r.get("t0"), r.get("t1")))}</td>'
                f'<td class="mono">{int(r.get("count") or 0):,}</td>'
                f'<td class="mono">{int(r.get("rc4_count") or 0):,}</td>'
                f'<td class="mono">{int(r.get("aes_count") or 0):,}</td>'
                f'<td class="mono">{_e(scrub(", ".join(r.get("src_ips") or []) or "—"))}</td></tr>'
            )
        out.append('</tbody></table>')
    if exps:
        out.append(f'<h3>Explicit Credential Destinations (Event 4648 · {len(exps)})</h3>')
        if ka.get('command_reason') == 'no-launch-records':
            out.append('<p>No process launch records for these hosts in the case.</p>')
        out.append('<table class="pdf-tbl"><thead><tr><th>Target Server</th><th>Process</th><th>Command</th>'
                   '<th>Subject → Target</th><th>Window (UTC)</th><th>Count</th></tr></thead><tbody>')
        for r in exps:
            who = _e(scrub(r.get("subject_account") or "—")) + " → " + _e(scrub(r.get("target_account") or "—"))
            csum = r.get("command_summary")
            if csum:
                lines = [f'<strong>{_e(csum.get("preview") or "")}</strong>']
                gids = csum.get("group_ids") or []
                if gids:
                    links = ", ".join(f'<a href="#cmd-{_e(gid)}">{_e(gid)}</a>' for gid in gids)
                    lines.append(f'<span class="small">Groups: {links} (full details in workbook Command evidence sheet)</span>')
                lines.append(f'<span class="small">Outcome: {_e(csum.get("observed_outcome") or "attempt only")}</span>')
                for g in r.get("command_gaps") or []:
                    lines.append(
                        f'<span class="small">unresolved: {_e(g.get("reason") or "")}'
                        + (f' for {_e(scrub(g["host"]))} in {_e(_utc_span(g.get("t0"), g.get("t1"), sec=True))}'
                           if g.get("host") else '')
                        + (f' ({int(g.get("count") or 0):,})' if int(g.get("count") or 0) > 1 else '') + '</span>'
                    )
                if csum.get("unmatched_count"):
                    lines.append(f'<span class="small">Unmatched candidates (not linked): {int(csum["unmatched_count"]):,}</span>')
            else:
                lines = [f'{_e(scrub(c.get("command") or ""))}<br><span class="small">{_e(c.get("how") or "")} · '
                         f'{_e(scrub(c.get("host") or ""))} · '
                         f'{_e(scrub(c.get("source") or ""))} · {_e(_utc(c.get("t"), True))}{_link_proof(c)} · record '
                         f'{_e(c.get("ref") or "")}</span>' for c in r.get("commands") or []]
                lines += [f'<span class="small">no command: {_e(g.get("reason") or "")}'
                          + (f' for {_e(scrub(g["host"]))} in {_e(_utc_span(g.get("t0"), g.get("t1"), sec=True))}'
                             if g.get("host") else '')
                          + (f' ({int(g.get("count") or 0):,})' if int(g.get("count") or 0) > 1 else '') + '</span>'
                          for g in r.get("command_gaps") or []]
                if r.get("command_gaps"):
                    lines.extend(_unmatched(u, scrub) for u in r.get("unmatched") or [])
            cmd = f'<td class="mono small">{"<br>".join(lines) or "Not evaluated in this snapshot"}</td>'
            out.append(
                f'<tr><td class="mono">{_e(scrub(r.get("target_server") or "—"))}</td>'
                f'<td class="mono">{_e(scrub(r.get("process") or "—"))}</td>'
                + cmd +
                f'<td class="mono">{who}</td>'
                f'<td class="mono small">{_e(_utc_span(r.get("t0"), r.get("t1")))}</td>'
                f'<td class="mono">{int(r.get("count") or 0):,}</td></tr>'
            )
        out.append('</tbody></table>')
    if cmd_groups:
        cst = cmd_ev.get("stats") or {}
        out.append(
            f'<h3>Command Evidence Summary ({len(cmd_groups)} groups · {int(cst.get("distinct_commands") or 0):,} distinct commands · '
            f'{int(cst.get("variants") or 0):,} variants)</h3>'
            '<p class="small">Compact summary of all command groups, suspicious variants and exceptions; full per-variant evidence is in workbook sheet <strong>Command evidence</strong>.</p>'
        )
        out.append('<table class="pdf-tbl"><thead><tr><th>Group</th><th>Executable &amp; Host</th>'
                   '<th>Identity &amp; Destination</th><th>Counts &amp; Timing</th><th>Representative &amp; Relevant Exceptions (Masked)</th></tr></thead><tbody>')
        for g in cmd_groups:
            gid = str(g.get("group_id") or "")
            who_g = _e(scrub(g.get("caller") or "—"))
            sup_g = ", ".join(g.get("supplied_identities") or ())
            if sup_g:
                who_g += " → " + _e(scrub(sup_g))
            dst_g = _e(scrub(g.get("destination") or "—"))
            vol_lbl = f'{int(g.get("attempts") or 0):,} attempts' if g.get("linked") else f'{int(g.get("executions") or 0):,} executions'
            if g.get("records"):
                vol_lbl = f'{g["records"]:,} recorded (launch unconfirmed)'
            cnt_g = (f'{vol_lbl} · {int(g.get("process_instances") or 0):,} inst · '
                     f'{int(g.get("distinct_commands") or 0):,} distinct<br>'
                     f'<span class="small">{_e(g.get("cadence") or "")} · '
                     f'{"linked 4648" if g.get("linked") else "unlinked evidence"}</span>')
            variants = g.get("variants") or []
            # Show dominant representative + ALL suspicious or exception variants (never arbitrarily cut off exceptions)
            relevant = []
            for idx, v in enumerate(variants):
                if idx == 0 or v.get("suspicious") or v.get("is_exception"):
                    relevant.append(v)
            omitted = len(variants) - len(relevant)
            v_lines = []
            for v in relevant:
                tags = []
                if v.get("suspicious"):
                    tags.append("SUSPICIOUS")
                if v.get("is_exception"):
                    tags.append("EXCEPTION")
                if v.get("encoded"):
                    tags.append(str(v.get("encoding_kind") or "encoded"))
                tag_s = (" [" + ", ".join(tags) + "]") if tags else ""
                v_vol = int(v.get("attempts") or 0) if v.get("linked") else int(v.get("executions") or v.get("records") or 0)
                v_lines.append(f'<span class="mono">{_e(v.get("variant_id") or "")}</span> ({v_vol:,}x){_e(tag_s)}: '
                               f'{_e(scrub(v.get("command_masked") or ""))}')
            if omitted > 0:
                v_lines.append(f'<span class="small">+{omitted:,} additional routine variants in workbook Command evidence sheet ({_e(gid)})</span>')
            asmt = g.get("assessment") or {}
            if asmt:
                imp = asmt.get("observed_impact") or {}
                a_hdr = (
                    f'<strong>{_e(asmt.get("category_label") or asmt.get("category") or "")}</strong> '
                    f'({_e(asmt.get("category") or "")}) · '
                    f'risk: {_e(asmt.get("security_risk") or "unknown")} · '
                    f'malice: {_e(asmt.get("malicious_likelihood") or "unknown")} · '
                    f'abnormality: {_e(asmt.get("operational_abnormality") or "unknown")} · '
                    f'confidence: {_e(asmt.get("evidence_confidence") or "low")} · '
                    f'impact: {_e(imp.get("status") or "unknown")}'
                )
                v_lines.insert(0, f'<span class="small">{a_hdr}<br>{_e(scrub(asmt.get("most_plausible") or ""))}</span>')
                miss = asmt.get("missing_evidence") or []
                if miss:
                    v_lines.insert(1, f'<span class="small"><em>Limits:</em> {_e(scrub("; ".join(miss)))}</span>')
            out.append(
                f'<tr id="cmd-{_e(gid)}"><td class="mono">{_e(gid)}</td>'
                f'<td class="mono">{_e(scrub(g.get("executable") or "—"))}<br><span class="small">{_e(scrub(g.get("host") or "—"))}</span></td>'
                f'<td class="mono small">{who_g}<br>{dst_g}</td>'
                f'<td class="mono small">{cnt_g}</td>'
                f'<td class="mono small">{"<br>".join(v_lines)}</td></tr>'
            )
        out.append('</tbody></table>')
    if fails:
        out.append(f'<h3>Decoded Kerberos Failures (4771 / 4768 / 4769 · {len(fails)})</h3>')
        out.append('<table class="pdf-tbl"><thead><tr><th>Event</th><th>Status &amp; Meaning</th><th>Account</th><th>Window (UTC)</th><th>Source IPs</th><th>Count</th></tr></thead><tbody>')
        for r in fails:
            st_lbl = _e(str(r.get("status_code") or "")) + " · " + _e(str(r.get("status_name") or "")) + "<br>" + _e(str(r.get("meaning") or ""))
            out.append(
                f'<tr><td class="mono">{_e(str(r.get("event_id") or "—"))}</td>'
                f'<td class="mono">{st_lbl}</td>'
                f'<td class="mono">{_e(scrub(r.get("account") or "—"))}</td>'
                f'<td class="mono small">{_e(_utc_span(r.get("t0"), r.get("t1")))}</td>'
                f'<td class="mono">{_e(scrub(", ".join(r.get("src_ips") or []) or "—"))}</td>'
                f'<td class="mono">{int(r.get("count") or 0):,}</td></tr>'
            )
        out.append('</tbody></table>')
    out.append('</section>')
    return "\n".join(out), len(findings) + len(spns) + len(exps) + len(cmd_groups)


def _sec_indicators_and_scope(snap):
    inds = snap.get("indicators") or []
    scope = snap.get("scope") or []
    if not inds and not scope:
        return "", 0
    out = ['<section class="pdf-sec pdf-break" id="sec-scope"><h2>Signal Indicators &amp; Investigation Scope</h2>']
    if inds:
        out.append(f'<h3>Signal Indicators ({len(inds)})</h3>'
                   '<table class="pdf-tbl"><thead><tr>'
                   '<th>Type</th><th>Values</th><th>Episodes</th><th>First Seen (UTC)</th>'
                   '</tr></thead><tbody>')
        for r in inds:
            out.append(
                f'<tr><td><span class="pdf-badge b-src">{_e(r.get("typ"))}</span></td>'
                f'<td class="mono small">{_e(", ".join(r.get("values") or []))}</td>'
                f'<td class="mono small"><div class="pdf-chips">{_ep_links(r.get("episodes") or [])}</div></td>'
                f'<td class="mono small">{_e(_utc(r.get("first")))}</td></tr>'
            )
        out.append('</tbody></table>')
    if scope:
        out.append('<h3>Scope, Criteria &amp; Methodology</h3><table class="pdf-tbl"><tbody>')
        for s in scope:
            out.append(f'<tr><th style="width:220px;text-align:left">{_e(s.get("label"))}</th>'
                       f'<td class="small">{_e(s.get("text"))}</td></tr>')
        out.append('</tbody></table>')
    out.append('</section>')
    return "\n".join(out), len(inds)


def _sec_claims(snap, scrub):
    """E(h): every claim and what bears on it, the rows the workbook's Claims sheet holds (claims.xref)."""
    from voyager.analyzers.incident import claims as cl
    rows = list(cl.xref(snap.get("claims"), snap.get("witnesses"), snap.get("gaps")))
    if not rows:
        return "", 0
    cols = ["claim", "status", "claim text", "relation", "ref", "source", "time (UTC)", "proof or state", "why"]
    at = [cl.XREF_COLS.index(c) for c in cols]
    out = ['<section class="pdf-sec pdf-break" id="sec-claims"><h2>Claims and their evidence</h2>',
           '<table class="pdf-tbl"><thead><tr>' + "".join(f"<th>{_e(c)}</th>" for c in cols) + "</tr></thead><tbody>"]
    for r in rows:
        out.append("<tr>" + "".join(f"<td>{_e(scrub(str(r[i])))}</td>" for i in at) + "</tr>")
    out.append("</tbody></table></section>")
    return "".join(out), len({r[0] for r in rows})
