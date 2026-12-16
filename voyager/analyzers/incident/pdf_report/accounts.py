"""Credentials found (the only place clear values appear) and the logon / account activity section."""
from voyager.analyzers.incident.pdf_report.fmt import _e, _ep_links, _num, _utc, _utc_short, _utc_span
from voyager.analyzers.incident.pdf_report.summary import _chain_badge_pdf, _chain_trail_pdf, _tier_badge_pdf


def _cred_priority_group(c):
    ct = str(c.get("cred_type") or "").strip()
    verd = str(c.get("verdict") or "").strip().lower()
    if verd == "in clear" and (ct == "Password" or not ct):
        return "passwords"
    if ct in ("API Key", "API Key ID", "Session Token", "JWT", "Token", "Private Key") or verd in ("token", "key id", "private key"):
        return "tokens"
    return "other"


def _sec_credentials(creds, snap=None, mask_creds=False):
    """Section 4: ALWAYS uses exact `<h2>Credentials found</h2>` heading and groups by priority:
      4.1 Clear-Text Passwords (highest risk)
      4.2 API Keys, Session Tokens, JWTs & Private Keys
      4.3 Password Hashes, Redacted & Placeholders (verification ledger)"""
    rows = list(creds or [])
    if not rows:
        return "", (0, 0, 0)
    assess_by_ref = {
        c["ref"]: c for c in (((snap or {}).get("assessment") or {}).get("credentials") or [])
        if isinstance(c, dict) and c.get("ref")
    }
    pw_rows = [c for c in rows if _cred_priority_group(c) == "passwords"]
    tok_rows = [c for c in rows if _cred_priority_group(c) == "tokens"]
    oth_rows = [c for c in rows if _cred_priority_group(c) == "other"]
    wd_cnt = sum(1 for c in pw_rows if (c.get("quality") or (assess_by_ref.get(c.get("ref")) or {}).get("quality")) == "identifier_like")

    out = ['<section class="pdf-sec pdf-break" id="sec-creds"><h2>Credentials found</h2>']
    out.append(
        '<div class="pdf-chips" style="margin-bottom:10px">'
        f'<span class="pdf-badge b-high">{len(pw_rows)} Clear Password(s)</span>'
        + (f'<span class="pdf-badge b-low">{wd_cnt} Word+Digits (verify)</span>' if wd_cnt else '')
        + f'<span class="pdf-badge b-medium">{len(tok_rows)} API Key(s) / Token(s) / JWT(s)</span>'
        + f'<span class="pdf-badge b-low">{len(oth_rows)} Hash(es) / Redacted / Other</span>'
        + '</div>'
    )

    def render_table(title_txt, badge_cls, items, show_samples=True):
        if not items:
            return ""
        t = [f'<div class="pdf-subsec"><h3 class="pdf-cred-hdr {badge_cls}">{_e(title_txt)} ({len(items)})</h3>',
             '<table class="pdf-tbl"><thead><tr>'
             '<th>Ref</th><th>Type</th><th>Assessment</th><th>Account</th><th>Value</th><th>Verdict</th>'
             '<th>Window (UTC)</th><th>Where Seen &amp; Episodes</th>'
             '</tr></thead><tbody>']
        for c in items:
            is_clear = c.get("verdict") == "in clear"
            a_info = c if c.get("tier") else (assess_by_ref.get(c.get("ref")) or {})
            a_tier = a_info.get("tier") or ("at_risk" if is_clear else "non_secret")
            tcls, ttxt = _tier_badge_pdf(a_tier)
            a_reason = ((a_info.get("risk_reasons") or [])[:1] or (a_info.get("mitigating") or [])[:1] or [""])[0]
            a_vec = a_info.get("exposure_vector") or ""
            c_lk = a_info.get("chain_likelihood") or ""
            c_lbl = a_info.get("chain_label") or ""
            c_trail = _chain_trail_pdf(a_info.get("chain_hops") or [], lambda x: str(x or ""))
            c_badge_html = ""
            if c_lk and c_lk != "none":
                cc, ct = _chain_badge_pdf(c_lk, c_lbl)
                c_badge_html = f' <span class="pdf-badge {cc}">{_e(ct)}</span>'
            assess_html = (
                f'<span class="pdf-badge {tcls}">{_e(ttxt)}</span>{c_badge_html}'
                + (f'<div class="pdf-assess-sub mono">{_e(c_trail)}</div>' if c_trail else "")
                + (f'<div class="pdf-assess-sub">{_e(a_vec)}</div>' if a_vec else "")
                + (f'<div class="pdf-assess-sub">{_e(a_reason)}</div>' if a_reason else "")
            )
            shown_val = (f'[REDACTED — {c.get("ref") or "secret"}]' if (mask_creds and is_clear) else c.get("value"))
            val_html = (f'<code class="cred-secret" data-ref="{_e(c.get("ref"))}">{_e(shown_val)}</code>'
                        if is_clear else f'<code class="pdf-code">{_e(c.get("value") or "—")}</code>')
            where = " · ".join(x for x in [
                ", ".join(c.get("hosts") or []),
                ", ".join(c.get("channels") or []),
                ", ".join(c.get("sources") or []),
            ] if x) or "—"
            ep_chips = f'<div class="pdf-chips">{_ep_links(c.get("steps") or [])}</div>' if c.get("steps") else ""
            smp_html = ""
            if show_samples and (c.get("samples") or []):
                st, sh, ssrc, sraw = c["samples"][0]
                smp_html = (f'<div class="pdf-raw-snip"><span class="pdf-muted">{_e(_utc(st, True))} · {_e(sh)}</span> '
                            f'<code>{_e(sraw)}</code></div>')
            q_code = c.get("quality") or a_info.get("quality") or ""
            q_lbl = c.get("quality_label") or a_info.get("quality_label") or ""
            q_cls = {"strong": "b-high", "moderate": "b-medium", "weak": "b-low", "identifier_like": "b-low"}.get(q_code, "b-low")
            q_badge = f'<div style="margin-top:3px"><span class="pdf-badge {q_cls}">{_e(q_lbl)}</span></div>' if q_lbl else ""
            c_stimes = [s[0] for s in (c.get("samples") or []) if isinstance(s, (list, tuple)) and s and s[0] is not None]
            c_t0 = c.get("t0") if c.get("t0") is not None else (min(c_stimes) if c_stimes else None)
            c_t1 = c.get("t1") if c.get("t1") is not None else (max(c_stimes) if c_stimes else None)
            t.append(
                '<tr>'
                f'<td class="mono">{_e(c.get("ref"))}</td>'
                f'<td><span class="pdf-badge b-src">{_e(c.get("cred_type") or "Credential")}</span>{q_badge}</td>'
                f'<td class="small">{assess_html}</td>'
                f'<td class="mono"><strong>{_e(c.get("account") or "not named")}</strong></td>'
                f'<td>{val_html}{smp_html}</td>'
                f'<td><span class="pdf-badge {"b-high" if is_clear else "b-low"}">{_e(c.get("verdict"))}</span></td>'
                f'<td class="mono small">{_e(_utc_span(c_t0, c_t1))}</td>'
                f'<td class="mono small">{_e(where)}{ep_chips}</td>'
                '</tr>'
            )
        t.append('</tbody></table></div>')
        return "".join(t)

    out.append(render_table("4.1 Clear-Text Passwords (Immediate Rotation Priority)", "hdr-high", pw_rows, show_samples=True))
    out.append(render_table("4.2 API Keys, Session Tokens, JWTs & Private Keys", "hdr-med", tok_rows, show_samples=False))
    out.append(render_table("4.3 Password Hashes, Redacted & Placeholders (Verification Ledger)", "hdr-low", oth_rows, show_samples=False))
    out.append('</section>')
    return "\n".join(out), (len(pw_rows), len(tok_rows), len(oth_rows))


def _sec_logons_and_activity(snap):
    """Section 5: Suspicious Logon & Compromised Account Activity (consolidated per unique account)."""
    lg = snap.get("logons") or {}
    profs = lg.get("accounts") or []
    rows = lg.get("rows") or []
    if not profs and not rows and not lg.get("summary"):
        return "", 0

    out = ['<section class="pdf-sec pdf-break" id="sec-logons"><h2>Suspicious Logon &amp; Compromised Account Activity</h2>']
    if lg.get("summary"):
        out.append(f'<p class="pdf-callout">{_e(lg["summary"])}</p>')

    if profs:
        for p in profs:
            hs = p.get("hourly_summary") or {}
            reasons = "".join(f'<span class="pdf-badge b-high">{_e(r)}</span>' for r in (p.get("compromise_reasons") or []))
            rate_s = (f'avg {_num(hs["avg_per_hour"])}/hr · peak {_num(hs["peak_total"])}/hr @ {_utc(hs.get("peak_hour"))}'
                      if hs.get("peak_total") else "")
            span_s = _utc_span(p.get("first_t"), p.get("last_t")) if (p.get("first_t") is not None or p.get("last_t") is not None) else ""
            out.append(
                f'<div class="pdf-acct-card{" is-comp" if p.get("is_compromised") else ""}">'
                '<div class="pdf-acct-hdr">'
                f'<div><strong class="mono" style="font-size:14px">{_e(p.get("account"))}</strong> {reasons}</div>'
                '<div class="pdf-chips">'
                f'<span class="pdf-chip"><b>OK:</b> {_num(p.get("ok"))}</span>'
                f'<span class="pdf-chip"><b>Failed:</b> {_num(p.get("bad"))}</span>'
                + (f'<span class="pdf-badge {"b-high" if p.get("after_lock") else "b-medium"}">{_num(p.get("locked"))} locked'
                   f'{" · OK after" if p.get("after_lock") else ""}</span>' if p.get("locked") else "")
                + (f'<span class="pdf-chip">{_e(rate_s)}</span>' if rate_s else "")
                + (f'<span class="pdf-chip"><b>Span:</b> {_e(span_s)}</span>' if span_s else "")
                + '</div></div>'
            )

            acts = p.get("actions") or []
            asrcs = p.get("activity_sources") or []
            if acts:
                out.append('<h4>What This Account Checked / Accessed (Cross-Log Actions)</h4>'
                           '<table class="pdf-tbl"><thead><tr>'
                           '<th>Log Source</th><th>Action</th><th>Objects / Interpreted Summary</th><th>Count</th>'
                           '</tr></thead><tbody>')
                for a in acts[:12]:
                    objs = " · ".join(a.get("objects") or [])
                    desc = " — ".join(x for x in [a.get("summary") or "", objs] if x) or (a.get("sig") or "—")
                    smp = (f'<div class="pdf-raw-snip"><code>{_e(a["sample_raw"])}</code></div>'
                           if a.get("sample_raw") else "")
                    out.append(
                        f'<tr><td class="mono small">{_e(a.get("source"))}</td>'
                        f'<td><span class="pdf-badge b-src">{_e(a.get("action") or a.get("fam") or "event")}</span></td>'
                        f'<td>{_e(desc)}{smp}</td>'
                        f'<td class="mono">{_num(a.get("count"))}</td></tr>'
                    )
                out.append('</tbody></table>')
            elif asrcs:
                out.append('<h4>Log Sources Mentioning Account</h4>'
                           '<table class="pdf-tbl"><thead><tr>'
                           '<th>Log Source</th><th>Events</th><th>Span (UTC)</th><th>Sample</th>'
                           '</tr></thead><tbody>')
                for s in asrcs:
                    smp_s = ""
                    if s.get("samples"):
                        st, ssum, sraw = s["samples"][0]
                        smp_s = _e(ssum or sraw)
                    out.append(
                        f'<tr><td class="mono small">{_e(s.get("source"))}</td>'
                        f'<td class="mono">{_num(s.get("events"))}</td>'
                        f'<td class="mono small">{_e(_utc(s.get("t0")))} → {_e(_utc(s.get("t1")))}</td>'
                        f'<td class="small">{smp_s or "—"}</td></tr>'
                    )
                out.append('</tbody></table>')

            tgts = p.get("targets") or []
            if tgts:
                t_tot = max(len(tgts), int(p.get("targets_total") or len(tgts)))
                shown_tgts = tgts[:12]
                t_more = max(0, t_tot - len(shown_tgts))
                more_s = f' <span class="pdf-muted">(+{t_more} more)</span>' if t_more else ""
                out.append(f'<h4>Targets &amp; Services Logged Into ({t_tot}){more_s}</h4>'
                           '<table class="pdf-tbl"><thead><tr>'
                           '<th>Target / Host</th><th>OK</th><th>Fail</th><th>Lock</th>'
                           '<th>Sources</th><th>Program / OS User</th><th>Auth / Via / Failure Codes</th>'
                           '</tr></thead><tbody>')
                for t in shown_tgts:
                    prog_s = " · ".join(x for x in [t.get("programs"), ("OS: " + t["os_users"]) if t.get("os_users") else ""] if x) or "—"
                    det_s = " · ".join(x for x in [t.get("auth"), t.get("via"), t.get("privileges"),
                                                   ("fail: " + t["codes"]) if t.get("codes") else ""] if x) or "—"
                    out.append(
                        f'<tr><td class="mono"><strong>{_e(t.get("label"))}</strong></td>'
                        f'<td class="mono">{_num(t.get("ok"))}</td>'
                        f'<td class="mono">{_num(t.get("bad"))}</td>'
                        f'<td class="mono">{_num(t.get("locked"))}{" · OK after" if t.get("after_lock") else ""}</td>'
                        f'<td class="mono small">{_e(t.get("sources") or "—")}</td>'
                        f'<td class="mono small">{_e(prog_s)}</td>'
                        f'<td class="mono small">{_e(det_s)}</td></tr>'
                    )
                out.append('</tbody></table>')

            co = p.get("co_entities") or []
            if co:
                out.append('<div class="pdf-chips" style="margin-top:6px"><span class="pdf-muted">Co-occurring entities:</span> ' + "".join(
                    f'<span class="pdf-chip">{_e(c["typ"])}: {_e(c["value"])} ({_num(c["count"])})</span>'
                    for c in co
                ) + '</div>')
            if hs.get("top_hours"):
                out.append('<div class="pdf-chips" style="margin-top:5px"><span class="pdf-muted">Busiest hours (UTC):</span> ' + "".join(
                    f'<span class="pdf-chip"><b>{_e(_utc_short(h))}:</b> {_num(ok)} OK'
                    f'{(", " + _num(bad) + " fail") if bad else ""}{(f", {lk} lock") if lk else ""}</span>'
                    for h, ok, bad, lk in hs["top_hours"][:6]
                ) + '</div>')
            out.append('</div>')
    else:
        out.append('<table class="pdf-tbl"><thead><tr>'
                   '<th>Account</th><th>Host</th><th>OK</th><th>Fail</th><th>Lock</th><th>Via</th><th>Codes</th><th>Sources</th>'
                   '</tr></thead><tbody>')
        for r in rows[:40]:
            out.append(
                f'<tr><td class="mono">{_e(r.get("account"))}</td><td class="mono">{_e(r.get("host"))}</td>'
                f'<td class="mono">{_num(r.get("ok"))}</td><td class="mono">{_num(r.get("bad"))}</td>'
                f'<td class="mono">{_num(r.get("locked"))}</td><td class="mono small">{_e(r.get("via") or "—")}</td>'
                f'<td class="mono small">{_e(r.get("codes") or "—")}</td><td class="mono small">{_e(r.get("sources") or "—")}</td></tr>'
            )
        out.append('</tbody></table>')

    out.append('</section>')
    return "\n".join(out), (len(profs) or len(rows))
