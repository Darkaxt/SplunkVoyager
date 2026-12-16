"""Time charts: the multi-lane activity timeline and the per-change spike mini chart."""
import math

from voyager.analyzers.incident.pdf_report.fmt import _SEV_COL, _e, _num, _trunc, _utc_short


# Lanes the printed timeline holds legibly (docs/components/pdf.md); the rest are counted under it
_TIMELINE_LANES = 12


def _render_timeline_svg(snap, marked_set):
    """Render a crisp light-theme Multi-Lane Activity & Episode Timeline SVG."""
    series = snap.get("series") or {}
    eps = [e for e in (snap.get("episodes") or []) if e.get("state") != "base" and e.get("id") not in marked_set]

    t0, t1 = (snap.get("period") or [None, None])[:2]
    for pts in series.values():
        for t, _ in pts or ():
            t0 = t if t0 is None or t < t0 else t0
            t1 = t if t1 is None or t > t1 else t1
    for e in eps:
        if e.get("t") is not None:
            t0 = e["t"] if t0 is None or e["t"] < t0 else t0
            e1 = e.get("t1") or e["t"]
            t1 = e1 if t1 is None or e1 > t1 else t1
    if t0 is None or t1 is None:
        return '<div class="pdf-empty">No time-series or dated episodes available for timeline rendering.</div>'
    if t1 <= t0:
        t1 = t0 + 3600

    eps_by_src = {}
    for e in eps:
        src = e.get("source") or ""
        if src:
            eps_by_src.setdefault(src, []).append(e)
    sources = list(series.keys())
    for src in eps_by_src:
        if src not in series:
            sources.append(src)
    sev_rank = {"high": 0, "medium": 1, "low": 2}
    sources.sort(key=lambda s: (
        min((sev_rank.get(e.get("sev"), 2) for e in eps_by_src.get(s, ())), default=3),
        -len(eps_by_src.get(s, ())),
        -sum(n for _, n in (series.get(s) or ())),
        s,
    ))
    n_hidden = max(0, len(sources) - _TIMELINE_LANES)
    sources = sources[:_TIMELINE_LANES]
    if not sources:
        return '<div class="pdf-empty">No log source lanes recorded.</div>'

    W, LBL_W, PAD_R, AXIS_H, LANE_H = 920, 235, 18, 24, 28
    H = AXIS_H + len(sources) * LANE_H + 10

    def x_of(t):
        return LBL_W + ((float(t) - t0) / max(1.0, float(t1 - t0))) * (W - LBL_W - PAD_R)

    parts = [
        f'<svg class="pdf-svg" viewBox="0 0 {W} {H}" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Multi-lane Timeline">',
        f'<rect x="0" y="0" width="{W}" height="{H}" rx="8" fill="#ffffff" stroke="#cbd5e1"/>',
        f'<rect x="0" y="0" width="{W}" height="{AXIS_H}" fill="#f1f5f9"/>',
    ]
    for i in range(7):
        tt = t0 + (i / 6.0) * (t1 - t0)
        x = x_of(tt)
        parts.append(f'<line x1="{x:.1f}" y1="{AXIS_H}" x2="{x:.1f}" y2="{H}" stroke="#e2e8f0" stroke-width="1"/>')
        anc = "end" if i == 6 else ("start" if i == 0 else "middle")
        parts.append(f'<text x="{x:.1f}" y="15" text-anchor="{anc}" font-size="9.5" font-family="ui-monospace,monospace" '
                     f'fill="#475569">{_e(_utc_short(tt))}</text>')

    for idx_s, src in enumerate(sources):
        y = AXIS_H + idx_s * LANE_H
        bg = "#f8fafc" if idx_s % 2 else "#ffffff"
        parts.append(f'<rect x="1" y="{y}" width="{W - 2}" height="{LANE_H}" fill="{bg}"/>')
        parts.append(f'<line x1="0" y1="{y + LANE_H}" x2="{W}" y2="{y + LANE_H}" stroke="#e2e8f0"/>')
        tr_eps = eps_by_src.get(src, [])
        top_sev = min((sev_rank.get(e.get("sev"), 2) for e in tr_eps), default=3)
        dot_c = "#dc2626" if top_sev == 0 else ("#d97706" if top_sev == 1 else "#64748b")
        parts.append(f'<circle cx="10" cy="{y + LANE_H / 2:.1f}" r="3.2" fill="{dot_c}"/>')
        parts.append(f'<text x="18" y="{y + LANE_H / 2 + 3.5:.1f}" font-size="9.5" font-family="ui-monospace,monospace" '
                     f'fill="#0f172a">{_e(_trunc(src, 31))}</text>')

        pts = series.get(src) or []
        if pts:
            max_log = max(0.5, math.log10(1 + max(1, *(n for _, n in pts))))
            for t, n in pts:
                if not n:
                    continue
                x = x_of(t)
                bh = max(2.5, (math.log10(1 + n) / max_log) * (LANE_H - 7))
                parts.append(f'<rect x="{x - 1.5:.1f}" y="{y + LANE_H - 3 - bh:.1f}" width="3" height="{bh:.1f}" '
                             f'rx="0.8" fill="#0284c7" opacity="0.5"/>')

        for ep in sorted(tr_eps, key=lambda e: -((e.get("t1") or e.get("t") or 0) - (e.get("t") or 0))):
            if ep.get("t") is None:
                continue
            x0 = max(LBL_W, x_of(ep["t"]))
            x1 = min(W - PAD_R, max(x0 + 8, x_of(ep.get("t1") or ep["t"])))
            bw = max(8.0, x1 - x0)
            col = _SEV_COL.get(ep.get("sev"), "#64748b")
            op = 0.28 if bw > 140 else 0.85
            parts.append(f'<rect x="{x0:.1f}" y="{y + 4}" width="{bw:.1f}" height="{LANE_H - 8}" rx="3.5" '
                         f'fill="{col}" opacity="{op}" stroke="{col}" stroke-width="1"/>')
            if bw >= 22:
                tc = "#0f172a" if bw > 140 else "#ffffff"
                parts.append(f'<text x="{x0 + 4:.1f}" y="{y + LANE_H / 2 + 3:.1f}" font-size="8.5" font-weight="700" '
                             f'fill="{tc}">{_e(ep["id"])}</text>')

    parts.append("</svg>")
    if n_hidden:
        parts.append(f'<p class="pdf-muted small">{n_hidden:,} more log source{"s are" if n_hidden > 1 else " is"} not '
                     'drawn as lanes; lanes go to the sources with the most severe episodes first, then the most '
                     'episodes and events.</p>')
    return "\n".join(parts)


def _render_spike_chart_svg(pts, ep):
    """Focused mini bar chart of ONE source highlighting the spike/change window in red/amber vs baseline."""
    W, H, PAD_L, PAD_R, PAD_T, PAD_B = 340, 112, 34, 10, 16, 20
    if not pts:
        return (f'<svg class="pdf-mini-svg" viewBox="0 0 {W} {H}" xmlns="http://www.w3.org/2000/svg">'
                f'<rect x="0" y="0" width="{W}" height="{H}" rx="6" fill="#f8fafc" stroke="#cbd5e1"/>'
                f'<text x="{W/2}" y="{H/2}" text-anchor="middle" font-size="10" fill="#64748b">'
                f'Point detection at {_e(_utc_short(ep.get("t")))}</text></svg>')

    s_pts = sorted(pts, key=lambda p: p[0])
    e0 = ep.get("t")
    e1 = ep.get("t1") or e0
    if len(s_pts) > 96 and e0 is not None:
        span = max(86400, (e1 - e0) * 4)
        win = [p for p in s_pts if e0 - span <= p[0] <= e1 + span]
        if len(win) >= 8:
            s_pts = win
    t_min, t_max = s_pts[0][0], s_pts[-1][0]
    if t_max <= t_min:
        t_max = t_min + 3600
    max_n = max(1, *(n for _, n in s_pts))
    plot_w = W - PAD_L - PAD_R
    plot_h = H - PAD_T - PAD_B

    def x_of(t):
        return PAD_L + ((t - t_min) / max(1.0, float(t_max - t_min))) * plot_w

    col_hi = _SEV_COL.get(ep.get("sev"), "#d97706")
    parts = [
        f'<svg class="pdf-mini-svg" viewBox="0 0 {W} {H}" xmlns="http://www.w3.org/2000/svg">',
        f'<rect x="0" y="0" width="{W}" height="{H}" rx="6" fill="#f8fafc" stroke="#cbd5e1"/>',
    ]
    if e0 is not None:
        bx0 = max(PAD_L, x_of(e0))
        bx1 = min(W - PAD_R, max(bx0 + 6, x_of(e1)))
        parts.append(f'<rect x="{bx0:.1f}" y="{PAD_T}" width="{bx1 - bx0:.1f}" height="{plot_h}" '
                     f'fill="{col_hi}" opacity="0.14"/>')
    parts.append(f'<line x1="{PAD_L}" y1="{PAD_T}" x2="{W - PAD_R}" y2="{PAD_T}" stroke="#e2e8f0" stroke-dasharray="2,2"/>')
    parts.append(f'<line x1="{PAD_L}" y1="{H - PAD_B}" x2="{W - PAD_R}" y2="{H - PAD_B}" stroke="#94a3b8"/>')
    parts.append(f'<text x="{PAD_L - 4}" y="{PAD_T + 4}" text-anchor="end" font-size="8.5" fill="#475569">{_e(_num(max_n))}</text>')
    parts.append(f'<text x="{PAD_L - 4}" y="{H - PAD_B}" text-anchor="end" font-size="8.5" fill="#64748b">0</text>')

    bw = max(2.2, min(8.0, plot_w / max(10, len(s_pts)) * 0.8))
    for t, n in s_pts:
        x = x_of(t)
        bh = max(1.5, (n / max_n) * plot_h) if n else 0
        in_win = e0 is not None and (e0 - 3600 <= t <= e1 + 3600)
        fill = col_hi if in_win else "#64748b"
        op = "0.92" if in_win else "0.52"
        if bh:
            parts.append(f'<rect x="{x - bw/2:.1f}" y="{H - PAD_B - bh:.1f}" width="{bw:.1f}" height="{bh:.1f}" '
                         f'rx="1" fill="{fill}" opacity="{op}"/>')

    parts.append(f'<text x="{PAD_L}" y="{H - 5}" font-size="8.5" font-family="ui-monospace,monospace" fill="#475569">{_e(_utc_short(t_min))}</text>')
    parts.append(f'<text x="{W - PAD_R}" y="{H - 5}" text-anchor="end" font-size="8.5" font-family="ui-monospace,monospace" fill="#475569">{_e(_utc_short(t_max))}</text>')
    parts.append(f'<text x="{W - PAD_R}" y="11" text-anchor="end" font-size="8.5" font-weight="700" fill="{col_hi}">Peak {_e(_num(max_n))}/bin</text>')
    parts.append("</svg>")
    return "\n".join(parts)
