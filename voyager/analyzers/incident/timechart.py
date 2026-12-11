"""The report's timeline, drawn in the report (owner, 2026-12-11: a separate page or an iframe "simply doesn't fit at
all"): one lane per source with its hourly activity, its changes (new source, back after a silence, busy window,
spike, volume) as bands and its attack steps as marks, under a row with the scenario's items (What happened) in
order. Every mark opens its card in the report. Plain SVG written here: no script, prints as it shows.

Lanes: every source with a change or a step, in the order of its first one; the sources with activity only are
drawn the same way under a folded list."""
import html
import math

W, LABEL, LANE, TOP, AXIS = 1100, 230, 24, 34, 22
CAT = {"new": ("#2563eb", "new source"), "back": ("#7c3aed", "back after a silence"),
       "busy": ("#d97706", "busy window"), "spike": ("#dc2626", "spike"), "volume": ("#0d9488", "volume"),
       "offhours": ("#9333ea", "unusual hours"), "http": ("#ea580c", "HTTP errors"),
       "secret": ("#b45309", "secret reads"), "size": ("#0891b2", "large response")}
STEP = "#b4232a"


def _e(s):
    return html.escape(str(s), quote=True)


class _X:
    def __init__(self, p0, p1):
        self.p0, self.span = p0, max(1, p1 - p0)

    def __call__(self, t):
        return LABEL + (t - self.p0) / self.span * (W - LABEL - 12)


def _lane(y, source, series, marks, x):
    """One source: label, activity bars (log scale against the lane's busiest hour), change bands, step marks."""
    out = [f'<text x="{LABEL - 8}" y="{y + LANE / 2 + 4:.0f}" text-anchor="end" font-size="11">{_e(source)}</text>',
           f'<line x1="{LABEL}" x2="{W - 12}" y1="{y + LANE - 1}" y2="{y + LANE - 1}" stroke="#eef0f3"/>']
    top = max((n for _, n in series), default=0)
    if top:
        bw = max(1.0, x(x.p0 + 3600) - x(x.p0))
        for h, n in series:
            hgt = (LANE - 6) * math.log1p(n) / math.log1p(top)
            out.append(f'<rect x="{x(h):.1f}" y="{y + LANE - 2 - hgt:.1f}" width="{bw:.1f}" height="{hgt:.1f}" '
                       f'fill="#9aa5b1"><title>{_e(n)} events</title></rect>')
    for kind, s in marks:
        f = s["f"]
        t0 = f["t0"]
        t1 = f.get("t1") or t0
        if kind == "change":
            color, word = CAT.get(f.get("cat"), ("#64748b", "change"))
            x0 = x(t0)
            out.append(f'<a href="#win-{_e(s["n"])}"><rect x="{x0:.1f}" y="{y + 2}" width="{max(3.0, x(t1) - x0):.1f}" '
                       f'height="{LANE - 5}" fill="{color}" fill-opacity="0.28" stroke="{color}">'
                       f'<title>{_e(s["n"])}: {_e(f["title"])} ({word})</title></rect>'
                       f'<text x="{x0 + 2:.1f}" y="{y + 12}" font-size="9" fill="{color}">{_e(s["n"])}</text></a>')
        else:
            cx, cy = x(t0), y + LANE / 2
            span = (f'<line x1="{cx:.1f}" x2="{x(t1):.1f}" y1="{cy:.1f}" y2="{cy:.1f}" stroke="{STEP}" '
                    f'stroke-width="2"/>' if t1 > t0 else "")
            out.append(f'<a href="#step-{_e(s["n"])}">{span}<polygon points="{cx:.1f},{cy - 6:.1f} {cx + 6:.1f},'
                       f'{cy:.1f} {cx:.1f},{cy + 6:.1f} {cx - 6:.1f},{cy:.1f}" fill="{STEP}">'
                       f'<title>Step {_e(s["n"])}: {_e(f["title"])}</title></polygon></a>')
    return out


def _axis(y, x, p0, p1, when):
    out = [f'<line x1="{LABEL}" x2="{W - 12}" y1="{y}" y2="{y}" stroke="#4a5568"/>']
    for k in range(7):
        t = p0 + (p1 - p0) * k / 6
        out.append(f'<line x1="{x(t):.1f}" x2="{x(t):.1f}" y1="{y}" y2="{y + 4}" stroke="#4a5568"/>'
                   f'<text x="{x(t):.1f}" y="{y + 15}" font-size="10" text-anchor="middle">{_e(when(t))}</text>')
    return out


def _svg(body, height, label):
    return (f'<svg viewBox="0 0 {W} {height}" width="100%" role="img" aria-label="{_e(label)}" '
            f'font-family="Segoe UI,Arial,sans-serif">' + "".join(body) + "</svg>")


def _anchor(i):
    s = i["obj"]
    return f"#step-{s['n']}" if i["kind"] == "step" else f"#win-{s['n']}"


def html_block(res, model, when):
    """The timeline as HTML (an SVG, a legend, the folded quiet sources), "" without a period."""
    p0, p1 = (res.get("period") or [None, None])[:2]
    if p0 is None or p1 is None:
        return ""
    series = {k: [(int(h), int(n)) for h, n in v] for k, v in (res.get("series") or {}).items()}
    marks = {}
    for s in model.get("context") or []:
        if s["f"]["t0"] is not None:
            marks.setdefault(s["f"]["source"], []).append(("change", s))
    for s in model.get("steps") or []:
        if s["f"]["t0"] is not None:
            marks.setdefault(s["f"]["source"], []).append(("step", s))
    first = {src: min(s["f"]["t0"] for _, s in m) for src, m in marks.items()}
    lanes = sorted(marks, key=lambda src: (first[src], src))
    quiet = sorted(k for k in series if k not in marks)
    x = _X(p0, p1)
    items = (model.get("story") or {}).get("items") or []
    body, y = [], 4
    if items:                                   # the scenario: its items in order, joined
        pts = [(x(i["t"]), i) for i in items]
        body.append('<g class="chain">')
        body.append(f'<text x="{LABEL - 8}" y="{y + 15}" text-anchor="end" font-size="11" font-weight="600">'
                    f'What happened</text>')
        at = {id(i): px for px, i in pts}
        for px, i in pts:                       # a line only where the report shows a link (a shared entity)
            to = (i.get("link") or {}).get("to")
            if to is not None and id(to) in at:
                body.append(f'<line class="link" x1="{at[id(to)]:.1f}" x2="{px:.1f}" y1="{y + 11}" y2="{y + 11}" '
                            f'stroke="#b4232a" stroke-width="1.5"/>')
        for px, i in pts:
            body.append(f'<a href="{_e(_anchor(i))}"><circle cx="{px:.1f}" cy="{y + 11}" r="8" fill="#fff" '
                        f'stroke="#b4232a" stroke-width="1.5"><title>Item {i["n"]}: {_e(i["what"])} in '
                        f'{_e(i["source"])}</title></circle><text x="{px:.1f}" y="{y + 15}" font-size="10" '
                        f'text-anchor="middle">{i["n"]}</text></a>')
        body.append("</g>")
        y = TOP
    for src in lanes:
        body += _lane(y, src, series.get(src, []), sorted(marks[src], key=lambda m: m[1]["f"]["t0"]), x)
        y += LANE
    body += _axis(y + 2, x, p0, p1, when)
    out = [_svg(body, y + AXIS + 4, "Timeline of the sources with a change or a step")]
    legend = " ".join(f'<span style="border-left:10px solid {c};padding-left:4px;margin-right:10px">{w}</span>'
                      for c, w in CAT.values())
    out.append(f'<p style="font-size:12px">{legend}<span style="color:{STEP}">&#9670;</span> attack step; '
               f'grey bars: events per hour (log scale, per source); numbered circles: the items of What happened, joined where they share an '
               f'entity. Click a mark to open its card.</p>')
    if quiet:
        qb, qy = [], 4
        for src in quiet:
            qb += _lane(qy, src, series[src], [], x)
            qy += LANE
        qb += _axis(qy + 2, x, p0, p1, when)
        out.append(f"<details><summary>{len(quiet)} source{'s' if len(quiet) != 1 else ''} with activity and no "
                   f"change</summary>{_svg(qb, qy + AXIS + 4, 'Sources without a change')}</details>")
    return "\n".join(out)
