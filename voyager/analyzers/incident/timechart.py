"""The report's timeline, drawn in the report (owner, 2026-12-11: a separate page or an iframe "simply doesn't fit at
all"; spec R7 level 2): a row of the episodes (E1..En) on top, joined only where an episode follows another through
a shared entity, then one lane per source with its hourly activity, its changes as bands and its detections as
marks. Every mark opens its episode's card.

Close episodes are stacked so no two markers overlap; a source name too long for the label column is cut, its whole
name kept as the label's tooltip. A zoom list (the whole period, or the window of any change) redraws the marks
in place: a small script moves the elements by their data-t0/data-t1 times (no markup is written from strings).
Printed, the drawing shows the whole period."""
import html
import math

W, LABEL, LANE, AXIS = 1100, 230, 24, 22
X1 = W - 12
R, ROW, GAP = 9, 20, 20            # episode marker radius, stacked row height, least distance between two in a row
CUT = 34                           # characters of a source name the label column holds
CAT = {"new": ("#2563eb", "new source"), "back": ("#7c3aed", "back after a silence"),
       "busy": ("#d97706", "busy window"), "spike": ("#dc2626", "spike"), "volume": ("#0d9488", "volume"),
       "offhours": ("#9333ea", "unusual hours"), "http": ("#ea580c", "HTTP errors"),
       "secret": ("#b45309", "secret reads"), "size": ("#0891b2", "large response")}
STEP = "#b4232a"
STATE = {"chain": ("#b4232a", "#fff"), "unlinked": ("#a35c00", "#fff"), "base": ("#9aa5b1", "#f3f5f8")}


def _e(s):
    return html.escape(str(s), quote=True)


class _X:
    def __init__(self, p0, p1):
        self.p0, self.span = p0, max(1, p1 - p0)

    def __call__(self, t):
        return LABEL + (t - self.p0) / self.span * (X1 - LABEL)


def _label(y, text, bold=False):
    """A lane's label; a long name cut, the whole name its tooltip."""
    w = ' font-weight="600"' if bold else ""
    at = f'x="{LABEL - 8}" y="{y + LANE / 2 + 4:.0f}" text-anchor="end" font-size="11"{w}'
    if len(text) <= CUT:
        return f"<text {at}>{_e(text)}</text>"
    return f"<text {at}><title>{_e(text)}</title>{_e(text[:CUT - 1])}…</text>"


def _lane(y, source, series, marks, x):
    """One source: label, activity bars (log scale against the lane's busiest hour), change bands, detection marks."""
    out = [_label(y, source), f'<line x1="{LABEL}" x2="{X1}" y1="{y + LANE - 1}" y2="{y + LANE - 1}" stroke="#eef0f3"/>']
    top = max((n for _, n in series), default=0)
    if top:
        bw = max(1.0, x(x.p0 + 3600) - x(x.p0))
        for h, n in series:
            hgt = (LANE - 6) * math.log1p(n) / math.log1p(top)
            out.append(f'<rect x="{x(h):.1f}" y="{y + LANE - 2 - hgt:.1f}" width="{bw:.1f}" height="{hgt:.1f}" '
                       f'fill="#9aa5b1" data-k="rect" data-t0="{h}" data-t1="{h + 3599}" data-w="1">'
                       f'<title>{_e(n)} events</title></rect>')
    for kind, s, ep in marks:
        f = s["f"]
        t0 = f["t0"]
        t1 = f.get("t1") or t0
        if kind == "change":
            color, word = CAT.get(f.get("cat"), ("#64748b", "change"))
            x0 = x(t0)
            out.append(f'<a href="#{_e(ep)}"><rect x="{x0:.1f}" y="{y + 2}" width="{max(3.0, x(t1) - x0):.1f}" '
                       f'height="{LANE - 5}" fill="{color}" fill-opacity="0.28" stroke="{color}" data-k="rect" '
                       f'data-t0="{t0}" data-t1="{t1}" data-w="3"><title>{_e(ep)}: {_e(f["title"])} ({word})</title>'
                       f'</rect></a>')
        else:
            cy = y + LANE / 2
            span = (f'<line x1="{x(t0):.1f}" x2="{x(t1):.1f}" y1="{cy:.1f}" y2="{cy:.1f}" stroke="{STEP}" '
                    f'stroke-width="2" data-k="line" data-t0="{t0}" data-t1="{t1}"/>' if t1 > t0 else "")
            out.append(f'<a href="#{_e(ep)}">{span}<g transform="translate({x(t0):.1f},0)" data-k="g" '
                       f'data-t0="{t0}"><polygon points="0,{cy - 6:.1f} 6,{cy:.1f} 0,{cy + 6:.1f} -6,{cy:.1f}" '
                       f'fill="{STEP}"><title>{_e(ep)}: {_e(f["title"])}</title></polygon></g></a>')
    return out


def _axis(y, x, p0, p1, when):
    out = [f'<line x1="{LABEL}" x2="{X1}" y1="{y}" y2="{y}" stroke="#4a5568"/>']
    for k in range(7):
        t = p0 + (p1 - p0) * k / 6
        out.append(f'<line x1="{x(t):.1f}" x2="{x(t):.1f}" y1="{y}" y2="{y + 4}" stroke="#4a5568"/>'
                   f'<text x="{x(t):.1f}" y="{y + 15}" font-size="10" text-anchor="middle" data-tick="{k}">'
                   f'{_e(when(t)[:16])}</text>')
    return out


def _svg(body, height, label, p0, p1, cls="tl"):
    return (f'<svg class="{cls}" viewBox="0 0 {W} {height}" width="100%" role="img" aria-label="{_e(label)}" '
            f'font-family="Segoe UI,Arial,sans-serif" data-p0="{p0}" data-p1="{p1}" data-x0="{LABEL}" '
            f'data-x1="{X1}">' + "".join(body) + "</svg>")


def _stack(eps, x):
    """{id(episode): (cx, row)}: each timed episode in the first row where no marker within GAP of it sits."""
    rows, at = [], {}
    for e in eps:
        if e["t"] is None:
            continue
        cx = x(e["t"])
        r = next((i for i, xs in enumerate(rows) if all(abs(cx - o) >= GAP for o in xs)), None)
        if r is None:
            rows.append([])
            r = len(rows) - 1
        rows[r].append(cx)
        at[id(e)] = (cx, r)
    return at, len(rows)


def html_block(res, model, when):
    """The timeline as HTML (zoom list, SVG, legend, the folded quiet sources), "" without a period."""
    p0, p1 = (res.get("period") or [None, None])[:2]
    if p0 is None or p1 is None:
        return ""
    eps = (model.get("episodes") or {}).get("all") or []
    series = {k: [(int(h), int(n)) for h, n in v] for k, v in (res.get("series") or {}).items()}
    marks = {}
    for e in eps:
        if e["kind"] == "change" and e["t"] is not None:
            marks.setdefault(e["source"], []).append(("change", e["obj"], e["n"]))
        for s in ([] if e["kind"] == "change" else [e["obj"]]) + e["inside"]:
            if s["f"]["t0"] is not None:
                marks.setdefault(s["f"]["source"], []).append(("step", s, e["n"]))
    first = {src: min(s["f"]["t0"] for _, s, _ in m) for src, m in marks.items()}
    lanes = sorted(marks, key=lambda src: (first[src], src))
    quiet = sorted(k for k in series if k not in marks)
    x = _X(p0, p1)
    body, y = [], 4
    at, nrows = _stack(eps, x)
    if at:
        body.append('<g class="chain">')
        body.append(_label(y - 1, "Episodes", True))
        cy = {r: y + 11 + r * ROW for r in range(nrows)}
        for e, to in [(e, lk["to"]) for e in eps for lk in ([e["link"]] if e.get("link") else [])
                      + (e.get("also") or [])]:  # a line only where an episode follows another (a shared entity)
            if id(to) in at and id(e) in at:
                (xa, ra), (xb, rb) = at[id(to)], at[id(e)]
                body.append(f'<line class="link" x1="{xa:.1f}" x2="{xb:.1f}" y1="{cy[ra]}" y2="{cy[rb]}" '
                            f'stroke="#b4232a" stroke-width="1.5" data-k="line" data-t0="{to["t"]}" '
                            f'data-t1="{e["t"]}"/>')
        for e in eps:
            if id(e) not in at:
                continue
            cx, r = at[id(e)]
            stroke, fill = STATE.get(e.get("state"), STATE["unlinked"])
            body.append(f'<a href="#{_e(e["n"])}"><circle cx="{cx:.1f}" cy="{cy[r]}" r="{R}" fill="{fill}" '
                        f'stroke="{stroke}" stroke-width="1.5" data-k="c" data-t0="{e["t"]}"><title>{_e(e["n"])}: '
                        f'{_e(e["what"])} in {_e(e["source"])}</title></circle><text x="{cx:.1f}" y="{cy[r] + 3}" '
                        f'font-size="8" text-anchor="middle" data-k="t" data-t0="{e["t"]}">{_e(e["n"])}</text></a>')
        body.append("</g>")
        y += 11 + nrows * ROW
    for src in lanes:
        body += _lane(y, src, series.get(src, []), sorted(marks[src], key=lambda m: m[1]["f"]["t0"]), x)
        y += LANE
    body += _axis(y + 2, x, p0, p1, when)
    opts = [f'<option value="{p0},{p1}">Whole period</option>']
    opts += [f'<option value="{e["t"]},{e["t1"]}">{_e(e["n"])} · {_e(e["source"])}: {_e(e["obj"]["f"]["title"])}'
             f'</option>' for e in eps if e["kind"] == "change" and e["t"] is not None]
    out = ['<div class="tl-box">', f'<p class="tl-ctl">Zoom: <select class="tl-zoom" aria-label="Zoom the timeline">{"".join(opts)}</select></p>',
           _svg(body, y + AXIS + 4, "Timeline of the episodes and their sources", p0, p1)]
    legend = " ".join(f'<span style="border-left:10px solid {c};padding-left:4px;margin-right:10px">{w}</span>'
                      for c, w in CAT.values())
    out.append(f'<p style="font-size:12px">{legend}<span style="color:{STEP}">&#9670;</span> detection; '
               f'grey bars: events per hour (log scale, per source); circles: the episodes (red: in the scenario, '
               f'brown: not linked, grey: baseline), joined where one follows another through a shared entity. '
               f'Click a mark to open its episode.</p>')
    if quiet:
        qb, qy = [], 4
        for src in quiet:
            qb += _lane(qy, src, series[src], [], x)
            qy += LANE
        qb += _axis(qy + 2, x, p0, p1, when)
        out.append(f"<details><summary>{len(quiet)} source{'s' if len(quiet) != 1 else ''} with activity and no "
                   f"episode</summary>{_svg(qb, qy + AXIS + 4, 'Sources without an episode', p0, p1)}</details>")
    out.append("</div>")
    return "\n".join(out)


# the report's one script: the episode filters and the timeline zoom (DOM attributes and textContent only)
SCRIPT = """(function(){
var pills=document.querySelectorAll('button[data-filter]');
pills.forEach(function(b){b.addEventListener('click',function(){
var f=b.getAttribute('data-filter');
pills.forEach(function(x){x.classList.toggle('on',x===b);});
document.querySelectorAll('tr[data-ep],div.card[data-ep]').forEach(function(el){
el.style.display=(f==='all'||el.classList.contains(f))?'':'none';});});});
document.querySelectorAll('select.tl-zoom').forEach(function(sel){
var svg=sel.parentNode.nextElementSibling;if(!svg)return;
var X0=+svg.getAttribute('data-x0'),X1=+svg.getAttribute('data-x1');
function place(a,b){var s=Math.max(1,b-a);function x(t){return X0+(t-a)/s*(X1-X0);}
svg.querySelectorAll('[data-t0]').forEach(function(el){
var t0=+el.getAttribute('data-t0'),t1=el.hasAttribute('data-t1')?+el.getAttribute('data-t1'):t0;
var out=t1<a||t0>b;el.style.display=out?'none':'';if(out)return;
var k=el.getAttribute('data-k'),xa=x(Math.max(t0,a)),xb=x(Math.min(t1,b));
if(k==='rect'){el.setAttribute('x',xa.toFixed(1));el.setAttribute('width',Math.max(+el.getAttribute('data-w')||1,xb-xa).toFixed(1));}
else if(k==='line'){el.setAttribute('x1',x(t0).toFixed(1));el.setAttribute('x2',x(t1).toFixed(1));}
else if(k==='g'){el.setAttribute('transform','translate('+x(t0).toFixed(1)+',0)');}
else if(k==='c'){el.setAttribute('cx',x(t0).toFixed(1));}
else if(k==='t'){el.setAttribute('x',x(t0).toFixed(1));}});
svg.querySelectorAll('[data-tick]').forEach(function(el){var t=a+(b-a)*(+el.getAttribute('data-tick'))/6;
el.textContent=new Date(t*1000).toISOString().slice(0,16).replace('T',' ');});}
sel.addEventListener('change',function(){var v=sel.value.split(',').map(Number),a=v[0],b=v[1];
var pad=sel.selectedIndex===0?0:Math.max(900,(b-a)/2);place(a-pad,b+pad);});});
})();"""
