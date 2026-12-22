"""The report's HTML pages: the self-contained report file, the printable executive page and the offline
workspace export. REPORT_VERSION is read through the package when a page is written (tests patch it there)."""
from pathlib import Path

from voyager.analyzers.incident import timechart
from voyager.analyzers.incident.doc import _e
from voyager.analyzers.incident.report import report_blocks


# ---------------------------------------------------------------- html
CSS = """body{font:14px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:#1b2432;background:#f7f9fc;max-width:1120px;margin:24px auto;padding:0 20px 48px}
h1{font-size:24px;font-weight:700;letter-spacing:-.02em;color:#0f172a;margin:0 0 12px}
h2{font-size:17px;font-weight:700;color:#0f172a;border-bottom:2px solid #dbe2ec;padding-bottom:6px;margin-top:30px}
h3{font-size:14.5px;font-weight:600;color:#1e293b;margin:16px 0 6px}.sev-high{color:#b4232a;font-weight:600}
a{color:#2557d6;text-decoration:none}a:hover{text-decoration:underline}
div.card{background:#fff;border:1px solid #dbe2ec;border-radius:10px;padding:10px 16px 12px;margin:12px 0;box-shadow:0 1px 2px rgba(15,23,42,.04)}
div.card.chain{border-left:4px solid #dc2626}div.card.unlinked{border-left:4px solid #d97706}div.card.base{opacity:.75;border-left:4px solid #94a3b8}
code,pre{font:12px/1.45 ui-monospace,SFMono-Regular,Consolas,monospace;white-space:pre-wrap;word-break:break-word}
code{background:#eef2f7;color:#0f172a;padding:1px 5px;border-radius:4px}
pre{background:#f1f5f9;border:1px solid #e2e8f0;border-radius:6px;padding:8px 10px;margin:6px 0}
table{border-collapse:collapse;width:100%;background:#fff;border-radius:8px;overflow:hidden;box-shadow:0 1px 2px rgba(15,23,42,.04)}
td,th{border:1px solid #e2e8f0;padding:6px 9px;text-align:left;vertical-align:top;font-size:13px}
th{background:#f1f5f9;font-weight:600;color:#334155}
tr.chain td:first-child{border-left:4px solid #dc2626}tr.unlinked td:first-child{border-left:4px solid #d97706}
.filters button{font:inherit;font-size:12.5px;border:1px solid #cbd5e1;background:#fff;border-radius:999px;padding:3px 12px;margin:0 5px 6px 0;cursor:pointer;color:#334155}
.filters button:hover{border-color:#2557d6;color:#2557d6}
.filters button.on{background:#0f172a;color:#fff;border-color:#0f172a}
details{background:#fff;border:1px solid #e2e8f0;border-radius:8px;padding:8px 12px;margin:8px 0}
summary{cursor:pointer;font-weight:600;color:#334155}
@media print{body{background:#fff;margin:0;max-width:none}details{display:block;border:none;padding:0}details>*{display:block}.events,.filters,.tl-ctl{display:none}
tr,div.card{display:revert!important}div.card{break-inside:avoid;box-shadow:none}}"""


def iter_render_html(title, res, model):
    """Stream the self-contained HTML report in small chunks (byte-for-byte identical to render_html)."""
    from voyager.analyzers.incident import doc
    from .command_proof import header
    targets = (res.get("kerberos_analysis") or {}).get("explicit_targets") or ()
    return iter_page_of(title, doc.iter_html(report_blocks(title, res, model, html_out=True)),
                        command_proof=header(res.get("kerberos_analysis")),
                        launch_gap=any(r.get("launch_history_gap") for r in targets),
                        evidence_rev=res.get("evidence_rev"))


def render_html(title, res, model):
    return "".join(iter_render_html(title, res, model))


def _report_version():
    from voyager.analyzers import incident
    return incident.REPORT_VERSION


def iter_page_of(title, body_chunks, css="", tail="", *, launch_gap=False, evidence_rev=None, command_proof=""):
    """Stream the report file around its body chunks: identical output to page_of()."""
    yield "\n".join(["<!DOCTYPE html>", '<html lang="en"><head><meta charset="utf-8">',
                     f'<meta name="voyager-report" content="{_report_version()}">',
                     '<meta name="voyager-command-history" content="incomplete">' if launch_gap else '',
                     f'<meta name="voyager-evidence" content="{int(evidence_rev)}">' if evidence_rev else '',
                     command_proof,
                     f"<title>{_e(title)}</title>",
                     f"<style>{CSS}{css}</style></head><body>"]) + "\n"
    yield from body_chunks
    yield "\n" + "\n".join([f"<script>{timechart.SCRIPT}</script>", tail, "</body></html>"]) + "\n"


def page_of(title, body, css="", tail="", *, launch_gap=False, evidence_rev=None, command_proof=""):
    """The report file around its body: style and script inside, nothing fetched (it opens offline)."""
    return "".join(iter_page_of(title, (body,), css, tail, launch_gap=launch_gap,
                                evidence_rev=evidence_rev, command_proof=command_proof))


MARKED_CSS = ("\n[data-ep].ws-marked{opacity:.45}\ndiv.card.ws-marked::before{content:\"Marked as baseline/expected in "
              "this investigation\";display:block;font-size:12px;color:#667085;font-style:italic}"
              "\np.ws-marks-note{color:#667085;font-style:italic}")
MARKED_JS = ("(function(){var m=JSON.parse(document.getElementById('ws-marks').textContent);"
             "document.querySelectorAll('[data-ep]').forEach(function(el){"
             "if(m.indexOf(el.getAttribute('data-ep'))>=0)el.classList.add('ws-marked');});})();")


def _asset(rel):
    """Read a workspace static asset for offline self-contained HTML export."""
    root = Path(__file__).resolve().parents[3]
    p = root / "app" / "static" / rel
    return p.read_text(encoding="utf-8") if p.is_file() else ""


# The workspace script: app/static/js/workspace/<part>.js in load order. The page loads them in this order as plain
# scripts sharing one global scope; the export joins them into the single strict function they were split from.
WS_JS = ("core", "state", "graph", "layout", "overlays", "canvas", "menus", "palette", "inspector", "dock",
         "dock-events", "dock-creds", "dock-lineage", "dock-entities", "timeline", "controls", "live")


def workspace_js():
    """The workspace script for the export, as one strict function: each part's text after its "use strict" line,
    in load order (the first part's banner comment before the function, as in the file it was split from)."""
    parts = [_asset(f"js/workspace/{n}.js").partition('"use strict";\n') for n in WS_JS]
    return parts[0][0] + '(function () {\n  "use strict";\n' + "".join(p[2] for p in parts) + "})();\n"


PRINT_CSS = (
    "\n.ws-print-bar{position:sticky;top:0;z-index:99;display:flex;align-items:center;justify-content:space-between;"
    "gap:12px;padding:10px 18px;margin:-24px -24px 22px -24px;background:#0f172a;color:#e2e8f0;"
    "border-bottom:1px solid #334155;font-family:system-ui,-apple-system,sans-serif;font-size:13px}"
    "\n.ws-print-bar button{background:#38bdf8;color:#0f172a;border:0;border-radius:6px;padding:6px 14px;"
    "font-weight:600;cursor:pointer;font-size:13px}"
    "\n.ws-print-bar button:hover{background:#7dd3fc}"
    "\n@media print{.ws-print-bar{display:none!important}body{margin:0;padding:0;max-width:none}"
    "div.card,table,pre{break-inside:avoid}h1,h2,h3{break-after:avoid}}"
)
PRINT_JS = ("(function(){var b=document.getElementById('ws-do-print');"
            "if(b)b.addEventListener('click',function(){window.print();});})();")


def _with_marks_note(body, marked):
    """The body with the note naming the episodes marked as baseline/expected under its title, when there are any."""
    if not marked:
        return body
    note = (f'<p class="ws-marks-note">Marked as baseline/expected in this investigation: '
            f'{_e(", ".join(marked))} (dimmed below).</p>')
    at = body.find("</h1>")
    return body[:at + 5] + note + body[at + 5:] if at >= 0 else note + body


def print_report_page(title, body, marked, snap=None, creds=None, slug="", positions=None, options=None):
    """PDF-ready executive & technical incident report (printable via browser Save as PDF), built directly from
    the Workspace snapshot (executive cards, vector/live graph & timeline visuals, focused spike charts,
    prioritized credentials by type, consolidated compromised account activity, interpreted key events, and
    HTTP/network payloads) with analyst baseline marks preserved."""
    if snap is not None:
        from voyager.analyzers.incident import pdf_report
        return pdf_report.render_pdf_report(title, snap, creds=creds, marked=marked, slug=slug,
                                            report_version=_report_version(), positions=positions, options=options)
    from voyager.htmlsafe import json_for_script
    marked = list(marked)
    bar = (
        '<div class="ws-print-bar">'
        f'<span><strong>SplunkVoyager Executive Report</strong> · {_e(title)}</span>'
        '<button type="button" id="ws-do-print">Print / Save as PDF</button>'
        '</div>'
    )
    body = bar + _with_marks_note(body, marked)
    data = json_for_script(marked)
    tail = f'<script type="application/json" id="ws-marks">{data}</script><script>{MARKED_JS}{PRINT_JS}</script>'
    page = page_of(f"{title} · Executive PDF Report", body, MARKED_CSS + PRINT_CSS, tail)
    return page.replace('<meta charset="utf-8">',
                        '<meta charset="utf-8"><meta name="color-scheme" content="light"><meta name="darkreader-lock">', 1)


def export_page(title, body, marked, snap=None, creds=None):
    """One self-contained offline HTML export of the investigation workspace (OGI-style Maltego entity & log-source
    canvas, multi-tab investigation dock with NLE timeline, attack chain, key events, HTTP & Network analyzer,
    and context inspector), with all analyst baseline marks preserved and zero external dependencies."""
    from voyager.htmlsafe import json_for_script
    marked = list(marked)
    if snap is None:
        body = _with_marks_note(body, marked)
        data = json_for_script(marked)
        tail = f'<script type="application/json" id="ws-marks">{data}</script><script>{MARKED_JS}</script>'
        return page_of(title, body, MARKED_CSS, tail)

    ws_css = _asset("css/workspace.css")
    ws_js = workspace_js().replace("</script", "<\\/script")
    meta = {"slug": "", "name": str(title), "offline": True}
    shell = """<div class="ws ws-offline" id="ws">
  <div class="ws-bar">
    <span class="ws-brand">splunk&gt;<b>voyager</b></span>
    <span class="ws-crumb"><strong id="ws-inv"></strong> · Offline Investigation Workstation</span>
    <span class="ws-sep"></span>
    <button id="ws-zoom-out" class="ws-ico" title="Zoom out">−</button>
    <button id="ws-zoom-in" class="ws-ico" title="Zoom in">+</button>
    <button id="ws-fit" class="ws-ico" title="Fit graph to view">⊡</button>
    <select id="ws-layout" class="ws-sel" title="Graph layout preset">
      <option value="force" selected>Force-directed</option>
      <option value="flow">Attack Flow (Layered)</option>
      <option value="concentric">Concentric (by degree)</option>
      <option value="sources">Log Source Hub</option>
      <option value="types">By Entity Type</option>
    </select>
    <button id="ws-relayout" class="ws-ico" title="Re-run layout">↻</button>
    <span class="ws-sep"></span>
    <button id="ws-focus" title="Cycle focus mode (Off / 1-hop / 2-hop)">◎ Focus: Off</button>
    <label class="ws-chk"><input type="checkbox" id="ws-show-base"> Baseline</label>
    <button id="ws-marked" disabled title="Episodes marked as baseline/expected">Marked</button>
    <button id="ws-hidden-btn" title="Restore hidden nodes" hidden>Hidden (0)</button>
    <span id="ws-status" class="ws-status"></span>
  </div>
  <div class="ws-shell" id="ws-grid" data-loading="true">
    <aside class="ws-left" id="ws-palette" aria-label="Entities and log sources"></aside>
    <div class="ws-vsplit" id="ws-vsplit-l" role="separator" aria-orientation="vertical" title="Drag to resize"></div>
    <div class="ws-center" id="ws-center">
      <section class="ws-pane ws-stage" id="ws-canvas" aria-label="Maltego graph canvas">
        <canvas id="ws-graph"></canvas>
        <div class="ws-overlay-tl">
          <button id="ws-filters-btn" class="ws-pill-btn" title="Filter graph layers and severities">⧩ Filters</button>
          <div id="ws-filters-pop" class="ws-filters-pop" hidden></div>
        </div>
        <div class="ws-overlay-tc">
          <input type="search" id="ws-filter" placeholder="Search graph nodes (Ctrl+F)…" spellcheck="false">
        </div>
        <div class="ws-drop-hint" id="ws-drop-hint" hidden>Drop entity here to expand in Splunk</div>
        <div class="ws-drop-pop" id="ws-drop-pop" hidden></div>
        <div class="ws-empty" id="ws-empty" hidden></div>
        <div class="ws-load" id="ws-load">
          <strong role="status" aria-live="polite">Opening workspace…</strong>
          <progress aria-label="Workspace loading"></progress>
          <span id="ws-load-detail"></span>
          <button type="button" class="ws-btn" id="ws-retry" hidden>Retry</button>
        </div>
      </section>
      <div class="ws-hsplit" id="ws-hsplit" role="separator" aria-orientation="horizontal" title="Drag to resize"></div>
      <section class="ws-dock" id="ws-dock" aria-busy="true" aria-label="Investigation dock">
        <div class="ws-dock-bar">
          <div class="ws-dock-tabs" id="ws-dock-tabs" role="tablist">
            <button data-tab="timeline" class="on" role="tab">Timeline</button>
            <button data-tab="chain" role="tab">Attack Chain</button>
            <button data-tab="events" role="tab">Key Events</button>
            <button data-tab="http" role="tab" hidden>HTTP &amp; Network</button>
            <button data-tab="powershell" role="tab" hidden>PowerShell &amp; Win</button>
            <button data-tab="kerberos" role="tab" hidden>Kerberos &amp; Auth</button>
            <button data-tab="commands" role="tab" hidden>Command Evidence</button>
            <button data-tab="creds" role="tab" hidden>Credentials</button>
            <button data-tab="entities" role="tab">Entities</button>
          </div>
          <div class="ws-dock-meta">
            <span id="ws-graph-stats" class="ws-stats"></span>
            <button id="ws-reset-view" class="ws-mini-btn" hidden>Reset Filter</button>
          </div>
        </div>
        <div class="ws-dock-body">
          <div class="ws-tl" id="ws-timeline" data-panel="timeline">
            <div class="ws-tl-bar">
              <button id="tl-prev" title="Previous signal episode">⏮</button>
              <button id="tl-play" title="Play through time">▶ Play</button>
              <button id="tl-step" title="Next signal episode">⏭</button>
              <select id="tl-mode" title="Playhead mode">
                <option value="cum">Cumulative</option>
                <option value="win">Sliding window</option>
              </select>
              <select id="tl-width" title="Sliding window width" disabled>
                <option value="900">15 min</option><option value="3600">1 hour</option>
                <option value="21600" selected>6 hours</option><option value="86400">1 day</option>
                <option value="604800">7 days</option>
              </select>
              <select id="tl-speed" title="Playback speed">
                <option value="60">0.5×</option><option value="20" selected>1×</option><option value="6">3×</option>
              </select>
              <span class="ws-sep"></span>
              <button id="tl-peak" title="Zoom to selected episode" disabled>Zoom to peak</button>
              <button id="tl-all" title="Full time range">Whole period</button>
              <button id="tl-live" title="Turn playhead filter off">Playhead off</button>
              <span id="tl-at" class="ws-status"></span>
            </div>
            <div id="tl-wrap"><svg id="tl-svg"></svg><div id="tl-tip" class="tl-tip" hidden></div></div>
          </div>
          <div class="ws-report-host" id="ws-report" data-panel="report" hidden></div>
        </div>
      </section>
    </div>
    <div class="ws-vsplit" id="ws-vsplit" role="separator" aria-orientation="vertical" title="Drag to resize"></div>
    <aside class="ws-right" id="ws-inspector" aria-label="Node inspector"></aside>
  </div>
  <div class="ws-menu" id="ws-menu" hidden></div>
  <div class="ws-drawer" id="ws-drawer" hidden></div>
</div>"""
    return "\n".join([
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8"><meta name="color-scheme" content="dark"><meta name="darkreader-lock">',
        f'<meta name="voyager-report" content="{_report_version()}">',
        f"<title>{_e(title)} · Voyager Workstation</title>",
        f"<style>body{{margin:0;padding:0;background:#0b0e17}}.ws.ws-offline{{height:100vh}}{ws_css}</style>",
        "</head><body>",
        shell,
        f'<script type="application/json" id="ws-data">{json_for_script(meta)}</script>',
        f'<script type="application/json" id="ws-marks">{json_for_script(marked)}</script>',
        f'<script type="application/json" id="ws-snap">{json_for_script(snap)}</script>',
        f'<script type="application/json" id="ws-creds">{json_for_script(list(creds or []))}</script>',
        f"<script>{ws_js}</script>",
        "</body></html>",
    ]) + "\n"


def body_of(page):
    """The report's body as render_html wrote it (what the workspace's live report pane shows)."""
    return page[page.index("<body>") + len("<body>"):page.index("<script>")].strip()


def _outside(text, start, end, mask):
    """text through mask, but for its section from start to the next end (the Credentials found table)."""
    a = text.find(start)
    if a < 0:
        return mask(text)
    b = text.find(end, a + len(start))
    b = len(text) if b < 0 else b
    return mask(text[:a]) + text[a:b] + mask(text[b:])


def _outside_iter(chunks, start, end, mask, *, buf_limit=65536):
    """Stream `chunks` through `mask`, leaving the first [start, end) section untouched.
    Equivalent to _outside("".join(chunks), start, end, mask) in O(buf_limit) memory."""
    state = 0  # 0: before start, 1: inside [start, end), 2: after end
    parts, total = [], 0
    guard = max(len(start), len(end))

    def _safe_cut(s, reserve):
        """Cut s at a newline at or before len(s) - reserve so mask() never splits a line."""
        lim = len(s) - reserve
        if lim <= 0:
            return 0
        nl = s.rfind("\n", 0, lim)
        return nl + 1 if nl >= 0 else 0

    for chunk in chunks:
        if not chunk:
            continue
        parts.append(chunk)
        total += len(chunk)
        if total < buf_limit:
            continue
        s = "".join(parts)
        parts, total = [], 0
        if state == 0:
            a = s.find(start)
            if a >= 0:
                if a:
                    yield mask(s[:a])
                yield start
                s = s[a + len(start):]
                state = 1
            else:
                cut = _safe_cut(s, guard)
                if cut:
                    yield mask(s[:cut])
                    s = s[cut:]
        if state == 1:
            b = s.find(end)
            if b >= 0:
                if b:
                    yield s[:b]
                s = s[b:]
                state = 2
            else:
                cut = len(s) - len(end)
                if cut > 0:
                    yield s[:cut]
                    s = s[cut:]
        if state == 2:
            cut = _safe_cut(s, 0)
            if cut:
                yield mask(s[:cut])
                s = s[cut:]
        if s:
            parts, total = [s], len(s)

    if parts:
        s = "".join(parts)
        if state == 0:
            yield _outside(s, start, end, mask)
        elif state == 1:
            b = s.find(end)
            if b >= 0:
                yield s[:b]
                yield mask(s[b:])
            else:
                yield s
        else:
            yield mask(s)


def iter_html_body_from_file(path, *, chunk_size=65536):
    """Stream the HTML report's body (between <body> and <script>, stripped) from a written file in O(1) RAM."""
    path = Path(path)
    start_tag, end_tag = b"<body>", b"<script>"
    with path.open("rb") as fh:
        # Find <body> near the start
        head = fh.read(16384)
        a = head.find(start_tag)
        if a < 0:
            raise ValueError("<body> not found in HTML report")
        body_start = a + len(start_tag)
        # Find <script> near the end (timechart.SCRIPT + </body></html> is at the tail, ~15 KB)
        fh.seek(0, 2)
        size = fh.tell()
        tail_off = max(body_start, size - 65536)
        fh.seek(tail_off)
        tail = fh.read()
        b = tail.rfind(end_tag)
        if b < 0:
            # Fallback: scan forward from body_start in chunks if tail was larger than 64 KB
            fh.seek(body_start)
            pos = body_start
            prev = b""
            body_end = -1
            while True:
                blk = fh.read(chunk_size)
                if not blk:
                    break
                joined = prev + blk
                idx = joined.find(end_tag)
                if idx >= 0:
                    body_end = pos - len(prev) + idx
                    break
                pos += len(blk)
                prev = joined[-len(end_tag):]
            if body_end < 0:
                raise ValueError("<script> not found in HTML report")
        else:
            body_end = tail_off + b
        # Trim leading/trailing ASCII whitespace matching str.strip()
        fh.seek(body_start)
        while body_start < body_end:
            ch = fh.read(1)
            if ch in (b" ", b"\t", b"\r", b"\n"):
                body_start += 1
            else:
                break
        while body_end > body_start:
            fh.seek(body_end - 1)
            ch = fh.read(1)
            if ch in (b" ", b"\t", b"\r", b"\n"):
                body_end -= 1
            else:
                break
        # Stream UTF-8 text between body_start and body_end using incremental decoder
        import codecs
        dec = codecs.getincrementaldecoder("utf-8")()
        fh.seek(body_start)
        rem = body_end - body_start
        while rem > 0:
            blk = fh.read(min(chunk_size, rem))
            if not blk:
                break
            rem -= len(blk)
            txt = dec.decode(blk, final=(rem == 0))
            if txt:
                yield txt
