"""The page shell's static CSS and the minimal print toolbar script."""


# ── Page Shell (CSS + Minimal Print Toolbar JS) ───────────────────────────────

PDF_CSS = """
@page { size: A4; margin: 14mm 12mm; }
* { box-sizing: border-box; }
html { scroll-behavior: smooth; }
body {
  margin: 0; padding: 0 24px 36px; background: #f1f5f9; color: #0f172a;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  font-size: 12.5px; line-height: 1.48;
}
.pdf-page { max-width: 1020px; margin: 0 auto; background: #ffffff; padding: 24px 28px 34px; box-shadow: 0 4px 24px rgba(15,23,42,.08); }
.ws-print-bar {
  position: sticky; top: 0; z-index: 99; display: flex; align-items: center; justify-content: space-between;
  flex-wrap: wrap; gap: 10px; padding: 10px 20px; margin: 0 -24px 18px;
  background: #0f172a; color: #e2e8f0; border-bottom: 1px solid #334155; font-size: 12.5px;
}
.ws-print-ctrls { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
.ws-print-bar label { display: inline-flex; align-items: center; gap: 5px; cursor: pointer; color: #cbd5e1; font-size: 12px; }
.ws-print-bar button {
  background: #0284c7; color: #ffffff; border: 0; border-radius: 6px;
  padding: 6px 14px; font-weight: 600; cursor: pointer; font-size: 12.5px;
}
.ws-print-bar button.sec { background: #1e293b; border: 1px solid #475569; color: #e2e8f0; padding: 5px 10px; font-size: 12px; }
.ws-print-bar button:hover { filter: brightness(1.12); }

/* Cover Page */
.pdf-cover-page {
  min-height: 760px; display: flex; flex-direction: column; justify-content: space-between;
  padding: 22px 6px 12px; border-top: 6px solid #0f172a;
}
.pdf-brand { font-family: ui-monospace, monospace; font-size: 14px; color: #475569; margin-bottom: 18px; }
.pdf-brand b { color: #0284c7; }
.pdf-eyebrow, .pdf-sec-kicker { font-size: 10.5px; font-weight: 800; letter-spacing: .14em; color: #0284c7; }
.pdf-cover-title { margin: 8px 0 12px; font-size: 30px; line-height: 1.18; color: #0f172a; }
.pdf-cover-lead { font-size: 14px; color: #334155; max-width: 780px; margin: 0 0 18px; padding-left: 12px; border-left: 3px solid #0284c7; }
.pdf-cover-meta-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px; margin: 14px 0; }
.pdf-cover-meta-card { background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 7px; padding: 10px 12px; }
.pdf-cover-meta-card.pdf-span-2 { grid-column: 1 / -1; }
.pdf-meta-k { font-size: 10px; font-weight: 700; text-transform: uppercase; letter-spacing: .06em; color: #64748b; margin-bottom: 4px; }
.pdf-meta-v { font-size: 12.5px; font-weight: 600; color: #0f172a; }
.pdf-cover-foot {
  margin-top: 24px; padding-top: 12px; border-top: 1px solid #cbd5e1;
  font-size: 10px; font-weight: 700; letter-spacing: .12em; color: #64748b; text-align: center;
}

/* Table of Contents / Index */
.pdf-toc { list-style: none; margin: 12px 0 0; padding: 0; display: flex; flex-direction: column; gap: 8px; }
.pdf-toc-link {
  display: flex; align-items: center; gap: 12px; text-decoration: none; color: inherit;
  padding: 10px 14px; background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 7px;
}
.pdf-toc-link:hover { border-color: #0284c7; background: #f0f9ff; }
.pdf-toc-num {
  flex: 0 0 32px; height: 32px; border-radius: 6px; background: #0f172a; color: #ffffff;
  font-family: ui-monospace, monospace; font-weight: 800; font-size: 13px;
  display: inline-flex; align-items: center; justify-content: center;
}
.pdf-toc-main { flex: 1; display: flex; flex-direction: column; gap: 2px; }
.pdf-toc-main strong { font-size: 13.5px; color: #0f172a; }
.pdf-toc-desc { font-size: 11.2px; color: #475569; }
.pdf-toc-badge {
  font-family: ui-monospace, monospace; font-size: 10.5px; font-weight: 700;
  background: #e2e8f0; color: #1e293b; border-radius: 5px; padding: 3px 8px; white-space: nowrap;
}

h1 { margin: 4px 0 8px; font-size: 22px; color: #0f172a; }
h2 { margin: 16px 0 10px; padding-bottom: 5px; border-bottom: 1.5px solid #cbd5e1; font-size: 17px; color: #0f172a; break-after: avoid; }
h3 { margin: 14px 0 7px; font-size: 13.5px; color: #1e293b; break-after: avoid; }
h4 { margin: 10px 0 5px; font-size: 11.5px; text-transform: uppercase; letter-spacing: .05em; color: #0284c7; break-after: avoid; }
.ws-marks-note { font-style: italic; color: #64748b; font-size: 11.5px; margin: 6px 0 10px; }

.pdf-kpi-grid { display: grid; grid-template-columns: repeat(6, 1fr); gap: 8px; margin: 12px 0 16px; }
.pdf-kpi { background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 7px; padding: 10px 8px; text-align: center; }
.pdf-kpi.hi { border-color: #fca5a5; background: #fef2f2; }
.pdf-kpi.ac { border-color: #7dd3fc; background: #f0f9ff; }
.pdf-kpi-v { font-size: 19px; font-weight: 800; font-family: ui-monospace, monospace; color: #0f172a; }
.pdf-kpi.hi .pdf-kpi-v { color: #b91c1c; }
.pdf-kpi.ac .pdf-kpi-v { color: #0369a1; }
.pdf-kpi-l { font-size: 10px; color: #475569; text-transform: uppercase; letter-spacing: .04em; margin-top: 2px; }

.pdf-ans-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px; margin-bottom: 12px; }
.pdf-ans {
  background: #f8fafc; border: 1px solid #cbd5e1; border-left: 4px solid #64748b;
  border-radius: 6px; padding: 9px 11px; break-inside: avoid;
}
.pdf-ans.sev-high { border-left-color: #dc2626; background: #fffafb; }
.pdf-ans.sev-medium { border-left-color: #d97706; background: #fffdf5; }
.pdf-ans.sev-info { border-left-color: #0284c7; }
.pdf-ans-lbl { font-size: 10px; font-weight: 800; text-transform: uppercase; letter-spacing: .06em; color: #475569; }
.pdf-ans-head { font-size: 13px; font-weight: 700; color: #0f172a; margin: 3px 0 5px; }
.pdf-ans-list { margin: 5px 0 0; padding-left: 16px; font-size: 11.8px; color: #1e293b; }
.pdf-ans-list li { margin-bottom: 3px; }
.pdf-act-list { margin: 6px 0 0; padding-left: 18px; font-size: 12px; }
.pdf-act-list li { margin-bottom: 5px; }

.pdf-vis-block { margin: 12px 0 16px; break-inside: avoid; }
.pdf-vis-hdr { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px; }
.pdf-legend { display: flex; gap: 10px; font-size: 10.5px; color: #475569; }
.pdf-legend i { display: inline-block; width: 10px; height: 10px; border-radius: 2px; margin-right: 4px; vertical-align: -1px; }
.pdf-svg, .pdf-mini-svg { width: 100%; height: auto; display: block; }
.pdf-live-shot img { width: 100%; max-height: 460px; object-fit: contain; border-radius: 8px; border: 1px solid #cbd5e1; background: #0b0e17; display: block; }
.pdf-caption { font-size: 10.5px; color: #64748b; font-style: italic; margin-top: 4px; }

.pdf-spike-grid { display: flex; flex-direction: column; gap: 10px; }
.pdf-spike-card {
  display: grid; grid-template-columns: 330px 1fr; gap: 12px; align-items: start;
  background: #ffffff; border: 1px solid #cbd5e1; border-left: 4px solid #64748b;
  border-radius: 6px; padding: 9px 11px; break-inside: avoid;
}
.pdf-spike-card.sev-high { border-left-color: #dc2626; }
.pdf-spike-card.sev-medium { border-left-color: #d97706; }
.pdf-spike-title { font-size: 13px; font-weight: 700; color: #0f172a; margin: 4px 0 2px; }
.pdf-spike-time { font-family: ui-monospace, monospace; font-size: 10.5px; color: #475569; margin-bottom: 4px; }
.pdf-spike-sum { font-size: 11.8px; color: #1e293b; margin-bottom: 5px; }
.pdf-spike-meta { font-size: 11px; color: #334155; margin-top: 4px; display: flex; flex-wrap: wrap; gap: 4px; align-items: center; }

.pdf-ep {
  background: #ffffff; border: 1px solid #cbd5e1; border-left: 4px solid #64748b;
  border-radius: 6px; padding: 8px 10px; margin-bottom: 7px; break-inside: avoid; scroll-margin-top: 58px;
}
.pdf-ep:target { outline: 2px solid #0284c7; background: #f0f9ff; }
.pdf-ep.sev-high { border-left-color: #dc2626; }
.pdf-ep.sev-medium { border-left-color: #d97706; }
.pdf-ep.ws-marked { opacity: .55; }
.pdf-card-top { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.pdf-ep-title { font-weight: 700; color: #0f172a; font-size: 12.5px; }
.pdf-ep-time { margin-left: auto; font-family: ui-monospace, monospace; font-size: 10.5px; color: #64748b; }
.pdf-ep-sum { font-size: 11.8px; color: #334155; margin-top: 4px; }
.pdf-ep-foot { display: flex; flex-wrap: wrap; gap: 12px; font-size: 11px; color: #475569; margin-top: 4px; align-items: center; }

.pdf-cred-hdr { padding: 5px 9px; border-radius: 5px; font-size: 12.5px; }
.pdf-cred-hdr.hdr-high { background: #fef2f2; color: #991b1b; border-left: 4px solid #dc2626; }
.pdf-cred-hdr.hdr-med { background: #fffbeb; color: #92400e; border-left: 4px solid #d97706; }
.pdf-cred-hdr.hdr-low { background: #f1f5f9; color: #334155; border-left: 4px solid #64748b; }
.cred-secret { background: #fef2f2; color: #991b1b; padding: 2px 5px; border-radius: 4px; font-family: ui-monospace, monospace; font-weight: 700; word-break: break-all; }
.pdf-code { background: #f1f5f9; color: #0f172a; padding: 1px 4px; border-radius: 3px; font-family: ui-monospace, monospace; font-size: 11px; word-break: break-all; }

.pdf-acct-card {
  border: 1px solid #cbd5e1; border-left: 4px solid #0284c7; border-radius: 7px;
  padding: 10px 12px; margin-bottom: 12px; background: #ffffff; break-inside: avoid;
}
.pdf-acct-card.is-comp { border-left-color: #dc2626; background: #fffcfc; }
.pdf-acct-hdr { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px; padding-bottom: 6px; border-bottom: 1px solid #e2e8f0; }
.pdf-callout { background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 6px; padding: 8px 10px; font-size: 12px; }

.pdf-tbl { width: 100%; border-collapse: collapse; margin: 6px 0 10px; font-size: 11.2px; }
.pdf-tbl th, .pdf-tbl td { border: 1px solid #cbd5e1; padding: 5px 7px; text-align: left; vertical-align: top; }
.pdf-tbl th { background: #f1f5f9; color: #1e293b; font-weight: 700; font-size: 10.5px; text-transform: uppercase; letter-spacing: .03em; }
.pdf-tbl tr { break-inside: avoid; }
.pdf-cmd-box {
  margin-top: 4px; padding: 5px 8px; background: #0f172a; color: #e2e8f0;
  border-radius: 5px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 10.8px;
  white-space: pre-wrap; word-break: break-word;
}
.pdf-cmd-lbl {
  display: inline-block; background: #0284c7; color: #ffffff; font-size: 9px; font-weight: 800;
  padding: 0 4px; border-radius: 3px; margin-right: 6px; vertical-align: 1px;
}
.pdf-raw-snip {
  margin-top: 4px; padding: 4px 6px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 4px;
  font-size: 9.8px; white-space: pre-wrap; word-break: break-word; color: #334155;
}
body.hide-raw .pdf-raw-snip { display: none; }
.pdf-ev-sum { font-weight: 600; color: #0f172a; word-break: break-word; }

.pdf-chips { display: flex; flex-wrap: wrap; gap: 4px; align-items: center; margin-top: 4px; }
.pdf-chip { display: inline-block; font-family: ui-monospace, monospace; font-size: 10px; background: #e2e8f0; color: #1e293b; border-radius: 4px; padding: 1px 6px; }
.pdf-chip.is-new { background: #fef3c7; color: #92400e; border: 1px solid #f59e0b; }
a.pdf-ep-chip, .pdf-ep-chip {
  display: inline-block; font-family: ui-monospace, monospace; font-size: 10px; background: #0f172a; color: #f8fafc;
  border-radius: 4px; padding: 1px 6px; font-weight: 700; text-decoration: none;
}
a.pdf-ep-chip:hover { background: #0284c7; color: #ffffff; }
a.pdf-badge { text-decoration: none; }
a.pdf-badge:hover { filter: brightness(0.94); }
.pdf-corr-grp {
  display: inline-flex; flex-wrap: wrap; align-items: center; gap: 4px;
  padding: 2px 6px; border-radius: 5px; background: #f8fafc; border: 1px solid #cbd5e1;
}
.pdf-corr-grp.grp-ids { border-color: #fca5a5; background: #fef2f2; }
.pdf-corr-grp.grp-cmd { border-color: #93c5fd; background: #eff6ff; }
.pdf-badge { display: inline-block; font-size: 10px; font-weight: 700; border-radius: 4px; padding: 1px 6px; font-family: ui-monospace, monospace; }
.b-high { background: #fee2e2; color: #991b1b; }
.b-medium { background: #fef3c7; color: #92400e; }
.b-low { background: #e2e8f0; color: #334155; }
.b-chain { background: #dbeafe; color: #1e40af; }
.b-leak { background: #e0f2fe; color: #0369a1; border: 1px solid #bae6fd; }
.b-src { background: #f1f5f9; color: #0f172a; border: 1px solid #cbd5e1; }
.pdf-assess-sub { font-size: 9.8px; color: #475569; margin-top: 2px; line-height: 1.3; }
.pdf-gap-box {
  margin: 8px 0 12px; padding: 8px 11px; border-radius: 6px;
  background: #fffbeb; border: 1px solid #fcd34d; color: #78350f; font-size: 11.2px;
}
.pdf-gap-box ul { margin: 4px 0 0; padding-left: 16px; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
.small { font-size: 10.5px; }
.pdf-muted { color: #64748b; font-size: 11px; }
.pdf-chk { display: inline-block; min-width: 74px; text-align: center; font-weight: 700; font-size: 10.5px;
  padding: 2px 6px; border-radius: 4px; border: 1px solid; }
.pdf-chk-red { color: #991b1b; background: #fee2e2; border-color: #dc2626; }
.pdf-chk-green { color: #166534; background: #dcfce7; border-color: #16a34a; }
.pdf-chk-amber { color: #92400e; background: #fef3c7; border-color: #d97706; }
.pdf-chk-grey { color: #334155; background: #f1f5f9; border-color: #94a3b8; }
.pdf-chk-name { width: 260px; font-weight: 600; }
.pdf-empty { padding: 10px; color: #64748b; font-style: italic; background: #f8fafc; border: 1px dashed #cbd5e1; border-radius: 6px; }

.pdf-sec { scroll-margin-top: 56px; }
.pdf-sec.pdf-break { margin-top: 28px; padding-top: 10px; border-top: 2px dashed #e2e8f0; }

@media print {
  body { background: #ffffff !important; padding: 0 !important; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  .pdf-page { max-width: none !important; box-shadow: none !important; padding: 0 !important; }
  .ws-print-bar { display: none !important; }
  .pdf-cover-page { min-height: 255mm; }
  .pdf-sec.pdf-break { margin-top: 0 !important; padding-top: 0 !important; border-top: 0 !important; break-before: page; page-break-before: always; }
  .pdf-ans, .pdf-ep, .pdf-spike-card, .pdf-vis-block, .pdf-acct-card { break-inside: avoid; }
  h1, h2, h3, h4 { break-after: avoid; }
}
"""

PDF_JS = """(function(){
  var meta = {};
  try { meta = JSON.parse(document.getElementById('pdf-meta').textContent || '{}'); } catch (e) {}
  var btn = document.getElementById('ws-do-print');
  if (btn) btn.addEventListener('click', function(){ window.print(); });
  var dlBtn = document.getElementById('ws-download-pdf');
  if (dlBtn && meta.slug) {
    dlBtn.addEventListener('click', function(){
      if (dlBtn.disabled) return;
      var origTxt = dlBtn.textContent;
      dlBtn.disabled = true;
      dlBtn.textContent = 'Generating PDF…';
      var savedPos = null;
      try {
        var rawPos = localStorage.getItem('voyager-ws-pos-v3-' + meta.slug);
        if (rawPos) savedPos = JSON.parse(rawPos);
      } catch (e) {}
      var payload = {
        positions: savedPos || {},
        show_raw: rawChk ? Boolean(rawChk.checked) : true,
        mask_creds: maskChk ? Boolean(maskChk.checked) : false,
        include_base: baseChk ? Boolean(baseChk.checked) : false
      };
      fetch('/api/inv/' + encodeURIComponent(meta.slug) + '/workspace/export?what=pdf-file', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      }).then(function(r){
        if (!r.ok) throw new Error('HTTP ' + r.status);
        return r.blob();
      }).then(function(blob){
        var url = URL.createObjectURL(blob);
        var a = document.createElement('a');
        a.href = url;
        a.download = meta.slug + '-executive-report.pdf';
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(function(){ URL.revokeObjectURL(url); }, 30000);
      }).catch(function(err){
        alert('Direct PDF download failed: ' + (err && err.message ? err.message : err));
      }).finally(function(){
        dlBtn.disabled = false;
        dlBtn.textContent = origTxt;
      });
    });
  }

  var baseChk = document.getElementById('pdf-chk-base');
  var baseWrap = document.getElementById('pdf-baseline-wrap');
  if (baseChk && baseWrap) {
    baseChk.addEventListener('change', function(){ baseWrap.hidden = !baseChk.checked; });
  }
  // Clicking an #ep-E## link pointing to a hidden baseline episode reveals it before jumping
  document.addEventListener('click', function(ev){
    var a = ev.target && ev.target.closest ? ev.target.closest('a[href^="#ep-"]') : null;
    if (!a || !baseWrap || !baseWrap.hidden) return;
    var tgt = document.getElementById(a.getAttribute('href').slice(1));
    if (tgt && baseWrap.contains(tgt)) {
      baseWrap.hidden = false;
      if (baseChk) baseChk.checked = true;
    }
  });

  var rawChk = document.getElementById('pdf-chk-raw');
  if (rawChk) {
    rawChk.addEventListener('change', function(){ document.body.classList.toggle('hide-raw', !rawChk.checked); });
  }
  var maskChk = document.getElementById('pdf-chk-mask');
  if (maskChk) {
    var orig = [];
    document.querySelectorAll('.cred-secret').forEach(function(el){ orig.push([el, el.textContent]); });
    maskChk.addEventListener('change', function(){
      orig.forEach(function(pair){
        pair[0].textContent = maskChk.checked ? ('[REDACTED — ' + (pair[0].getAttribute('data-ref') || 'secret') + ']') : pair[1];
      });
    });
  }
  // Reproduce the exact Workspace graph arrangement (using saved voyager-ws-pos-v3-<slug> coordinates!)
  // in razor-sharp Vector SVG (Light or Dark theme), plus optional toggle to exact Live Canvas PNG screenshot
  var shotBtn = document.getElementById('pdf-toggle-shot');
  var liveBox = document.getElementById('pdf-live-shot');
  var liveImg = document.getElementById('pdf-live-img');
  var vecBox = document.getElementById('pdf-vec-graph');
  var gData = null;
  try { gData = JSON.parse(document.getElementById('pdf-graph-data').textContent || 'null'); } catch (e) {}

  function compactComponentsJS(nodes, edges, pos) {
    if (!nodes || nodes.length <= 1) return pos;
    var adj = {};
    nodes.forEach(function(n){ adj[n.id] = {}; });
    (edges || []).forEach(function(e){
      if (adj[e.from] && adj[e.to]) { adj[e.from][e.to] = 1; adj[e.to][e.from] = 1; }
    });
    var seen = {}, comps = [];
    nodes.forEach(function(n){
      if (seen[n.id] || !pos[n.id]) return;
      var comp = [], q = [n.id];
      seen[n.id] = 1;
      while (q.length) {
        var u = q.shift();
        comp.push(u);
        Object.keys(adj[u] || {}).forEach(function(v){
          if (!seen[v] && pos[v]) { seen[v] = 1; q.push(v); }
        });
      }
      comps.push(comp);
    });
    if (comps.length <= 1) return pos;
    comps.sort(function(a, b){ return b.length - a.length; });
    var bbox = function(c) {
      var x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
      c.forEach(function(id){
        var p = pos[id];
        if (p.x < x0) x0 = p.x; if (p.x > x1) x1 = p.x;
        if (p.y < y0) y0 = p.y; if (p.y > y1) y1 = p.y;
      });
      return { x0: x0, y0: y0, x1: x1, y1: y1, w: Math.max(80, x1 - x0), h: Math.max(70, y1 - y0) };
    };
    var mb = bbox(comps[0]);
    var gap = 64;
    var dockRight = mb.w <= mb.h * 1.65;
    var curX = dockRight ? (mb.x1 + gap + 55) : mb.x0;
    var curY = dockRight ? mb.y0 : (mb.y1 + gap + 50);
    var colW = 0, rowH = 0;
    for (var i = 1; i < comps.length; i++) {
      var cb = bbox(comps[i]);
      if (dockRight) {
        if (curY > mb.y0 && (curY + cb.h) > (mb.y1 + 60)) {
          curX += colW + gap + 55; curY = mb.y0; colW = 0;
        }
        var dx = curX - cb.x0, dy = curY - cb.y0;
        comps[i].forEach(function(id){ pos[id] = { x: pos[id].x + dx, y: pos[id].y + dy }; });
        curY += cb.h + gap + 50;
        colW = Math.max(colW, cb.w);
      } else {
        if (curX > mb.x0 && (curX + cb.w) > (mb.x1 + 60)) {
          curX = mb.x0; curY += rowH + gap + 50; rowH = 0;
        }
        var dx2 = curX - cb.x0, dy2 = curY - cb.y0;
        comps[i].forEach(function(id){ pos[id] = { x: pos[id].x + dx2, y: pos[id].y + dy2 }; });
        curX += cb.w + gap + 55;
        rowH = Math.max(rowH, cb.h);
      }
    }
    return pos;
  }

  function convexHullJS(pts) {
    var sorted = pts.slice().sort(function(a, b){ return (a.x - b.x) || (a.y - b.y); });
    if (sorted.length <= 2) return sorted;
    var cross = function(o, a, b){ return (a.x - o.x) * (b.y - o.y) - (a.y - o.y) * (b.x - o.x); };
    var lo = [], hi = [];
    for (var i = 0; i < sorted.length; i++) {
      while (lo.length >= 2 && cross(lo[lo.length - 2], lo[lo.length - 1], sorted[i]) <= 0) lo.pop();
      lo.push(sorted[i]);
    }
    for (var j = sorted.length - 1; j >= 0; j--) {
      while (hi.length >= 2 && cross(hi[hi.length - 2], hi[hi.length - 1], sorted[j]) <= 0) hi.pop();
      hi.push(sorted[j]);
    }
    lo.pop(); hi.pop();
    return lo.concat(hi);
  }

  function sourceAreaPathJS(pts, pad) {
    if (!pts.length) return null;
    if (pts.length === 1) {
      var p = pts[0];
      return {
        d: 'M ' + (p.x - pad).toFixed(1) + ' ' + p.y.toFixed(1) + ' A ' + pad.toFixed(1) + ' ' + pad.toFixed(1) + ' 0 1 0 ' + (p.x + pad).toFixed(1) + ' ' + p.y.toFixed(1) + ' A ' + pad.toFixed(1) + ' ' + pad.toFixed(1) + ' 0 1 0 ' + (p.x - pad).toFixed(1) + ' ' + p.y.toFixed(1) + ' Z',
        lx: p.x - pad + 6, ly: p.y - pad - 6,
      };
    }
    if (pts.length === 2) {
      var p1 = pts[0], p2 = pts[1], dx = p2.x - p1.x, dy = p2.y - p1.y, dist = Math.hypot(dx, dy);
      if (dist < 1) return sourceAreaPathJS([p1], pad);
      var nx = -dy / dist * pad, ny = dx / dist * pad;
      return {
        d: 'M ' + (p1.x + nx).toFixed(1) + ' ' + (p1.y + ny).toFixed(1) + ' L ' + (p2.x + nx).toFixed(1) + ' ' + (p2.y + ny).toFixed(1) +
           ' A ' + pad.toFixed(1) + ' ' + pad.toFixed(1) + ' 0 0 1 ' + (p2.x - nx).toFixed(1) + ' ' + (p2.y - ny).toFixed(1) +
           ' L ' + (p1.x - nx).toFixed(1) + ' ' + (p1.y - ny).toFixed(1) +
           ' A ' + pad.toFixed(1) + ' ' + pad.toFixed(1) + ' 0 0 1 ' + (p1.x + nx).toFixed(1) + ' ' + (p1.y + ny).toFixed(1) + ' Z',
        lx: Math.min(p1.x, p2.x) - pad * 0.55, ly: Math.min(p1.y, p2.y) - pad - 6,
      };
    }
    var hull = convexHullJS(pts);
    if (hull.length < 3) return sourceAreaPathJS(hull, pad);
    var cx = 0, cy = 0;
    hull.forEach(function(p){ cx += p.x; cy += p.y; });
    cx /= hull.length; cy /= hull.length;
    var exp = hull.map(function(p){
      var ddx = p.x - cx, ddy = p.y - cy, dl = Math.max(1, Math.hypot(ddx, ddy));
      return { x: p.x + (ddx / dl) * pad, y: p.y + (ddy / dl) * pad };
    });
    var n = exp.length, mids = [];
    for (var i = 0; i < n; i++) {
      var nxP = exp[(i + 1) % n];
      mids.push({ x: (exp[i].x + nxP.x) / 2, y: (exp[i].y + nxP.y) / 2 });
    }
    var segs = ['M ' + mids[n - 1].x.toFixed(1) + ' ' + mids[n - 1].y.toFixed(1)];
    var minX = Infinity, minY = Infinity;
    for (var j = 0; j < n; j++) {
      segs.push('Q ' + exp[j].x.toFixed(1) + ' ' + exp[j].y.toFixed(1) + ' ' + mids[j].x.toFixed(1) + ' ' + mids[j].y.toFixed(1));
      if (exp[j].x < minX) minX = exp[j].x;
      if (exp[j].y < minY) minY = exp[j].y;
    }
    segs.push('Z');
    return { d: segs.join(' '), lx: minX + 12, ly: minY - 4 };
  }

  function renderSyncedVectorGraph(dark) {
    if (!vecBox || !gData || !gData.nodes || !gData.nodes.length) return;
    var saved = null;
    if (meta.slug) {
      try {
        var rawPos = localStorage.getItem('voyager-ws-pos-v3-' + meta.slug);
        if (rawPos) saved = JSON.parse(rawPos);
      } catch (e) {}
    }
    var matched = 0;
    var pos = {};
    if (saved) {
      gData.nodes.forEach(function(n){
        var p = saved[n.id];
        if (p && typeof p.x === 'number' && typeof p.y === 'number') {
          pos[n.id] = { x: p.x, y: p.y };
          matched++;
        }
      });
    }
    var useSaved = matched >= Math.max(1, Math.floor(gData.nodes.length * 0.5));
    if (!useSaved) {
      pos = {};
      gData.nodes.forEach(function(n){ pos[n.id] = { x: Number(n.x || 0), y: Number(n.y || 0) }; });
    } else {
      var cx0 = 0, cy0 = 0, cnt0 = 0;
      Object.keys(pos).forEach(function(k){ cx0 += pos[k].x; cy0 += pos[k].y; cnt0++; });
      cx0 = cnt0 ? cx0 / cnt0 : 0; cy0 = cnt0 ? cy0 / cnt0 : 0;
      var miss = 0;
      gData.nodes.forEach(function(n){
        if (!pos[n.id]) {
          var ang = miss * 1.1;
          pos[n.id] = { x: cx0 + 120 * Math.cos(ang), y: cy0 + 120 * Math.sin(ang) };
          miss++;
        }
      });
    }
    // Always dock stray disconnected islands tightly beside the main cluster (eliminates 70% empty-margin whitespace)
    pos = compactComponentsJS(gData.nodes, gData.edges || [], pos);
    var minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
    gData.nodes.forEach(function(n){
      var p = pos[n.id];
      if (p.x < minX) minX = p.x; if (p.x > maxX) maxX = p.x;
      if (p.y < minY) minY = p.y; if (p.y > maxY) maxY = p.y;
    });
    var padX = 95, padY = 68;
    var vx0 = minX - padX, vy0 = minY - padY;
    var vw = Math.max(540, (maxX - minX) + padX * 2), vh = Math.max(280, (maxY - minY) + padY * 2);
    var sc = Math.max(1, Math.min(1.65, vw / 920));
    var NS = 'http://www.w3.org/2000/svg';
    var mk = function(tag, attrs, txt) {
      var el = document.createElementNS(NS, tag);
      if (attrs) Object.keys(attrs).forEach(function(k){ el.setAttribute(k, String(attrs[k])); });
      if (txt !== undefined && txt !== null) el.textContent = String(txt);
      return el;
    };
    var bg = dark ? '#0b0e17' : '#f8fafc';
    var brd = dark ? '#1e293b' : '#cbd5e1';
    var txtCol = dark ? '#e2e8f0' : '#0f172a';
    var pillBg = dark ? '#111524' : '#ffffff';
    var sevCol = { high: '#dc2626', medium: '#d97706', hard: '#8b5cf6', low: dark ? '#64748b' : '#94a3b8' };
    var nodeCol = { key: '#0284c7', account: '#db2777', host: '#0f766e', ip: '#2563eb', domain: '#4f46e5', url: '#7c3aed', cred: '#9333ea', source: '#475569', other: '#64748b' };
    var srcPal = ['#0284c7', '#7c3aed', '#059669', '#d97706', '#db2777', '#4f46e5', '#0891b2', '#ea580c'];
    var srcColor = function(s) {
      var h = 0;
      for (var i = 0; i < s.length; i++) h = ((h * 33) + s.charCodeAt(i)) >>> 0;
      return srcPal[h % srcPal.length];
    };
    var svg = mk('svg', { 'class': 'pdf-svg', viewBox: vx0.toFixed(1) + ' ' + vy0.toFixed(1) + ' ' + vw.toFixed(1) + ' ' + vh.toFixed(1), role: 'img' });
    var defs = mk('defs');
    Object.keys(sevCol).forEach(function(k){
      var m = mk('marker', { id: 'sarr-' + k, viewBox: '0 0 10 10', refX: 10, refY: 5, markerWidth: 6, markerHeight: 6, orient: 'auto-start-reverse' });
      m.appendChild(mk('path', { d: 'M 0 1 L 10 5 L 0 9 z', fill: sevCol[k] }));
      defs.appendChild(m);
    });
    svg.appendChild(defs);
    svg.appendChild(mk('rect', { x: vx0.toFixed(1), y: vy0.toFixed(1), width: vw.toFixed(1), height: vh.toFixed(1), rx: 10, fill: bg, stroke: brd }));

    // 1. Log Source Areas (shaded convex-hull zones + crisp source label pills)
    var bySrc = {};
    gData.nodes.forEach(function(n){
      var s = (n.src || '').trim();
      if (!s || !pos[n.id]) return;
      if (!bySrc[s]) bySrc[s] = [];
      bySrc[s].push(n);
    });
    var clusters = [], covered = {};
    Object.keys(bySrc).sort(function(a, b){ return bySrc[b].length - bySrc[a].length || a.localeCompare(b); }).forEach(function(src){
      var rem = bySrc[src].slice();
      while (rem.length) {
        var cl = [rem.shift()], chg = true;
        while (chg) {
          chg = false;
          var still = [];
          rem.forEach(function(cand){
            var pc = pos[cand.id];
            var near = cl.some(function(m){ return Math.hypot(pc.x - pos[m.id].x, pc.y - pos[m.id].y) <= 340 * sc; });
            if (near) { cl.push(cand); chg = true; } else still.push(cand);
          });
          rem = still;
        }
        if (cl.length >= 2) { clusters.push({ src: src, nodes: cl }); covered[src] = 1; }
      }
      if (!covered[src] && bySrc[src].length === 1) clusters.push({ src: src, nodes: bySrc[src] });
    });
    clusters.forEach(function(cl){
      var pts = cl.nodes.map(function(n){ return pos[n.id]; });
      var area = sourceAreaPathJS(pts, 36 * sc);
      if (!area) return;
      var col = srcColor(cl.src);
      var gA = mk('g', { 'class': 'pdf-src-area', 'data-source': cl.src });
      gA.appendChild(mk('path', {
        d: area.d, fill: col, 'fill-opacity': dark ? 0.14 : 0.08,
        stroke: col, 'stroke-opacity': dark ? 0.55 : 0.52,
        'stroke-width': (1.3 * sc).toFixed(2),
        'stroke-dasharray': (6 * sc).toFixed(1) + ',' + (4 * sc).toFixed(1),
      }));
      var sLbl = cl.src.length > 34 ? cl.src.slice(0, 33) + '…' : cl.src;
      var fs = 8.6 * sc;
      var pw = Math.max(56 * sc, sLbl.length * (fs * 0.56) + 12 * sc);
      var ph = 15 * sc;
      var px = Math.max(vx0 + 8, Math.min(vx0 + vw - pw - 8, area.lx));
      var py = Math.max(vy0 + 8, area.ly - ph * 0.5);
      gA.appendChild(mk('rect', { x: px.toFixed(1), y: py.toFixed(1), width: pw.toFixed(1), height: ph.toFixed(1), rx: (4 * sc).toFixed(1), fill: pillBg, 'fill-opacity': 0.94, stroke: col, 'stroke-width': (0.9 * sc).toFixed(2) }));
      gA.appendChild(mk('text', { x: (px + 6 * sc).toFixed(1), y: (py + ph * 0.72).toFixed(1), 'font-size': fs.toFixed(1), 'font-family': 'ui-monospace,monospace', 'font-weight': 700, fill: col }, sLbl));
      svg.appendChild(gA);
    });

    // 2. Semantic Edges
    var pairCnt = {}, pairSeen = {};
    (gData.edges || []).forEach(function(e){
      var pk = e.from < e.to ? (e.from + '|' + e.to) : (e.to + '|' + e.from);
      pairCnt[pk] = (pairCnt[pk] || 0) + 1;
    });
    (gData.edges || []).forEach(function(e){
      var p1 = pos[e.from], p2 = pos[e.to];
      if (!p1 || !p2) return;
      var dx = p2.x - p1.x, dy = p2.y - p1.y, d = Math.max(1, Math.hypot(dx, dy));
      var pad = 18 * sc, sx = p1.x + (dx / d) * pad, sy = p1.y + (dy / d) * pad, tx = p2.x - (dx / d) * pad, ty = p2.y - (dy / d) * pad;
      var pk = e.from < e.to ? (e.from + '|' + e.to) : (e.to + '|' + e.from);
      var idxP = pairSeen[pk] || 0; pairSeen[pk] = idxP + 1;
      var totP = pairCnt[pk] || 1;
      var off = totP > 1 ? (idxP - (totP - 1) / 2) * 28 * sc : 0;
      var cx = (sx + tx) / 2 + (-dy / d) * off, cy = (sy + ty) / 2 + (dx / d) * off;
      var sev = e.sev || 'low', col = sevCol[sev] || sevCol.low;
      var attrs = { d: 'M ' + sx.toFixed(1) + ' ' + sy.toFixed(1) + ' Q ' + cx.toFixed(1) + ' ' + cy.toFixed(1) + ' ' + tx.toFixed(1) + ' ' + ty.toFixed(1),
                    fill: 'none', stroke: col, 'stroke-width': (((sev === 'high' || sev === 'hard') ? 2.5 : (sev === 'medium' ? 1.8 : 1.2)) * sc).toFixed(2),
                    opacity: 0.9, 'marker-end': 'url(#sarr-' + sev + ')' };
      if (sev === 'low') attrs['stroke-dasharray'] = (5 * sc).toFixed(1) + ',' + (3 * sc).toFixed(1);
      svg.appendChild(mk('path', attrs));
      if (e.label && (sev === 'high' || sev === 'hard' || sev === 'medium')) {
        var lx = (sx + 2 * cx + tx) / 4, ly = (sy + 2 * cy + ty) / 4;
        var lbl = e.label.length > 28 ? e.label.slice(0, 27) + '…' : e.label;
        var fsE = 8.5 * sc, tw = Math.min(165 * sc, Math.max(44 * sc, lbl.length * (fsE * 0.6) + 10 * sc)), eh = 15 * sc;
        svg.appendChild(mk('rect', { x: (lx - tw / 2).toFixed(1), y: (ly - eh / 2).toFixed(1), width: tw.toFixed(1), height: eh.toFixed(1), rx: (3 * sc).toFixed(1), fill: pillBg, stroke: col, 'stroke-width': (0.8 * sc).toFixed(2), opacity: 0.95 }));
        svg.appendChild(mk('text', { x: lx.toFixed(1), y: (ly + fsE * 0.32).toFixed(1), 'text-anchor': 'middle', 'font-size': fsE.toFixed(1), 'font-weight': 600, fill: col }, lbl));
      }
    });

    // 3. Entity Nodes
    var glyphs = { account: 'U', host: 'H', ip: 'IP', domain: 'D', cred: '🔑', key: '★', source: 'S' };
    gData.nodes.forEach(function(n){
      var p = pos[n.id], fill = nodeCol[n.typ] || '#475569', r = (n.is_key ? 15 : 11) * sc;
      var ring = (n.sev === 'high' || n.sev === 'medium') ? sevCol[n.sev] : (dark ? '#0b0e17' : '#ffffff');
      if (n.is_key) svg.appendChild(mk('circle', { cx: p.x.toFixed(1), cy: p.y.toFixed(1), r: (r + 4 * sc).toFixed(1), fill: 'none', stroke: fill, 'stroke-width': (1.2 * sc).toFixed(2), opacity: 0.5 }));
      svg.appendChild(mk('circle', { cx: p.x.toFixed(1), cy: p.y.toFixed(1), r: r.toFixed(1), fill: fill, stroke: ring, 'stroke-width': ((n.is_key ? 2.5 : 1.8) * sc).toFixed(2) }));
      svg.appendChild(mk('text', { x: p.x.toFixed(1), y: (p.y + 3.4 * sc).toFixed(1), 'text-anchor': 'middle', 'font-size': (9 * sc).toFixed(1), 'font-weight': 700, fill: '#ffffff' }, glyphs[n.typ] || 'E'));
      var lbl = n.label.length > 30 ? n.label.slice(0, 29) + '…' : n.label;
      svg.appendChild(mk('text', { x: p.x.toFixed(1), y: (p.y + r + 13.5 * sc).toFixed(1), 'text-anchor': 'middle', 'font-size': (10 * sc).toFixed(1), 'font-weight': n.is_key ? 700 : 600, fill: txtCol }, lbl));
    });

    // 4. Time-Consistent Compromise Chain Overlay (Main Anchor -> Reached Compromised Targets)
    var chains = gData.chains || {};
    var anchor = chains.anchor || null;
    var reached = (chains.paths || []).filter(function(cp){ return (cp.status === 'confirmed' || cp.status === 'plausible') && cp.hops && cp.hops.length; });
    if (anchor && reached.length) {
      var posByLow = {};
      gData.nodes.forEach(function(n){ if (pos[n.id]) posByLow[String(n.label || '').toLowerCase()] = pos[n.id]; });
      var cpos = function(nid, lbl){ return pos[nid] || posByLow[String(lbl || '').toLowerCase()] || null; };
      var gC = mk('g', { 'class': 'pdf-chain-overlay' });
      var ap = cpos(anchor.id, anchor.label);
      if (ap) {
        var ar = 22 * sc, aw = 76 * sc, ah = 13.5 * sc;
        gC.appendChild(mk('circle', { cx: ap.x.toFixed(1), cy: ap.y.toFixed(1), r: ar.toFixed(1), fill: 'none', stroke: '#e11d48', 'stroke-width': (2 * sc).toFixed(2), 'stroke-dasharray': (4 * sc).toFixed(1) + ',' + (3 * sc).toFixed(1) }));
        gC.appendChild(mk('rect', { x: (ap.x - aw / 2).toFixed(1), y: (ap.y - ar - ah - 3 * sc).toFixed(1), width: aw.toFixed(1), height: ah.toFixed(1), rx: (3.5 * sc).toFixed(1), fill: '#881337', stroke: '#fb7185', 'stroke-width': (0.8 * sc).toFixed(2) }));
        gC.appendChild(mk('text', { x: ap.x.toFixed(1), y: (ap.y - ar - ah * 0.28 - 3 * sc).toFixed(1), 'text-anchor': 'middle', 'font-size': (7.8 * sc).toFixed(1), 'font-family': 'ui-monospace,monospace', 'font-weight': 700, fill: '#ffe4e6' }, '★ MAIN ANCHOR'));
      }
      var seenH = {};
      reached.slice(0, 8).forEach(function(cp){
        var isHi = (cp.status === 'confirmed' || cp.likelihood === 'high'), col = isHi ? '#e11d48' : '#d97706';
        cp.hops.forEach(function(h, idx){
          var u = cpos(h.from_id, h.from), v = cpos(h.to_id, h.to);
          if (!u || !v) return;
          var hk = u.x.toFixed(1) + ',' + u.y.toFixed(1) + '->' + v.x.toFixed(1) + ',' + v.y.toFixed(1);
          if (seenH[hk]) return; seenH[hk] = 1;
          var dx = v.x - u.x, dy = v.y - u.y, dist = Math.max(1, Math.hypot(dx, dy));
          var pad = 19 * sc, sx = u.x + (dx / dist) * pad, sy = u.y + (dy / dist) * pad, tx = v.x - (dx / dist) * pad, ty = v.y - (dy / dist) * pad;
          var off = 22 * sc, cx = (sx + tx) / 2 + (-dy / dist) * off, cy = (sy + ty) / 2 + (dx / dist) * off;
          gC.appendChild(mk('path', { d: 'M ' + sx.toFixed(1) + ' ' + sy.toFixed(1) + ' Q ' + cx.toFixed(1) + ' ' + cy.toFixed(1) + ' ' + tx.toFixed(1) + ' ' + ty.toFixed(1), fill: 'none', stroke: col, 'stroke-width': (2.6 * sc).toFixed(2), 'stroke-dasharray': (7 * sc).toFixed(1) + ',' + (4 * sc).toFixed(1), opacity: 0.92, 'marker-end': 'url(#sarr-' + (isHi ? 'high' : 'medium') + ')' }));
          var mx = (sx + 2 * cx + tx) / 4, my = (sy + 2 * cy + ty) / 4;
          gC.appendChild(mk('circle', { cx: mx.toFixed(1), cy: my.toFixed(1), r: (7.2 * sc).toFixed(1), fill: col, stroke: dark ? '#0b0e17' : '#ffffff', 'stroke-width': (1.2 * sc).toFixed(2) }));
          gC.appendChild(mk('text', { x: mx.toFixed(1), y: (my + 2.8 * sc).toFixed(1), 'text-anchor': 'middle', 'font-size': (8.2 * sc).toFixed(1), 'font-family': 'ui-monospace,monospace', 'font-weight': 700, fill: '#ffffff' }, String(idx + 1)));
        });
        var tp = cpos(cp.target_id, cp.target);
        if (tp) {
          var pill = '⛓ ' + (cp.hop_count || cp.hops.length) + 'h · ' + (cp.status_text || 'linked');
          var pw = Math.max(48 * sc, pill.length * 5 * sc + 10 * sc), ph = 13.5 * sc;
          gC.appendChild(mk('rect', { x: (tp.x - pw / 2).toFixed(1), y: (tp.y - 22 * sc - ph).toFixed(1), width: pw.toFixed(1), height: ph.toFixed(1), rx: (3.5 * sc).toFixed(1), fill: isHi ? '#9f1239' : '#92400e', stroke: col, 'stroke-width': (0.9 * sc).toFixed(2) }));
          gC.appendChild(mk('text', { x: tp.x.toFixed(1), y: (tp.y - 22 * sc - ph * 0.28).toFixed(1), 'text-anchor': 'middle', 'font-size': (7.8 * sc).toFixed(1), 'font-family': 'ui-monospace,monospace', 'font-weight': 700, fill: '#ffffff' }, pill));
        }
      });
      svg.appendChild(gC);
    }

    while (vecBox.firstChild) vecBox.removeChild(vecBox.firstChild);
    vecBox.appendChild(svg);
  }

  // Default to synced Vector SVG matching exact Workspace layout (Light theme for crisp white-paper PDFs)
  renderSyncedVectorGraph(false);

  var hasLiveShot = false;
  if (meta.slug && liveBox && liveImg && vecBox) {
    try {
      var key = 'voyager-pdf-snap-' + meta.slug;
      var raw = localStorage.getItem(key);
      if (raw) {
        var obj = JSON.parse(raw);
        if (obj && obj.img && obj.img.indexOf('data:image/png;base64,') === 0 && (Date.now() - (obj.at || 0)) < 300000) {
          liveImg.src = obj.img;
          hasLiveShot = true;
        }
      }
    } catch (e) {}
  }
  if (shotBtn && vecBox) {
    var modes = hasLiveShot ? ['vec-light', 'vec-dark', 'live'] : ['vec-light', 'vec-dark'];
    var modeIdx = 0;
    var modeLbl = { 'vec-light': 'Graph: Vector Light', 'vec-dark': 'Graph: Vector Dark', 'live': 'Graph: Live Canvas PNG' };
    shotBtn.hidden = false;
    shotBtn.textContent = modeLbl[modes[0]];
    shotBtn.addEventListener('click', function(){
      modeIdx = (modeIdx + 1) % modes.length;
      var m = modes[modeIdx];
      shotBtn.textContent = modeLbl[m];
      if (m === 'live' && liveBox) {
        liveBox.hidden = false; vecBox.hidden = true;
      } else {
        if (liveBox) liveBox.hidden = true;
        vecBox.hidden = false;
        renderSyncedVectorGraph(m === 'vec-dark');
      }
    });
  }
})();"""
