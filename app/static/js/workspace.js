/* The investigation workspace (spec R9-R11): a signal canvas (key entities, episodes, the entities that link or
   drive them), the live report and a video-editor timeline, all fed by the investigation's one store
   (GET /api/inv/<id>/workspace) and kept on one selection. Every value from the logs goes into the page with
   textContent, as an attribute value, or as nodes of the report's own HTML parsed with DOMParser. */
(() => {
  'use strict';
  const D = JSON.parse(document.getElementById('ws-data').textContent);
  const $ = s => document.querySelector(s);
  const NS = 'http://www.w3.org/2000/svg';
  const base = `/api/inv/${encodeURIComponent(D.slug)}`;
  const TYPC = {ip: '#2f5bd3', host: '#0f8a5f', account: '#c2410c', user: '#c2410c', email: '#b45309', domain: '#7b2fd3',
                url: '#a21caf', process: '#0e7490', file: '#64748b', key: '#1d2430'};
  const STATE = {scen: ['#fde8e8', '#b4232a', 'In the most likely scenario'], other: ['#fff0e6', '#d9480f', 'In another linked group'],
                 unl: ['#fff6e0', '#a35c00', 'Not linked to the scenario'], base: ['#f2f4f7', '#98a2b3', 'Baseline']};
  const NW = 156, NH = 40, ROWH = 170;

  // ------------------------------------------------------------------ helpers
  function h(tag, attrs = {}, ...kids) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === 'text') e.textContent = v; else if (k.startsWith('on')) e.addEventListener(k.slice(2), v); else e.setAttribute(k, v);
    }
    kids.forEach(k => k != null && e.append(k));
    return e;
  }
  function s(tag, attrs = {}, text) {
    const e = document.createElementNS(NS, tag);
    for (const k in attrs) e.setAttribute(k, attrs[k]);
    if (text != null) e.textContent = text;
    return e;
  }
  const short = (v, n = 26) => { v = String(v ?? ''); return v.length > n ? v.slice(0, n - 1) + '…' : v; };
  const ft = t => t == null ? '' : new Date(t * 1000).toISOString().replace('T', ' ').slice(0, 16) + 'Z';
  async function api(url, body, method) {
    const opt = body === undefined ? {method: method || 'GET'} :
      {method: method || 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)};
    const r = await fetch(url, opt);
    const data = (r.headers.get('content-type') || '').includes('json') ? await r.json() : null;
    if (!r.ok) { const e = new Error((data && data.message) || `HTTP ${r.status}`); e.status = r.status; e.data = data; throw e; }
    return data;
  }
  async function apiC(url, body, method) {       // destructive: the server asks (409), the shared in-page dialog confirms
    try { return await api(url, body, method); }
    catch (e) {
      if (e.status !== 409 || !e.data || !e.data.confirm) throw e;
      const c = e.data.confirm, r = await window.Voyager.vConfirm(c);
      if (!r) return null;
      return api(url, {...body, confirm: c.type ? r : c.token}, method);
    }
  }
  function status(msg) { $('#ws-status').textContent = msg; }

  // ------------------------------------------------------------------ state
  let snap = null, written = null, running = 0, sel = null, hlEnt = null, ph = null, playing = false, pollUntil = 0, pollT = null;
  const EP = new Map();          // id -> episode
  const pos = new Map();         // node id ("ep:E4", "en:ip|v") -> {x, y}
  const pinned = new Map();      // stable key -> {x, y} moved by hand (kept across new analyses)
  const vb = {x: -320, y: 0, w: 1600, h: 900};
  const tl = {a: 0, b: 1};       // the timeline's visible range
  const showBase = () => $('#ws-show-base').checked;
  const cls = e => e.state === 'base' ? 'base' : e.state === 'unlinked' || e.group == null ? 'unl' : e.group === 0 ? 'scen' : 'other';
  const hidden = e => !showBase() && (e.state === 'base' || e.marked);
  const entId = x => 'en:' + x.typ + '|' + String(x.value).toLowerCase();
  function inWindow(e) {
    if (ph == null) return true;
    if ($('#tl-mode').value === 'cum') return e.t != null && e.t <= ph;
    const w = +$('#tl-width').value;
    return e.t != null && e.t <= ph && (e.t1 ?? e.t) >= ph - w;
  }

  // ------------------------------------------------------------------ the store
  async function load(force) {
    let got;
    try { got = await api(`${base}/workspace`); }
    catch (e) {
      if (e.status === 404) {
        snap = null; written = null; EP.clear(); pos.clear(); sel = null;
        svg.replaceChildren(); tlSvg.replaceChildren(); R.replaceChildren();
        empty('No analysis of this investigation (yet): add a key entity above, or map them from the investigation page.');
        running = (e.data && e.data.jobs_running) || 0;
        status(running ? `${running} job${running > 1 ? 's' : ''} running: the workspace appears when it is analysed` : '');
      }
      else status('Could not read the workspace: ' + e.message);
      return schedule();
    }
    const changed = force || got.written !== written;
    snap = got; written = got.written;
    EP.clear(); snap.episodes.forEach(e => EP.set(e.id, e));
    if (sel && !EP.has(sel)) sel = null;
    if (changed) {
      if (!tl.set) { const [p0, p1] = snap.period; tl.a = p0 ?? 0; tl.b = p1 ?? tl.a + 3600; tl.set = true; }
      layout(); drawCanvas(); drawTimeline(); await loadReport();
    } else { applyMarks(); drawCanvas(); drawTimeline(); }
    drawerCount();
    running = snap.jobs_running || 0;
    status(running ? `${running} job${running > 1 ? 's' : ''} running: the workspace grows as they finish` :
                     `Analysis of ${ft(snap.written)} · ${snap.episodes.length} episodes`);
    schedule();
  }
  function schedule() {
    clearTimeout(pollT);
    if (running || Date.now() < pollUntil) pollT = setTimeout(() => load(), 3000);   // live while jobs run
  }
  function empty(msg) { const m = $('#ws-empty'); m.textContent = msg; m.hidden = false; }

  // ------------------------------------------------------------------ canvas layout
  function rowsOf() {
    const groups = [...new Set(snap.episodes.filter(e => e.group != null && e.state === 'chain').map(e => e.group))].sort((a, b) => a - b);
    const rows = groups.map(g => ({k: 'g' + g, label: g === 0 ? 'Most likely scenario' : `Linked group ${g + 1}`}));
    rows.push({k: 'unl', label: 'Not linked to the scenario'});
    if (showBase()) rows.push({k: 'base', label: 'Baseline and marked as expected'});
    return rows;
  }
  function rowKey(e) {
    if (e.state === 'base' || e.marked) return 'base';
    if (e.state === 'chain' && e.group != null) return 'g' + e.group;
    return 'unl';
  }
  function layout() {
    pos.clear();
    const vis = snap.episodes.filter(e => !hidden(e)).sort((a, b) => (a.t ?? 0) - (b.t ?? 0));
    const rows = rowsOf(), ry = new Map(rows.map((r, i) => [r.k, 40 + i * ROWH]));
    // episodes: in their row, columns in time order across all rows (left to right is earlier to later; the
    // timeline below gives the real spacing), so a link always reads forward
    let col = 0, lastT = null, used = new Set();
    for (const e of vis) {
      if (lastT !== null && (e.t !== lastT || used.has(rowKey(e)))) { col++; used = new Set(); }
      lastT = e.t; used.add(rowKey(e));
      pos.set('ep:' + e.id, pinned.get('ep:' + e.key) || {x: col * (NW + 34), y: ry.get(rowKey(e)) ?? 40});
    }
    // entities that link or drive visible episodes: under their first episode's row, at the mean of their episodes
    const band = new Map();
    for (const en of snap.entities) {
      if (en.key) continue;
      const eps = en.episodes.filter(n => pos.has('ep:' + n));
      if (!eps.length) continue;
      const xs = eps.map(n => pos.get('ep:' + n).x + NW / 2);
      const y0 = Math.min(...eps.map(n => pos.get('ep:' + n).y)) + 92;
      const list = band.get(y0) || []; band.set(y0, list);
      list.push({en, x: xs.reduce((a, b) => a + b, 0) / xs.length});
    }
    for (const [y, list] of band) {
      list.sort((a, b) => a.x - b.x);
      let last = -Infinity, lane = 0;
      for (const it of list) {
        let x = it.x;
        if (x < last + 120) { lane = (lane + 1) % 3; if (lane === 0) x = last + 120; } else lane = 0;
        last = Math.max(last, x);
        pos.set(entId(it.en), pinned.get(entId(it.en)) || {x, y: y + lane * 22});
      }
    }
    // key entities: a column at the left
    snap.entities.filter(en => en.key).forEach((en, i) => pos.set(entId(en), pinned.get(entId(en)) || {x: -230, y: 50 + i * 70}));
    drawCanvas.rows = rows.map(r => ({...r, y: ry.get(r.k)}));
  }

  // ------------------------------------------------------------------ canvas drawing
  const svg = $('#ws-svg');
  function setVB() { svg.setAttribute('viewBox', `${vb.x} ${vb.y} ${vb.w} ${vb.h}`); }
  function drawCanvas() {
    if (!snap) return;
    $('#ws-empty').hidden = true;
    const gE = s('g'), gN = s('g'), gR = s('g');
    for (const r of drawCanvas.rows || []) {
      gR.append(s('text', {x: -300, y: r.y - 12, class: 'row-lbl'}, r.label));
      gR.append(s('line', {x1: -300, x2: 99999, y1: r.y - 6, y2: r.y - 6, stroke: '#eef0f3'}));
    }
    const P = id => pos.get(id);
    // links between episodes, labelled with the entity they share
    for (const l of snap.links) {
      const a = P('ep:' + l.from), b = P('ep:' + l.to);
      if (!a || !b) continue;
      const out = !(inWindow(EP.get(l.from)) && inWindow(EP.get(l.to)));
      const x1 = a.x + NW, y1 = a.y + NH / 2, x2 = b.x, y2 = b.y + NH / 2, mx = (x1 + x2) / 2;
      gE.append(s('path', {d: `M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`, class: `edge ${l.kind}${out ? ' out' : ''}`,
                           'marker-end': l.kind === 'corr' ? '' : 'url(#ws-arrow)'}));
      const t = s('text', {x: mx, y: (y1 + y2) / 2 - 5, 'text-anchor': 'middle', class: 'edge-lbl' + (out ? ' out' : '')},
                  (l.kind === 'corr' ? 'same ' : 'via ') + short(l.via.value, 30));
      gE.append(t);
    }
    // entity edges and nodes
    for (const en of snap.entities) {
      const p = P(entId(en));
      if (!p) continue;
      const eps = en.episodes.filter(n => P('ep:' + n));
      const out = eps.length > 0 && eps.every(n => !inWindow(EP.get(n)));
      for (const n of eps) {
        const q = P('ep:' + n);
        const drv = en.drivers.includes(n);
        gE.append(s('line', {x1: p.x, y1: p.y, x2: q.x + NW / 2, y2: en.key ? q.y + NH / 2 : q.y + NH,
                             class: `edge ${drv ? 'drv' : 'has'}${out || !inWindow(EP.get(n)) ? ' out' : ''}`}));
      }
      const g = s('g', {class: `ent${en.key ? ' key' : ''}${out ? ' out' : ''}${hlEnt === entId(en) ? ' hl' : ''}`,
                        transform: `translate(${p.x},${p.y})`, 'data-id': entId(en)});
      const c = TYPC[en.typ] || '#475569';
      g.append(s('circle', {r: en.key ? 11 : 7, fill: en.key ? '#fff' : c, stroke: c, 'stroke-width': 1.5}));
      g.append(s('text', {x: en.key ? 16 : 11, y: 4}, (en.key ? 'Key: ' : '') + short(en.value, en.key ? 28 : 22)));
      g.append(s('title', {}, `${en.typ}: ${en.value}` + (en.drivers.length ? ` · drives ${en.drivers.join(', ')}` : '') +
                              (eps.length ? ` · in ${eps.join(', ')}` : '')));
      g.addEventListener('pointerdown', ev => dragNode(ev, entId(en), entId(en)));
      g.addEventListener('click', ev => { ev.stopPropagation(); if (!moved) pickEntity(en); });
      g.addEventListener('contextmenu', ev => entMenu(ev, en));
      gN.append(g);
    }
    // episodes
    for (const e of snap.episodes) {
      const p = P('ep:' + e.id);
      if (!p) continue;
      const [fill, stroke] = STATE[cls(e)];
      const g = s('g', {class: `ep${sel === e.id ? ' sel' : ''}${e.marked ? ' marked' : ''}${inWindow(e) ? '' : ' out'}`,
                        transform: `translate(${p.x},${p.y})`, 'data-ep': e.id});
      g.append(s('rect', {width: NW, height: NH, rx: 6, fill, stroke}));
      g.append(s('text', {x: 8, y: 16, class: 'id'}, `${e.id} · ${short(e.source, 18)}`));
      g.append(s('text', {x: 8, y: 31}, short(e.what, 25)));
      if (e.creds.length) g.append(s('text', {x: NW - 6, y: 16, 'text-anchor': 'end', class: 'id', fill: '#b4232a'}, e.creds.join(' ')));
      g.append(s('title', {}, `${e.id} ${ft(e.t)} · ${e.source}\n${e.what}` + (e.detections.length ? '\n' + e.detections.join('; ') : '') +
                              (e.marked ? '\nMarked as baseline/expected' : '')));
      g.addEventListener('pointerdown', ev => dragNode(ev, 'ep:' + e.id, 'ep:' + e.key));
      g.addEventListener('click', ev => { ev.stopPropagation(); if (!moved) select(e.id, 'canvas'); });
      g.addEventListener('contextmenu', ev => epMenu(ev, e));
      gN.append(g);
    }
    const defs = s('defs');
    const m = s('marker', {id: 'ws-arrow', viewBox: '0 0 10 10', refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: 'auto'});
    m.append(s('path', {d: 'M0,0 L10,5 L0,10 z', fill: '#7a8394'}));
    defs.append(m);
    svg.replaceChildren(defs, gR, gE, gN);
    setVB();
    legend();
  }
  function legend() {
    const L = $('#ws-legend');
    L.replaceChildren(...Object.entries(STATE).filter(([k]) => k !== 'base' || showBase()).map(([, [f, c, w]]) => {
      const i = h('i'); i.style.background = f; i.style.border = `1.5px solid ${c}`;
      return h('span', {}, i, w);
    }), h('span', {text: 'arrows: follows via a shared entity · yellow: drives the change'}));
  }
  function fit() {
    const ps = [...pos.values()];
    if (!ps.length) return;
    const x0 = Math.min(...ps.map(p => p.x)) - 80, x1 = Math.max(...ps.map(p => p.x)) + NW + 60;
    const y0 = Math.min(...ps.map(p => p.y)) - 50, y1 = Math.max(...ps.map(p => p.y)) + NH + 70;
    const r = svg.getBoundingClientRect(), aspect = (r.height || 1) / (r.width || 1);
    // everything when it fits readably; otherwise readable from the left (the start of the scenario), pan for more
    vb.w = Math.min(Math.max(x1 - x0, (y1 - y0) / aspect), (r.width || 800) / 0.75); vb.h = vb.w * aspect; vb.x = x0; vb.y = y0;
    setVB();
  }
  // pan, zoom, drag
  let moved = false;
  function toWorld(ev) { const r = svg.getBoundingClientRect(); return {x: vb.x + (ev.clientX - r.left) / r.width * vb.w, y: vb.y + (ev.clientY - r.top) / r.height * vb.h}; }
  function dragNode(ev, id, pin) {
    if (ev.button !== 0) return;
    ev.stopPropagation(); moved = false;
    const start = toWorld(ev), p0 = {...pos.get(id)};
    const mv = e2 => { const w = toWorld(e2); const p = {x: p0.x + w.x - start.x, y: p0.y + w.y - start.y};
                       if (Math.abs(w.x - start.x) + Math.abs(w.y - start.y) > 3) moved = true;
                       if (moved) { pos.set(id, p); pinned.set(pin, p); drawCanvas(); } };
    const up = () => { removeEventListener('pointermove', mv); removeEventListener('pointerup', up); setTimeout(() => { moved = false; }, 0); };
    addEventListener('pointermove', mv); addEventListener('pointerup', up);
  }
  svg.addEventListener('pointerdown', ev => {
    if (ev.button !== 0) return;
    const r = svg.getBoundingClientRect(), sx = ev.clientX, sy = ev.clientY, v0 = {...vb};
    svg.classList.add('drag');
    const mv = e2 => { vb.x = v0.x - (e2.clientX - sx) / r.width * vb.w; vb.y = v0.y - (e2.clientY - sy) / r.height * vb.h; setVB(); };
    const up = () => { svg.classList.remove('drag'); removeEventListener('pointermove', mv); removeEventListener('pointerup', up); };
    addEventListener('pointermove', mv); addEventListener('pointerup', up);
  });
  svg.addEventListener('wheel', ev => {
    ev.preventDefault();
    const w = toWorld(ev), f = ev.deltaY > 0 ? 1.15 : 1 / 1.15;
    vb.x = w.x - (w.x - vb.x) * f; vb.y = w.y - (w.y - vb.y) * f; vb.w *= f; vb.h *= f; setVB();
  }, {passive: false});
  svg.addEventListener('click', () => { hlEnt = null; drawCanvas(); });

  function pickEntity(en) {
    hlEnt = entId(en);
    const eps = en.episodes.filter(n => EP.has(n));
    status(`${en.typ} ${en.value}: in ${eps.join(', ') || 'no episode shown'}` + (en.drivers.length ? ` · drives ${en.drivers.join(', ')}` : ''));
    drawCanvas();
    if (eps.length) select(eps[0], 'entity');
  }

  // ------------------------------------------------------------------ one selection across the three panes
  function select(id, from) {
    sel = id;
    $('#tl-peak').disabled = !id;
    svg.querySelectorAll('.ep').forEach(g => g.classList.toggle('sel', g.dataset.ep === id));
    tlSvg.querySelectorAll('.tl-ep').forEach(r => r.classList.toggle('sel', r.dataset.ep === id));
    if (!R) return;
    R.querySelectorAll('[data-ep]').forEach(el => el.classList.toggle('ws-sel', el.dataset.ep === id));
    if (from !== 'report') {
      const card = R.getElementById(id);
      if (card) {
        let p = card.parentElement;                        // open the folds the card is in
        while (p) { if (p.tagName === 'DETAILS') p.open = true; p = p.parentElement; }
        paneTo(card, 'start');
      }
    }
    if (from !== 'canvas' && id && pos.has('ep:' + id)) {   // bring it into the canvas view when it is off screen
      const p = pos.get('ep:' + id);
      if (p.x < vb.x || p.x + NW > vb.x + vb.w || p.y < vb.y || p.y + NH > vb.y + vb.h) {
        vb.x = p.x + NW / 2 - vb.w / 2; vb.y = p.y + NH / 2 - vb.h / 2; setVB();
      }
    }
  }

  // ------------------------------------------------------------------ the live report (the report's own body)
  const host = $('#ws-report');
  const R = host.attachShadow({mode: 'open'});
  const PANE_CSS = `
.ws-doc{font:14px/1.5 system-ui,"Segoe UI",Arial,sans-serif;color:#1d2430;padding:4px 18px 40px}
.tl-box{display:none}
.ws-sel{outline:3px solid #2f5bd3;outline-offset:2px;background:#f3f6ff}
.ws-out{opacity:.3}
[data-ep].ws-marked{opacity:.45}
div.card.ws-marked::before{content:"Marked as baseline/expected in this investigation";display:block;font-size:12px;color:#667085;font-style:italic}
[data-ep]{cursor:pointer}`;
  async function loadReport() {
    let got;
    try { got = await api(`${base}/workspace/report`); }
    catch (e) { R.replaceChildren(h('p', {text: 'No report yet: ' + e.message})); return; }
    const doc = new DOMParser().parseFromString('<!DOCTYPE html><html><body>' + got.html + '</body></html>', 'text/html');
    doc.querySelectorAll('script,iframe,object,embed').forEach(n => n.remove());
    doc.querySelectorAll('*').forEach(n => [...n.attributes].forEach(a => { if (/^on/i.test(a.name)) n.removeAttribute(a.name); }));
    const box = h('div', {class: 'ws-doc'});
    [...doc.body.childNodes].forEach(n => box.append(document.importNode(n, true)));
    const st = document.createElement('style'); st.textContent = got.css + PANE_CSS;
    const top = host.scrollTop;
    R.replaceChildren(st, box);
    host.scrollTop = top;
    wireReport(box);
    applyMarks();
    if (sel) select(sel, 'report');
  }
  function paneTo(el, where) {      // scroll the report pane only, never the page around it
    const top = el.getBoundingClientRect().top - host.getBoundingClientRect().top + host.scrollTop;
    host.scrollTo({top: Math.max(0, where === 'center' ? top - host.clientHeight / 3 : top - 8), behavior: 'smooth'});
  }
  function wireReport(box) {
    const pills = box.querySelectorAll('button[data-filter]');
    pills.forEach(b => b.addEventListener('click', ev => {
      ev.stopPropagation();
      const f = b.dataset.filter;
      pills.forEach(x => x.classList.toggle('on', x === b));
      box.querySelectorAll('tr[data-ep],div.card[data-ep]').forEach(el => { el.style.display = (f === 'all' || el.classList.contains(f)) ? '' : 'none'; });
    }));
    box.addEventListener('click', ev => {
      const a = ev.target.closest('a[href^="#"]');
      if (a) {
        ev.preventDefault();
        const id = decodeURIComponent(a.getAttribute('href').slice(1));
        if (EP.has(id)) { select(id, 'link'); return; }
        const t = R.getElementById(id);
        if (t) { let p = t.parentElement; while (p) { if (p.tagName === 'DETAILS') p.open = true; p = p.parentElement; }
                 paneTo(t, 'center'); }
        return;
      }
      if (ev.target.closest('summary,button,select')) return;
      const el = ev.target.closest('[data-ep]');
      if (el) select(el.dataset.ep, 'report');
    });
    box.addEventListener('contextmenu', ev => {
      const el = ev.target.closest('[data-ep]');
      if (el && EP.has(el.dataset.ep)) epMenu(ev, EP.get(el.dataset.ep));
    });
  }
  function applyMarks() {
    if (!snap) return;
    R.querySelectorAll('[data-ep]').forEach(el => {
      const e = EP.get(el.dataset.ep);
      el.classList.toggle('ws-marked', !!(e && e.marked));
      el.classList.toggle('ws-out', !!(e && !inWindow(e)));
    });
  }

  // ------------------------------------------------------------------ the timeline
  const tlSvg = $('#tl-svg'), wrap = $('#tl-wrap');
  const LBL = 170, LANE = 26, RUL = 22;
  let lanes = [];
  function tx(t) { const W = wrap.clientWidth || 800; return LBL + (t - tl.a) / Math.max(1, tl.b - tl.a) * (W - LBL - 12); }
  function tt(x) { const W = wrap.clientWidth || 800; return tl.a + (x - LBL) / Math.max(1, W - LBL - 12) * (tl.b - tl.a); }
  function drawTimeline() {
    if (!snap) return;
    const W = wrap.clientWidth || 800;
    const first = {};
    snap.episodes.forEach(e => { if (!hidden(e) && e.t != null) first[e.source] = Math.min(first[e.source] ?? Infinity, e.t); });
    const quiet = Object.keys(snap.series).filter(src => !(src in first)).sort();
    lanes = Object.keys(first).sort((a, b) => first[a] - first[b] || a.localeCompare(b)).concat(quiet);
    const H = RUL + lanes.length * LANE + 8;
    tlSvg.setAttribute('height', H); tlSvg.setAttribute('viewBox', `0 0 ${W} ${H}`);
    const out = [];
    // ruler: the scrub strip with its ticks
    out.push(s('rect', {x: LBL, y: 0, width: W - LBL, height: RUL, class: 'tl-ruler', id: 'tl-ruler'}));
    for (let i = 0; i <= 6; i++) {
      const t = tl.a + (tl.b - tl.a) * i / 6, x = tx(t);
      out.push(s('line', {x1: x, x2: x, y1: RUL - 5, y2: H, stroke: '#eef0f3'}));
      out.push(s('text', {x: Math.min(x + 3, W - 95), y: 14, class: 'tl-tick'}, ft(t)));
    }
    lanes.forEach((src, i) => {
      const y = RUL + i * LANE;
      if (i % 2) out.push(s('rect', {x: 0, y, width: W, height: LANE, class: 'lane-bg'}));
      out.push(s('text', {x: 6, y: y + 16, class: 'lane-lbl'}, short(src, 26)));
      const ser = snap.series[src] || [], top = Math.max(0, ...ser.map(r => r[1]));
      const bw = Math.max(1, tx(tl.a + 3600) - tx(tl.a));
      for (const [hr, n] of ser) {
        if (hr + 3600 < tl.a || hr > tl.b || !top) continue;
        const hh = (LANE - 6) * Math.log1p(n) / Math.log1p(top);
        const r = s('rect', {x: tx(hr), y: y + LANE - 2 - hh, width: bw, height: hh, fill: '#c4ccd6'});
        r.append(s('title', {}, `${n} events · ${ft(hr)}`));
        out.push(r);
      }
    });
    // the window of the playhead
    if (ph != null) {
      const a = $('#tl-mode').value === 'cum' ? tl.a : ph - +$('#tl-width').value;
      out.push(s('rect', {x: Math.max(LBL, tx(a)), y: RUL, width: Math.max(0, tx(ph) - Math.max(LBL, tx(a))), height: H - RUL, class: 'tl-win'}));
    }
    // episodes on their source's lane
    for (const e of snap.episodes) {
      if (hidden(e) || e.t == null) continue;
      const i = lanes.indexOf(e.source); if (i < 0) continue;
      const t1 = e.t1 ?? e.t;
      if (t1 < tl.a || e.t > tl.b) continue;
      const y = RUL + i * LANE, x0 = Math.max(LBL, tx(e.t)), w = Math.max(6, tx(t1) - x0);
      const [fill, stroke] = STATE[cls(e)];
      const r = s('rect', {x: x0, y: y + 5, width: w, height: LANE - 10, rx: 3, fill, stroke,
                           class: `tl-ep${sel === e.id ? ' sel' : ''}${inWindow(e) ? '' : ' out'}`, 'data-ep': e.id});
      r.append(s('title', {}, `${e.id} ${ft(e.t)} – ${ft(t1)} · ${e.what}`));
      r.addEventListener('click', ev => { ev.stopPropagation(); select(e.id, 'timeline'); });
      r.addEventListener('contextmenu', ev => epMenu(ev, e));
      out.push(r);
      out.push(s('text', {x: x0 + w + 3, y: y + 17, class: 'tl-tick', 'pointer-events': 'none'}, e.id));
    }
    if (ph != null) out.push(s('line', {x1: tx(ph), x2: tx(ph), y1: 0, y2: H, class: 'tl-ph'}));
    out.push(s('line', {x1: LBL, x2: LBL, y1: 0, y2: H, stroke: '#d0d5dd'}));
    tlSvg.replaceChildren(...out);
    $('#tl-at').textContent = ph == null ? `${ft(tl.a)} – ${ft(tl.b)}` : `playhead ${ft(ph)}`;
  }
  function setPh(t) {
    ph = t == null ? null : Math.max(snap.period[0] ?? t, Math.min(snap.period[1] ?? t, t));
    drawTimeline(); drawCanvas(); applyMarks();
  }
  function zoomTo(a, b) {
    const [p0, p1] = snap.period;
    tl.a = Math.max(p0 ?? a, a); tl.b = Math.min(p1 ?? b, b);
    if (tl.b - tl.a < 300) { const m = (tl.a + tl.b) / 2; tl.a = m - 150; tl.b = m + 150; }
    drawTimeline();
  }
  // scrub on the ruler, pan by dragging the lanes, zoom with the wheel, double-click for the whole period
  tlSvg.addEventListener('pointerdown', ev => {
    if (ev.button !== 0 || !snap) return;
    const r = tlSvg.getBoundingClientRect(), y = ev.clientY - r.top, x0 = ev.clientX - r.left;
    if (y <= RUL && x0 >= LBL) {
      stop();
      const mv = e2 => setPh(tt(e2.clientX - r.left));
      mv(ev);
      const up = () => { removeEventListener('pointermove', mv); removeEventListener('pointerup', up); };
      addEventListener('pointermove', mv); addEventListener('pointerup', up);
      return;
    }
    const a0 = tl.a, b0 = tl.b, W = (wrap.clientWidth || 800) - LBL - 12;
    const mv = e2 => { const d = (e2.clientX - ev.clientX) / W * (b0 - a0); tl.a = a0 - d; tl.b = b0 - d; drawTimeline(); };
    const up = () => { removeEventListener('pointermove', mv); removeEventListener('pointerup', up); };
    addEventListener('pointermove', mv); addEventListener('pointerup', up);
  });
  tlSvg.addEventListener('wheel', ev => {
    if (!snap) return;
    ev.preventDefault();
    const r = tlSvg.getBoundingClientRect(), t = tt(ev.clientX - r.left), f = ev.deltaY > 0 ? 1.25 : 1 / 1.25;
    zoomTo(t - (t - tl.a) * f, t + (tl.b - t) * f);
  }, {passive: false});
  tlSvg.addEventListener('dblclick', () => snap && zoomTo(...snap.period));
  // play, pause, step
  let raf = null, lastT = 0;
  function stop() { playing = false; cancelAnimationFrame(raf); $('#tl-play').textContent = 'Play'; $('#tl-play').classList.remove('on'); }
  function frame(now) {
    if (!playing) return;
    const dt = (now - lastT) / 1000; lastT = now;
    const t = (ph ?? tl.a) + (tl.b - tl.a) / +$('#tl-speed').value * dt;
    if (t >= tl.b) { setPh(tl.b); stop(); return; }
    setPh(t);
    raf = requestAnimationFrame(frame);
  }
  $('#tl-play').addEventListener('click', () => {
    if (!snap) return;
    if (playing) return stop();
    if (ph == null || ph >= tl.b) ph = tl.a;
    playing = true; lastT = performance.now();
    $('#tl-play').textContent = 'Pause'; $('#tl-play').classList.add('on');
    raf = requestAnimationFrame(frame);
  });
  $('#tl-step').addEventListener('click', () => {
    if (!snap) return;
    stop();
    const at = ph ?? -Infinity;
    const next = snap.episodes.filter(e => !hidden(e) && e.t != null && e.t > at).sort((a, b) => a.t - b.t)[0];
    if (!next) return;
    if (next.t > tl.b || next.t < tl.a) { const w = tl.b - tl.a; tl.a = next.t - w / 4; tl.b = tl.a + w; }
    setPh(next.t); select(next.id, 'timeline');
  });
  $('#tl-mode').addEventListener('change', () => { $('#tl-width').disabled = $('#tl-mode').value === 'cum'; if (snap) setPh(ph); });
  $('#tl-width').addEventListener('change', () => snap && setPh(ph));
  $('#tl-live').addEventListener('click', () => { stop(); if (snap) setPh(null); });
  $('#tl-all').addEventListener('click', () => snap && zoomTo(...snap.period));
  $('#tl-peak').addEventListener('click', () => {
    const e = sel && EP.get(sel);
    if (!e || e.t == null) return;
    const t1 = e.t1 ?? e.t, pad = Math.max(900, (t1 - e.t) / 2);
    zoomTo(e.t - pad, t1 + pad);
  });

  // ------------------------------------------------------------------ actions: baseline marks, key entities
  const menu = $('#ws-menu');
  function openMenu(ev, items) {
    ev.preventDefault(); ev.stopPropagation();
    menu.replaceChildren(...items.map(([label, fn]) => fn ? h('div', {text: label, onclick: () => { closeMenu(); fn(); }}) : h('div', {class: 't', text: label})));
    menu.hidden = false;
    menu.style.left = Math.min(ev.clientX, innerWidth - 240) + 'px'; menu.style.top = Math.min(ev.clientY, innerHeight - 160) + 'px';
  }
  function closeMenu() { menu.hidden = true; }
  addEventListener('click', ev => { if (!menu.contains(ev.target)) closeMenu(); });
  addEventListener('keydown', ev => { if (ev.key === 'Escape') { closeMenu(); $('#ws-drawer').hidden = true; } });
  function epMenu(ev, e) {
    openMenu(ev, [
      [`${e.id} · ${e.source}`],
      ['Select', () => select(e.id, 'menu')],
      e.marked ? ['Unmark: not baseline', () => mark(e, false)] : ['Mark as baseline/expected', () => mark(e, true)],
      ['Zoom the timeline to it', () => { select(e.id, 'menu'); $('#tl-peak').click(); }],
    ]);
  }
  function entMenu(ev, en) {
    if (en.key) return openMenu(ev, [[`Key entity ${short(en.value, 30)}`], ['Drop this key entity…', () => dropKey(en.value)]]);
    const eps = (en.episodes || []).map(n => EP.get(n)).filter(Boolean);
    const on = eps.some(e => !e.marked);              // silence a noisy entity: all its episodes, reversibly
    const items = [[`${en.typ} ${short(en.value, 30)}`], ['Add as a key entity', () => addKey(en.value)]];
    if (eps.length) items.push([on ? `Mark its episodes as baseline/expected (${eps.length})` : `Unmark its episodes (${eps.length})`,
                                () => mark(eps, on)]);
    openMenu(ev, items);
  }
  async function mark(es, on) {
    es = [].concat(es).filter(e => !!e.marked !== on);
    try { for (const e of es) await api(`${base}/workspace/baseline`, {key: e.key, on}); await load(true); }
    catch (err) { status('Could not mark ' + es.map(e => e.id).join(', ') + ': ' + err.message); }
  }
  async function addKey(v) {
    v = String(v || '').trim();
    if (!v) return;
    try {
      await api(`${base}/entities`, {values: [v]});
      status(`Mapping ${v}: the workspace grows as the job finds its logs`);
      pollUntil = Date.now() + 10000; schedule();
    } catch (err) { status('Could not add ' + v + ': ' + err.message); }
  }
  async function dropKey(v) {
    try {
      const r = await apiC(`${base}/entities`, {values: [v]}, 'DELETE');
      if (!r) return;
      status(`Dropping ${v}: the workspace is analysed again`);
      pollUntil = Date.now() + 10000; schedule();
    } catch (err) { status('Could not drop ' + v + ': ' + err.message); }
  }
  $('#ws-add').addEventListener('click', () => { addKey($('#ws-add-value').value); $('#ws-add-value').value = ''; });
  $('#ws-add-value').addEventListener('keydown', ev => { if (ev.key === 'Enter') $('#ws-add').click(); });
  function drawerCount() {
    const n = snap ? snap.episodes.filter(e => e.marked).length : 0;
    $('#ws-marked').textContent = `Marked as baseline (${n})`;
    if (!$('#ws-drawer').hidden) drawer();
  }
  function drawer() {
    const d = $('#ws-drawer'), list = snap ? snap.episodes.filter(e => e.marked) : [];
    d.replaceChildren(h('h3', {text: 'Marked as baseline/expected in this investigation'}),
      ...(list.length ? list.map(e => h('div', {class: 'row'}, h('span', {text: `${e.id} ${ft(e.t)} · ${e.source}: ${e.what}`}),
                                         h('button', {text: 'Unmark', onclick: () => mark(e, false)})))
                      : [h('p', {text: 'Nothing is marked. Right-click an episode in any pane to mark it as baseline/expected.'})]),
      h('div', {class: 'row'}, h('span'), h('button', {text: 'Close', onclick: () => { d.hidden = true; }})));
  }
  $('#ws-marked').addEventListener('click', () => { const d = $('#ws-drawer'); d.hidden = !d.hidden; if (!d.hidden) drawer(); });
  $('#ws-show-base').addEventListener('change', () => { if (snap) { layout(); drawCanvas(); drawTimeline(); fit(); } });
  $('#ws-fit').addEventListener('click', fit);

  // ------------------------------------------------------------------ the splitters
  const grid = $('#ws-grid'), ws = $('#ws');
  try { const k = JSON.parse(localStorage.getItem('ws-split') || '{}');
        if (k.left) ws.style.setProperty('--left', k.left); if (k.tlh) ws.style.setProperty('--tlh', k.tlh); } catch (e) { /* defaults */ }
  function splitter(el, onMove) {
    el.addEventListener('pointerdown', ev => {
      ev.preventDefault(); el.classList.add('drag');
      const mv = e2 => onMove(e2, grid.getBoundingClientRect());
      const up = () => { el.classList.remove('drag'); removeEventListener('pointermove', mv); removeEventListener('pointerup', up);
                         localStorage.setItem('ws-split', JSON.stringify({left: ws.style.getPropertyValue('--left'), tlh: ws.style.getPropertyValue('--tlh')}));
                         drawTimeline(); };
      addEventListener('pointermove', mv); addEventListener('pointerup', up);
    });
  }
  splitter($('#ws-vsplit'), (ev, r) => ws.style.setProperty('--left', Math.round(Math.max(.2, Math.min(.8, (ev.clientX - r.left) / r.width)) * 1000) / 10 + '%'));
  splitter($('#ws-hsplit'), (ev, r) => ws.style.setProperty('--tlh', Math.round(Math.max(90, Math.min(r.height * .75, r.bottom - ev.clientY))) + 'px'));
  new ResizeObserver(() => drawTimeline()).observe(wrap);

  $('#ws-inv').textContent = D.name;
  $('#ws-export').href = `${base}/workspace/export`;            // R12: one self-contained HTML, opens offline
  $('#ws-export-book').href = `${base}/workspace/export?what=workbook`;
  load(true).then(() => fit());
})();
