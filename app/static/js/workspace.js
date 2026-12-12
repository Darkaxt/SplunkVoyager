/* SplunkVoyager Investigation Workspace (v2):
   - Left 50%: True Maltego-style interactive entity canvas (drag/drop entity palette, live Splunk expansion,
     entity-centric radial force graph + chronological attack flow mode, smooth node dragging, transforms)
   - Right 50%: Native focused Attack Report (Forest -> Trees, noise/baseline genuinely discarded by default,
     contextualized event kinds, verifiable Credentials tab, Logons, Signal-only Indicators & Actions)
   - Bottom: Full-width NLE video-editor timeline synced live across all three panes.
   - Works identically live (API) and inside self-contained offline HTML exports (D.offline === true).
   Security (S5): pure DOM construction only (textContent / setAttribute / createElementNS); no raw HTML string sinks. */
(() => {
  'use strict';
  const D = JSON.parse(document.getElementById('ws-data').textContent);
  const OFFLINE = Boolean(D.offline);
  const $ = s => document.querySelector(s);
  const NS = 'http://www.w3.org/2000/svg';
  const base = `/api/inv/${encodeURIComponent(D.slug || '')}`;

  const PALETTE = [
    {typ: 'account', label: 'Account', color: '#f97316', placeholder: 'e.g. jdoe or CORP\\admin'},
    {typ: 'ip', label: 'IP Address', color: '#38bdf8', placeholder: 'e.g. 198.51.100.77'},
    {typ: 'host', label: 'Host', color: '#10b981', placeholder: 'e.g. app-02 or web-01'},
    {typ: 'domain', label: 'Domain', color: '#a855f7', placeholder: 'e.g. evil.example'},
    {typ: 'url', label: 'URL', color: '#ec4899', placeholder: 'e.g. https://portal.example/login'},
    {typ: 'email', label: 'Email', color: '#f59e0b', placeholder: 'e.g. jdoe@example.com'},
    {typ: 'keyword', label: 'Keyword', color: '#94a3b8', placeholder: 'Any value or indicator…'},
  ];

  const TYPC = {
    ip: '#38bdf8', host: '#10b981', account: '#f97316', user: '#f97316',
    email: '#f59e0b', domain: '#a855f7', url: '#ec4899',
    process: '#06b6d4', file: '#94a3b8', keyword: '#94a3b8', key: '#22c55e', cred: '#f43f5e',
  };

  // Crisp 24x24 vector icon paths for Maltego entity nodes (rendered inline, zero external fonts)
  const ICONS = {
    account: ['M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8z', 'M4 20c0-3.3 3.6-6 8-6s8 2.7 8 6'],
    user: ['M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8z', 'M4 20c0-3.3 3.6-6 8-6s8 2.7 8 6'],
    ip: ['M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z', 'M2 12h20', 'M12 2c3 3 3 17 0 20', 'M12 2c-3 3-3 17 0 20'],
    host: ['M3 4h18v6H3z', 'M3 14h18v6H3z', 'M7 7h.01', 'M7 17h.01'],
    domain: ['M12 2L2 7l10 5 10-5-10-5z', 'M2 12l10 5 10-5', 'M2 17l10 5 10-5'],
    url: ['M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71', 'M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71'],
    email: ['M4 4h16v16H4z', 'M20 6l-8 6-8-6'],
    cred: ['M7 14a5 5 0 1 1 4.9-4H21v3h-2v2h-3v-2h-4.1A5 5 0 0 1 7 14z', 'M7 10a1 1 0 1 0 0-2 1 1 0 0 0 0 2z'],
    process: ['M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z', 'M19.4 15a1.6 1.6 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.6 1.6 0 0 0-1.8-.3'],
    file: ['M14 2H6v20h12V8z', 'M14 2v6h6'],
    keyword: ['M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16z', 'M21 21l-4.35-4.35'],
  };

  const STATE = {
    scen: ['#7f1d1d', '#ef4444', 'Attack scenario'],
    other: ['#7c2d12', '#f97316', 'Other linked group'],
    unl: ['#78350f', '#f59e0b', 'Unlinked alert'],
    base: ['#334155', '#64748b', 'Baseline / muted'],
  };

  const NW = 176, NH = 48, ROWH = 165;

  // ------------------------------------------------------------------ DOM helpers (strictly XSS-safe)
  function h(tag, attrs = {}, ...kids) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === 'text') e.textContent = String(v);
      else if (k === 'class') e.className = String(v);
      else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
      else e.setAttribute(k, v === true ? '' : String(v));
    }
    for (const k of kids) {
      if (k != null && k !== false) e.append(typeof k === 'string' || typeof k === 'number' ? document.createTextNode(String(k)) : k);
    }
    return e;
  }
  function s(tag, attrs = {}, text) {
    const e = document.createElementNS(NS, tag);
    for (const k in attrs) if (attrs[k] !== undefined && attrs[k] !== null) e.setAttribute(k, String(attrs[k]));
    if (text != null) e.textContent = String(text);
    return e;
  }
  const short = (v, n = 26) => { v = String(v ?? ''); return v.length > n ? v.slice(0, n - 1) + '…' : v; };
  const ft = t => t == null ? '' : new Date(t * 1000).toISOString().replace('T', ' ').slice(0, 16) + 'Z';
  const ftFull = t => t == null ? 'unknown' : new Date(t * 1000).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  const plural = (n, w) => `${Number(n).toLocaleString()} ${w}${n === 1 ? '' : 's'}`;

  async function api(url, body, method) {
    const opt = body === undefined ? {method: method || 'GET'} :
      {method: method || 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)};
    const r = await fetch(url, opt);
    const data = (r.headers.get('content-type') || '').includes('json') ? await r.json() : null;
    if (!r.ok) { const e = new Error((data && data.message) || `HTTP ${r.status}`); e.status = r.status; e.data = data; throw e; }
    return data;
  }
  async function apiC(url, body, method) {
    try { return await api(url, body, method); }
    catch (e) {
      if (e.status !== 409 || !e.data || !e.data.confirm) throw e;
      const c = e.data.confirm, r = window.Voyager && window.Voyager.vConfirm ? await window.Voyager.vConfirm(c) : null;
      if (!r) return null;
      return api(url, {...body, confirm: c.type ? r : c.token}, method);
    }
  }
  function status(msg) { const el = $('#ws-status'); if (el) el.textContent = msg; }

  // ------------------------------------------------------------------ state
  let snap = null, creds = [], written = null, running = 0;
  let sel = null, focusNode = null, mode = 'maltego', reportTab = 'summary', filterQ = '';
  let ph = null, playing = false, pollUntil = 0, pollT = null, showQuietLanes = false;
  const EP = new Map();             // id -> episode
  const pos = new Map();            // nodeId -> {x, y}
  const pinned = new Map();         // stableKey -> {x, y}
  const pendingNodes = new Map();   // lowerVal -> {value, kind, x, y, at}
  const expandedEps = new Set();    // expanded deep-dive episode IDs in report
  const expandedKinds = new Set();  // episodes showing all event kinds
  const expandedEvents = new Map(); // episodeId -> how many raw events shown
  const vb = {x: -420, y: -320, w: 900, h: 650};
  const tl = {a: 0, b: 1, set: false};

  const showBase = () => $('#ws-show-base').checked;
  const cls = e => e.state === 'base' ? 'base' : e.state === 'unlinked' || e.group == null ? 'unl' : e.group === 0 ? 'scen' : 'other';
  const isNoise = e => e.state === 'base' || Boolean(e.marked);
  const hidden = e => !showBase() && isNoise(e);
  const entId = x => 'en:' + x.typ + '|' + String(x.value).toLowerCase();
  const credId = ref => 'cr:' + ref;
  const epNodeId = id => 'ep:' + id;
  function inWindow(e) {
    if (!e) return true;
    if (ph == null) return true;
    if ($('#tl-mode').value === 'cum') return e.t != null && e.t <= ph;
    const w = +$('#tl-width').value;
    return e.t != null && e.t <= ph && (e.t1 ?? e.t) >= ph - w;
  }
  function isPeakNow(e) {
    if (ph == null || !e || e.t == null) return false;
    const t1 = e.t1 ?? e.t;
    const span = Math.max(1800, t1 - e.t);
    return ph >= e.t && ph <= e.t + span;
  }

  // ------------------------------------------------------------------ store loading (live or offline)
  async function load(force) {
    if (OFFLINE) {
      const sEl = document.getElementById('ws-snap');
      const cEl = document.getElementById('ws-creds');
      const mEl = document.getElementById('ws-marks');
      if (!sEl) return;
      snap = JSON.parse(sEl.textContent);
      creds = cEl ? JSON.parse(cEl.textContent) : [];
      const marks = new Set(mEl ? JSON.parse(mEl.textContent) : []);
      snap.episodes.forEach(e => { e.marked = Boolean(e.marked || marks.has(e.id)); });
      EP.clear(); snap.episodes.forEach(e => EP.set(e.id, e));
      if (!tl.set) { const [p0, p1] = snap.period || [0, 3600]; tl.a = p0 ?? 0; tl.b = p1 ?? tl.a + 3600; tl.set = true; }
      layout(); drawCanvas(); drawTimeline(); renderReport(); drawerCount();
      status(`Offline snapshot · ${snap.episodes.filter(e => !isNoise(e)).length} signal / ${snap.episodes.length} total episodes`);
      return;
    }

    let got;
    try { got = await api(`${base}/workspace`); }
    catch (e) {
      if (e.status === 404) {
        snap = null; written = null; creds = []; EP.clear(); pos.clear(); sel = null;
        drawCanvas(); drawTimeline(); renderReport();
        running = (e.data && e.data.jobs_running) || 0;
        status(running ? `${running} job${running > 1 ? 's' : ''} running — graph will bloom as logs arrive` : 'Ready — drag an entity onto the canvas to begin');
      } else {
        status('Could not read workspace: ' + e.message);
      }
      return schedule();
    }

    const changed = force || got.written !== written;
    snap = got; written = got.written;
    EP.clear(); snap.episodes.forEach(e => EP.set(e.id, e));
    // clear pending nodes that have now materialized as real key entities
    const liveKeys = new Set((snap.keys || []).map(k => String(k).toLowerCase()));
    for (const [lk, pn] of pendingNodes) {
      if (liveKeys.has(lk)) {
        pinned.set('en:key|' + lk, {x: pn.x, y: pn.y});
        pendingNodes.delete(lk);
      }
    }
    if (sel && !EP.has(sel)) sel = null;
    if (changed) {
      if (!tl.set) { const [p0, p1] = snap.period || [0, 3600]; tl.a = p0 ?? 0; tl.b = p1 ?? tl.a + 3600; tl.set = true; }
      try {
        const rep = await api(`${base}/workspace/report`);
        creds = Array.isArray(rep.creds) ? rep.creds : [];
      } catch (_) { creds = []; }
      layout(); drawCanvas(); drawTimeline(); renderReport();
    } else {
      drawCanvas(); drawTimeline(); updateReportSync();
    }
    drawerCount();
    running = snap.jobs_running || 0;
    const sigCount = snap.episodes.filter(e => !isNoise(e)).length;
    const baseCount = snap.episodes.length - sigCount;
    status(running ? `${running} job${running > 1 ? 's' : ''} running — expanding live…` :
      `${sigCount} signal · ${baseCount} baseline · updated ${ft(snap.written)}`);
    schedule();
  }
  function schedule() {
    if (OFFLINE) return;
    clearTimeout(pollT);
    if (running || pendingNodes.size > 0 || Date.now() < pollUntil) pollT = setTimeout(() => load(), 3000);
  }

  // ------------------------------------------------------------------ Maltego Entity Palette & Drag-Drop
  function initPalette() {
    const pal = $('#ws-palette');
    if (!pal || OFFLINE) return;
    pal.replaceChildren(
      h('span', {class: 'ws-pal-head', text: 'Drag to canvas'}),
      ...PALETTE.map(p => {
        const item = h('div', {class: 'ws-pal-item', draggable: 'true', title: `Drag onto canvas or click to add ${p.label}`},
          h('span', {class: 'ws-pal-dot', style: `background:${p.color}`}),
          h('span', {text: p.label}));
        item.addEventListener('dragstart', ev => {
          ev.dataTransfer.setData('text/voyager-entity', p.typ);
          ev.dataTransfer.effectAllowed = 'copy';
        });
        item.addEventListener('click', () => {
          const r = canvasEl.getBoundingClientRect();
          openDropPopover(p, r.width * 0.35, r.height * 0.25, {x: vb.x + vb.w * 0.35, y: vb.y + vb.h * 0.35});
        });
        return item;
      })
    );
  }

  const canvasEl = $('#ws-canvas');
  const dropHint = $('#ws-drop-hint');
  const dropPop = $('#ws-drop-pop');

  function openDropPopover(palItem, screenX, screenY, worldPt) {
    if (!dropPop || OFFLINE) return;
    const r = canvasEl.getBoundingClientRect();
    const lx = Math.max(132, Math.min(r.width - 285, screenX - 40));
    const ty = Math.max(14, Math.min(r.height - 130, screenY - 20));
    dropPop.style.left = lx + 'px';
    dropPop.style.top = ty + 'px';
    const inp = h('input', {type: 'text', placeholder: palItem.placeholder, spellcheck: 'false'});
    const submit = () => {
      const val = inp.value.trim();
      if (!val) return;
      dropPop.hidden = true;
      dropEntityAt(val, palItem.typ, worldPt.x, worldPt.y);
    };
    inp.addEventListener('keydown', ev => {
      if (ev.key === 'Enter') submit();
      else if (ev.key === 'Escape') dropPop.hidden = true;
    });
    dropPop.replaceChildren(
      h('h4', {}, h('span', {class: 'ws-pal-dot', style: `background:${palItem.color}`}), `Drop ${palItem.label} & Expand`),
      inp,
      h('div', {class: 'row'},
        h('button', {text: 'Cancel', onclick: () => { dropPop.hidden = true; }}),
        h('button', {class: 'primary', text: 'Expand in Splunk', onclick: submit}))
    );
    dropPop.hidden = false;
    setTimeout(() => inp.focus(), 10);
  }

  function dropEntityAt(value, kind, wx, wy) {
    const lk = value.toLowerCase();
    pendingNodes.set(lk, {value, kind: kind || 'keyword', x: wx, y: wy, at: Date.now()});
    pinned.set('en:key|' + lk, {x: wx, y: wy});
    pos.set('pending:' + lk, {x: wx, y: wy});
    drawCanvas();
    addKey(value);
  }

  if (!OFFLINE && canvasEl) {
    canvasEl.addEventListener('dragover', ev => {
      if (ev.dataTransfer.types.includes('text/voyager-entity')) {
        ev.preventDefault();
        ev.dataTransfer.dropEffect = 'copy';
        canvasEl.classList.add('drop-over');
        if (dropHint) dropHint.hidden = false;
      }
    });
    canvasEl.addEventListener('dragleave', ev => {
      if (!canvasEl.contains(ev.relatedTarget)) {
        canvasEl.classList.remove('drop-over');
        if (dropHint) dropHint.hidden = true;
      }
    });
    canvasEl.addEventListener('drop', ev => {
      ev.preventDefault();
      canvasEl.classList.remove('drop-over');
      if (dropHint) dropHint.hidden = true;
      const typ = ev.dataTransfer.getData('text/voyager-entity');
      const palItem = PALETTE.find(p => p.typ === typ);
      if (!palItem) return;
      const r = canvasEl.getBoundingClientRect();
      openDropPopover(palItem, ev.clientX - r.left, ev.clientY - r.top, toWorld(ev));
    });
  }

  // ------------------------------------------------------------------ Graph Layout Engine
  function visibleEpisodes() {
    if (!snap) return [];
    return snap.episodes.filter(e => !hidden(e)).sort((a, b) => (a.t ?? 0) - (b.t ?? 0));
  }
  function visibleEntities(visEps) {
    if (!snap) return [];
    const visIds = new Set(visEps.map(e => e.id));
    return snap.entities.filter(en => en.key || en.episodes.some(n => visIds.has(n)));
  }
  function visibleCredNodes(visEps) {
    if (!snap || !snap.cred_nodes) return [];
    const visIds = new Set(visEps.map(e => e.id));
    return snap.cred_nodes.filter(c => c.episodes.some(n => visIds.has(n)));
  }

  function layout() {
    pos.clear();
    if (!snap) {
      for (const [lk, pn] of pendingNodes) pos.set('pending:' + lk, {x: pn.x, y: pn.y});
      return;
    }
    if (mode === 'flow') layoutFlow();
    else layoutMaltego();
    for (const [lk, pn] of pendingNodes) pos.set('pending:' + lk, {x: pn.x, y: pn.y});
  }

  function layoutMaltego() {
    const visEps = visibleEpisodes();
    const visEnts = visibleEntities(visEps);
    const visCreds = visibleCredNodes(visEps);
    const keys = visEnts.filter(e => e.key);
    const nonKeys = visEnts.filter(e => !e.key);
    const keySpacing = 280;

    // 1. Anchor key entities cleanly on the left
    keys.forEach((en, i) => {
      const id = entId(en);
      const y = (i - (keys.length - 1) / 2) * keySpacing;
      pos.set(id, pinned.get(id) || {x: -230, y});
    });

    // 2. Place episodes in balanced 2D radial clusters (wrapping cleanly so fit() stays zoomed-in & sharp)
    const scenEps = visEps.filter(e => e.state === 'chain' && e.group === 0);
    const otherEps = visEps.filter(e => !(e.state === 'chain' && e.group === 0));
    const placeCluster = (list, baseX, baseY, maxCols) => {
      list.forEach((e, i) => {
        const id = epNodeId(e.id);
        const pk = 'ep:' + e.key;
        if (pinned.has(pk)) { pos.set(id, pinned.get(pk)); return; }
        const col = i % maxCols, row = Math.floor(i / maxCols);
        const stagger = (col % 2 === 0 ? -18 : 18);
        pos.set(id, {x: baseX + col * 230, y: baseY + row * 155 + stagger});
      });
    };
    placeCluster(scenEps, 30, -145, 3);
    const scenRows = Math.max(1, Math.ceil(scenEps.length / 3));
    placeCluster(otherEps, 50, -145 + scenRows * 165 + 45, 3);

    // 3. Place discovered pivot/driver entities near the centroid of their episodes, offset cleanly
    nonKeys.forEach((en, i) => {
      const id = entId(en);
      if (pinned.has(id)) { pos.set(id, pinned.get(id)); return; }
      const pts = en.episodes.map(n => pos.get(epNodeId(n))).filter(Boolean);
      const cx = pts.length ? pts.reduce((a, p) => a + p.x + NW / 2, 0) / pts.length : 180;
      const cy = pts.length ? pts.reduce((a, p) => a + p.y + NH / 2, 0) / pts.length : 0;
      const dir = i % 2 === 0 ? -1 : 1;
      const multi = pts.length > 1;
      pos.set(id, {x: cx + (i % 3 - 1) * 32, y: cy + dir * (multi ? 128 : 108)});
    });

    // 4. Place credential key nodes near their disclosing episode
    visCreds.forEach((c, i) => {
      const id = credId(c.ref);
      if (pinned.has(id)) { pos.set(id, pinned.get(id)); return; }
      const pts = c.episodes.map(n => pos.get(epNodeId(n))).filter(Boolean);
      const cx = pts.length ? pts[0].x + NW / 2 : 100;
      const cy = pts.length ? pts[0].y - 88 - i * 38 : -160;
      pos.set(id, {x: cx - 40, y: cy});
    });

    // 5. Fast deterministic collision repulsion so zero nodes overlap (unpinned nodes only)
    const items = [];
    for (const [id, p] of pos) {
      const isEp = id.startsWith('ep:');
      const pinKey = isEp ? 'ep:' + (EP.get(id.slice(3))?.key || '') : id;
      items.push({
        id, p, fixed: pinned.has(pinKey),
        rx: isEp ? NW / 2 + 24 : 74,
        ry: isEp ? NH / 2 + 22 : 44,
        cx: () => isEp ? p.x + NW / 2 : p.x,
        cy: () => isEp ? p.y + NH / 2 : p.y,
      });
    }
    for (let iter = 0; iter < 55; iter++) {
      let movedAny = false;
      for (let i = 0; i < items.length; i++) {
        for (let j = i + 1; j < items.length; j++) {
          const a = items[i], b = items[j];
          const dx = b.cx() - a.cx(), dy = b.cy() - a.cy();
          const ox = (a.rx + b.rx) - Math.abs(dx);
          const oy = (a.ry + b.ry) - Math.abs(dy);
          if (ox > 0 && oy > 0) {
            movedAny = true;
            if (ox < oy) {
              const push = (dx >= 0 ? 1 : -1) * (ox * 0.52);
              if (!a.fixed) a.p.x -= push;
              if (!b.fixed) b.p.x += push;
            } else {
              const push = (dy >= 0 ? 1 : -1) * (oy * 0.52);
              if (!a.fixed) a.p.y -= push;
              if (!b.fixed) b.p.y += push;
            }
          }
        }
      }
      if (!movedAny) break;
    }
    drawCanvas.rows = [];
  }

  function layoutFlow() {
    const vis = visibleEpisodes();
    const groups = [...new Set(vis.filter(e => e.group != null && e.state === 'chain').map(e => e.group))].sort((a, b) => a - b);
    const rows = groups.map(g => ({k: 'g' + g, label: g === 0 ? 'Attack scenario' : `Linked group ${g + 1}`}));
    if (vis.some(e => e.state === 'unlinked' && !e.marked)) rows.push({k: 'unl', label: 'Unlinked findings'});
    if (showBase() && vis.some(isNoise)) rows.push({k: 'base', label: 'Baseline & marked'});
    const ry = new Map(rows.map((r, i) => [r.k, 50 + i * ROWH]));
    const rowKey = e => isNoise(e) ? 'base' : (e.state === 'chain' && e.group != null ? 'g' + e.group : 'unl');

    let col = 0, lastT = null, used = new Set();
    for (const e of vis) {
      if (lastT !== null && (e.t !== lastT || used.has(rowKey(e)))) { col++; used = new Set(); }
      lastT = e.t; used.add(rowKey(e));
      pos.set(epNodeId(e.id), pinned.get('ep:' + e.key) || {x: col * (NW + 42), y: ry.get(rowKey(e)) ?? 50});
    }
    const band = new Map();
    for (const en of snap.entities) {
      if (en.key) continue;
      const eps = en.episodes.filter(n => pos.has(epNodeId(n)));
      if (!eps.length) continue;
      const xs = eps.map(n => pos.get(epNodeId(n)).x + NW / 2);
      const y0 = Math.min(...eps.map(n => pos.get(epNodeId(n)).y)) + 102;
      const list = band.get(y0) || []; band.set(y0, list);
      list.push({en, x: xs.reduce((a, b) => a + b, 0) / xs.length});
    }
    for (const [y, list] of band) {
      list.sort((a, b) => a.x - b.x);
      let last = -Infinity, lane = 0;
      for (const it of list) {
        let x = it.x;
        if (x < last + 130) { lane = (lane + 1) % 2; if (lane === 0) x = last + 130; } else lane = 0;
        last = Math.max(last, x);
        pos.set(entId(it.en), pinned.get(entId(it.en)) || {x, y: y + lane * 36});
      }
    }
    snap.entities.filter(en => en.key).forEach((en, i) => {
      pos.set(entId(en), pinned.get(entId(en)) || {x: -230, y: 65 + i * 95});
    });
    visibleCredNodes(vis).forEach((c, i) => {
      const p0 = c.episodes.map(n => pos.get(epNodeId(n))).find(Boolean);
      pos.set(credId(c.ref), pinned.get(credId(c.ref)) || {x: (p0 ? p0.x + NW / 2 : 0), y: (p0 ? p0.y - 44 : -40) - i * 28});
    });
    drawCanvas.rows = rows.map(r => ({...r, y: ry.get(r.k)}));
  }

  // ------------------------------------------------------------------ Maltego SVG Drawing
  const svg = $('#ws-svg');
  function setVB() { svg.setAttribute('viewBox', `${vb.x} ${vb.y} ${vb.w} ${vb.h}`); }

  function iconGroup(kind, scale = 0.72) {
    const g = s('g', {transform: `translate(${-12 * scale},${-12 * scale}) scale(${scale})`});
    const paths = ICONS[kind] || ICONS.keyword;
    for (const d of paths) {
      g.append(s('path', {d, fill: 'none', stroke: '#f8fafc', 'stroke-width': 2.1, 'stroke-linecap': 'round', 'stroke-linejoin': 'round'}));
    }
    return g;
  }

  function neighborhoodOf(nodeId) {
    if (!nodeId || !snap) return null;
    const set = new Set([nodeId]);
    if (nodeId.startsWith('en:')) {
      const en = snap.entities.find(x => entId(x) === nodeId);
      if (en) {
        en.episodes.forEach(epId => {
          set.add(epNodeId(epId));
          const ep = EP.get(epId);
          if (ep) {
            (ep.creds || []).forEach(cr => set.add(credId(cr)));
          }
        });
      }
    } else if (nodeId.startsWith('cr:')) {
      const cr = (snap.cred_nodes || []).find(c => credId(c.ref) === nodeId);
      if (cr) cr.episodes.forEach(epId => set.add(epNodeId(epId)));
    } else if (nodeId.startsWith('ep:')) {
      const epId = nodeId.slice(3);
      const ep = EP.get(epId);
      if (ep) {
        (ep.creds || []).forEach(cr => set.add(credId(cr)));
        snap.entities.forEach(en => { if (en.episodes.includes(epId)) set.add(entId(en)); });
        snap.links.forEach(l => {
          if (l.from === epId) set.add(epNodeId(l.to));
          if (l.to === epId) set.add(epNodeId(l.from));
        });
      }
    }
    return set;
  }

  function matchesFilter(text) {
    if (!filterQ) return true;
    return String(text || '').toLowerCase().includes(filterQ);
  }

  function drawCanvas() {
    const emptyEl = $('#ws-empty');
    if (!snap && pendingNodes.size === 0) {
      svg.replaceChildren();
      if (emptyEl) {
        emptyEl.replaceChildren(
          h('strong', {text: 'Drop an entity to start investigating'}),
          h('span', {text: 'Drag Account, IP, Host, Domain or URL from the palette onto the canvas, or type a value above.'})
        );
        emptyEl.hidden = false;
      }
      return;
    }
    if (emptyEl) emptyEl.hidden = true;

    const defs = s('defs');
    const mkArrow = (id, fill) => {
      const m = s('marker', {id, viewBox: '0 0 10 10', refX: 8, refY: 5, markerWidth: 6.5, markerHeight: 6.5, orient: 'auto'});
      m.append(s('path', {d: 'M0,1 L9,5 L0,9 z', fill}));
      defs.append(m);
    };
    mkArrow('arr-scen', '#ef4444');
    mkArrow('arr-other', '#f97316');
    mkArrow('arr-drv', '#f59e0b');
    mkArrow('arr-key', '#38bdf8');

    const gR = s('g'), gE = s('g'), gN = s('g');
    for (const r of drawCanvas.rows || []) {
      gR.append(s('text', {x: -310, y: r.y - 14, class: 'row-lbl'}, r.label));
      gR.append(s('line', {x1: -310, x2: 8000, y1: r.y - 7, y2: r.y - 7, stroke: '#1e293b'}));
    }

    const P = id => pos.get(id);
    const centerOf = id => {
      const p = P(id);
      if (!p) return null;
      return id.startsWith('ep:') ? {x: p.x + NW / 2, y: p.y + NH / 2} : {x: p.x, y: p.y};
    };

    const hood = neighborhoodOf(focusNode);
    const isDim = (id, searchBlob) => {
      if (hood && !hood.has(id)) return true;
      if (filterQ && !matchesFilter(searchBlob)) return true;
      return false;
    };

    const curve = (a, b, bend = 0) => {
      const mx = (a.x + b.x) / 2, my = (a.y + b.y) / 2;
      const dx = b.x - a.x, dy = b.y - a.y;
      const len = Math.hypot(dx, dy) || 1;
      const cx = mx - (dy / len) * bend, cy = my + (dx / len) * bend;
      return {d: `M${a.x},${a.y} Q${cx},${cy} ${b.x},${b.y}`, lx: (a.x + 2 * cx + b.x) / 4, ly: (a.y + 2 * cy + b.y) / 4};
    };

    if (snap) {
      const visEps = visibleEpisodes();
      const visEnts = visibleEntities(visEps);
      const visCreds = visibleCredNodes(visEps);

      // 1. Causal & corroboration links between episodes
      for (const l of snap.links) {
        const aId = epNodeId(l.from), bId = epNodeId(l.to);
        const pa = P(aId), pb = P(bId);
        if (!pa || !pb) continue;
        const eA = EP.get(l.from), eB = EP.get(l.to);
        const out = !(inWindow(eA) && inWindow(eB));
        const dim = hood && !(hood.has(aId) && hood.has(bId));
        const p1 = {x: pa.x + NW, y: pa.y + NH / 2};
        const p2 = {x: pb.x, y: pb.y + NH / 2};
        const c = mode === 'flow'
          ? {d: `M${p1.x},${p1.y} C${(p1.x + p2.x) / 2},${p1.y} ${(p1.x + p2.x) / 2},${p2.y} ${p2.x},${p2.y}`, lx: (p1.x + p2.x) / 2, ly: (p1.y + p2.y) / 2 - 6}
          : curve(centerOf(aId), centerOf(bId), l.kind === 'corr' ? -30 : 22);
        const marker = l.kind === 'link' ? 'url(#arr-scen)' : l.kind === 'also' ? 'url(#arr-other)' : '';
        gE.append(s('path', {d: c.d, class: `mg-edge ${l.kind}${out ? ' out' : ''}${dim ? ' dim' : ''}`, 'marker-end': marker}));
        gE.append(s('text', {x: c.lx, y: c.ly - 3, 'text-anchor': 'middle', class: `mg-edge-lbl${out ? ' out' : ''}${dim ? ' dim' : ''}`},
          (l.kind === 'corr' ? 'confirmed: ' : 'via ') + short(l.via.value, 24)));
      }

      // 2. Entity <-> Episode edges
      for (const en of visEnts) {
        const eId = entId(en);
        const ep = centerOf(eId);
        if (!ep) continue;
        const eps = en.episodes.filter(n => P(epNodeId(n)));
        for (const n of eps) {
          const epObj = EP.get(n);
          const target = centerOf(epNodeId(n));
          if (!target) continue;
          const drv = en.drivers.includes(n);
          const out = !inWindow(epObj);
          const dim = hood && !(hood.has(eId) && hood.has(epNodeId(n)));
          const c = curve(ep, target, en.key ? 12 : -14);
          const edgeCls = en.key ? 'key-link' : (drv ? 'drv' : 'has');
          gE.append(s('path', {
            d: c.d,
            class: `mg-edge ${edgeCls}${out ? ' out' : ''}${dim ? ' dim' : ''}`,
            'marker-end': drv ? 'url(#arr-drv)' : '',
          }));
          if (drv && mode === 'maltego') {
            gE.append(s('text', {x: c.lx, y: c.ly - 2, 'text-anchor': 'middle', class: `mg-edge-lbl${out ? ' out' : ''}${dim ? ' dim' : ''}`}, 'driver'));
          }
        }
      }

      // 3. Credential Key <-> Episode edges
      for (const cr of visCreds) {
        const cId = credId(cr.ref);
        const cp = centerOf(cId);
        if (!cp) continue;
        for (const n of cr.episodes) {
          const tp = centerOf(epNodeId(n));
          if (!tp) continue;
          const out = !inWindow(EP.get(n));
          const dim = hood && !(hood.has(cId) && hood.has(epNodeId(n)));
          const c = curve(cp, tp, 14);
          gE.append(s('path', {d: c.d, class: `mg-edge cred-link${out ? ' out' : ''}${dim ? ' dim' : ''}`}));
        }
      }

      // 4. Episode Activity Nodes
      for (const e of visEps) {
        const id = epNodeId(e.id);
        const p = P(id);
        if (!p) continue;
        const [fill, stroke] = STATE[cls(e)];
        const out = !inWindow(e);
        const peak = isPeakNow(e);
        const dim = isDim(id, `${e.id} ${e.source} ${e.headline || e.what} ${(e.detections || []).join(' ')}`);
        const g = s('g', {
          class: `mg-ep-card${sel === e.id ? ' sel' : ''}${e.marked ? ' marked' : ''}${out ? ' out' : ''}${dim ? ' dim' : ''}`,
          transform: `translate(${p.x},${p.y})`, 'data-ep': e.id, 'data-id': id,
        });
        if (peak) {
          g.append(s('rect', {x: -4, y: -4, width: NW + 8, height: NH + 8, rx: 11, fill: 'none', stroke: '#38bdf8', 'stroke-width': 2, opacity: 0.85}));
        }
        g.append(s('rect', {width: NW, height: NH, rx: 8, class: 'bg', fill: '#162238', stroke}));
        g.append(s('rect', {x: 0, y: 0, width: 5, height: NH, rx: 2, fill: stroke}));
        g.append(s('text', {x: 11, y: 16, class: 'ep-id'}, e.id));
        g.append(s('text', {x: 34, y: 16, class: 'ep-src'}, short(e.source, 17)));
        g.append(s('text', {x: 11, y: 34, class: 'ep-what'}, short(e.headline || e.what, 24)));
        if (e.sev === 'high') {
          g.append(s('rect', {x: NW - 36, y: 5, width: 30, height: 13, rx: 4, fill: '#dc2626'}));
          g.append(s('text', {x: NW - 21, y: 14.5, 'text-anchor': 'middle', class: 'mg-badge-txt'}, 'HIGH'));
        } else if (e.creds && e.creds.length) {
          g.append(s('rect', {x: NW - 32, y: 5, width: 26, height: 13, rx: 4, fill: '#e11d48'}));
          g.append(s('text', {x: NW - 19, y: 14.5, 'text-anchor': 'middle', class: 'mg-badge-txt'}, e.creds[0]));
        }
        g.append(s('title', {}, `${e.id} · ${ft(e.t)} · ${e.source}\n${e.headline || e.what}\n${e.summary || ''}`));
        g.addEventListener('pointerdown', ev => dragNode(ev, id, 'ep:' + e.key));
        g.addEventListener('click', ev => { ev.stopPropagation(); if (!moved) { focusNode = null; hideInspector(); select(e.id, 'canvas'); } });
        g.addEventListener('contextmenu', ev => epMenu(ev, e));
        gN.append(g);
      }

      // 5. Maltego Entity Nodes (Key Entities & Discovered Pivot/Driver Entities)
      for (const en of visEnts) {
        const id = entId(en);
        const p = P(id);
        if (!p) continue;
        const eps = en.episodes.filter(n => P(epNodeId(n)));
        const out = eps.length > 0 && eps.every(n => !inWindow(EP.get(n)));
        const peak = eps.some(n => isPeakNow(EP.get(n)));
        const dim = isDim(id, `${en.typ} ${en.kind || ''} ${en.value} ${(en.sources || []).join(' ')}`);
        const kind = en.key ? (en.kind || 'account') : en.typ;
        const color = TYPC[kind] || '#64748b';
        const R = en.key ? 26 : 19;
        const g = s('g', {
          class: `mg-node${en.key ? ' key' : ''}${focusNode === id ? ' sel' : ''}${out ? ' out' : ''}${dim ? ' dim' : ''}${peak ? ' active-peak' : ''}`,
          transform: `translate(${p.x},${p.y})`, 'data-id': id,
        });
        if (peak) g.append(s('circle', {r: R + 4, fill: 'none', stroke: color, 'stroke-width': 2, class: 'mg-pulse'}));
        if (en.key) {
          g.append(s('circle', {r: R + 5, fill: 'none', stroke: color, 'stroke-width': 1.5, 'stroke-dasharray': '4 3', opacity: 0.75}));
        }
        g.append(s('circle', {r: R, fill: '#111c32', stroke: color, 'stroke-width': en.key ? 3 : 2.2, class: 'mg-halo'}));
        g.append(iconGroup(kind, en.key ? 0.92 : 0.72));

        // Driver or episode count badge
        if (en.drivers && en.drivers.length) {
          g.append(s('circle', {cx: R - 2, cy: -R + 3, r: 8, fill: '#f59e0b', stroke: '#0b1220', 'stroke-width': 1.5}));
          g.append(s('text', {x: R - 2, y: -R + 6.5, 'text-anchor': 'middle', class: 'mg-badge-txt'}, '★'));
        } else if (eps.length > 0) {
          g.append(s('circle', {cx: R - 2, cy: -R + 3, r: 8.5, fill: en.key ? '#2563eb' : '#334155', stroke: '#0b1220', 'stroke-width': 1.5}));
          g.append(s('text', {x: R - 2, y: -R + 6.5, 'text-anchor': 'middle', class: 'mg-badge-txt'}, String(eps.length)));
        }

        g.append(s('text', {x: 0, y: R + 15, 'text-anchor': 'middle', class: 'mg-lbl'}, short(en.value, en.key ? 26 : 22)));
        g.append(s('text', {x: 0, y: R + 27, 'text-anchor': 'middle', class: 'mg-sub'},
          en.key ? `KEY · ${kind.toUpperCase()}` : `${kind.toUpperCase()}${en.drivers.length ? ' · DRIVER' : ''}`));
        g.append(s('title', {}, `${en.key ? 'Key entity' : en.typ}: ${en.value}\nEpisodes: ${eps.join(', ') || 'none'}` +
          (en.drivers.length ? `\nDrives: ${en.drivers.join(', ')}` : '') +
          (!en.key && !OFFLINE ? '\nDouble-click to expand in Splunk' : '')));

        g.addEventListener('pointerdown', ev => dragNode(ev, id, id));
        g.addEventListener('click', ev => { ev.stopPropagation(); if (!moved) pickEntity(en); });
        if (!en.key && !OFFLINE) {
          g.addEventListener('dblclick', ev => { ev.stopPropagation(); addKey(en.value); });
        }
        g.addEventListener('contextmenu', ev => entMenu(ev, en));
        gN.append(g);
      }

      // 6. Credential Key Nodes (masked — never clear-text)
      for (const cr of visCreds) {
        const id = credId(cr.ref);
        const p = P(id);
        if (!p) continue;
        const eps = cr.episodes.filter(n => P(epNodeId(n)));
        const out = eps.length > 0 && eps.every(n => !inWindow(EP.get(n)));
        const dim = isDim(id, `${cr.ref} ${cr.label} ${cr.account} ${cr.verdict}`);
        const color = cr.verdict === 'in clear' ? '#f43f5e' : '#f59e0b';
        const g = s('g', {
          class: `mg-node${focusNode === id ? ' sel' : ''}${out ? ' out' : ''}${dim ? ' dim' : ''}`,
          transform: `translate(${p.x},${p.y})`, 'data-id': id,
        });
        g.append(s('circle', {r: 18, fill: '#2a0f1b', stroke: color, 'stroke-width': 2.2, class: 'mg-halo'}));
        g.append(iconGroup('cred', 0.72));
        g.append(s('text', {x: 0, y: 32, 'text-anchor': 'middle', class: 'mg-lbl'}, short(cr.label, 22)));
        g.append(s('text', {x: 0, y: 44, 'text-anchor': 'middle', class: 'mg-sub'}, cr.verdict.toUpperCase()));
        g.append(s('title', {}, `${cr.ref} (${cr.verdict}) · Account: ${cr.account}\nClick to inspect in Credentials tab`));
        g.addEventListener('pointerdown', ev => dragNode(ev, id, id));
        g.addEventListener('click', ev => {
          ev.stopPropagation();
          if (!moved) {
            focusNode = id;
            drawCanvas();
            switchReportTab('creds', cr.ref);
          }
        });
        gN.append(g);
      }
    }

    // 7. Pending dropped nodes expanding live in Splunk
    for (const [lk, pn] of pendingNodes) {
      const id = 'pending:' + lk;
      const p = P(id) || {x: pn.x, y: pn.y};
      const color = TYPC[pn.kind] || '#38bdf8';
      const g = s('g', {class: 'mg-node pending', transform: `translate(${p.x},${p.y})`});
      g.append(s('circle', {r: 32, fill: 'none', stroke: color, 'stroke-width': 2, 'stroke-dasharray': '10 6', class: 'mg-spin'}));
      g.append(s('circle', {r: 24, fill: '#111c32', stroke: color, 'stroke-width': 2.5}));
      g.append(iconGroup(pn.kind, 0.85));
      g.append(s('text', {x: 0, y: 40, 'text-anchor': 'middle', class: 'mg-lbl'}, short(pn.value, 24)));
      g.append(s('text', {x: 0, y: 52, 'text-anchor': 'middle', class: 'mg-sub'}, 'EXPANDING IN SPLUNK…'));
      gN.append(g);
    }

    svg.replaceChildren(defs, gR, gE, gN);
    setVB();
    drawLegend();
  }

  function drawLegend() {
    const L = $('#ws-legend');
    if (!L) return;
    L.replaceChildren(
      ...Object.entries(STATE).filter(([k]) => k !== 'base' || showBase()).map(([, [, c, w]]) =>
        h('span', {}, h('i', {style: `background:${c}`}), w)),
      h('span', {}, h('i', {style: 'background:#38bdf8'}), 'IP'),
      h('span', {}, h('i', {style: 'background:#10b981'}), 'Host'),
      h('span', {}, h('i', {style: 'background:#f97316'}), 'Account'),
      h('span', {}, h('i', {style: 'background:#f43f5e'}), 'Credential'),
      h('span', {text: OFFLINE ? 'Drag nodes · scroll to zoom' : 'Double-click entity to expand in Splunk'})
    );
  }

  function fit() {
    const ps = [...pos.entries()];
    if (!ps.length) return;
    let x0 = Infinity, x1 = -Infinity, y0 = Infinity, y1 = -Infinity;
    for (const [id, p] of ps) {
      const isEp = id.startsWith('ep:');
      x0 = Math.min(x0, isEp ? p.x - 30 : p.x - 75);
      x1 = Math.max(x1, isEp ? p.x + NW + 30 : p.x + 75);
      y0 = Math.min(y0, isEp ? p.y - 30 : p.y - 50);
      y1 = Math.max(y1, isEp ? p.y + NH + 30 : p.y + 65);
    }
    const padTop = OFFLINE ? 34 : 74;
    x0 -= 44; x1 += 44; y0 -= padTop; y1 += 62;
    const r = svg.getBoundingClientRect();
    const aspect = (r.height || 600) / Math.max(1, r.width || 800);
    const w = Math.max(x1 - x0, (y1 - y0) / aspect, 460);
    const hVal = w * aspect;
    vb.w = w; vb.h = hVal;
    vb.x = (x0 + x1) / 2 - w / 2;
    vb.y = (y0 + y1) / 2 - hVal / 2;
    setVB();
  }

  // Pan, zoom & smooth rAF node dragging
  let moved = false, dragRaf = null;
  function toWorld(ev) {
    const r = svg.getBoundingClientRect();
    return {x: vb.x + (ev.clientX - r.left) / Math.max(1, r.width) * vb.w, y: vb.y + (ev.clientY - r.top) / Math.max(1, r.height) * vb.h};
  }
  function dragNode(ev, id, pin) {
    if (ev.button !== 0) return;
    ev.stopPropagation(); moved = false;
    const start = toWorld(ev), p0 = {...pos.get(id)};
    const mv = e2 => {
      const w = toWorld(e2);
      if (Math.abs(w.x - start.x) + Math.abs(w.y - start.y) > 3) moved = true;
      if (moved) {
        const p = {x: p0.x + w.x - start.x, y: p0.y + w.y - start.y};
        pos.set(id, p); pinned.set(pin, p);
        if (!dragRaf) dragRaf = requestAnimationFrame(() => { dragRaf = null; drawCanvas(); });
      }
    };
    const up = () => { removeEventListener('pointermove', mv); removeEventListener('pointerup', up); setTimeout(() => { moved = false; }, 0); };
    addEventListener('pointermove', mv); addEventListener('pointerup', up);
  }
  svg.addEventListener('pointerdown', ev => {
    if (ev.button !== 0) return;
    if (dropPop) dropPop.hidden = true;
    const r = svg.getBoundingClientRect(), sx = ev.clientX, sy = ev.clientY, v0 = {...vb};
    svg.classList.add('drag');
    const mv = e2 => { vb.x = v0.x - (e2.clientX - sx) / Math.max(1, r.width) * vb.w; vb.y = v0.y - (e2.clientY - sy) / Math.max(1, r.height) * vb.h; setVB(); };
    const up = () => { svg.classList.remove('drag'); removeEventListener('pointermove', mv); removeEventListener('pointerup', up); };
    addEventListener('pointermove', mv); addEventListener('pointerup', up);
  });
  svg.addEventListener('wheel', ev => {
    ev.preventDefault();
    const w = toWorld(ev), f = ev.deltaY > 0 ? 1.15 : 1 / 1.15;
    vb.x = w.x - (w.x - vb.x) * f; vb.y = w.y - (w.y - vb.y) * f; vb.w *= f; vb.h *= f; setVB();
  }, {passive: false});
  svg.addEventListener('click', () => {
    if (focusNode) { focusNode = null; hideInspector(); drawCanvas(); }
  });

  function zoomBy(factor) {
    const cx = vb.x + vb.w / 2, cy = vb.y + vb.h / 2;
    vb.w *= factor; vb.h *= factor; vb.x = cx - vb.w / 2; vb.y = cy - vb.h / 2; setVB();
  }
  $('#ws-zoom-in').addEventListener('click', () => zoomBy(0.8));
  $('#ws-zoom-out').addEventListener('click', () => zoomBy(1.25));
  $('#ws-zoom-fit').addEventListener('click', fit);

  function showInspector(en) {
    const box = $('#ws-inspector');
    if (!box) return;
    const eps = en.episodes.filter(n => EP.has(n));
    const btns = [];
    if (!en.key && !OFFLINE) {
      btns.push(h('button', {class: 'primary', text: 'Expand in Splunk', onclick: () => addKey(en.value)}));
    }
    if (eps.length) {
      btns.push(h('button', {text: 'Zoom Timeline', onclick: () => {
        const ts = eps.map(n => EP.get(n)).filter(e => e && e.t != null);
        if (ts.length) {
          const a = Math.min(...ts.map(e => e.t)), b = Math.max(...ts.map(e => e.t1 ?? e.t));
          const pad = Math.max(1800, (b - a) * 0.25);
          zoomTo(a - pad, b + pad);
        }
      }}));
    }
    if (!en.key && eps.length) {
      const epObjs = eps.map(n => EP.get(n)).filter(Boolean);
      const on = epObjs.some(e => !e.marked);
      btns.push(h('button', {text: on ? 'Mark as Baseline' : 'Unmark Baseline', onclick: () => mark(epObjs, on)}));
    }
    btns.push(h('button', {text: '×', title: 'Clear focus', onclick: () => { focusNode = null; hideInspector(); drawCanvas(); }}));
    box.replaceChildren(
      h('span', {class: 'ins-title', text: `${en.key ? 'Key' : en.typ.toUpperCase()}: ${en.value}`}),
      h('span', {class: 'ins-meta', text: `${plural(eps.length, 'episode')}` +
        (en.drivers && en.drivers.length ? ` · Drives ${en.drivers.join(', ')}` : '') +
        (en.sources && en.sources.length ? ` · ${en.sources.slice(0, 3).join(', ')}` : '')}),
      ...btns
    );
    box.hidden = false;
  }
  function hideInspector() { const b = $('#ws-inspector'); if (b) b.hidden = true; }

  function pickEntity(en) {
    focusNode = entId(en);
    const eps = en.episodes.filter(n => EP.has(n) && !hidden(EP.get(n)));
    showInspector(en);
    drawCanvas();
    if (eps.length) select(eps[0], 'entity');
  }

  // ------------------------------------------------------------------ 3-Way Selection Sync
  function select(id, from) {
    sel = id;
    $('#tl-peak').disabled = !id;
    if (id) expandedEps.add(id);
    svg.querySelectorAll('.mg-ep-card').forEach(g => g.classList.toggle('sel', g.dataset.ep === id));
    tlSvg.querySelectorAll('.tl-ep').forEach(r => r.classList.toggle('sel', r.dataset.ep === id));
    if (from !== 'report' && id) {
      if (reportTab !== 'summary') { reportTab = 'summary'; renderReport(); }
      else renderReport();
      const card = document.querySelector(`#ws-report [data-ep-card="${CSS.escape(id)}"]`);
      if (card) {
        const fold = card.closest('details');
        if (fold) fold.open = true;
        card.scrollIntoView({behavior: 'smooth', block: 'nearest'});
      }
    } else {
      updateReportSync();
    }
    if (from !== 'canvas' && id && pos.has(epNodeId(id))) {
      const p = pos.get(epNodeId(id));
      if (p.x < vb.x || p.x + NW > vb.x + vb.w || p.y < vb.y || p.y + NH > vb.y + vb.h) {
        vb.x = p.x + NW / 2 - vb.w / 2; vb.y = p.y + NH / 2 - vb.h / 2; setVB();
      }
    }
  }

  // ------------------------------------------------------------------ Native Focused 50% Attack Report
  const reportHost = $('#ws-report');

  function switchReportTab(tab, scrollToId) {
    reportTab = tab;
    renderReport();
    if (scrollToId) {
      const target = document.getElementById(scrollToId);
      if (target) target.scrollIntoView({behavior: 'smooth', block: 'center'});
    }
  }

  function updateReportSync() {
    reportHost.querySelectorAll('[data-ep]').forEach(el => {
      const e = EP.get(el.dataset.ep);
      el.classList.toggle('ws-sel', Boolean(e && sel === e.id));
      el.classList.toggle('ws-marked', Boolean(e && e.marked));
      el.classList.toggle('ws-out', Boolean(e && !inWindow(e)));
    });
  }

  function renderReport() {
    if (!snap) {
      reportHost.replaceChildren(
        h('div', {class: 'rp-body'},
          h('div', {class: 'rp-banner'},
            h('div', {class: 'rp-banner-k', text: 'Attack Report'}),
            h('div', {class: 'rp-banner-v', text: 'Drop a key entity onto the Maltego canvas on the left (or type one in the toolbar) to search Splunk and generate a focused attack summary here.'})))
      );
      return;
    }

    const sigEps = snap.episodes.filter(e => !isNoise(e));
    const baseEps = snap.episodes.filter(isNoise);
    const clearCreds = (snap.cred_nodes || []).filter(c => c.verdict === 'in clear').length;
    const logonTotal = (snap.logons && snap.logons.rows) ? snap.logons.rows.length : 0;
    const activeIndCount = activeIndicators().length;

    const tabs = h('div', {class: 'rp-tabs', role: 'tablist'},
      tabBtn('summary', 'Attack Summary', sigEps.length, sigEps.some(e => e.sev === 'high') ? 'danger' : ''),
      tabBtn('creds', 'Credentials', (snap.cred_nodes || creds).length, clearCreds > 0 ? 'danger' : ''),
      tabBtn('logons', 'Logons', logonTotal, (snap.kpis && snap.kpis.logons_locked && snap.kpis.logons_locked.length) ? 'warn' : ''),
      tabBtn('indicators', 'Indicators & Actions', activeIndCount, '')
    );

    const body = h('div', {class: 'rp-body'});
    if (reportTab === 'summary') buildSummaryTab(body, sigEps, baseEps);
    else if (reportTab === 'creds') buildCredsTab(body);
    else if (reportTab === 'logons') buildLogonsTab(body);
    else buildIndicatorsTab(body);

    const prevBody = reportHost.querySelector('.rp-body');
    const prevScroll = prevBody ? prevBody.scrollTop : 0;
    reportHost.replaceChildren(tabs, body);
    body.scrollTop = prevScroll;
    updateReportSync();
  }

  function tabBtn(id, label, count, badgeCls) {
    return h('button', {
      class: 'rp-tab' + (reportTab === id ? ' on' : ''),
      role: 'tab', 'aria-selected': reportTab === id ? 'true' : 'false',
      onclick: () => switchReportTab(id),
    }, label, count > 0 ? h('span', {class: 'cnt' + (badgeCls ? ' ' + badgeCls : ''), text: String(count)}) : null);
  }

  function buildSummaryTab(body, sigEps, baseEps) {
    const k = snap.kpis || {};
    const unpulled = k.unpulled || [];
    const highSig = sigEps.filter(e => e.sev === 'high').length;
    const clearCreds = k.clear_creds_count || 0;

    // 1. Executive KPI Strip (Forest)
    const kpiRow = h('div', {class: 'rp-kpis'},
      kpiCard('Signal Episodes', String(sigEps.length),
        baseEps.length ? `${baseEps.length} baseline suppressed` : 'No baseline noise', ''),
      kpiCard('High Severity', String(highSig),
        highSig ? 'Requires immediate triage' : 'No high-sev signal', highSig ? 'danger' : ''),
      kpiCard('Clear Credentials', String(clearCreds),
        clearCreds ? 'Click to view & rotate' : 'None in clear', clearCreds ? 'danger clickable' : '',
        clearCreds ? () => switchReportTab('creds') : null),
      kpiCard('Sources Read', String(k.sources_read ?? Object.keys(snap.series || {}).length),
        unpulled.length ? `${unpulled.length} blind spot${unpulled.length > 1 ? 's' : ''} unpulled` : 'All profiled sources read',
        unpulled.length ? 'warn' : '')
    );
    body.append(kpiRow);

    // Explicit Blind Spots warning if any profiled source wasn't pulled
    if (unpulled.length) {
      body.append(h('div', {class: 'rp-warn-box'},
        h('strong', {text: 'Blind spots (not pulled): '}),
        `${unpulled.join(', ')} — profiled in Splunk but raw events were not pulled into this investigation.`));
    }

    // 2. How It Started Executive Callout
    const started = snap.how_it_started || 'No attack chain established yet.';
    const hasChain = sigEps.some(e => e.state === 'chain' && e.group === 0);
    body.append(h('div', {class: 'rp-banner' + (hasChain ? ' alert' : '')},
      h('div', {class: 'rp-banner-k', text: 'Executive Assessment · Entry & Scope'}),
      h('div', {class: 'rp-banner-v', text: started})));

    // 3. Attack Storyline (Most Likely Scenario — Signal Only!)
    const scen = sigEps.filter(e => e.state === 'chain' && e.group === 0).sort((a, b) => (a.t ?? 0) - (b.t ?? 0));
    body.append(secHead('Attack Storyline (Most Likely Scenario)',
      scen.length ? `${plural(scen.length, 'linked episode')} · click any card to inspect evidence` : 'No shared-entity attack chain'));
    if (scen.length) {
      body.append(h('div', {class: 'rp-story'}, ...scen.map((e, i) => episodeCard(e, i + 1))));
    } else if (!sigEps.length) {
      body.append(h('p', {class: 'rp-note', text: 'No signal episodes remain (all activity is suppressed as baseline or no anomalies matched).'}));
    } else {
      body.append(h('p', {class: 'rp-note', text: 'No two signal episodes share a pivot entity outside the key entities. Review unlinked findings below.'}));
    }

    // 4. Other Linked Groups (Signal Only)
    const otherGroups = [...new Set(sigEps.filter(e => e.state === 'chain' && e.group != null && e.group > 0).map(e => e.group))].sort((a, b) => a - b);
    for (const gIdx of otherGroups) {
      const grp = sigEps.filter(e => e.state === 'chain' && e.group === gIdx).sort((a, b) => (a.t ?? 0) - (b.t ?? 0));
      if (!grp.length) continue;
      body.append(secHead(`Other Linked Activity (Group ${gIdx + 1})`, plural(grp.length, 'episode')));
      body.append(h('div', {class: 'rp-story'}, ...grp.map((e, i) => episodeCard(e, i + 1))));
    }

    // 5. Key Verdict Cards (Commands, Credentials, Logons, Exfil, IDS)
    const verdicts = (snap.answers || []).filter(a => a.label !== 'How it started');
    if (verdicts.length) {
      body.append(secHead('Key Verdicts', 'What ran, what leaked, what left'));
      body.append(h('div', {class: 'rp-verdicts'}, ...verdicts.map(v => {
        const chips = (v.episodes || []).filter(n => EP.has(n) && !hidden(EP.get(n)));
        return h('div', {class: `rp-verdict ${v.sev || 'info'}`},
          h('div', {class: 'rp-verdict-k'},
            h('span', {text: v.label}),
            chips.length ? h('span', {class: 'rp-chips'}, ...chips.map(n =>
              h('button', {class: 'rp-chip', text: n, onclick: () => select(n, 'link')}))) : null),
          h('div', {class: 'rp-verdict-v', text: v.text}));
      })));
    }

    // 6. Unlinked High-Priority & Standalone Signal Findings (never buried!)
    const unlinked = sigEps.filter(e => e.state === 'unlinked').sort((a, b) => {
      const sr = {high: 0, medium: 1, low: 2};
      return (sr[a.sev] ?? 2) - (sr[b.sev] ?? 2) || (a.t ?? 0) - (b.t ?? 0);
    });
    if (unlinked.length) {
      body.append(secHead('Unlinked Suspicious Activity', 'Not linked to the scenario — high severity first'));
      body.append(h('div', {class: 'rp-story'}, ...unlinked.map(e => episodeCard(e, null))));
    }

    // 7. Collapsed Suppressed / Baseline Drawer (Noise genuinely discarded from above!)
    if (baseEps.length) {
      const fold = h('details', {class: 'rp-fold', open: showBase() ? true : undefined},
        h('summary', {text: `Suppressed baseline & expected activity (${plural(baseEps.length, 'episode')} hidden from summary)`}),
        h('div', {class: 'rp-story'}, ...baseEps.map(e => episodeCard(e, null))));
      body.append(fold);
    }
  }

  function kpiCard(lbl, val, sub, extraCls, onClick) {
    return h('div', {class: 'rp-kpi' + (extraCls ? ' ' + extraCls : ''), onclick: onClick || undefined},
      h('div', {class: 'rp-kpi-lbl', text: lbl}),
      h('div', {class: 'rp-kpi-val', text: val}),
      h('div', {class: 'rp-kpi-sub', text: sub}));
  }

  function secHead(title, sub) {
    return h('div', {class: 'rp-sec-h'},
      h('h2', {text: title}),
      sub ? h('span', {class: 'sub', text: sub}) : null);
  }

  function episodeCard(e, stepNum) {
    const isExp = expandedEps.has(e.id);
    const cName = `rp-ep ${cls(e)}${sel === e.id ? ' ws-sel' : ''}${e.marked ? ' ws-marked' : ''}${inWindow(e) ? '' : ' ws-out'}`;

    const chips = h('div', {class: 'rp-chips'});
    if (e.link) {
      chips.append(h('button', {
        class: 'rp-chip proof', text: `↳ Follows ${e.link.to} via ${e.link.via.value}`,
        onclick: ev => { ev.stopPropagation(); select(e.link.to, 'link'); },
      }));
    }
    for (const cf of (e.confirms || [])) {
      chips.append(h('button', {
        class: 'rp-chip corr', text: `✓ Confirmed by ${cf.to} (${cf.source})`,
        onclick: ev => { ev.stopPropagation(); select(cf.to, 'link'); },
      }));
    }
    for (const ref of (e.creds || [])) {
      chips.append(h('button', {
        class: 'rp-chip cred', text: `🔑 ${ref} (Credentials)`,
        onclick: ev => { ev.stopPropagation(); switchReportTab('creds', 'cred-' + ref); },
      }));
    }
    for (const d of (e.drivers || []).slice(0, 3)) {
      chips.append(h('button', {
        class: 'rp-chip drv', text: `★ ${d.value} (${d.inn} ev)`,
        onclick: ev => { ev.stopPropagation(); focusEntityByValue(d.typ, d.value); },
      }));
    }
    for (const host of (e.hosts || []).slice(0, 3)) {
      chips.append(h('button', {
        class: 'rp-chip', text: `host: ${host}`,
        onclick: ev => { ev.stopPropagation(); focusEntityByValue('host', host); },
      }));
    }

    const card = h('article', {
      class: cName, 'data-ep': e.id, 'data-ep-card': e.id, id: e.id,
      onclick: ev => {
        if (ev.target.closest('button,a,summary,.rp-deep')) return;
        if (expandedEps.has(e.id) && sel === e.id) { expandedEps.delete(e.id); renderReport(); }
        else { expandedEps.add(e.id); select(e.id, 'report'); renderReport(); }
      },
      oncontextmenu: ev => epMenu(ev, e),
    },
      h('div', {class: 'rp-ep-top'},
        h('span', {class: 'rp-ep-num', text: stepNum != null ? `${stepNum}. ${e.id}` : e.id}),
        h('span', {class: `rp-sev ${e.sev}`, text: e.sev}),
        h('span', {class: 'rp-src', text: e.source}),
        e.marked ? h('span', {class: 'rp-sev low', text: 'MARKED BASELINE'}) : null,
        h('span', {class: 'rp-time', text: e.t1 && e.t1 !== e.t ? `${ft(e.t)} → ${ft(e.t1)}` : ft(e.t)})),
      h('div', {class: 'rp-ep-head', text: e.headline || e.what}),
      h('div', {class: 'rp-ep-sum', text: e.summary || e.what}),
      chips.childNodes.length ? chips : null,
      h('div', {class: 'rp-ep-actions'},
        h('button', {
          text: isExp ? '▴ Hide evidence' : '▾ Inspect evidence',
          onclick: ev => {
            ev.stopPropagation();
            if (expandedEps.has(e.id)) expandedEps.delete(e.id); else expandedEps.add(e.id);
            renderReport();
          },
        }),
        h('button', {text: 'Locate on Graph', onclick: ev => { ev.stopPropagation(); focusNode = epNodeId(e.id); drawCanvas(); select(e.id, 'report'); }}),
        h('button', {text: 'Zoom Timeline', onclick: ev => { ev.stopPropagation(); select(e.id, 'report'); $('#tl-peak').click(); }}),
        h('button', {
          text: e.marked ? 'Restore from Baseline' : 'Mark as Baseline',
          onclick: ev => { ev.stopPropagation(); mark(e, !e.marked); },
        }))
    );

    if (isExp) card.append(episodeDeepDive(e));
    return card;
  }

  function episodeDeepDive(e) {
    const box = h('div', {class: 'rp-deep'});
    const kv = h('dl', {class: 'rp-kv'});
    const addKV = (k, v) => { if (v) { kv.append(h('dt', {text: k}), h('dd', {text: v})); } };
    addKV('Window', e.t1 && e.t1 !== e.t ? `${ftFull(e.t)} to ${ftFull(e.t1)}` : ftFull(e.t));
    addKV('Volume', e.amount || '');
    addKV('Why anomalous', e.why || '');
    addKV('Key role', e.roles || '');
    addKV('Logons in window', e.logons_in || '');
    addKV('Other values', e.others_text || '');
    box.append(kv);

    // Drivers table
    if (e.drivers && e.drivers.length) {
      box.append(h('div', {class: 'rp-subbox'},
        h('h4', {text: `Activity Drivers (${e.drivers.length})`}),
        ...e.drivers.map(d => h('div', {class: 'rp-kind'},
          h('span', {class: 'rp-code', text: d.value}),
          ` (${d.typ}) · `,
          h('strong', {text: plural(d.inn, 'event') + ' in window'}),
          d.out ? `, ${d.out.toLocaleString()} outside across ${plural(d.out_hours, 'active hour')}` : ', 0 outside',
          d.new ? ' · FIRST SEEN' : ''))));
    }

    // Contextualized Semantic Event Kinds
    if (e.kinds && !Array.isArray(e.kinds) && e.kinds.old) {
      box.append(h('div', {class: 'rp-subbox'},
        h('h4', {text: 'Sample Events (Legacy Pull)'}),
        ...e.kinds.old.map(([t, raw]) => h('pre', {class: 'rp-pre', text: `${ftFull(t)}\n${raw}`}))));
    } else if (Array.isArray(e.kinds) && e.kinds.length) {
      const showAll = expandedKinds.has(e.id);
      const slice = showAll ? e.kinds : e.kinds.slice(0, 3);
      const kBox = h('div', {class: 'rp-subbox'},
        h('h4', {text: `Contextualized Event Kinds (${e.kinds.length})`}),
        ...slice.map(k => {
          const fam = [k.fam, k.action].filter(Boolean).join(' · ');
          const flds = Object.entries(k.fields || {});
          return h('div', {class: 'rp-kind'},
            h('div', {class: 'rp-kind-top'},
              h('strong', {text: plural(k.n, 'event')}),
              fam ? h('span', {class: 'rp-fam', text: fam}) : null,
              k.role ? h('span', {class: 'rp-sev low', text: `key as ${k.role}`}) : null,
              h('span', {class: 'rp-time', text: k.first === k.last ? ft(k.first) : `${ft(k.first)} → ${ft(k.last)}`})),
            h('div', {}, h('span', {class: 'rp-code', text: k.sig})),
            flds.length ? h('div', {class: 'rp-chips', style: 'margin-top:5px'},
              ...flds.map(([fk, fv]) => h('span', {class: 'rp-chip', text: `${fk}=${short(fv, 48)}`}))) : null,
            k.raw ? h('pre', {class: 'rp-pre', text: `${k.early ? '[pre-window example] ' : ''}${ftFull(k.t)}\n${k.raw}`}) : null);
        }));
      if (e.kinds.length > 3) {
        kBox.append(h('button', {
          style: 'margin-top:7px',
          text: showAll ? 'Show fewer event kinds' : `Show all ${e.kinds.length} event kinds (+${e.kinds.length - 3} more)`,
          onclick: () => {
            if (showAll) expandedKinds.delete(e.id); else expandedKinds.add(e.id);
            renderReport();
          },
        }));
      }
      box.append(kBox);
    }

    // Detections & Decoded Payloads
    if (e.det_items && e.det_items.length) {
      box.append(h('div', {class: 'rp-subbox'},
        h('h4', {text: `Detections & Decoded Evidence (${e.det_items.length})`}),
        ...e.det_items.map(d => {
          const dEl = h('div', {class: 'rp-det'},
            h('div', {class: 'rp-kind-top'},
              h('strong', {text: d.title}),
              h('span', {class: `rp-sev ${d.sev}`, text: d.sev}),
              d.phase_label ? h('span', {class: 'rp-tech', text: d.phase_label}) : null,
              h('span', {class: 'rp-time', text: d.amount})));
          if (d.patterns && d.patterns.length) {
            for (const g of d.patterns) {
              const txt = g.distinct === 1 && g.items.length ? g.items[0][0] : g.pattern;
              const pDiv = h('div', {class: 'rp-pat'},
                h('strong', {text: `${g.count.toLocaleString()}× `}),
                h('span', {class: 'rp-code', text: txt}),
                g.where ? ` ${g.where}` : '',
                g.distinct > 1 ? ` (${g.distinct.toLocaleString()} distinct payloads)` : '');
              if (g.items && g.items.length > 1 && !g.example) {
                pDiv.append(h('details', {style: 'margin-top:4px'},
                  h('summary', {text: `Show all ${g.items.length.toLocaleString()} payloads`}),
                  ...g.items.map(([p, c, t]) => h('div', {style: 'margin:3px 0'},
                    `${c}× (${ft(t)}): `, h('span', {class: 'rp-code', text: p})))));
              }
              dEl.append(pDiv);
            }
          } else if (d.detail) {
            dEl.append(h('div', {class: 'rp-pat', text: d.detail}));
          }
          if (d.map_href && !OFFLINE) {
            dEl.append(h('div', {class: 'rp-pat'},
              h('a', {href: d.map_href, target: '_blank', text: 'Open full payloads in Network Attack Map ↗'})));
          }
          if (d.recurring) {
            dEl.append(h('div', {class: 'rp-pat', text: `Recurs ${plural(d.recurring.more, 'more time')} (${plural(d.recurring.events, 'event')}, ${ft(d.recurring.t0)} → ${ft(d.recurring.t1)}).`}));
          }
          return dEl;
        })));
    }

    // Raw Masked Evidence (paged cleanly — zero silent caps!)
    if (e.events && e.events.length) {
      const limit = expandedEvents.get(e.id) || 0;
      const evBox = h('div', {class: 'rp-subbox'});
      evBox.append(h('h4', {text: `Raw Masked Events (${e.events.length.toLocaleString()})`}));
      if (limit === 0) {
        evBox.append(h('button', {
          text: `View raw masked events (${Math.min(20, e.events.length)} of ${e.events.length.toLocaleString()})`,
          onclick: () => { expandedEvents.set(e.id, 20); renderReport(); },
        }));
      } else {
        const shown = e.events.slice(0, limit);
        for (const [t, host, raw] of shown) {
          evBox.append(h('pre', {class: 'rp-pre', text: `${ftFull(t)} ${host}\n${raw}`}));
        }
        const ctrl = h('div', {class: 'rp-ep-actions'});
        if (limit < e.events.length) {
          ctrl.append(
            h('button', {text: `Load 50 more`, onclick: () => { expandedEvents.set(e.id, limit + 50); renderReport(); }}),
            h('button', {text: `Show all ${e.events.length.toLocaleString()}`, onclick: () => { expandedEvents.set(e.id, e.events.length); renderReport(); }}));
        }
        ctrl.append(h('button', {text: 'Collapse events', onclick: () => { expandedEvents.delete(e.id); renderReport(); }}));
        evBox.append(ctrl);
      }
      box.append(evBox);
    }

    return box;
  }

  function buildCredsTab(body) {
    body.append(h('div', {class: 'rp-banner alert'},
      h('div', {class: 'rp-banner-k', text: 'Verifiable Credential Triage'}),
      h('div', {class: 'rp-banner-v', text: 'Only values marked IN CLEAR are leaked credentials requiring rotation. Hashes, masks, placeholders and key IDs are listed for auditability. Clear-text values appear exclusively in this table.'})));
    const rows = creds.length ? creds : (snap.cred_nodes || []).map(c => ({...c, value: '(re-run report to populate clear values)', fields: [], raw: ''}));
    if (!rows.length) {
      body.append(h('p', {class: 'rp-note', text: 'No credential values were found in the pulled events.'}));
      return;
    }
    const tbl = h('table', {class: 'rp-table'},
      h('thead', {}, h('tr', {}, ...['Ref', 'Value', 'Verdict', 'Account', 'Disclosed In', 'Hosts / Sources', 'Episodes', 'Workbook Ref'].map(c => h('th', {text: c})))),
      h('tbody', {}, ...rows.map(r => {
        const isClear = r.verdict === 'in clear';
        const eps = r.steps || r.episodes || [];
        return h('tr', {id: 'cred-' + r.ref},
          h('td', {}, h('strong', {text: r.ref})),
          h('td', {}, h('span', {class: 'rp-code', text: r.value})),
          h('td', {}, h('span', {class: `rp-sev ${isClear ? 'high' : 'low'}`, text: r.verdict}),
            r.why ? h('div', {class: 'rp-note', style: 'margin:3px 0 0', text: r.why}) : null),
          h('td', {text: r.account || 'not named'}),
          h('td', {text: (r.channels || []).join(', ')}),
          h('td', {text: `${(r.hosts || []).join(', ') || 'no host'} · ${(r.sources || []).join(', ')}`}),
          h('td', {}, h('div', {class: 'rp-chips'}, ...eps.map(n =>
            h('button', {class: 'rp-chip', text: n, onclick: () => select(n, 'link')})))),
          h('td', {text: r.raw || ''}));
      })));
    body.append(h('div', {class: 'rp-table-wrap'}, tbl));
  }

  function buildLogonsTab(body) {
    const lg = snap.logons || {summary: '', rows: []};
    if (lg.summary) {
      body.append(h('div', {class: 'rp-banner'},
        h('div', {class: 'rp-banner-k', text: 'Authentication Overview'}),
        h('div', {class: 'rp-banner-v', text: lg.summary})));
    }
    if (!lg.rows || !lg.rows.length) {
      body.append(h('p', {class: 'rp-note', text: 'No authentication/logon events were read in this investigation.'}));
      return;
    }
    const tbl = h('table', {class: 'rp-table'},
      h('thead', {}, h('tr', {}, ...['Account', 'Host', 'OK', 'Failed', 'Locked', 'Logon Via', 'OS Users', 'Failure Codes', 'Success After Lockout', 'Sources', 'Span'].map(c => h('th', {text: c})))),
      h('tbody', {}, ...lg.rows.map(r => h('tr', {},
        h('td', {}, h('strong', {text: r.account})),
        h('td', {text: r.host}),
        h('td', {text: r.ok.toLocaleString()}),
        h('td', {}, r.bad > 0 ? h('span', {class: 'rp-sev medium', text: r.bad.toLocaleString()}) : '0'),
        h('td', {}, r.locked > 0 ? h('span', {class: 'rp-sev high', text: r.locked.toLocaleString()}) : '0'),
        h('td', {text: r.via}),
        h('td', {text: r.os_users}),
        h('td', {text: r.codes}),
        h('td', {}, r.after_lock != null ? h('span', {class: 'rp-sev high', text: ft(r.after_lock)}) : ''),
        h('td', {text: r.sources}),
        h('td', {text: `${ft(r.t0)} → ${ft(r.t1)}`})
      ))));
    body.append(h('div', {class: 'rp-table-wrap'}, tbl));
  }

  function activeIndicators() {
    if (!snap || !snap.indicators) return [];
    if (showBase()) return snap.indicators;
    return snap.indicators.map(row => {
      const kept = row.episodes.filter(n => EP.has(n) && !isNoise(EP.get(n)));
      return kept.length ? {...row, episodes: kept} : null;
    }).filter(Boolean);
  }

  function buildIndicatorsTab(body) {
    const inds = activeIndicators();
    body.append(secHead('Signal Indicators (IOCs & Pivots)',
      showBase() ? 'Showing all indicators including baseline' : 'Baseline-only indicators suppressed · click any value to locate on canvas'));
    if (inds.length) {
      const tbl = h('table', {class: 'rp-table'},
        h('thead', {}, h('tr', {}, ...['Episodes', 'Type', 'First Seen', 'Last Seen', 'Values'].map(c => h('th', {text: c})))),
        h('tbody', {}, ...inds.map(r => h('tr', {},
          h('td', {}, h('div', {class: 'rp-chips'}, ...r.episodes.map(n =>
            h('button', {class: 'rp-chip', text: n, onclick: () => select(n, 'link')})))),
          h('td', {}, h('span', {class: 'rp-src', text: r.typ})),
          h('td', {text: ft(r.first)}),
          h('td', {text: ft(r.last)}),
          h('td', {}, h('div', {class: 'rp-chips'}, ...r.values.map(v =>
            h('button', {class: 'rp-chip', text: v, onclick: () => focusEntityByValue(r.typ, v)}))))))));
      body.append(h('div', {class: 'rp-table-wrap'}, tbl));
    } else {
      body.append(h('p', {class: 'rp-note', text: 'No signal indicators beyond the key entities.'}));
    }

    // Prioritized Recommended Actions (dynamically filtered to active signal episodes!)
    const acts = (snap.actions || []).map(a => {
      const kept = showBase() ? a.episodes : a.episodes.filter(n => EP.has(n) && !isNoise(EP.get(n)));
      if (!kept.length) return null;
      const hosts = [...new Set(kept.flatMap(n => (EP.get(n)?.hosts || [])))].sort();
      return {...a, episodes: kept, hosts};
    }).filter(Boolean);

    body.append(secHead('Recommended Actions',
      showBase() ? 'Includes baseline phases' : 'Filtered to active signal episodes only'));
    if (acts.length) {
      for (const a of acts) {
        body.append(h('div', {class: 'rp-action-item'},
          h('div', {class: 'rp-action-head'},
            h('span', {class: 'rp-action-lbl', text: a.label}),
            a.tech ? h('span', {class: 'rp-tech', text: a.tech}) : null,
            ...a.episodes.map(n => h('button', {class: 'rp-chip', text: n, onclick: () => select(n, 'link')})),
            a.hosts.length ? h('span', {class: 'rp-note', style: 'margin:0', text: `on ${a.hosts.join(', ')}`}) : null),
          h('div', {style: 'font-size:12.5px;color:#cbd5e1', text: a.text})));
      }
    } else {
      body.append(h('p', {class: 'rp-note', text: 'No active actions required.'}));
    }

    // Scope & Criteria
    if (snap.scope && snap.scope.length) {
      body.append(h('details', {class: 'rp-fold'},
        h('summary', {text: `Scope, blind spots & analytical criteria (${snap.scope.length} items)`}),
        h('dl', {class: 'rp-kv'}, ...snap.scope.flatMap(x => [h('dt', {text: x.label}), h('dd', {text: x.text})]))));
    }
  }

  function focusEntityByValue(typ, val) {
    if (!snap) return;
    const low = String(val || '').toLowerCase();
    const en = snap.entities.find(x => String(x.value).toLowerCase() === low && (x.typ === typ || x.key));
    if (en) {
      pickEntity(en);
      const p = pos.get(entId(en));
      if (p) { vb.x = p.x - vb.w / 2; vb.y = p.y - vb.h / 2; setVB(); }
    }
  }

  // ------------------------------------------------------------------ Video-Editor Timeline (Dark NLE)
  const tlSvg = $('#tl-svg'), wrap = $('#tl-wrap'), tlTip = $('#tl-tip');
  const LBL = 186, LANE = 26, MASTER_H = 34, RUL = 24;
  let lanes = [];

  function tx(t) { const W = wrap.clientWidth || 800; return LBL + (t - tl.a) / Math.max(1, tl.b - tl.a) * (W - LBL - 14); }
  function tt(x) { const W = wrap.clientWidth || 800; return tl.a + (x - LBL) / Math.max(1, W - LBL - 14) * (tl.b - tl.a); }

  function showTip(ev, text) {
    if (!tlTip) return;
    const r = wrap.getBoundingClientRect();
    tlTip.textContent = text;
    tlTip.hidden = false;
    tlTip.style.left = Math.min(r.width - 260, Math.max(8, ev.clientX - r.left + 12)) + 'px';
    tlTip.style.top = Math.max(4, ev.clientY - r.top - 30) + 'px';
  }
  function hideTip() { if (tlTip) tlTip.hidden = true; }

  function drawTimeline() {
    if (!snap) { tlSvg.replaceChildren(); return; }
    const W = wrap.clientWidth || 800;
    const visEps = visibleEpisodes().filter(e => e.t != null);
    const first = {};
    visEps.forEach(e => { first[e.source] = Math.min(first[e.source] ?? Infinity, e.t); });
    const activeLanes = Object.keys(first).sort((a, b) => first[a] - first[b] || a.localeCompare(b));
    const quietLanes = Object.keys(snap.series || {}).filter(src => !(src in first)).sort();
    lanes = showQuietLanes ? activeLanes.concat(quietLanes) : activeLanes;

    const quietRow = quietLanes.length ? 1 : 0;
    const H = RUL + MASTER_H + (lanes.length + quietRow) * LANE + 10;
    tlSvg.setAttribute('height', H); tlSvg.setAttribute('viewBox', `0 0 ${W} ${H}`);
    const out = [];

    // 1. NLE Scrubber Ruler
    out.push(s('rect', {x: 0, y: 0, width: W, height: RUL, class: 'tl-ruler'}));
    for (let i = 0; i <= 6; i++) {
      const t = tl.a + (tl.b - tl.a) * i / 6, x = tx(t);
      out.push(s('line', {x1: x, x2: x, y1: RUL - 6, y2: H, stroke: '#1e293b'}));
      out.push(s('text', {x: Math.min(x + 4, W - 98), y: 15, class: 'tl-tick'}, ft(t)));
    }

    // 2. Pinned Master Track: Attack Scenario & Causal Links
    out.push(s('rect', {x: 0, y: RUL, width: W, height: MASTER_H, class: 'lane-master-bg'}));
    out.push(s('text', {x: 10, y: RUL + 21, class: 'lane-lbl master'}, 'Attack Scenario'));
    for (const l of snap.links) {
      if (l.kind === 'corr') continue;
      const a = EP.get(l.from), b = EP.get(l.to);
      if (!a || !b || hidden(a) || hidden(b) || a.t == null || b.t == null) continue;
      const x1 = tx(a.t), x2 = tx(b.t);
      if (Math.max(x1, x2) < LBL || Math.min(x1, x2) > W) continue;
      const mx = (x1 + x2) / 2, my = RUL + 4;
      out.push(s('path', {
        d: `M${x1},${RUL + 19} Q${mx},${my} ${x2},${RUL + 19}`,
        fill: 'none', stroke: l.kind === 'link' ? '#ef4444' : '#f97316', 'stroke-width': 1.4, opacity: 0.75,
      }));
    }
    for (const e of visEps) {
      if (e.t < tl.a || e.t > tl.b) continue;
      const x = tx(e.t), [, stroke] = STATE[cls(e)];
      const dot = s('circle', {
        cx: x, cy: RUL + 19, r: e.sev === 'high' ? 6 : 4.5,
        fill: stroke, stroke: sel === e.id ? '#38bdf8' : '#0b1220', 'stroke-width': sel === e.id ? 2.5 : 1.5,
        class: `tl-ep${sel === e.id ? ' sel' : ''}${inWindow(e) ? '' : ' out'}`, 'data-ep': e.id,
      });
      dot.addEventListener('pointerenter', ev => showTip(ev, `${e.id} · ${ft(e.t)} · ${e.source}: ${e.headline || e.what}`));
      dot.addEventListener('pointerleave', hideTip);
      dot.addEventListener('click', ev => { ev.stopPropagation(); select(e.id, 'timeline'); });
      out.push(dot);
    }

    // 3. Per-Source Activity Swimlanes
    const baseY = RUL + MASTER_H;
    lanes.forEach((src, i) => {
      const y = baseY + i * LANE;
      if (i % 2) out.push(s('rect', {x: 0, y, width: W, height: LANE, class: 'lane-bg'}));
      out.push(s('text', {x: 10, y: y + 17, class: 'lane-lbl'}, short(src, 26)));
      const ser = (snap.series && snap.series[src]) || [];
      const top = Math.max(0, ...ser.map(r => r[1]));
      const bw = Math.max(2, tx(tl.a + 3600) - tx(tl.a));
      for (const [hr, n] of ser) {
        if (hr + 3600 < tl.a || hr > tl.b || !top) continue;
        const hh = Math.max(2, (LANE - 6) * Math.log1p(n) / Math.log1p(top));
        const r = s('rect', {x: tx(hr), y: y + LANE - 2 - hh, width: bw, height: hh, fill: '#334155', rx: 1});
        r.addEventListener('pointerenter', ev => showTip(ev, `${src} · ${plural(n, 'event')} · ${ft(hr)}`));
        r.addEventListener('pointerleave', hideTip);
        out.push(r);
      }
    });

    // Quiet sources toggle row
    if (quietLanes.length) {
      const y = baseY + lanes.length * LANE;
      out.push(s('rect', {x: 0, y, width: W, height: LANE, fill: '#0d1526'}));
      const qt = s('text', {x: 10, y: y + 17, class: 'lane-lbl quiet'},
        `${showQuietLanes ? '▾ Hide' : '▸ Show'} ${plural(quietLanes.length, 'quiet source')} (no active anomalies)`);
      qt.addEventListener('click', () => { showQuietLanes = !showQuietLanes; drawTimeline(); });
      out.push(qt);
    }

    // 4. Playhead Shaded Window
    if (ph != null) {
      const a = $('#tl-mode').value === 'cum' ? tl.a : ph - +$('#tl-width').value;
      const xA = Math.max(LBL, tx(a)), xB = Math.max(xA, tx(ph));
      out.push(s('rect', {x: xA, y: RUL, width: Math.max(0, xB - xA), height: H - RUL, class: 'tl-win'}));
    }

    // 5. Episode Peak Bands on Source Lanes
    for (const e of visEps) {
      const i = lanes.indexOf(e.source); if (i < 0) continue;
      const t1 = e.t1 ?? e.t;
      if (t1 < tl.a || e.t > tl.b) continue;
      const y = baseY + i * LANE, x0 = Math.max(LBL, tx(e.t)), w = Math.max(8, tx(t1) - x0);
      const [fill, stroke] = STATE[cls(e)];
      const r = s('rect', {
        x: x0, y: y + 4, width: w, height: LANE - 8, rx: 3, fill, stroke,
        class: `tl-ep${sel === e.id ? ' sel' : ''}${inWindow(e) ? '' : ' out'}`, 'data-ep': e.id,
      });
      r.addEventListener('pointerenter', ev => showTip(ev, `${e.id} · ${ft(e.t)} · ${e.headline || e.what}`));
      r.addEventListener('pointerleave', hideTip);
      r.addEventListener('click', ev => { ev.stopPropagation(); select(e.id, 'timeline'); });
      r.addEventListener('contextmenu', ev => epMenu(ev, e));
      out.push(r);
      out.push(s('text', {x: x0 + w + 4, y: y + 17, class: 'tl-tick', 'pointer-events': 'none'}, e.id));
    }

    // 6. Playhead Line & Handle
    if (ph != null) {
      const px = tx(ph);
      out.push(s('line', {x1: px, x2: px, y1: 0, y2: H, class: 'tl-ph'}));
      out.push(s('polygon', {points: `${px - 6},0 ${px + 6},0 ${px},10`, fill: '#38bdf8', 'pointer-events': 'none'}));
    }
    out.push(s('line', {x1: LBL, x2: LBL, y1: 0, y2: H, stroke: '#243147'}));
    out.push(s('line', {x1: 0, x2: W, y1: RUL + MASTER_H, y2: RUL + MASTER_H, stroke: '#243147'}));
    tlSvg.replaceChildren(...out);
    $('#tl-at').textContent = ph == null
      ? `${ft(tl.a)} → ${ft(tl.b)}`
      : `▶ ${ft(ph)} (${visEps.filter(inWindow).length}/${visEps.length} active)`;
  }

  function setPh(t) {
    ph = t == null ? null : Math.max(snap.period[0] ?? t, Math.min(snap.period[1] ?? t, t));
    drawTimeline(); drawCanvas(); updateReportSync();
  }
  function zoomTo(a, b) {
    const [p0, p1] = snap.period || [a, b];
    tl.a = Math.max(p0 ?? a, a); tl.b = Math.min(p1 ?? b, b);
    if (tl.b - tl.a < 300) { const m = (tl.a + tl.b) / 2; tl.a = m - 150; tl.b = m + 150; }
    drawTimeline();
  }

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
    const a0 = tl.a, b0 = tl.b, W = Math.max(1, (wrap.clientWidth || 800) - LBL - 14);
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

  // Play / Pause / Prev / Next
  let raf = null, lastT = 0;
  function stop() { playing = false; cancelAnimationFrame(raf); $('#tl-play').textContent = '▶ Play'; $('#tl-play').classList.remove('on'); }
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
    $('#tl-play').textContent = '⏸ Pause'; $('#tl-play').classList.add('on');
    raf = requestAnimationFrame(frame);
  });
  $('#tl-step').addEventListener('click', () => {
    if (!snap) return;
    stop();
    const at = ph ?? -Infinity;
    const next = visibleEpisodes().find(e => e.t != null && e.t > at);
    if (!next) return;
    if (next.t > tl.b || next.t < tl.a) { const w = tl.b - tl.a; tl.a = next.t - w / 4; tl.b = tl.a + w; }
    setPh(next.t); select(next.id, 'timeline');
  });
  $('#tl-prev').addEventListener('click', () => {
    if (!snap) return;
    stop();
    const at = ph ?? Infinity;
    const prev = [...visibleEpisodes()].reverse().find(e => e.t != null && e.t < at);
    if (!prev) return;
    if (prev.t > tl.b || prev.t < tl.a) { const w = tl.b - tl.a; tl.a = prev.t - w / 4; tl.b = tl.a + w; }
    setPh(prev.t); select(prev.id, 'timeline');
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

  // ------------------------------------------------------------------ Context Menus, Baseline & Splunk Actions
  const menu = $('#ws-menu');
  function openMenu(ev, items) {
    ev.preventDefault(); ev.stopPropagation();
    menu.replaceChildren(...items.map(([label, fn]) =>
      fn ? h('div', {text: label, onclick: () => { closeMenu(); fn(); }}) : h('div', {class: 't', text: label})));
    menu.hidden = false;
    menu.style.left = Math.min(ev.clientX, innerWidth - 250) + 'px';
    menu.style.top = Math.min(ev.clientY, innerHeight - 180) + 'px';
  }
  function closeMenu() { menu.hidden = true; }
  addEventListener('click', ev => { if (!menu.contains(ev.target)) closeMenu(); });
  addEventListener('keydown', ev => {
    if (ev.key === 'Escape') {
      closeMenu();
      $('#ws-drawer').hidden = true;
      if (dropPop) dropPop.hidden = true;
    }
  });

  function epMenu(ev, e) {
    openMenu(ev, [
      [`${e.id} · ${e.source}`],
      ['Inspect in Attack Report', () => { expandedEps.add(e.id); select(e.id, 'menu'); }],
      ['Focus connected neighborhood', () => { focusNode = epNodeId(e.id); drawCanvas(); }],
      ['Zoom timeline to peak', () => { select(e.id, 'menu'); $('#tl-peak').click(); }],
      e.marked ? ['Unmark: restore to signal', () => mark(e, false)] : ['Mark as baseline/expected', () => mark(e, true)],
    ]);
  }
  function entMenu(ev, en) {
    const items = [[`${en.key ? 'Key entity' : en.typ.toUpperCase()} · ${short(en.value, 28)}`]];
    items.push(['Focus connected neighborhood', () => pickEntity(en)]);
    if (en.key) {
      if (!OFFLINE) items.push(['Drop this key entity…', () => dropKey(en.value)]);
    } else {
      if (!OFFLINE) items.push(['Transform: Expand in Splunk (add as key)', () => addKey(en.value)]);
      const eps = (en.episodes || []).map(n => EP.get(n)).filter(Boolean);
      const on = eps.some(e => !e.marked);
      if (eps.length) {
        items.push([on ? `Mark ${plural(eps.length, 'episode')} as baseline` : `Restore ${plural(eps.length, 'episode')}`, () => mark(eps, on)]);
      }
    }
    openMenu(ev, items);
  }

  async function mark(es, on) {
    es = [].concat(es).filter(e => Boolean(e.marked) !== on);
    if (!es.length) return;
    if (OFFLINE) {
      es.forEach(e => { e.marked = on; });
      layout(); drawCanvas(); drawTimeline(); renderReport(); drawerCount();
      return;
    }
    try {
      for (const e of es) await api(`${base}/workspace/baseline`, {key: e.key, on});
      await load(true);
    } catch (err) {
      status('Could not mark ' + es.map(e => e.id).join(', ') + ': ' + err.message);
    }
  }

  async function addKey(v) {
    if (OFFLINE) return;
    v = String(v || '').trim();
    if (!v) return;
    try {
      await api(`${base}/entities`, {values: [v]});
      status(`Expanding ${v} in Splunk — canvas updates live as logs arrive`);
      pollUntil = Date.now() + 15000; schedule();
    } catch (err) {
      pendingNodes.delete(v.toLowerCase());
      drawCanvas();
      status('Could not expand ' + v + ': ' + err.message);
    }
  }
  async function dropKey(v) {
    if (OFFLINE) return;
    try {
      const r = await apiC(`${base}/entities`, {values: [v]}, 'DELETE');
      if (!r) return;
      status(`Dropping ${v} — re-analysing investigation…`);
      pollUntil = Date.now() + 15000; schedule();
    } catch (err) { status('Could not drop ' + v + ': ' + err.message); }
  }

  const addBtn = $('#ws-add'), addInp = $('#ws-add-value');
  if (addBtn && addInp) {
    addBtn.addEventListener('click', () => {
      const val = addInp.value.trim();
      if (!val) return;
      addInp.value = '';
      dropEntityAt(val, 'keyword', vb.x + vb.w * 0.35, vb.y + vb.h * 0.45);
    });
    addInp.addEventListener('keydown', ev => { if (ev.key === 'Enter') addBtn.click(); });
  }

  // Layout switcher, filter, relayout, baseline drawer
  const setMode = m => {
    mode = m;
    $('#ws-mode-maltego').classList.toggle('on', m === 'maltego');
    $('#ws-mode-flow').classList.toggle('on', m === 'flow');
    pinned.clear();
    layout(); drawCanvas(); fit();
  };
  $('#ws-mode-maltego').addEventListener('click', () => setMode('maltego'));
  $('#ws-mode-flow').addEventListener('click', () => setMode('flow'));
  $('#ws-relayout').addEventListener('click', () => { pinned.clear(); focusNode = null; hideInspector(); layout(); drawCanvas(); fit(); });
  $('#ws-fit').addEventListener('click', fit);
  $('#ws-show-base').addEventListener('change', () => { if (snap) { layout(); drawCanvas(); drawTimeline(); renderReport(); fit(); } });
  const flt = $('#ws-filter');
  if (flt) flt.addEventListener('input', () => { filterQ = flt.value.trim().toLowerCase(); drawCanvas(); });

  function drawerCount() {
    const n = snap ? snap.episodes.filter(e => e.marked).length : 0;
    $('#ws-marked').textContent = `Baseline (${n})`;
    if (!$('#ws-drawer').hidden) drawer();
  }
  function drawer() {
    const d = $('#ws-drawer'), list = snap ? snap.episodes.filter(e => e.marked) : [];
    d.replaceChildren(
      h('h3', {text: 'Episodes marked as baseline/expected'}),
      ...(list.length ? list.map(e => h('div', {class: 'row'},
        h('span', {text: `${e.id} ${ft(e.t)} · ${e.source}: ${e.headline || e.what}`}),
        h('button', {text: 'Restore', onclick: () => mark(e, false)})))
        : [h('p', {class: 'rp-note', text: 'Nothing marked manually. Right-click any episode or entity to silence expected noise.'})]),
      h('div', {class: 'row'}, h('span'), h('button', {text: 'Close', onclick: () => { d.hidden = true; }})));
  }
  $('#ws-marked').addEventListener('click', () => { const d = $('#ws-drawer'); d.hidden = !d.hidden; if (!d.hidden) drawer(); });

  // ------------------------------------------------------------------ Resizable 50/50 & Timeline Splitters
  const grid = $('#ws-grid'), ws = $('#ws');
  try {
    const k = JSON.parse(localStorage.getItem('ws-split') || '{}');
    if (k.left) ws.style.setProperty('--left', k.left);
    if (k.tlh) ws.style.setProperty('--tlh', k.tlh);
  } catch (_) { /* defaults */ }
  function splitter(el, onMove) {
    el.addEventListener('pointerdown', ev => {
      ev.preventDefault(); el.classList.add('drag');
      const mv = e2 => onMove(e2, grid.getBoundingClientRect());
      const up = () => {
        el.classList.remove('drag');
        removeEventListener('pointermove', mv); removeEventListener('pointerup', up);
        try { localStorage.setItem('ws-split', JSON.stringify({left: ws.style.getPropertyValue('--left'), tlh: ws.style.getPropertyValue('--tlh')})); } catch (_) {}
        drawTimeline();
      };
      addEventListener('pointermove', mv); addEventListener('pointerup', up);
    });
  }
  splitter($('#ws-vsplit'), (ev, r) => ws.style.setProperty('--left', Math.round(Math.max(.22, Math.min(.78, (ev.clientX - r.left) / r.width)) * 1000) / 10 + '%'));
  splitter($('#ws-hsplit'), (ev, r) => ws.style.setProperty('--tlh', Math.round(Math.max(100, Math.min(r.height * .72, r.bottom - ev.clientY))) + 'px'));
  if (typeof ResizeObserver !== 'undefined') new ResizeObserver(() => drawTimeline()).observe(wrap);

  // Boot
  const invEl = $('#ws-inv'); if (invEl) invEl.textContent = D.name;
  const exEl = $('#ws-export'); if (exEl) exEl.href = `${base}/workspace/export`;
  const exBook = $('#ws-export-book'); if (exBook) exBook.href = `${base}/workspace/export?what=workbook`;
  initPalette();
  load(true).then(() => fit());
})();
