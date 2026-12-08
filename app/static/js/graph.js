/* Splunktego canvas (G5): the investigation's facts graph, fed by "changes since N" while transforms run.
   Every value from the logs goes into the page with textContent or as an attribute value, never as HTML. */
(() => {
  'use strict';
  const D = JSON.parse(document.getElementById('gx-data').textContent);
  const $ = s => document.querySelector(s);
  const NS = 'http://www.w3.org/2000/svg';
  const COLORS = {ip: '#2f5bd3', cidr: '#5b7fe0', host: '#0f8a5f', account: '#c2410c', email: '#b45309', domain: '#7b2fd3',
                  url: '#a21caf', hash: '#475569', process: '#0e7490', file: '#64748b', cluster: '#94a3b8'};
  const KINDS = D.kinds;
  const FAST = 2000, SLOW = 30000;
  const base = `/api/inv/${encodeURIComponent(D.slug)}`;

  // ------------------------------------------------------------------ small helpers
  function h(tag, attrs = {}, ...kids) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === 'text') e.textContent = v; else if (k.startsWith('on')) e.addEventListener(k.slice(2), v); else e.setAttribute(k, v);
    }
    kids.forEach(k => k != null && e.append(k));
    return e;
  }
  function s(tag, attrs = {}) { const e = document.createElementNS(NS, tag); for (const k in attrs) e.setAttribute(k, attrs[k]); return e; }
  const key = (kind, k) => kind + '\u0000' + k;
  const short = v => { v = String(v ?? ''); return v.length > 42 ? v.slice(0, 40) + '…' : v; };
  const ft = t => t == null ? '' : new Date(t * 1000).toISOString().replace('T', ' ').slice(0, 19) + 'Z';
  async function api(url, body) {
    const opt = body === undefined ? {} : {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)};
    const r = await fetch(url, opt);
    const data = (r.headers.get('content-type') || '').includes('json') ? await r.json() : null;
    if (!r.ok) throw new Error((data && data.message) || `HTTP ${r.status}`);
    return data;
  }
  function status(msg) { $('#gx-status').textContent = msg; }

  // ------------------------------------------------------------------ state
  const N = new Map();   // key -> node {kind, key, x, y, el, lbl, edges:Set}
  const E = new Map();   // relation id (or 'c:'+cluster) -> edge {a, b, count, el}
  let version = 0, running = false, selected = null, timer = null;

  // ------------------------------------------------------------------ svg, pan and zoom
  const svg = $('#gx-svg'), root = s('g'), gE = s('g'), gN = s('g');
  root.append(gE, gN); svg.append(root);
  let view = {x: 0, y: 0, k: 1};
  const applyView = () => root.setAttribute('transform', `translate(${view.x},${view.y}) scale(${view.k})`);
  function center() { view = {x: svg.clientWidth / 2, y: svg.clientHeight / 2, k: 1}; applyView(); }
  function fit() {
    const b = gN.getBBox(), W = svg.clientWidth, H = svg.clientHeight;
    if (!b.width) return;
    const k = Math.min(W / (b.width + 80), H / (b.height + 80), 2.5);
    view = {k, x: W / 2 - (b.x + b.width / 2) * k, y: H / 2 - (b.y + b.height / 2) * k}; applyView();
  }
  svg.addEventListener('wheel', e => {
    e.preventDefault();
    const r = svg.getBoundingClientRect(), mx = e.clientX - r.left, my = e.clientY - r.top, f = e.deltaY < 0 ? 1.15 : 1 / 1.15;
    view.x = mx - (mx - view.x) * f; view.y = my - (my - view.y) * f; view.k *= f; applyView();
  }, {passive: false});
  let drag = null;
  svg.addEventListener('mousedown', e => {
    if (e.button !== 0) return;
    const g = e.target.closest('.gx-node');
    drag = {node: g ? g.__n : null, x: e.clientX, y: e.clientY, moved: false};
    if (!g) svg.classList.add('drag');
  });
  window.addEventListener('mousemove', e => {
    if (!drag) return;
    const dx = e.clientX - drag.x, dy = e.clientY - drag.y;
    if (Math.abs(dx) + Math.abs(dy) > 2) drag.moved = true;
    drag.x = e.clientX; drag.y = e.clientY;
    if (drag.node) { drag.node.x += dx / view.k; drag.node.y += dy / view.k; placeNode(drag.node); }
    else { view.x += dx; view.y += dy; applyView(); }
  });
  window.addEventListener('mouseup', () => {
    if (drag && drag.node && !drag.moved) select(drag.node);
    drag = null; svg.classList.remove('drag');
  });
  svg.addEventListener('contextmenu', e => {
    const g = e.target.closest('.gx-node');
    if (!g || g.__n.cluster) return;
    e.preventDefault(); menu(g.__n, e);
  });
  document.addEventListener('click', e => { if (!e.target.closest('#gx-menu')) $('#gx-menu').hidden = true; });

  // ------------------------------------------------------------------ nodes and edges
  const radius = n => n.cluster ? 9 + Math.min(10, Math.log10(n.size + 1) * 3) : 6 + Math.min(7, Math.log2(n.edges.size + 1));
  function addNode(kind, k, cluster) {
    const id = cluster ? 'c:' + cluster.cluster : key(kind, k);
    let n = N.get(id);
    if (n) return n;
    n = {id, kind, key: k, edges: new Set(), x: NaN, y: NaN, fresh: true, seats: 0};
    if (cluster) Object.assign(n, {cluster: cluster.cluster, size: cluster.size, of: cluster.of, hubs: cluster.hubs, shown: 0});
    const g = s('g', {class: 'gx-node new'});
    n.circle = s('circle', {fill: COLORS[cluster ? 'cluster' : kind] || '#999', stroke: '#fff', 'stroke-width': 1});
    n.lbl = s('text', {y: 4});
    g.append(n.circle, n.lbl); g.__n = n; n.el = g; gN.append(g);
    N.set(id, n); label(n);
    return n;
  }
  function label(n) {
    n.lbl.textContent = n.cluster ? `${n.size - n.shown} more ${n.kind}` : short(n.key);
    const r = radius(n); n.circle.setAttribute('r', r); n.lbl.setAttribute('x', r + 3);
  }
  function addEdge(id, a, b, count) {
    let e = E.get(id);
    if (!e) {
      e = {id, a, b, el: s('line', {class: 'gx-edge', 'stroke-linecap': 'round'})};
      gE.append(e.el); E.set(id, e); a.edges.add(e); b.edges.add(e);
    }
    e.count = count;
    e.el.setAttribute('stroke-width', (0.6 + Math.log10(count + 1) * 1.3).toFixed(2));
    return e;
  }
  function removeEdge(e) {
    e.el.remove(); E.delete(e.id); e.a.edges.delete(e); e.b.edges.delete(e);
    for (const n of [e.a, e.b]) if (!n.edges.size && !n.keep) removeNode(n);
  }
  function removeNode(n) { [...n.edges].forEach(removeEdge); n.el.remove(); N.delete(n.id); if (selected === n) select(null); }
  function placeNode(n) {
    n.el.setAttribute('transform', `translate(${n.x},${n.y})`);
    n.edges.forEach(e => { e.el.setAttribute('x1', e.a.x); e.el.setAttribute('y1', e.a.y); e.el.setAttribute('x2', e.b.x); e.el.setAttribute('y2', e.b.y); });
  }

  // new nodes start next to a placed neighbour and settle among their neighbours; placed nodes never move
  const origin = {seats: 0};
  function settle(fresh) {
    if (!fresh.length) return;
    const all = [...N.values()], cell = 120, K = 60;
    // new nodes of one placed anchor go on a sunflower spiral around it (evenly spaced however many arrive);
    // each keeps its spiral distance as its spring length, so the relaxation below only resolves overlaps
    for (const n of fresh) {
      const nb = [...n.edges].map(e => e.a === n ? e.b : e.a).find(m => !isNaN(m.x) && !fresh.includes(m));
      const host = nb || origin, off = host.seats++;                     // later batches continue the spiral
      const a = off * 2.39996 + (nb ? 0 : Math.random()), r = (nb ? 90 : 30) + 24 * Math.sqrt(off);
      n.x = (nb ? nb.x : 0) + Math.cos(a) * r; n.y = (nb ? nb.y : 0) + Math.sin(a) * r; n.rest = nb ? r : K * 1.6;
    }
    for (let it = 0; it < 80; it++) {
      const grid = new Map();
      all.forEach(m => { const c = Math.floor(m.x / cell) + ',' + Math.floor(m.y / cell); (grid.get(c) || grid.set(c, []).get(c)).push(m); });
      const temp = 20 * (1 - it / 80) + 1;
      for (const n of fresh) {
        let dx = 0, dy = 0;
        const gx = Math.floor(n.x / cell), gy = Math.floor(n.y / cell);
        for (let i = -1; i <= 1; i++) for (let j = -1; j <= 1; j++) for (const m of grid.get((gx + i) + ',' + (gy + j)) || []) {
          if (m === n) continue;
          let ex = n.x - m.x, ey = n.y - m.y, d2 = ex * ex + ey * ey;
          if (d2 < 0.01) { ex = Math.random(); ey = Math.random(); d2 = 1; }
          const d = Math.sqrt(d2); if (d >= cell) continue;      // fades to 0 at one cell: the 3x3 window sees all of it
          const f = K * K / d * (1 - d / cell); dx += ex / d * f; dy += ey / d * f;
        }
        n.edges.forEach(e => {
          const m = e.a === n ? e.b : e.a; const ex = n.x - m.x, ey = n.y - m.y, d = Math.sqrt(ex * ex + ey * ey) || 1, f = (d - n.rest) * 0.5;
          dx -= ex / d * f; dy -= ey / d * f;
        });
        const d = Math.sqrt(dx * dx + dy * dy) || 1, m = Math.min(d, temp);
        n.x += dx / d * m; n.y += dy / d * m;
      }
    }
    fresh.forEach(n => { placeNode(n); setTimeout(() => n.el.classList.remove('new'), 1700); n.fresh = false; });
    N.forEach(n => n.edges.size && placeNode(n));
  }

  // ------------------------------------------------------------------ the change feed
  function apply(g) {
    const fresh = [];
    const touch = n => { if (n.fresh && !fresh.includes(n)) fresh.push(n); return n; };
    for (const e of g.entities) touch(addNode(e.kind, e.key)).keep = true;
    for (const r of g.relations) {
      const old = E.get(r.id);
      if (!r.count) { if (old) removeEdge(old); continue; }
      const a = touch(addNode(r.src[0], r.src[1])), b = touch(addNode(r.dst[0], r.dst[1]));
      addEdge(r.id, a, b, r.count);
    }
    for (const c of g.clusters) {
      const hubs = (c.hubs || [c.of]).map(x => touch(addNode(x[0], x[1])));
      const n = touch(addNode(c.kind, null, c));
      n.size = c.size; label(n);
      hubs.forEach((hub, i) => addEdge('c:' + c.cluster + ':' + i, hub, n, c.size));
      // values already drawn as nodes of their own, linked to exactly these hubs, now belong to the cluster
      const ends = m => new Set([...m.edges].map(e => e.a === m ? e.b : e.a));
      [...hubs[0].edges].forEach(e => {
        const m = e.a === hubs[0] ? e.b : e.a;
        if (m.cluster || m.member || m.kind !== c.kind) return;
        const o = ends(m);
        if (o.size === hubs.length && hubs.every(x => o.has(x))) removeNode(m);
      });
    }
    N.forEach(n => { if (!n.cluster) label(n); });
    const firstDraw = version === 0 && fresh.length;
    settle(fresh);
    version = g.version;
    if (firstDraw) fit();
    $('#gx-empty').hidden = N.size > 0;
    $('#gx-import').hidden = !g.importable;
    $('#gx-empty').textContent = g.importable
      ? 'This case has entity-mapper searches from Release 1. Import them above to see them here (their files are kept).'
      : 'No facts yet. Type a value above and run a transform.';
    find();
  }
  function reset() { [...N.values()].forEach(removeNode); version = 0; origin.seats = 0; }

  async function poll() {
    clearTimeout(timer);
    if (document.hidden) return;                     // resumes on visibilitychange
    let wasRunning = running;
    try {
      const r = await fetch(`${base}/graph?since=${version}`, {headers: version ? {'If-None-Match': `"${version}"`} : {}});
      running = r.headers.get('X-Graph-Running') === '1';
      if (r.status === 200) apply(await r.json());
      else if (r.status !== 304) { const d = await r.json().catch(() => ({})); status(d.message || `HTTP ${r.status}`); }
      if (wasRunning && !running) { reset(); apply(await api(`${base}/graph?since=0`)); }   // job ended: whole graph once
      status(running ? 'searching Splunk… new facts appear as each window arrives' : `${N.size} nodes · up to date`);
    } catch (e) { status('offline: ' + e.message); }
    timer = setTimeout(poll, running ? FAST : SLOW);
  }
  document.addEventListener('visibilitychange', () => { if (!document.hidden) poll(); });

  // ------------------------------------------------------------------ transforms
  const TR = {};
  async function transformsFor(kind) { return TR[kind] || (TR[kind] = await api(`/api/transforms?kind=${encodeURIComponent(kind)}`)); }
  async function run(kind, k, item) {
    try {
      await api(`${base}/transform`, item.steps ? {kind, key: k, machine: item.name} : {kind, key: k, transform: item.name});
      status(`started: ${item.label} on ${k}`); running = true; poll();
    } catch (e) { status(e.message); }
  }
  async function menu(n, ev) {
    const m = $('#gx-menu'); m.replaceChildren(h('div', {class: 't', text: `${n.kind} ${short(n.key)}`}));
    const r = $('#gx-stage').getBoundingClientRect();
    m.style.left = (ev.clientX - r.left) + 'px'; m.style.top = (ev.clientY - r.top) + 'px'; m.hidden = false;
    try {
      const t = await transformsFor(n.kind);
      for (const [title, list] of [['Transforms', t.transforms], ['Machines', t.machines]]) {
        if (!list.length) continue;
        m.append(h('div', {class: 't', text: title}));
        list.forEach(x => m.append(h('div', {class: 'i', text: x.label, onclick: () => { m.hidden = true; run(n.kind, n.key, x); }})));
      }
    } catch (e) { m.append(h('div', {class: 't', text: e.message})); }
  }

  // ------------------------------------------------------------------ side panel
  function splunkUrl(spl, earliest, latest) {
    const i = D.instance; if (!i.base || !spl) return null;
    const u = new URL(`${i.base}/${i.locale || 'en-US'}/app/${i.app || 'search'}/search`);
    u.searchParams.set('q', 'search ' + spl);
    if (earliest != null) u.searchParams.set('earliest', earliest);
    if (latest != null) u.searchParams.set('latest', latest);
    return u.href;
  }
  function provRow(p) {
    const box = h('div', {class: 'gx-prov'});
    box.append(h('div', {text: `${p.count} event(s) · ${p.sourcetype || '?'} in ${p.idx || '?'} · ${ft(p.first)} → ${ft(p.last)} · parser ${p.parser}`}));
    if (p.excerpt) box.append(h('pre', {text: p.excerpt}));
    const url = splunkUrl(p.spl, p.earliest, p.latest);
    if (url) box.append(h('a', {href: url, target: '_blank', rel: 'noopener noreferrer', text: 'Open this window in Splunk'}));
    return box;
  }
  function relRow(r, me) {
    const row = h('div', {class: 'gx-rel'});
    const head = h('div', {class: 'head'}, h('span', {class: 'gx-dot', style: `background:${COLORS[r.kind] || '#999'}`}),
      h('span', {text: `${r.dir === 'out' ? '→' : '←'} ${r.rel} ${r.kind} ${r.key}`}), h('span', {class: 'n', text: r.count}));
    head.addEventListener('click', () => { const n = N.get(key(r.kind, r.key)); if (n) select(n); });
    row.append(head);
    (r.provenance || []).forEach(p => row.append(provRow(p)));
    return row;
  }
  async function select(n) {
    if (selected) selected.el.classList.remove('sel');
    selected = n;
    const side = $('#gx-side');
    if (!n) { side.replaceChildren(help()); return; }
    n.el.classList.add('sel');
    side.replaceChildren(h('h2', {text: n.cluster ? `${n.size} ${n.kind} values` : n.key}),
      h('span', {class: 'gx-tag', text: n.cluster ? 'cluster' : n.kind}));
    if (n.cluster) return clusterPanel(n, side);
    const list = h('div'); side.append(h('h3', {text: 'Relations, most events first'}), list);
    let off = 0;
    const more = h('button', {class: 'gx-more', text: 'More'});
    async function page() {
      try {
        const d = await api(`${base}/graph/node?kind=${encodeURIComponent(n.kind)}&key=${encodeURIComponent(n.key)}&offset=${off}&limit=50`);
        if (off === 0) side.querySelector('h2').after(h('div', {class: 'gx-prov', text: `${d.node.degree} relation(s)`}));
        d.relations.forEach(r => list.append(relRow(r, n)));
        off += d.relations.length;
        more.hidden = off >= d.node.degree;
      } catch (e) { list.append(h('div', {text: e.message})); more.hidden = true; }
    }
    more.addEventListener('click', page); side.append(more); page();
  }
  async function clusterPanel(n, side) {
    const hubs = n.hubs || [n.of], named = hubs.map(x => `${x[0]} ${x[1]}`).join(', ');
    side.append(h('div', {class: 'gx-prov', text: `Values linked to ${hubs.length > 1 ? 'all of ' : ''}${named} and to nothing else. Add them to the canvas 50 at a time, or read the list.`}));
    const list = h('div'); let off = 0;
    const add = h('button', {class: 'gx-more primary', text: 'Show next 50 on the canvas'});
    const more = h('button', {class: 'gx-more', text: 'More in the list'});
    async function page(draw) {
      const d = await api(`${base}/graph/cluster/${encodeURIComponent(n.cluster)}?offset=${draw ? n.shown : off}&limit=50`);
      if (draw) {
        const fresh = [];
        d.members.forEach(m => {
          const x = addNode(m.kind, m.key); x.member = true;
          (m.rels || [{rel_id: m.rel_id, hub: n.of, count: m.count}]).forEach(r => {
            const hub = N.get(key(r.hub[0], r.hub[1]));
            if (hub) addEdge(r.rel_id, hub, x, r.count);
          });
          if (x.fresh) fresh.push(x);
        });
        n.shown += d.members.length; label(n); settle(fresh);
        add.hidden = n.shown >= d.size;
      } else {
        d.members.forEach(m => list.append(h('div', {class: 'gx-rel'}, h('div', {class: 'head'},
          h('span', {text: `${m.rel} ${m.key}`}), h('span', {class: 'n', text: m.count})))));
        off += d.members.length; more.hidden = off >= d.size;
      }
    }
    add.addEventListener('click', () => page(true).catch(e => status(e.message)));
    more.addEventListener('click', () => page(false).catch(e => status(e.message)));
    add.hidden = n.shown >= n.size;
    side.append(add, h('h3', {text: 'Members, most events first'}), list, more);
    page(false).catch(e => status(e.message));
  }
  function help() {
    return h('div', {class: 'gx-prov'},
      h('p', {text: 'Type a value above and run a transform on it, or right-click an entity on the canvas.'}),
      h('p', {text: 'Searches run newest window first: the latest facts appear within seconds, older ones keep arriving. Raw events are read once and dropped; the graph keeps what they proved and where.'}));
  }

  // ------------------------------------------------------------------ toolbar
  function find() {
    const q = $('#gx-find').value.trim().toLowerCase();
    N.forEach(n => n.el.classList.toggle('dim', !!q && !String(n.key ?? '').toLowerCase().includes(q)));
    E.forEach(e => e.el.classList.toggle('dim', e.a.el.classList.contains('dim') || e.b.el.classList.contains('dim')));
  }
  async function fillRun() {
    const kind = $('#gx-kind').value, sel = $('#gx-run');
    try {
      const t = await transformsFor(kind);
      sel.replaceChildren(...t.transforms.map(x => h('option', {value: 't:' + x.name, text: x.label})),
                          ...t.machines.map(x => h('option', {value: 'm:' + x.name, text: 'Machine: ' + x.label})));
    } catch (e) { status(e.message); }
  }
  KINDS.forEach(k => $('#gx-kind').append(h('option', {value: k, text: k})));
  $('#gx-kind').addEventListener('change', fillRun);
  $('#gx-go').addEventListener('click', async () => {
    const kind = $('#gx-kind').value, v = $('#gx-value').value.trim(), pick = $('#gx-run').value;
    if (!v || !pick) return;
    const t = await transformsFor(kind), [type, name] = [pick[0], pick.slice(2)];
    const item = (type === 'm' ? t.machines : t.transforms).find(x => x.name === name);
    if (item) run(kind, v, item);
  });
  $('#gx-find').addEventListener('input', find);
  $('#gx-fit').addEventListener('click', fit);
  $('#gx-import').addEventListener('click', async () => {
    try {
      await api(`${base}/graph/import`, {});
      $('#gx-import').hidden = true; status('importing the entity-mapper searches…'); running = true; poll();
    } catch (e) { status(e.message); }
  });
  $('#gx-export').href = `${base}/graph/export`;
  $('#gx-export-san').href = `${base}/graph/export?sanitize=1`;
  $('#gx-inv').textContent = D.name;
  $('#gx-legend').replaceChildren(...KINDS.map(k => h('span', {}, h('span', {class: 'gx-dot', style: `background:${COLORS[k]}`}), k)));
  center(); select(null); fillRun(); poll();
})();
