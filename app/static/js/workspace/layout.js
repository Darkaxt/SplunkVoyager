/* Workspace script, part layout: Graph layout presets and the canvas camera and geometry. Load order: pages.WS_JS. */
"use strict";
  // ── Pure-JS Graph Layout Engine (5 OGI-inspired presets) ───────────────────
  function runLayout(preset, animateFit, ignoreTime) {
    S.layout = preset || "force";
    const sel = $("#ws-layout");
    if (sel && sel.value !== S.layout) sel.value = S.layout;

    const { vis, visEdges } = getVisibleSet({ ignoreTime: Boolean(ignoreTime) });
    const active = S.nodes.filter((n) => vis.has(n.id));
    if (!active.length) return;

    const GOLDEN = Math.PI * (3 - Math.sqrt(5));
    const setP = (id, x, y) => {
      if (S.pinned.has(id) && S.pos.has(id)) return;
      S.pos.set(id, { x, y });
    };

    if (S.layout === "sources") {
      // Balanced Concentric Entity + Log Source Hub
      const gKey = active.filter((n) => n.layer === "key");
      const gSrc = active.filter((n) => n.layer === "source");
      const gEnt = active.filter((n) => n.layer === "entity");
      const gCred = active.filter((n) => n.layer === "cred");

      const placeRing = (group, baseR, maxPerRing) => {
        if (!group.length) return baseR;
        const per = maxPerRing || 36;
        const subRings = Math.max(1, Math.ceil(group.length / per));
        let maxR = baseR;
        for (let sr = 0; sr < subRings; sr++) {
          const slice = group.slice(sr * per, (sr + 1) * per);
          const r = baseR + sr * 96;
          maxR = Math.max(maxR, r);
          const offset = (sr % 2) * (Math.PI / Math.max(1, slice.length));
          slice.forEach((n, i) => {
            const a = (i / slice.length) * Math.PI * 2 - Math.PI / 2 + offset;
            setP(n.id, Math.cos(a) * r, Math.sin(a) * r);
          });
        }
        return maxR;
      };

      const r0 = gKey.length <= 1 ? 0 : Math.max(70, Math.min(140, gKey.length * 32));
      placeRing(gKey, r0, 14);
      let rNext = r0 + 210;
      if (gEnt.length) rNext = placeRing(gEnt, rNext, 24) + 190;
      if (gCred.length) rNext = placeRing(gCred, rNext, 24) + 170;
      if (gSrc.length) placeRing(gSrc, rNext, 24);
    } else if (S.layout === "flow") {
      // Chronological left-to-right Attack Flow (Layered)
      const byTime = [...active].sort((a, b) => (a.t0 || 0) - (b.t0 || 0));
      const cols = Math.max(3, Math.min(8, Math.ceil(Math.sqrt(byTime.length)) + 1));
      const buckets = Array.from({ length: cols }, () => []);
      byTime.forEach((n, i) => {
        const c = n.layer === "key" ? 0 : Math.min(cols - 1, Math.floor((i / Math.max(1, byTime.length)) * cols));
        buckets[c].push(n);
      });
      buckets.forEach((col, ci) => {
        const x = (ci - (cols - 1) / 2) * 270;
        col.forEach((n, ri) => {
          const y = (ri - (col.length - 1) / 2) * 110;
          setP(n.id, x, y);
        });
      });
    } else if (S.layout === "concentric") {
      const sorted = [...active].sort((a, b) => b.deg - a.deg);
      sorted.forEach((n, i) => {
        if (i === 0) { setP(n.id, 0, 0); return; }
        const ring = Math.ceil((Math.sqrt(1 + 4 * i / 3) - 1) / 2);
        const r = ring * 165;
        const a = i * GOLDEN;
        setP(n.id, Math.cos(a) * r, Math.sin(a) * r);
      });
    } else if (S.layout === "types") {
      const kindOrder = ["key", "ip", "account", "cred", "host", "domain", "url", "source", "keyword"];
      const cols = kindOrder.map((k) => active.filter((n) => (k === "key" ? n.layer === "key" : (n.layer !== "key" && (n.kind === k || n.layer === k)))))
        .filter((g) => g.length);
      cols.forEach((col, ci) => {
        const x = (ci - (cols.length - 1) / 2) * 280;
        col.forEach((n, ri) => {
          const y = (ri - (col.length - 1) / 2) * 96;
          setP(n.id, x, y);
        });
      });
    } else {
      // Component-aware compact Force-directed layout:
      // lays out each connected component tightly so nodes never scatter across empty space,
      // then packs components in a balanced 2D shelf with any isolated nodes neatly aligned underneath.
      const actEdges = visEdges.length ? visEdges : S.edges.filter((e) => vis.has(e.from) && vis.has(e.to));
      const compAdj = new Map();
      for (const n of active) compAdj.set(n.id, new Set());
      for (const e of actEdges) {
        if (compAdj.has(e.from) && compAdj.has(e.to)) {
          compAdj.get(e.from).add(e.to);
          compAdj.get(e.to).add(e.from);
        }
      }
      const seenComp = new Set();
      const components = [];
      const isolated = [];
      for (const n of active) {
        if (seenComp.has(n.id)) continue;
        if (!compAdj.get(n.id).size) {
          seenComp.add(n.id);
          isolated.push(n);
          continue;
        }
        const comp = [];
        const qComp = [n.id];
        seenComp.add(n.id);
        while (qComp.length) {
          const cur = qComp.shift();
          comp.push(S.nodeMap.get(cur));
          for (const nb of compAdj.get(cur)) {
            if (!seenComp.has(nb)) { seenComp.add(nb); qComp.push(nb); }
          }
        }
        components.push(comp);
      }
      components.sort((a, b) => b.length - a.length);

      const packed = [];
      for (const comp of components) {
        const M = comp.length;
        const compIds = new Set(comp.map((n) => n.id));
        const cEdges = actEdges.filter((e) => compIds.has(e.from) && compIds.has(e.to));
        const local = new Map();
        comp.forEach((n, i) => {
          const r = M <= 2 ? (i === 0 ? -75 : 75) : (55 * Math.sqrt(i + 1));
          const a = M <= 2 ? 0 : (i * GOLDEN);
          local.set(n.id, { x: M <= 2 ? r : Math.cos(a) * r, y: M <= 2 ? 0 : Math.sin(a) * r });
        });

        const k = Math.max(105, Math.min(170, 105 + Math.sqrt(M) * 14));
        const maxR = Math.max(220, Math.sqrt(M) * k * 1.15);
        const iters = M <= 2 ? 40 : (M > 140 ? 100 : 180);
        const disp = new Map();
        const tLayoutStart = (typeof performance !== "undefined" && performance.now) ? performance.now() : Date.now();
        const useGrid = M > 250;
        const cellSize = k * 2.0;

        for (let it = 0; it < iters; it++) {
          if (it > 0 && it % 5 === 0) {
            const nowMs = (typeof performance !== "undefined" && performance.now) ? performance.now() : Date.now();
            if (nowMs - tLayoutStart > 400) break;
          }
          const temp = (1 - it / iters) * (k * 0.65);
          for (const n of comp) disp.set(n.id, { x: 0, y: 0 });
          if (useGrid) {
            const grid = new Map();
            for (let i = 0; i < M; i++) {
              const u = comp[i], pu = local.get(u.id);
              const gx = Math.floor(pu.x / cellSize), gy = Math.floor(pu.y / cellSize);
              const key = gx + "," + gy;
              let bucket = grid.get(key);
              if (!bucket) { bucket = []; grid.set(key, bucket); }
              bucket.push(i);
            }
            for (let i = 0; i < M; i++) {
              const u = comp[i], pu = local.get(u.id), du = disp.get(u.id);
              const gx = Math.floor(pu.x / cellSize), gy = Math.floor(pu.y / cellSize);
              for (let ox = -1; ox <= 1; ox++) {
                for (let oy = -1; oy <= 1; oy++) {
                  const bucket = grid.get((gx + ox) + "," + (gy + oy));
                  if (!bucket) continue;
                  for (let bi = 0; bi < bucket.length; bi++) {
                    const j = bucket[bi];
                    if (j <= i) continue;
                    const v = comp[j], pv = local.get(v.id), dv = disp.get(v.id);
                    const dx = pu.x - pv.x, dy = pu.y - pv.y;
                    const dist = Math.hypot(dx, dy) || 0.01;
                    const minD = (u.r + v.r) * 2.8;
                    const f = (k * k) / dist * (dist < minD ? 2.0 : 0.72);
                    const fx = (dx / dist) * f, fy = (dy / dist) * f;
                    du.x += fx; du.y += fy;
                    dv.x -= fx; dv.y -= fy;
                  }
                }
              }
            }
          } else {
            for (let i = 0; i < M; i++) {
              const u = comp[i], pu = local.get(u.id), du = disp.get(u.id);
              for (let j = i + 1; j < M; j++) {
                const v = comp[j], pv = local.get(v.id), dv = disp.get(v.id);
                const dx = pu.x - pv.x, dy = pu.y - pv.y;
                const dist = Math.hypot(dx, dy) || 0.01;
                const minD = (u.r + v.r) * 2.8;
                const f = (k * k) / dist * (dist < minD ? 2.0 : 0.72);
                const fx = (dx / dist) * f, fy = (dy / dist) * f;
                du.x += fx; du.y += fy;
                dv.x -= fx; dv.y -= fy;
                // Gentle same-source cohesion so entities from the same log source form tidy zones
                if (u.primarySource && u.primarySource === v.primarySource && dist > k * 0.9) {
                  const pull = (dist - k * 0.9) * 0.12;
                  du.x -= (dx / dist) * pull; du.y -= (dy / dist) * pull;
                  dv.x += (dx / dist) * pull; dv.y += (dy / dist) * pull;
                }
              }
            }
          }
          for (const e of cEdges) {
            const pu = local.get(e.from), pv = local.get(e.to);
            if (!pu || !pv) continue;
            const du = disp.get(e.from), dv = disp.get(e.to);
            const dx = pu.x - pv.x, dy = pu.y - pv.y;
            const dist = Math.hypot(dx, dy) || 0.01;
            const ideal = e.hard ? k * 0.62 : k * 0.88;
            const f = (dist * dist) / ideal;
            const strength = e.hard ? 0.65 : 0.42;
            const fx = (dx / dist) * f * strength, fy = (dy / dist) * f * strength;
            du.x -= fx; du.y -= fy;
            dv.x += fx; dv.y += fy;
          }
          for (const n of comp) {
            const p = local.get(n.id), d = disp.get(n.id);
            const grav = n.layer === "key" ? 0.16 : 0.10;
            d.x -= p.x * grav;
            d.y -= p.y * grav;
            const mag = Math.hypot(d.x, d.y) || 0.01;
            const step = Math.min(mag, temp);
            p.x += (d.x / mag) * step;
            p.y += (d.y / mag) * step;
            const rad = Math.hypot(p.x, p.y);
            if (rad > maxR) { p.x = (p.x / rad) * maxR; p.y = (p.y / rad) * maxR; }
          }
        }

        // Normalize component bounding box & orient horizontally
        let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
        for (const n of comp) {
          const p = local.get(n.id);
          minX = Math.min(minX, p.x); maxX = Math.max(maxX, p.x);
          minY = Math.min(minY, p.y); maxY = Math.max(maxY, p.y);
        }
        if ((maxY - minY) > (maxX - minX) * 1.15) {
          minX = Infinity; maxX = -Infinity; minY = Infinity; maxY = -Infinity;
          for (const n of comp) {
            const p = local.get(n.id);
            const ox = p.x; p.x = p.y; p.y = -ox;
            minX = Math.min(minX, p.x); maxX = Math.max(maxX, p.x);
            minY = Math.min(minY, p.y); maxY = Math.max(maxY, p.y);
          }
        }
        const bw = Math.max(120, (maxX - minX) + 120);
        const bh = Math.max(100, (maxY - minY) + 100);
        for (const n of comp) {
          const p = local.get(n.id);
          p.x -= minX - 60;
          p.y -= minY - 50;
        }
        packed.push({ comp, local, w: bw, h: bh });
      }

      // Pack multi-node components tightly beside the main component (no wasted empty corners)
      const gap = 64;
      const totalArea = packed.reduce((acc, b) => acc + b.w * b.h, 0);
      const rowTarget = Math.max(760, Math.sqrt(totalArea) * 1.48);
      let rx = 0, ry = 0, rowH = 0;
      for (const box of packed) {
        if (rx > 0 && rx + box.w > rowTarget) {
          rx = 0;
          ry += rowH + gap;
          rowH = 0;
        }
        for (const n of box.comp) {
          const p = box.local.get(n.id);
          setP(n.id, rx + p.x, ry + p.y);
        }
        rx += box.w + gap;
        rowH = Math.max(rowH, box.h);
      }

      // Place any isolated (degree-0) nodes neatly in a tight grid underneath (never blasted into space)
      if (isolated.length) {
        const cols = Math.min(6, Math.max(2, Math.ceil(Math.sqrt(isolated.length * 1.5))));
        const startY = packed.length ? (ry + rowH + gap) : 0;
        isolated.forEach((n, i) => {
          const ci = i % cols, ri = Math.floor(i / cols);
          setP(n.id, ci * 150, startY + ri * 105);
        });
      }

      // Center whole active graph around (0, 0)
      let gMinX = Infinity, gMaxX = -Infinity, gMinY = Infinity, gMaxY = -Infinity;
      for (const n of active) {
        const p = S.pos.get(n.id);
        if (!p) continue;
        gMinX = Math.min(gMinX, p.x); gMaxX = Math.max(gMaxX, p.x);
        gMinY = Math.min(gMinY, p.y); gMaxY = Math.max(gMaxY, p.y);
      }
      const gcx = (gMinX + gMaxX) / 2, gcy = (gMinY + gMaxY) / 2;
      for (const n of active) {
        if (S.pinned.has(n.id)) continue;
        const p = S.pos.get(n.id);
        if (p) { p.x -= gcx; p.y -= gcy; }
      }
    }

    savePositions();
    // buildGraph's callers draw once after installing the camera and filters.
    if (animateFit !== false) fitGraph();
  }

  // ── Canvas 2D Camera & Geometry ────────────────────────────────────────────
  function canvasSize() {
    const c = $("#ws-graph");
    if (!c) return { w: 800, h: 500 };
    const r = c.parentElement.getBoundingClientRect();
    return { w: Math.max(100, r.width), h: Math.max(100, r.height) };
  }

  function worldToScreen(wx, wy) {
    const { w, h } = canvasSize();
    return { x: (wx - S.cam.x) * S.cam.z + w / 2, y: (wy - S.cam.y) * S.cam.z + h / 2 };
  }

  function screenToWorld(sx, sy) {
    const { w, h } = canvasSize();
    return { x: (sx - w / 2) / S.cam.z + S.cam.x, y: (sy - h / 2) / S.cam.z + S.cam.y };
  }

  function fitGraph() {
    const { vis } = getVisibleSet();
    const list = S.nodes.filter((n) => vis.has(n.id));
    if (!list.length) {
      S.cam = { x: 0, y: 0, z: 1 };
      renderCanvas();
      return;
    }
    let x0 = Infinity, x1 = -Infinity, y0 = Infinity, y1 = -Infinity;
    for (const n of list) {
      const p = S.pos.get(n.id);
      if (!p) continue;
      x0 = Math.min(x0, p.x - n.r - 68);
      x1 = Math.max(x1, p.x + n.r + 68);
      y0 = Math.min(y0, p.y - n.r - 48);
      y1 = Math.max(y1, p.y + n.r + 68);
    }
    const { w, h } = canvasSize();
    const bw = Math.max(140, x1 - x0), bh = Math.max(140, y1 - y0);
    S.cam.x = (x0 + x1) / 2;
    S.cam.y = (y0 + y1) / 2;
    S.cam.z = Math.max(0.02, Math.min(1.5, Math.min((w - 72) / bw, (h - 72) / bh)));
    S.hasCamera = true;
    renderCanvas();
  }

  function panToNode(id) {
    const p = S.pos.get(id);
    if (!p) return;
    S.cam.x = p.x;
    S.cam.y = p.y;
    if (S.cam.z < 0.75) S.cam.z = 0.95;
    renderCanvas();
  }

