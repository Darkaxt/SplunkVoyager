/* Workspace script, part canvas: The canvas render loop, hit testing, selection with cross-pane sync and pointer interactions. Load order: pages.WS_JS. */
"use strict";
  // ── Main Canvas 2D Render Loop (Curved Severity Links + Concrete Entity Nodes) ──
  function renderCanvas() {
    const canvas = $("#ws-graph");
    if (!canvas) return;
    const { w, h } = canvasSize();
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
    }
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    // Subtle background dot grid
    const step = Math.max(24, 48 * S.cam.z);
    if (step >= 18) {
      const ox = ((w / 2 - S.cam.x * S.cam.z) % step + step) % step;
      const oy = ((h / 2 - S.cam.y * S.cam.z) % step + step) % step;
      ctx.fillStyle = "rgba(148, 163, 184, 0.11)";
      for (let gx = ox; gx < w; gx += step) {
        for (let gy = oy; gy < h; gy += step) {
          ctx.fillRect(gx, gy, 1.3, 1.3);
        }
      }
    }

    const { vis, visEdges, focusSet, focusEdges } = getVisibleSet();
    const hasEdgeSel = Boolean(S.selectedEdgeId || S.selectedEpId);
    const selHighlight = (S.selected.size > 0 || hasEdgeSel) && S.fadeUnselected;

    // Determine highlighted nodes & edges (including full path back to the Main Anchor when a node is clicked!)
    const hlNodes = new Set(S.selected);
    const hlEdges = new Set();
    const selPath = (S.primaryId && S.selected.size === 1) ? findPathToMainAnchor(S.primaryId) : null;
    if (S.selected.size > 0) {
      for (const e of visEdges) {
        if (S.selected.has(e.from) || S.selected.has(e.to)) {
          hlEdges.add(e.id);
          hlNodes.add(e.from);
          hlNodes.add(e.to);
        }
      }
    }
    if (selPath && selPath.hops && selPath.hops.length) {
      const hopPairs = new Set();
      for (const h of selPath.hops) {
        const u = resolveChainNodePos(h.from_id, h.from);
        const v = resolveChainNodePos(h.to_id, h.to);
        if (u) hlNodes.add(u.id);
        if (v) hlNodes.add(v.id);
        if (u && v) {
          hopPairs.add(u.id + "|" + v.id);
          hopPairs.add(v.id + "|" + u.id);
        }
      }
      for (const e of visEdges) {
        if (hopPairs.has(e.from + "|" + e.to)) hlEdges.add(e.id);
      }
    }
    if (S.selectedEdgeId) {
      hlEdges.add(S.selectedEdgeId);
      const se = visEdges.find((x) => x.id === S.selectedEdgeId) || S.edgeMap.get(S.selectedEdgeId);
      if (se) { hlNodes.add(se.from); hlNodes.add(se.to); }
    }
    if (S.selectedEpId) {
      for (const e of visEdges) {
        if ((e.episodes || []).includes(S.selectedEpId)) {
          hlEdges.add(e.id);
          hlNodes.add(e.from);
          hlNodes.add(e.to);
        }
      }
    }

    const activeIds = new Set();
    for (const id of vis) {
      if (focusSet && !focusSet.has(id)) continue;
      activeIds.add(id);
    }

    const stats = $("#ws-graph-stats");
    if (stats) {
      let txt = activeIds.size + " entities · " + visEdges.length + " links";
      if (S.selectedEdgeId) txt += " · 1 link selected";
      else if (S.selected.size) txt += " · " + S.selected.size + " selected";
      stats.textContent = txt;
    }
    renderDensityBar(activeIds.size, visEdges.length);
    const resetBtn = $("#ws-reset-view");
    if (resetBtn) resetBtn.hidden = !(S.focusMode > 0 || S.search || S.tl.playhead !== null || S.hidden.size > 0 || S.chainOnly || S.expandedNodes.size > 0);

    // 0. Draw Log Source Areas behind edges & nodes
    drawSourceAreas(ctx, vis, focusSet);

    // 1. Draw Curved Severity-Colored Semantic Links & Record Geometry for Hit-Testing
    const dense = visEdges.length > 90;
    const rendered = [];
    const edgeLabelQueue = [];
    let hoveredEdgeGeom = null;

    ctx.save();
    for (const e of visEdges) {
      const pu = S.pos.get(e.from), pv = S.pos.get(e.to);
      if (!pu || !pv) continue;
      const a = worldToScreen(pu.x, pu.y), b = worldToScreen(pv.x, pv.y);
      const u = S.nodeMap.get(e.from), v = S.nodeMap.get(e.to);

      const dx = b.x - a.x, dy = b.y - a.y;
      const dist = Math.hypot(dx, dy) || 1;
      const ru = u.r * S.cam.z + 3, rv = v.r * S.cam.z + 6;
      if (dist <= ru + rv) continue;

      const ux = dx / dist, uy = dy / dist;
      const nx = -uy, ny = ux;
      const curveScale = Math.min(1.45, Math.max(0.65, S.cam.z));
      const off = (e.curveOffset || 0) * curveScale;
      const cx = (a.x + b.x) / 2 + nx * off;
      const cy = (a.y + b.y) / 2 + ny * off;

      // Clip curve endpoints cleanly to source & target node rims along curve tangents
      const t0x = cx - a.x, t0y = cy - a.y;
      const t0d = Math.hypot(t0x, t0y) || 1;
      const sx = a.x + (t0x / t0d) * ru, sy = a.y + (t0y / t0d) * ru;

      const t1x = b.x - cx, t1y = b.y - cy;
      const t1d = Math.hypot(t1x, t1y) || 1;
      const ex = b.x - (t1x / t1d) * rv, ey = b.y - (t1y / t1d) * rv;

      // Quadratic Bezier midpoint at t = 0.5
      const mx = 0.25 * sx + 0.5 * cx + 0.25 * ex;
      const my = 0.25 * sy + 0.5 * cy + 0.25 * ey;

      const inFocus = (!focusSet || (focusSet.has(e.from) && focusSet.has(e.to))) && (!focusEdges || focusEdges.has(e.id));
      const isSelEdge = S.selectedEdgeId === e.id || (S.selectedEpId && (e.episodes || []).includes(S.selectedEpId));
      const isHovEdge = S.hoverEdgeId === e.id;
      const touched = isSelEdge || isHovEdge || hlEdges.has(e.id) || S.hoverId === e.from || S.hoverId === e.to;

      let alpha = e.hard ? 0.94 : (e.sev === "high" ? 0.86 : (e.sev === "medium" ? 0.78 : (dense ? 0.26 : 0.52)));
      if (!inFocus) alpha = 0.05;
      else if (selHighlight && !touched) alpha = dense ? 0.06 : 0.12;
      else if (touched) alpha = 1;

      const strokeCol = edgeColor(e);
      const baseW = e.hard ? 2.8 : (e.sev === "high" ? 2.2 : (e.sev === "medium" ? 1.85 : 1.35));
      const lw = (isSelEdge || isHovEdge) ? baseW + 1.1 : (touched ? baseW + 0.5 : baseW);

      // Glow halo for hard User↔Password links or selected/hovered links
      if ((isSelEdge || isHovEdge || e.hard) && alpha > 0.3) {
        ctx.save();
        ctx.beginPath();
        ctx.moveTo(sx, sy);
        ctx.quadraticCurveTo(cx, cy, ex, ey);
        ctx.strokeStyle = (isSelEdge || isHovEdge) ? "rgba(34, 211, 238, 0.38)" : "rgba(192, 132, 252, 0.26)";
        ctx.lineWidth = lw + 4.5;
        ctx.setLineDash([]);
        ctx.stroke();
        ctx.restore();
      }

      ctx.strokeStyle = strokeCol;
      ctx.globalAlpha = alpha;
      ctx.lineWidth = lw;
      if (!e.hard && (e.cat === "change" || e.cat === "source")) ctx.setLineDash([5, 4]);
      else ctx.setLineDash([]);

      ctx.beginPath();
      ctx.moveTo(sx, sy);
      ctx.quadraticCurveTo(cx, cy, ex, ey);
      ctx.stroke();

      // Arrowhead aligned to end tangent
      const ang = Math.atan2(ey - cy, ex - cx);
      const al = Math.max(6, Math.min(10, (e.hard ? 8.5 : 7.5) * Math.max(0.8, S.cam.z)));
      ctx.fillStyle = strokeCol;
      ctx.beginPath();
      ctx.moveTo(ex, ey);
      ctx.lineTo(ex - al * Math.cos(ang - 0.42), ey - al * Math.sin(ang - 0.42));
      ctx.lineTo(ex - al * Math.cos(ang + 0.42), ey - al * Math.sin(ang + 0.42));
      ctx.closePath();
      ctx.fill();

      const geom = { e, sx, sy, cx, cy, ex, ey, mx, my, box: null };
      rendered.push(geom);
      if (isHovEdge) hoveredEdgeGeom = geom;

      if (S.showEdgeLabels && e.label && alpha > 0.25 && (touched || !dense || e.hard || e.sev === "high" || S.cam.z >= 0.72)) {
        const prio = isSelEdge ? 0 : (isHovEdge ? 1 : (e.hard ? 2 : (e.sev === "high" ? 3 : (e.sev === "medium" ? 4 : 5))));
        edgeLabelQueue.push({ geom, isSelEdge, isHovEdge, prio, strokeCol });
      }
    }
    ctx.restore();
    S.renderedEdges = rendered;

    // 1b. Draw Time-Consistent Compromise Chain Overlay (or Selected Node -> Main Anchor Path!)
    drawCompromiseChains(ctx, vis, selPath);

    // 2. Draw Concrete Entity Nodes + Record Node Boxes so Labels Never Cover Nodes
    let hoveredNode = null;
    const nodeLabelQueue = [];
    const nodeBoxes = [];
    for (const n of S.nodes) {
      if (!vis.has(n.id)) continue;
      const p = S.pos.get(n.id);
      if (!p) continue;
      const sp = worldToScreen(p.x, p.y);
      const r = Math.max(5, n.r * S.cam.z);
      if (sp.x < -80 || sp.x > w + 80 || sp.y < -80 || sp.y > h + 80) continue;
      nodeBoxes.push({ x0: sp.x - r - 3, y0: sp.y - r - 3, x1: sp.x + r + 3, y1: sp.y + r + 3 });

      const isSel = S.selected.has(n.id);
      const isHov = S.hoverId === n.id;
      const inFocus = !focusSet || focusSet.has(n.id);
      const dim = !inFocus || (selHighlight && !hlNodes.has(n.id));
      if (isHov) hoveredNode = { n, sp, r };

      ctx.save();
      ctx.globalAlpha = dim ? 0.14 : 1;

      if (!dim && (n.sev === "high" || n.layer === "key" || isSel || (hasEdgeSel && hlNodes.has(n.id)))) {
        ctx.beginPath();
        ctx.arc(sp.x, sp.y, r + (isSel ? 6 : 4), 0, Math.PI * 2);
        ctx.fillStyle = isSel ? "rgba(34, 211, 238, 0.28)" :
          (n.kind === "cred" ? "rgba(192, 132, 252, 0.25)" :
            (n.layer === "key" ? "rgba(34, 211, 238, 0.18)" : "rgba(239, 68, 68, 0.22)"));
        ctx.fill();
      }

      ctx.beginPath();
      if (n.layer === "source") {
        for (let k = 0; k < 6; k++) {
          const a = (Math.PI / 3) * k - Math.PI / 6;
          const hx = sp.x + Math.cos(a) * (r * 1.08), hy = sp.y + Math.sin(a) * (r * 1.08);
          if (k === 0) ctx.moveTo(hx, hy); else ctx.lineTo(hx, hy);
        }
        ctx.closePath();
      } else {
        ctx.arc(sp.x, sp.y, r, 0, Math.PI * 2);
      }
      ctx.fillStyle = n.color;
      ctx.fill();

      ctx.lineWidth = isSel ? 2.6 : (isHov ? 2.2 : 1.5);
      ctx.strokeStyle = isSel ? "#ffffff" : (isHov ? "#e2e8f0" : "#0b0e17");
      ctx.stroke();

      if (r >= 9) drawIcon(ctx, n.icon, sp.x, sp.y, r);

      if (S.pinned.has(n.id)) {
        ctx.beginPath();
        ctx.arc(sp.x + r * 0.72, sp.y - r * 0.72, 3.5, 0, Math.PI * 2);
        ctx.fillStyle = "#f8fafc";
        ctx.fill();
        ctx.strokeStyle = "#0b0e17";
        ctx.lineWidth = 1;
        ctx.stroke();
      }

      if (!isHov && !dim) {
        const prio = isSel ? 0 : (n.layer === "key" ? 1 : (n.sev === "high" ? 2 : 3));
        nodeLabelQueue.push({ n, sp, r, isSel, prio });
      }
      ctx.restore();
    }

    // 2b. Collision-Free Node Labels (always highest readability)
    nodeLabelQueue.sort((a, b) => a.prio - b.prio || b.n.deg - a.n.deg);
    const placed = [];
    const overlaps = (box, arr) => arr.some((b) => !(box.x1 < b.x0 || box.x0 > b.x1 || box.y1 < b.y0 || box.y0 > b.y1));
    for (const item of nodeLabelQueue) {
      const { n, sp, r, isSel } = item;
      ctx.font = (n.layer === "key" || isSel ? "600 " : "500 ") + "12px system-ui, -apple-system, sans-serif";
      const lbl = truncMid(n.label, 30);
      const tw = ctx.measureText(lbl).width;
      // Place centered beneath node so edge labels between nodes have clean horizontal room
      const bx = sp.x - tw / 2 - 5, by = sp.y + r + 5;
      const bw = tw + 10, bh = 17;
      const box = { x0: bx, y0: by, x1: bx + bw, y1: by + bh };
      if (!isSel && overlaps(box, placed)) continue;
      placed.push(box);
      ctx.fillStyle = "rgba(11, 14, 23, 0.88)";
      ctx.beginPath();
      ctx.roundRect ? ctx.roundRect(bx, by, bw, bh, 4) : ctx.rect(bx, by, bw, bh);
      ctx.fill();
      ctx.fillStyle = isSel ? "#ffffff" : (n.kind === "cred" ? "#e9d5ff" : (n.layer === "key" ? "#67e8f9" : "#e2e8f0"));
      ctx.textBaseline = "middle";
      ctx.fillText(lbl, bx + 5, by + bh / 2);
    }

    // 2c. Crisp Horizontal Severity Pill Labels on Links (collision-checked against nodes & labels)
    edgeLabelQueue.sort((a, b) => a.prio - b.prio || (b.geom.e.count || 0) - (a.geom.e.count || 0));
    for (const item of edgeLabelQueue) {
      const { geom, isSelEdge, isHovEdge, strokeCol } = item;
      const e = geom.e;
      const rawLbl = (e.hard ? "🔑 " : "") + trunc(e.label, isSelEdge || isHovEdge ? 42 : 28);
      ctx.font = (isSelEdge || e.hard ? "600 " : "500 ") + "10.5px system-ui, -apple-system, sans-serif";
      const tw = ctx.measureText(rawLbl).width;
      const pw = tw + 12, ph = 18;
      const bx = geom.mx - pw / 2, by = geom.my - ph / 2;
      const box = { x0: bx, y0: by, x1: bx + pw, y1: by + ph };
      if (!isSelEdge && !isHovEdge && (overlaps(box, placed) || overlaps(box, nodeBoxes))) {
        continue;
      }
      placed.push(box);
      geom.box = box;

      ctx.save();
      ctx.fillStyle = isSelEdge ? "rgba(14, 116, 144, 0.95)" : (e.hard ? "rgba(46, 16, 101, 0.92)" : "rgba(15, 20, 34, 0.92)");
      ctx.strokeStyle = (isSelEdge || isHovEdge) ? "#22d3ee" : strokeCol;
      ctx.lineWidth = (isSelEdge || isHovEdge || e.hard) ? 1.4 : 1;
      ctx.beginPath();
      ctx.roundRect ? ctx.roundRect(bx, by, pw, ph, 9) : ctx.rect(bx, by, pw, ph);
      ctx.fill();
      ctx.stroke();
      ctx.fillStyle = isSelEdge ? "#ffffff" : (e.hard ? "#f3e8ff" : "#f1f5f9");
      ctx.textBaseline = "middle";
      ctx.fillText(rawLbl, bx + 6, by + ph / 2);
      ctx.restore();
    }

    // 3. Draw Hover Pill on top of everything
    if (hoveredNode) {
      drawHoverPill(ctx, hoveredNode.n.label + (hoveredNode.n.sublabel ? " · " + hoveredNode.n.sublabel : ""),
        hoveredNode.sp.x, hoveredNode.sp.y, hoveredNode.r);
    } else if (hoveredEdgeGeom) {
      const e = hoveredEdgeGeom.e;
      const epsTxt = (e.episodes || []).length ? (" · " + e.episodes.join(", ")) : "";
      drawHoverPill(ctx, (e.hard ? "🔑 HARD LINK · " : "") + e.label + " (" + (e.sev || "low").toUpperCase() + epsTxt + ")",
        hoveredEdgeGeom.mx, hoveredEdgeGeom.my, 8);
    }

    // 4. Draw Marquee Box Select
    if (S.marquee) {
      const m = S.marquee;
      const x = Math.min(m.x0, m.x1), y = Math.min(m.y0, m.y1);
      const mw = Math.abs(m.x1 - m.x0), mh = Math.abs(m.y1 - m.y0);
      ctx.save();
      ctx.fillStyle = "rgba(34, 211, 238, 0.12)";
      ctx.strokeStyle = "#22d3ee";
      ctx.lineWidth = 1.2;
      ctx.fillRect(x, y, mw, mh);
      ctx.strokeRect(x, y, mw, mh);
      ctx.restore();
    }
  }

  function hitNode(sx, sy) {
    const { vis } = getVisibleSet();
    for (let i = S.nodes.length - 1; i >= 0; i--) {
      const n = S.nodes[i];
      if (!vis.has(n.id)) continue;
      const p = S.pos.get(n.id);
      if (!p) continue;
      const sp = worldToScreen(p.x, p.y);
      const r = Math.max(7, n.r * S.cam.z + 3);
      if (Math.hypot(sx - sp.x, sy - sp.y) <= r) return n;
    }
    return null;
  }

  function hitEdge(sx, sy) {
    // Check label pills first (most intuitive click target), then Bezier curves within 9px
    for (let i = S.renderedEdges.length - 1; i >= 0; i--) {
      const g = S.renderedEdges[i];
      if (g.box && sx >= g.box.x0 - 2 && sx <= g.box.x1 + 2 && sy >= g.box.y0 - 2 && sy <= g.box.y1 + 2) {
        return g.e;
      }
    }
    let best = null, bestD = 9;
    for (const g of S.renderedEdges) {
      for (let s = 1; s < 16; s++) {
        const t = s / 16, mt = 1 - t;
        const px = mt * mt * g.sx + 2 * mt * t * g.cx + t * t * g.ex;
        const py = mt * mt * g.sy + 2 * mt * t * g.cy + t * t * g.ey;
        const d = Math.hypot(sx - px, sy - py);
        if (d < bestD) { bestD = d; best = g.e; }
      }
    }
    return best;
  }

  // ── Selection & Cross-Pane Sync ────────────────────────────────────────────
  function selectNode(id, additive) {
    S.selectedEdgeId = null;
    S.selectedEpId = null;
    if (!additive) S.selected.clear();
    if (id && S.nodeMap.has(id)) {
      if (additive && S.selected.has(id)) S.selected.delete(id);
      else S.selected.add(id);
      S.primaryId = S.selected.has(id) ? id : (Array.from(S.selected)[0] || null);
    } else {
      S.primaryId = null;
    }
    renderCanvas();
    renderInspector();
    renderPalette();
    renderDock();
    syncTlSelection();
  }

  function selectEdge(edgeId, keepEp) {
    S.selected.clear();
    S.primaryId = null;
    S.selectedEdgeId = edgeId || null;
    if (!keepEp) {
      const e = S.edgeMap.get(edgeId) || (S.renderedEdges.find((x) => x.e.id === edgeId) || {}).e;
      S.selectedEpId = (e && e.episodes && e.episodes.length === 1) ? e.episodes[0] : null;
    }
    renderCanvas();
    renderInspector();
    renderPalette();
    renderDock();
    syncTlSelection();
    renderTimeline();
  }

  function selectEpisode(epId) {
    S.selected.clear();
    S.primaryId = null;
    S.selectedEpId = epId || null;
    const match = S.edges.find((e) => (e.episodes || []).includes(epId));
    S.selectedEdgeId = match ? match.id : null;
    if (match) panToEdge(match.id);
    else renderCanvas();
    renderInspector();
    renderPalette();
    renderDock();
    syncTlSelection();
    renderTimeline();
  }

  function clearSelection() {
    S.focusW = null;
    S.selected.clear();
    S.primaryId = null;
    S.selectedEdgeId = null;
    S.selectedEpId = null;
    renderCanvas();
    renderInspector();
    renderPalette();
    renderDock();
    syncTlSelection();
    renderTimeline();
  }

  // ── Canvas Pointer / Wheel / ContextMenu Interactions ──────────────────────
  function wireCanvas() {
    const canvas = $("#ws-graph");
    if (!canvas) return;
    const relPos = (ev) => {
      const r = canvas.getBoundingClientRect();
      return { x: ev.clientX - r.left, y: ev.clientY - r.top };
    };

    canvas.addEventListener("mousedown", (ev) => {
      hideMenu();
      hideDropPop();
      if (ev.button !== 0) return;
      const pt = relPos(ev);
      const hit = hitNode(pt.x, pt.y);
      if (hit) {
        const additive = ev.ctrlKey || ev.metaKey || ev.shiftKey;
        if (!S.selected.has(hit.id)) selectNode(hit.id, additive);
        const moving = S.selected.size > 0 ? Array.from(S.selected) : [hit.id];
        const before = new Map();
        moving.forEach((id) => before.set(id, { ...(S.pos.get(id) || { x: 0, y: 0 }) }));
        S.drag = { type: "node", hitId: hit.id, start: pt, w0: screenToWorld(pt.x, pt.y), before, moved: false };
      } else if (ev.shiftKey) {
        S.marquee = { x0: pt.x, y0: pt.y, x1: pt.x, y1: pt.y };
      } else {
        const eHit = hitEdge(pt.x, pt.y);
        S.drag = { type: "pan", start: pt, cam0: { ...S.cam }, moved: false, edgeHit: eHit ? eHit.id : null };
        canvas.classList.add("panning");
      }
    });

    window.addEventListener("mousemove", (ev) => {
      const pt = relPos(ev);
      if (S.marquee) {
        S.marquee.x1 = pt.x;
        S.marquee.y1 = pt.y;
        renderCanvas();
        return;
      }
      if (S.drag) {
        const d = S.drag;
        if (Math.hypot(pt.x - d.start.x, pt.y - d.start.y) > 3) d.moved = true;
        if (d.type === "pan") {
          S.userMovedCam = true;
          S.cam.x = d.cam0.x - (pt.x - d.start.x) / S.cam.z;
          S.cam.y = d.cam0.y - (pt.y - d.start.y) / S.cam.z;
          renderCanvas();
        } else if (d.type === "node" && d.moved) {
          S.userMovedCam = true;
          const w1 = screenToWorld(pt.x, pt.y);
          const dx = w1.x - d.w0.x, dy = w1.y - d.w0.y;
          for (const [id, p0] of d.before) S.pos.set(id, { x: p0.x + dx, y: p0.y + dy });
          renderCanvas();
        }
        return;
      }
      if (ev.target === canvas) {
        const hit = hitNode(pt.x, pt.y);
        const hid = hit ? hit.id : null;
        const ehid = hid ? null : ((hitEdge(pt.x, pt.y) || {}).id || null);
        if (hid !== S.hoverId || ehid !== S.hoverEdgeId) {
          S.hoverId = hid;
          S.hoverEdgeId = ehid;
          canvas.classList.toggle("pointer", Boolean(hid || ehid));
          renderCanvas();
        }
      }
    });

    window.addEventListener("mouseup", (ev) => {
      if (S.marquee) {
        const m = S.marquee;
        S.marquee = null;
        const x0 = Math.min(m.x0, m.x1), x1 = Math.max(m.x0, m.x1);
        const y0 = Math.min(m.y0, m.y1), y1 = Math.max(m.y0, m.y1);
        const { vis } = getVisibleSet();
        if (!ev.ctrlKey && !ev.metaKey) S.selected.clear();
        S.selectedEdgeId = null;
        S.selectedEpId = null;
        for (const n of S.nodes) {
          if (!vis.has(n.id)) continue;
          const p = S.pos.get(n.id);
          if (!p) continue;
          const sp = worldToScreen(p.x, p.y);
          if (sp.x >= x0 && sp.x <= x1 && sp.y >= y0 && sp.y <= y1) S.selected.add(n.id);
        }
        S.primaryId = Array.from(S.selected)[0] || null;
        renderCanvas();
        renderInspector();
        renderDock();
        return;
      }
      if (!S.drag) return;
      const d = S.drag;
      S.drag = null;
      canvas.classList.remove("panning");
      if (d.type === "node" && d.moved) {
        const after = new Map();
        for (const [id] of d.before) {
          after.set(id, { ...(S.pos.get(id) || { x: 0, y: 0 }) });
          S.pinned.add(id);
        }
        pushUndo({ type: "move", before: d.before, after });
        savePositions();
        renderCanvas();
      } else if (d.type === "pan" && !d.moved) {
        if (d.edgeHit) selectEdge(d.edgeHit, false);
        else clearSelection();
      }
    });

    canvas.addEventListener("dblclick", (ev) => {
      const pt = relPos(ev);
      const hit = hitNode(pt.x, pt.y);
      if (hit) {
        selectNode(hit.id, false);
        S.focusMode = S.focusMode === 1 ? 0 : 1;
        syncFocusBtn();
        renderCanvas();
      } else {
        fitGraph();
      }
    });

    canvas.addEventListener("wheel", (ev) => {
      ev.preventDefault();
      S.userMovedCam = true;
      const pt = relPos(ev);
      const before = screenToWorld(pt.x, pt.y);
      const factor = ev.deltaY < 0 ? 1.15 : 1 / 1.15;
      S.cam.z = Math.max(0.02, Math.min(4.0, S.cam.z * factor));
      const after = screenToWorld(pt.x, pt.y);
      S.cam.x += before.x - after.x;
      S.cam.y += before.y - after.y;
      renderCanvas();
    }, { passive: false });

    canvas.addEventListener("contextmenu", (ev) => {
      ev.preventDefault();
      const pt = relPos(ev);
      const hit = hitNode(pt.x, pt.y);
      if (hit) {
        if (!S.selected.has(hit.id)) selectNode(hit.id, false);
        showNodeMenu(ev.clientX, ev.clientY, hit);
      } else {
        showStageMenu(ev.clientX, ev.clientY);
      }
    });

    // Drag & Drop from Entity Palette onto Canvas
    const stage = $("#ws-canvas");
    const hint = $("#ws-drop-hint");
    stage.addEventListener("dragover", (ev) => {
      if (OFFLINE) return;
      ev.preventDefault();
      stage.classList.add("drag-over");
      if (hint) hint.hidden = false;
    });
    stage.addEventListener("dragleave", (ev) => {
      if (!stage.contains(ev.relatedTarget)) {
        stage.classList.remove("drag-over");
        if (hint) hint.hidden = true;
      }
    });
    stage.addEventListener("drop", (ev) => {
      if (OFFLINE) return;
      ev.preventDefault();
      stage.classList.remove("drag-over");
      if (hint) hint.hidden = true;
      const kind = ev.dataTransfer.getData("text/x-voyager-kind") || "keyword";
      const label = ev.dataTransfer.getData("text/x-voyager-label") || "Entity";
      const ph = ev.dataTransfer.getData("text/x-voyager-hint") || "Enter value to expand in Splunk";
      const r = stage.getBoundingClientRect();
      openDropPop(ev.clientX - r.left, ev.clientY - r.top, kind, label, ph);
    });

    window.addEventListener("resize", () => { renderCanvas(); renderTimeline(); });
  }

