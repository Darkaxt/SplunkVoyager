/* Workspace script, part overlays: Canvas vector icons, log-source areas and the compromise-chain computation and overlay. Load order: pages.WS_JS. */
"use strict";
  // ── Canvas 2D Vector Icons ─────────────────────────────────────────────────
  function drawIcon(ctx, icon, x, y, r) {
    const s = r * 0.52;
    ctx.save();
    ctx.translate(x, y);
    ctx.strokeStyle = "#0b0e17";
    ctx.fillStyle = "#0b0e17";
    ctx.lineWidth = Math.max(1.3, s * 0.19);
    ctx.lineCap = "round";
    ctx.lineJoin = "round";

    if (icon === "source") {
      // Stacked database/log cylinder
      ctx.beginPath();
      ctx.ellipse(0, -s * 0.55, s * 0.72, s * 0.28, 0, 0, Math.PI * 2);
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(-s * 0.72, -s * 0.55); ctx.lineTo(-s * 0.72, s * 0.55);
      ctx.ellipse(0, s * 0.55, s * 0.72, s * 0.28, 0, Math.PI, 0, true);
      ctx.lineTo(s * 0.72, -s * 0.55);
      ctx.stroke();
      ctx.beginPath();
      ctx.ellipse(0, 0, s * 0.72, s * 0.24, 0, 0, Math.PI);
      ctx.stroke();
    } else if (icon === "account" || icon === "email") {
      ctx.beginPath(); ctx.arc(0, -s * 0.35, s * 0.34, 0, Math.PI * 2); ctx.stroke();
      ctx.beginPath(); ctx.arc(0, s * 0.75, s * 0.68, Math.PI * 1.15, Math.PI * 1.85); ctx.stroke();
    } else if (icon === "ip" || icon === "host") {
      ctx.strokeRect(-s * 0.72, -s * 0.62, s * 1.44, s * 0.54);
      ctx.strokeRect(-s * 0.72, s * 0.08, s * 1.44, s * 0.54);
      ctx.beginPath(); ctx.arc(-s * 0.38, -s * 0.35, s * 0.1, 0, Math.PI * 2); ctx.fill();
      ctx.beginPath(); ctx.arc(-s * 0.38, s * 0.35, s * 0.1, 0, Math.PI * 2); ctx.fill();
    } else if (icon === "domain" || icon === "url") {
      ctx.beginPath(); ctx.arc(0, 0, s * 0.75, 0, Math.PI * 2); ctx.stroke();
      ctx.beginPath(); ctx.ellipse(0, 0, s * 0.36, s * 0.75, 0, 0, Math.PI * 2); ctx.stroke();
      ctx.beginPath(); ctx.moveTo(-s * 0.75, 0); ctx.lineTo(s * 0.75, 0); ctx.stroke();
    } else if (icon === "cred") {
      ctx.beginPath(); ctx.arc(-s * 0.32, 0, s * 0.34, 0, Math.PI * 2); ctx.stroke();
      ctx.beginPath(); ctx.moveTo(s * 0.02, 0); ctx.lineTo(s * 0.76, 0);
      ctx.moveTo(s * 0.45, 0); ctx.lineTo(s * 0.45, s * 0.3);
      ctx.moveTo(s * 0.72, 0); ctx.lineTo(s * 0.72, s * 0.25); ctx.stroke();
    } else if (icon === "http") {
      // Shield with slash
      ctx.beginPath();
      ctx.moveTo(0, -s * 0.78); ctx.lineTo(s * 0.68, -s * 0.44);
      ctx.lineTo(s * 0.58, s * 0.28); ctx.lineTo(0, s * 0.8);
      ctx.lineTo(-s * 0.58, s * 0.28); ctx.lineTo(-s * 0.68, -s * 0.44);
      ctx.closePath(); ctx.stroke();
    } else if (icon === "alert") {
      ctx.beginPath();
      ctx.moveTo(0, -s * 0.72); ctx.lineTo(s * 0.76, s * 0.62); ctx.lineTo(-s * 0.76, s * 0.62); ctx.closePath();
      ctx.stroke();
      ctx.beginPath(); ctx.moveTo(0, -s * 0.22); ctx.lineTo(0, s * 0.2); ctx.stroke();
      ctx.beginPath(); ctx.arc(0, s * 0.42, s * 0.09, 0, Math.PI * 2); ctx.fill();
    } else if (icon === "spike") {
      ctx.beginPath();
      ctx.moveTo(-s * 0.75, s * 0.35); ctx.lineTo(-s * 0.28, s * 0.35);
      ctx.lineTo(0, -s * 0.65); ctx.lineTo(s * 0.28, s * 0.45); ctx.lineTo(s * 0.75, 0);
      ctx.stroke();
    } else {
      // Terminal / keyword >_
      ctx.beginPath();
      ctx.moveTo(-s * 0.55, -s * 0.38); ctx.lineTo(-s * 0.1, 0); ctx.lineTo(-s * 0.55, s * 0.38);
      ctx.moveTo(s * 0.08, s * 0.38); ctx.lineTo(s * 0.62, s * 0.38);
      ctx.stroke();
    }
    ctx.restore();
  }

  function drawHoverPill(ctx, text, x, y, r) {
    if (!text) return;
    ctx.save();
    ctx.font = "600 12px system-ui, -apple-system, sans-serif";
    const tw = ctx.measureText(text).width;
    const px = 9, py = 4, rad = 6;
    const bx = x + r + 8, by = y - 11;
    const bw = tw + px * 2, bh = 22;
    ctx.fillStyle = "rgba(17, 21, 36, 0.96)";
    ctx.strokeStyle = "#38bdf8";
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.roundRect ? ctx.roundRect(bx, by, bw, bh, rad) : ctx.rect(bx, by, bw, bh);
    ctx.fill();
    ctx.stroke();
    ctx.fillStyle = "#f8fafc";
    ctx.textBaseline = "middle";
    ctx.fillText(text, bx + px, by + bh / 2);
    ctx.restore();
  }

  function edgeColor(e) {
    if (e.hard || e.cat === "user_cred") return "#c084fc";
    if (e.sev === "high") return "#ef4444";
    if (e.sev === "medium") return "#f97316";
    return "#64748b";
  }

  function panToEdge(edgeId) {
    const e = S.edgeMap.get(edgeId) || (S.renderedEdges.find((x) => x.e.id === edgeId) || {}).e;
    if (!e) return;
    const pu = S.pos.get(e.from), pv = S.pos.get(e.to);
    if (!pu || !pv) return;
    S.cam.x = (pu.x + pv.x) / 2;
    S.cam.y = (pu.y + pv.y) / 2;
    if (S.cam.z < 0.72) S.cam.z = 0.92;
    renderCanvas();
  }

  const SRC_AREA_PAL = [
    [56, 189, 248],  // sky
    [167, 139, 250], // violet
    [52, 211, 153],  // emerald
    [251, 191, 36],  // amber
    [244, 114, 182], // pink
    [129, 140, 248], // indigo
    [34, 211, 238],  // cyan
    [251, 146, 60],  // orange
  ];

  function srcAreaRgb(srcName) {
    const s = String(srcName || "");
    let h = 0;
    for (let i = 0; i < s.length; i++) h = ((h * 33) + s.charCodeAt(i)) >>> 0;
    return SRC_AREA_PAL[h % SRC_AREA_PAL.length];
  }

  function convexHullPts(pts) {
    const sorted = pts.slice().sort((a, b) => (a.x - b.x) || (a.y - b.y));
    if (sorted.length <= 2) return sorted;
    const cross = (o, a, b) => (a.x - o.x) * (b.y - o.y) - (a.y - o.y) * (b.x - o.x);
    const lo = [], hi = [];
    for (let i = 0; i < sorted.length; i++) {
      while (lo.length >= 2 && cross(lo[lo.length - 2], lo[lo.length - 1], sorted[i]) <= 0) lo.pop();
      lo.push(sorted[i]);
    }
    for (let j = sorted.length - 1; j >= 0; j--) {
      while (hi.length >= 2 && cross(hi[hi.length - 2], hi[hi.length - 1], sorted[j]) <= 0) hi.pop();
      hi.push(sorted[j]);
    }
    lo.pop(); hi.pop();
    return lo.concat(hi);
  }

  function drawSourceAreas(ctx, vis, focusSet) {
    if (!S.showSourceAreas) return;
    const bySrc = new Map();
    for (const n of S.nodes) {
      if (!vis.has(n.id) || (focusSet && !focusSet.has(n.id))) continue;
      const src = (n.primarySource || "").trim();
      if (!src) continue;
      const p = S.pos.get(n.id);
      if (!p) continue;
      if (!bySrc.has(src)) bySrc.set(src, []);
      bySrc.get(src).push({ n, p, sp: worldToScreen(p.x, p.y) });
    }
    const maxWorldDist = 360;
    const clusters = [];
    const covered = new Set();
    const entries = Array.from(bySrc.entries()).sort((a, b) => b[1].length - a[1].length || a[0].localeCompare(b[0]));
    for (const [src, items] of entries) {
      let rem = items.slice();
      while (rem.length) {
        const cl = [rem.shift()];
        let changed = true;
        while (changed) {
          changed = false;
          const still = [];
          for (const cand of rem) {
            if (cl.some((m) => Math.hypot(cand.p.x - m.p.x, cand.p.y - m.p.y) <= maxWorldDist)) {
              cl.push(cand); changed = true;
            } else still.push(cand);
          }
          rem = still;
        }
        if (cl.length >= 2) { clusters.push({ src, items: cl }); covered.add(src); }
      }
      if (!covered.has(src) && items.length === 1) clusters.push({ src, items });
    }

    const pad = Math.max(24, Math.min(54, 38 * S.cam.z));
    ctx.save();
    for (const { src, items } of clusters) {
      const [r, g, b] = srcAreaRgb(src);
      const spts = items.map((x) => x.sp);
      let lx = 0, ly = 0;
      ctx.beginPath();
      if (spts.length === 1) {
        const p = spts[0];
        ctx.arc(p.x, p.y, pad, 0, Math.PI * 2);
        lx = p.x - pad + 4; ly = p.y - pad - 10;
      } else if (spts.length === 2) {
        const p1 = spts[0], p2 = spts[1];
        const dx = p2.x - p1.x, dy = p2.y - p1.y, dist = Math.hypot(dx, dy);
        if (dist < 1) {
          ctx.arc(p1.x, p1.y, pad, 0, Math.PI * 2);
        } else {
          const ang = Math.atan2(dy, dx);
          ctx.arc(p1.x, p1.y, pad, ang + Math.PI / 2, ang + Math.PI * 1.5);
          ctx.arc(p2.x, p2.y, pad, ang - Math.PI / 2, ang + Math.PI / 2);
          ctx.closePath();
        }
        lx = Math.min(p1.x, p2.x) - pad * 0.5; ly = Math.min(p1.y, p2.y) - pad - 10;
      } else {
        const hull = convexHullPts(spts);
        if (hull.length < 3) continue;
        let cx = 0, cy = 0;
        for (const p of hull) { cx += p.x; cy += p.y; }
        cx /= hull.length; cy /= hull.length;
        const exp = hull.map((p) => {
          const ddx = p.x - cx, ddy = p.y - cy, dl = Math.max(1, Math.hypot(ddx, ddy));
          return { x: p.x + (ddx / dl) * pad, y: p.y + (ddy / dl) * pad };
        });
        const k = exp.length;
        const mids = exp.map((p, i) => {
          const nx = exp[(i + 1) % k];
          return { x: (p.x + nx.x) / 2, y: (p.y + nx.y) / 2 };
        });
        ctx.moveTo(mids[k - 1].x, mids[k - 1].y);
        let minX = Infinity, minY = Infinity;
        for (let i = 0; i < k; i++) {
          ctx.quadraticCurveTo(exp[i].x, exp[i].y, mids[i].x, mids[i].y);
          if (exp[i].x < minX) minX = exp[i].x;
          if (exp[i].y < minY) minY = exp[i].y;
        }
        ctx.closePath();
        lx = minX + 10; ly = minY - 8;
      }
      ctx.fillStyle = "rgba(" + r + "," + g + "," + b + ",0.09)";
      ctx.fill();
      ctx.strokeStyle = "rgba(" + r + "," + g + "," + b + ",0.46)";
      ctx.lineWidth = 1.25;
      ctx.setLineDash([6, 4]);
      ctx.stroke();
      ctx.setLineDash([]);

      // Source label pill at top-left of area
      const lbl = truncMid(src, 34);
      ctx.font = "600 10px ui-monospace, SFMono-Regular, Menlo, monospace";
      const tw = ctx.measureText(lbl).width;
      const pw = tw + 12, ph = 16;
      const bx = lx, by = ly - ph / 2;
      ctx.fillStyle = "rgba(11, 14, 23, 0.90)";
      ctx.strokeStyle = "rgba(" + r + "," + g + "," + b + ",0.72)";
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.roundRect ? ctx.roundRect(bx, by, pw, ph, 4) : ctx.rect(bx, by, pw, ph);
      ctx.fill();
      ctx.stroke();
      ctx.fillStyle = "rgb(" + r + "," + g + "," + b + ")";
      ctx.textBaseline = "middle";
      ctx.fillText(lbl, bx + 6, by + ph / 2);
    }
    ctx.restore();
  }

  // ── Time-Consistent Compromise Chain Computation & Canvas Overlay (Release 18.24) ──
  function getActiveChains() {
    if (S.chainAnchorOverride) return computeClientChains(S.chainAnchorOverride);
    const serverChains = S.snap && S.snap.assessment && S.snap.assessment.chains;
    if (serverChains && serverChains.anchor) return serverChains;
    return null;
  }

  function computeClientChains(anchorNodeId) {
    const anchorN = S.nodeMap.get(anchorNodeId);
    if (!anchorN) return null;
    const SKEW = 300, MAX_HOPS = 4;
    const adj = new Map();
    const byLow = new Map();
    for (const n of S.nodes) {
      if (n.layer === "source" || n.kind === "cred") continue;
      adj.set(n.id, []);
      byLow.set(String(n.label || "").toLowerCase(), n.id);
    }
    const edgeWeight = (e) => {
      if (e.hard || e.cat === "user_cred") return 0.95;
      if (e.cat === "ids_cmd") return 0.90;
      if (e.cat === "http") return /exploitation|extraction/i.test(e.label || "") ? 0.90 : (/enumeration/i.test(e.label || "") ? 0.65 : 0.35);
      if (e.cat === "exfil") return 0.88;
      if (e.cat === "logon") return e.sev === "high" ? 0.90 : (e.sev === "medium" ? 0.68 : 0.48);
      if (e.cat === "cred") return e.sev === "high" ? 0.85 : (e.sev === "medium" ? 0.70 : 0.30);
      if (e.cat === "detection") return e.sev === "high" ? 0.85 : (e.sev === "medium" ? 0.65 : 0.38);
      return 0.35;
    };
    const pushBidir = (u, v, label, w, t0, t1, episodes) => {
      if (!adj.has(u) || !adj.has(v) || u === v) return;
      const et0 = (t0 !== null && t0 !== undefined) ? Number(t0) : null;
      const et1 = (t1 !== null && t1 !== undefined) ? Math.max(et0 ?? Number(t1), Number(t1)) : et0;
      const eps = Array.isArray(episodes) ? episodes : [];
      adj.get(u).push({ to: v, label, weight: w, t0: et0, t1: et1, episodes: eps });
      adj.get(v).push({ to: u, label, weight: w, t0: et0, t1: et1, episodes: eps });
    };
    for (const e of S.edges) {
      pushBidir(e.from, e.to, e.label || e.cat || "linked", edgeWeight(e), e.t0, e.t1, e.episodes);
    }
    for (const p of ((S.snap && S.snap.logons && S.snap.logons.accounts) || [])) {
      const aId = byLow.get(String(p.account || "").toLowerCase());
      if (!aId) continue;
      for (const t of (p.targets || [])) {
        const hId = byLow.get(String(t.host || t.target || "").toLowerCase());
        if (hId) pushBidir(aId, hId, t.after_lock ? "Logon after lockout" : ("Logged onto (" + (t.ok || 0) + " OK)"), t.after_lock ? 0.92 : 0.72, t.t0, t.t1, []);
      }
    }
    const acctDeg = new Map();
    for (const [id, list] of adj.entries()) {
      const s = new Set();
      for (const h of list) { const tn = S.nodeMap.get(h.to); if (tn && tn.kind === "account") s.add(h.to); }
      acctDeg.set(id, s.size);
    }
    const tempFac = (tp, tn) => {
      if (tp === null || tn === null) return 0.90;
      const dt = Math.max(0, tn - tp);
      if (dt <= 900) return 1.05;
      if (dt <= 7200) return 1.00;
      if (dt <= 86400) return 0.85;
      if (dt <= 259200) return 0.70;
      return 0.55;
    };

    const anchorT0 = (anchorN.t0 !== null && anchorN.t0 !== undefined) ? Number(anchorN.t0) : null;
    const best = new Map([[anchorNodeId, { s: 1.0, t: anchorT0, path: [] }]]);
    const frontier = new Map([[anchorNodeId, [{ s: 1.0, t: anchorT0 }]]]);
    const q = [{ s: 1.0, hops: 0, tMin: anchorT0, tMax: anchorT0, u: anchorNodeId, path: [] }];

    while (q.length) {
      q.sort((a, b) => b.s - a.s || a.hops - b.hops);
      const cur = q.shift();
      if (cur.hops >= MAX_HOPS) continue;
      const seenP = new Set([anchorNodeId, ...cur.path.map((x) => x.to_id)]);
      for (const e of (adj.get(cur.u) || [])) {
        if (seenP.has(e.to)) continue;
        if (cur.tMin !== null && e.t1 !== null && e.t1 < cur.tMin - SKEW) continue;
        const nextTMin = e.t0 === null ? cur.tMin : (cur.tMin !== null ? Math.max(cur.tMin, e.t0) : e.t0);
        const nextTMax = e.t0 === null ? cur.tMax : Math.max(nextTMin, e.t1 !== null ? e.t1 : e.t0);
        let tf;
        if (e.t0 === null) tf = 0.90;
        else if (cur.tMin === null) tf = 1.0;
        else if (cur.tMax !== null && e.t0 <= cur.tMax + SKEW) tf = 1.05;
        else tf = tempFac(cur.tMax !== null ? cur.tMax : cur.tMin, nextTMin);
        const decay = cur.hops === 0 ? 1.0 : 0.88;
        const hubPen = (cur.u !== anchorNodeId && (acctDeg.get(cur.u) || 0) > 6) ? 0.72 : 1.0;
        const effW = Math.min(0.98, e.weight * tf * hubPen);
        const nextS = Math.round(cur.s * effW * decay * 10000) / 10000;
        if (nextS < 0.12) continue;
        const fl = frontier.get(e.to) || [];
        if (fl.some((st) => st.s >= nextS - 1e-6 && (st.t === null || (nextTMin !== null && st.t <= nextTMin)))) continue;
        fl.push({ s: nextS, t: nextTMin });
        frontier.set(e.to, fl.slice(0, 12));
        const un = S.nodeMap.get(cur.u), vn = S.nodeMap.get(e.to);
        const hop = {
          from_id: cur.u, from: un ? un.label : cur.u, from_typ: un ? un.kind : "",
          to_id: e.to, to: vn ? vn.label : e.to, to_typ: vn ? vn.kind : "",
          label: e.label, weight: Math.round(effW * 100) / 100, t0: e.t0, t1: e.t1, episodes: e.episodes,
        };
        const np = [...cur.path, hop];
        const pb = best.get(e.to);
        if (!pb || nextS > pb.s || (Math.abs(nextS - pb.s) < 1e-6 && np.length < pb.path.length)) {
          best.set(e.to, { s: nextS, t: nextTMin, path: np });
        }
        q.push({ s: nextS, hops: cur.hops + 1, tMin: nextTMin, tMax: nextTMax, u: e.to, path: np });
      }
    }
    const undir = new Set([anchorNodeId]);
    const uq = [anchorNodeId];
    while (uq.length) {
      const cu = uq.shift();
      for (const e of (adj.get(cu) || [])) if (!undir.has(e.to)) { undir.add(e.to); uq.push(e.to); }
    }

    const targets = new Map();
    for (const b of (((S.snap && S.snap.assessment) || {}).blast_radius || [])) {
      const nid = byLow.get(String(b.asset || "").toLowerCase());
      if (nid && nid !== anchorNodeId) targets.set(nid, { label: b.asset, kind: b.kind || "Asset" });
    }
    for (const n of S.nodes) {
      if (n.id !== anchorNodeId && (n.kind === "account" || n.sev === "high") && adj.has(n.id) && !targets.has(n.id)) {
        targets.set(n.id, { label: n.label, kind: n.kind === "account" ? "Account" : "Host" });
      }
    }
    const paths = [];
    for (const [tid, info] of targets.entries()) {
      const g = best.get(tid);
      if (g) {
        const lk = g.s >= 0.65 ? "high" : "possible";
        const stText = lk === "high" ? "shown by the logs" : "possible";
        paths.push({
          target_id: tid, target: info.label, target_kind: info.kind, cred_refs: [],
          status: lk === "high" ? "confirmed" : "plausible", status_text: stText,
          likelihood: lk, likelihood_label: stText,
          hop_count: g.path.length, t_start: g.path[0] ? g.path[0].t0 : anchorT0, t_end: g.t,
          hops: g.path, blocked_reason: "",
        });
      } else {
        const blocked = undir.has(tid) ? ("not possible: happened before (" + anchorN.label + ")") : ("not linked (" + anchorN.label + ")");
        const stText = undir.has(tid) ? "not possible: happened before" : "not linked";
        paths.push({
          target_id: tid, target: info.label, target_kind: info.kind, cred_refs: [],
          status: undir.has(tid) ? "impossible_before" : "unlinked", status_text: stText,
          likelihood: "unlinked", likelihood_label: stText,
          hop_count: 0, t_start: null, t_end: null, hops: [], blocked_reason: blocked,
        });
      }
    }
    paths.sort((a, b) => (a.status === "confirmed" ? 0 : (a.status === "plausible" ? 1 : 2)) - (b.status === "confirmed" ? 0 : (b.status === "plausible" ? 1 : 2)) || a.hop_count - b.hop_count || a.target.localeCompare(b.target));
    const baseCands = (((S.snap && S.snap.assessment && S.snap.assessment.chains) || {}).candidates || []).slice();
    if (!baseCands.some((c) => c.id === anchorNodeId)) {
      baseCands.unshift({ id: anchorNodeId, label: anchorN.label, typ: anchorN.kind, t0: anchorT0 });
    }
    return { anchor: { id: anchorNodeId, label: anchorN.label, typ: anchorN.kind, t0: anchorT0 }, candidates: baseCands, paths };
  }

  function resolveChainNodePos(nid, label) {
    if (nid && S.pos.has(nid)) return { id: nid, p: S.pos.get(nid), n: S.nodeMap.get(nid) };
    const low = String(label || "").toLowerCase();
    for (const n of S.nodes) {
      if (String(n.label || "").toLowerCase() === low && S.pos.has(n.id)) return { id: n.id, p: S.pos.get(n.id), n };
    }
    return null;
  }

  function findPathToMainAnchor(nodeId) {
    const tgtN = S.nodeMap.get(nodeId);
    if (!tgtN) return null;
    const chains = getActiveChains();
    let anchor = chains && chains.anchor ? chains.anchor : null;
    if (!anchor) {
      const kNode = S.nodes.find((n) => n.layer === "key" && n.kind !== "cred") || S.nodes[0];
      if (kNode) anchor = { id: kNode.id, label: kNode.label, typ: kNode.kind, t0: kNode.t0 };
    }
    if (!anchor) return null;
    const ancRes = resolveChainNodePos(anchor.id, anchor.label);
    const ancId = ancRes ? ancRes.id : anchor.id;
    const ancNode = (ancRes && ancRes.n) || S.nodeMap.get(ancId);
    if (nodeId === ancId || String(tgtN.label || "").toLowerCase() === String(anchor.label || "").toLowerCase()) {
      return { anchor: { ...anchor, id: ancId }, kind: "anchor", pct: 100, hop_count: 0, hops: [], label: "Main Anchor" };
    }

    // 1. Check precomputed time-consistent compromise chains first
    const tLow = String(tgtN.label || "").toLowerCase();
    const hit = ((chains && chains.paths) || []).find(
      (p) => (p.target_id === nodeId || String(p.target || "").toLowerCase() === tLow) && Array.isArray(p.hops) && p.hops.length > 0
    );
    if (hit) {
      return {
        anchor: { ...anchor, id: ancId }, kind: "chain", hop_count: hit.hop_count,
        hops: hit.hops, label: hit.status_text || hit.likelihood_label || (hit.hop_count + " hop" + (hit.hop_count === 1 ? "" : "s")),
        target_id: nodeId, target: tgtN.label,
      };
    }

    // 2. Compute path on the active graph (S.edges): prefer forward time-consistent path, else shortest BFS structural path
    const adj = new Map();
    for (const n of S.nodes) adj.set(n.id, []);
    for (const e of S.edges) {
      if (!adj.has(e.from) || !adj.has(e.to) || e.from === e.to) continue;
      const et0 = (e.t0 !== null && e.t0 !== undefined) ? Number(e.t0) : null;
      const et1 = (e.t1 !== null && e.t1 !== undefined) ? Math.max(et0 ?? Number(e.t1), Number(e.t1)) : et0;
      const w = (e.hard || e.cat === "user_cred") ? 0.95 : (e.sev === "high" ? 0.85 : (e.sev === "medium" ? 0.68 : 0.45));
      adj.get(e.from).push({ to: e.to, edgeId: e.id, label: e.label || e.cat || "linked", weight: w, t0: et0, t1: et1, episodes: e.episodes || [] });
      adj.get(e.to).push({ to: e.from, edgeId: e.id, label: e.label || e.cat || "linked", weight: w, t0: et0, t1: et1, episodes: e.episodes || [] });
    }
    if (!adj.has(ancId) || !adj.has(nodeId)) return null;

    // 2a. Time-consistent forward search (up to 6 hops)
    const SKEW = 300;
    const ancT0 = (anchor.t0 !== null && anchor.t0 !== undefined) ? Number(anchor.t0) : ((ancNode && ancNode.t0 !== null && ancNode.t0 !== undefined) ? Number(ancNode.t0) : null);
    const pq = [{ s: 1.0, hops: 0, tMin: ancT0, tMax: ancT0, u: ancId, path: [] }];
    const bestS = new Map([[ancId, 1.0]]);
    let bestHit = null;
    while (pq.length) {
      pq.sort((a, b) => b.s - a.s || a.hops - b.hops);
      const cur = pq.shift();
      if (cur.u === nodeId) { bestHit = cur; break; }
      if (cur.hops >= 6) continue;
      const seen = new Set([ancId, ...cur.path.map((h) => h.to_id)]);
      for (const e of (adj.get(cur.u) || [])) {
        if (seen.has(e.to)) continue;
        if (cur.tMin !== null && e.t1 !== null && e.t1 < cur.tMin - SKEW) continue;
        const nextTMin = e.t0 === null ? cur.tMin : (cur.tMin !== null ? Math.max(cur.tMin, e.t0) : e.t0);
        const nextTMax = e.t0 === null ? cur.tMax : Math.max(nextTMin, e.t1 !== null ? e.t1 : e.t0);
        const nextS = Math.round(cur.s * e.weight * (cur.hops === 0 ? 1.0 : 0.88) * 1000) / 1000;
        if (bestS.has(e.to) && bestS.get(e.to) >= nextS) continue;
        bestS.set(e.to, nextS);
        const un = S.nodeMap.get(cur.u), vn = S.nodeMap.get(e.to);
        pq.push({
          s: nextS, hops: cur.hops + 1, tMin: nextTMin, tMax: nextTMax, u: e.to,
          path: [...cur.path, {
            from_id: cur.u, from: un ? un.label : cur.u, to_id: e.to, to: vn ? vn.label : e.to,
            label: e.label, weight: e.weight, t0: e.t0, t1: e.t1, episodes: e.episodes, edgeId: e.edgeId,
          }],
        });
      }
    }
    if (bestHit && bestHit.path.length) {
      const pct = Math.round(Math.min(0.99, bestHit.s) * 100);
      return {
        anchor: { ...anchor, id: ancId }, kind: "chain", pct, hop_count: bestHit.path.length,
        hops: bestHit.path, label: pct + "% · " + bestHit.path.length + " hop" + (bestHit.path.length === 1 ? "" : "s"),
        target_id: nodeId, target: tgtN.label,
      };
    }

    // 2b. Shortest undirected BFS path (structural / out-of-time-order connection to Main Anchor)
    const seenB = new Set([ancId]);
    const qB = [{ u: ancId, path: [] }];
    while (qB.length) {
      const cur = qB.shift();
      if (cur.u === nodeId && cur.path.length) {
        const hasTimes = ancT0 !== null && cur.path.some((h) => h.t1 !== null);
        return {
          anchor: { ...anchor, id: ancId }, kind: "structural", pct: 0, hop_count: cur.path.length,
          hops: cur.path, outOfTimeOrder: hasTimes,
          label: cur.path.length + " hop" + (cur.path.length === 1 ? "" : "s") + (hasTimes ? " · out of time order" : ""),
          target_id: nodeId, target: tgtN.label,
        };
      }
      if (cur.path.length >= 6) continue;
      for (const e of (adj.get(cur.u) || [])) {
        if (seenB.has(e.to)) continue;
        seenB.add(e.to);
        const un = S.nodeMap.get(cur.u), vn = S.nodeMap.get(e.to);
        qB.push({
          u: e.to,
          path: [...cur.path, {
            from_id: cur.u, from: un ? un.label : cur.u, to_id: e.to, to: vn ? vn.label : e.to,
            label: e.label, weight: e.weight, t0: e.t0, t1: e.t1, episodes: e.episodes, edgeId: e.edgeId,
          }],
        });
      }
    }
    return { anchor: { ...anchor, id: ancId }, kind: "unlinked", pct: 0, hop_count: 0, hops: [], label: "No path from " + anchor.label };
  }

  function drawCompromiseChains(ctx, vis, selPath) {
    const hasSelPath = Boolean(selPath && selPath.hops && selPath.hops.length);
    if (!S.showCompromiseChains && !hasSelPath) return;
    const chains = getActiveChains();
    const anchor = (selPath && selPath.anchor) || (chains && chains.anchor);
    if (!anchor) return;

    let activePaths = [];
    if (hasSelPath) {
      activePaths = [selPath];
    } else if (S.showCompromiseChains && chains) {
      const reached = (chains.paths || []).filter((p) => p.pct > 0 && Array.isArray(p.hops) && p.hops.length > 0);
      activePaths = S.selectedChainTarget
        ? reached.filter((p) => p.target_id === S.selectedChainTarget || p.target.toLowerCase() === String(S.selectedChainTarget).toLowerCase())
        : reached.filter((p) => p.pct >= 35).slice(0, 8);
    }
    if (!activePaths.length && !S.selectedChainTarget) return;

    ctx.save();
    const anc = resolveChainNodePos(anchor.id, anchor.label);
    if (anc && vis.has(anc.id)) {
      const sp = worldToScreen(anc.p.x, anc.p.y);
      const r = Math.max(8, (anc.n ? anc.n.r : 16) * S.cam.z) + 9;
      ctx.beginPath();
      ctx.arc(sp.x, sp.y, r, 0, Math.PI * 2);
      ctx.strokeStyle = "#f43f5e";
      ctx.lineWidth = 2.2;
      ctx.setLineDash([4, 3]);
      ctx.stroke();
      ctx.setLineDash([]);
      const lbl = "★ MAIN ANCHOR";
      ctx.font = "700 9.5px ui-monospace, SFMono-Regular, Menlo, monospace";
      const tw = ctx.measureText(lbl).width + 10;
      const bx = sp.x - tw / 2, by = sp.y - r - 18;
      ctx.fillStyle = "rgba(136, 19, 55, 0.94)";
      ctx.strokeStyle = "#fb7185";
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.roundRect ? ctx.roundRect(bx, by, tw, 15, 4) : ctx.rect(bx, by, tw, 15);
      ctx.fill();
      ctx.stroke();
      ctx.fillStyle = "#ffe4e6";
      ctx.textBaseline = "middle";
      ctx.fillText(lbl, bx + 5, by + 7.5);
    }

    const drawnHops = new Set();
    for (const p of activePaths) {
      const isStruct = p.kind === "structural";
      const isHi = !isStruct && (p.pct || 0) >= 65;
      const col = isStruct ? "#38bdf8" : (isHi ? "#f43f5e" : "#f59e0b");
      const glow = isStruct ? "rgba(56, 189, 248, 0.34)" : (isHi ? "rgba(244, 63, 94, 0.36)" : "rgba(245, 158, 11, 0.30)");
      p.hops.forEach((h, idx) => {
        const u = resolveChainNodePos(h.from_id, h.from);
        const v = resolveChainNodePos(h.to_id, h.to);
        if (!u || !v || !vis.has(u.id) || !vis.has(v.id)) return;
        const hk = u.id + "->" + v.id;
        if (drawnHops.has(hk)) return;
        drawnHops.add(hk);
        const a = worldToScreen(u.p.x, u.p.y), b = worldToScreen(v.p.x, v.p.y);
        const dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy) || 1;
        const ru = ((u.n ? u.n.r : 14) * S.cam.z) + 4, rv = ((v.n ? v.n.r : 14) * S.cam.z) + 7;
        if (d <= ru + rv) return;
        const nx = -dy / d, ny = dx / d;
        const off = 22 * Math.min(1.2, Math.max(0.7, S.cam.z));
        const cx = (a.x + b.x) / 2 + nx * off, cy = (a.y + b.y) / 2 + ny * off;
        const sx = a.x + ((cx - a.x) / (Math.hypot(cx - a.x, cy - a.y) || 1)) * ru;
        const sy = a.y + ((cy - a.y) / (Math.hypot(cx - a.x, cy - a.y) || 1)) * ru;
        const ex = b.x - ((b.x - cx) / (Math.hypot(b.x - cx, b.y - cy) || 1)) * rv;
        const ey = b.y - ((b.y - cy) / (Math.hypot(b.x - cx, b.y - cy) || 1)) * rv;

        ctx.beginPath();
        ctx.moveTo(sx, sy); ctx.quadraticCurveTo(cx, cy, ex, ey);
        ctx.strokeStyle = glow; ctx.lineWidth = hasSelPath ? 8 : 7; ctx.setLineDash([]); ctx.stroke();

        ctx.beginPath();
        ctx.moveTo(sx, sy); ctx.quadraticCurveTo(cx, cy, ex, ey);
        ctx.strokeStyle = col; ctx.lineWidth = hasSelPath ? 3.0 : 2.6; ctx.setLineDash([7, 4]); ctx.stroke();
        ctx.setLineDash([]);

        const ang = Math.atan2(ey - cy, ex - cx);
        ctx.fillStyle = col;
        ctx.beginPath();
        ctx.moveTo(ex, ey);
        ctx.lineTo(ex - 9 * Math.cos(ang - 0.42), ey - 9 * Math.sin(ang - 0.42));
        ctx.lineTo(ex - 9 * Math.cos(ang + 0.42), ey - 9 * Math.sin(ang + 0.42));
        ctx.closePath();
        ctx.fill();

        const mx = 0.25 * sx + 0.5 * cx + 0.25 * ex;
        const my = 0.25 * sy + 0.5 * cy + 0.25 * ey;
        ctx.beginPath();
        ctx.arc(mx, my, 8, 0, Math.PI * 2);
        ctx.fillStyle = col; ctx.fill();
        ctx.strokeStyle = "#0b0e17"; ctx.lineWidth = 1.4; ctx.stroke();
        ctx.fillStyle = "#ffffff";
        ctx.font = "700 9.5px ui-monospace, SFMono-Regular, Menlo, monospace";
        ctx.textAlign = "center"; ctx.textBaseline = "middle";
        ctx.fillText(String(idx + 1), mx, my + 0.5);
        ctx.textAlign = "left";
      });

      const tgt = resolveChainNodePos(p.target_id, p.target);
      if (tgt && vis.has(tgt.id)) {
        const sp = worldToScreen(tgt.p.x, tgt.p.y);
        const r = Math.max(7, (tgt.n ? tgt.n.r : 14) * S.cam.z);
        const pill = isStruct
          ? ("↔ " + p.hop_count + "h" + (p.outOfTimeOrder ? " · out of order" : ""))
          : ("⛓ " + p.pct + "% · " + p.hop_count + "h");
        ctx.font = "700 9.5px ui-monospace, SFMono-Regular, Menlo, monospace";
        const tw = ctx.measureText(pill).width + 10;
        const bx = sp.x - tw / 2, by = sp.y - r - 20;
        ctx.fillStyle = isStruct ? "rgba(12, 74, 110, 0.94)" : (isHi ? "rgba(136, 19, 55, 0.94)" : "rgba(120, 53, 15, 0.94)");
        ctx.strokeStyle = col;
        ctx.lineWidth = 1.1;
        ctx.beginPath();
        ctx.roundRect ? ctx.roundRect(bx, by, tw, 15, 4) : ctx.rect(bx, by, tw, 15);
        ctx.fill();
        ctx.stroke();
        ctx.fillStyle = "#ffffff";
        ctx.textBaseline = "middle";
        ctx.fillText(pill, bx + 5, by + 7.5);
      }
    }
    ctx.restore();
  }

