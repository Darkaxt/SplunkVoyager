/* Workspace script, part timeline: Multi-lane timeline, playhead and episode stepping, baseline drawer. Load order: pages.WS_JS. */
"use strict";
  // ── Multi-Lane NLE Video-Editor Timeline (SVG inside Timeline Tab) ─────────
  function initTimelineRange(preserveView) {
    const snap = S.snap;
    if (!snap) return;
    const prevT0 = S.tl.t0, prevT1 = S.tl.t1;
    const hadCustomZoom = preserveView && (S.tl.z0 > prevT0 || S.tl.z1 < prevT1);
    let a = (snap.period || [])[0], b = (snap.period || [])[1];
    for (const pts of Object.values(snap.series || {})) {
      for (const [t] of pts || []) {
        if (a === null || a === undefined || t < a) a = t;
        if (b === null || b === undefined || t > b) b = t;
      }
    }
    for (const e of snap.episodes || []) {
      if (e.t !== null && e.t !== undefined) {
        if (a === null || a === undefined || e.t < a) a = e.t;
        const e1 = e.t1 || e.t;
        if (b === null || b === undefined || e1 > b) b = e1;
      }
    }
    const cmdMarkers = (((snap.command_evidence || {}).assessment || {}).timeline_markers) || [];
    for (const cm of cmdMarkers) {
      if (cm && cm.t !== null && cm.t !== undefined) {
        if (a === null || a === undefined || cm.t < a) a = cm.t;
        if (b === null || b === undefined || cm.t > b) b = cm.t;
      }
    }
    if (a === null || a === undefined) { a = 0; b = 3600; }
    if (b <= a) b = a + 3600;
    S.tl.t0 = a;
    S.tl.t1 = b;
    if (!hadCustomZoom) {
      S.tl.z0 = a;
      S.tl.z1 = b;
    } else {
      S.tl.z0 = Math.max(a, Math.min(b - 1, S.tl.z0));
      S.tl.z1 = Math.max(S.tl.z0 + 1, Math.min(b, S.tl.z1));
    }
  }

  function renderTimeline() {
    const svg = $("#tl-svg");
    const wrap = $("#tl-wrap");
    if (!svg || !wrap || !S.snap || S.activeTab !== "timeline") return;
    clearEl(svg);

    const W = Math.max(480, wrap.clientWidth || 720);
    const LBL_W = 240, PAD_R = 16, AXIS_H = 22, LANE_H = 30;
    const epsBySrc = new Map();
    const sevRank = { high: 0, medium: 1, low: 2 };
    for (const e of S.snap.episodes || []) {
      if (!S.showBase && (e.state === "base" || e.marked)) continue;
      if (!epsBySrc.has(e.source)) epsBySrc.set(e.source, []);
      epsBySrc.get(e.source).push(e);
    }
    const sources = Object.keys(S.snap.series || {});
    for (const e of S.snap.episodes || []) {
      if (e.source && !sources.includes(e.source)) sources.push(e.source);
    }
    // Sort tracks by signal priority: High-severity episodes first, then Medium, then episode count, then volume
    sources.sort((a, b) => {
      const ea = epsBySrc.get(a) || [], eb = epsBySrc.get(b) || [];
      const sa = ea.length ? Math.min(...ea.map((x) => sevRank[x.sev] ?? 2)) : 3;
      const sb = eb.length ? Math.min(...eb.map((x) => sevRank[x.sev] ?? 2)) : 3;
      if (sa !== sb) return sa - sb;
      if (eb.length !== ea.length) return eb.length - ea.length;
      const va = ((S.snap.series || {})[a] || []).reduce((acc, p) => acc + p[1], 0);
      const vb = ((S.snap.series || {})[b] || []).reduce((acc, p) => acc + p[1], 0);
      return vb - va || a.localeCompare(b);
    });
    const H = AXIS_H + Math.max(1, sources.length) * LANE_H + 10;
    svg.setAttribute("viewBox", "0 0 " + W + " " + H);
    svg.setAttribute("height", String(H));

    const z0 = S.tl.z0, z1 = Math.max(z0 + 1, S.tl.z1);
    const xOf = (t) => LBL_W + ((t - z0) / (z1 - z0)) * (W - LBL_W - PAD_R);
    const tOf = (x) => z0 + Math.max(0, Math.min(1, (x - LBL_W) / Math.max(1, W - LBL_W - PAD_R))) * (z1 - z0);

    // Axis ticks
    svg.appendChild(svgEl("rect", { x: 0, y: 0, width: W, height: AXIS_H, fill: "#111524" }));
    const ticks = 6;
    for (let i = 0; i <= ticks; i++) {
      const t = z0 + (i / ticks) * (z1 - z0);
      const x = xOf(t);
      svg.appendChild(svgEl("line", { x1: x, y1: AXIS_H, x2: x, y2: H, stroke: "#1c243b", "stroke-width": 1 }));
      svg.appendChild(svgEl("text", { x: x + 3, y: 14, fill: "#8b97b4", "font-size": 10, "font-family": "ui-monospace, monospace" }, utc(t).slice(5)));
    }

    const tip = $("#tl-tip");
    const showTip = (ev, txt) => {
      if (!tip) return;
      tip.textContent = txt;
      tip.hidden = false;
      const r = wrap.getBoundingClientRect();
      tip.style.left = Math.min(r.width - 300, Math.max(8, ev.clientX - r.left + 12)) + "px";
      tip.style.top = Math.max(4, ev.clientY - r.top - 26) + "px";
    };
    const hideTip = () => { if (tip) tip.hidden = true; };

    sources.forEach((src, i) => {
      const y = AXIS_H + i * LANE_H;
      const srcNid = "src:" + src;
      const srcSel = S.selected.has(srcNid);
      const trackEps = epsBySrc.get(src) || [];
      const topSev = trackEps.length ? Math.min(...trackEps.map((x) => sevRank[x.sev] ?? 2)) : 3;
      svg.appendChild(svgEl("rect", {
        x: 0, y, width: W, height: LANE_H,
        fill: srcSel ? "rgba(34,211,238,0.09)" : (i % 2 ? "#0f1422" : "#0b0e17"),
      }));
      svg.appendChild(svgEl("line", { x1: 0, y1: y + LANE_H, x2: W, y2: y + LANE_H, stroke: "#1a2136" }));
      svg.appendChild(svgEl("circle", {
        cx: 10, cy: y + LANE_H / 2, r: 3.2,
        fill: topSev === 0 ? TYPE_COLOR.high : (topSev === 1 ? TYPE_COLOR.medium : TYPE_COLOR.source),
      }));

      const lbl = svgEl("text", {
        x: 19, y: y + LANE_H / 2 + 3.5, fill: srcSel ? "#22d3ee" : "#cbd5e1",
        "font-size": 10.5, "font-family": "ui-monospace, monospace", style: "cursor:pointer",
      }, truncMid(src, 31));
      lbl.addEventListener("mouseenter", (ev) => showTip(ev, src + " (" + trackEps.length + " signal episodes)"));
      lbl.addEventListener("mouseleave", hideTip);
      lbl.addEventListener("click", () => { if (S.nodeMap.has(srcNid)) { selectNode(srcNid, false); panToNode(srcNid); } });
      svg.appendChild(lbl);

      // Log-scaled sparkline bars (makes both 1-event hits and 10k spikes legible)
      const pts = (S.snap.series || {})[src] || [];
      const maxLog = Math.max(0.5, Math.log10(1 + Math.max(1, ...pts.map((p) => p[1]))));
      for (const [t, n] of pts) {
        if (t < z0 || t > z1 || !n) continue;
        const x = xOf(t);
        const bh = Math.max(3, (Math.log10(1 + n) / maxLog) * (LANE_H - 7));
        const bar = svgEl("rect", {
          x: x - 1.5, y: y + LANE_H - 3 - bh, width: 3.2, height: bh, rx: 1,
          fill: "#38bdf8", opacity: 0.55,
        });
        bar.addEventListener("mouseenter", (ev) => showTip(ev, src + " · " + fmtNum(n) + " events @ " + utc(t)));
        bar.addEventListener("mouseleave", hideTip);
        svg.appendChild(bar);
      }

      // Episode blocks on this track (draw longer spans behind shorter acute detections)
      const sortedEps = [...trackEps].sort((a, b) => ((b.t1 || b.t) - b.t) - ((a.t1 || a.t) - a.t));
      for (const ep of sortedEps) {
        if (ep.t === null || ep.t === undefined) continue;
        const e0 = ep.t, e1 = ep.t1 || ep.t;
        if (e1 < z0 || e0 > z1) continue;
        const x0 = Math.max(LBL_W, xOf(e0));
        const x1 = Math.min(W - PAD_R, Math.max(x0 + 8, xOf(e1)));
        const bw = Math.max(8, x1 - x0);
        const isWide = bw > 140;
        const col = TYPE_COLOR[ep.sev] || TYPE_COLOR.low;
        const sel = S.selectedEpId === ep.id || (S.selectedEdgeId && ((S.edgeMap.get(S.selectedEdgeId) || {}).episodes || []).includes(ep.id));
        const rect = svgEl("rect", {
          x: x0, y: y + 4, width: bw, height: LANE_H - 8, rx: 4,
          fill: col, opacity: sel ? 0.95 : (isWide ? 0.34 : 0.82),
          stroke: sel ? "#ffffff" : col, "stroke-width": sel ? 2 : 1,
          style: "cursor:pointer",
        });
        rect.addEventListener("mouseenter", (ev) => showTip(ev, ep.id + " · " + ep.headline + " (" + utc(ep.t) + ")"));
        rect.addEventListener("mouseleave", hideTip);
        rect.addEventListener("click", (ev) => {
          ev.stopPropagation();
          selectEpisode(ep.id);
        });
        svg.appendChild(rect);
        if (bw >= 24) {
          svg.appendChild(svgEl("text", {
            x: x0 + 5, y: y + LANE_H / 2 + 3.5, fill: isWide ? "#f8fafc" : "#0b0e17",
            "font-size": 9.5, "font-weight": 700, "pointer-events": "none",
          }, bw >= 120 ? (ep.id + " · " + trunc(ep.headline || ep.what, 24)) : ep.id));
        }
      }
    });

    const fw = S.focusW && (S.snap.witnesses || []).find((x) => x.id === S.focusW);
    if (fw && fw.t >= z0 && fw.t <= z1) {
      const fx = xOf(fw.t);
      svg.appendChild(svgEl("line", {
        x1: fx, y1: AXIS_H, x2: fx, y2: H, stroke: "#f59e0b", "stroke-width": 2, "stroke-dasharray": "4 3",
        "pointer-events": "none",
      }));
      svg.appendChild(svgEl("text", {
        x: fx + 4, y: AXIS_H + 11, fill: "#f59e0b", "font-size": 10, "font-weight": 700, "pointer-events": "none",
      }, fw.id));
    }

    // Command assessment timeline markers (Stage B2)
    const cmdMarkers = (((S.snap.command_evidence || {}).assessment || {}).timeline_markers) || [];
    for (const cm of cmdMarkers) {
      if (!cm || cm.t === null || cm.t === undefined || cm.t < z0 || cm.t > z1) continue;
      const mx = xOf(cm.t);
      const mcol = cm.category === "unauthorized_or_suspicious" ? "#ef4444" : (cm.category === "insecure_automation" ? "#f59e0b" : "#38bdf8");
      const mk = svgEl("polygon", {
        points: mx + "," + (AXIS_H - 9) + " " + (mx + 4.5) + "," + (AXIS_H - 4.5) + " " + mx + "," + AXIS_H + " " + (mx - 4.5) + "," + (AXIS_H - 4.5),
        fill: mcol,
        stroke: "#0b0e17",
        "stroke-width": 1,
        style: "cursor:pointer",
      });
      mk.addEventListener("mousemove", (ev) => showTip(ev, (cm.label || cm.group_id || "Command finding") + " · " + utc(cm.t, true)));
      mk.addEventListener("mouseleave", hideTip);
      mk.addEventListener("click", (ev) => {
        ev.stopPropagation();
        S.cmdFilterQuery = cm.group_id || "";
        S.cmdFilterMode = "all";
        S.cmdFilterExplicitId = null;
        switchTab("commands");
      });
      svg.appendChild(mk);
    }

    // Playhead indicator + sliding window highlight
    if (S.tl.playhead !== null) {
      const px = xOf(S.tl.playhead);
      if (S.tl.mode === "win") {
        const wx0 = Math.max(LBL_W, xOf(S.tl.playhead - S.tl.width));
        svg.appendChild(svgEl("rect", {
          x: wx0, y: AXIS_H, width: Math.max(2, px - wx0), height: H - AXIS_H,
          fill: "rgba(34, 211, 238, 0.12)", "pointer-events": "none",
        }));
      }
      svg.appendChild(svgEl("line", { x1: px, y1: 0, x2: px, y2: H, stroke: "#22d3ee", "stroke-width": 2 }));
      svg.appendChild(svgEl("polygon", { points: (px - 5) + ",0 " + (px + 5) + ",0 " + px + ",8", fill: "#22d3ee" }));
    }

    // Scrubbing on click/drag
    svg.onmousedown = (ev) => {
      const r = svg.getBoundingClientRect();
      const x = ev.clientX - r.left;
      if (x < LBL_W) return;
      setPlayhead(tOf(x));
      const mv = (e2) => setPlayhead(tOf(e2.clientX - r.left));
      const up = () => { window.removeEventListener("mousemove", mv); window.removeEventListener("mouseup", up); };
      window.addEventListener("mousemove", mv);
      window.addEventListener("mouseup", up);
    };

    const atEl = $("#tl-at");
    if (atEl) atEl.textContent = S.tl.playhead !== null ? ("Playhead: " + utc(S.tl.playhead, true)) : (utc(z0) + " → " + utc(z1));
  }

  function setPlayhead(t) {
    S.tl.playhead = t;
    renderTimeline();
    renderCanvas();
    renderDock();
  }

  function zoomTimelineToEpisode(ep) {
    if (!ep || ep.t === null || ep.t === undefined) return;
    const span = Math.max(1800, ((ep.t1 || ep.t) - ep.t) * 2);
    S.tl.z0 = Math.max(S.tl.t0, ep.t - span);
    S.tl.z1 = Math.min(S.tl.t1, (ep.t1 || ep.t) + span);
    switchTab("timeline");
  }

  function selectedEpisodeObj() {
    if (S.selectedEpId && S.epMap.has(S.selectedEpId)) return S.epMap.get(S.selectedEpId);
    if (S.selectedEdgeId) {
      const e = S.edgeMap.get(S.selectedEdgeId);
      const eid = e && (e.episodes || [])[0];
      if (eid && S.epMap.has(eid)) return S.epMap.get(eid);
    }
    return null;
  }

  function syncTlSelection() {
    const btn = $("#tl-peak");
    if (!btn) return;
    btn.disabled = !selectedEpisodeObj();
  }

  function stepEpisode(dir) {
    const eps = (S.snap.episodes || []).filter((e) => S.showBase || (e.state !== "base" && !e.marked));
    if (!eps.length) return;
    const curEp = selectedEpisodeObj();
    let idx = curEp ? eps.findIndex((e) => e.id === curEp.id) : (dir > 0 ? -1 : eps.length);
    idx = (idx + dir + eps.length) % eps.length;
    const ep = eps[idx];
    selectEpisode(ep.id);
    setPlayhead(ep.t1 || ep.t);
  }

  function togglePlay() {
    S.tl.playing = !S.tl.playing;
    const b = $("#tl-play");
    if (b) { b.textContent = S.tl.playing ? "⏸ Pause" : "▶ Play"; b.classList.toggle("on", S.tl.playing); }
    if (!S.tl.playing) return;
    if (S.tl.playhead === null || S.tl.playhead >= S.tl.z1) S.tl.playhead = S.tl.z0;
    let last = performance.now();
    const tick = (now) => {
      if (!S.tl.playing) return;
      const dt = (now - last) / 1000;
      last = now;
      const span = Math.max(1, S.tl.z1 - S.tl.z0);
      S.tl.playhead += (span / S.tl.speed) * dt;
      if (S.tl.playhead >= S.tl.z1) {
        S.tl.playhead = S.tl.z1;
        S.tl.playing = false;
        if (b) { b.textContent = "▶ Play"; b.classList.remove("on"); }
      }
      renderTimeline();
      renderCanvas();
      if (S.tl.playing) requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  }

  // ── Baseline Drawer ────────────────────────────────────────────────────────
  function toggleMarkedDrawer() {
    const d = $("#ws-drawer");
    if (!d) return;
    if (!d.hidden) { d.hidden = true; return; }
    clearEl(d);
    const marked = (S.snap.episodes || []).filter((e) => e.marked);
    d.appendChild(el("div", { class: "ws-drawer-hdr" },
      el("strong", { text: "Marked as Baseline (" + marked.length + ")" }),
      el("button", { class: "dk-btn", text: "Close", onclick: () => { d.hidden = true; } })));
    if (!marked.length) {
      d.appendChild(el("div", { class: "ins-k", text: "No episodes marked as baseline yet. Click any link on the graph and click Baseline, or click Baseline on an Attack Chain card." }));
    } else {
      for (const ep of marked) {
        d.appendChild(el("div", { class: "dk-card" },
          el("div", { class: "dk-card-top" },
            el("span", { class: "badge b-low", text: ep.id }),
            el("span", { class: "dk-card-title", text: ep.headline || ep.what }),
            el("button", {
              class: "dk-btn", style: { marginLeft: "auto" }, text: "Restore",
              onclick: () => { toggleBaselineMark(ep); d.hidden = true; },
            }))));
      }
    }
    d.hidden = false;
  }

