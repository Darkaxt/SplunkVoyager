/* Workspace script, part menus: Drop-and-expand popover with live expansion, right-click context menus, toolbar button state. Load order: pages.WS_JS. */
"use strict";
  // ── Drop & Expand Popover + Live Splunk Expansion ──────────────────────────
  function openDropPop(x, y, kind, label, placeholder) {
    if (OFFLINE) return;
    const pop = $("#ws-drop-pop");
    if (!pop) return;
    clearEl(pop);
    const stage = $("#ws-canvas").getBoundingClientRect();
    const left = Math.max(12, Math.min(stage.width - 310, x));
    const top = Math.max(12, Math.min(stage.height - 135, y));
    pop.style.left = left + "px";
    pop.style.top = top + "px";

    const inp = el("input", { type: "text", placeholder: placeholder || ("Enter " + label + "…"), spellcheck: "false" });
    const go = () => {
      const val = inp.value.trim();
      if (!val) return;
      hideDropPop();
      expandEntityInSplunk(val);
    };
    inp.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") go();
      if (ev.key === "Escape") hideDropPop();
    });
    pop.appendChild(el("div", { class: "ins-type" },
      el("span", { class: "pal-dot", style: { background: TYPE_COLOR[kind] || TYPE_COLOR.accent } }),
      "Drop & Expand · " + label));
    pop.appendChild(inp);
    pop.appendChild(el("div", { class: "ws-drop-actions" },
      el("button", { text: "Cancel", onclick: hideDropPop }),
      el("button", { class: "primary", text: "Search & Map in Splunk", onclick: go })));
    pop.hidden = false;
    inp.focus();
  }

  function hideDropPop() {
    const pop = $("#ws-drop-pop");
    if (pop) pop.hidden = true;
  }

  async function expandEntityInSplunk(value) {
    if (OFFLINE || !SLUG) return;
    const v = String(value || "").trim();
    if (!v) return;
    if (S.snap && S.snap.keepalive === false && S.snap.keepalive_url && window.Voyager && window.Voyager.openKeepalive) {
      window.Voyager.openKeepalive(S.snap.keepalive_url, { auto: true });
    }
    // The toolbar status may be off-screen or replaced by a running job's next poll.
    const failed = (message) => {
      setStatus(message, false);
      const notice = el("button", { id: "ws-expand-error", class: "wb-notice", type: "button",
        role: "alert", text: message + "  ·  Dismiss", onclick: () => notice.remove() });
      $("#ws-expand-error")?.remove();
      document.body.appendChild(notice);
    };
    $("#ws-expand-error")?.remove();
    setStatus("Queueing search…", true);
    try {
      const r = await fetch("/api/inv/" + encodeURIComponent(SLUG) + "/entities", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ values: [v] }),
      });
      const d = await r.json().catch(() => null);
      if (!r.ok) {
        failed(d?.message || `Search request failed (HTTP ${r.status}). Check Jobs before trying again.`);
        return;
      }
      if (d?.status !== "started" || !d.job) {
        failed("Search not confirmed. Check Jobs before trying again.");
        return;
      }
      setStatus("Search queued…", true);
      startPolling();
    } catch {
      failed("Search not confirmed. Check Jobs before trying again.");
    }
  }

  async function removeEntityFromInvestigation(value) {
    if (OFFLINE || !SLUG) return;
    const v = String(value || "").trim();
    if (!v) return;
    const url = "/api/inv/" + encodeURIComponent(SLUG) + "/entities";
    try {
      const r1 = await fetch(url, {
        method: "DELETE",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ values: [v] }),
      });
      const d1 = await r1.json();
      if (r1.status === 409 && d1 && d1.confirm) {
        const vc = window.Voyager && window.Voyager.vConfirm;
        if (!vc) { setStatus(d1.message || "Confirmation dialog unavailable", false); return; }
        const res = await vc(d1.confirm);
        if (!res) return;
        const extra = (res && typeof res === "object") ? res : {};
        const tok = (res && typeof res === "object") ? res.confirm : res;
        const payload = { values: [v], ...extra, confirm: d1.confirm.type ? tok : d1.confirm.token };
        const r2 = await fetch(url, {
          method: "DELETE",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        const d2 = await r2.json();
        if (!r2.ok) { setStatus(d2.message || "Could not remove entity", false); return; }
        setStatus((payload.blacklist ? "Cleared & blacklisted " : "Cleared ") + v + "…", true);
        startPolling();
        return;
      }
      if (!r1.ok) { setStatus((d1 && d1.message) || "Could not remove entity", false); return; }
      setStatus("Removed " + v + "…", true);
      startPolling();
    } catch (e) {
      setStatus("Request failed: " + e.message, false);
    }
  }

  async function toggleBaselineMark(ep) {
    if (!ep) return;
    const next = !ep.marked;
    if (OFFLINE) {
      ep.marked = next;
      afterMarksChanged();
      return;
    }
    try {
      const r = await fetch("/api/inv/" + encodeURIComponent(SLUG) + "/workspace/baseline", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ key: ep.key, on: next }),
      });
      if (r.ok) {
        ep.marked = next;
        afterMarksChanged();
      }
    } catch (_) { /* ignore */ }
  }

  function afterMarksChanged() {
    buildGraph();
    syncMarkedBtn();
    renderCanvas();
    renderInspector();
    renderDock();
    renderTimeline();
  }

  // ── Right-Click Context Menus (Maltego style) ──────────────────────────────
  function showNodeMenu(x, y, n) {
    const m = $("#ws-menu");
    if (!m) return;
    clearEl(m);
    const addBtn = (text, fn) => m.appendChild(el("button", { text, onclick: () => { hideMenu(); fn(); } }));
    const sep = () => m.appendChild(el("div", { class: "m-sep" }));

    m.appendChild(el("div", { class: "m-hdr", text: n.label }));
    if (S.foldedCount > 0 || S.expandedNodes.has(n.id)) {
      const nbs = (S.adj.get(n.id) || new Set()).size;
      const isExp = S.expandedNodes.has(n.id);
      addBtn(isExp ? "Collapse connected nodes" : ("+ Expand connected nodes (" + nbs + ")"), () => {
        if (isExp) S.expandedNodes.delete(n.id); else S.expandedNodes.add(n.id);
        runLayout(S.layout, true);
      });
    }
    if (!OFFLINE && (n.layer === "entity" || n.layer === "key")) {
      addBtn("⚡ Search & Expand in Splunk", () => expandEntityInSplunk(n.data.value || n.label));
      if (n.layer === "key") {
        addBtn("✕ Remove from investigation…", () => removeEntityFromInvestigation(n.data.value || n.label));
      }
      sep();
    }
    if (n.layer === "episode") {
      addBtn(n.data.marked ? "↺ Restore from Baseline" : "⊘ Mark Episode as Baseline", () => toggleBaselineMark(n.data));
      addBtn("⏱ Zoom Timeline to Episode", () => zoomTimelineToEpisode(n.data));
      sep();
    }
    addBtn("◎ Focus 1-hop Neighbors", () => { S.focusMode = 1; syncFocusBtn(); renderCanvas(); });
    addBtn("◎ Focus 2-hop Neighbors", () => { S.focusMode = 2; syncFocusBtn(); renderCanvas(); });
    if (S.focusMode > 0) addBtn("✕ Reset Focus", () => { S.focusMode = 0; syncFocusBtn(); renderCanvas(); });
    if (n.layer !== "source" && n.kind !== "cred") {
      addBtn("⛓ Set as Main Anchor (Recompute Chains)", () => {
        S.chainAnchorOverride = n.id;
        S.selectedChainTarget = null;
        S.showCompromiseChains = true;
        renderCanvas();
        renderDock();
      });
    }
    sep();
    const isPin = S.pinned.has(n.id);
    addBtn(isPin ? "Unpin Position" : "Pin Position", () => {
      if (isPin) S.pinned.delete(n.id); else S.pinned.add(n.id);
      renderCanvas();
    });
    addBtn("Hide Node(s)", () => {
      const ids = S.selected.size ? Array.from(S.selected) : [n.id];
      ids.forEach((id) => S.hidden.add(id));
      pushUndo({ type: "hide", ids });
      clearSelection();
      syncHiddenBtn();
    });
    addBtn("Copy Value", () => copyText((n.data && n.data.value) || n.label));

    positionMenu(m, x, y);
  }

  function showStageMenu(x, y) {
    const m = $("#ws-menu");
    if (!m) return;
    clearEl(m);
    const addBtn = (text, fn) => m.appendChild(el("button", { text, onclick: () => { hideMenu(); fn(); } }));
    addBtn("⊡ Fit Graph to Screen", fitGraph);
    addBtn("↻ Re-run Current Layout", () => runLayout(S.layout, true));
    if (S.focusMode > 0) addBtn("✕ Reset Focus", () => { S.focusMode = 0; syncFocusBtn(); renderCanvas(); });
    if (S.hidden.size > 0) addBtn("Show Hidden Nodes (" + S.hidden.size + ")", restoreHidden);
    positionMenu(m, x, y);
  }

  function positionMenu(m, x, y) {
    m.hidden = false;
    const r = m.getBoundingClientRect();
    m.style.left = Math.min(window.innerWidth - r.width - 8, Math.max(8, x)) + "px";
    m.style.top = Math.min(window.innerHeight - r.height - 8, Math.max(8, y)) + "px";
  }

  function hideMenu() {
    const m = $("#ws-menu");
    if (m) m.hidden = true;
  }

  function restoreHidden() {
    S.hidden.clear();
    syncHiddenBtn();
    renderCanvas();
  }

  function syncHiddenBtn() {
    const b = $("#ws-hidden-btn");
    if (!b) return;
    b.hidden = S.hidden.size === 0;
    b.textContent = "Hidden (" + S.hidden.size + ")";
  }

  function syncFocusBtn() {
    const b = $("#ws-focus");
    if (!b) return;
    const lbl = S.focusMode === 0 ? "◎ Focus" : ("◎ " + S.focusMode + "-hop");
    b.textContent = lbl;
    b.classList.toggle("on", S.focusMode > 0);
  }

  function syncMarkedBtn() {
    const b = $("#ws-marked");
    if (!b || !S.snap) return;
    const n = (S.snap.episodes || []).filter((e) => e.marked).length;
    b.textContent = "Marked (" + n + ")";
    b.classList.toggle("on", n > 0);
  }

  function setStatus(msg, busy) {
    const elS = $("#ws-status");
    if (!elS) return;
    elS.textContent = msg || "";
    elS.classList.toggle("busy", Boolean(busy));
  }

