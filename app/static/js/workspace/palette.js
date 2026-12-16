/* Workspace script, part palette: Left sidebar entity palette and log sources, the graph filters popover. Load order: pages.WS_JS. */
"use strict";
  // ── Left Sidebar: Entity Palette + Log Sources ─────────────────────────────
  let palSearch = "";
  function renderPalette() {
    const host = $("#ws-palette");
    if (!host) return;
    clearEl(host);

    const searchInp = el("input", {
      type: "search", class: "pal-search", placeholder: "Search types or sources…",
      value: palSearch, spellcheck: "false",
      oninput: (ev) => { palSearch = ev.target.value; renderPaletteList(body); },
    });
    const body = el("div", { class: "pal-body" });
    host.appendChild(el("div", { class: "pal-head" },
      el("div", { class: "pal-title" }, "Entities & Sources", el("span", { text: OFFLINE ? "Offline" : "Drag to drop" })),
      searchInp));
    host.appendChild(body);
    renderPaletteList(body);
  }

  function renderPaletteList(body) {
    clearEl(body);
    const q = palSearch.trim().toLowerCase();

    // 1. Draggable Entity Types (live mode)
    if (!OFFLINE) {
      for (const grp of PALETTE_GROUPS) {
        const items = grp.items.filter((it) => !q || it.label.toLowerCase().includes(q) || it.kind.includes(q));
        if (!items.length) continue;
        const gEl = el("div", { class: "pal-group" }, el("div", { class: "pal-gtitle", text: grp.title }));
        for (const it of items) {
          const row = el("div", {
            class: "pal-item", draggable: true, title: "Drag onto canvas or click to search in Splunk",
            onclick: () => openDropPop(60, 60, it.kind, it.label, it.hint),
          },
            el("span", { class: "pal-dot", style: { background: it.color } }),
            el("span", { text: it.label }));
          row.addEventListener("dragstart", (ev) => {
            ev.dataTransfer.setData("text/x-voyager-kind", it.kind);
            ev.dataTransfer.setData("text/x-voyager-label", it.label);
            ev.dataTransfer.setData("text/x-voyager-hint", it.hint);
          });
          gEl.appendChild(row);
        }
        body.appendChild(gEl);
      }
    }

    // 2. Log Sources (index · sourcetype)
    const sources = S.snap ? synthSources(S.snap) : [];
    const filtSrc = sources.filter((s) => !q || s.name.toLowerCase().includes(q));
    if (filtSrc.length) {
      const gEl = el("div", { class: "pal-group" },
        el("div", { class: "pal-gtitle", text: "Log Sources (" + filtSrc.length + ")" }));
      for (const s of filtSrc) {
        const nid = "src:" + s.name;
        const active = S.selected.has(nid);
        const sevCol = s.sev === "high" ? TYPE_COLOR.high : (s.sev === "medium" ? TYPE_COLOR.medium : TYPE_COLOR.source);
        const row = el("div", {
          class: "pal-src" + (active ? " on" : ""),
          title: s.name + " · " + s.events + " events · " + (s.episodes || []).length + " episodes",
          onclick: () => {
            if (S.nodeMap.has(nid)) {
              selectNode(nid, false);
              panToNode(nid);
            } else {
              // Highlight first episode/link from this log source
              const epId = (s.episodes || [])[0];
              if (epId) selectEpisode(epId);
              else {
                S.showLogSourceEdges = true;
                buildGraph();
                runLayout(S.layout, true);
                if (S.nodeMap.has(nid)) { selectNode(nid, false); panToNode(nid); }
              }
            }
          },
        },
          el("span", { class: "pal-sev", style: { background: sevCol } }),
          el("span", { class: "pal-src-name", text: s.name }),
          el("span", { class: "pal-badge", text: fmtNum(s.events) }));
        gEl.appendChild(row);
      }
      body.appendChild(gEl);
    }

    // 3. Mapped Key Entities
    const keys = S.nodes.filter((n) => n.layer === "key" && (!q || n.label.toLowerCase().includes(q)));
    if (keys.length) {
      const gEl = el("div", { class: "pal-group" },
        el("div", { class: "pal-gtitle", text: "Key Entities (" + keys.length + ")" }));
      for (const k of keys) {
        const active = S.selected.has(k.id);
        gEl.appendChild(el("div", {
          class: "pal-src" + (active ? " on" : ""),
          title: k.label + " (" + k.sublabel + ")",
          onclick: () => { selectNode(k.id, false); panToNode(k.id); },
        },
          el("span", { class: "pal-dot", style: { background: k.color } }),
          el("span", { class: "pal-src-name", text: k.label }),
          el("span", { class: "pal-badge", text: String(k.deg) })));
      }
      body.appendChild(gEl);
    }
  }

  // ── Floating Graph Filters Popover (OGI-style) ─────────────────────────────
  function renderDensityBar(shownNodes, shownEdges) {
    let bar = $("#ws-density");
    const stage = $("#ws-canvas");
    if (!stage) return;
    if (!bar) {
      bar = el("div", { class: "ws-density", id: "ws-density", hidden: true });
      stage.appendChild(bar);
    }
    if (S.foldedCount <= 0 && !S.showAllNodes && !S.chainOnly && !S.showLogSourceEdges) {
      bar.hidden = true;
      return;
    }
    clearEl(bar);
    const msg = S.foldedCount > 0
      ? ("Relevant graph: " + shownNodes + " entities · " + (shownEdges || 0) + " links (" + S.foldedCount + " low-signal hidden)")
      : ("Showing all " + shownNodes + " entities · " + (shownEdges || 0) + " links");
    bar.appendChild(el("span", { text: msg }));
    bar.appendChild(el("button", {
      class: S.showAllNodes ? "on" : "",
      text: S.showAllNodes ? "Relevant only" : "Show all",
      onclick: () => { S.showAllNodes = !S.showAllNodes; runLayout(S.layout, true); },
    }));
    bar.appendChild(el("button", {
      class: S.chainOnly ? "on" : "",
      text: S.chainOnly ? "All links" : "Chain only",
      onclick: () => { S.chainOnly = !S.chainOnly; runLayout(S.layout, true); },
    }));
    bar.hidden = false;
  }

  function renderFiltersPop() {
    const pop = $("#ws-filters-pop");
    if (!pop) return;
    clearEl(pop);

    pop.appendChild(el("div", { class: "flt-sec", text: "Link Severity" }));
    for (const sev of ["high", "medium", "low"]) {
      const cnt = S.edges.filter((e) => !e.hard && e.sev === sev).length;
      const cb = el("input", {
        type: "checkbox", checked: S.sevs[sev],
        onchange: (ev) => { S.sevs[sev] = ev.target.checked; renderCanvas(); },
      });
      pop.appendChild(el("label", { class: "flt-row" }, cb,
        el("span", { class: "pal-dot", style: { background: TYPE_COLOR[sev] } }),
        el("span", { text: sev.toUpperCase() }),
        el("span", { class: "flt-cnt", text: String(cnt) })));
    }

    pop.appendChild(el("div", { class: "flt-sec", text: "Link Types" }));
    const catDefs = [
      ["user_cred", "Hard User ↔ Password", "#c084fc"],
      ["ids_cmd", "Command ↔ Suricata Alerts", TYPE_COLOR.high],
      ["http", "HTTP Payload Attacks", TYPE_COLOR.high],
      ["detection", "Detections", TYPE_COLOR.medium],
      ["exfil", "Exfiltration / C2", TYPE_COLOR.high],
      ["cred", "Credential Disclosures", TYPE_COLOR.cred],
      ["logon", "Notable Logons", TYPE_COLOR.account],
      ["change", "Behavior Changes", TYPE_COLOR.low],
    ];
    for (const [cat, label, col] of catDefs) {
      const cnt = S.edges.filter((e) => e.cat === cat).length;
      if (!cnt && cat !== "user_cred") continue;
      const cb = el("input", {
        type: "checkbox", checked: S.cats[cat] !== false,
        onchange: (ev) => { S.cats[cat] = ev.target.checked; renderCanvas(); },
      });
      pop.appendChild(el("label", { class: "flt-row" }, cb,
        el("span", { class: "pal-dot", style: { background: col } }),
        el("span", { text: label }),
        el("span", { class: "flt-cnt", text: String(cnt) })));
    }

    pop.appendChild(el("div", { class: "flt-sec", text: "Entity Nodes" }));
    const layerDefs = [
      ["key", "Key Entities", TYPE_COLOR.key],
      ["entity", "Affected Entities", TYPE_COLOR.ip],
      ["source", "Log Source Anomalies", TYPE_COLOR.source],
    ];
    for (const [key, label, col] of layerDefs) {
      const cnt = S.nodes.filter((n) => n.layer === key).length;
      const cb = el("input", {
        type: "checkbox", checked: S.layers[key],
        onchange: (ev) => { S.layers[key] = ev.target.checked; renderCanvas(); },
      });
      pop.appendChild(el("label", { class: "flt-row" }, cb,
        el("span", { class: "pal-dot", style: { background: col } }),
        el("span", { text: label }),
        el("span", { class: "flt-cnt", text: String(cnt) })));
    }

    pop.appendChild(el("div", { class: "flt-sec", text: "Display" }));
    pop.appendChild(el("label", { class: "flt-row" },
      el("input", {
        type: "checkbox", checked: S.showLogSourceEdges,
        onchange: (ev) => { S.showLogSourceEdges = ev.target.checked; buildGraph(); runLayout(S.layout, true); },
      }),
      el("span", { text: "Show all log-source links" })));
    pop.appendChild(el("label", { class: "flt-row" },
      el("input", { type: "checkbox", checked: S.showAllNodes, onchange: (ev) => { S.showAllNodes = ev.target.checked; runLayout(S.layout, true); } }),
      el("span", { text: "Include low-signal links" })));
    pop.appendChild(el("label", { class: "flt-row" },
      el("input", { type: "checkbox", checked: S.chainOnly, onchange: (ev) => { S.chainOnly = ev.target.checked; runLayout(S.layout, true); } }),
      el("span", { text: "Attack chain links only" })));
    pop.appendChild(el("label", { class: "flt-row" },
      el("input", { type: "checkbox", checked: S.showEdgeLabels, onchange: (ev) => { S.showEdgeLabels = ev.target.checked; renderCanvas(); } }),
      el("span", { text: "Link labels" })));
    pop.appendChild(el("label", { class: "flt-row" },
      el("input", { type: "checkbox", checked: S.showSourceAreas, onchange: (ev) => { S.showSourceAreas = ev.target.checked; renderCanvas(); } }),
      el("span", { text: "Log source areas" })));
    pop.appendChild(el("label", { class: "flt-row" },
      el("input", { type: "checkbox", checked: S.showCompromiseChains, onchange: (ev) => { S.showCompromiseChains = ev.target.checked; renderCanvas(); } }),
      el("span", { text: "Compromise chains" })));
    pop.appendChild(el("label", { class: "flt-row" },
      el("input", { type: "checkbox", checked: S.fadeUnselected, onchange: (ev) => { S.fadeUnselected = ev.target.checked; renderCanvas(); } }),
      el("span", { text: "Fade unselected" })));
  }

