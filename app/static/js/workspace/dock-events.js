/* Workspace script, part dock-events: Dock: claims with witnesses, key events, HTTP and PowerShell tabs. Load order: pages.WS_JS. */
"use strict";
  // E(f): what the report claims, each with the exact observed witnesses that support or oppose it
  function witnessChip(w, e, contraText) {
    const rsn = e.reason || (e.contradiction && contraText ? contraText(e.contradiction) : e.contradiction || "");
    const why = [e.role, rsn].filter((x) => x).join(": ");
    return el("button", {
      class: "dk-wit" + (S.focusW === w.id ? " on" : "") + (w.proof === "stored" ? "" : " noproof"),
      "data-w": w.id,
      title: (w.summary || w.kind || "") + (why ? " (" + why + ")" : "") +
        (w.proof === "stored" ? " - proof " + w.ref : " - proof not stored"),
      onclick: (ev) => { ev.stopPropagation(); focusWitness(w.id); },
    }, w.id + " · " + utc(w.t, true) + " · " + (w.source || "—") + " · " + (w.summary || w.kind || "") +
      (why ? " · " + why : "") + (w.proof === "stored" ? "" : " · proof not stored"));
  }

  function renderClaims(host, snap) {
    const claims = snap.claims || [];
    if (!claims.length) return;
    const wm = new Map((snap.witnesses || []).map((w) => [w.id, w]));
    const gm = new Map((snap.gaps || []).map((g) => [g.id, g]));
    const cm = new Map((snap.contradictions || []).map((x) => [x.id, x]));
    const contraText = (v) => (cm.get(v)?.text || v || "");
    host.appendChild(el("div", { class: "dk-sec-title", text: "Claims and their evidence (" + claims.length + ")" }));
    const status = { "shown": "SHOWN", "not shown": "NOT SHOWN", "against": "CONTRADICTED", "possible": "POSSIBLE",
      "not examined": "NOT EXAMINED" };
    for (const c of claims) {
      const side = (lbl, edges) => {
        const ws = (edges || []).map((e) => [wm.get(e.w), e]).filter((x) => x[0]);
        return ws.length ? el("div", { class: "dk-claim-side" }, el("span", { class: "dk-ans-lbl", text: lbl }),
          ...ws.map(([w, e]) => witnessChip(w, e, contraText))) : null;
      };
      host.appendChild(el("div", { class: "dk-claim st-" + c.status.replaceAll(" ", "-"), "data-c": c.id },
        el("div", { class: "dk-card-top" },
          el("span", { class: "badge b-claim", text: c.id + " · " + (status[c.status] || c.status) }),
          el("span", { class: "dk-card-title", text: c.text })),
        side("Supports:", c.support),
        side("Against:", c.oppose),
        (c.contradictions || []).length ? el("div", { class: "dk-claim-side" },
          el("span", { class: "dk-ans-lbl", text: "Contradicted by:" }),
          ...c.contradictions.map((t) => el("span", { class: "dk-wit noproof", text: contraText(t) + " · no witness kept" })))
          : null,
        // E(g): what would settle it, most decisive first; nothing is pulled from here
        gapSide((c.gaps || []).map((id) => gm.get(id)).filter((g) => g))));
    }
  }

  // one chip per state, in rank order; its gaps (source, window, cost) are listed only when it is opened
  function gapSide(gs) {
    if (!gs.length) return null;
    const groups = new Map();
    for (const g of gs) {
      if (!groups.has(g.state)) groups.set(g.state, []);
      groups.get(g.state).push(g);
    }
    const line = (g) => el("div", { class: "dk-gap-line", title: g.cost,
      text: g.id + " · " + g.need + (g.source ? " · " + g.source : "") + " · " +
        (g.window && g.window[0] != null ? utcSpan(g.window[0], g.window[1], false).replace("\n", " ") : "—") +
        " · " + g.cost });
    const side = el("div", { class: "dk-claim-side" }, el("span", { class: "dk-ans-lbl", text: "Would settle it:" }));
    for (const [state, list] of groups) {
      const box = el("div", { class: "dk-gap-list", hidden: true });
      const chip = el("button", {
        type: "button", class: "dk-wit noproof dk-gap gs-" + state.replaceAll(" ", "-"),
        text: state + " · " + list.length,
        onclick: () => {
          if (!box.childElementCount) list.forEach((g) => box.appendChild(line(g)));
          box.hidden = !box.hidden;
        },
      });
      side.appendChild(chip);
      side.appendChild(box);
    }
    return side;
  }

  function focusWitness(wid) {
    const w = (S.snap.witnesses || []).find((x) => x.id === wid);
    if (!w) return;
    S.focusW = wid;
    const ep = (w.eps || []).find((e) => S.epMap.has(e));
    if (ep) selectEpisode(ep);                           // the canvas pans to it, the dock marks it
    else {                                               // no episode: nothing stale stays selected
      S.selected.clear();
      S.primaryId = null;
      S.selectedEpId = null;
      S.selectedEdgeId = null;
      renderInspector();
      syncTlSelection();
    }
    if (w.t < S.tl.z0 || w.t > S.tl.z1) {                // outside the zoom: pan to it, same span
      const span = S.tl.z1 - S.tl.z0;
      S.tl.z0 = Math.max(S.tl.t0, Math.min(w.t - span / 2, S.tl.t1 - span));
      S.tl.z1 = Math.min(S.tl.t1, S.tl.z0 + span);
    }
    setPlayhead(w.t);
    for (const n of $$(".dk-wit")) n.classList.toggle("on", n.getAttribute("data-w") === wid);
  }

  function renderKeyEvents(host) {
    const tb = el("div", { class: "dk-toolbar" },
      el("input", {
        type: "search", placeholder: "Search interpreted events, users, hosts, sources…", value: S.evFilter.q,
        oninput: (ev) => { S.evFilter.q = ev.target.value; renderDock(); },
      }));
    for (const sev of ["all", "high", "medium", "low"]) {
      tb.appendChild(el("button", {
        class: "dk-pill" + (S.evFilter.sev === sev ? " on" : ""),
        text: sev === "all" ? "All severities" : sev.toUpperCase(),
        onclick: () => { S.evFilter.sev = sev; renderDock(); },
      }));
    }
    host.appendChild(tb);

    const q = S.evFilter.q.trim().toLowerCase();
    const rows = [];
    for (const ep of filteredEpisodes()) {
      if (S.evFilter.sev !== "all" && ep.sev !== S.evFilter.sev) continue;
      if (ep.events && ep.events.length) {
        for (const evRow of ep.events.slice(0, 60)) {
          const t = evRow[0], h = evRow[1], raw = evRow[2];
          let summary = evRow[3], fields = evRow[4] ? { ...evRow[4] } : {};
          const isPtrCmd = fields.command && /^(?:0x[0-9a-fA-F]{4,}\s*)+$/.test(String(fields.command).trim());
          const needsReinterp = !summary || isPtrCmd || (raw && (summary.includes('{"') || (!fields.command && (raw.includes('"EXECVE"') || raw.includes('"PROCTITLE"') || raw.includes('"SYSCALL"') || raw.includes('"event_type":"alert"') || raw.includes('"event_type": "alert"') || raw.includes('ExecuteCommand') || raw.includes('"category_name"') || (raw.includes('"api"') && raw.includes('command'))))));
          if (needsReinterp) {
            const ci = clientInterpretEvent(raw, ep);
            if (ci.summary) summary = ci.summary;
            fields = { ...fields, ...(ci.fields || {}) };
            if (isPtrCmd && !(ci.fields && ci.fields.command)) delete fields.command;
          }
          const fieldTxt = fields ? Object.entries(fields).map(([k, v]) => k + "=" + v).join(" ") : "";
          const hay = (ep.id + " " + ep.source + " " + h + " " + ep.headline + " " + summary + " " + fieldTxt + " " + raw).toLowerCase();
          if (q && !hay.includes(q)) continue;
          rows.push({ ep, t: t || ep.t, host: h || (ep.hosts || [])[0] || "—", summary, fields: fields || {}, raw });
        }
      } else {
        const hay = (ep.id + " " + ep.source + " " + (ep.hosts || []).join(" ") + " " + ep.headline + " " + ep.summary).toLowerCase();
        if (q && !hay.includes(q)) continue;
        rows.push({ ep, t: ep.t, host: (ep.hosts || [])[0] || "—", summary: ep.summary || ep.headline, fields: {}, raw: "" });
      }
    }
    rows.sort((a, b) => (a.t || 0) - (b.t || 0));

    // Aggregate identical repeated events (same episode, host, interpreted summary, and command)
    const aggMap = new Map();
    const aggRows = [];
    for (const r of rows) {
      const cmdK = (r.fields && r.fields.command) ? String(r.fields.command).trim() : "";
      const ak = r.ep.id + "|" + r.host + "|" + r.summary + "|" + cmdK;
      const cur = aggMap.get(ak);
      if (!cur) {
        const item = { ...r, t0: r.t, t1: r.t, count: 1 };
        aggMap.set(ak, item);
        aggRows.push(item);
      } else {
        cur.count += 1;
        if (r.t && (!cur.t0 || r.t < cur.t0)) cur.t0 = r.t;
        if (r.t && r.t > (cur.t1 || 0)) cur.t1 = r.t;
      }
    }

    const shown = aggRows.slice(0, 300);
    const count = shown.length === aggRows.length ? shown.length : `${shown.length} of ${aggRows.length}`;
    tb.appendChild(el("span", { text: Array.isArray(S.snap.episodes) ? `Rows shown: ${count}` : "Not examined" }));
    if (!aggRows.length) {
      host.appendChild(el("div", { class: "dk-empty", text: "No key events match the current filter." }));
      return;
    }

    const tbl = el("table", { class: "dk-table" },
      el("thead", null, el("tr", null,
        el("th", { text: "Time (UTC)" }), el("th", { text: "Ep" }), el("th", { text: "Sev" }),
        el("th", { text: "Log Source" }), el("th", { text: "Host" }), el("th", { text: "Interpreted Event" }))));
    const tbody = el("tbody");
    for (const r of shown) {
      const cell = el("td");
      cell.appendChild(el("div", { class: "ev-interp", text: r.summary }));
      if (r.fields && r.fields.command) {
        cell.appendChild(el("div", {
          class: "code-snip",
          style: { maxHeight: "none", marginTop: "4px", whiteSpace: "pre-wrap", wordBreak: "break-word", color: "#93c5fd" },
          text: r.fields.command,
        }));
      }
      const fEntries = Object.entries(r.fields || {}).filter(([k]) => k !== "command").slice(0, 9);
      const corrNodes = buildGroupedCorrNodes(r.ep.ids_matches, r.ep.cmd_matches);
      if (fEntries.length || corrNodes.length) {
        const chips = el("div", { class: "ev-chips" }, ...corrNodes);
        for (const [k, v] of fEntries) {
          chips.appendChild(el("span", { class: "ev-chip" }, el("b", { text: k + "=" }), String(v)));
        }
        cell.appendChild(chips);
      }
      if (r.raw) {
        const rawBox = el("div", { class: "code-snip ev-raw-box", hidden: true, text: r.raw });
        const rawBtn = el("button", {
          class: "ev-raw-btn", text: "Raw log ▸",
          onclick: (ev) => {
            ev.stopPropagation();
            rawBox.hidden = !rawBox.hidden;
            rawBtn.textContent = rawBox.hidden ? "Raw log ▸" : "Hide raw ▾";
          },
        });
        cell.appendChild(rawBtn);
        cell.appendChild(rawBox);
      }
      const timeCell = el("td", { class: "mono", style: { whiteSpace: "nowrap" } },
        el("div", { text: utc(r.t0, true) }),
        r.count > 1 && r.t1 && r.t1 !== r.t0 ? el("div", { class: "ins-k", text: "→ " + utc(r.t1, true) }) : null);
      const sevCell = el("td", null,
        el("span", { class: "badge b-" + (r.ep.sev || "low"), text: (r.ep.sev || "low").toUpperCase() }),
        r.count > 1 ? el("span", { class: "badge b-chain", style: { marginLeft: "4px" }, text: fmtNum(r.count) + "×" }) : null);
      tbody.appendChild(el("tr", {
        class: S.selectedEpId === r.ep.id ? "on" : "",
        onclick: () => selectEpisode(r.ep.id),
      },
        timeCell,
        el("td", { class: "mono", text: r.ep.id }),
        sevCell,
        el("td", { class: "mono", text: r.ep.source || "—" }),
        el("td", { class: "mono", text: r.host }),
        cell));
    }
    tbl.appendChild(tbody);
    host.appendChild(tbl);
  }

  function renderHttpTab(host) {
    const ha = S.snap.http_analysis || { stats: {}, items: [] };
    const st = ha.stats || {};
    const items = ha.items || [];

    const tb = el("div", { class: "dk-toolbar" },
      el("input", {
        type: "search", placeholder: "Filter HTTP payloads, URIs, params, IPs…", value: S.httpFilter.q,
        oninput: (ev) => { S.httpFilter.q = ev.target.value; renderDock(); },
      }));
    const stages = new Map(), categories = new Map(), origins = new Map();
    for (const it of items) {
      const origin = it.origin === "network_run" ? "network runs" : it.origin === "http_logs" ? "HTTP logs" : "unknown origin";
      origins.set(origin, (origins.get(origin) || 0) + 1);
      stages.set(it.stage, (stages.get(it.stage) || 0) + 1);
      if (it.category_label) categories.set(it.category_label, (categories.get(it.category_label) || 0) + 1);
    }
    if (!categories.has(S.httpFilter.cat)) S.httpFilter.cat = "all";
    for (const stage of ["all", "exploitation", "extraction", "enumeration", "probing"]) {
      const cnt = stage === "all" ? items.length : (stages.get(stage) || 0);
      tb.appendChild(el("button", {
        class: "dk-pill" + (S.httpFilter.stage === stage ? " on" : ""),
        text: (stage === "all" ? "All" : stage) + " (" + cnt + ")",
        onclick: () => { S.httpFilter.stage = stage; renderDock(); },
      }));
    }
    const cats = [...categories.keys()];
    if (cats.length > 1) {
      const sel = el("select", {
        class: "ws-sel",
        onchange: (ev) => { S.httpFilter.cat = ev.target.value; renderDock(); },
      }, el("option", { value: "all", text: "All attack types" }),
        ...cats.map((c) => el("option", { value: c, text: c + " (" + categories.get(c) + ")" })));
      sel.value = S.httpFilter.cat;
      tb.appendChild(sel);
    }
    host.appendChild(tb);

    const [hLo, hHi] = (st.t0 != null || st.t1 != null) ? [st.t0, st.t1] : spanBounds(items);
    const hWinTxt = (hLo != null || hHi != null) ? (" · Window: " + utcSpan(hLo, hHi, false).replace(/\n/g, " ")) : "";
    const scan = st.total_http_events == null ? [] : ["HTTP log events scanned: " + fmtNum(st.total_http_events)];
    const metaLine = scan.concat([...origins].map(([name, count]) =>
      `Payloads from ${name}: ${fmtNum(count)}`)).join(" · ") + hWinTxt;
    host.appendChild(el("div", { class: "ins-k", style: { marginBottom: "8px" }, text: metaLine }));

    const q = S.httpFilter.q.trim().toLowerCase();
    const selN = S.primaryId ? S.nodeMap.get(S.primaryId) : null;
    const rows = items.filter((it) => {
      if (S.httpFilter.stage !== "all" && it.stage !== S.httpFilter.stage) return false;
      if (S.httpFilter.cat !== "all" && it.category_label !== S.httpFilter.cat) return false;
      if (selN && selN.layer === "source" && !(it.log_sources || [it.log_source]).includes(selN.data.name)) return false;
      if (q) {
        const hay = (it.category_label + " " + it.stage + " " + it.site + " " + it.uri_path + " " +
          it.param + " " + it.decoded + " " + (it.source_ips || []).join(" ") + " " + it.log_source).toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const shown = rows.slice(0, 250);
    tb.appendChild(el("span", { text: `Rows shown: ${shown.length} of ${rows.length} matching` }));
    if (!rows.length) {
      host.appendChild(el("div", {
        class: "dk-empty",
        text: items.length
          ? "No HTTP payloads match the active filter."
          : "No HTTP attack payloads matched by Payload Analyzer in this investigation's HTTP logs or network runs.",
      }));
      return;
    }

    const tbl = el("table", { class: "dk-table" },
      el("thead", null, el("tr", null,
        el("th", { text: "Stage" }), el("th", { text: "Category" }), el("th", { text: "Window (UTC)" }),
        el("th", { text: "Origin" }), el("th", { text: "Target" }), el("th", { text: "Param & Decoded Payload" }),
        el("th", { text: "Source IPs" }), el("th", { text: "Status" }), el("th", { text: "Reqs" }))));
    const tbody = el("tbody");
    for (const it of shown) {
      const matchEdge = S.edges.find((e) => e.cat === "http" &&
        ((it.episodes || []).some((eid) => (e.episodes || []).includes(eid)) ||
          (it.site && (S.nodeMap.get(e.to) || {}).label && S.nodeMap.get(e.to).label.toLowerCase() === it.site.toLowerCase())));
      tbody.appendChild(el("tr", {
        class: matchEdge && S.selectedEdgeId === matchEdge.id ? "on" : "",
        onclick: () => {
          if (matchEdge) { selectEdge(matchEdge.id, false); panToEdge(matchEdge.id); }
          else if ((it.episodes || [])[0]) selectEpisode(it.episodes[0]);
        },
      },
        el("td", null, el("span", { class: "badge b-" + (it.sev || "low"), text: it.stage.toUpperCase() })),
        el("td", null, el("span", { class: "badge b-http", text: it.category_label })),
        el("td", { class: "mono", style: { fontSize: "11px", whiteSpace: "pre" }, text: utcSpan(it.t0, it.t1, false) }),
        el("td", { class: "mono", text: it.origin === "network_run" ? "Network run " + (it.run_id || "") : (it.log_source || (it.origin === "http_logs" ? "HTTP logs" : "—")) }),
        el("td", { class: "mono", text: (it.site || "") + (it.uri_path || "") }),
        el("td", null, el("div", { class: "code-snip", text: (it.param ? it.param + " = " : "") + (it.decoded ?? "—") })),
        el("td", { class: "mono", text: (it.source_ips || []).join(", ") || "—" }),
        el("td", { class: "mono", text: (it.statuses || []).join(", ") || "—" }),
        el("td", { class: "mono", text: String(it.requests ?? "—") })));
    }
    tbl.appendChild(tbody);
    host.appendChild(tbl);
  }

  function renderPowershellTab(host) {
    const wa = S.snap.windows_analysis || { stats: {}, powershell_groups: [], logon_chains: [], applocker: [] };
    const st = wa.stats || {};
    const groups = wa.powershell_groups || [];
    const chains = wa.logon_chains || [];
    const alRows = wa.applocker || [];

    const tb = el("div", { class: "dk-toolbar" },
      el("input", {
        type: "search", placeholder: "Filter PowerShell payloads, decoded commands, hosts, accounts, IOCs…",
        value: S.psFilter.q,
        oninput: (ev) => { S.psFilter.q = ev.target.value; renderDock(); },
      }));
    for (const sv of ["all", "high", "medium", "low", "info"]) {
      const cnt = sv === "all" ? groups.length : groups.filter((g) => (g.severity || "info") === sv).length;
      if (sv !== "all" && cnt === 0) continue;
      tb.appendChild(el("button", {
        class: "dk-pill" + (S.psFilter.sev === sv ? " on" : ""),
        text: (sv === "all" ? "All" : sv.toUpperCase()) + " (" + cnt + ")",
        onclick: () => { S.psFilter.sev = sv; renderDock(); },
      }));
    }
    for (const [m, lbl] of [["all", "All payloads"], ["decoded", "Decoded only"], ["rare", "Rare (≤3×)"], ["remote", "Post-remote logon"]]) {
      tb.appendChild(el("button", {
        class: "dk-pill" + (S.psFilter.mode === m ? " on" : ""),
        text: lbl,
        onclick: () => { S.psFilter.mode = m; renderDock(); },
      }));
    }
    host.appendChild(tb);

    const [psLo, psHi] = (st.t0 != null || st.t1 != null) ? [st.t0, st.t1] : spanBounds([...groups, ...chains, ...alRows]);
    const psWinTxt = (psLo != null || psHi != null) ? (" · Window: " + utcSpan(psLo, psHi, false).replace(/\n/g, " ")) : "";
    const metaLine = "Scanned " + fmtNum(st.total_windows_events || 0) + " Windows events · " +
      fmtNum(st.ps_events || 0) + " PowerShell events collapsed into " + fmtNum(st.ps_groups || 0) + " distinct templates · " +
      fmtNum(st.decoded_payloads || 0) + " decoded · " +
      fmtNum(st.logon_sessions_joined || 0) + " LogonId → PS chains (" + fmtNum(st.remote_ps_sessions || 0) + " remote) · " +
      fmtNum(st.applocker_blocked || 0) + " AppLocker blocked/audit" + psWinTxt;
    host.appendChild(el("div", { class: "ins-k", style: { marginBottom: "8px" }, text: metaLine }));

    const q = S.psFilter.q.trim().toLowerCase();
    const filtered = groups.filter((g) => {
      if (S.psFilter.sev !== "all" && (g.severity || "info") !== S.psFilter.sev) return false;
      if (S.psFilter.mode === "decoded" && !(g.decoded && g.decoded.length)) return false;
      if (S.psFilter.mode === "rare" && !g.rare) return false;
      if (S.psFilter.mode === "remote" && !g.remote_logon) return false;
      if (q) {
        const hay = [
          g.summary, g.sample_cmd, g.effective_text, g.script_path,
          ...(g.categories || []), ...(g.hosts || []), ...(g.accounts || []),
          ...(g.parents || []), ...((g.iocs || {}).urls || []), ...((g.iocs || {}).ips || []),
          ...((g.iocs || {}).hosts || []), ...(g.applocker_files || []),
        ].join(" ").toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (!filtered.length && !chains.length && !alRows.length) {
      host.appendChild(el("div", {
        class: "dk-empty",
        text: groups.length
          ? "No PowerShell payloads match the active filter."
          : "No PowerShell executions, correlated logon chains, or AppLocker script records found in this investigation.",
      }));
      return;
    }

    if (filtered.length) {
      host.appendChild(el("h4", { class: "dk-subhead", text: "PowerShell Payloads (Grouped by Template · Signal First)" }));
      const tbl = el("table", { class: "dk-table" },
        el("thead", null, el("tr", null,
          el("th", { text: "Sev" }), el("th", { text: "Runs" }), el("th", { text: "Window (UTC)" }),
          el("th", { text: "Intent & Summary" }), el("th", { text: "Decoded / Effective Payload" }),
          el("th", { text: "Accounts & Hosts" }), el("th", { text: "Logon & AppLocker Context" }))));
      const tbody = el("tbody");
      for (const g of filtered) {
        const catsWrap = el("div", { class: "ev-chips", style: { marginBottom: "4px" } });
        for (const c of (g.categories || [])) {
          catsWrap.appendChild(el("span", { class: "badge b-http", text: c.replace(/_/g, " ") }));
        }
        if (g.decoded && g.decoded.length) {
          catsWrap.appendChild(el("span", { class: "badge b-high", text: "DECODED (" + g.decoded.length + ")" }));
        }
        if (g.applocker_blocked) {
          catsWrap.appendChild(el("span", { class: "badge b-medium", text: "APPLOCKER BLOCK" }));
        }
        if (g.remote_logon) {
          catsWrap.appendChild(el("span", { class: "badge b-src", text: "REMOTE LOGON" }));
        }
        const intentCell = el("td", null, catsWrap, el("div", { text: g.summary || "PowerShell execution" }));
        const payloadBox = el("td", null);
        if (g.decoded && g.decoded.length) {
          for (const d of g.decoded) {
            payloadBox.appendChild(el("div", { class: "ins-k", text: "Decoded (" + (d.encoding || "b64") + "):" }));
            payloadBox.appendChild(el("div", { class: "code-snip", text: (d.decoded || "").slice(0, 800) }));
          }
          const rawDet = el("details", { style: { marginTop: "4px" } },
            el("summary", { class: "ins-k", text: "Raw command line" }),
            el("div", { class: "code-snip", text: (g.sample_cmd || "").slice(0, 800) }));
          payloadBox.appendChild(rawDet);
        } else {
          payloadBox.appendChild(el("div", { class: "code-snip", text: (g.effective_text || g.sample_cmd || "").slice(0, 800) }));
        }
        const iocList = [...((g.iocs || {}).urls || []), ...((g.iocs || {}).ips || []), ...((g.iocs || {}).hosts || [])];
        if (iocList.length) {
          payloadBox.appendChild(el("div", { class: "ins-k", style: { marginTop: "4px" }, text: "IOCs: " + iocList.join(" · ") }));
        }

        const ctxLines = [];
        for (const ls of (g.logon_sessions || [])) {
          ctxLines.push((ls.account || "?") + (ls.src_ip ? " ← " + ls.src_ip : "") +
            (ls.logon_type_label ? " (" + ls.logon_type_label + ")" : "") +
            (ls.elevated ? " [Admin]" : ""));
        }
        for (const af of (g.applocker_files || [])) {
          ctxLines.push("AppLocker: " + af);
        }
        if ((g.parents || []).length) {
          ctxLines.push("Parent: " + g.parents.join(", "));
        }
        const tr = el("tr", {
          onclick: () => { if ((g.episodes || [])[0]) selectEpisode(g.episodes[0]); },
        },
          el("td", null, el("span", { class: "badge b-" + (g.severity || "low"), text: (g.severity || "info").toUpperCase() })),
          el("td", { class: "mono", text: String(g.count || 1) + (g.rare ? "× rare" : "×") }),
          el("td", { class: "mono", style: { fontSize: "11px", whiteSpace: "pre" }, text: utcSpan(g.t0, g.t1, true) }),
          intentCell,
          payloadBox,
          el("td", { class: "mono", text: ((g.accounts || []).join(", ") || "—") + "\n" + ((g.hosts || []).join(", ") || "—") }),
          el("td", { class: "mono", text: ctxLines.join("\n") || "—" }));
        tbody.appendChild(tr);
      }
      tbl.appendChild(tbody);
      host.appendChild(tbl);
    }

    if (chains.length) {
      host.appendChild(el("h4", { class: "dk-subhead", style: { marginTop: "14px" }, text: "Logon → Execution Chains (Joined by LogonId)" }));
      const ctbl = el("table", { class: "dk-table" },
        el("thead", null, el("tr", null,
          el("th", { text: "Sev" }), el("th", { text: "Logon Session" }), el("th", { text: "Origin" }),
          el("th", { text: "Commands / Scripts Executed in Session" }))));
      const ctbody = el("tbody");
      for (const ch of chains) {
        const execWrap = el("td", null);
        for (const ex of (ch.executions || [])) {
          const exTime = ex.t != null ? (utc(ex.t, true) + " · ") : "";
          execWrap.appendChild(el("div", {
            class: "code-snip", style: { marginBottom: "4px" },
            text: exTime + "[" + (ex.severity || "info").toUpperCase() + "] " +
              (ex.parent ? ex.parent + " → " : "") + (ex.process || "powershell") +
              (ex.summary ? " · " + ex.summary : "") + "\n" + (ex.effective_text || ex.command || "").slice(0, 400),
          }));
        }
        const logonLine = (ch.account || "—") + " @ " + (ch.host || "—") +
          "\nLogonId " + (ch.logon_id || "—") + (ch.elevated ? " · Elevated" : "") +
          (ch.t_logon != null ? ("\nLogon: " + utc(ch.t_logon, true)) : "");
        ctbody.appendChild(el("tr", {
          onclick: () => { if ((ch.episodes || [])[0]) selectEpisode(ch.episodes[0]); },
        },
          el("td", null, el("span", { class: "badge b-" + (ch.max_sev || "low"), text: (ch.max_sev || "info").toUpperCase() })),
          el("td", { class: "mono", text: logonLine }),
          el("td", { class: "mono", text: (ch.src_ip || "local") + (ch.logon_type_label ? "\n" + ch.logon_type_label : "") + (ch.workstation ? "\n" + ch.workstation : "") }),
          execWrap));
      }
      ctbl.appendChild(ctbody);
      host.appendChild(ctbl);
    }

    if (alRows.length) {
      host.appendChild(el("h4", { class: "dk-subhead", style: { marginTop: "14px" }, text: "AppLocker Script & Blocked Executions" }));
      const atbl = el("table", { class: "dk-table" },
        el("thead", null, el("tr", null,
          el("th", { text: "Verdict" }), el("th", { text: "Policy" }), el("th", { text: "Window (UTC)" }),
          el("th", { text: "File Path" }), el("th", { text: "Rule" }), el("th", { text: "SHA-256" }),
          el("th", { text: "Count" }))));
      const atbody = el("tbody");
      for (const r of alRows) {
        const bCls = r.verdict === "blocked" ? "b-high" : (r.verdict === "would_block" ? "b-medium" : "b-low");
        atbody.appendChild(el("tr", null,
          el("td", null, el("span", { class: "badge " + bCls, text: (r.verdict || "").toUpperCase() })),
          el("td", { class: "mono", text: r.policy || "—" }),
          el("td", { class: "mono", style: { fontSize: "11px", whiteSpace: "pre" }, text: utcSpan(r.t0, r.t1, true) }),
          el("td", { class: "mono", text: r.file_path || "—" }),
          el("td", { text: r.rule || "—" }),
          el("td", { class: "mono", text: r.file_hash ? r.file_hash.slice(0, 16) + "…" : "—" }),
          el("td", { class: "mono", text: String(r.count || 1) })));
      }
      atbl.appendChild(atbody);
      host.appendChild(atbl);
    }
  }

