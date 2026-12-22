/* Workspace script, part inspector: Right sidebar context inspector (link, node and overview). Load order: pages.WS_JS. */
"use strict";
  // ── Right Sidebar: Context Inspector (Link Inspector + Node Inspector + Overview) ─
  function buildGroupedCorrNodes(idsMatches, cmdMatches) {
    const out = [];
    if (idsMatches && idsMatches.length) {
      const by = new Map();
      for (const m of idsMatches) {
        const k = (m.via || "") + "|" + (m.signature || "");
        if (!by.has(k)) by.set(k, { via: m.via || "", sig: m.signature || "", eps: [] });
        if (!by.get(k).eps.includes(m.ep)) by.get(k).eps.push(m.ep);
      }
      for (const g of by.values()) {
        if (g.eps.length === 1) {
          out.push(el("button", {
            class: "badge b-high", style: { cursor: "pointer" },
            text: "⚡ Suricata " + g.eps[0] + " (" + g.via + ")",
            title: g.sig,
            onclick: (ev) => { ev.stopPropagation(); selectEpisode(g.eps[0]); },
          }));
        } else {
          const wrap = el("span", {
            class: "ev-chips", style: { display: "inline-flex", alignItems: "center", gap: "4px", marginTop: 0 },
          },
            el("span", { class: "badge b-high", text: "⚡ " + g.eps.length + "× Suricata (" + g.via + ")" }));
          for (const eid of g.eps) {
            wrap.appendChild(el("button", {
              class: "ev-raw-btn", style: { marginTop: 0, color: "#fca5a5" }, text: eid,
              onclick: (ev) => { ev.stopPropagation(); selectEpisode(eid); },
            }));
          }
          out.push(wrap);
        }
      }
    }
    if (cmdMatches && cmdMatches.length) {
      const by = new Map();
      for (const m of cmdMatches) {
        const k = (m.binary || "cmd") + "|" + (m.via || "");
        if (!by.has(k)) by.set(k, { binary: m.binary || "cmd", via: m.via || "", cmd: m.cmd || "", eps: [] });
        if (!by.get(k).eps.includes(m.ep)) by.get(k).eps.push(m.ep);
      }
      for (const g of by.values()) {
        if (g.eps.length === 1) {
          out.push(el("button", {
            class: "badge b-chain", style: { cursor: "pointer" },
            text: "⚡ Command " + g.eps[0] + " (" + g.binary + " · " + g.via + ")",
            title: g.cmd,
            onclick: (ev) => { ev.stopPropagation(); selectEpisode(g.eps[0]); },
          }));
        } else {
          const wrap = el("span", {
            class: "ev-chips", style: { display: "inline-flex", alignItems: "center", gap: "4px", marginTop: 0 },
          },
            el("span", { class: "badge b-chain", text: "⚡ " + g.eps.length + "× " + g.binary + " (" + g.via + ")" }));
          for (const eid of g.eps) {
            wrap.appendChild(el("button", {
              class: "ev-raw-btn", style: { marginTop: 0, color: "#93c5fd" }, text: eid,
              onclick: (ev) => { ev.stopPropagation(); selectEpisode(eid); },
            }));
          }
          out.push(wrap);
        }
      }
    }
    return out;
  }

  function renderEpisodeCardForInspector(ep) {
    const corrNodes = buildGroupedCorrNodes(ep.ids_matches, ep.cmd_matches);
    const corrBar = corrNodes.length ? el("div", { class: "ev-chips", style: { marginBottom: "5px" } }, ...corrNodes) : null;
    return el("div", { class: "ins-ep-card sev-" + (ep.sev || "low") },
      el("div", { class: "ins-ep-card-top" },
        el("span", { class: "badge b-" + (ep.sev || "low"), text: ep.id + " · " + (ep.sev || "low").toUpperCase() }),
        ep.state === "chain" ? el("span", { class: "badge b-chain", text: "CHAIN" }) : null,
        ep.source ? el("span", { class: "badge b-src", text: truncMid(ep.source, 26) }) : null),
      el("div", { class: "dk-card-title", style: { fontSize: "12px", marginBottom: "3px" }, text: ep.headline || ep.what }),
      ep.summary ? el("div", { class: "ins-k", style: { lineHeight: "1.4", marginBottom: "5px" }, text: ep.summary }) : null,
      corrBar,
      el("div", { class: "ins-actions" },
        el("button", {
          text: ep.marked ? "↺ Restore" : "⊘ Baseline",
          onclick: () => toggleBaselineMark(ep),
        }),
        el("button", { text: "⏱ Zoom Timeline", onclick: () => zoomTimelineToEpisode(ep) })));
  }

  function renderEdgeInspector(host, e) {
    const u = S.nodeMap.get(e.from);
    const v = S.nodeMap.get(e.to);
    const col = edgeColor(e);
    const epObjs = (e.episodes || []).map((id) => S.epMap.get(id)).filter(Boolean);
    if (S.selectedEpId && !epObjs.some((x) => x.id === S.selectedEpId)) {
      const selEp = S.epMap.get(S.selectedEpId);
      if (selEp) epObjs.unshift(selEp);
    }

    const headBadges = el("div", { class: "ins-type" },
      el("span", { class: "pal-dot", style: { background: col } }),
      e.hard ? el("span", { class: "badge b-hard", text: "🔑 HARD LINK" }) : el("span", { class: "badge b-" + (e.sev || "low"), text: (e.sev || "low").toUpperCase() }),
      el("span", { text: CAT_LABELS[e.cat] || e.cat.toUpperCase() }));

    const flow = el("div", { class: "ins-edge-flow" },
      u ? el("button", {
        class: "ins-node-chip", title: "Jump to source entity " + u.label,
        onclick: () => { selectNode(u.id, false); panToNode(u.id); },
      }, el("span", { class: "pal-dot", style: { background: u.color } }), truncMid(u.label, 22)) : null,
      el("span", { class: "ins-edge-arrow", text: e.hard ? "══▶" : "──▶" }),
      v ? el("button", {
        class: "ins-node-chip", title: "Jump to target entity " + v.label,
        onclick: () => { selectNode(v.id, false); panToNode(v.id); },
      }, el("span", { class: "pal-dot", style: { background: v.color } }), truncMid(v.label, 22)) : null);

    host.appendChild(el("div", { class: "ins-head" },
      headBadges,
      el("div", { class: "ins-val", text: e.label }),
      flow));

    const body = el("div", { class: "ins-body" });
    body.appendChild(el("div", { class: "ins-sec", text: "Link Properties" }));
    const kv = el("div", { class: "ins-kv" });
    addKv(kv, "Severity", e.hard ? "HARD IDENTITY (" + (e.sev || "high").toUpperCase() + ")" : (e.sev || "low").toUpperCase());
    addKv(kv, "Events / Reqs", fmtNum(e.count || 1));
    addKv(kv, "First seen", utc(e.t0, true));
    addKv(kv, "Last seen", utc(e.t1, true));
    addKv(kv, "Log sources", (e.sources || []).join(", ") || "—");
    body.appendChild(kv);

    if (e.summary) {
      body.appendChild(el("div", { class: "ins-sec", text: "Summary" }));
      body.appendChild(el("div", { class: "dk-ans-txt", text: e.summary }));
    }

    // If this edge is a bundled parallel link, list every constituent link clearly
    if (Array.isArray(e.bundled) && e.bundled.length > 1) {
      body.appendChild(el("div", { class: "ins-sec", text: "Bundled Events (" + e.bundled.length + ")" }));
      for (const sub of e.bundled) {
        body.appendChild(el("div", {
          class: "ins-conn",
          onclick: () => selectEdge(sub.id, false),
        },
          el("span", { class: "ins-conn-rel" },
            el("span", { class: "pal-dot", style: { background: edgeColor(sub) } }),
            (sub.sev || "low").toUpperCase() + " · " + fmtNum(sub.count) + " ev"),
          el("span", { class: "ins-conn-tgt", text: sub.label })));
      }
    }

    // Linked Episodes with Baseline & Zoom Timeline actions
    if (epObjs.length) {
      body.appendChild(el("div", { class: "ins-sec", text: "Episodes (" + epObjs.length + ")" }));
      for (const ep of epObjs) body.appendChild(renderEpisodeCardForInspector(ep));
    }

    // Matching HTTP Payloads when this is an HTTP link or shares episodes/endpoints
    const httpItems = ((S.snap.http_analysis || {}).items || []).filter((it) => {
      if (e.cat === "http") {
        const siteMatch = v && it.site && it.site.toLowerCase() === v.label.toLowerCase();
        const ipMatch = u && (it.source_ips || []).some((ip) => ip.toLowerCase() === u.label.toLowerCase());
        if (siteMatch && (ipMatch || !(it.source_ips || []).length)) return true;
      }
      return (e.episodes || []).some((eid) => (it.episodes || []).includes(eid));
    });
    if (httpItems.length) {
      body.appendChild(el("div", { class: "ins-sec", text: "Decoded HTTP Payloads (" + httpItems.length + ")" }));
      for (const p of httpItems.slice(0, 6)) {
        body.appendChild(el("div", { class: "code-snip", style: { marginBottom: "5px" }, text: (p.param ? p.param + "=" : "") + p.decoded }));
      }
      body.appendChild(el("button", {
        class: "dk-btn", text: "Open in HTTP & Network tab →",
        onclick: () => switchTab("http"),
      }));
    }

    // Interpreted Events from linked episodes
    const evRows = [];
    for (const ep of epObjs) {
      for (const evRow of (ep.events || []).slice(0, 6)) {
        const t = evRow[0], h = evRow[1], raw = evRow[2];
        let summary = evRow[3], fields = evRow[4];
        if (!summary) {
          const ci = clientInterpretEvent(raw, ep);
          summary = ci.summary;
          fields = ci.fields;
        }
        evRows.push({ ep, t: t || ep.t, host: h, summary, fields: fields || {}, raw });
      }
    }
    if (evRows.length) {
      body.appendChild(el("div", { class: "ins-sec", text: "Interpreted Events (" + evRows.length + ")" }));
      for (const r of evRows.slice(0, 8)) {
        const box = el("div", { class: "ins-ev-row" },
          el("div", { class: "mono", style: { fontSize: "10px", color: "#8b97b4", marginBottom: "2px" }, text: utc(r.t, true) + (r.host ? (" · " + r.host) : "") }),
          el("div", { class: "ev-interp", style: { fontSize: "11.5px" }, text: r.summary }));
        if (r.raw) {
          const rawBox = el("div", { class: "code-snip ev-raw-box", hidden: true, text: r.raw });
          const rawBtn = el("button", {
            class: "ev-raw-btn", text: "Raw log ▸",
            onclick: () => { rawBox.hidden = !rawBox.hidden; rawBtn.textContent = rawBox.hidden ? "Raw log ▸" : "Hide raw ▾"; },
          });
          box.appendChild(rawBtn);
          box.appendChild(rawBox);
        }
        body.appendChild(box);
      }
      body.appendChild(el("button", {
        class: "dk-btn", text: "Open all in Key Events →",
        onclick: () => switchTab("events"),
      }));
    }

    host.appendChild(body);
  }

  function renderInspector(preview) {
    const host = $("#ws-inspector");
    if (!host) return;
    clearEl(host);
    const snap = preview || S.snap;
    if (!snap) return;

    // 1. Selected Link Inspector
    if (S.selectedEdgeId) {
      const ren = S.renderedEdges.find((x) => x.e.id === S.selectedEdgeId);
      const edge = (ren && ren.e) || S.edgeMap.get(S.selectedEdgeId);
      if (edge) {
        renderEdgeInspector(host, edge);
        return;
      }
    }

    // 2. Selected Episode without a visible edge (e.g. baseline/filtered episode clicked from Timeline/Chain)
    if (S.selectedEpId && !S.primaryId) {
      const ep = S.epMap.get(S.selectedEpId);
      if (ep) {
        host.appendChild(el("div", { class: "ins-head" },
          el("div", { class: "ins-type" },
            el("span", { class: "badge b-" + (ep.sev || "low"), text: ep.id + " · " + (ep.sev || "low").toUpperCase() }),
            el("span", { text: ep.source || "Episode" })),
          el("div", { class: "ins-val", text: ep.headline || ep.what })));
        const body = el("div", { class: "ins-body" });
        body.appendChild(renderEpisodeCardForInspector(ep));
        host.appendChild(body);
        return;
      }
    }

    const n = S.primaryId ? S.nodeMap.get(S.primaryId) : null;
    if (!n) {
      // Investigation Summary when nothing selected
      const k = snap.kpis || {};
      host.appendChild(el("div", { class: "ins-head" },
        el("div", { class: "ins-type" }, el("span", { class: "pal-dot", style: { background: TYPE_COLOR.key } }), "Investigation Overview"),
        el("div", { class: "ins-val", text: snap.title || META.name || "Investigation" })));

      const body = el("div", { class: "ins-body" });
      const grid = el("div", { class: "ins-kpi-grid" },
        kpiCard(k.episodes_signal || 0, "Signal Episodes", (k.high_sev_count || 0) > 0 ? "hi" : "ac"),
        kpiCard(k.high_sev_count || 0, "High Severity", (k.high_sev_count || 0) > 0 ? "hi" : ""),
        kpiCard(k.sources_read || 0, "Log Sources", "ac"),
        kpiCard(k.http_matches_count || 0, "HTTP Payloads", (k.http_matches_count || 0) > 0 ? "hi" : ""),
        kpiCard(k.clear_creds_count || 0, "Clear Creds", (k.clear_creds_count || 0) > 0 ? "hi" : ""),
        kpiCard(k.logons_total || 0, "Logon Events", ""));
      body.appendChild(grid);

      const startAns = (snap.answers || []).find((a) => a.key === "how_it_started");
      if (startAns && (startAns.headline || (startAns.bullets || []).length)) {
        body.appendChild(el("div", { class: "ins-sec", text: "How It Started" }));
        body.appendChild(renderAnswerCard(startAns, true));
      } else if (snap.how_it_started) {
        body.appendChild(el("div", { class: "ins-sec", text: "How It Started" }));
        body.appendChild(el("div", { class: "dk-ans-txt", text: snap.how_it_started }));
      }
      body.appendChild(el("div", { class: "ins-sec", text: "Period" }));
      const kv = el("div", { class: "ins-kv" });
      addKv(kv, "From", utc((snap.period || [])[0]));
      addKv(kv, "To", utc((snap.period || [])[1]));
      addKv(kv, "Keys", (snap.keys || []).join(", ") || "—");
      addKv(kv, "Baseline", (k.episodes_baseline || 0) + " hidden");
      body.appendChild(kv);

      body.appendChild(el("div", { class: "ins-sec", text: "Link Legend" }));
      const leg = el("div", { class: "ins-kv" });
      addKv(leg, "Red link", "High-severity detection / exploit / exfil");
      addKv(leg, "Amber link", "Medium-severity detection / logon anomaly");
      addKv(leg, "Violet link", "Hard identity link (User ══▶ Password)");
      addKv(leg, "Slate link", "Low-severity context / behavior change");
      body.appendChild(leg);

      body.appendChild(el("div", { class: "ins-sec", text: "Tips" }));
      body.appendChild(el("div", { class: "ins-k", text: "Click any colored link to inspect its events, episodes, HTTP payloads, and baseline actions. Click any entity node to inspect its connections or right-click to expand in Splunk." }));
      host.appendChild(body);
      return;
    }

    // 3. Selected Entity Node Inspector
    const actions = el("div", { class: "ins-actions" });
    if (!OFFLINE && (n.layer === "entity" || n.layer === "key")) {
      actions.appendChild(el("button", { class: "primary", text: "⚡ Expand in Splunk", onclick: () => expandEntityInSplunk(n.data.value || n.label) }));
      if (n.layer === "key") {
        actions.appendChild(el("button", { text: "✕ Remove…", onclick: () => removeEntityFromInvestigation(n.data.value || n.label) }));
      }
    }
    actions.appendChild(el("button", {
      text: S.focusMode === 1 ? "✕ Unfocus" : "◎ 1-hop",
      onclick: () => { S.focusMode = S.focusMode === 1 ? 0 : 1; syncFocusBtn(); renderCanvas(); },
    }));
    actions.appendChild(el("button", { text: "Copy", onclick: () => copyText((n.data && n.data.value) || n.label) }));

    host.appendChild(el("div", { class: "ins-head" },
      el("div", { class: "ins-type" },
        el("span", { class: "pal-dot", style: { background: n.color } }),
        n.layer.toUpperCase() + (n.kind !== n.layer ? (" · " + n.kind) : "")),
      el("div", { class: "ins-val", text: n.label }),
      actions));

    const body = el("div", { class: "ins-body" });
    body.appendChild(el("div", { class: "ins-sec", text: "Properties" }));
    const kv = el("div", { class: "ins-kv" });
    addKv(kv, "Severity", (n.sev || "low").toUpperCase());
    addKv(kv, "First seen", utc(n.t0, true));
    addKv(kv, "Last seen", utc(n.t1, true));

    if (n.layer === "source") {
      addKv(kv, "Events", fmtNum(n.data.events));
      addKv(kv, "Peak / bin", fmtNum(n.data.peak));
      addKv(kv, "Episodes", String((n.data.episodes || []).length));
      addKv(kv, "HTTP hits", String(n.data.http_matches || 0));
    } else if (n.layer === "cred") {
      addKv(kv, "Ref", n.data.ref);
      addKv(kv, "Verdict", n.data.verdict);
      addKv(kv, "Account", n.data.account);
      addKv(kv, "Channels", (n.data.channels || []).join(", ") || "—");
      addKv(kv, "Hosts", (n.data.hosts || []).join(", ") || "—");
    } else {
      addKv(kv, "Count", fmtNum(n.data.count || 0));
      addKv(kv, "Episodes", String((n.data.episodes || []).length));
      addKv(kv, "Sources", (n.data.sources || []).join(", ") || "—");
    }
    body.appendChild(kv);

    // Path from Main Entity / Anchor (highlighted live on the graph when this node is selected)
    const nodePath = findPathToMainAnchor(n.id);
    if (nodePath && nodePath.anchor && nodePath.kind !== "anchor") {
      body.appendChild(el("div", { class: "ins-sec", text: "Path from Main Entity (" + nodePath.anchor.label + ")" }));
      const pBadge = nodePath.kind === "chain"
        ? el("span", { class: "badge " + (nodePath.pct >= 65 ? "b-high" : (nodePath.pct >= 35 ? "b-medium" : "b-low")), text: "⛓ " + nodePath.label })
        : (nodePath.kind === "structural"
          ? el("span", { class: "badge b-leak", text: "↔ " + nodePath.label })
          : el("span", { class: "badge b-low", text: nodePath.label }));
      body.appendChild(el("div", { style: { marginBottom: "6px" } }, pBadge));
      if (nodePath.hops && nodePath.hops.length) {
        nodePath.hops.forEach((h, idx) => {
          const nextNode = resolveChainNodePos(h.to_id, h.to);
          body.appendChild(el("div", {
            class: "ins-conn",
            onclick: () => { if (nextNode) { selectNode(nextNode.id, false); panToNode(nextNode.id); } },
          },
            el("div", { class: "ins-conn-rel", text: (idx + 1) + ". " + h.label + (h.t0 ? (" · " + utc(h.t0).slice(5, 16)) : "") }),
            el("div", { class: "ins-conn-tgt", text: h.from + " → " + h.to })));
        });
      }
    }

    // Logon & Cross-Log Access Profile when inspecting an account node
    const acctProfs = (snap.logons && Array.isArray(snap.logons.accounts)) ? snap.logons.accounts : [];
    const nLow = String((n.data && n.data.value) || n.label || "").toLowerCase();
    const acctProf = acctProfs.find((p) => String(p.account || "").toLowerCase() === nLow);
    if (acctProf) {
      body.appendChild(el("div", { class: "ins-sec", text: "Account Logon & Access Profile" }));
      const akv = el("div", { class: "ins-kv" });
      addKv(akv, "Logons", fmtNum(acctProf.ok) + " OK · " + fmtNum(acctProf.bad) + " failed" +
        (acctProf.locked ? (" · " + acctProf.locked + " locked") : ""));
      const tgts = (acctProf.targets || []).slice(0, 4).map((t) => t.label + " (" + fmtNum(t.ok) + " OK)");
      if (tgts.length) addKv(akv, "Targets (" + (acctProf.targets || []).length + ")", tgts.join(", "));
      const srcs = (acctProf.top_sources || []).slice(0, 3).map(([s, c]) => s + " (" + fmtNum(c) + ")");
      if (srcs.length) addKv(akv, "From", srcs.join(", "));
      const progs = (acctProf.top_programs || []).slice(0, 3).map(([p]) => p);
      if (progs.length) addKv(akv, "Programs", progs.join(", "));
      const acts = (acctProf.actions || []).slice(0, 3).map((a) => (a.action || a.fam || a.sig) + " (" + fmtNum(a.count) + ")");
      if (acts.length) addKv(akv, "Top actions", acts.join(", "));
      const hs = acctProf.hourly_summary || {};
      if (hs.peak_total) addKv(akv, "Rate", "avg " + fmtNum(hs.avg_per_hour) + "/hr · peak " + fmtNum(hs.peak_total) + "/hr @ " + utc(hs.peak_hour));
      body.appendChild(akv);
      body.appendChild(el("button", {
        class: "ev-raw-btn", style: { marginTop: "6px", color: "#67e8f9" },
        text: "Inspect Full Account Activity →",
        onclick: () => openAccountDrilldown(acctProf.account),
      }));
    }

    // Connections list: shows severity-colored semantic links (click to inspect link details!)
    const conns = S.edges.filter((e) => e.from === n.id || e.to === n.id);
    body.appendChild(el("div", { class: "ins-sec", text: "Event Links (" + conns.length + ")" }));
    if (!conns.length) {
      body.appendChild(el("div", { class: "ins-k", text: "No visible event links." }));
    } else {
      for (const e of conns.slice(0, 60)) {
        const out = e.from === n.id;
        const other = S.nodeMap.get(out ? e.to : e.from);
        if (!other) continue;
        body.appendChild(el("div", {
          class: "ins-conn",
          title: "Click to inspect this link's events & episodes",
          onclick: () => { selectEdge(e.id, false); panToEdge(e.id); },
        },
          el("span", { class: "ins-conn-rel" },
            el("span", { class: "pal-dot", style: { background: edgeColor(e) } }),
            (e.hard ? "🔑 " : "") + (out ? (e.label + " →") : ("← " + e.label))),
          el("span", { class: "ins-conn-tgt", text: other.label })));
      }
    }
    host.appendChild(body);
  }

  function kpiCard(num, label, cls) {
    return el("div", { class: "ins-kpi" },
      el("div", { class: "ins-kpi-n" + (cls ? " " + cls : ""), text: String(num) }),
      el("div", { class: "ins-kpi-l", text: label }));
  }

  function addKv(grid, k, v) {
    grid.appendChild(el("div", { class: "ins-k", text: k }));
    grid.appendChild(el("div", { class: "ins-v", text: String(v || "—") }));
  }

