/* Workspace script, part dock: Bottom investigation dock: tabs, answer cards, assessment panel and attack chain. Load order: pages.WS_JS. */
"use strict";
  // ── Multi-Tab Bottom Investigation Dock ────────────────────────────────────
  function switchTab(tab) {
    S.activeTab = tab;
    $$("#ws-dock-tabs button").forEach((b) => b.classList.toggle("on", b.dataset.tab === tab));
    const tl = $("#ws-timeline"), rep = $("#ws-report");
    if (tl) tl.hidden = tab !== "timeline";
    if (rep) rep.hidden = tab === "timeline";
    if (tab === "timeline") renderTimeline();
    else renderDock();
  }

  function updateTabBadges() {
    const snap = S.snap;
    if (!snap) return;
    const sigEps = (snap.episodes || []).filter((e) => e.state !== "base" && !e.marked).length;
    const httpItems = (snap.http_analysis || {}).items || [];
    const httpCnt = ((snap.http_analysis || {}).stats || {}).matched_payloads || httpItems.length || 0;
    const hasHttp = httpCnt > 0 || httpItems.length > 0;
    const winAn = snap.windows_analysis || {};
    const winSt = winAn.stats || {};
    const psGroups = winAn.powershell_groups || [];
    const psChains = winAn.logon_chains || [];
    const psAppLocker = winAn.applocker || [];
    const psCnt = (winSt.ps_groups || psGroups.length || 0) ||
      ((winSt.logon_sessions_joined || psChains.length || 0) + (winSt.applocker_blocked || psAppLocker.length || 0));
    const hasPs = psCnt > 0 || psGroups.length > 0 || psChains.length > 0 || psAppLocker.length > 0;
    const psAlert = (winSt.ps_high || 0) > 0 || (winSt.decoded_payloads || 0) > 0 || (winSt.applocker_blocked || 0) > 0;

    const ka = snap.kerberos_analysis || {};
    const kerbSt = ka.stats || {};
    const kerbFindings = ka.findings || [];
    const kerbFindCnt = (kerbSt.findings_high || 0) + (kerbSt.findings_medium || 0) +
      kerbFindings.filter((f) => String(f.severity || "").toLowerCase() === "low").length;
    const hasKerb = Boolean((kerbSt.total_auth_events || 0) > 0 || kerbFindings.length ||
      (ka.spn_targets && ka.spn_targets.length) || (ka.explicit_targets && ka.explicit_targets.length) ||
      (ka.kerb_failures && ka.kerb_failures.length));
    const kerbCnt = kerbFindCnt || (kerbSt.kerberos_ticket_events || kerbSt.total_auth_events || 0);
    const kerbAlert = (kerbSt.findings_high || 0) > 0 || (kerbSt.rc4_tickets || 0) > 0;

    const cmdEv = snap.command_evidence || {};
    const cmdGroups = cmdEv.groups || [];
    const cmdSt = cmdEv.stats || {};
    const hasCmd = cmdGroups.length > 0;
    const cmdCnt = cmdGroups.length;
    const cmdAlert = (cmdSt.suspicious_variants || 0) > 0 || (cmdSt.exception_variants || 0) > 0;

    const credCnt = (S.creds || []).length;
    const clearCredCnt = (S.creds || []).filter((c) => c.verdict === "in clear" || c.verdict === "clear").length;
    const hasCreds = credCnt > 0;
    const entCnt = (snap.indicators || []).length + ((snap.logons || {}).rows || []).length;
    const evCnt = (snap.episodes || []).reduce((acc, e) => acc + Math.max(1, (e.events || []).length), 0);

    const setTab = (name, label, cnt, alert, visible = true) => {
      const b = $("#ws-dock-tabs button[data-tab='" + name + "']");
      if (!b) return;
      b.hidden = !visible;
      b.style.display = visible ? "" : "none";
      clearEl(b);
      b.appendChild(document.createTextNode(label));
      if (cnt !== null && cnt !== undefined) {
        b.appendChild(el("span", { class: "tab-cnt" + (alert && cnt > 0 ? " alert" : ""), text: String(cnt) }));
      }
    };
    setTab("timeline", "Timeline", Object.keys(snap.series || {}).length || null, false);
    setTab("chain", "Attack Chain", sigEps, sigEps > 0);
    setTab("events", "Key Events", evCnt, false);
    setTab("http", "HTTP & Network", httpCnt, httpCnt > 0, hasHttp);
    setTab("powershell", "PowerShell & Win", psCnt, psAlert, hasPs);
    setTab("kerberos", "Kerberos & Auth", kerbCnt, kerbAlert, hasKerb);
    setTab("commands", "Command Evidence", cmdCnt, cmdAlert, hasCmd);
    setTab("creds", "Credentials", credCnt, clearCredCnt > 0, hasCreds);
    setTab("entities", "Entities", entCnt, false);
    if ((!hasHttp && S.activeTab === "http") || (!hasPs && S.activeTab === "powershell") ||
        (!hasKerb && S.activeTab === "kerberos") || (!hasCmd && S.activeTab === "commands") ||
        (!hasCreds && S.activeTab === "creds")) {
      switchTab("timeline");
    }
  }

  function renderDock() {
    const host = $("#ws-report");
    if (!host || !S.snap || S.activeTab === "timeline") return;
    clearEl(host);
    if (S.activeTab === "chain") renderAttackChain(host);
    else if (S.activeTab === "events") renderKeyEvents(host);
    else if (S.activeTab === "http") renderHttpTab(host);
    else if (S.activeTab === "powershell") renderPowershellTab(host);
    else if (S.activeTab === "kerberos") renderKerberosTab(host);
    else if (S.activeTab === "commands") renderCommandsTab(host);
    else if (S.activeTab === "creds") renderCredsTab(host);
    else if (S.activeTab === "entities") renderEntitiesTab(host);
  }

  function filteredEpisodes() {
    const snap = S.snap;
    if (!snap) return [];
    const selN = S.primaryId ? S.nodeMap.get(S.primaryId) : null;
    return (snap.episodes || []).filter((e) => {
      if (!S.showBase && (e.state === "base" || e.marked)) return false;
      if (S.tl.playhead !== null && !itemInTime({ t0: e.t, t1: e.t1 || e.t, layer: "entity" })) return false;
      if (selN && selN.layer === "source" && e.source !== selN.data.name) return false;
      return true;
    });
  }

  function hasVisibleCreds() {
    return (S.creds || []).length > 0;
  }

  function hasClearCreds() {
    return (S.creds || []).some((c) => c.verdict === "in clear" || c.verdict === "clear");
  }

  function shouldHideAnswerCard(a) {
    if (!a || a.key !== "credentials_in_clear") return false;
    if (!hasVisibleCreds()) return true;
    return !hasClearCreds() && /^0\s+clear\s+credential/i.test(String(a.headline || "").trim());
  }

  function renderAnswerCard(a, compact) {
    const card = el("div", { class: "dk-ans sev-" + (a.sev || "info") });
    if (!compact) card.appendChild(el("div", { class: "dk-ans-lbl", text: a.label }));
    const hasStruct = Boolean(a.headline || (a.metrics && a.metrics.length) || (a.bullets && a.bullets.length));
    if (!hasStruct) {
      card.appendChild(el("div", { class: "dk-ans-txt", text: a.text || "" }));
      return card;
    }
    if (a.headline) card.appendChild(el("div", { class: "dk-ans-head", text: a.headline }));
    if (a.metrics && a.metrics.length) {
      const mBar = el("div", { class: "dk-ans-metrics" });
      for (const m of a.metrics) mBar.appendChild(el("span", { class: "ev-chip", text: m }));
      card.appendChild(mBar);
    }
    if (a.bullets && a.bullets.length) {
      const ul = el("ul", { class: "dk-ans-list" });
      for (const b of a.bullets) {
        ul.appendChild(el("li", null,
          b.k ? el("b", { text: b.k + ": " }) : null,
          el("span", { text: b.v || "" })));
      }
      card.appendChild(ul);
    }
    const allEps = [...(a.episodes || []), ...(a.extra_episodes || [])];
    const credsVisible = hasVisibleCreds();
    const showCredJump = (a.key === "credentials_in_clear" || a.key === "assessment") && credsVisible;
    const hasQuickJump = a.key === "logons" || showCredJump;
    if (allEps.length || hasQuickJump) {
      const epBar = el("div", { class: "ev-chips", style: { marginTop: "6px" } });
      if (a.key === "logons") {
        epBar.appendChild(el("button", {
          class: "ev-raw-btn", style: { marginTop: 0, color: "#67e8f9" }, text: "Inspect Account Activity & Logons →",
          onclick: (ev) => { ev.stopPropagation(); openAccountDrilldown(); },
        }));
      } else if (showCredJump) {
        epBar.appendChild(el("button", {
          class: "ev-raw-btn", style: { marginTop: 0, color: "#e9d5ff" }, text: "Open Credentials Triage →",
          onclick: (ev) => { ev.stopPropagation(); switchTab("creds"); },
        }));
      }
      const maxShow = compact ? 4 : 6;
      const shown = allEps.slice(0, maxShow);
      const rest = allEps.slice(maxShow);
      const mkChip = (eid) => el("button", {
        class: "ev-raw-btn", style: { marginTop: 0 }, text: eid,
        title: "Jump to " + eid + " on the graph",
        onclick: (ev) => { ev.stopPropagation(); selectEpisode(eid); },
      });
      for (const eid of shown) epBar.appendChild(mkChip(eid));
      if (rest.length) {
        const moreBtn = el("button", {
          class: "ev-raw-btn", style: { marginTop: 0 }, text: "+" + rest.length + " more ▸",
          onclick: (ev) => {
            ev.stopPropagation();
            moreBtn.remove();
            for (const eid of rest) epBar.appendChild(mkChip(eid));
          },
        });
        epBar.appendChild(moreBtn);
      }
      card.appendChild(epBar);
    }
    return card;
  }

  function tierBadgeInfo(tier) {
    if (tier === "compromise") return { cls: "b-high", text: "Likely Compromise" };
    if (tier === "at_risk") return { cls: "b-medium", text: "At Risk — Verify" };
    if (tier === "log_leak") return { cls: "b-leak", text: "Log Leak (Hygiene)" };
    return { cls: "b-low", text: "Verification Only" };
  }

  function chainBadgeInfo(lk, label) {
    if (lk === "anchor") return { cls: "b-chain", text: "★ Main Anchor" };
    if (lk === "independent") return { cls: "b-medium", text: "⚡ " + (label || "Independent abuse") };
    if (lk === "high") return { cls: "b-high", text: "⛓ " + (label || "High") };
    if (lk === "moderate") return { cls: "b-medium", text: "⛓ " + (label || "Plausible") };
    if (lk === "possible") return { cls: "b-low", text: "⛓ " + (label || "Possible") };
    if (lk === "weak") return { cls: "b-low", text: "⛓ " + (label || "Weak") };
    return { cls: "b-low", text: label || "Unlinked" };
  }

  function formatChainTrail(hops) {
    if (!Array.isArray(hops) || !hops.length) return "";
    const parts = [hops[0].from];
    for (const h of hops) {
      const tTxt = h.t0 ? (" @" + utc(h.t0).slice(5, 16)) : "";
      parts.push("→ [" + trunc(h.label, 22) + tTxt + "] → " + h.to);
    }
    return parts.join(" ");
  }

  function renderAssessmentPanel(host, snap) {
    const assess = snap && snap.assessment;
    if (!assess || !(assess.summary && assess.summary.has_findings)) return;
    const sm = assess.summary;
    const br = assess.blast_radius || [];
    const gaps = assess.blind_spots || [];
    const chains = getActiveChains();
    const chainByTarget = new Map();
    if (chains && Array.isArray(chains.paths)) {
      for (const cp of chains.paths) chainByTarget.set(String(cp.target || "").toLowerCase(), cp);
    }
    const anchorLbl = chains && chains.anchor ? chains.anchor.label : "";

    const panel = el("div", { class: "assess-panel" });
    const hdr = el("div", { class: "assess-hdr" },
      el("div", { class: "dk-sec-title", style: { margin: 0 }, text: "Compromise vs. Log Leaks — Exposure, Time-Consistent Chains & Blast Radius" }));

    if (chains && chains.anchor && (chains.candidates || []).length) {
      const sel = el("select", {
        title: "Choose the Main Anchor account/entity to compute forward-in-time compromise chains from",
        onchange: (ev) => {
          const val = ev.target.value;
          const defId = (snap.assessment.chains && snap.assessment.chains.anchor) ? snap.assessment.chains.anchor.id : null;
          S.chainAnchorOverride = (val && val !== defId) ? val : null;
          S.selectedChainTarget = null;
          renderCanvas();
          renderDock();
        },
      });
      for (const c of chains.candidates) {
        const opt = el("option", { value: c.id, text: c.label + (c.typ ? (" (" + c.typ + ")") : "") });
        if (c.id === chains.anchor.id) opt.selected = true;
        sel.appendChild(opt);
      }
      const ctl = el("div", { class: "assess-anchor-ctl" }, el("span", { text: "Main Anchor:" }), sel);
      if (S.selectedChainTarget) {
        ctl.appendChild(el("button", {
          class: "ev-raw-btn", style: { marginTop: 0 }, text: "Show all chains",
          onclick: () => { S.selectedChainTarget = null; renderCanvas(); renderDock(); },
        }));
      }
      hdr.appendChild(ctl);
    }
    panel.appendChild(hdr);

    const credsAvail = hasVisibleCreds();
    const jumpCreds = (mode) => {
      if (!credsAvail) return;
      S.credFilter.mode = mode;
      switchTab("creds");
    };
    const mkTile = (cls, color, val, label, mode) => {
      if (credsAvail) {
        return el("button", {
          class: "assess-tile " + cls,
          onclick: () => jumpCreds(mode),
          title: "Filter Credentials tab to " + label,
        }, el("b", { style: { color }, text: String(val || 0) }), el("span", { text: label }));
      }
      return el("div", { class: "assess-tile " + cls, style: { cursor: "default" } },
        el("b", { style: { color }, text: String(val || 0) }),
        el("span", { text: label }));
    };
    const strip = el("div", { class: "assess-strip" },
      mkTile("t-comp", "#fca5a5", sm.compromise_count, "Likely Compromise", "compromise"),
      mkTile("t-risk", "#fdba74", sm.at_risk_count, "At Risk — Verify", "at_risk"),
      mkTile("t-leak", "#7dd3fc", sm.log_leak_count, "Log Leaks (Hygiene Only)", "log_leak"));
    panel.appendChild(strip);

    if (br.length) {
      panel.appendChild(el("div", { class: "acct-sec-title", style: { marginTop: "2px" }, text: "What Could Have Been Compromised (Blast Radius — " + br.length + " asset" + (br.length === 1 ? "" : "s") + ")" }));
      const tbl = el("table", { class: "dk-table acct-subtbl" },
        el("thead", null, el("tr", null,
          el("th", { text: "Asset" }),
          el("th", { text: "Assessment" }),
          el("th", { text: anchorLbl ? ("Chain from " + trunc(anchorLbl, 18)) : "Compromise Chain" }),
          el("th", { text: "Exposure & Evidence" }),
          el("th", { text: "Episodes" }))));
      const tb = el("tbody");
      for (const b of br.slice(0, 15)) {
        const bi = tierBadgeInfo(b.tier);
        const assetLow = String(b.asset || "").toLowerCase();
        const isAnchor = chains && chains.anchor && chains.anchor.label.toLowerCase() === assetLow;
        const dynChain = chainByTarget.get(assetLow);
        const cLk = isAnchor ? "anchor" : (dynChain ? dynChain.likelihood : (b.chain_likelihood || "unlinked"));
        const cLbl = isAnchor ? "Main Anchor" : (dynChain ? dynChain.likelihood_label : (b.chain_label || "Unlinked"));
        const cHops = isAnchor ? [] : (dynChain ? dynChain.hops : (b.chain_hops || []));
        const ci = chainBadgeInfo(cLk, cLbl);
        const trail = formatChainTrail(cHops);
        const isChainSel = S.selectedChainTarget && (S.selectedChainTarget === (dynChain && dynChain.target_id) || String(S.selectedChainTarget).toLowerCase() === assetLow);
        const chainCell = el("td", null,
          el("span", { class: "badge " + ci.cls, text: ci.text }),
          trail ? el("div", { class: "chain-trail", text: trail }) : null);
        const nodeHit = S.nodes.find((n) => n.label.toLowerCase() === assetLow);
        const evCell = el("td");
        if (b.exposure_vector) {
          evCell.appendChild(el("div", { class: "ins-k", style: { marginBottom: "2px" }, text: b.exposure_vector }));
        }
        if ((b.reasons || []).length) {
          evCell.appendChild(el("div", { class: "ev-interp", style: { fontSize: "11.5px" }, text: b.reasons.join(" · ") }));
        }
        if (b.post_use) {
          evCell.appendChild(el("div", { class: "assess-reason", style: { color: "#fdba74" }, text: "Post-exposure: " + b.post_use }));
        }
        if ((b.touched || []).length) {
          const tc = el("div", { class: "ev-chips", style: { marginTop: "4px" } });
          for (const t of b.touched.slice(0, 5)) tc.appendChild(el("span", { class: "ev-chip", text: t }));
          evCell.appendChild(tc);
        }
        const epCell = el("td");
        const ec = el("div", { class: "ev-chips" });
        const epList = b.episodes || [];
        for (const eid of epList.slice(0, 6)) {
          ec.appendChild(el("button", {
            class: "ev-raw-btn", style: { marginTop: 0 }, text: eid,
            onclick: (ev) => { ev.stopPropagation(); selectEpisode(eid); },
          }));
        }
        if (epList.length > 6) {
          ec.appendChild(el("span", { class: "ins-k", text: `+${epList.length - 6} more` }));
        }
        if (!ec.childNodes.length) ec.appendChild(el("span", { class: "ins-k", text: "—" }));
        epCell.appendChild(ec);

        tb.appendChild(el("tr", {
          class: isChainSel ? "chain-row-on" : "",
          style: { cursor: "pointer" },
          title: cHops.length ? "Click to highlight this time-consistent chain on the graph" : "Click to inspect on graph",
          onclick: () => {
            if (cHops.length) {
              const tid = (dynChain && dynChain.target_id) || assetLow;
              S.selectedChainTarget = (S.selectedChainTarget === tid) ? null : tid;
              S.showCompromiseChains = true;
              renderCanvas();
              renderDock();
              if (nodeHit) panToNode(nodeHit.id);
            } else if (nodeHit) {
              selectNode(nodeHit.id, false); panToNode(nodeHit.id);
            } else if (b.kind === "Account") {
              openAccountDrilldown(b.asset);
            }
          },
        },
          el("td", null,
            el("div", { class: "mono", style: { fontWeight: 600 }, text: b.asset }),
            el("div", { class: "ins-k", text: b.kind })),
          el("td", null, el("span", { class: "badge " + bi.cls, text: bi.text })),
          chainCell,
          evCell,
          epCell));
      }
      tbl.appendChild(tb);
      panel.appendChild(tbl);
    }

    if (gaps.length) {
      const ul = el("ul");
      for (const g of gaps) ul.appendChild(el("li", { text: g }));
      panel.appendChild(el("div", { class: "assess-gaps" }, el("strong", { text: "Verification Blind Spots (cannot fully confirm/rule out without these):" }), ul));
    }
    host.appendChild(panel);
  }

  function renderAttackChain(host) {
    const snap = S.snap;
    const answers = (snap.answers || []).filter((a) => !shouldHideAnswerCard(a));
    if (answers.length) {
      const g = el("div", { class: "dk-grid-ans" });
      for (const a of answers) g.appendChild(renderAnswerCard(a, false));
      host.appendChild(g);
    }
    renderAssessmentPanel(host, snap);
    renderClaims(host, snap);

    const eps = filteredEpisodes();
    host.appendChild(el("div", { class: "dk-sec-title", text: "Attack Chain & Signal Episodes (" + eps.length + ")" }));
    if (!eps.length) {
      host.appendChild(el("div", { class: "dk-empty", text: "No signal episodes match the current filters or playhead window." }));
    } else {
      for (const ep of eps) {
        const on = S.selectedEpId === ep.id;
        const card = el("div", {
          class: "dk-card sev-" + (ep.sev || "low") + (on ? " on" : "") + (ep.marked ? " marked" : ""),
          onclick: () => selectEpisode(ep.id),
        },
          el("div", { class: "dk-card-top" },
            el("span", { class: "badge b-" + (ep.sev || "low"), text: ep.id + " · " + (ep.sev || "low").toUpperCase() }),
            ep.state === "chain" ? el("span", { class: "badge b-chain", text: "CHAIN" }) : null,
            el("span", { class: "badge b-src", text: ep.source || "—" }),
            el("span", { class: "dk-card-title", text: ep.headline || ep.what }),
            el("span", { style: { marginLeft: "auto" } }),
            el("button", {
              class: "dk-btn", text: ep.marked ? "Restore" : "Baseline",
              onclick: (ev) => { ev.stopPropagation(); toggleBaselineMark(ep); },
            })),
          el("div", { class: "dk-card-sum", text: ep.summary || ep.why || "" }),
          el("div", { class: "dk-card-meta" },
            el("span", { class: "mono", text: utc(ep.t, true) + (ep.t1 && ep.t1 !== ep.t ? " → " + utc(ep.t1, true) : "") }),
            ep.hosts && ep.hosts.length ? el("span", { text: "Hosts: " + ep.hosts.join(", ") }) : null,
            ep.link ? el("span", { text: "Linked to " + ep.link.to + " via " + (ep.link.via ? ep.link.via.value : "") }) : null,
            ep.creds && ep.creds.length && hasVisibleCreds() ? el("button", {
              class: "badge b-cred", style: { cursor: "pointer" },
              text: "Creds (" + ep.creds.length + ") →",
              title: "Open Credentials tab (" + ep.creds.join(", ") + ")",
              onclick: (ev) => { ev.stopPropagation(); switchTab("creds"); },
            }) : null,
            ...buildGroupedCorrNodes(ep.ids_matches, ep.cmd_matches)));
        host.appendChild(card);
      }
    }

    const actions = snap.actions || [];
    if (actions.length) {
      host.appendChild(el("div", { class: "dk-sec-title", text: "Recommended Actions" }));
      for (const a of actions) {
        host.appendChild(el("div", { class: "dk-ans" },
          el("div", { class: "dk-ans-lbl", text: a.label + (a.tech ? " · " + a.tech : "") + (a.episodes.length ? " (" + a.episodes.join(", ") + ")" : "") }),
          el("div", { class: "dk-ans-txt", text: a.text })));
      }
    }
  }

