/* Workspace script, part dock-entities: Dock: account drilldown and entities tab. Load order: pages.WS_JS. */
"use strict";
  function openAccountDrilldown(acctName) {
    S.entSubTab = "logons";
    const profs = (S.snap && S.snap.logons && Array.isArray(S.snap.logons.accounts)) ? S.snap.logons.accounts : [];
    const target = acctName || ((profs[0] || {}).account || "");
    if (target) S.expandedAccounts.add(String(target).toLowerCase());
    switchTab("entities");
  }

  function renderAccountDrilldown(p) {
    const box = el("div", { class: "acct-drill" });

    // KPI summary strip
    const hs = p.hourly_summary || {};
    const kpiBar = el("div", { class: "acct-kpis" },
      el("span", { class: "ev-chip" }, el("b", { text: "OK: " }), fmtNum(p.ok)),
      el("span", { class: "ev-chip" }, el("b", { text: "Failed: " }), fmtNum(p.bad)),
      p.locked ? el("span", { class: "badge " + (p.after_lock ? "b-high" : "b-med"), text: p.locked + " locked" + (p.after_lock ? " · OK after" : "") }) : null,
      el("span", { class: "ev-chip" }, el("b", { text: "Targets: " }), String((p.targets || []).length)),
      hs.active_hours ? el("span", { class: "ev-chip" }, el("b", { text: "Rate: " }), "avg " + fmtNum(hs.avg_per_hour) + "/hr · peak " + fmtNum(hs.peak_total) + "/hr @ " + utc(hs.peak_hour)) : null,
      p.first_t ? el("span", { class: "ev-chip" }, el("b", { text: "Span: " }), utc(p.first_t) + " → " + utc(p.last_t)) : null);
    for (const r of (p.compromise_reasons || [])) {
      kpiBar.appendChild(el("span", { class: "badge b-high", text: r }));
    }
    box.appendChild(kpiBar);

    // 1. What this account checked / accessed across ALL logs (actions, sources, co-occurring entities)
    const actions = p.actions || [];
    const actSrcs = p.activity_sources || [];
    const coEnts = p.co_entities || [];
    if (actions.length || actSrcs.length || coEnts.length) {
      box.appendChild(el("div", { class: "acct-sec-title", text: "What " + p.account + " Checked / Accessed Across Logs" }));
      if (actions.length) {
        const atbl = el("table", { class: "dk-table acct-subtbl" },
          el("thead", null, el("tr", null,
            el("th", { text: "Log Source" }), el("th", { text: "Action / Event" }),
            el("th", { text: "Objects / Targets" }), el("th", { text: "Count" }), el("th", { text: "Sample" }))));
        const atb = el("tbody");
        for (const a of actions) {
          const objCell = el("td");
          if (a.summary) objCell.appendChild(el("div", { class: "ev-interp", style: { fontSize: "11.5px" }, text: a.summary }));
          if ((a.objects || []).length) {
            const cBar = el("div", { class: "ev-chips" });
            for (const o of a.objects) cBar.appendChild(el("span", { class: "ev-chip", text: o }));
            objCell.appendChild(cBar);
          }
          if (!a.summary && !(a.objects || []).length) objCell.appendChild(el("span", { class: "ins-k", text: a.sig || "—" }));
          const smpCell = el("td");
          if (a.sample_raw) {
            const rBox = el("div", { class: "code-snip", hidden: true, style: { maxHeight: "none", marginTop: "4px", whiteSpace: "pre-wrap", wordBreak: "break-all" }, text: a.sample_raw });
            const rBtn = el("button", {
              class: "ev-raw-btn", style: { marginTop: 0 }, text: "Raw ▸",
              onclick: (ev) => { ev.stopPropagation(); rBox.hidden = !rBox.hidden; rBtn.textContent = rBox.hidden ? "Raw ▸" : "Hide ▾"; },
            });
            smpCell.appendChild(rBtn);
            objCell.appendChild(rBox);
          } else {
            smpCell.appendChild(el("span", { class: "ins-k", text: "—" }));
          }
          atb.appendChild(el("tr", null,
            el("td", { class: "mono", style: { fontSize: "11px" }, text: a.source }),
            el("td", null,
              el("span", { class: "badge b-src", text: a.action || a.fam || "event" }),
              a.role ? el("div", { class: "ins-k", text: "role: " + a.role }) : null),
            objCell,
            el("td", { class: "mono", text: fmtNum(a.count) }),
            smpCell));
        }
        atbl.appendChild(atb);
        box.appendChild(atbl);
      }
      if (actSrcs.length) {
        const stbl = el("table", { class: "dk-table acct-subtbl" },
          el("thead", null, el("tr", null,
            el("th", { text: "Log Source Mentioning Account" }), el("th", { text: "Events" }),
            el("th", { text: "Span (UTC)" }), el("th", { text: "Sample Logs" }))));
        const stb = el("tbody");
        for (const s of actSrcs) {
          const smpCell = el("td");
          const smps = s.samples || [];
          if (smps.length) {
            const sBox = el("div", { hidden: true, style: { marginTop: "5px", display: "flex", flexDirection: "column", gap: "4px" } });
            sBox.style.display = "none";
            for (const [st_t, sum, raw] of smps) {
              sBox.appendChild(el("div", { class: "code-snip", style: { maxHeight: "none", padding: "5px 7px" } },
                el("div", { class: "ins-k", text: utc(st_t, true) + (sum ? (" · " + sum) : "") }),
                el("div", { style: { whiteSpace: "pre-wrap", wordBreak: "break-all" }, text: raw })));
            }
            const sBtn = el("button", {
              class: "ev-raw-btn", style: { marginTop: 0 }, text: "Logs (" + smps.length + ") ▸",
              onclick: (ev) => {
                ev.stopPropagation();
                const open = sBox.hidden;
                sBox.hidden = !open;
                sBox.style.display = open ? "flex" : "none";
                sBtn.textContent = open ? "Hide ▾" : ("Logs (" + smps.length + ") ▸");
              },
            });
            smpCell.appendChild(sBtn);
            smpCell.appendChild(sBox);
          } else {
            smpCell.appendChild(el("span", { class: "ins-k", text: "—" }));
          }
          stb.appendChild(el("tr", null,
            el("td", { class: "mono", style: { fontSize: "11px" }, text: s.source }),
            el("td", { class: "mono", text: fmtNum(s.events) }),
            el("td", { class: "mono", style: { fontSize: "11px" }, text: s.t0 ? (utc(s.t0) + " → " + utc(s.t1)) : "—" }),
            smpCell));
        }
        stbl.appendChild(stb);
        box.appendChild(stbl);
      }
      if (coEnts.length) {
        const coBar = el("div", { class: "ev-chips", style: { marginTop: "6px" } },
          el("span", { class: "ins-k", style: { alignSelf: "center", marginRight: "4px" }, text: "Co-occurring entities:" }));
        for (const ce of coEnts) {
          const low = String(ce.value || "").toLowerCase();
          const matchN = S.nodes.find((n) => n.label.toLowerCase() === low);
          coBar.appendChild(el("button", {
            class: "ev-raw-btn", style: { marginTop: 0 },
            text: ce.typ + ": " + trunc(ce.value, 44) + " (" + fmtNum(ce.count) + ")",
            title: matchN ? "Jump to " + ce.value + " on graph" : ce.value,
            onclick: (ev) => { ev.stopPropagation(); if (matchN) { selectNode(matchN.id, false); panToNode(matchN.id); } else copyText(ce.value); },
          }));
        }
        box.appendChild(coBar);
      }
    }

    // 2. Targets & Services logged into (with expandable grouped logon patterns + raw samples)
    const tgts = p.targets || [];
    if (tgts.length) {
      box.appendChild(el("div", { class: "acct-sec-title", text: "Targets & Services Logged Into (" + tgts.length + ")" }));
      const ttbl = el("table", { class: "dk-table acct-subtbl" },
        el("thead", null, el("tr", null,
          el("th", { text: "Target / Host" }), el("th", { text: "OK" }), el("th", { text: "Fail" }),
          el("th", { text: "Lock" }), el("th", { text: "Sources" }), el("th", { text: "Program / OS User" }),
          el("th", { text: "Auth / Via / Codes" }), el("th", { text: "Samples" }))));
      const ttb = el("tbody");
      for (const t of tgts) {
        const detailBits = [t.auth, t.via, t.privileges ? ("priv: " + t.privileges) : "", t.codes ? ("fail: " + t.codes) : ""].filter(Boolean);
        const progBits = [t.programs, t.os_users ? ("OS: " + t.os_users) : ""].filter(Boolean);
        const grps = t.groups || [];
        const smpCell = el("td");
        let grpRow = null;
        if (grps.length) {
          const gBox = el("div", { class: "acct-grp-list" });
          for (const g of grps) {
            const gHdr = [
              (g.result || "logon").toUpperCase() + (g.code ? (" [" + g.code + (g.meaning ? " " + g.meaning : "") + "]") : ""),
              fmtNum(g.count) + "x",
              g.src_ip || g.src_host ? ("from " + [g.src_ip, g.src_host].filter(Boolean).join(" / ")) : "",
              g.program ? ("prog=" + g.program) : "",
              g.os_user ? ("os=" + g.os_user) : "",
              g.auth ? ("auth=" + g.auth) : "",
              g.via ? ("via=" + g.via) : "",
              g.privilege ? ("priv=" + g.privilege) : "",
              g.sourcetype || "",
              g.first ? (utc(g.first) + (g.last && g.last !== g.first ? (" → " + utc(g.last)) : "")) : "",
            ].filter(Boolean).join(" · ");
            const gEl = el("div", { class: "code-snip", style: { maxHeight: "none", padding: "5px 7px" } },
              el("div", { class: "ins-k", style: { color: g.result === "success" ? "#86efac" : "#fca5a5", marginBottom: "2px" }, text: gHdr }),
              g.raw ? el("div", { style: { whiteSpace: "pre-wrap", wordBreak: "break-all" }, text: g.raw }) : null);
            gBox.appendChild(gEl);
          }
          grpRow = el("tr", { hidden: true }, el("td", { colspan: "8", style: { padding: "6px 10px", background: "rgba(15,23,42,.55)" } }, gBox));
          const gBtn = el("button", {
            class: "ev-raw-btn", style: { marginTop: 0 }, text: "Logs (" + grps.length + ") ▸",
            onclick: (ev) => {
              ev.stopPropagation();
              grpRow.hidden = !grpRow.hidden;
              gBtn.textContent = grpRow.hidden ? ("Logs (" + grps.length + ") ▸") : "Hide ▾";
            },
          });
          smpCell.appendChild(gBtn);
        } else {
          smpCell.appendChild(el("span", { class: "ins-k", text: "—" }));
        }
        ttb.appendChild(el("tr", null,
          el("td", { class: "mono", style: { fontWeight: 600 }, text: t.label }),
          el("td", { class: "mono", text: fmtNum(t.ok) }),
          el("td", { class: "mono" }, t.bad ? el("span", { class: "badge b-high", text: fmtNum(t.bad) }) : "0"),
          el("td", { class: "mono" }, t.locked ? el("span", { class: "badge " + (t.after_lock ? "b-high" : "b-med"), text: String(t.locked) + (t.after_lock ? " · OK after" : "") }) : "0"),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: t.sources || "—" }),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: progBits.join(" · ") || "—" }),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: detailBits.join(" · ") || "—" }),
          smpCell));
        if (grpRow) ttb.appendChild(grpRow);
      }
      ttbl.appendChild(ttb);
      box.appendChild(ttbl);
    }

    // 3. Correlated service connections & Peak activity hours
    const conns = p.connections || [];
    if (conns.length) {
      box.appendChild(el("div", { class: "acct-sec-title", text: "Service Connections (" + conns.length + ")" }));
      const ctbl = el("table", { class: "dk-table acct-subtbl" },
        el("thead", null, el("tr", null,
          el("th", { text: "Service" }), el("th", { text: "Endpoint" }), el("th", { text: "Program" }),
          el("th", { text: "Source" }), el("th", { text: "Count" }), el("th", { text: "Results" }))));
      const ctb = el("tbody");
      for (const c of conns) {
        ctb.appendChild(el("tr", null,
          el("td", { class: "mono", text: c.service || "—" }),
          el("td", { class: "mono", text: c.endpoint || "—" }),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: c.program || "—" }),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: [c.src_ip, c.src_host].filter(Boolean).join(" / ") || "—" }),
          el("td", { class: "mono", text: fmtNum(c.count) }),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: c.results || "—" })));
      }
      ctbl.appendChild(ctb);
      box.appendChild(ctbl);
    }
    if (hs.top_hours && hs.top_hours.length) {
      const hBar = el("div", { class: "ev-chips", style: { marginTop: "6px" } },
        el("span", { class: "ins-k", style: { alignSelf: "center", marginRight: "4px" }, text: "Busiest hours (UTC):" }));
      for (const [h, ok, bad, lk] of hs.top_hours) {
        hBar.appendChild(el("span", { class: "ev-chip" },
          el("b", { text: utc(h) + ": " }),
          fmtNum(ok) + " OK" + (bad ? (", " + fmtNum(bad) + " fail") : "") + (lk ? (", " + lk + " lock") : "")));
      }
      box.appendChild(hBar);
    }
    return box;
  }

  function renderEntitiesTab(host) {
    const snap = S.snap;
    if (S.entSubTab === "creds") S.entSubTab = "indicators";
    const tb = el("div", { class: "dk-toolbar" });
    const acctProfs = (snap.logons && Array.isArray(snap.logons.accounts)) ? snap.logons.accounts : [];
    const grouped = !acctProfs.length && Array.isArray(snap.logons?.rows);
    const loginRows = grouped ? snap.logons.rows : snap.logons?.accounts;
    const subLabel = (label, rows, coverage) => label + " (" + rowCount(rows, null, coverage) + ")";
    const subs = [
      ["indicators", subLabel("Indicator groups", snap.indicators)],
      ["logons", subLabel(grouped ? "Logon groups" : "Accounts", loginRows, snap.coverage?.logons)],
    ];
    for (const [k, label] of subs) {
      tb.appendChild(el("button", {
        class: "dk-pill" + (S.entSubTab === k ? " on" : ""),
        text: label,
        onclick: () => { S.entSubTab = k; renderDock(); },
      }));
    }
    if (S.entSubTab === "logons" && acctProfs.length) {
      tb.appendChild(el("input", {
        type: "search", placeholder: "Filter accounts, targets, hosts, sources, actions…", value: S.logonFilter,
        style: { marginLeft: "auto", maxWidth: "280px" },
        oninput: (ev) => { S.logonFilter = ev.target.value; renderDock(); },
      }));
    }
    host.appendChild(tb);

    if (S.entSubTab === "logons") {
      const lg = snap.logons || {};
      if (lg.summary) host.appendChild(el("div", { class: "dk-ans-txt", style: { marginBottom: "8px" }, text: lg.summary }));
      if (acctProfs.length) {
        const q = S.logonFilter.trim().toLowerCase();
        const profs = acctProfs.filter((p) => {
          if (!q) return true;
          const hay = [
            p.account, (p.compromise_reasons || []).join(" "),
            (p.targets || []).map((t) => t.label + " " + t.sources + " " + t.codes).join(" "),
            (p.top_sources || []).map(([s]) => s).join(" "),
            (p.top_programs || []).map(([s]) => s).join(" "),
            (p.actions || []).map((a) => a.source + " " + a.action + " " + (a.objects || []).join(" ")).join(" "),
            (p.activity_sources || []).map((s) => s.source).join(" "),
          ].join(" ").toLowerCase();
          return hay.includes(q);
        });
        if (q) tb.children[1].textContent = `Accounts (${profs.length} of ${acctProfs.length})`;
        if (!profs.length) {
          host.appendChild(el("div", { class: "dk-empty", text: "No accounts match the filter." }));
          return;
        }
        // Auto-expand the primary compromised/top account when there are few accounts and nothing toggled yet
        if (!S.expandedAccounts.size && profs.length <= 3 && profs[0]) {
          S.expandedAccounts.add(String(profs[0].account).toLowerCase());
        }
        const tbl = el("table", { class: "dk-table" },
          el("thead", null, el("tr", null,
            el("th", { text: "Account" }), el("th", { text: "Targets Accessed" }),
            el("th", { text: "OK" }), el("th", { text: "Fail" }), el("th", { text: "Lock" }),
            el("th", { text: "Top Sources" }), el("th", { text: "Programs / Auth" }),
            el("th", { text: "Cross-Log Activity" }))));
        const tbody = el("tbody");
        for (const p of profs) {
          const low = String(p.account || "").toLowerCase();
          const isOpen = S.expandedAccounts.has(low);
          const tList = (p.targets || []).slice(0, 3).map((t) => t.label).join(", ") +
            ((p.targets || []).length > 3 ? (" (+" + ((p.targets || []).length - 3) + " more)") : "");
          const srcList = (p.top_sources || []).slice(0, 2).map(([s, n]) => s + " (" + fmtNum(n) + ")").join(", ") || "—";
          const paList = [...(p.top_programs || []).slice(0, 2).map(([s]) => s),
                          ...(p.top_auth || []).slice(0, 1).map(([s]) => s),
                          ...(p.top_via || []).slice(0, 1).map(([s]) => s)].filter(Boolean).join(" · ") || "—";
          const actList = (p.actions || []).slice(0, 2).map((a) => (a.action || a.fam || a.sig) + " (" + fmtNum(a.count) + ")").join(", ")
            || (p.activity_sources || []).slice(0, 2).map((s) => s.source + " (" + fmtNum(s.events) + ")").join(", ")
            || "Click to inspect logons";
          const accCell = el("td", { class: "mono", style: { fontWeight: 600, cursor: "pointer" } },
            el("span", { style: { marginRight: "5px", color: "#67e8f9" }, text: isOpen ? "▾" : "▸" }),
            el("span", { text: p.account }),
            p.is_compromised ? el("span", { class: "badge b-high", style: { marginLeft: "6px" }, text: "⚠" }) : null);
          const paCell = el("td", { class: "mono", style: { fontSize: "11px" } }, el("span", { text: paList }));
          const hasKerbData = Boolean(((S.snap.kerberos_analysis || {}).stats || {}).total_auth_events);
          if (hasKerbData && (paList.toLowerCase().includes("kerberos") || (p.top_auth || []).some(([s]) => String(s || "").toLowerCase().includes("kerberos")))) {
            paCell.appendChild(el("button", {
              class: "dk-pill",
              style: { marginLeft: "6px", padding: "1px 6px", fontSize: "10px" },
              text: "Kerberos analysis →",
              onclick: (ev) => {
                ev.stopPropagation();
                S.kerbFilter.q = String(p.account || "");
                S.kerbFilter.sev = "all";
                switchTab("kerberos");
              },
            }));
          }
          tbody.appendChild(el("tr", {
            style: { cursor: "pointer" },
            onclick: () => {
              if (S.expandedAccounts.has(low)) S.expandedAccounts.delete(low);
              else S.expandedAccounts.add(low);
              renderDock();
            },
          },
            accCell,
            el("td", { class: "mono", style: { fontSize: "11px" }, text: tList || "—" }),
            el("td", { class: "mono", text: fmtNum(p.ok) }),
            el("td", { class: "mono" }, p.bad ? el("span", { class: "badge b-high", text: fmtNum(p.bad) }) : "0"),
            el("td", { class: "mono" }, p.locked ? el("span", { class: "badge " + (p.after_lock ? "b-high" : "b-med"), text: String(p.locked) + (p.after_lock ? " · OK after" : "") }) : "0"),
            el("td", { class: "mono", style: { fontSize: "11px" }, text: srcList }),
            paCell,
            el("td", { class: "mono", style: { fontSize: "11px", color: "#93c5fd" }, text: actList })));
          if (isOpen) {
            tbody.appendChild(el("tr", { class: "acct-drill-row" },
              el("td", { colspan: "8", style: { padding: "0" } }, renderAccountDrilldown(p))));
          }
        }
        tbl.appendChild(tbody);
        host.appendChild(tbl);
        return;
      }

      // Fallback for pre-Release 18.16 snapshots without snap.logons.accounts
      const rows = [...(lg.rows || [])].sort((a, b) =>
        (b.after_lock ? 1 : 0) - (a.after_lock ? 1 : 0) ||
        (Number(b.locked || 0) - Number(a.locked || 0)) ||
        (Number(b.bad || 0) - Number(a.bad || 0)) ||
        (Number(b.ok || 0) - Number(a.ok || 0)));
      if (!rows.length) {
        host.appendChild(el("div", { class: "dk-empty", text: "No logon summary rows recorded." }));
        return;
      }
      const tbl = el("table", { class: "dk-table" },
        el("thead", null, el("tr", null,
          el("th", { text: "Account" }), el("th", { text: "Host" }), el("th", { text: "OK" }),
          el("th", { text: "Fail" }), el("th", { text: "Lock" }), el("th", { text: "Via" }),
          el("th", { text: "Failure Codes" }), el("th", { text: "Sources" }))));
      const tbody = el("tbody");
      for (const r of rows) {
        const matchEdge = S.edges.find((e) => e.cat === "logon" &&
          (S.nodeMap.get(e.from) || {}).label && S.nodeMap.get(e.from).label.toLowerCase() === String(r.account || "").toLowerCase() &&
          (S.nodeMap.get(e.to) || {}).label && S.nodeMap.get(e.to).label.toLowerCase() === String(r.host || "").toLowerCase());
        const lockCell = el("td", { class: "mono" });
        if (Number(r.locked || 0) > 0) {
          lockCell.appendChild(el("span", {
            class: "badge " + (r.after_lock ? "b-high" : "b-med"),
            text: String(r.locked) + (r.after_lock ? " · OK after" : ""),
          }));
        } else {
          lockCell.textContent = "0";
        }
        const failCell = el("td", { class: "mono" });
        if (Number(r.bad || 0) > 0) {
          failCell.appendChild(el("span", { class: "badge b-high", text: fmtNum(r.bad) }));
        } else {
          failCell.textContent = "0";
        }
        tbody.appendChild(el("tr", {
          onclick: () => { if (matchEdge) { selectEdge(matchEdge.id, false); panToEdge(matchEdge.id); } },
        },
          el("td", { class: "mono", style: { fontWeight: r.locked ? 600 : 400 }, text: r.account }),
          el("td", { class: "mono", text: r.host }),
          el("td", { class: "mono", text: fmtNum(r.ok) }),
          failCell,
          lockCell,
          el("td", { class: "mono", style: { fontSize: "11px" }, text: r.via || "—" }),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: r.codes || "—" }),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: r.sources || "—" })));
      }
      tbl.appendChild(tbody);
      host.appendChild(tbl);
    } else {
      const inds = snap.indicators || [];
      if (!inds.length) {
        host.appendChild(el("div", { class: "dk-empty", text: "No signal indicators extracted." }));
        return;
      }
      const tbl = el("table", { class: "dk-table" },
        el("thead", null, el("tr", null,
          el("th", { text: "Type" }), el("th", { text: "Values" }),
          el("th", { text: "Episodes" }), el("th", { text: "First seen" }), el("th", { text: "Action" }))));
      const tbody = el("tbody");
      for (const r of inds) {
        const firstVal = (r.values || [])[0] || "";
        tbody.appendChild(el("tr", {
          onclick: () => {
            const low = firstVal.toLowerCase();
            const matchN = S.nodes.find((n) => n.label.toLowerCase() === low);
            if (matchN) { selectNode(matchN.id, false); panToNode(matchN.id); }
            else if ((r.episodes || [])[0]) selectEpisode(r.episodes[0]);
          },
        },
          el("td", null, el("span", { class: "badge b-src", text: r.typ })),
          el("td", { class: "mono", text: (r.values || []).join(", ") }),
          el("td", { class: "mono", text: (r.episodes || []).join(", ") }),
          el("td", { class: "mono", text: utc(r.first) }),
          el("td", null, !OFFLINE && firstVal ? el("button", {
            class: "dk-btn", text: "⚡ Expand",
            onclick: (ev) => { ev.stopPropagation(); expandEntityInSplunk(firstVal); },
          }) : null)));
      }
      tbl.appendChild(tbody);
      host.appendChild(tbl);
    }
  }

