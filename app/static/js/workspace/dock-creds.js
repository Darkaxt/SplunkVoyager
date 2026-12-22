/* Workspace script, part dock-creds: Dock: Kerberos and credentials tabs. Load order: pages.WS_JS. */
"use strict";
  function renderKerberosTab(host) {
    const ka = S.snap.kerberos_analysis || {
      stats: {}, blind_spots: [], findings: [], encryption_breakdown: [],
      spn_targets: [], explicit_targets: [], kerb_failures: [],
      auth_packages: [], logon_types: [], account_summary: [],
    };
    const hasKerb = Boolean((ka.stats && ka.stats.total_auth_events) || (ka.findings && ka.findings.length) ||
      (ka.spn_targets && ka.spn_targets.length) || (ka.explicit_targets && ka.explicit_targets.length) ||
      (ka.kerb_failures && ka.kerb_failures.length));

    const tb = el("div", { class: "dk-toolbar" },
      el("input", {
        type: "search", placeholder: "Filter Kerberos accounts, SPNs, hosts, source IPs, rules…",
        value: S.kerbFilter.q,
        oninput: (ev) => { S.kerbFilter.q = ev.target.value; renderDock(); },
      }));
    const allFindings = ka.findings || [];
    for (const sv of ["all", "high", "medium", "low"]) {
      const cnt = sv === "all" ? allFindings.length : allFindings.filter((f) => String(f.severity || "medium").toLowerCase() === sv).length;
      if (sv !== "all" && cnt === 0) continue;
      tb.appendChild(el("button", {
        class: "dk-pill" + (S.kerbFilter.sev === sv ? " on" : ""),
        text: (sv === "all" ? "All findings" : sv.toUpperCase()) + " (" + cnt + ")",
        onclick: () => { S.kerbFilter.sev = sv; renderDock(); },
      }));
    }
    host.appendChild(tb);

    if (!hasKerb) {
      host.appendChild(el("div", {
        class: "dk-empty",
        text: "No Kerberos or Windows authentication telemetry found in this investigation.",
      }));
      return;
    }
    renderKerberosSection(host, ka, S.kerbFilter.q.trim().toLowerCase(), S.kerbFilter.sev);
  }

  function renderKerberosSection(host, ka, q, sevFilter = "all") {
    const kst = ka.stats || {};
    const wrap = el("div", { id: "ws-kerb-section" });
    wrap.appendChild(el("h4", { class: "dk-subhead", text: "Kerberos & Windows Authentication Deep Analysis" }));
    const [kLo, kHi] = (kst.t0 != null || kst.t1 != null)
      ? [kst.t0, kst.t1]
      : spanBounds([...(ka.findings || []), ...(ka.spn_targets || []), ...(ka.explicit_targets || []),
                    ...(ka.kerb_failures || []), ...(ka.account_summary || [])]);
    const kWinTxt = (kLo != null || kHi != null) ? (" · Window: " + utcSpan(kLo, kHi, false).replace(/\n/g, " ")) : "";
    const summaryLine = "Analyzed " + fmtNum(kst.total_auth_events || 0) + " Windows auth events · " +
      "TGT (4768): " + fmtNum(kst.tgt_requests || 0) + " · " +
      "TGS (4769): " + fmtNum(kst.tgs_requests || 0) + " · " +
      "Renewals (4770): " + fmtNum(kst.ticket_renewals || 0) + " · " +
      "Pre-Auth Fail (4771): " + fmtNum(kst.preauth_failures || 0) + " · " +
      "RC4: " + fmtNum(kst.rc4_tickets || 0) + " · AES: " + fmtNum(kst.aes_tickets || 0) + " · " +
      "Kerberos logons: " + fmtNum(kst.kerb_logons || 0) + " · NTLM: " + fmtNum(kst.ntlm_logons || 0) + " · " +
      "Explicit 4648: " + fmtNum(kst.explicit_4648 || 0) + " · Elevated: " + fmtNum(kst.elevated_logons || 0) + kWinTxt;
    wrap.appendChild(el("div", { class: "ins-k", style: { marginBottom: "8px" }, text: summaryLine }));

    for (const bs of (ka.blind_spots || [])) {
      wrap.appendChild(el("div", {
        style: {
          marginBottom: "8px", padding: "8px 10px", borderRadius: "6px",
          background: "rgba(251, 191, 36, 0.10)", border: "1px solid rgba(251, 191, 36, 0.35)",
          fontSize: "12px", color: "#fde68a",
        },
        text: "Visibility note: " + bs,
      }));
    }

    const matchQ = (parts) => !q || parts.filter(Boolean).join(" ").toLowerCase().includes(q);

    // 1. Kerberos & Auth Attack Findings
    const findings = (ka.findings || []).filter((f) => (
      (sevFilter === "all" || String(f.severity || "medium").toLowerCase() === sevFilter) &&
      matchQ([f.rule, f.title, f.summary, ...(f.accounts || []), ...(f.hosts || []), ...(f.src_ips || []), ...(f.services || [])])
    ));
    if (findings.length) {
      wrap.appendChild(el("h5", { class: "dk-subhead", text: "Kerberos & Auth Findings (" + findings.length + ")" }));
      const ftbl = el("table", { class: "dk-table" },
        el("thead", null, el("tr", null,
          el("th", { text: "Sev" }), el("th", { text: "Finding" }), el("th", { text: "Window (UTC)" }),
          el("th", { text: "Count" }), el("th", { text: "Summary" }), el("th", { text: "Accounts & Source IPs" }),
          el("th", { text: "Services / Targets" }))));
      const ftbody = el("tbody");
      for (const f of findings) {
        const sv = String(f.severity || "medium").toLowerCase();
        const findCell = el("td", { style: { fontWeight: 600 } },
          el("div", { text: f.title || f.rule || "" }),
          el("div", { class: "ev-chips", style: { marginTop: "3px" } },
            el("span", { class: "badge b-src", text: f.rule || "" }),
            f.attack_id ? el("span", { class: "badge b-http", text: f.attack_id }) : null,
            ...(f.priv_rids || []).map((pr) => el("span", { class: "badge b-high", text: pr }))));
        ftbody.appendChild(el("tr", null,
          el("td", null, el("span", { class: "badge b-" + (sv === "high" ? "high" : (sv === "medium" ? "med" : "low")), text: sv.toUpperCase() })),
          findCell,
          el("td", { class: "mono", style: { fontSize: "11px", whiteSpace: "pre" }, text: utcSpan(f.t0, f.t1, true) }),
          el("td", { class: "mono", text: fmtNum(f.count || 0) }),
          el("td", { text: f.summary || "" }),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: ((f.accounts || []).join(", ") || "—") + "\n" + ((f.src_ips || []).join(", ") || "—") }),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: ((f.services || []).join(", ") || (f.hosts || []).join(", ") || "—") })));
      }
      ftbl.appendChild(ftbody);
      wrap.appendChild(ftbl);
    }

    // 2. Auth Packages & Logon Types (4624/4625 breakdown)
    const pkgs = ka.auth_packages || [];
    const ltypes = ka.logon_types || [];
    if (pkgs.length || ltypes.length) {
      const grid = el("div", { style: { display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(300px, 1fr))", gap: "12px", marginTop: "10px" } });
      if (pkgs.length) {
        const pBox = el("div", null, el("h5", { class: "dk-subhead", text: "Authentication Packages (4624 / 4625)" }));
        const ptbl = el("table", { class: "dk-table" },
          el("thead", null, el("tr", null, el("th", { text: "Package" }), el("th", { text: "OK" }), el("th", { text: "Fail" }), el("th", { text: "Share" }))));
        const ptb = el("tbody");
        for (const r of pkgs) {
          ptb.appendChild(el("tr", null,
            el("td", { class: "mono", style: { fontWeight: 600 }, text: r.package || "—" }),
            el("td", { class: "mono", text: fmtNum(r.ok || 0) }),
            el("td", { class: "mono", text: fmtNum(r.fail || 0) }),
            el("td", { class: "mono", text: (r.pct !== undefined ? r.pct + "%" : "—") })));
        }
        ptbl.appendChild(ptb);
        pBox.appendChild(ptbl);
        grid.appendChild(pBox);
      }
      if (ltypes.length) {
        const lBox = el("div", null, el("h5", { class: "dk-subhead", text: "Logon Types & Elevation" }));
        const ltbl = el("table", { class: "dk-table" },
          el("thead", null, el("tr", null,
            el("th", { text: "Type" }), el("th", { text: "OK" }), el("th", { text: "Fail" }),
            el("th", { text: "Kerberos" }), el("th", { text: "NTLM" }), el("th", { text: "Elevated" }))));
        const ltb = el("tbody");
        for (const r of ltypes) {
          ltb.appendChild(el("tr", null,
            el("td", { class: "mono", text: (r.code || "?") + " · " + (r.label || "Other") }),
            el("td", { class: "mono", text: fmtNum(r.ok || 0) }),
            el("td", { class: "mono", text: fmtNum(r.fail || 0) }),
            el("td", { class: "mono", text: fmtNum(r.kerberos || 0) }),
            el("td", { class: "mono", text: fmtNum(r.ntlm || 0) }),
            el("td", { class: "mono", text: fmtNum(r.elevated || 0) })));
        }
        ltbl.appendChild(ltb);
        lBox.appendChild(ltbl);
        grid.appendChild(lBox);
      }
      wrap.appendChild(grid);
    }

    // 3. Encryption Type Breakdown (4768/4769)
    const encs = ka.encryption_breakdown || [];
    if (encs.length) {
      wrap.appendChild(el("h5", { class: "dk-subhead", style: { marginTop: "12px" }, text: "Kerberos Ticket Encryption Profile (4768 / 4769)" }));
      const etbl = el("table", { class: "dk-table" },
        el("thead", null, el("tr", null,
          el("th", { text: "Code" }), el("th", { text: "Algorithm" }), el("th", { text: "Risk" }),
          el("th", { text: "TGT (4768)" }), el("th", { text: "TGS (4769)" }), el("th", { text: "Total" }))));
      const etb = el("tbody");
      for (const r of encs) {
        const rk = String(r.risk || "unknown");
        const bCls = rk === "critical" || rk === "weak" ? "b-high" : (rk === "strong" ? "b-low" : "b-src");
        etb.appendChild(el("tr", null,
          el("td", { class: "mono", text: r.code || "—" }),
          el("td", { class: "mono", text: r.label || "—" }),
          el("td", null, el("span", { class: "badge " + bCls, text: rk.toUpperCase() })),
          el("td", { class: "mono", text: fmtNum(r.tgt || 0) }),
          el("td", { class: "mono", text: fmtNum(r.tgs || 0) }),
          el("td", { class: "mono", text: fmtNum(r.total || 0) })));
      }
      etbl.appendChild(etb);
      wrap.appendChild(etbl);
    }

    // 4. Service Tickets / SPNs Accessed (4769)
    const spns = (ka.spn_targets || []).filter((r) => matchQ([
      r.service, r.account, ...(r.src_ips || []), ...(r.dcs || []), ...(r.transmitted_services || []),
    ]));
    if (spns.length) {
      wrap.appendChild(el("h5", { class: "dk-subhead", style: { marginTop: "12px" }, text: "Kerberos Service Tickets / SPNs Accessed (4769 · " + spns.length + ")" }));
      const stbl = el("table", { class: "dk-table" },
        el("thead", null, el("tr", null,
          el("th", { text: "Service / SPN" }), el("th", { text: "Account" }), el("th", { text: "Window (UTC)" }),
          el("th", { text: "Count" }), el("th", { text: "Encryption" }), el("th", { text: "Source IPs" }),
          el("th", { text: "DCs / Delegation" }))));
      const stb = el("tbody");
      for (const r of spns) {
        const encCell = el("td", { class: "mono" });
        if (r.rc4_count > 0) encCell.appendChild(el("span", { class: "badge b-high", style: { marginRight: "4px" }, text: "RC4 " + r.rc4_count }));
        if (r.aes_count > 0) encCell.appendChild(el("span", { class: "badge b-low", style: { marginRight: "4px" }, text: "AES " + r.aes_count }));
        if (!r.rc4_count && !r.aes_count) encCell.appendChild(document.createTextNode((r.enc_types || []).join(", ") || "—"));
        const dcInfo = [(r.dcs || []).join(", "), (r.transmitted_services || []).length ? ("Delegated: " + r.transmitted_services.join(", ")) : ""].filter(Boolean).join("\n") || "—";
        stb.appendChild(el("tr", null,
          el("td", { class: "mono", style: { fontWeight: 600 }, text: r.service || "—" }),
          el("td", { class: "mono", text: r.account || "—" }),
          el("td", { class: "mono", style: { fontSize: "11px", whiteSpace: "pre" }, text: utcSpan(r.t0, r.t1, false) }),
          el("td", { class: "mono", text: fmtNum(r.count || 0) }),
          encCell,
          el("td", { class: "mono", style: { fontSize: "11px" }, text: (r.src_ips || []).join(", ") || "—" }),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: dcInfo })));
      }
      stbl.appendChild(stb);
      wrap.appendChild(stbl);
    }

    // 5. Explicit Credential Targets (4648)
    const exps = (ka.explicit_targets || []).filter((r) => matchQ([
      r.target_server, r.target_info, r.subject_account, r.target_account, r.process, ...(r.hosts || []), ...(r.src_ips || []),
      ...(r.commands || []).map((c) => c.command),
    ]));
    if (exps.length) {
      wrap.appendChild(el("h5", { class: "dk-subhead", style: { marginTop: "12px" }, text: "Explicit Credential Destinations (Event 4648 · " + exps.length + ")" }));
      const gaps = exps.filter(r => r.launch_history_gap || r.command_gaps?.length).length;
      if (gaps) {
        wrap.appendChild(el("p", { class: "dk-ans sev-warn", text: ka.command_reason === 'no-launch-records' ?
          'No process launch records for these hosts in the case.' : `Incomplete process launch history: ${gaps} of ${exps.length} destination groups affected. Most common report reason: ${(ka.command_reason || 'history-gap').replaceAll('-', ' ')}.` }));
      }
      // A saved snapshot from before command matching is not a negative result.
      if (exps.some(r => !r.commands?.length && !r.command_gaps?.length)) {
        wrap.appendChild(el("p", { text: "This saved analysis lacks command results for some targets. Check the report refresh on the investigation page." }));
      }
      const cmdCell = (r) => {
        const csum = r.command_summary;
        if (csum) {
          const cell = el("td", { class: "mono", style: { fontSize: "11px", whiteSpace: "pre-wrap" } });
          cell.appendChild(el("div", { style: { fontWeight: 600 }, text: csum.preview || "—" }));
          cell.appendChild(el("div", { class: "ws-muted", text: "Outcome: " + (csum.observed_outcome || "attempt only") }));
          const rowGaps = r.command_gaps || [];
          if (rowGaps.length) {
            const gapLine = (g) => "unresolved: " + (g.reason || "unknown") +
              (g.host ? " for " + g.host + " in " + utcSpan(g.t0, g.t1, true).replace(/\n/g, " ") : "") +
              (g.count > 1 ? " (" + fmtNum(g.count) + ")" : "");
            if (rowGaps.length <= 2) {
              for (const g of rowGaps) cell.appendChild(el("div", { class: "sev-warn", text: gapLine(g) }));
            } else {
              const gdet = el("details", null, el("summary", { class: "sev-warn", text: "Unresolved gaps (" + rowGaps.length + " groups)" }));
              gdet.addEventListener("toggle", () => {
                if (!gdet.open || gdet.childElementCount > 1) return;
                for (const g of rowGaps) gdet.appendChild(el("div", { text: gapLine(g) }));
              });
              cell.appendChild(gdet);
            }
          }
          if ((csum.group_ids || []).length) {
            const btn = el("button", {
              class: "ws-mini-btn",
              style: { marginTop: "4px" },
              text: "Inspect command evidence (" + csum.group_ids.length + ") →",
            });
            btn.addEventListener("click", () => {
              S.cmdFilterExplicitId = csum.explicit_id;
              S.cmdFilterMode = "all";
              S.cmdFilterQuery = "";
              S.cmdPageLimit = 25;
              switchTab("commands");
            });
            cell.appendChild(btn);
          }
          if (r.unmatched?.length) {
            const detail = el("details", null, el("summary", { text: "Unmatched — not linked (" + r.unmatched.length + ")" }));
            detail.addEventListener("toggle", () => {
              if (!detail.open || detail.childElementCount > 1) return;
              for (const u of r.unmatched) detail.appendChild(el("div", { text: [u.host, `PID ${u.pid}`,
                `4648 ${utc(u.event_t, true)}`, u.launch_t != null && `launch ${utc(u.launch_t, true)}`,
                u.command, u.reason, u.count > 1 && `${u.count} events (first shown)`].filter(Boolean).join(" · ") }));
            });
            cell.appendChild(detail);
          }
          return cell;
        }
        const cell = el("td", { class: "mono", style: { fontSize: "11px", whiteSpace: "pre-wrap" },
        text: [...(r.commands || []).map((c) => c.command + "\n  " + [c.how, c.host, c.pid && `PID ${c.pid}`, c.source, utc(c.t, true),
            c.event_t != null && c.how !== "same event" && `same host and PID at 4648 ${utc(c.event_t, true)}`, "record " + c.ref].filter(Boolean).join(" · ")),
          ...(r.command_gaps || []).map((g) => "no command: " + g.reason
            + (g.host ? " for " + g.host + " in " + utcSpan(g.t0, g.t1, true).replace(/\n/g, " ") : "") + (g.count > 1 ? " (" + fmtNum(g.count) + ")" : ""))].join("\n") || "Not evaluated in this snapshot" });
        if (r.unmatched?.length) {
          const detail = el("details", null, el("summary", { text: "Unmatched — not linked (" + r.unmatched.length + ")" }));
          detail.addEventListener("toggle", () => {
            if (!detail.open || detail.childElementCount > 1) return;
            for (const u of r.unmatched) detail.appendChild(el("div", { text: [u.host, `PID ${u.pid}`,
              `4648 ${utc(u.event_t, true)}`, u.launch_t != null && `launch ${utc(u.launch_t, true)}`,
              u.command, u.reason, u.count > 1 && `${u.count} events (first shown)`].filter(Boolean).join(" · ") }));
          });
          cell.appendChild(detail);
        }
        return cell;
      };
      const xtbl = el("table", { class: "dk-table" },
        el("thead", null, el("tr", null,
          el("th", { text: "Target Server / SPN" }), el("th", { text: "Process" }),
          el("th", { text: "Command" }),
          el("th", { text: "Subject → Target Account" }), el("th", { text: "Window (UTC)" }),
          el("th", { text: "Hosts & Source IPs" }), el("th", { text: "Count" }))));
      const xtb = el("tbody");
      for (const r of exps) {
        const tgt = r.target_server + (r.target_info && r.target_info !== r.target_server ? ("\n" + r.target_info) : "");
        xtb.appendChild(el("tr", null,
          el("td", { class: "mono", style: { fontWeight: 600 }, text: tgt || "—" }),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: r.process || "—" }),
          cmdCell(r),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: (r.subject_account || "—") + " → " + (r.target_account || "—") }),
          el("td", { class: "mono", style: { fontSize: "11px", whiteSpace: "pre" }, text: utcSpan(r.t0, r.t1, false) }),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: [(r.hosts || []).join(", "), (r.src_ips || []).join(", ")].filter(Boolean).join("\n") || "—" }),
          el("td", { class: "mono", text: fmtNum(r.count || 0) })));
      }
      xtbl.appendChild(xtb);
      wrap.appendChild(xtbl);
    }

    // 6. Decoded Kerberos Failures (4771 / 4768 / 4769)
    const fails = (ka.kerb_failures || []).filter((r) => matchQ([
      r.event_id, r.status_code, r.status_name, r.meaning, r.account, ...(r.src_ips || []), ...(r.dcs || []), ...(r.services || []),
    ]));
    if (fails.length) {
      wrap.appendChild(el("h5", { class: "dk-subhead", style: { marginTop: "12px" }, text: "Decoded Kerberos Failures (4771 / 4768 / 4769 · " + fails.length + ")" }));
      const ktbl = el("table", { class: "dk-table" },
        el("thead", null, el("tr", null,
          el("th", { text: "Event" }), el("th", { text: "Status & Meaning" }), el("th", { text: "Account" }),
          el("th", { text: "Window (UTC)" }), el("th", { text: "Source IPs" }),
          el("th", { text: "DCs / Services" }), el("th", { text: "Count" }))));
      const ktb = el("tbody");
      for (const r of fails) {
        ktb.appendChild(el("tr", null,
          el("td", { class: "mono", text: r.event_id || "—" }),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: (r.status_code || "") + " · " + (r.status_name || "") + "\n" + (r.meaning || "") }),
          el("td", { class: "mono", text: r.account || "—" }),
          el("td", { class: "mono", style: { fontSize: "11px", whiteSpace: "pre" }, text: utcSpan(r.t0, r.t1, false) }),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: (r.src_ips || []).join(", ") || "—" }),
          el("td", { class: "mono", style: { fontSize: "11px" }, text: [(r.dcs || []).join(", "), (r.services || []).join(", ")].filter(Boolean).join("\n") || "—" }),
          el("td", { class: "mono", text: fmtNum(r.count || 0) })));
      }
      ktbl.appendChild(ktb);
      wrap.appendChild(ktbl);
    }

    host.appendChild(wrap);
  }

  function renderCommandsTab(host) {
    const ce = (S.snap && S.snap.command_evidence) || {};
    const allGroups = ce.groups || [];
    const st = ce.stats || {};
    const wrap = el("div", { class: "dk-pad" });
    if (!allGroups.length) {
      wrap.appendChild(el("div", { class: "dk-empty", text: "No command evidence recorded in this investigation." }));
      host.appendChild(wrap);
      return;
    }
    const mode = S.cmdFilterMode || "all";
    const exFilter = S.cmdFilterExplicitId || null;
    const q = String(S.cmdFilterQuery || "").trim().toLowerCase();
    const limit = S.cmdPageLimit || 25;

    const matchText = (parts) => !q || parts.some((p) => String(p || "").toLowerCase().includes(q));
    const filtered = [];
    for (const g of allGroups) {
      if (exFilter && !(g.explicit_ids || []).includes(exFilter)) continue;
      if (mode === "linked" && !g.linked) continue;
      if (mode === "unlinked" && g.linked) continue;
      if (mode === "suspicious" && !(g.suspicious_variants > 0 || g.exception_variants > 0)) continue;
      const matchedVariants = (g.variants || []).filter((v) => {
        if (exFilter && !(v.explicit_ids || []).includes(exFilter)) return false;
        return matchText([
          g.group_id, g.executable, g.host, g.caller, ...(g.supplied_identities || []), g.destination,
          v.variant_id, v.command_fp, v.command_masked, v.decoded_masked, v.provenance,
        ]);
      });
      if (!matchedVariants.length && ((g.variants || []).length || !g.variant_count || exFilter ||
          !matchText([g.group_id, g.template, g.executable, g.host, g.caller, g.destination, ...(g.provenance || [])]))) continue;
      filtered.push({ g, variants: matchedVariants });
    }

    const scope = exFilter && (ce.explicit_links || []).find(row => row.explicit_id === exFilter);
    const bar = el("div", { class: "dk-filter-bar", style: { display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center", marginBottom: "10px" } },
      el("strong", { text: scope ? "Command Evidence · " + scope.preview : "Command Evidence (" + filtered.length + " of " + allGroups.length + " groups · " +
        fmtNum(st.distinct_commands || 0) + " distinct commands · " +
        fmtNum(st.linked_attempts || 0) + " linked 4648 attempts · " +
        fmtNum(st.unlinked_executions || 0) + " unlinked executions · " + fmtNum(st.records || 0) + " unconfirmed records)" }));
    for (const [m, lbl] of [["all", "All"], ["linked", "Linked 4648"], ["unlinked", "Unlinked evidence"], ["suspicious", "Suspicious / Exceptions"]]) {
      const b = el("button", { class: "ws-mini-btn" + (mode === m ? " on" : ""), text: lbl });
      b.addEventListener("click", () => { S.cmdFilterMode = m; S.cmdPageLimit = 25; renderDock(); });
      bar.appendChild(b);
    }
    if (exFilter) {
      const clr = el("button", { class: "ws-mini-btn on", text: "Explicit row: " + exFilter + " ×" });
      clr.addEventListener("click", () => { S.cmdFilterExplicitId = null; S.cmdPageLimit = 25; renderDock(); });
      bar.appendChild(clr);
    }
    const qInp = el("input", { type: "search", placeholder: "Filter commands, hosts, IDs…", value: S.cmdFilterQuery || "" });
    qInp.id = "ws-command-search";
    qInp.addEventListener("input", () => {
      const cursor = qInp.selectionStart;
      S.cmdFilterQuery = qInp.value;
      S.cmdPageLimit = 25;
      renderDock();
      const next = $("#ws-command-search");
      if (next) { next.focus(); next.setSelectionRange(cursor, cursor); }
    });
    bar.appendChild(qInp);
    wrap.appendChild(bar);

    if (!filtered.length) {
      wrap.appendChild(el("div", { class: "dk-empty", text: "No command groups match the active filter." }));
      host.appendChild(wrap);
      return;
    }

    appendCommandRows(wrap, filtered, limit);
    host.appendChild(wrap);
  }

  function appendCommandRows(wrap, filtered, limit) {
    const volumeText = row => row.records ? fmtNum(row.records) + " records (launch unconfirmed)" :
      row.linked ? fmtNum(row.attempts || 0) + " attempts" : fmtNum(row.executions || 0) + " executions";
    const ctbl = el("table", { class: "dk-table" },
      el("thead", null, el("tr", null,
        el("th", { text: "Group" }), el("th", { text: "Executable & Host" }),
        el("th", { text: "Caller → Supplied / Dest" }), el("th", { text: "Counts & Timing" }),
        el("th", { text: "Variants & Outcome" }))));
    const ctb = el("tbody");
    const pageRows = filtered.slice(0, limit);
    for (const { g, variants } of pageRows) {
      const who = (g.caller || "—") + ((g.supplied_identities || []).length ? (" → " + g.supplied_identities.join(", ")) : "");
      const volTxt = volumeText(g);
      const vCell = el("td", { class: "mono", style: { fontSize: "11px", whiteSpace: "pre-wrap" } });
      vCell.appendChild(el("div", { class: "ws-muted", text: g.observed_outcome || "" }));
      if (!variants.length && g.variant_count) {
        vCell.appendChild(el("div", { text: g.template || g.executable }));
        vCell.appendChild(el("div", { class: "ws-muted", text: fmtNum(g.variant_count) +
          " routine variant(s) in the Command evidence workbook sheet · " + g.group_id }));
      }
      if (g.precision_pairs) vCell.appendChild(el("div", { class: "ws-muted",
        text: fmtNum(g.precision_pairs) + " probable cross-source duplicate(s); timestamp precision differs." }));
      if ((g.witnesses || []).length) vCell.appendChild(el("div", { text: "Episode references: " + g.witnesses.join(", ") }));
      const asmt = g.assessment || null;
      if (asmt) {
        const imp = asmt.observed_impact || {};
        vCell.appendChild(el("div", { style: { marginTop: "3px" } },
          el("strong", { text: (asmt.category_label || asmt.category || "Assessed") }),
          el("span", { class: "ws-muted", text: " · risk: " + (asmt.security_risk || "?") +
            " · malice: " + (asmt.malicious_likelihood || "?") +
            " · abnormality: " + (asmt.operational_abnormality || "?") +
            " · confidence: " + (asmt.evidence_confidence || "?") +
            " · impact: " + (imp.summary || imp.status || "?") })));
        if (asmt.most_plausible) {
          vCell.appendChild(el("div", { text: asmt.most_plausible }));
        }
        const miss = asmt.missing_evidence || [];
        if (miss.length) {
          vCell.appendChild(el("div", { class: "ws-muted", text: "Missing / limits: " + miss.join("; ") }));
        }
      }
      const det = el("details", null,
        el("summary", { text: (variants.length ? "Inspect " + variants.length + " masked variant(s) & assessment evidence" : "Inspect assessment evidence") +
          (g.suspicious_variants ? " · " + g.suspicious_variants + " suspicious" : "") +
          (g.exception_variants ? " · " + g.exception_variants + " exception" : "") }));
      let vShown = 0;
      const mountAssessmentDetails = () => {
        if (asmt) {
          const box = el("div", { style: { marginTop: "4px", marginBottom: "6px", padding: "4px 6px", borderLeft: "2px solid #334155" } });
          const addList = (title, items) => {
            if (!items || !items.length) return;
            box.appendChild(el("div", { style: { marginTop: "2px" } },
              el("strong", { text: title + ": " }),
              el("span", { text: items.join(" | ") })));
          };
          addList("Supporting", asmt.supporting_evidence);
          addList("Contradicting", asmt.contradicting_evidence);
          addList("Alternatives", asmt.alternatives);
          addList("Missing / limits", asmt.missing_evidence);
          const devs = (asmt.variant_deviations || []).map((d) => (d.variant_id || "?") + ": " + (d.summary || ""));
          addList("Variant deviations", devs);
          const corr = g.correlation || {};
          const resolveMatches = () => {
            const rawMatches = corr.matches || [];
            const pool = ce.context_refs;
            const cidx = ce.context_index;
            if (!Array.isArray(pool) || !cidx || typeof cidx !== "object") return rawMatches;
            const byKey = new Map();
            for (const m of rawMatches) byKey.set((m.source || "") + "\0" + (m.ref_id || ""), m);
            const seen = new Set();
            const out = [];
            const t0 = g.first_t;
            const t1 = (g.last_t != null) ? g.last_t : t0;
            for (const o of (corr.observables || [])) {
              const byVal = cidx[o.type];
              const cids = byVal && byVal[o.value];
              if (!Array.isArray(cids)) continue;
              for (const cid of cids) {
                if (seen.has(cid)) continue;
                seen.add(cid);
                const rec = pool[cid];
                if (!rec) continue;
                const rk = (rec.source || "") + "\0" + (rec.ref_id || "");
                const upgraded = byKey.get(rk);
                if (upgraded) {
                  out.push(upgraded);
                } else {
                  let rel = "unknown";
                  if (rec.t != null && t0 != null) {
                    rel = rec.t < t0 ? "before" : (rec.t > t1 ? "after" : "during");
                  }
                  out.push({
                    ref_id: rec.ref_id, source: rec.source, title: rec.title,
                    matched_type: o.type, matched_value: o.value, from_decoded: !!o.from_decoded,
                    relation_kind: "context_reference", temporal_relation: rel,
                  });
                }
              }
            }
            for (const m of rawMatches) {
              const rk = (m.source || "") + "\0" + (m.ref_id || "");
              if (!out.includes(m) && !seen.has(rk)) out.push(m);
            }
            return out;
          };
          const matches = resolveMatches();
          if (matches.length) {
            const mLines = matches.map((m) =>
              "[" + (m.relation_kind || "ref") + " · " + (m.temporal_relation || "unknown") + "] " +
              (m.source || "") + ":" + (m.ref_id || "") + " (" + (m.matched_type || "") + "=" + (m.matched_value || "") + ") — " + (m.title || "")
            );
            addList("Correlated evidence (" + matches.length + ")", mLines);
          }
          det.appendChild(box);
        }
      };
      const mountMoreVariants = () => {
        if (vShown === 0) mountAssessmentDetails();
        const nextEnd = Math.min(variants.length, vShown + 20);
        for (let i = vShown; i < nextEnd; i++) {
          const v = variants[i];
          const tags = [];
          if (v.suspicious) tags.push("SUSPICIOUS: " + (v.suspicious_reasons || []).join(", "));
          if (v.is_exception) tags.push("EXCEPTION");
          if (v.encoded) tags.push(v.encoding_kind || "encoded");
          const vVol = volumeText(v);
          const hdr = [v.variant_id, vVol, fmtNum(v.process_instances || 0) + " launches",
            v.same_event_proofs ? (fmtNum(v.same_event_proofs) + " same-event") : "",
            tags.length ? ("[" + tags.join(" · ") + "]") : "", v.provenance].filter(Boolean).join(" · ");
          det.appendChild(el("div", { style: { marginTop: "4px" } },
            el("strong", { text: hdr }),
            el("div", { text: v.command_masked || "—" }),
            v.decoded_masked ? el("div", { class: "ws-muted", text: "decoded (masked): " + v.decoded_masked }) : null));
        }
        vShown = nextEnd;
        const oldMore = det.querySelector(".cmd-more-vars");
        if (oldMore) oldMore.remove();
        if (vShown < variants.length) {
          const mb = el("button", { class: "ws-mini-btn cmd-more-vars", text: "Show more variants (" + (variants.length - vShown) + " remaining)" });
          mb.addEventListener("click", mountMoreVariants);
          det.appendChild(mb);
        }
      };
      let mounted = false;
      det.addEventListener("toggle", () => {
        if (det.open && !mounted) { mountMoreVariants(); mounted = true; }
      });
      vCell.appendChild(det);
      if (window.WS_LINEAGE && g.process_lineage) window.WS_LINEAGE.appendLineage(vCell, g);

      ctb.appendChild(el("tr", { id: "ws-cmd-" + g.group_id },
        el("td", { class: "mono", style: { fontSize: "11px" }, text: g.group_id + "\n" + (g.linked ? "linked 4648" : "unlinked") }),
        el("td", { class: "mono", style: { fontSize: "11px" }, text: (g.executable || "—") + "\n" + (g.host || "—") }),
        el("td", { class: "mono", style: { fontSize: "11px" }, text: who + "\n" + (g.destination || "—") }),
        el("td", { class: "mono", style: { fontSize: "11px", whiteSpace: "pre" },
          text: volTxt + " · " + fmtNum(g.process_instances || 0) + " inst · " +
            fmtNum(g.distinct_commands || 0) + " distinct\n" + (g.cadence || "") + "\n" + utcSpan(g.first_t, g.last_t, false) }),
        vCell));
    }
    ctbl.appendChild(ctb);
    wrap.appendChild(ctbl);
    if (filtered.length > limit) {
      const more = el("button", { class: "ws-mini-btn", style: { marginTop: "8px" },
        text: "Show more groups (" + (filtered.length - limit) + " remaining)" });
      more.addEventListener("click", () => { S.cmdPageLimit = limit + 25; renderDock(); });
      wrap.appendChild(more);
    }
  }

  function inferCredType(c) {
    if (c && c.cred_type) return c.cred_type;
    const v = String((c && c.verdict) || "").toLowerCase();
    const val = String((c && c.value) || "");
    const fl = ((c && c.fields) || []).join(" ").toLowerCase();
    if (v === "private key" || val.startsWith("-----BEGIN")) return "Private Key";
    if (v === "key id" || /^(?:AKIA|ASIA)[0-9A-Z]{16}$/.test(val)) return "API Key ID";
    if (v === "hashed") return "Password Hash";
    if (v === "redacted") return "Redacted";
    if (v === "placeholder") return "Placeholder";
    if (/^(?:IQoJb3JpZ2lu|FwoGZXIvYXdz)/.test(val) || /x-amz-(?:signature|expires|security-token)/i.test(val) ||
        fl.includes("security_token") || fl.includes("session_token")) return "Session Token";
    if (/^eyJ[\w-]+\.[\w-]+\.[\w-]*$/.test(val)) return "JWT";
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(val)) return "UUID / ID";
    if (/api[_-]?key|access[_-]?key|client[_-]?secret/.test(fl)) return "API Key";
    if (v === "token" || fl.includes("authorization") || fl.includes("bearer") || fl.includes("token")) return "Token";
    return "Password";
  }

  function credTypeBadgeClass(t) {
    if (t === "Password" || t === "Private Key") return "b-high";
    if (t === "API Key" || t === "API Key ID") return "b-medium";
    if (t === "Session Token" || t === "JWT" || t === "Token") return "b-src";
    return "b-low";
  }

  function qualityBadgeInfo(code, label) {
    if (code === "strong") return { cls: "b-hard", text: label || "Strong" };
    if (code === "moderate") return { cls: "b-medium", text: label || "Moderate" };
    if (code === "weak") return { cls: "b-low", text: label || "Weak" };
    if (code === "identifier_like") return { cls: "b-base", text: label || "Word+Digits" };
    return null;
  }

  function renderCredsTab(host) {
    const all = S.creds || [];
    const assessByRef = new Map();
    for (const a of (((S.snap && S.snap.assessment) || {}).credentials || [])) {
      if (a && a.ref) assessByRef.set(a.ref, a);
    }
    const getTier = (c) => (c.tier || (assessByRef.get(c.ref) || {}).tier || "");
    const getAssess = (c) => (c.tier ? c : (assessByRef.get(c.ref) || {}));
    const getQuality = (c) => (c.quality || (assessByRef.get(c.ref) || {}).quality || "");
    const isClearRow = (c) => c.verdict === "in clear" || c.verdict === "clear";
    const hasUser = (c) => Boolean(c.account && String(c.account).trim() && String(c.account).toLowerCase() !== "not named");
    const isPasswordRow = (c) => inferCredType(c) === "Password" && isClearRow(c);
    const isWordDigitsRow = (c) => isPasswordRow(c) && getQuality(c) === "identifier_like";
    const isRealPasswordRow = (c) => isPasswordRow(c) && getQuality(c) !== "identifier_like";
    const isTokenRow = (c) => ["Session Token", "JWT", "Token", "API Key", "API Key ID", "UUID / ID"].includes(inferCredType(c));
    const compCnt = all.filter((c) => getTier(c) === "compromise").length;
    const riskCnt = all.filter((c) => getTier(c) === "at_risk").length;
    const leakCnt = all.filter((c) => getTier(c) === "log_leak").length;
    const pwCnt = all.filter(isPasswordRow).length;
    const realPwCnt = all.filter(isRealPasswordRow).length;
    const wdCnt = all.filter(isWordDigitsRow).length;
    const clearCnt = all.filter(isClearRow).length;
    const userCnt = all.filter(hasUser).length;
    const tokCnt = all.filter(isTokenRow).length;
    const otherCnt = all.length - clearCnt;

    const tb = el("div", { class: "dk-toolbar" },
      el("input", {
        type: "search", placeholder: "Search type, quality, assessment, user, password, ref (K#), host, source…", value: S.credFilter.q,
        oninput: (ev) => { S.credFilter.q = ev.target.value; renderDock(); },
      }));
    const modes = [
      ["all", "All (" + all.length + ")"],
      ...(compCnt ? [["compromise", "Likely Compromise (" + compCnt + ")"]] : []),
      ...(riskCnt ? [["at_risk", "At Risk (" + riskCnt + ")"]] : []),
      ...(leakCnt ? [["log_leak", "Log Leaks (" + leakCnt + ")"]] : []),
      ["passwords", "Passwords (" + pwCnt + ")"],
      ...(wdCnt ? [["real_pw", "Real Passwords (" + realPwCnt + ")"], ["word_digits", "Word+Digits (" + wdCnt + ")"]] : []),
      ["named", "User ↔ Password (" + userCnt + ")"],
      ["clear", "In clear (" + clearCnt + ")"],
      ["tokens", "Tokens & Keys (" + tokCnt + ")"],
      ["other", "Other (" + otherCnt + ")"],
    ];
    for (const [m, label] of modes) {
      tb.appendChild(el("button", {
        class: "dk-pill" + (S.credFilter.mode === m ? " on" : ""),
        text: label,
        onclick: () => { S.credFilter.mode = m; renderDock(); },
      }));
    }
    host.appendChild(tb);

    const uses = (S.snap && S.snap.explicit_accounts) || [];
    if (uses.length) {
      host.appendChild(el("p", { text: "4648: explicit-credential use (attempt, not proof of success or disclosure)." }));
      const pairs = el("table", {}, el("tr", {}, el("th", { text: "Caller" }), el("th", { text: "Account supplied" })));
      for (const r of uses) pairs.appendChild(el("tr", {}, el("td", { text: r.subject }), el("td", { text: r.account })));
      host.appendChild(pairs);
    }
    if (!all.length) {
      if (!uses.length) host.appendChild(el("div", { class: "dk-empty", text: "No credentials found in this investigation." }));
      return;
    }

    const q = S.credFilter.q.trim().toLowerCase();
    const rows = all.filter((c) => {
      const ct = inferCredType(c);
      const tier = getTier(c);
      const a = getAssess(c);
      if (S.credFilter.mode === "compromise" && tier !== "compromise") return false;
      if (S.credFilter.mode === "at_risk" && tier !== "at_risk") return false;
      if (S.credFilter.mode === "log_leak" && tier !== "log_leak") return false;
      if (S.credFilter.mode === "passwords" && !isPasswordRow(c)) return false;
      if (S.credFilter.mode === "real_pw" && !isRealPasswordRow(c)) return false;
      if (S.credFilter.mode === "word_digits" && !isWordDigitsRow(c)) return false;
      if (S.credFilter.mode === "clear" && !isClearRow(c)) return false;
      if (S.credFilter.mode === "named" && !hasUser(c)) return false;
      if (S.credFilter.mode === "tokens" && !isTokenRow(c)) return false;
      if (S.credFilter.mode === "other" && isClearRow(c)) return false;
      if (q) {
        const hay = [c.ref, ct, c.quality, c.quality_label, c.quality_detail, a.quality, a.quality_label,
          tier, a.tier_label, a.exposure_vector, (a.risk_reasons || []).join(" "),
          c.account, c.value, c.verdict, c.why, (c.hosts || []).join(" "),
          (c.sources || []).join(" "), (c.channels || []).join(" "), (c.steps || []).join(" ")].join(" ").toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (!rows.length) {
      host.appendChild(el("div", { class: "dk-empty", text: "No credential rows match the active filter." }));
      return;
    }

    const tbl = el("table", { class: "dk-table" },
      el("thead", null, el("tr", null,
        el("th", { text: "Ref" }),
        el("th", { text: "Type" }),
        el("th", { text: "Assessment" }),
        el("th", { text: "User / Account" }),
        el("th", { text: "Password / Secret" }),
        el("th", { text: "Verdict" }),
        el("th", { text: "Window (UTC)" }),
        el("th", { text: "Where Seen" }),
        el("th", { text: "Action" }))));
    const tbody = el("tbody");

    for (const c of rows) {
      const cType = inferCredType(c);
      const isClear = isClearRow(c);
      const named = hasUser(c);
      const accLow = named ? String(c.account).toLowerCase() : "";
      const accNode = named ? S.nodes.find((n) => n.label.toLowerCase() === accLow) : null;
      const keyNid = c.value ? ("key:" + String(c.value).toLowerCase()) : "";
      const isMapped = Boolean(keyNid && S.nodeMap.has(keyNid));
      const hardEdge = isMapped
        ? S.edges.find((e) => e.hard && (e.to === keyNid || e.from === keyNid))
        : null;
      const canExpand = !OFFLINE && isClear && c.value && !isMapped;

      const userCell = el("td");
      if (named) {
        if (accNode) {
          userCell.appendChild(el("button", {
            class: "ins-node-chip", title: "Jump to account " + c.account + " on graph",
            onclick: (ev) => { ev.stopPropagation(); selectNode(accNode.id, false); panToNode(accNode.id); },
          }, el("span", { class: "pal-dot", style: { background: accNode.color } }), c.account));
        } else {
          userCell.appendChild(el("span", { class: "mono", style: { fontWeight: 600, color: "#f9a8d4" }, text: c.account }));
        }
      } else {
        userCell.appendChild(el("span", { class: "ins-k", text: "not named" }));
      }

      const valCell = el("td");
      if (c.value) {
        const valRow = el("div", { style: { display: "flex", alignItems: "center", gap: "6px", flexWrap: "wrap" } },
          el("span", { class: "code-snip", style: { padding: "2px 6px", maxHeight: "none" }, text: c.value }),
          el("button", {
            class: "ev-raw-btn", style: { marginTop: 0 }, text: "Copy",
            onclick: (ev) => { ev.stopPropagation(); copyText(c.value); },
          }));
        valCell.appendChild(valRow);
      } else {
        valCell.appendChild(el("span", { class: "ins-k", text: "—" }));
      }

      const whereCell = el("td");
      const metaBits = [];
      if ((c.hosts || []).length) metaBits.push((c.hosts || []).join(", "));
      if ((c.channels || []).length) metaBits.push((c.channels || []).join(" · "));
      if ((c.sources || []).length) metaBits.push((c.sources || []).join(", "));
      whereCell.appendChild(el("div", { class: "mono", style: { fontSize: "11px" }, text: metaBits.join(" · ") || "—" }));
      const chipBar = el("div", { class: "ev-chips" });
      for (const eid of (c.steps || []).slice(0, 6)) {
        chipBar.appendChild(el("button", {
          class: "ev-raw-btn", style: { marginTop: 0 }, text: eid,
          title: "Highlight " + eid + " on the graph",
          onclick: (ev) => { ev.stopPropagation(); selectEpisode(eid); },
        }));
      }
      const samples = Array.isArray(c.samples) ? c.samples : [];
      let logBox = null;
      if (samples.length) {
        logBox = el("div", { hidden: true, style: { marginTop: "6px", display: "flex", flexDirection: "column", gap: "4px" } });
        logBox.style.display = "none";
        for (const smp of samples) {
          const [st, sh, ssrc, sraw] = smp;
          const hdr = [utc(st, true), sh, ssrc].filter(Boolean).join(" · ");
          logBox.appendChild(el("div", { class: "code-snip", style: { maxHeight: "none", padding: "5px 7px" } },
            el("div", { class: "ins-k", style: { marginBottom: "2px" }, text: hdr }),
            el("div", { style: { whiteSpace: "pre-wrap", wordBreak: "break-all" }, text: sraw })));
        }
        const logBtn = el("button", {
          class: "ev-raw-btn", style: { marginTop: 0 }, text: "Logs (" + samples.length + ") ▸",
          title: "Inspect sample log lines where this value appeared",
          onclick: (ev) => {
            ev.stopPropagation();
            const open = logBox.hidden;
            logBox.hidden = !open;
            logBox.style.display = open ? "flex" : "none";
            logBtn.textContent = open ? ("Hide logs ▾") : ("Logs (" + samples.length + ") ▸");
          },
        });
        chipBar.appendChild(logBtn);
      }
      if (chipBar.childNodes.length) whereCell.appendChild(chipBar);
      if (logBox) whereCell.appendChild(logBox);

      const actCell = el("td");
      if (isMapped) {
        const actWrap = el("div", { style: { display: "flex", alignItems: "center", gap: "5px" } },
          el("button", {
            class: "badge b-hard", style: { cursor: "pointer" }, text: "🔑 Mapped",
            title: "Jump to mapped password entity on the graph",
            onclick: (ev) => {
              ev.stopPropagation();
              if (hardEdge) { selectEdge(hardEdge.id, false); panToEdge(hardEdge.id); }
              else { selectNode(keyNid, false); panToNode(keyNid); }
            },
          }));
        if (!OFFLINE) {
          actWrap.appendChild(el("button", {
            class: "ev-raw-btn", style: { marginTop: 0, color: "#fca5a5" }, text: "✕",
            title: "Remove (or blacklist) this mapped value from the investigation",
            onclick: (ev) => { ev.stopPropagation(); removeEntityFromInvestigation(c.value); },
          }));
        }
        actCell.appendChild(actWrap);
      } else if (canExpand) {
        actCell.appendChild(el("button", {
          class: "dk-btn", text: "⚡ Expand",
          title: "Search & map this leaked password across Splunk",
          onclick: (ev) => { ev.stopPropagation(); expandEntityInSplunk(c.value); },
        }));
      } else {
        actCell.appendChild(el("span", { class: "ins-k", text: c.why || "—" }));
      }

      const aInfo = getAssess(c);
      const aTier = getTier(c) || (isClear ? "at_risk" : "non_secret");
      const bi = tierBadgeInfo(aTier);
      const reasonTxt = (aInfo.risk_reasons && aInfo.risk_reasons[0]) || (aInfo.mitigating && aInfo.mitigating[0]) || "";
      const cLk = aInfo.chain_likelihood || "";
      const cLbl = aInfo.chain_label || "";
      const cTrail = formatChainTrail(aInfo.chain_hops || []);
      const ci = cLk && cLk !== "none" ? chainBadgeInfo(cLk, cLbl) : null;
      const assessCell = el("td", { title: (aInfo.who_could_see ? ("Who could see: " + aInfo.who_could_see) : "") },
        el("div", { style: { display: "flex", flexWrap: "wrap", gap: "4px", alignItems: "center" } },
          el("span", { class: "badge " + bi.cls, text: bi.text }),
          ci ? el("span", { class: "badge " + ci.cls, text: ci.text }) : null),
        cTrail ? el("div", { class: "chain-trail", text: cTrail }) : null,
        aInfo.exposure_vector ? el("div", { class: "assess-reason", text: aInfo.exposure_vector }) : null,
        reasonTxt ? el("div", { class: "assess-reason", style: { color: aTier === "compromise" ? "#fca5a5" : undefined }, text: reasonTxt }) : null);

      const qCode = c.quality || aInfo.quality || "";
      const qLabel = c.quality_label || aInfo.quality_label || "";
      const qDetail = c.quality_detail || aInfo.quality_detail || "";
      const qi = qualityBadgeInfo(qCode, qLabel);
      const typeCell = el("td", null,
        el("div", { style: { display: "flex", flexDirection: "column", gap: "4px", alignItems: "flex-start" } },
          el("span", { class: "badge " + credTypeBadgeClass(cType), text: cType }),
          qi ? el("span", { class: "badge " + qi.cls, text: qi.text, title: qDetail }) : null));

      const cSampleTimes = samples.map((s) => s && s[0]).filter((v) => v != null);
      const cT0 = c.t0 != null ? c.t0 : (cSampleTimes.length ? Math.min(...cSampleTimes) : null);
      const cT1 = c.t1 != null ? c.t1 : (cSampleTimes.length ? Math.max(...cSampleTimes) : null);
      tbody.appendChild(el("tr", {
        onclick: () => {
          if (hardEdge) { selectEdge(hardEdge.id, false); panToEdge(hardEdge.id); }
          else if (isMapped) { selectNode(keyNid, false); panToNode(keyNid); }
          else if (accNode) { selectNode(accNode.id, false); panToNode(accNode.id); }
          else if ((c.steps || [])[0]) selectEpisode(c.steps[0]);
        },
      },
        el("td", { class: "mono", text: c.ref }),
        typeCell,
        assessCell,
        userCell,
        valCell,
        el("td", null, el("span", { class: "badge " + (isClear ? "b-high" : "b-low"), text: c.verdict })),
        el("td", { class: "mono", style: { fontSize: "11px", whiteSpace: "pre" }, text: utcSpan(cT0, cT1, false) }),
        whereCell,
        actCell));
    }
    tbl.appendChild(tbody);
    host.appendChild(tbl);
  }

