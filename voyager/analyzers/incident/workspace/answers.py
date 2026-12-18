"""The structured answers to the analyst's questions (how it started, what was exposed, what followed)."""
from voyager.analyzers.incident.workspace.accounts import _account_profiles
from voyager.analyzers.incident.workspace.episode_view import _ep_headline
from voyager.analyzers.incident.workspace.labels import _fmt_utc_short, _short_list


def _structured_answers(res, model, ep, account_profiles=None, cmd_ids_links=None, assessment=None, command_evidence=None):
    """Structured Forest-level executive answers (Compromise vs. Log Leaks, How it started, Commands, Credentials,
    Logons, Exfil, IDS): carries both the legacy plain-text summary (`text`) and scannable card fields
    (`headline`, `metrics`, `bullets`, `episodes`, `extra_episodes`) so analysts never face walls of FQDNs."""
    from voyager.analyzers import incident as inc
    from voyager.analyzers.incident import creds as cr
    from voyager.analyzers.incident.answers import scenario_steps
    steps = scenario_steps(model["steps"], ep)
    lg = res.get("logons")
    ids = [x for x in steps if x["f"]["rule"] == "ids.alert"]
    found = [x for x in steps if x not in ids]
    cmds = [x for x in found if inc.is_command_step(x)]
    sys_changes = [x for x in found
                   if x["phase"] in ("execution", "persistence", "created", "account", "service", "autostart", "task",
                                     "cron", "systemd", "ssh_keys", "profile", "linux_persist")
                   and not inc.is_command_step(x) and not inc._is_unconfirmed_attempt(x)]
    creds = [x for x in found if inc.is_cred_disclosure_step(x)]
    if "creds" in model and not any(r.get("verdict") == cr.CLEAR for r in (model.get("creds") or [])):
        creds = []
    exfil = [x for x in found if x["phase"] == "exfil"]

    ep_map = {
        "How it started": [ep["start"]["n"]] if ep.get("start") else [],
        "Commands": list(dict.fromkeys(s["n"] for s in cmds if "n" in s)),
        "System / directory changes": list(dict.fromkeys(s["n"] for s in sys_changes if "n" in s)),
        "Credentials in clear": list(dict.fromkeys(s["n"] for s in creds if "n" in s)),
        "Logons": list(dict.fromkeys(s["n"] for s in steps if s["f"].get("cat") == "logon" and "n" in s)),
        "Data taken out": list(dict.fromkeys(s["n"] for s in exfil if "n" in s)),
        "IDS alerts": list(dict.fromkeys(s["n"] for s in ids if "n" in s)),
    }
    sev_map = {
        "How it started": "info",
        "Commands": "high",
        "System / directory changes": "high" if any(s["f"].get("sev") == "high" for s in sys_changes) else "warn",
        "Credentials in clear": "high",
        "Logons": "warn" if (lg and lg.get("after")) else "info",
        "Data taken out": "high",
        "IDS alerts": "warn",
        "Not fully checked": "warn",
        "Not seen": "muted",
        "Result": "muted",
    }

    def build_card(label, text):
        if label == "How it started":
            s = ep.get("start")
            if s is None:
                timed = [e for e in ep["all"] if e["t"] is not None]
                rest = [e for e in timed if e.get("keyed", True) and e["state"] not in ("base", "unrelated")] or \
                    [e for e in timed if e.get("keyed", True)]
                if not rest:
                    return {"headline": "Initial access not established", "metrics": [], "bullets": [{"k": "Status", "v": "No timestamped episodes"}]}
                r0 = rest[0]
                return {
                    "headline": f"Earliest signal: {r0['n']} — {_ep_headline(r0, res)}",
                    "metrics": [_fmt_utc_short(r0["t"]), "Unlinked", r0.get("source") or ""],
                    "bullets": [{"k": "Initial access", "v": "Not established from the pulled logs — " + (
                        "no linked episodes involve the key entities" if ep.get("unrelated")
                        else "no episodes share a linking entity")}],
                }
            info = inc.entry_assessment(ep)
            after = info["after"]
            entry = info["mechanism"]
            metrics = [x for x in (_fmt_utc_short(s["t"]), s.get("source") or "") if x]
            bullets = []
            if entry is not None and info["verified"]:
                metrics.append(f"Probable entry · +{len(after)} follow-up")
                if entry is not s["obj"]:
                    bullets.append({"k": "Entry detection", "v": f"{inc.mask(entry['f']['title'])} at {_fmt_utc_short(entry['f']['t0'])}"})
            elif entry is not None:
                metrics.append("Initial access: Unverified mechanism")
                bullets.append({"k": "Suspected mechanism", "v": f"{inc.mask(entry['f']['title'])} (success not established by independent evidence)"})
            else:
                metrics.append("Initial access: Not established")
                if "kerb.kerberoast" in info["open_rules"]:
                    bullets.append({"k": "Initial access", "v": "The first linked activity was a burst of service-ticket requests; the logs do not establish how access was obtained."})
                else:
                    bullets.append({"k": "Initial access", "v": f"No proven entry detection opens {s['n']}"})
            drvs = [s["ents"][k] for k in sorted(s.get("drivers") or ()) if k in s.get("ents", {})]
            if not drvs:
                drvs = [v for k, v in sorted(s.get("ents", {}).items()) if k in s.get("linkable", ())]
            if drvs:
                bullets.append({"k": f"Key drivers ({len(drvs)})", "v": _short_list(drvs, 3)})
            extra = [e["n"] for e in (ep.get("threads") or ())]
            if extra:
                metrics.append(f"{len(extra)} other chain(s)")
            return {
                "headline": f"First signal: {s['n']} — {_ep_headline(s, res)}",
                "metrics": metrics,
                "bullets": bullets,
                "extra_episodes": extra,
            }

        if label == "Commands" and cmds:
            hosts = sorted({h for s in cmds for h in s["hosts"]})
            titles = ", ".join(dict.fromkeys(s["f"]["title"] for s in cmds))
            t0, t1 = inc._span(cmds)
            by_ch = {"run": [], "req": [], "log": []}
            for s in cmds:
                for g in s["patterns"]:
                    w = g.get("where") or ""
                    ch = "run" if w == "run as a process" else ("req" if w.startswith(("in ", "outside ")) else "log")
                    by_ch[ch].append(g)
            metrics, bullets = [], []
            for ch, lbl in (("run", "Executed"), ("req", "In HTTP requests"), ("log", "In logs")):
                gs = by_ch[ch]
                if not gs:
                    continue
                tot = sum(g["count"] for g in gs)
                metrics.append(f"{tot:,} {lbl.lower()}")
                top = max(gs, key=lambda g: g["count"])
                pat = top["items"][0][0] if top.get("distinct", len(top["items"])) == 1 else top["pattern"]
                if not inc._is_raw_event_template(pat):
                    pat_s = pat if len(pat) <= 95 else (pat[:94] + "…")
                    more = f" (+{len(gs) - 1} other patterns)" if len(gs) > 1 else ""
                    where_s = f" [{top['where']}]" if ch == "req" and top.get("where") else ""
                    bullets.append({"k": f"{lbl} ({tot:,})", "v": f"{pat_s}{where_s}{more}"})
            if t0 is not None:
                metrics.append(_fmt_utc_short(t0)[:10] + (f" → {_fmt_utc_short(t1)[:10]}" if t1 and _fmt_utc_short(t1)[:10] != _fmt_utc_short(t0)[:10] else ""))
            if hosts:
                bullets.append({"k": f"Hosts ({len(hosts)})", "v": _short_list(hosts, 3)})
            if cmd_ids_links:
                c_bits = [f"{lk['cmd_ep']} ({lk['binary']}) ↔ {lk['ids_ep']} ({lk['via']})" for lk in cmd_ids_links[:3]]
                if len(cmd_ids_links) > 3:
                    c_bits.append(f"+{len(cmd_ids_links) - 3} more")
                bullets.append({"k": "Correlated with Suricata", "v": "; ".join(c_bits)})
            scope = f"on {hosts[0]}" if len(hosts) == 1 else (f"across {len(hosts)} hosts" if hosts else "")
            return {"headline": f"{titles} {scope}".strip(), "metrics": metrics, "bullets": bullets}

        if label == "System / directory changes" and sys_changes:
            hosts = sorted({h for s in sys_changes for h in s["hosts"]})
            from voyager.analyzers.incident.answers import change_count
            from voyager.analyzers.incident.fmt import fresh_counts
            by_title = {}
            for s, cnt in zip(sys_changes, fresh_counts(sys_changes, change_count)):
                if cnt or not s["hits"]:            # a change an earlier one already told (the same records): once
                    by_title[s["f"]["title"]] = by_title.get(s["f"]["title"], 0) + cnt
            t0, t1 = inc._span(sys_changes)
            tot_ev = sum(by_title.values())
            metrics = [f"{tot_ev:,} event(s)"]
            if t0 is not None:
                metrics.append(_fmt_utc_short(t0)[:10] + (f" → {_fmt_utc_short(t1)[:10]}" if t1 and _fmt_utc_short(t1)[:10] != _fmt_utc_short(t0)[:10] else ""))
            bullets = [{"k": ttl, "v": f"{cnt:,} event(s)"} for ttl, cnt in by_title.items()]
            if hosts:
                bullets.append({"k": f"Hosts ({len(hosts)})", "v": _short_list(hosts, 4)})
            det_head = ", ".join(f"{ttl} ×{cnt:,}" for ttl, cnt in by_title.items())
            scope = f"on {hosts[0]}" if len(hosts) == 1 else (f"across {len(hosts)} hosts" if hosts else "")
            return {"headline": f"{det_head} {scope}".strip(), "metrics": metrics, "bullets": bullets}

        if label == "Credentials in clear" and creds:
            rows = model.get("creds") or []
            clear_rows = [r for r in rows if r["verdict"] == cr.CLEAR]
            if "creds" in model and not clear_rows:
                return None
            non_clear = {}
            for r in rows:
                if r["verdict"] != cr.CLEAR:
                    non_clear[r["verdict"]] = non_clear.get(r["verdict"], 0) + 1
            hosts = sorted({h for r in clear_rows for h in r["hosts"]}) or sorted({h for s in creds for h in s["hosts"]})
            accts = list(dict.fromkeys(r["account"] for r in clear_rows if r.get("account")))
            metrics = [f"{len(clear_rows)} in clear"]
            for v, n in sorted(non_clear.items(), key=lambda kv: -kv[1])[:3]:
                metrics.append(f"{n} {v}")
            bullets = []
            if accts:
                bullets.append({"k": f"Accounts ({len(accts)})", "v": _short_list(accts, 4)})
            if hosts:
                bullets.append({"k": f"Hosts ({len(hosts)})", "v": _short_list(hosts, 3)})
            t0, _ = inc._span(creds)
            if t0 is not None:
                bullets.append({"k": "First seen", "v": _fmt_utc_short(t0)})
            return {"headline": f"{len(clear_rows)} clear credential(s) disclosed", "metrics": metrics, "bullets": bullets}

        if label == "Logons" and lg and lg["analysis"]["logons"]:
            an = lg["analysis"]
            tot = an["logons"]
            ok = (an.get("totals") or {}).get("success", 0)
            fail = max(0, tot - ok)
            accts_list = an.get("accounts") or []
            locked_accts = sorted({a["account"] for a in accts_list if a.get("locked")})
            locked_hosts = sorted({(a.get("target_host") or a.get("target") or "") for a in accts_list
                                   if a.get("locked") and (a.get("target_host") or a.get("target"))})
            locked_ev_cnt = sum(int(a.get("locked") or 0) for a in accts_list)
            after_list = lg.get("after") or []
            metrics = [f"{tot:,} total", f"{ok:,} OK", f"{fail:,} failed"]
            if locked_accts:
                metrics.append(f"{len(locked_accts)} locked account" + ("" if len(locked_accts) == 1 else "s"))
            if after_list:
                metrics.append(f"{len(after_list)} logon(s) after failure")
            bullets = []
            if locked_accts:
                lk_detail = _short_list(locked_accts, 3)
                if locked_hosts:
                    lk_detail += f" ({locked_ev_cnt:,} lockout event(s) on {_short_list(locked_hosts, 3)})"
                elif locked_ev_cnt:
                    lk_detail += f" ({locked_ev_cnt:,} lockout event(s))"
                bullets.append({"k": "Locked", "v": lk_detail})
            if after_list:
                a0 = after_list[0]
                more_a = f" (+{len(after_list) - 1} more)" if len(after_list) > 1 else ""
                bullets.append({
                    "k": "Succeeded after failure",
                    "v": f"{a0['account']} on {a0.get('host') or 'unknown'} from {a0.get('src') or '?'} "
                         f"after {a0.get('failed', 0):,} failed ({_fmt_utc_short(a0.get('t'))}){more_a}",
                })
            # Top failing (account @ host) rows with failure codes & auth protocol for fast digging
            from voyager.analyzers.incident import logons as _lg_mod
            failing = sorted((a for a in accts_list if _lg_mod.failed(a) > 0),
                             key=lambda a: (-(1 if a.get("locked") else 0), -_lg_mod.failed(a)))
            if failing:
                top_bits = []
                for a in failing[:3]:
                    h = a.get("target_host") or a.get("target") or "?"
                    codes = _lg_mod._failure_codes(a)
                    code_s = f" [{codes[0][0]}]" if codes else ""
                    top_bits.append(f"{a['account']}@{h}: {_lg_mod.failed(a):,} failed{code_s}")
                if len(failing) > 3:
                    top_bits.append(f"+{len(failing) - 3} more")
                bullets.append({"k": "Top failure targets", "v": "; ".join(top_bits)})
            # Highlight what the compromised / busiest account actually logged into & checked
            profs = account_profiles if account_profiles is not None else _account_profiles(res, model, ed=None)
            focus = next((p for p in profs if p.get("is_compromised") and p.get("total")), None) or (profs[0] if profs else None)
            if focus and focus.get("total"):
                t_bits = [f"{t['label']} ({t['ok']:,} OK" + (f", {t['bad']:,} fail" if t["bad"] else "") + ")"
                          for t in (focus.get("targets") or [])[:3]]
                if len(focus.get("targets") or []) > 3:
                    t_bits.append(f"+{len(focus['targets']) - 3} more")
                acc_parts = []
                if t_bits:
                    acc_parts.append(f"{focus['ok']:,} OK across {len(focus.get('targets') or [])} target(s): " + ", ".join(t_bits))
                src_bits = [f"{s} ({n:,})" for s, n in (focus.get("top_sources") or [])[:2]]
                if src_bits:
                    acc_parts.append("from " + ", ".join(src_bits))
                prog_bits = [p for p, _ in (focus.get("top_programs") or [])[:2]]
                if prog_bits:
                    acc_parts.append("via " + ", ".join(prog_bits))
                hs = focus.get("hourly_summary") or {}
                if hs.get("peak_total") and hs.get("active_hours"):
                    acc_parts.append(f"peak {hs['peak_total']:,}/hr (avg {hs['avg_per_hour']:,}/hr over {hs['active_hours']}h)")
                if acc_parts:
                    bullets.append({"k": f"What {focus['account']} accessed", "v": " · ".join(acc_parts)})
                act_bits = []
                for a in (focus.get("actions") or [])[:4]:
                    lbl_a = a.get("action") or a.get("fam") or a.get("sig") or "event"
                    obj_s = f" [{a['objects'][0]}]" if a.get("objects") else ""
                    act_bits.append(f"{a['source']}: {lbl_a}{obj_s} ({a['count']:,})")
                if not act_bits:
                    for s in (focus.get("activity_sources") or [])[:4]:
                        act_bits.append(f"{s['source']} ({s['events']:,})")
                if act_bits:
                    bullets.append({"k": "Cross-log activity", "v": "; ".join(act_bits)})
            if not bullets:
                bullets.append({"k": "Summary", "v": text[:220] + ("…" if len(text) > 220 else "")})
            return {"headline": f"{tot:,} authentication events ({fail:,} failed)", "metrics": metrics, "bullets": bullets}

        if label == "IDS alerts" and ids:
            sigs = {}
            for x in ids:
                for sig, c in x["sigs"].items():
                    sigs[sig] = sigs.get(sig, 0) + c
            ranked = sorted(sigs.items(), key=lambda kv: -kv[1])
            tot = sum(sigs.values())
            bullets = [{"k": f"{c:,}x", "v": sig} for sig, c in ranked[:4]]
            if len(ranked) > 4:
                bullets.append({"k": "More", "v": f"+{len(ranked) - 4} other signatures"})
            if cmd_ids_links:
                c_bits = [f"{lk['ids_ep']} ↔ {lk['cmd_ep']} ({lk['binary']} via {lk['via']})" for lk in cmd_ids_links[:3]]
                if len(cmd_ids_links) > 3:
                    c_bits.append(f"+{len(cmd_ids_links) - 3} more")
                bullets.append({"k": "Matched process commands", "v": "; ".join(c_bits)})
            return {"headline": f"{tot:,} IDS alert(s) across {len(ranked)} signature(s)",
                    "metrics": [f"{tot:,} alerts", f"{len(ranked)} signatures"], "bullets": bullets}

        return {"headline": "", "metrics": [], "bullets": []}

    out = []
    # 0. Lead Executive Card: Compromise vs. Passive Log Leaks & Blast Radius (Release 18.23)
    if assessment and (assessment.get("summary") or {}).get("has_findings"):
        sm = assessment["summary"]
        n_comp = int(sm.get("compromise_count") or 0)
        n_risk = int(sm.get("at_risk_count") or 0)
        n_leak = int(sm.get("log_leak_count") or 0)
        n_br = len(assessment.get("blast_radius") or [])
        a_sev = "high" if n_comp else ("medium" if n_risk else "info")
        if n_comp:
            a_head = (
                f"{n_comp} likely compromise indicator(s)"
                + (f" · {n_risk} at-risk" if n_risk else "")
                + (f" · {n_leak} passive log leak(s)" if n_leak else "")
            )
        elif n_risk:
            a_head = (
                f"No confirmed compromise · {n_risk} at-risk exposure(s) to verify"
                + (f" · {n_leak} passive log leak(s)" if n_leak else "")
            )
        else:
            a_head = f"No active compromise seen · {n_leak} passive log hygiene leak(s)"
        a_metrics = []
        if n_comp:
            a_metrics.append(f"{n_comp} likely compromise")
        if n_risk:
            a_metrics.append(f"{n_risk} at-risk")
        if n_leak:
            a_metrics.append(f"{n_leak} log hygiene leak(s)")
        if n_br:
            a_metrics.append(f"{n_br} asset(s) in blast radius")
        a_bullets = []
        comp_items = [b for b in (assessment.get("blast_radius") or []) if b.get("tier") == "compromise"]
        risk_items = [b for b in (assessment.get("blast_radius") or []) if b.get("tier") == "at_risk"]
        if comp_items:
            a_bullets.append({
                "k": "Likely compromised",
                "v": _short_list([
                    f"{b['asset']} ({b['kind']}: {b['reasons'][0]})" if b.get("reasons") else b["asset"]
                    for b in comp_items
                ], 3),
            })
        if risk_items:
            a_bullets.append({
                "k": "At risk (verify)",
                "v": _short_list([
                    f"{b['asset']} ({b['reasons'][0]})" if b.get("reasons") else b["asset"]
                    for b in risk_items
                ], 3),
            })
        if n_leak:
            leak_srcs = list(dict.fromkeys(
                s for c in (assessment.get("credentials") or [])
                if c.get("tier") == "log_leak" for s in (c.get("sources") or [])
            ))
            a_bullets.append({
                "k": "Log hygiene only",
                "v": f"{n_leak} secret(s)/token(s) in internal telemetry with no observed abuse"
                     + (f" ({_short_list(leak_srcs, 2)})" if leak_srcs else ""),
            })
        gaps = assessment.get("blind_spots") or []
        if gaps:
            a_bullets.append({"k": "Verification gap", "v": gaps[0]})
        a_eps = list(dict.fromkeys(
            e for b in (assessment.get("blast_radius") or []) for e in (b.get("episodes") or [])
        ))[:8]
        out.append({
            "key": "assessment",
            "label": "Compromise vs. Log Leaks",
            "sev": a_sev,
            "text": a_head,
            "headline": a_head,
            "metrics": a_metrics,
            "bullets": a_bullets,
            "episodes": a_eps,
            "extra_episodes": [],
        })
    for label, text in inc.summary(res, model):
        card = build_card(label, text)
        if card is None:
            continue
        out.append({
            "key": label.lower().replace(" ", "_"),
            "label": label,
            "text": text,
            "headline": card.get("headline") or "",
            "metrics": card.get("metrics") or [],
            "bullets": card.get("bullets") or [],
            "extra_episodes": card.get("extra_episodes") or [],
            "episodes": ep_map.get(label, []),
            "sev": sev_map.get(label, "info"),
        })
    cmd_asmt = ((command_evidence or {}).get("assessment") or {}) if isinstance(command_evidence, dict) else {}
    cmd_hl = cmd_asmt.get("highlights") or []
    if cmd_hl:
        cbc = cmd_asmt.get("counts_by_category") or {}
        n_susp = int(cbc.get("unauthorized_or_suspicious") or 0)
        n_insec = int(cbc.get("insecure_automation") or 0)
        n_malf = int(cbc.get("malfunction") or 0)
        c_sev = "high" if n_susp else ("warn" if (n_insec or n_malf) else "info")
        c_metrics = []
        if n_susp:
            c_metrics.append(f"{n_susp} suspicious/unauthorized")
        if n_insec:
            c_metrics.append(f"{n_insec} insecure automation")
        if n_malf:
            c_metrics.append(f"{n_malf} malfunction")
        if cmd_asmt.get("corroborated_effects"):
            c_metrics.append(f"{int(cmd_asmt['corroborated_effects'])} corroborated effect(s)")
        c_head = " · ".join(c_metrics) if c_metrics else f"{len(cmd_hl)} command assessment highlight(s)"
        c_bullets = [
            {"k": f"{h.get('category_label') or h.get('category')} ({h.get('group_id')})",
             "v": f"risk: {h.get('security_risk')} · malice: {h.get('malicious_likelihood')} · impact: {h.get('observed_impact')} — {h.get('most_plausible')}"}
            for h in cmd_hl[:5]
        ]
        if cmd_asmt.get("parent_unknown_groups"):
            c_bullets.append({
                "k": "Evidence limit",
                "v": f"Parent/descendant process tree unknown for {int(cmd_asmt['parent_unknown_groups'])} group(s) (Stage C).",
            })
        out.append({
            "key": "command_assessment",
            "label": "Command assessment",
            "sev": c_sev,
            "text": c_head,
            "headline": c_head,
            "metrics": c_metrics,
            "bullets": c_bullets,
            "episodes": [],
            "extra_episodes": [],
        })
    return out
