"""The snapshot: one structured view of the analysis for the canvas, the timeline and the report."""
import time

from voyager.analyzers.incident.workspace.accounts import _account_profiles
from voyager.analyzers.incident.workspace.answers import _structured_answers
from voyager.analyzers.incident.workspace.assessment import _AUTH_SRC_HINT, _assess_exposure_and_compromise
from voyager.analyzers.incident.workspace.chains import _compute_compromise_chains
from voyager.analyzers.incident.workspace.commands import _correlate_commands_and_ids
from voyager.analyzers.incident.workspace.episode_view import (
    _all_indicators, _ep_headline, _ep_summary, _structured_actions, _structured_detections, _structured_kinds)
from voyager.analyzers.incident.workspace.event_rows import EventStore
from voyager.analyzers.incident.workspace.interpret import _interpret_event
from voyager.analyzers.incident.workspace.labels import _is_k_placeholder, infer_type, keys_named
from voyager.analyzers.incident.workspace.narrative import what_happened_narrative
from voyager.analyzers.incident.workspace.relations import _build_relations, _sources_graph


VERSION = 2


def episode_key(e):
    """What identifies an episode across analyses (its E number can change when an episode is added before it)."""
    f = e["obj"]["f"]
    return f"{f['rule']}|{e['source']}|{f['t0']}"


def _ent(k, shown):
    return {"typ": k[0], "value": shown}


def snapshot(res, model, title=None, ed=None, log=None, ev_out=None, *, auth_projection=None, command_db=None):
    """The workspace's complete structured data of one analysis (not yet masked; save() masks every string)."""
    from voyager import cred_seeds
    from voyager.analyzers import incident as inc
    from voyager.analyzers.incident import creds as cr, episodes, relevance, story
    ep = inc.episodes_of(res, model)
    group = {id(e): i for i, g in enumerate(ep["groups"]) for e in g}
    out_eps, links, ents = [], [], {}
    cred_seed_vals = [str(v).strip() for v in (model.get("cred_seeds") or ()) if str(v).strip()]
    cred_seed_low = {v.lower(): v for v in cred_seed_vals}
    # detect.py replaces mapped credential seeds in res["keys"] with "password of <user> (K##)" / "password K##"
    # for the standalone report; resolve them back to the real mapped password strings for the Maltego canvas so
    # they render as concrete password entities with hard User <-> Password links instead of K## placeholders.
    label_to_cred = {}
    for v in cred_seed_vals:
        if ed is not None:
            lbl_ed = cred_seeds.label(v, ed).lower()
            if lbl_ed != "a password found in clear":
                label_to_cred[lbl_ed] = v
    for r in model.get("creds") or []:
        rv = str(r.get("value") or "").strip()
        real_v = cred_seed_low.get(rv.lower())
        if not real_v:
            continue
        acc = (r.get("account") or "").strip()
        ref = (r.get("n") or "").strip()
        if acc and ref:
            label_to_cred[f"password of {acc} ({ref})".lower()] = real_v
        if acc:
            label_to_cred[f"password of {acc}".lower()] = real_v
        if ref:
            label_to_cred[f"password {ref}".lower()] = real_v

    keys, seen_keys = [], set()
    for raw_k in (res.get("keys") or model.get("keys") or ()):
        ks = str(raw_k).strip()
        if not ks or ks.lower() == "a password found in clear":
            continue
        real = label_to_cred.get(ks.lower(), ks)
        # Never emit unresolved "password of X (K##)" / "password K##" / "K##" placeholders as graph key entities
        if _is_k_placeholder(real):
            continue
        if real.lower() not in seen_keys:
            seen_keys.add(real.lower())
            keys.append(real)
    for v in cred_seed_vals:
        if v.lower() not in seen_keys:
            seen_keys.add(v.lower())
            keys.append(v)

    for k in keys:
        ents[("key", k.lower())] = {
            "typ": "key", "kind": "cred" if k.lower() in cred_seed_low else infer_type(k), "value": k, "key": True,
            "episodes": [], "drivers": [], "sources": [], "first_t": None, "last_t": None, "sev": "low", "count": 0,
        }
    key_lookup = {k.lower(): k.lower() for k in keys}
    for lbl, real_v in label_to_cred.items():
        if real_v.lower() in key_lookup:
            key_lookup[lbl] = real_v.lower()
    low_keys = set(key_lookup)
    sev_rank = {"high": 0, "medium": 1, "low": 2}

    def touch_ent(x, e, count_add=0):
        if e["n"] not in x["episodes"]:
            x["episodes"].append(e["n"])
        if e["source"] and e["source"] not in x["sources"]:
            x["sources"].append(e["source"])
        if e["t"] is not None:
            x["first_t"] = e["t"] if x["first_t"] is None else min(x["first_t"], e["t"])
        t1 = e["t1"] if e["t1"] is not None else e["t"]
        if t1 is not None:
            x["last_t"] = t1 if x["last_t"] is None else max(x["last_t"], t1)
        if sev_rank.get(e["sev"], 2) < sev_rank.get(x["sev"], 2):
            x["sev"] = e["sev"]
        x["count"] += int(count_add or 0)

    event_store = EventStore()
    for e in ep["all"]:
        f = e["obj"]["f"]
        steps = episodes.steps_of(e)
        hosts = sorted({h for s in steps for h in s["hosts"]})
        mine = []
        c = (res.get("windows") or {}).get(f.get("id")) if e["kind"] == "change" else None
        drv_counts = {(v["typ"], str(v["value"]).lower()): v["inn"] for v in (c or {}).get("values") or []}
        for k, shown in sorted(e["ents"].items()):
            linkable, driver = k in e["linkable"], k in e["drivers"]
            mine.append(dict(_ent(k, shown), note=e["notes"].get(k, ""), driver=driver, linkable=linkable))
            if (linkable or driver) and not _is_k_placeholder(shown):  # the signal: what links or drives, never a K## placeholder
                x = ents.setdefault(k, {
                    "typ": k[0], "kind": k[0], "value": shown, "key": False,
                    "episodes": [], "drivers": [], "sources": [], "first_t": None, "last_t": None,
                    "sev": "low", "count": 0,
                })
                touch_ent(x, e, drv_counts.get(k, f.get("count", 1)))
                if driver and e["n"] not in x["drivers"]:
                    x["drivers"].append(e["n"])
        ep_keys = []
        for s in steps:                         # the key entities' episodes: the value its detections are on
            sf = s["f"]
            for v in [sf.get("value"), *(sf.get("accounts") or ())]:
                for k in keys_named(v, low_keys):
                    x = ents[("key", key_lookup[k])]
                    touch_ent(x, e, sf.get("count", 1))
                    if x["value"] not in ep_keys:
                        ep_keys.append(x["value"])
        if e["kind"] == "change":
            fval_low = str(f.get("value") or "").lower()
            for match_k, target_low in key_lookup.items():
                if match_k and match_k in fval_low:
                    x = ents[("key", target_low)]
                    touch_ent(x, e, f.get("count", 1))
                    if x["value"] not in ep_keys:
                        ep_keys.append(x["value"])
        lk = e["link"]
        amount = inc._ep_amount(e)
        why = (f"{e['what']}; {inc._context_detail(f)}" if e["kind"] == "change" else str(f.get("criterion") or "")).rstrip("; ")
        # raw + interpreted events behind this episode's detections
        headline = _ep_headline(e, res)
        raw_events = event_store.add([t, h or "", raw, *_interpret_event(raw, h or "", headline)]
                                     for s in steps for t, h, raw in s["events"])
        out_eps.append({
            "id": e["n"], "key": episode_key(e), "t": e["t"], "t1": e["t1"], "source": e["source"],
            "kind": e["kind"], "what": e["what"], "headline": headline,
            "summary": _ep_summary(e, res, amount), "amount": amount, "count": int(f.get("count") or 0),
            "sev": e["sev"], "state": e["state"], "cats": e["cats"], "group": group.get(id(e)),
            "keyed": bool(e.get("keyed")),
            "hosts": hosts, "why": why, "roles": story.roles_text(e),
            "creds": [r["n"] for r in e["creds"]],
            "detections": relevance.titles(steps),
            "det_items": _structured_detections(e),
            "drivers": [
                {"typ": v["typ"], "value": v["value"], "inn": int(v["inn"]), "out": int(v["out"]),
                 "out_hours": int(v["out_hours"]), "new": bool(v["new"])}
                for v in ((c or {}).get("drivers") or [])
            ],
            "others_text": inc.others_text(c) if e["kind"] == "change" else "",
            "logons_in": inc._logons_in(res, f) if e["kind"] == "change" else "",
            "kinds": _structured_kinds(e),
            "events": raw_events,
            "ents": mine,
            "key_entities": ep_keys,
            "link": {"to": lk["to"]["n"], "via": _ent(lk["via"][0], lk["to"]["ents"][lk["via"][0]])} if lk else None,
            "also": [{"to": a["to"]["n"], "via": _ent(a["via"][0], a["to"]["ents"][a["via"][0]])} for a in e["also"]],
            "confirms": [{"to": o["n"], "source": o["source"], "via": _ent(k, o["ents"][k])}
                         for o, k in inc._confirms(e)],
        })
        if lk:
            links.append({"from": lk["to"]["n"], "to": e["n"], "kind": "link",
                          "via": _ent(lk["via"][0], lk["to"]["ents"][lk["via"][0]])})
        for a in e["also"]:
            links.append({"from": a["to"]["n"], "to": e["n"], "kind": "also",
                          "via": _ent(a["via"][0], a["to"]["ents"][a["via"][0]])})
    order = {e["n"]: i for i, e in enumerate(ep["all"])}
    for e in ep["all"]:
        for o, k in e["corr"]:                  # each pair once, the earlier first
            if order[o["n"]] > order[e["n"]]:
                links.append({"from": e["n"], "to": o["n"], "kind": "corr", "via": _ent(k, e["ents"][k])})

    # Masked credential nodes for Maltego canvas & episode chips (NO clear-text values!)
    cred_nodes = []
    for r in model.get("creds") or []:
        acc = (r.get("account") or "").strip()
        label = f"{r['n']} · {acc}" if acc else f"{r['n']} · {r['verdict']}"
        cred_nodes.append({
            "ref": r["n"],
            "label": label,
            "verdict": r["verdict"],
            "why": r["why"],
            "shape": r["shape"],
            "account": acc or "not named",
            "channels": [inc._DISCLOSED_CELL[ch] for ch in r["channels"]],
            "sources": list(r["sources"]),
            "hosts": sorted(r["hosts"]),
            "t0": r["t0"],
            "t1": r["t1"],
            "events": int(r["events"]),
            "episodes": list(dict.fromkeys(str(s["n"]) for s in r["steps"] if "n" in s)),
        })

    # Structured logons
    lg = res.get("logons") or {}
    an = lg.get("analysis") or {}
    ok_logons = int((an.get("totals") or {}).get("success", 0))
    total_logons = int(an.get("logons") or 0)
    locked_accounts = sorted({a["account"] for a in (an.get("accounts") or []) if a.get("locked")})
    logon_rows = [
        {
            "account": a, "host": h, "ok": int(ok), "bad": int(bad), "locked": int(lk),
            "via": via, "os_users": osu, "codes": codes, "after_lock": lock,
            "sources": src, "t0": t0, "t1": t1,
        }
        for a, h, ok, bad, lk, via, osu, codes, lock, src, t0, t1 in (lg.get("rows") or [])
    ]

    read_sources = sorted(inc._sources_read(res, model))
    unpulled = sorted(inc._unpulled(res, model))
    clear_creds_count = sum(1 for r in model.get("creds") or [] if r["verdict"] == cr.CLEAR)

    from voyager.analyzers.incident import _make_plog, coverage
    plog = _make_plog(log)
    http_analysis = {"stats": {"total_http_events": 0, "matched_payloads": 0, "from_http_logs": 0,
                               "from_network_runs": 0, "stages": {"exploitation": 0, "extraction": 0,
                               "enumeration": 0, "probing": 0}, "categories": {}, "sites": [], "source_ips": []},
                     "coverage": coverage.make("http", status="skipped" if ed is None else "unobserved",
                                               reason="No investigation directory" if ed is None else ""),
                     "items": []}
    if ed is not None:
        t_sub = time.perf_counter()
        plog.emit("Workspace: matching HTTP & network payloads...", stage="Incident report: HTTP payloads")
        from voyager.analyzers.incident import http_match
        try:
            http_analysis = http_match.match_http_logs(ed, out_eps, own=model.get("selected"))
        except Exception as exc:                         # noqa: BLE001 - record explicit failure
            http_analysis["coverage"] = coverage.make(
                "http", failed=1, status="failed", reason=f"HTTP analysis failed ({type(exc).__name__})",
            )
        hs = http_analysis.get("stats") or {}
        plog.emit(f"Workspace: HTTP payload match done in {plog.elapsed(t_sub)} "
                  f"({hs.get('total_http_events', 0):,} events, {hs.get('matched_payloads', 0):,} matched)")
    t_sub = time.perf_counter()
    plog.emit("Workspace: analyzing PowerShell & Windows execution logs...", stage="Incident report: PowerShell & Win")
    from voyager.analyzers.incident import win_match
    try:
        windows_analysis = win_match.match_windows_logs(ed, out_eps, own=model.get("selected"))
    except Exception as exc:                             # noqa: BLE001 - record explicit failure
        windows_analysis = {
            "stats": {"total_windows_events": 0, "process_events": 0, "ps_events": 0, "ps_groups": 0,
                      "ps_high": 0, "ps_medium": 0, "decoded_payloads": 0, "applocker_events": 0,
                      "applocker_blocked": 0, "logon_sessions_joined": 0, "remote_ps_sessions": 0,
                      "categories": {}, "t0": None, "t1": None},
            "coverage": coverage.make(
                "windows", failed=1, status="failed", reason=f"Windows analysis failed ({type(exc).__name__})",
            ),
            "powershell_groups": [], "logon_chains": [], "applocker": [],
        }
    ws_st = windows_analysis.get("stats") or {}
    plog.emit(f"Workspace: PowerShell & Win done in {plog.elapsed(t_sub)} "
              f"({ws_st.get('total_windows_events', 0):,} Win events, {ws_st.get('ps_groups', 0):,} PS templates, "
              f"{ws_st.get('decoded_payloads', 0):,} decoded)")
    kerberos_analysis = {"stats": {"total_auth_events": 0, "kerberos_ticket_events": 0, "tgt_requests": 0,
                                   "tgs_requests": 0, "ticket_renewals": 0, "preauth_failures": 0,
                                   "rc4_tickets": 0, "aes_tickets": 0, "des_tickets": 0,
                                   "kerb_logons": 0, "ntlm_logons": 0, "negotiate_logons": 0,
                                   "elevated_logons": 0, "distinct_spns": 0, "distinct_explicit_targets": 0,
                                   "findings_high": 0, "findings_medium": 0, "has_ticket_telemetry": False},
                         "coverage": coverage.make("kerberos", status="unobserved"),
                         "blind_spots": [], "findings": [], "encryption_breakdown": [], "spn_targets": [],
                         "explicit_targets": [], "kerb_failures": [], "auth_packages": [], "logon_types": [],
                         "account_summary": []}
    try:
        t_sub = time.perf_counter()
        plog.emit("Workspace: analyzing Kerberos & Windows authentication...", stage="Incident report: Kerberos & Auth")
        from voyager.analyzers.incident import kerberos as _kerb
        cached_ka = res.get("kerberos_analysis") if isinstance(res, dict) else None
        if isinstance(cached_ka, dict) and (cached_ka.get("stats") is not None or cached_ka.get("coverage")):
            kerberos_analysis = cached_ka
        else:
            try:
                kerberos_analysis = _kerb.analyze_kerberos(ed, out_eps, own=model.get("selected"))
                kerberos_analysis.pop("other_findings", None)
            except Exception as exc:                     # noqa: BLE001 - record explicit failure
                kerberos_analysis = _kerb.failed_result(exc)
        ks = kerberos_analysis.get("stats") or {}
        plog.emit(f"Workspace: Kerberos & Auth done in {plog.elapsed(t_sub)} "
                  f"({ks.get('total_auth_events', 0):,} auth events, {ks.get('kerberos_ticket_events', 0):,} tickets, "
                  f"{len(kerberos_analysis.get('findings') or []):,} findings)")
    except ImportError as exc:
        kerberos_analysis["coverage"] = coverage.make(
            "kerberos", status="skipped", reason=f"Kerberos module unavailable ({type(exc).__name__})",
        )

    cov_map = dict(res.get("coverage") or {}) if isinstance(res, dict) else {}
    if "splunk_export" not in cov_map:
        cov_map["splunk_export"] = coverage.splunk_export_coverage(ed)
    if "logons" not in cov_map:
        cov_map["logons"] = coverage.make(
            "logons", eligible=total_logons, scanned=total_logons, found=len(logon_rows),
        )
    cov_map["kerberos"] = kerberos_analysis.get("coverage") or cov_map.get("kerberos") or coverage.make("kerberos", status="unobserved")
    cov_map["http"] = http_analysis.get("coverage") or coverage.make("http", status="unobserved")
    cov_map["windows"] = windows_analysis.get("coverage") or coverage.make("windows", status="unobserved")
    if isinstance(res, dict):
        res["coverage"] = cov_map
    t_sub = time.perf_counter()
    plog.emit("Workspace: building account profiles, exposure assessment & compromise chains...",
              stage="Incident report: accounts & graph")
    from voyager import cred_seeds as _cs, memguard as _mg
    from voyager.analyzers.incident import _hider, command_evidence as _cmd_ev
    _cmask = _cs.masker(model.get("cred_seeds"), ed)
    _hide = _hider(model.get("steps") or [])
    from contextlib import nullcontext
    from voyager.analyzers.incident.command_spool import compact, proofs
    with (proofs() if command_db is None else nullcontext(command_db)) as proof_db:
        with _mg.scope("snapshot", "command_evidence"):
            command_evidence = _cmd_ev.build_command_evidence(
                ed, kerberos_analysis, out_eps, scrubber=lambda s: _hide(_cmask(s)), proof_db=proof_db,
                own=model.get("selected"),
            )
        if isinstance(res, dict):
            res["command_evidence"] = command_evidence
        cmd_ids_links = _correlate_commands_and_ids(out_eps)
        sources_graph = _sources_graph(res, out_eps, ents, http_analysis)
        with _mg.scope("snapshot", "account_profiles"):
            account_profiles = _account_profiles(res, model, ed=ed)
        with _mg.scope("snapshot", "assessment"):
            assessment = _assess_exposure_and_compromise(
                res, model, out_eps, account_profiles, http_analysis, cmd_ids_links, unpulled,
            )
        cred_key_map = {k.lower(): k for k in keys if k.lower() in cred_seed_low}
        with _mg.scope("snapshot", "relations"):
            init_rels = _build_relations(out_eps, model.get("creds") or [], cred_key_map, logon_rows, http_analysis, keys,
                                         label_to_cred=label_to_cred, cmd_ids_links=cmd_ids_links, assessment=assessment,
                                         windows_analysis=windows_analysis)
        ev_holder_snap = ev_out if isinstance(ev_out, dict) else {}
        plog.emit("Workspace: following what leads to what...", stage="Incident report: evidence chains")
        with _mg.scope("snapshot", "chains"):
            assessment["chains"] = _compute_compromise_chains(
                res, model, init_rels, account_profiles, assessment, keys, cred_key_map=cred_key_map,
                ed=ed, http_analysis=http_analysis, windows_analysis=windows_analysis,
                kerberos_analysis=kerberos_analysis, ev_out=ev_holder_snap, auth_projection=auth_projection,
            )
        del init_rels                                # built again once the tiers are final
        ev_cov = ev_holder_snap.get("coverage")
        if isinstance(ev_cov, dict):
            cov_map["temporal_evidence"] = ev_cov
            if isinstance(res, dict):
                res.setdefault("coverage", {})["temporal_evidence"] = ev_cov
        # Stage B1 correlation (once, feeds C1 sampling) -> Stage C1 lineage -> attach context -> Stage B2 assessment
        from voyager.analyzers.incident import (
            command_assessment as _cmd_as,
            command_correlation as _cmd_corr,
            process_lineage as _proc_lin,
        )
        plog.emit("Workspace: matching commands with their processes...", stage="Incident report: command links")
        with _mg.scope("snapshot", "cmd_correlation"):
            _cmd_corrs = _cmd_corr.correlate_command_evidence(
                command_evidence, proof_db=proof_db,
                out_eps=out_eps,
                ev_model=ev_holder_snap.get("ev_model"),
                kerberos_analysis=kerberos_analysis,
                http_analysis=http_analysis,
                windows_analysis=windows_analysis,
                assessment=assessment,
                model=model,
                logon_rows=logon_rows,
            )
        with _mg.scope("snapshot", "process_lineage"):
            _c1_lineage = _proc_lin.reconstruct_process_lineage(
                ed, command_evidence, coverage=cov_map, correlations=_cmd_corrs,
            )
            _proc_ctx = _c1_lineage.get("process_context") or {}
            _cmd_corr.attach_process_context(command_evidence, _cmd_corrs, _proc_ctx)
            _cmd_as.assess_command_evidence(command_evidence, _cmd_corrs, coverage=cov_map)
        compact(command_evidence)
    # Stage D: causal behavioural profiling, independent origins, and explainable competing hypotheses
    from voyager.analyzers.incident import behaviour as _beh
    plog.emit("Workspace: comparing with earlier behaviour...", stage="Incident report: behaviour")
    with _mg.scope("snapshot", "behaviour"):
        beh_res = _beh.build_behaviour_and_hypotheses(
            ed, res, model, ev_holder_snap.get("ev_model"),
            {
                "episodes": out_eps,
                "compromised_hosts": ev_holder_snap.get("compromised_hosts") or {},
                "obs_entity_meta": ev_holder_snap.get("obs_entity_meta") or {},
            },
        )
    refused = (res.get("logons") or {}).get("refused") if isinstance(res, dict) else None
    from voyager.analyzers.incident import lockout
    if lockout.leads(refused or (), res.get("findings") if isinstance(res, dict) else ()) and (
            beh_res["verdict"] != "lead" or (beh_res["lead"] or {}).get("kind") != "compromise"):
        beh_res = {**beh_res, **lockout.lead(refused, cov_map.get("logons"))}
    beh_summary = {
        "verdict": beh_res["verdict"],
        "lead": beh_res["lead"],
        "lead_line": beh_res["lead_line"],
        "status_line": beh_res["status_line"],
        "contradictions": beh_res["contradictions"],
        "missing_prereqs": beh_res["missing_prereqs"],
        "alternatives": beh_res["alternatives"],
        "unrelated": beh_res.get("unrelated") or [],
        "coverage_notes": beh_res.get("coverage_notes") or [],
        "episode_context": beh_res["episode_context"],
        "unlocked_post_lockout": beh_res["unlocked_post_lockout"],
        "origins_count": len(beh_res["origins"]),
        "behaviour_count": len(beh_res["behaviour"]),
    }
    ev_holder_snap["behaviour"] = beh_res
    if isinstance(res, dict):
        res["behaviour"] = beh_summary
    # Rebuild relations with final reconciled assessment tiers so graph link colors match Credentials/Blast-Radius 100%
    relations = _build_relations(out_eps, model.get("creds") or [], cred_key_map, logon_rows, http_analysis, keys,
                                 label_to_cred=label_to_cred, cmd_ids_links=cmd_ids_links, assessment=assessment,
                                 windows_analysis=windows_analysis)
    plog.emit(f"Workspace: graph & profiles done in {plog.elapsed(t_sub)} "
              f"({len(account_profiles):,} accounts, {len(relations):,} relations)")

    kpis = {
        "keys": keys,
        "period": list((res.get("period") or [None, None])[:2]),
        "sources_read": len(read_sources),
        "sources_unpulled": len(unpulled),
        "unpulled": unpulled,
        "episodes_total": len(ep["all"]),
        "episodes_signal": sum(1 for e in ep["all"] if e["state"] != "base"),
        "episodes_baseline": len(ep["baseline"]),
        "scenario_count": len(ep["groups"][0]) if ep["groups"] else 0,
        "other_groups_count": max(0, len(ep["groups"]) - 1),
        "unlinked_count": len(ep["unlinked"]),
        "high_sev_count": sum(1 for e in ep["all"] if e["sev"] == "high" and e["state"] != "base"),
        "clear_creds_count": clear_creds_count,
        "creds_total": len(model.get("creds") or []),
        "compromise_count": assessment["summary"]["compromise_count"],
        "at_risk_count": assessment["summary"]["at_risk_count"],
        "log_leak_count": assessment["summary"]["log_leak_count"],
        "http_matches_count": http_analysis["stats"]["matched_payloads"],
        "ps_groups_count": windows_analysis["stats"]["ps_groups"],
        "ps_high_count": windows_analysis["stats"]["ps_high"],
        "ps_decoded_count": windows_analysis["stats"]["decoded_payloads"],
        "logon_ps_chains_count": windows_analysis["stats"]["logon_sessions_joined"],
        "applocker_blocked_count": windows_analysis["stats"]["applocker_blocked"],
        "kerb_auth_events": (kerberos_analysis.get("stats") or {}).get("total_auth_events", 0),
        "kerb_ticket_events": (kerberos_analysis.get("stats") or {}).get("kerberos_ticket_events", 0),
        "kerb_rc4_tickets": (kerberos_analysis.get("stats") or {}).get("rc4_tickets", 0),
        "kerb_findings_high": (kerberos_analysis.get("stats") or {}).get("findings_high", 0),
        "kerb_findings_medium": (kerberos_analysis.get("stats") or {}).get("findings_medium", 0),
        "logons_total": total_logons,
        "logons_ok": ok_logons,
        "logons_fail": max(0, total_logons - ok_logons),
        "logons_locked": locked_accounts,
    }

    # E(f): each material claim with the exact witnesses for and against it, from the decisions that made it
    from voyager.analyzers.incident import claims as _claims
    by_ref = assessment.get("by_ref") or {}
    cl = _claims.build(ev_holder_snap.get("ev_model"), beh_res, ev_holder_snap.get("obs_entity_meta"), [
        {"ref": r.get("n"), "account": "" if str(r.get("account") or "").lower() == "not named" else r.get("account"),
         "t0": r.get("t0"), "source": next(iter(r.get("sources") or ()), ""),
         "token": str(r.get("verdict") or "").lower() == "token",
         "eps": [e["id"] for e in out_eps if r.get("n") in (e.get("creds") or ())]}
        for r in model.get("creds") or () if (by_ref.get(r.get("n")) or {}).get("tier") != "non_secret"])
    # E(g): what would decide each open claim, where it is missing and why (no pull is started from here)
    from voyager.analyzers.incident import gaps as _gaps, temporal
    ev_obs = {str(o.get("obs_id")): o for o in ((ev_holder_snap.get("ev_model") or {}).get("observations") or ())
              if o.get("obs_id")}
    logon_srcs = {str(o.get("source") or "") for o in ev_obs.values()
                  if str(o.get("kind") or "") in temporal._LOGON_KINDS}
    # a logon's source may be named by its sourcetype alone: it is the read source of that sourcetype
    read_srcs = inc._sources_read(res, model) | set(res.get("pulled") or ())
    logon_srcs = {m for s in logon_srcs if s
                  for m in ([s] if s in read_srcs else [r for r in read_srcs if r.split(" · ", 1)[-1] == s] or [s])}
    gap_sources = {s_name: {"auth": s_name in logon_srcs or bool(_AUTH_SRC_HINT.search(s_name))}
                   for s_name in sorted(read_srcs | logon_srcs)}
    gap_list = _gaps.build(cl["claims"], cl["witnesses"], ev_obs, sources=gap_sources,
                           searched=res.get("searched") or (),
                           export_status=str((cov_map.get("splunk_export") or {}).get("status") or ""),
                           period=tuple((res.get("period") or [None, None])[:2]))
    out_snap = {
        "version": VERSION,
        "title": str(title or "Incident report"),
        "keys": keys,
        "period": list((res.get("period") or [None, None])[:2]),
        "series": {s: [[int(t), int(n)] for t, n in v] for s, v in (res.get("series") or {}).items()},
        "sources_graph": sources_graph,
        "relations": relations,
        "http_analysis": http_analysis,
        "windows_analysis": windows_analysis,
        "kerberos_analysis": kerberos_analysis,
        "command_evidence": command_evidence,
        "explicit_accounts": model.get("explicit_accounts", []),
        "coverage": cov_map,
        "behaviour": beh_summary,
        "claims": cl["claims"],
        "witnesses": cl["witnesses"],
        "contradictions": cl.get("contradictions") or [],
        "gaps": gap_list,
        "assessment": {k: v for k, v in assessment.items() if k != "by_ref"},
        "kpis": kpis,
        "how_it_started": inc.how_it_started(ep),
        "answers": _structured_answers(res, model, ep, account_profiles=account_profiles,
                                       cmd_ids_links=cmd_ids_links, assessment=assessment,
                                       command_evidence=command_evidence),
        "episodes": out_eps,
        "links": links,
        "entities": sorted(ents.values(), key=lambda x: (not x["key"], x["typ"], str(x["value"]).lower())),
        "cred_nodes": cred_nodes,
        "logons": {
            "summary": inc.logon_line(lg, model["steps"]) if (lg and total_logons) else "",
            "rows": logon_rows,
            "accounts": account_profiles,
        },
        "indicators": _all_indicators(res, model, ep),
        "actions": _structured_actions(model),
        "scope": [{"label": k, "text": v} for k, v in inc.scope(res, model)],
    }
    # the report's opening story, from the same facts as the snapshot: the report and its digest tell one story
    if isinstance(res, dict):
        try:
            res["what_happened"] = what_happened_narrative(res, model, out_snap, ep)
        except Exception as exc:                         # noqa: BLE001 - the report goes on without its paragraph
            res["what_happened"] = f"(summary paragraph unavailable: {type(exc).__name__} in what_happened_narrative)"
    return out_snap
