"""Compromise chains from the temporal evidence model, with their status in plain words."""
from voyager.analyzers.incident.workspace.accounts import _bare_acct
from voyager.analyzers.incident.workspace.assessment import _TIER_LABELS


def _chain_status_label(status, blocked=""):
    """Plain-words analyst status label (no percentages, probabilities, or numeric scores)."""
    from voyager.analyzers.incident import temporal
    st = str(status or "unlinked").strip().lower()
    if st == "anchor":
        return "anchor", temporal.STATUS_TEXT["anchor"]
    if st == "confirmed":
        return "high", temporal.STATUS_TEXT["confirmed"]
    if st == "plausible":
        return "possible", temporal.STATUS_TEXT["plausible"]
    if st == "used_after_reset":
        return "used_after_reset", temporal.STATUS_TEXT["used_after_reset"]
    if st == "ambiguous":
        return "ambiguous", temporal.STATUS_TEXT["ambiguous"]
    if st == "impossible_revoked":
        return "unlinked", temporal.STATUS_TEXT["impossible_revoked"]
    if st == "impossible_before":
        return "unlinked", temporal.STATUS_TEXT["impossible_before"]
    if st == "independent":
        return "independent", temporal.STATUS_TEXT["independent"]
    if st == "search_incomplete":
        return "search_incomplete", temporal.STATUS_TEXT["search_incomplete"]
    if blocked:
        low = str(blocked).lower()
        if "happened before" in low or low.startswith("out of time order"):
            return "unlinked", temporal.STATUS_TEXT["impossible_before"]
        if "reset" in low or "expired" in low:
            return "unlinked", temporal.STATUS_TEXT["impossible_revoked"]
    return "unlinked", temporal.STATUS_TEXT["unlinked"]


def _compute_compromise_chains(
    res, model, relations, account_profiles, assessment, keys,
    cred_key_map=None, anchor_override=None, *,
    ed=None, http_analysis=None, windows_analysis=None, kerberos_analysis=None, ev_out=None, auth_projection=None,
):
    """Stage C (ONE engine): Delegates directly to `temporal.extract_production_evidence` +
    `temporal.build_temporal_model` so report chains, canvas projection, and persisted `ev_*`
    tables ALL come from one unified temporal evidence evaluation (zero duplicate search).

    Security invariant (Y2/L2): clear password / cred_key strings NEVER appear in chain nodes or labels."""
    from voyager.analyzers.incident import temporal

    ev_in = temporal.extract_production_evidence(
        ed, res, model, relations, account_profiles, assessment, keys,
        cred_key_map=cred_key_map, anchor_override=anchor_override,
        http_analysis=http_analysis, windows_analysis=windows_analysis,
        kerberos_analysis=kerberos_analysis, auth_projection=auth_projection,
    )
    anchor_node = ev_in["anchor_node"]
    nodes = ev_in["nodes"]
    candidates = ev_in["candidates"]
    nid_by_low = ev_in["nid_by_low"]
    nid_by_bare_acct = ev_in["nid_by_bare_acct"]
    nids_by_principal = ev_in.get("nids_by_principal") or {}
    ev_cov = ev_in.get("coverage")

    ev_model = temporal.build_temporal_model(
        ev_in["anchor_obs_id"],
        ev_in["observations"],
        links=ev_in["links"],
        aliases=ev_in["aliases"],
        compromised_hosts=ev_in["compromised_hosts"],
        witness_resolver=ev_in.get("witness_resolver"),
        unlocked_post_lockout=ev_in.get("unlocked_post_lockout"),
    )
    w_errs = list(((ev_model.get("inference") or {}).get("witness_errors") or ()))
    if w_errs:
        from voyager.analyzers.incident import coverage as _cov
        ev_cov = _cov.make(
            "temporal_evidence",
            eligible=max(1, int((ev_cov or {}).get("eligible") or 1)),
            scanned=int((ev_cov or {}).get("scanned") or 0),
            failed=max(1, int((ev_cov or {}).get("failed") or 0) + len(w_errs)),
            status="failed",
            reason="stored evidence could not be fully read",
        )
        if isinstance(res, dict):
            res.setdefault("coverage", {})["temporal_evidence"] = ev_cov
    if ev_cov is not None:
        ev_model["coverage"] = ev_cov
    if isinstance(ev_out, dict):
        ev_out["ev_model"] = ev_model
        ev_out["compromised_hosts"] = dict(ev_in.get("compromised_hosts") or {})
        ev_out["obs_entity_meta"] = dict(ev_in.get("obs_entity_meta") or {})
        if ev_cov is not None:
            ev_out["coverage"] = ev_cov

    if anchor_node is None:
        return {"anchor": None, "candidates": [], "candidates_omitted": 0, "candidates_more_label": "", "paths": [], "post_reset_alerts": []}

    anchor_id = anchor_node["id"]
    anchor_t0 = anchor_node.get("t0")
    hyps = (ev_model.get("inference") or {}).get("hypotheses") or {}
    obs_by_id = {o["obs_id"]: o for o in (ev_model.get("observations") or ())}
    obs_by_entity = ev_in["obs_by_entity"]
    obs_entity_meta = ev_in["obs_entity_meta"]

    _hyp_prio = {
        "confirmed": 0, "plausible": 1, "used_after_reset": 2, "ambiguous": 3, "impossible_revoked": 4,
        "impossible_before": 5, "search_incomplete": 6, "unlinked": 7,
    }

    def _obs_path_to_entity_hops(win_oid: str, hyp: dict) -> list[dict]:
        """Convert winning observation-level causal path into entity-level hops for UI/PDF display."""
        obs_chain_ids = []
        for h in (hyp.get("hops") or ()):
            f_oid = h.get("from_obs")
            t_oid = h.get("to_obs")
            if f_oid and f_oid != ev_in["anchor_obs_id"] and (not obs_chain_ids or obs_chain_ids[-1] != f_oid):
                obs_chain_ids.append(f_oid)
            if t_oid and t_oid != ev_in["anchor_obs_id"] and (not obs_chain_ids or obs_chain_ids[-1] != t_oid):
                obs_chain_ids.append(t_oid)
        if not obs_chain_ids and win_oid != ev_in["anchor_obs_id"]:
            obs_chain_ids = [win_oid]
        # Map each observation in the chain to its entity hop (from_nid -> to_nid)
        edge_by_to = {h.get("to_obs"): h.get("edge_kind") or "enables" for h in (hyp.get("hops") or ())}
        ent_hops = []
        for oid in obs_chain_ids:
            o = obs_by_id.get(oid)
            m = obs_entity_meta.get(oid) or {}
            fn, tn = m.get("from_nid"), m.get("to_nid")
            if not fn or not tn or fn == tn or fn not in nodes or tn not in nodes:
                continue
            ot0 = o.get("t0") if o else None
            ot1 = o.get("t1") if o else ot0
            ent_hops.append({
                "from_id": fn, "from": nodes[fn]["label"], "from_typ": nodes[fn]["typ"],
                "to_id": tn, "to": nodes[tn]["label"], "to_typ": nodes[tn]["typ"],
                "label": m.get("label") or (o.get("summary") if o else "linked"),
                "edge_kind": edge_by_to.get(oid, "enables"),
                "t0": int(ot0) if ot0 is not None else None,
                "t1": int(ot1) if ot1 is not None else None,
                "episodes": list(m.get("episodes") or ()),
            })
        return ent_hops

    def resolve_nid(asset_name, kind=""):
        low = str(asset_name or "").strip().lower()
        if not low:
            return None
        if low in nid_by_low:
            return nid_by_low[low]
        if kind.lower() == "account" and _bare_acct(low) in nid_by_bare_acct:
            return nid_by_bare_acct[_bare_acct(low)]
        return None

    # Finding 4 (18.87): Scope post-reset alerts strictly to canonical account principals (NEVER by host!),
    # and always name the affected account explicitly in every badge/alert so one account's post-reset use
    # on a shared host can NEVER bleed onto another account's chain or credential row.
    post_reset_by_principal = {}    # canonical_principal_low -> display account label
    post_reset_by_label = {}        # raw_account_low -> display account label
    post_reset_alerts = []

    def _reg_post_reset(prin_val: str, disp_val: str):
        pl = str(prin_val or "").strip().lower()
        dl = str(disp_val or prin_val or "").strip()
        if pl and pl not in post_reset_by_principal:
            post_reset_by_principal[pl] = dl or pl
        if dl:
            post_reset_by_label.setdefault(dl.lower(), dl)
            if dl not in post_reset_alerts:
                post_reset_alerts.append(dl)

    for pru in ((ev_model.get("inference") or {}).get("post_reset_uses") or ()):
        _reg_post_reset(pru.get("principal") or "", pru.get("account") or pru.get("principal") or "")
    for oid_h, h_val in hyps.items():
        if h_val.get("status") == "used_after_reset":
            o_h = obs_by_id.get(oid_h) or {}
            m_h = obs_entity_meta.get(oid_h) or {}
            for k_nid in (m_h.get("from_nid"), m_h.get("to_nid")):
                nd_k = nodes.get(k_nid) or {}
                if nd_k.get("typ") == "account":
                    _reg_post_reset(nd_k.get("principal") or nd_k.get("label") or "", nd_k.get("label") or "")
            if str(o_h.get("subject_typ") or "").lower() in ("account", "user") and o_h.get("subject_val"):
                _reg_post_reset(str(o_h["subject_val"]), str(o_h["subject_val"]))
            if str(o_h.get("target_typ") or "").lower() in ("account", "user") and o_h.get("target_val"):
                _reg_post_reset(str(o_h["target_val"]), str(o_h["target_val"]))
    if post_reset_alerts and isinstance(res, dict):
        res["post_reset_alerts"] = list(post_reset_alerts)

    def _post_reset_label_for_node(nid: str | None) -> str:
        if not nid or not post_reset_alerts:
            return ""
        nd = nodes.get(nid) or {}
        if nd.get("typ") != "account":
            return ""
        prin_l = str(nd.get("principal") or "").strip().lower()
        if prin_l and prin_l in post_reset_by_principal:
            return post_reset_by_principal[prin_l]
        lbl_l = str(nd.get("label") or "").strip().lower()
        if lbl_l and lbl_l in post_reset_by_label:
            return post_reset_by_label[lbl_l]
        return ""

    def _chain_post_reset_accounts(target_nid: str, hops_list: list[dict], win_oid: str) -> list[str]:
        """Return ONLY the post-reset account(s) that ARE the target principal or are actually traversed
        by this winning chain (`hops_list` / `win_oid`). Never matches unrelated accounts on a shared host."""
        if not post_reset_alerts:
            return []
        found: list[str] = []

        def _add_nid(nid: str | None):
            lbl = _post_reset_label_for_node(nid)
            if lbl and lbl not in found:
                found.append(lbl)

        _add_nid(target_nid)
        for hp in (hops_list or ()):
            _add_nid(hp.get("from_id"))
            _add_nid(hp.get("to_id"))
        if win_oid:
            m_w = obs_entity_meta.get(win_oid) or {}
            _add_nid(m_w.get("from_nid"))
            _add_nid(m_w.get("to_nid"))
        return found

    def _format_post_reset_badge(accts: list[str]) -> str:
        uar_txt = temporal.STATUS_TEXT["used_after_reset"]
        clean = [a for a in (accts or ()) if a]
        if clean:
            return f"{', '.join(clean)}: {uar_txt}"
        return uar_txt

    # Project `ev_model["inference"]["hypotheses"]` directly to each evaluated target entity
    paths_by_target = {}

    def eval_target(target_nid, target_label, target_kind, cred_ref=None):
        if not target_nid:
            return None
        if target_nid == anchor_id:
            return {
                "target_id": target_nid, "target": nodes[target_nid]["label"], "target_kind": target_kind,
                "cred_refs": [cred_ref] if cred_ref else [],
                "status": "anchor", "status_text": temporal.STATUS_TEXT["anchor"],
                "likelihood": "anchor", "likelihood_label": "Main Anchor",
                "hop_count": 0, "t_start": anchor_t0, "t_end": anchor_t0, "time_span_s": 0,
                "hops": [], "blocked_reason": "",
            }
        rec = paths_by_target.get(target_nid)
        if rec is None:
            cand_nids = [target_nid]
            t_node = nodes.get(target_nid) or {}
            if t_node.get("typ") == "account" and t_node.get("principal"):
                for alt_nid in nids_by_principal.get(t_node["principal"], ()):
                    if alt_nid not in cand_nids:
                        cand_nids.append(alt_nid)
            cand_oids = []
            seen_oid = set()
            for cn in cand_nids:
                for oid in (obs_by_entity.get(cn) or ()):
                    if oid in hyps and oid not in seen_oid:
                        seen_oid.add(oid)
                        cand_oids.append(oid)
            # Pick best hypothesis from the single temporal model result
            best_pair = None
            for oid in cand_oids:
                h = hyps[oid]
                st = str(h.get("status") or "unlinked")
                key = (_hyp_prio.get(st, 9), int(h.get("hop_count") or 0), oid)
                if best_pair is None or key < best_pair[0]:
                    best_pair = (key, oid, h)
            if best_pair is not None:
                _, win_oid, h = best_pair
                st_key = str(h.get("status") or "unlinked")
                if st_key in ("confirmed", "plausible", "used_after_reset"):
                    hops_list = _obs_path_to_entity_hops(win_oid, h)
                    t_start = hops_list[0]["t0"] if hops_list and hops_list[0]["t0"] is not None else anchor_t0
                    t_end = hops_list[-1]["t0"] if hops_list and hops_list[-1]["t0"] is not None else t_start
                    t_span = int(max(0, (t_end - t_start))) if (t_end is not None and t_start is not None) else None
                    lk, lk_lbl = _chain_status_label(st_key)
                    pru_accts = _chain_post_reset_accounts(target_nid, hops_list, win_oid)
                    has_pru = (st_key == "used_after_reset") or bool(pru_accts)
                    uar_txt = _format_post_reset_badge(pru_accts) if has_pru else ""
                    if has_pru and uar_txt:
                        if st_key == "used_after_reset":
                            lk_lbl = uar_txt
                        elif temporal.STATUS_TEXT["used_after_reset"] not in lk_lbl:
                            lk_lbl = f"{lk_lbl} · {uar_txt}"
                    rec = {
                        "target_id": target_nid, "target": nodes[target_nid]["label"], "target_kind": target_kind,
                        "cred_refs": [],
                        "status": st_key, "status_text": temporal.STATUS_TEXT[st_key],
                        "likelihood": lk, "likelihood_label": lk_lbl,
                        "used_after_reset": bool(has_pru),
                        "post_reset_accounts": list(pru_accts),
                        "post_reset_note": uar_txt if has_pru else "",
                        "hop_count": len(hops_list),
                        "t_start": int(t_start) if t_start is not None else None,
                        "t_end": int(t_end) if t_end is not None else None,
                        "time_span_s": t_span,
                        "hops": hops_list,
                        "blocked_reason": uar_txt if st_key == "used_after_reset" else "",
                    }
                else:
                    if st_key == "impossible_before":
                        blocked = f"{temporal.STATUS_TEXT[st_key]} (ended before {anchor_node['label']})"
                    elif st_key == "unlinked":
                        blocked = f"{temporal.STATUS_TEXT[st_key]} (no path from {anchor_node['label']})"
                    else:
                        blocked = temporal.STATUS_TEXT.get(st_key, temporal.STATUS_TEXT["unlinked"])
                    lk, lk_lbl = _chain_status_label(st_key, blocked=blocked)
                    rec = {
                        "target_id": target_nid, "target": nodes[target_nid]["label"], "target_kind": target_kind,
                        "cred_refs": [],
                        "status": st_key, "status_text": temporal.STATUS_TEXT.get(st_key, temporal.STATUS_TEXT["unlinked"]),
                        "likelihood": lk, "likelihood_label": lk_lbl,
                        "hop_count": 0, "t_start": None, "t_end": None, "time_span_s": None,
                        "hops": [], "blocked_reason": blocked,
                    }
            else:
                st_key = "unlinked"
                blocked = f"{temporal.STATUS_TEXT[st_key]} (no path from {anchor_node['label']})"
                lk, lk_lbl = _chain_status_label(st_key, blocked=blocked)
                rec = {
                    "target_id": target_nid, "target": nodes[target_nid]["label"], "target_kind": target_kind,
                    "cred_refs": [],
                    "status": st_key, "status_text": temporal.STATUS_TEXT[st_key],
                    "likelihood": lk, "likelihood_label": lk_lbl,
                    "hop_count": 0, "t_start": None, "t_end": None, "time_span_s": None,
                    "hops": [], "blocked_reason": blocked,
                }
            paths_by_target[target_nid] = rec
        if cred_ref and cred_ref not in rec["cred_refs"]:
            rec["cred_refs"].append(cred_ref)
        return rec

    def _mark_independent(rec, item):
        ind_lbl = temporal.STATUS_TEXT["independent"]
        ind_reason = f"Direct activity on target (not via {anchor_node['label']})"
        rec["status"] = "independent"
        rec["status_text"] = ind_lbl
        rec["likelihood"] = "independent"
        rec["likelihood_label"] = ind_lbl
        rec["hops"] = []
        rec["hop_count"] = 0
        rec["blocked_reason"] = ind_reason
        if item is not None:
            item["chain_status"] = "independent"
            item["chain_status_text"] = ind_lbl
            item["chain_likelihood"] = "independent"
            item["chain_label"] = ind_lbl
            item["chain_hops"] = []
            item["chain_blocked"] = ind_reason

    def _is_before_blocked(rec_or_item):
        st = str(rec_or_item.get("status") or rec_or_item.get("chain_status") or "").lower()
        br = str(rec_or_item.get("blocked_reason") or rec_or_item.get("chain_blocked") or "").lower()
        return st in ("impossible_before", "impossible_revoked") or "happened before" in br or br.startswith("out of time order")

    changed_any = False
    cred_target_nids = []
    for c in (assessment or {}).get("credentials") or []:
        if c.get("tier") == "non_secret":
            c.update(chain_status="none", chain_status_text="", chain_likelihood="none",
                     chain_label="", chain_hops=[], chain_blocked="")
            continue
        acc = c.get("account") or ""
        t_nid = None
        if acc and acc.lower() != "not named":
            t_nid = resolve_nid(acc, "account")
        if not t_nid and c.get("hosts"):
            t_nid = resolve_nid(c["hosts"][0], "host")
        rec = eval_target(t_nid, acc if (acc and acc.lower() != "not named") else ((c.get("hosts") or [""])[0]),
                          "Account" if (acc and acc.lower() != "not named") else "Host", cred_ref=c["ref"])
        cred_target_nids.append((c, t_nid))
        direct_ab = bool(c.get("direct_abuse"))
        hygiene_ctx = bool(c.get("is_hygiene_ctx"))
        cred_pru_lbl = ""
        if acc and acc.lower() != "not named":
            cred_pru_lbl = (
                post_reset_by_label.get(acc.lower())
                or post_reset_by_principal.get(acc.lower())
                or _post_reset_label_for_node(t_nid)
            )
        if cred_pru_lbl:
            uar_msg = _format_post_reset_badge([cred_pru_lbl])
            c["used_after_reset"] = True
            if uar_msg not in c["risk_reasons"]:
                c["risk_reasons"].insert(0, uar_msg)
        if rec:
            c["chain_status"] = rec["status"]
            c["chain_status_text"] = rec["status_text"]
            c["chain_likelihood"] = rec["likelihood"]
            c["chain_label"] = rec["likelihood_label"]
            c["chain_hops"] = rec["hops"]
            c["chain_blocked"] = rec["blocked_reason"]
            if rec.get("used_after_reset") or rec["status"] == "used_after_reset":
                c["used_after_reset"] = True
                uar_msg = rec.get("post_reset_note") or _format_post_reset_badge(rec.get("post_reset_accounts") or ([cred_pru_lbl] if cred_pru_lbl else []))
                if uar_msg not in c["risk_reasons"]:
                    c["risk_reasons"].insert(0, uar_msg)
            if rec["status"] == "confirmed" and c["tier"] == "at_risk":
                c["tier"] = "compromise"
                c["tier_label"] = _TIER_LABELS["compromise"]
                msg = (f"Forward-in-time chain from {anchor_node['label']} "
                       f"({rec['hop_count']} hop{'s' if rec['hop_count'] != 1 else ''}, {rec['status_text']})")
                if msg not in c["risk_reasons"]:
                    c["risk_reasons"].insert(0, msg)
                changed_any = True
            elif c["tier"] == "compromise" and rec["likelihood"] in ("unlinked", "weak", "independent", "ambiguous"):
                if direct_ab or rec["likelihood"] == "independent":
                    _mark_independent(rec, c)
                else:
                    is_ooo = _is_before_blocked(rec)
                    new_tier = "log_leak" if (hygiene_ctx or is_ooo) else "at_risk"
                    c["tier"] = new_tier
                    c["tier_label"] = _TIER_LABELS[new_tier]
                    why_d = rec["blocked_reason"] or f"{rec['status_text']} from {anchor_node['label']}"
                    note = f"Not rated Likely Compromise: no direct account abuse and {why_d}"
                    if note not in c["mitigating"]:
                        c["mitigating"].insert(0, note)
                    changed_any = True
            elif c["tier"] == "at_risk" and not direct_ab and _is_before_blocked(rec):
                if hygiene_ctx:
                    c["tier"] = "log_leak"
                    c["tier_label"] = _TIER_LABELS["log_leak"]
                    changed_any = True
                if rec["blocked_reason"] not in c["mitigating"]:
                    c["mitigating"].append(rec["blocked_reason"])
            elif rec["likelihood"] == "unlinked" and rec["blocked_reason"]:
                if rec["blocked_reason"] not in c["mitigating"]:
                    c["mitigating"].append(rec["blocked_reason"])
            _tord = {"compromise": 0, "at_risk": 1, "log_leak": 2, "non_secret": 3}
            if _tord.get(c["tier"], 3) < _tord.get(rec.get("tier", "non_secret"), 3):
                rec["tier"] = c["tier"]
                rec["tier_label"] = c["tier_label"]
        else:
            unlk = temporal.STATUS_TEXT["unlinked"]
            c.update(chain_status="unlinked", chain_status_text=unlk, chain_likelihood="unlinked",
                     chain_label=unlk, chain_hops=[], chain_blocked=f"{unlk} (no path from {anchor_node['label']})")
            if c["tier"] == "compromise" and not direct_ab:
                new_tier = "log_leak" if hygiene_ctx else "at_risk"
                c["tier"] = new_tier
                c["tier_label"] = _TIER_LABELS[new_tier]
                changed_any = True

    kept_blast = []
    blast_target_nids = []
    for b in (assessment or {}).get("blast_radius") or []:
        t_nid = resolve_nid(b.get("asset"), b.get("kind") or "")
        rec = eval_target(t_nid, b.get("asset"), b.get("kind") or "Asset")
        direct_ab = bool(b.get("direct_abuse"))
        if rec:
            b["chain_status"] = rec["status"]
            b["chain_status_text"] = rec["status_text"]
            b["chain_likelihood"] = rec["likelihood"]
            b["chain_label"] = rec["likelihood_label"]
            b["chain_hops"] = rec["hops"]
            b["chain_blocked"] = rec["blocked_reason"]
            if rec.get("used_after_reset") or rec["status"] == "used_after_reset":
                b["used_after_reset"] = True
                uar_msg = rec.get("post_reset_note") or _format_post_reset_badge(rec.get("post_reset_accounts") or [])
                if uar_msg not in b["reasons"]:
                    b["reasons"].insert(0, uar_msg)
                if not b.get("post_use"):
                    b["post_use"] = uar_msg
            if rec["status"] == "confirmed" and b["tier"] == "at_risk":
                b["tier"] = "compromise"
                b["tier_label"] = _TIER_LABELS["compromise"]
                msg = (f"Forward-in-time chain from {anchor_node['label']} "
                       f"({rec['hop_count']} hop{'s' if rec['hop_count'] != 1 else ''}, {rec['status_text']})")
                if msg not in b["reasons"]:
                    b["reasons"].insert(0, msg)
                changed_any = True
            elif b["tier"] == "compromise" and rec["likelihood"] in ("unlinked", "weak", "independent", "ambiguous"):
                if direct_ab or rec["likelihood"] == "independent":
                    _mark_independent(rec, b)
                else:
                    if _is_before_blocked(rec):
                        b["tier"] = "log_leak"
                        b["tier_label"] = _TIER_LABELS["log_leak"]
                        rec["tier"] = "log_leak"
                        rec["tier_label"] = _TIER_LABELS["log_leak"]
                        changed_any = True
                        continue
                    b["tier"] = "at_risk"
                    b["tier_label"] = _TIER_LABELS["at_risk"]
                    changed_any = True
            elif b["tier"] == "compromise" and rec["likelihood"] == "possible" and (
                not direct_ab or nodes.get(t_nid, {}).get("typ") == "domain"
            ):
                b["tier"] = "at_risk"
                b["tier_label"] = _TIER_LABELS["at_risk"]
                changed_any = True
            elif b["tier"] == "at_risk" and not direct_ab and _is_before_blocked(rec):
                if rec.get("tier") == "log_leak":
                    b["tier"] = "log_leak"
                    b["tier_label"] = _TIER_LABELS["log_leak"]
                    changed_any = True
                    continue
            _tord = {"compromise": 0, "at_risk": 1, "log_leak": 2, "non_secret": 3}
            if _tord.get(b["tier"], 3) < _tord.get(rec.get("tier", "non_secret"), 3):
                rec["tier"] = b["tier"]
                rec["tier_label"] = b["tier_label"]
        else:
            unlk = temporal.STATUS_TEXT["unlinked"]
            b.update(chain_status="unlinked", chain_status_text=unlk, chain_likelihood="unlinked",
                     chain_label=unlk, chain_hops=[], chain_blocked=f"{unlk} (no path from {anchor_node['label']})")
            if b["tier"] == "compromise" and not direct_ab:
                b["tier"] = "at_risk"
                b["tier_label"] = _TIER_LABELS["at_risk"]
                changed_any = True
        kept_blast.append(b)
        blast_target_nids.append((b, t_nid))
    if assessment is not None:
        assessment["blast_radius"] = kept_blast

    # Final consistency pass: zero contradictions between Tier, Status, and Trail
    _tord_final = {"compromise": 0, "at_risk": 1, "log_leak": 2, "non_secret": 3}
    for rec in paths_by_target.values():
        if rec.get("likelihood") == "independent":
            rec["hops"] = []
            rec["hop_count"] = 0
            if not rec.get("blocked_reason") or _is_before_blocked(rec):
                rec["blocked_reason"] = f"Direct activity on target (not via {anchor_node['label']})"
        elif rec.get("tier") == "compromise" and _is_before_blocked(rec):
            rec["tier"] = "log_leak"
            rec["tier_label"] = _TIER_LABELS["log_leak"]
            changed_any = True
    for item, t_nid in (*cred_target_nids, *blast_target_nids):
        rec = paths_by_target.get(t_nid) if t_nid else None
        if rec is None:
            continue
        if rec.get("likelihood") == "independent":
            item["chain_status"] = "independent"
            item["chain_status_text"] = rec["status_text"]
            item["chain_likelihood"] = "independent"
            item["chain_label"] = rec["likelihood_label"]
            item["chain_hops"] = []
            item["chain_blocked"] = rec["blocked_reason"]
        elif item.get("tier") == "compromise" and _is_before_blocked(item):
            if item.get("direct_abuse"):
                _mark_independent(rec, item)
            else:
                item["tier"] = "log_leak"
                item["tier_label"] = _TIER_LABELS["log_leak"]
                changed_any = True
    target_best_tier = {}
    for item, t_nid in (*cred_target_nids, *blast_target_nids):
        if not t_nid:
            continue
        t_val = item.get("tier")
        if t_val in _tord_final:
            prev = target_best_tier.get(t_nid)
            if prev is None or _tord_final[t_val] < _tord_final[prev]:
                target_best_tier[t_nid] = t_val
    for t_nid, best_t in target_best_tier.items():
        rec = paths_by_target.get(t_nid)
        if rec is not None and rec.get("tier") != best_t:
            rec["tier"] = best_t
            rec["tier_label"] = _TIER_LABELS.get(best_t, best_t)
    direct_by_nid = {t_nid for item, t_nid in (*cred_target_nids, *blast_target_nids) if t_nid and item.get("direct_abuse")}
    for t_nid, rec in paths_by_target.items():
        if rec.get("tier") == "compromise" and rec.get("status") not in ("confirmed", "anchor", "independent", "used_after_reset"):
            if t_nid not in direct_by_nid or nodes.get(t_nid, {}).get("typ") == "domain":
                rec["tier"] = "at_risk"
                rec["tier_label"] = _TIER_LABELS["at_risk"]
                changed_any = True

    _st_ord = {"confirmed": 0, "plausible": 1, "used_after_reset": 2, "independent": 3, "ambiguous": 4,
               "impossible_revoked": 5, "impossible_before": 6, "search_incomplete": 7, "unlinked": 8}
    if changed_any and assessment:
        creds_list = assessment.get("credentials") or []
        br_list = assessment.get("blast_radius") or []
        sm = assessment["summary"]
        sm["compromise_creds"] = sum(1 for c in creds_list if c["tier"] == "compromise")
        sm["at_risk_creds"] = sum(1 for c in creds_list if c["tier"] == "at_risk")
        sm["log_leak_count"] = sum(1 for c in creds_list if c["tier"] == "log_leak")
        sm["compromise_count"] = max(sm["compromise_creds"], sum(1 for b in br_list if b["tier"] == "compromise"))
        sm["at_risk_count"] = max(sm["at_risk_creds"], sum(1 for b in br_list if b["tier"] == "at_risk"))
        tier_ord = {"compromise": 0, "at_risk": 1, "log_leak": 2, "non_secret": 3}
        br_list.sort(key=lambda x: (tier_ord.get(x["tier"], 3), _st_ord.get(x.get("chain_status"), 7), x["asset"].lower()))
        creds_list.sort(key=lambda x: (tier_ord.get(x["tier"], 3), _st_ord.get(x.get("chain_status"), 7), x["ref"]))

    paths_out = sorted(
        (p for p in paths_by_target.values() if p["target_id"] != anchor_id),
        key=lambda p: (_st_ord.get(p.get("status"), 7), p["hop_count"], p["target"].lower()),
    )
    # Selection by stated criteria (compromise > at_risk > key entity > earliest first seen); show "+N more" if trimmed.
    _cand_display_cap = 12
    cand_shown = candidates[:_cand_display_cap]
    cand_omitted = max(0, len(candidates) - len(cand_shown))
    cand_out = [
        {"id": n["id"], "label": n["label"], "typ": n["typ"],
         "t0": int(n["t0"]) if n.get("t0") is not None else None}
        for _, _, _, n in cand_shown
    ]
    return {
        "anchor": {
            "id": anchor_node["id"], "label": anchor_node["label"], "typ": anchor_node["typ"],
            "t0": int(anchor_t0) if anchor_t0 is not None else None,
        },
        "candidates": cand_out,
        "candidates_omitted": cand_omitted,
        "candidates_more_label": f"+{cand_omitted} more" if cand_omitted else "",
        "paths": paths_out,
        "post_reset_alerts": post_reset_alerts,
    }
