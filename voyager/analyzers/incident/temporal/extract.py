"""The production extraction: every observation, alias, node and link of a case from its analysis rows
and stored tables, for one model run."""
from __future__ import annotations

import re
from pathlib import Path

from voyager.analyzers.incident.temporal.auth_obs import auth_observations
from voyager.analyzers.incident.temporal.links import causal_links
from voyager.analyzers.incident.temporal.observations import (
    _norm_session_id, _obs_host_context, _stable_obs_id, observations_from_step,
)
from voyager.analyzers.incident.temporal.principals import PrincipalResolver, _bare_acct, _host_short
from voyager.analyzers.incident.temporal.stored import (
    _extract_rev_from_raw, _make_auth_witness_resolver, _scan_mapper_db_ro,
)
from voyager.analyzers.incident.temporal.vocab import (
    _COMPROMISE_KINDS, _LOGON_ANALYSER_RULES, _PASSWORD_INVALIDATING_KINDS, _REACTIVATION_KINDS,
    _TOKEN_SESSION_REV_KINDS, OUTCOME_EFFECT, OUTCOME_INFO, source_clock_skew_s,
)


def extract_production_evidence(
    ed: str | Path | None,
    res: dict | None,
    model: dict | None,
    relations: list[dict] | None,
    account_profiles: list[dict] | None,
    assessment: dict | None,
    keys: list[str] | tuple[str, ...] | None,
    *,
    cred_key_map: dict | None = None,
    anchor_override: str | None = None,
    http_analysis: dict | None = None,
    windows_analysis: dict | None = None,
    kerberos_analysis: dict | None = None,
    auth_projection=None,
) -> dict:
    """Build ALL production `ev_obs`, `ev_obs_occ`, `ev_alias`, `ev_link`, and anchor/target mappings
    from real analysis rows and stored `mapper.db` tables (read-only), feeding ONE `build_temporal_model` run."""
    from voyager import pivot_graph
    from voyager.analyzers.incident import coverage as _cov

    cred_key_low = set((cred_key_map or {}).keys())
    key_low_map = {str(k).lower(): str(k) for k in (keys or ()) if str(k).lower() not in cred_key_low}

    own = (model or {}).get("selected")             # only the selected values' logons and account changes
    db_scan = _scan_mapper_db_ro(ed, auth_projection=auth_projection, **({"own": own} if own is not None else {}))
    revocations: list[dict] = list(db_scan["revocations"])
    scan_errors = list(db_scan.get("errors") or ())

    def _failed_cov():
        return _cov.make(
            "temporal_evidence",
            eligible=max(1, int(db_scan.get("eligible") or 0)),
            scanned=int(db_scan.get("scanned") or 0),
            failed=len(scan_errors),
            status="failed",
            reason="stored evidence could not be fully read",
        )

    if scan_errors:
        ev_cov = _failed_cov()
    else:
        ev_cov = _cov.make(
            "temporal_evidence",
            eligible=int(db_scan.get("eligible") or 0),
            scanned=int(db_scan.get("scanned") or 0),
            found=len(db_scan.get("auth_host") or ()) + len(db_scan.get("auth_src") or ()) + len(revocations),
        )

    # Stream res["hits"] inline with zero-allocation regex precheck (no intermediate raw list!)
    if isinstance(res, dict) and res.get("hits"):
        fam_mod_ref: list = []
        own_hits = res.get("own_hits")           # the events the report is about (None: all)
        for h_idx, h in enumerate(res.get("hits") or ()):
            if not isinstance(h, dict) or (own_hits is not None and h_idx not in own_hits):
                continue
            src_h = f"{h.get('idx')} · {h.get('st')}" if h.get("idx") else str(h.get("st") or "audit")
            h_ref = str(h.get("id") or f"hit:{h_idx}")
            _extract_rev_from_raw(h.get("t"), h.get("host") or "", src_h, h.get("raw"), revocations, fam_mod_ref,
                                  proof_ref=h_ref)

    # Pre-convert model["steps"] once so Pass 1 (PrincipalResolver) and Pass 2 share exact step observations
    step_obs_pairs: list[tuple[dict, list[dict]]] = []
    for st in (model or {}).get("steps") or ():
        obs_list = observations_from_step(st)
        step_obs_pairs.append((st, obs_list))
        for o in obs_list:
            if o.get("kind") in ("revocation", "reactivation") and o.get("t0") is not None:
                acct_raw = str(o.get("subject_val") or o.get("target_val") or "").strip()
                if acct_raw:
                    revocations.append({
                        "raw_account": acct_raw,
                        "domain": str(o.get("domain") or ""),
                        "host": str(o.get("target_val") or "") if o.get("target_typ") in ("host", "domain", "site") else "",
                        "sid": str(o.get("sid") or ""),
                        "t": float(o["t0"]),
                        "kind": o.get("revocation_kind") or ("account_enabled" if o.get("kind") == "reactivation" else "token_revoked"),
                        "source": o.get("source") or "",
                        "session_id": o.get("session_id") or "",
                        "summary": o.get("summary") or "revocation",
                    })

    # Pass 1: Build evidence-backed PrincipalResolver across ALL investigation identities & hosts
    resolver = PrincipalResolver()
    for st in (db_scan.get("auth_host") or {}).values():
        resolver.observe(st[1], domain=st[2], host=st[3], sid=st[5], scope="auth_block")
    for sst in (db_scan.get("auth_src") or {}).values():
        resolver.observe(sst[2], domain=sst[3], sid=sst[5], scope="auth_block")
    for rv in revocations:
        resolver.observe(
            rv.get("raw_account"), domain=rv.get("domain") or "", host=rv.get("host") or "",
            sid=rv.get("sid") or "", scope=str(rv.get("source") or "audit"),
        )
    for p in (account_profiles or ()):
        ra = str(p.get("account") or "").strip()
        p_doms = [str(d).strip() for d in (p.get("domains") or ()) if str(d or "").strip()]
        p_tgts = [str(t.get("host") or t.get("target") or "").strip() for t in (p.get("targets") or ()) if str(t.get("host") or t.get("target") or "").strip()]
        for h in p_tgts:
            resolver.register_host(h)
        if ra:
            p_sid = str(p.get("sid") or "").strip()
            p_dom = p_doms[0] if len(p_doms) == 1 else ""
            if p_tgts:
                for h in p_tgts:
                    resolver.observe(ra, domain=p_dom, host=h, sid=p_sid, scope="account_profile")
            else:
                resolver.observe(ra, domain=p_dom, sid=p_sid, scope="account_profile")
            for d in p_doms:
                resolver.observe(ra, domain=d, sid=p_sid, scope="account_profile")
    for _st, obs_list in step_obs_pairs:
        for o in obs_list:
            h_ctx = _obs_host_context(o)
            if h_ctx:
                resolver.register_host(h_ctx)
            if str(o.get("subject_typ") or "").lower() in ("account", "user"):
                resolver.observe(o.get("subject_val"), host=h_ctx, sid=str(o.get("sid") or ""), scope="step")
            if str(o.get("target_typ") or "").lower() in ("account", "user"):
                resolver.observe(o.get("target_val"), host=h_ctx, sid=str(o.get("sid") or ""), scope="step")
    for r in (model or {}).get("creds") or ():
        acc = str(r.get("account") or "").strip()
        hosts_r = [str(h).strip() for h in (r.get("hosts") or ()) if str(h or "").strip()]
        for h in hosts_r:
            resolver.register_host(h)
        if acc and acc.lower() != "not named":
            dom_r = str(r.get("domain") or "").strip()
            sid_r = str(r.get("sid") or "").strip()
            if hosts_r:
                for h in hosts_r:
                    resolver.observe(acc, domain=dom_r, host=h, sid=sid_r, scope="cred")
            else:
                resolver.observe(acc, domain=dom_r, sid=sid_r, scope="cred")
    for r in (relations or ()):
        ft, fv = str(r.get("from_typ") or "").lower(), str(r.get("from_val") or "").strip()
        tt, tv = str(r.get("to_typ") or "").lower(), str(r.get("to_val") or "").strip()
        h_ctx = fv if ft in ("host", "domain", "site") else (tv if tt in ("host", "domain", "site") else "")
        if h_ctx:
            resolver.register_host(h_ctx)
        if ft in ("account", "user") and fv:
            resolver.observe(fv, host=h_ctx, scope="relation")
        if tt in ("account", "user") and tv:
            resolver.observe(tv, host=h_ctx, scope="relation")
    for c in (assessment or {}).get("credentials") or ():
        acc = str(c.get("account") or "").strip()
        hs_c = [str(h).strip() for h in (c.get("hosts") or ()) if str(h or "").strip()]
        for h in hs_c:
            resolver.register_host(h)
        if acc and acc.lower() != "not named":
            if hs_c:
                for h in hs_c:
                    resolver.observe(acc, host=h, scope="assessment")
            else:
                resolver.observe(acc, scope="assessment")
    for b in (assessment or {}).get("blast_radius") or ():
        bk = str(b.get("kind") or "").lower()
        bv = str(b.get("asset") or "").strip()
        if "host" in bk and bv:
            resolver.register_host(bv)
        elif "account" in bk and bv:
            resolver.observe(bv, scope="assessment")
    resolver.finalize()

    aliases_list = resolver.context_free_aliases()
    alias_map: dict[tuple[str, str], str] = {(at, av): cv for _, cv, at, av, _ in aliases_list}

    def canon_node(typ, val, *, domain: str = "", host: str = "", sid: str = ""):
        raw = str(val or "").strip()
        if not raw or raw.lower() in ("not named", "(unknown host)", "-", "—"):
            return None, None, None, ""
        t = str(typ or "other").strip().lower()
        if t in ("cred", "cred_key", "source") or raw.lower() in cred_key_low or re.fullmatch(r"K\d+", raw):
            return None, None, None, ""
        if t in ("user", "username", "acct"):
            t = "account"
        elif t in ("site", "computer", "server", "host / service"):
            t = "host"
        elif t in ("ip_address", "client_ip", "src_ip"):
            t = "ip"
        principal = ""
        if t == "account":
            principal = resolver.resolve(raw, domain=domain, host=host, sid=sid)
            # Scope bare local accounts (e.g. Administrator on HOST1 vs HOST2) to distinct per-host nodes!
            if principal.startswith("local:") and "\\" not in raw and "@" not in raw:
                loc_h = principal[len("local:"):].split("\\", 1)[0]
                if loc_h:
                    raw = f"{loc_h}\\{raw}"
        low = raw.lower()
        if low in key_low_map:
            return "key:" + low, key_low_map[low], t, principal
        if not pivot_graph.valid_entity(t, raw):
            return None, None, None, ""
        return f"ent:{t}:{low}", raw, t, principal

    nodes: dict[str, dict] = {}
    nid_by_low: dict[str, str] = {}
    nid_by_bare_acct: dict[str, str] = {}
    nids_by_principal: dict[str, list[str]] = {}

    def reg_node(typ, val, t0=None, *, domain: str = "", host: str = "", sid: str = ""):
        nid, lbl, nt, principal = canon_node(typ, val, domain=domain, host=host, sid=sid)
        if not nid:
            return None
        cur = nodes.get(nid)
        if cur is None:
            nodes[nid] = {
                "id": nid, "label": lbl, "typ": nt,
                "t0": float(t0) if t0 is not None else None,
                "principal": principal or lbl.lower(),
            }
        else:
            if t0 is not None and (cur["t0"] is None or float(t0) < cur["t0"]):
                cur["t0"] = float(t0)
            if principal and not cur.get("principal"):
                cur["principal"] = principal
        nid_by_low.setdefault(lbl.lower(), nid)
        if nt == "account":
            p_key = principal or lbl.lower()
            lst_p = nids_by_principal.setdefault(p_key, [])
            if nid not in lst_p:
                lst_p.append(nid)
            bare_lbl = _bare_acct(lbl)
            # Only register bare lookup when unambiguous across the whole investigation!
            if bare_lbl and resolver.is_unambiguous_bare(bare_lbl):
                nid_by_bare_acct.setdefault(bare_lbl, nid)
        return nid

    observations: list[dict] = []
    obs_by_entity: dict[str, list[str]] = {}      # nid -> list of obs_ids targeting/involving nid
    obs_entity_meta: dict[str, dict] = {}         # obs_id -> {from_nid, to_nid, label, episodes}
    compromised_hosts: dict[str, float] = {}      # host_low -> earliest compromise/cred-access t

    def _mark_host_comp(host_val: str | None, t_val):
        hl = str(host_val or "").strip().lower()
        if hl and t_val is not None:
            ft = float(t_val)
            if hl not in compromised_hosts or ft < compromised_hosts[hl]:
                compromised_hosts[hl] = ft

    def _add_obs(o: dict, *, from_nid: str | None = None, to_nid: str | None = None,
                 episodes: list[str] | tuple[str, ...] = ()):
        oid = str(o["obs_id"])
        observations.append(o)
        obs_entity_meta[oid] = {
            "from_nid": from_nid, "to_nid": to_nid,
            "label": str(o.get("summary") or o.get("kind") or "linked")[:64],
            "episodes": list(dict.fromkeys(str(x) for x in (episodes or ()) if x)),
        }
        if to_nid:
            obs_by_entity.setdefault(to_nid, []).append(oid)
        if from_nid and not to_nid:
            obs_by_entity.setdefault(from_nid, []).append(oid)

    # 1. Real observations from model["steps"]
    for st, obs_list in step_obs_pairs:
        ep_ref = [str(st["n"])] if st.get("n") else []
        for o in obs_list:
            h_ctx = _obs_host_context(o)
            f_nid = reg_node(o.get("subject_typ"), o.get("subject_val"), t0=o.get("t0"), host=h_ctx)
            t_nid = reg_node(o.get("target_typ"), o.get("target_val"), t0=o.get("t0"), host=h_ctx)
            if o.get("kind") in _COMPROMISE_KINDS and o.get("outcome") == OUTCOME_EFFECT and o.get("t0") is not None:
                if o.get("target_typ") in ("host", "domain", "site"):
                    _mark_host_comp(o.get("target_val"), o["t0"])
            _add_obs(o, from_nid=f_nid, to_nid=t_nid, episodes=ep_ref)

    # 2. Real revocation & reactivation observations persisted into ev_obs + indexed by CANONICAL PRINCIPAL ONLY!
    rev_by_principal: dict[str, list[dict]] = {}
    lockouts_by_principal: dict[str, list[float]] = {}
    reacts_by_principal: dict[str, list[tuple[float, str, str]]] = {}
    seen_rev = set()
    resolved_revs = []
    for rv in revocations:
        canon_p = resolver.resolve(
            rv.get("raw_account"),
            domain=rv.get("domain") or "",
            host=rv.get("host") or "",
            sid=rv.get("sid") or "",
        )
        if not canon_p:
            continue
        resolved_revs.append((canon_p, rv))
    for canon_p, rv in sorted(
        resolved_revs,
        key=lambda x: (x[1]["t"], x[0], x[1]["kind"], str(x[1].get("proof_ref") or "")),
    ):
        rk = (canon_p, round(rv["t"], 2), rv["kind"], _host_short(rv.get("host")))
        if rk in seen_rev:
            continue
        seen_rev.add(rk)
        rev_by_principal.setdefault(canon_p, []).append(rv)
        is_react = rv["kind"] in _REACTIVATION_KINDS
        a_nid = reg_node(
            "account", rv["raw_account"], t0=rv["t"],
            domain=rv.get("domain") or "", host=rv.get("host") or "", sid=rv.get("sid") or "",
        )
        h_nid = reg_node("host", rv["host"], t0=rv["t"]) if rv.get("host") else None
        rv_pref = str(rv.get("proof_ref") or "")
        rv_oid = _stable_obs_id(
            "REACT" if is_react else "REV",
            canon_p, rv["kind"], rv.get("host"), rv.get("source"),
            rv.get("session_id"), f"{float(rv['t']):.3f}", rv_pref,
        )
        if rv["kind"] == "account_lockout":
            lockouts_by_principal.setdefault(canon_p, []).append(float(rv["t"]))
        elif is_react:
            reacts_by_principal.setdefault(canon_p, []).append((float(rv["t"]), rv["kind"], rv_oid))
        _add_obs({
            "obs_id": rv_oid,
            "kind": "reactivation" if is_react else "revocation",
            "revocation_kind": rv["kind"],
            "subject_typ": "account", "subject_val": canon_p,
            "target_typ": "host" if h_nid else "account", "target_val": rv["host"] if h_nid else canon_p,
            "domain": rv.get("domain") or "",
            "host": rv.get("host") or "",
            "sid": rv.get("sid") or "",
            "source": rv.get("source") or "audit",
            "time_kind": "point", "t0": rv["t"], "t1": rv["t"],
            "occurrences": [(rv["t"], rv["t"], 1, rv_pref)],
            "proof_refs": [rv_pref] if rv_pref else [],
            "clock_skew_s": source_clock_skew_s(rv.get("source")),
            "session_id": rv.get("session_id") or "",
            "outcome": OUTCOME_EFFECT,
            "summary": f"{rv['kind']}: {rv.get('summary') or canon_p}",
        }, from_nid=a_nid, to_nid=h_nid or a_nid)

    def _revoked_info_for(
        acct_val: str | None,
        t_exposed,
        *,
        domain: str = "",
        host: str = "",
        sid: str = "",
        cred_kind: str = "password",
        session_id: str = "",
    ) -> tuple[float | None, str]:
        """Look up earliest invalidating revocation for the SAME canonical principal ONLY.
        Lockout/disable are NOT treated as permanent revocations here (evaluated dynamically in
        `build_temporal_model` against reactivations & later successful logons).
        Token/session revokes apply ONLY to token/session credentials, never passwords."""
        canon_p = resolver.resolve(acct_val, domain=domain, host=host, sid=sid)
        if not canon_p or t_exposed is None:
            return None, ""
        ft = float(t_exposed)
        sess_l = str(session_id or "").strip().lower()
        for rv in rev_by_principal.get(canon_p, ()):
            if rv["t"] < ft:
                continue
            rk = rv["kind"]
            if cred_kind == "token":
                if rk in _TOKEN_SESSION_REV_KINDS:
                    rs = str(rv.get("session_id") or "").strip().lower()
                    if not sess_l or not rs or sess_l == rs:
                        return rv["t"], rk
                elif rk in _PASSWORD_INVALIDATING_KINDS:
                    return rv["t"], rk
            else:
                if rk in _PASSWORD_INVALIDATING_KINDS:
                    return rv["t"], rk
        return None, ""

    # 3. Uncapped, scoped per-event auth observations from `auth_block` (Findings 1, 2, 3), OR fallback
    #    to `account_profiles` ONLY when `auth_block` is absent (unit fixtures without stored mapper.db).
    has_auth_block = bool(db_scan.get("has_auth_block"))
    # the logon analysis hands its facts over only when it read every stored logon
    witness_resolver = _make_auth_witness_resolver(ed, resolver, auth_projection is not None) if has_auth_block else None

    unlocked_post_lockout, read_errors = auth_observations(
        db_scan, account_profiles, has_auth_block=has_auth_block, resolver=resolver, nodes=nodes,
        reg_node=reg_node, add_obs=_add_obs, mark_host_comp=_mark_host_comp, witness_resolver=witness_resolver,
        lockouts_by_principal=lockouts_by_principal, reacts_by_principal=reacts_by_principal,
    )
    if read_errors:
        scan_errors.extend(read_errors)
        ev_cov = _failed_cov()

    # 4. Credential exposure observations from model["creds"] (time_kind="valid_interval" + canonical principal revocation!)
    by_ref = (assessment or {}).get("by_ref") or {}
    for r in (model or {}).get("creds") or ():
        ref = r.get("n")
        a_info = by_ref.get(ref) or {}
        tier = a_info.get("tier") or ""
        if tier == "non_secret":
            continue
        acc = str(r.get("account") or "").strip()
        if not acc or acc.lower() == "not named":
            continue
        ct0 = float(r["t0"]) if r.get("t0") is not None else None
        ct1_exp = None
        if r.get("expires_at") is not None:
            ct1_exp = float(r["expires_at"])
        elif r.get("ttl_s") is not None and ct0 is not None:
            ct1_exp = ct0 + float(r["ttl_s"])
        ctype_l = str(a_info.get("cred_type") or r.get("cred_type") or "").lower()
        verdict_l = str(r.get("verdict") or "").lower()
        cred_kind = (
            "token"
            if (any(w in ctype_l for w in ("token", "jwt", "session", "cookie", "bearer")) or verdict_l == "token")
            else "password"
        )
        c_dom = str(r.get("domain") or "").strip()
        c_sid = str(r.get("sid") or "").strip()
        c_sess = _norm_session_id(r.get("session_id"))
        eps = list(dict.fromkeys(str(s["n"]) for s in (r.get("steps") or ()) if isinstance(s, dict) and "n" in s))
        srcs_c = list(r.get("sources") or ())
        src_c = str(srcs_c[0]) if srcs_c else "cred · log"
        lbl_c = f"Credential exposed ({a_info.get('cred_type') or 'secret'})"
        hosts_c = list(r.get("hosts") or ()) or [""]
        c_pref = f"cred:{ref}" if ref else ""
        for h in hosts_c:
            a_nid = reg_node("account", acc, t0=ct0, domain=c_dom, host=h, sid=c_sid)
            if not a_nid:
                continue
            h_nid = reg_node("host", h, t0=ct0) if h else None
            if r.get("revoked_at") is not None:
                rev_at, rev_k = float(r["revoked_at"]), str(r.get("revoked_kind") or "")
            else:
                rev_at, rev_k = _revoked_info_for(
                    acc, ct0, domain=c_dom, host=h, sid=c_sid, cred_kind=cred_kind, session_id=c_sess,
                )
            if h and ct0 is not None and tier in ("compromise", "at_risk"):
                _mark_host_comp(h, ct0)
            canon_a = nodes[a_nid]["principal"]
            oid_cred = _stable_obs_id(
                "CRED", ref or "", canon_a, h, c_dom, c_sid, c_sess, src_c, f"{ct0:.3f}" if ct0 is not None else "",
            )
            _add_obs({
                "obs_id": oid_cred,
                "kind": "cred_exposed",
                "cred_kind": cred_kind,
                "subject_typ": "host" if h_nid else "account", "subject_val": h if h_nid else nodes[a_nid]["label"],
                "target_typ": "account", "target_val": nodes[a_nid]["label"],
                "domain": c_dom, "host": h, "sid": c_sid,
                "source": src_c,
                "time_kind": "valid_interval" if (ct0 is not None and (ct1_exp is not None or rev_at is not None)) else ("point" if ct0 is not None else "unknown"),
                "t0": ct0,
                "t1": ct1_exp if (ct1_exp is not None or rev_at is not None) else (float(r["t1"]) if r.get("t1") is not None else ct0),
                "revoked_at": rev_at,
                "revoked_kind": rev_k,
                "occurrences": [(ct0, ct0, int(r.get("events") or 1), c_pref)] if ct0 is not None else [],
                "proof_refs": [c_pref] if c_pref else [],
                "clock_skew_s": float(r["clock_skew_s"]) if r.get("clock_skew_s") is not None else source_clock_skew_s(src_c),
                "session_id": c_sess,
                "outcome": OUTCOME_EFFECT if tier in ("compromise", "at_risk") else OUTCOME_INFO,
                "summary": lbl_c,
                "cred_ref": str(ref or ""),
            }, from_nid=h_nid, to_nid=a_nid, episodes=eps)

    # 5. Relations from _build_relations (HTTP exploitation, exfil, cred_key bridges, detections; change/context -> canvas ONLY)
    cred_key_accounts: dict[str, list[tuple]] = {}
    cred_key_hosts: dict[str, list[tuple]] = {}
    for r in (relations or ()):
        cat = str(r.get("cat") or "").lower()
        sev = str(r.get("sev") or "low").lower()
        lbl = str(r.get("label") or cat or "linked")
        lbl_l = lbl.lower()
        ft, fv = r.get("from_typ"), r.get("from_val")
        tt, tv = r.get("to_typ"), r.get("to_val")
        t0_r = float(r["t0"]) if r.get("t0") is not None else None
        t1_r = float(r["t1"]) if r.get("t1") is not None else t0_r
        eps_r = list(r.get("episodes") or ())
        srcs_r = list(r.get("sources") or ())
        src_r = str(srcs_r[0]) if srcs_r else (str(r.get("source") or "") or cat or "rel")

        if ft == "cred_key" or str(fv or "").lower() in cred_key_low:
            ck = str(fv or "").lower()
            other = reg_node(tt, tv, t0=t0_r)
            if other:
                if nodes[other]["typ"] == "account":
                    cred_key_accounts.setdefault(ck, []).append((other, tv, t0_r, t1_r, eps_r, src_r))
                else:
                    cred_key_hosts.setdefault(ck, []).append((other, tv, t0_r, t1_r, eps_r, lbl, src_r))
            continue
        if tt == "cred_key" or str(tv or "").lower() in cred_key_low:
            ck = str(tv or "").lower()
            other = reg_node(ft, fv, t0=t0_r)
            if other:
                if nodes[other]["typ"] == "account":
                    cred_key_accounts.setdefault(ck, []).append((other, fv, t0_r, t1_r, eps_r, src_r))
                else:
                    cred_key_hosts.setdefault(ck, []).append((other, fv, t0_r, t1_r, eps_r, lbl, src_r))
            continue

        rel_host = str(fv or "") if str(ft or "").lower() in ("host", "domain", "site") else (
            str(tv or "") if str(tt or "").lower() in ("host", "domain", "site") else ""
        )
        u_nid = reg_node(ft, fv, t0=t0_r, host=rel_host)
        v_nid = reg_node(tt, tv, t0=t0_r, host=rel_host)
        if not u_nid or not v_nid or u_nid == v_nid:
            continue

        is_non_causal = (
            cat in ("change", "context", "mention")
            or (cat == "http" and ("probing" in lbl_l or "enumeration" in lbl_l))
        )
        if is_non_causal:
            obs_k, obs_out = "context", OUTCOME_INFO
        elif cat == "http":
            obs_k, obs_out = "exploit", OUTCOME_EFFECT
            if nodes[v_nid]["typ"] == "host" and t0_r is not None:
                _mark_host_comp(nodes[v_nid]["label"], t0_r)
        elif cat == "cred":
            obs_k, obs_out = "cred_exposed", (OUTCOME_EFFECT if sev in ("high", "medium") else OUTCOME_INFO)
            if nodes[u_nid]["typ"] == "host" and t0_r is not None and obs_out == OUTCOME_EFFECT:
                _mark_host_comp(nodes[u_nid]["label"], t0_r)
        elif cat == "logon":
            if has_auth_block and nodes[u_nid]["typ"] == "account" and nodes[v_nid]["typ"] == "host":
                # Uncapped per-event auth_block rows already supply exact causal logon facts;
                # never let summary logon_rows promote or duplicate causal logons!
                obs_k, obs_out = "context", OUTCOME_INFO
            elif t0_r is None:
                obs_k, obs_out = "context", OUTCOME_INFO
            else:
                is_comp_l = ("after lockout" in lbl_l)
                obs_k = "compromise_logon" if is_comp_l else "logon"
                obs_out = OUTCOME_EFFECT
                if is_comp_l and nodes[v_nid]["typ"] == "host":
                    _mark_host_comp(nodes[v_nid]["label"], t0_r)
        elif cat in ("exfil", "ids_cmd"):
            obs_k, obs_out = "execution", OUTCOME_EFFECT
        elif cat == "detection" and sev == "high":
            # Provenance ONLY (never title words): only detections emitted by the logons analyser
            # (rule in _LOGON_ANALYSER_RULES, or synthetic 'logons · <st>' source when rule is absent)
            # are deferred to auth_block / classified as logon observations.
            rel_rules = {str(x).strip().lower() for x in (r.get("rules") or ()) if str(x or "").strip()}
            if r.get("rule"):
                rel_rules.add(str(r["rule"]).strip().lower())
            rel_sources = [str(x or "").strip() for x in (r.get("sources") or ())]
            if src_r:
                rel_sources.append(src_r)
            is_logon_det = bool(
                (rel_rules and rel_rules.issubset(_LOGON_ANALYSER_RULES))
                or (not rel_rules and any(s.lower().startswith("logons ·") for s in rel_sources))
            )
            if is_logon_det:
                if has_auth_block:
                    obs_k, obs_out = "context", OUTCOME_INFO
                else:
                    obs_k = "compromise_logon" if (rel_rules & {"auth.valid", "auth.external_ip"}) else "logon"
                    obs_out = OUTCOME_EFFECT
            else:
                obs_k, obs_out = "execution", OUTCOME_EFFECT
        else:
            obs_k, obs_out = "context", OUTCOME_INFO

        det_rules = sorted({str(x).strip().lower() for x in (*(r.get("rules") or ()), r.get("rule") or "")
                            if str(x or "").strip()}) if obs_k == "execution" else []
        rel_ck = "token" if any(w in lbl_l for w in ("token", "jwt", "session", "cookie", "bearer")) else "password"
        rel_sess = _norm_session_id(r.get("session_id"))
        if obs_k == "cred_exposed" and nodes[v_nid]["typ"] == "account":
            rev_c, rev_ck = _revoked_info_for(
                nodes[v_nid]["label"], t0_r, host=rel_host, cred_kind=rel_ck,
                session_id=rel_sess,
            )
        else:
            rev_c, rev_ck = None, ""
        oid_rel = _stable_obs_id(
            "REL", u_nid, v_nid, cat, lbl, src_r, rel_sess, obs_k, obs_out, f"{t0_r:.3f}" if t0_r is not None else "",
        )
        rel_pref = f"ep:{eps_r[0]}" if eps_r else ""
        _add_obs({
            "obs_id": oid_rel,
            "kind": obs_k,
            "cred_kind": rel_ck if obs_k == "cred_exposed" else "",
            "subject_typ": nodes[u_nid]["typ"], "subject_val": nodes[u_nid]["label"],
            "target_typ": nodes[v_nid]["typ"], "target_val": nodes[v_nid]["label"],
            "host": rel_host,
            "source": src_r,
            "time_kind": "valid_interval" if rev_c is not None else ("point" if t0_r is not None else "unknown"),
            "t0": t0_r, "t1": None if rev_c is not None else t1_r,
            "revoked_at": rev_c, "revoked_kind": rev_ck,
            "occurrences": [(t0_r, t1_r if t1_r is not None else t0_r, int(r.get("count") or 1), rel_pref)] if t0_r is not None else [],
            "proof_refs": [rel_pref] if rel_pref else [],
            "clock_skew_s": float(r["clock_skew_s"]) if r.get("clock_skew_s") is not None else source_clock_skew_s(src_r),
            "session_id": rel_sess,
            "outcome": obs_out,
            "summary": lbl,
            **({"rules": det_rules} if det_rules else {}),
        }, from_nid=u_nid, to_nid=v_nid, episodes=eps_r)

    for ck, accts in sorted(cred_key_accounts.items()):
        for a_nid, a_val, at0, at1, aeps, asrc in accts:
            for h_nid, h_val, ht0, ht1, heps, hlbl, hsrc in cred_key_hosts.get(ck, ()):
                ct0 = ht0 if ht0 is not None else at0
                ct1 = ht1 if ht1 is not None else at1
                rev_c, rev_ck = _revoked_info_for(a_val, ct0, host=h_val, cred_kind="password")
                if ct0 is not None:
                    _mark_host_comp(h_val, ct0)
                oid_ck = _stable_obs_id("CK", ck, a_nid, h_nid, hlbl, f"{ct0:.3f}" if ct0 is not None else "")
                _add_obs({
                    "obs_id": oid_ck,
                    "kind": "cred_exposed",
                    "cred_kind": "password",
                    "subject_typ": "host", "subject_val": h_val,
                    "target_typ": "account", "target_val": nodes[a_nid]["label"],
                    "host": h_val,
                    "source": hsrc or asrc or "cred",
                    "time_kind": "valid_interval" if rev_c is not None else ("point" if ct0 is not None else "unknown"),
                    "t0": ct0, "t1": None if rev_c is not None else ct1, "revoked_at": rev_c, "revoked_kind": rev_ck,
                    "occurrences": [(ct0, ct1 if ct1 is not None else ct0, 1, "")] if ct0 is not None else [],
                    "proof_refs": [],
                    "clock_skew_s": source_clock_skew_s(hsrc or asrc),
                    "session_id": "",
                    "outcome": OUTCOME_EFFECT,
                    "summary": f"Mapped credential ({hlbl})",
                }, from_nid=h_nid, to_nid=a_nid, episodes=list(heps) + list(aeps))

    # 6. Register all assessment targets as nodes (even if their only relation was non-causal context)
    for c in (assessment or {}).get("credentials") or ():
        acc = str(c.get("account") or "").strip()
        hs_c = [str(h).strip() for h in (c.get("hosts") or ()) if str(h or "").strip()]
        if acc and acc.lower() != "not named":
            reg_node("account", acc, host=(hs_c[0] if len(hs_c) == 1 else ""))
        for h in hs_c:
            reg_node("host", h)
    for b in (assessment or {}).get("blast_radius") or ():
        reg_node(b.get("kind") or "account", b.get("asset"))

    # 7. Select Main Anchor (deterministic priority: key account > compromised profile > key > blast radius)
    candidates = []
    seen_cand = set()

    def push_cand(nid, prio):
        if nid and nid in nodes and nid not in seen_cand:
            seen_cand.add(nid)
            n = nodes[nid]
            candidates.append((prio, n["t0"] if n["t0"] is not None else float("inf"), n["label"].lower(), n))

    def _lookup_acct_nid(val_s: str, *, host: str = "") -> str | None:
        low = str(val_s or "").strip().lower()
        if not low:
            return None
        if low in nid_by_low:
            return nid_by_low[low]
        p_can = resolver.resolve(low, host=host)
        if p_can and nids_by_principal.get(p_can):
            return nids_by_principal[p_can][0]
        bare = _bare_acct(low)
        if resolver.is_unambiguous_bare(bare) and bare in nid_by_bare_acct:
            return nid_by_bare_acct[bare]
        return None

    for k in (keys or ()):
        nid = nid_by_low.get(str(k).lower()) or _lookup_acct_nid(str(k))
        if nid and nodes[nid]["typ"] == "account":
            push_cand(nid, 0)
    for p in (account_profiles or ()):
        nid = _lookup_acct_nid(str(p.get("account") or ""))
        if nid:
            push_cand(nid, 1 if p.get("compromise_tier") == "compromise" else (2 if p.get("compromise_tier") == "at_risk" else 3))
    for k in (keys or ()):
        nid = nid_by_low.get(str(k).lower())
        if nid:
            push_cand(nid, 2)
    for b in (assessment or {}).get("blast_radius") or ():
        nid = nid_by_low.get(str(b.get("asset") or "").lower())
        if nid:
            push_cand(nid, 4 if b.get("tier") == "compromise" else 5)

    candidates.sort(key=lambda x: (x[0], x[1], x[2]))
    anchor_node = None
    if anchor_override:
        ov_low = str(anchor_override).strip().lower()
        ov_nid = anchor_override if anchor_override in nodes else (nid_by_low.get(ov_low) or _lookup_acct_nid(ov_low))
        if ov_nid and ov_nid in nodes:
            anchor_node = nodes[ov_nid]
    if anchor_node is None and candidates:
        anchor_node = candidates[0][3]

    if anchor_node is None:
        return {
            "anchor_node": None, "anchor_obs_id": "", "nodes": nodes, "candidates": [],
            "nid_by_low": nid_by_low, "nid_by_bare_acct": nid_by_bare_acct,
            "nids_by_principal": nids_by_principal,
            "observations": observations, "links": [], "aliases": aliases_list,
            "obs_by_entity": obs_by_entity, "obs_entity_meta": obs_entity_meta,
            "compromised_hosts": compromised_hosts, "coverage": ev_cov,
            "witness_resolver": witness_resolver,
            "unlocked_post_lockout": unlocked_post_lockout,
        }

    # Build anchor root observation
    anc_nid = anchor_node["id"]
    anc_obs_id = f"ANCHOR:{anc_nid}"
    anc_t0 = anchor_node.get("t0")
    observations.append({
        "obs_id": anc_obs_id,
        "kind": "anchor",
        "subject_typ": anchor_node["typ"], "subject_val": anchor_node["label"],
        "target_typ": anchor_node["typ"], "target_val": anchor_node["label"],
        "source": "anchor",
        "time_kind": "point" if anc_t0 is not None else "unknown",
        "t0": anc_t0, "t1": anc_t0,
        "occurrences": [(anc_t0, anc_t0, 1)] if anc_t0 is not None else [],
        "clock_skew_s": 0.0,
        "session_id": "",
        "outcome": OUTCOME_EFFECT,
        "summary": f"Anchor {anchor_node['label']}",
    })
    obs_entity_meta[anc_obs_id] = {"from_nid": anc_nid, "to_nid": anc_nid, "label": anchor_node["label"], "episodes": []}

    links = causal_links(observations, obs_entity_meta, nodes, resolver, alias_map, anc_nid, anc_obs_id)

    return {
        "anchor_node": anchor_node,
        "anchor_obs_id": anc_obs_id,
        "nodes": nodes,
        "candidates": candidates,
        "nid_by_low": nid_by_low,
        "nid_by_bare_acct": nid_by_bare_acct,
        "nids_by_principal": nids_by_principal,
        "observations": observations,
        "links": links,
        "aliases": aliases_list,
        "obs_by_entity": obs_by_entity,
        "obs_entity_meta": obs_entity_meta,
        "compromised_hosts": compromised_hosts,
        "coverage": ev_cov,
        "witness_resolver": witness_resolver,
        "unlocked_post_lockout": unlocked_post_lockout,
    }
