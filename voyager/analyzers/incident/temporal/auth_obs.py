"""Logon observations of a case: per-event auth facts from the stored auth blocks (per host and per source IP,
split at lockouts by their exact witnesses), or account profile summaries when the case has no auth blocks."""
from __future__ import annotations

import bisect

from voyager.analyzers.incident.temporal.observations import _norm_session_id, _stable_obs_id
from voyager.analyzers.incident.temporal.principals import PrincipalResolver, classify_lockout_at
from voyager.analyzers.incident.temporal.vocab import (
    OUTCOME_EFFECT, OUTCOME_FAILED, OUTCOME_INFO, source_clock_skew_s,
)


def _preferred_spelling(new: str, cur: str) -> bool:
    """Whether `new` replaces `cur` as a merged stream's account spelling: qualified first, then the smaller one
    (order-independent)."""
    return ("\\" in new and "\\" not in cur) or (("\\" in new) == ("\\" in cur) and new < cur)


def auth_observations(
    db_scan: dict,
    account_profiles: list[dict] | None,
    *,
    has_auth_block: bool,
    resolver: PrincipalResolver,
    nodes: dict[str, dict],
    reg_node,
    add_obs,
    mark_host_comp,
    witness_resolver,
    lockouts_by_principal: dict[str, list[float]],
    reacts_by_principal: dict[str, list[tuple[float, str, str]]],
) -> tuple[list[dict], list[str]]:
    """Add the case's logon observations through `reg_node`/`add_obs`/`mark_host_comp` (the extraction's node and
    observation registry). Returns `(unlocked_post_lockout, read_errors)`: logons after a lifted lockout, and the
    errors of straddling buckets whose exact witnesses could not be read (kept out of enabling hops)."""
    read_errors: list[str] = []

    def _merge_buckets(dst: dict[int, list], src: dict[int, list]):
        for bid, b in src.items():
            cur = dst.get(bid)
            if cur is None:
                dst[bid] = b  # Both maps belong to this extraction; transfer the bucket, do not copy it.
            else:
                cur[2] += b[2]
                if b[0] < cur[0] or (b[0] == cur[0] and b[3] < cur[3]):
                    cur[0] = b[0]
                    cur[3] = b[3]
                if b[1] > cur[1] or (b[1] == cur[1] and b[4] < cur[4]):
                    cur[1] = b[1]
                    cur[4] = b[4]

    def _proof_refs_from_occs(occ_rows: list[tuple[float, float, int, str]]) -> tuple[dict, str]:
        """A preview of the proofs plus how many there are; every one stays enumerable in ev_obs_occ by obs_id."""
        prefs = sorted({o[3] for o in occ_rows if len(o) >= 4 and o[3]})
        shown = prefs[:16]
        return ({"proof_refs": shown, "proof_total": len(prefs), "proof_omitted": len(prefs) - len(shown)},
                prefs[0] if prefs else "")

    # 3a. Merge `auth_host` streams by canonical principal + SID + host + source + session + kind + outcome
    merged_host: dict[tuple, list] = {}
    for (_acct_l, _dom_l, sid_l, host_l, st_name, sess_l, ev_kind_l, ev_out), st in (db_scan.get("auth_host") or {}).items():
        bmap, acct_raw, dom_raw, host_raw, ev_k, sid_raw, sess_raw = st
        canon_p = resolver.resolve(acct_raw, domain=dom_raw, host=host_raw, sid=sid_raw)
        if not canon_p:
            continue
        mkey = (canon_p, sid_l, host_l, st_name, sess_l, ev_kind_l, ev_out)
        cur = merged_host.get(mkey)
        if cur is None:
            merged_host[mkey] = [bmap, acct_raw, dom_raw, host_raw, ev_k, sid_raw, sess_raw]
        else:
            _merge_buckets(cur[0], bmap)
            if _preferred_spelling(acct_raw, cur[1]):
                cur[1] = acct_raw

    # Per-principal sorted lockout / reactivation timestamps for exact per-witness lockout classification (B1)
    for _cp in lockouts_by_principal:
        lockouts_by_principal[_cp].sort()
    for _cp in reacts_by_principal:
        reacts_by_principal[_cp].sort(key=lambda x: x[0])
    _change_pts_by_principal: dict[str, list[float]] = {}
    for _cp, _lks in lockouts_by_principal.items():
        _pts = list(_lks)
        if _cp in reacts_by_principal:
            _pts.extend(r[0] for r in reacts_by_principal[_cp])
        _pts.sort()
        _change_pts_by_principal[_cp] = _pts
    unlocked_post_lockout: list[dict] = []

    def _classify_lockout_at(canon_p: str, t_ev: float):
        return classify_lockout_at(canon_p, t_ev, lockouts_by_principal, reacts_by_principal)

    def _has_change_point_in(canon_p: str, b0: float, b1: float) -> bool:
        pts = _change_pts_by_principal.get(canon_p)
        if not pts:
            return False
        i = bisect.bisect_left(pts, b0)
        return i < len(pts) and pts[i] <= b1

    for (canon_p, sid_l, host_l, st_name, sess_l, ev_kind_l, ev_out), st in sorted(merged_host.items()):
        bmap, acct_raw, dom_raw, host_raw, ev_k, sid_raw, sess_raw = st
        ordered_b = sorted(bmap.values(), key=lambda x: (x[0], x[1]))
        if not ordered_b:
            continue
        t_first = ordered_b[0][0]
        a_nid = reg_node("account", acct_raw, t0=t_first, domain=dom_raw, host=host_raw, sid=sid_raw)
        h_nid = reg_node("host", host_raw, t0=t_first)
        if not a_nid or not h_nid:
            continue
        has_lockouts = bool(ev_out == OUTCOME_EFFECT and canon_p in lockouts_by_principal)
        pre_occs: list[tuple[float, float, int, str]] = []
        post_occs: list[tuple[float, float, int, str]] = []
        unlocked_hits: list[tuple[float, tuple[float, str, str], float]] = []
        if has_lockouts:
            for b0, b1, bcnt, pmin, pmax in ordered_b:
                if b0 == b1 or not _has_change_point_in(canon_p, b0, b1):
                    cls, t_lk, r_info = _classify_lockout_at(canon_p, b0)
                    if cls == "compromise":
                        post_occs.append((b0, b1, bcnt, pmin))
                    else:
                        pre_occs.append((b0, b1, bcnt, pmin))
                        if cls == "unlocked" and t_lk is not None and r_info is not None:
                            unlocked_hits.append((t_lk, r_info, b0))
                else:
                    # Bucket straddles a lockout or reactivation: classify ACTUAL observed witnesses (NEVER guess!)
                    if bcnt == 2:
                        for et, epf in ((b0, pmin), (b1, pmax or pmin)):
                            cls, t_lk, r_info = _classify_lockout_at(canon_p, et)
                            if cls == "compromise":
                                post_occs.append((et, et, 1, epf))
                            else:
                                pre_occs.append((et, et, 1, epf))
                                if cls == "unlocked" and t_lk is not None and r_info is not None:
                                    unlocked_hits.append((t_lk, r_info, et))
                    else:
                        w_res = None
                        if witness_resolver is not None:
                            w_probe = {
                                "obs_id": f"STRADDLE:{canon_p}:{sid_l}:{host_l}:{st_name}:{sess_l}:{ev_k}:{b0}",
                                "kind": "kerberos" if ev_k == "kerberos" else "logon",
                                "event_kind": ev_k,
                                "outcome": ev_out, "source": st_name, "session_id": sess_raw,
                                "sid": sid_raw, "domain": dom_raw, "host": host_raw,
                                "subject_typ": "account", "subject_val": acct_raw,
                                "target_typ": "host", "target_val": host_raw,
                            }
                            w_res = witness_resolver.resolve_events(w_probe, b0, b1)
                        if w_res is None or w_res.get("incomplete") or not w_res.get("events"):
                            # Cannot read exact witnesses -> NEVER guess; mark coverage failed & keep out of enabling hops!
                            read_errors.append(
                                (w_res or {}).get("error")
                                or "stored evidence could not be fully read (straddling lockout bucket)"
                            )
                            continue
                        evs = w_res["events"]
                        pre_ev = []
                        post_ev = []
                        for et, epf in evs:
                            cls, t_lk, r_info = _classify_lockout_at(canon_p, et)
                            if cls == "compromise":
                                post_ev.append((et, epf))
                            else:
                                pre_ev.append((et, epf))
                                if cls == "unlocked" and t_lk is not None and r_info is not None:
                                    unlocked_hits.append((t_lk, r_info, et))
                        if pre_ev:
                            p0, p1 = pre_ev[0][0], pre_ev[-1][0]
                            p_ref = min(epf for et, epf in pre_ev if et == p0)
                            pre_occs.append((p0, p1, len(pre_ev), p_ref))
                        if post_ev:
                            q0, q1 = post_ev[0][0], post_ev[-1][0]
                            q_ref = min(epf for et, epf in post_ev if et == q0)
                            post_occs.append((q0, q1, len(post_ev), q_ref))
        else:
            pre_occs = [(b0, b1, bcnt, pmin) for b0, b1, bcnt, pmin, _pmax in ordered_b]

        base_kind = "kerberos" if ev_k == "kerberos" else "logon"
        if pre_occs:
            prefs, min_pref = _proof_refs_from_occs(pre_occs)
            oid_pre = _stable_obs_id(
                "AUTH", canon_p, sid_l, host_l, st_name, sess_l, ev_kind_l, ev_out, base_kind, min_pref,
            )
            add_obs({
                "obs_id": oid_pre,
                "kind": base_kind,
                "event_kind": ev_k,
                "subject_typ": "account", "subject_val": nodes[a_nid]["label"],
                "target_typ": "host", "target_val": host_raw,
                "domain": dom_raw, "host": host_raw, "sid": sid_raw,
                "source": st_name,
                "time_kind": "recurring",
                "t0": pre_occs[0][0], "t1": pre_occs[-1][1],
                "occurrences": pre_occs,
                **prefs,
                "clock_skew_s": source_clock_skew_s(st_name),
                "session_id": sess_raw,
                "outcome": ev_out,
                "summary": f"Logged onto {host_raw}" if ev_out == OUTCOME_EFFECT else f"Failed logon on {host_raw}",
            }, from_nid=a_nid, to_nid=h_nid)
            for t_lk, (tr, rk, roid), t_ok in unlocked_hits:
                unlocked_post_lockout.append({
                    "account": nodes[a_nid]["label"],
                    "principal": canon_p,
                    "host": host_raw,
                    "source": st_name,
                    "t_lock": t_lk,
                    "t_unlock": tr,
                    "t_ok": t_ok,
                    "kind": rk,
                    "logon_obs_id": oid_pre,
                    "react_obs_id": roid,
                })
        if post_occs:
            # Mark ONLY this specific host compromised at its ACTUAL post-lockout success timestamp!
            mark_host_comp(host_raw, post_occs[0][0])
            prefs, min_pref = _proof_refs_from_occs(post_occs)
            oid_post = _stable_obs_id(
                "AUTH", canon_p, sid_l, host_l, st_name, sess_l, ev_kind_l, ev_out, "compromise_logon", min_pref,
            )
            add_obs({
                "obs_id": oid_post,
                "kind": "compromise_logon",
                "event_kind": ev_k,
                "subject_typ": "account", "subject_val": nodes[a_nid]["label"],
                "target_typ": "host", "target_val": host_raw,
                "domain": dom_raw, "host": host_raw, "sid": sid_raw,
                "source": st_name,
                "time_kind": "recurring",
                "t0": post_occs[0][0], "t1": post_occs[-1][1],
                "occurrences": post_occs,
                **prefs,
                "clock_skew_s": source_clock_skew_s(st_name),
                "session_id": sess_raw,
                "outcome": ev_out,
                "summary": "Logon after lockout",
            }, from_nid=a_nid, to_nid=h_nid)

    # 3b. Uncapped per-IP `auth_src` streams (NEVER capped at top_sources[:10], exact per-IP outcome!)
    merged_src: dict[tuple, list] = {}
    for (sip_l, _acct_l, _dom_l, sid_l, st_name, sess_l, ev_kind_l, ev_out), sst in (db_scan.get("auth_src") or {}).items():
        bmap, sip_raw, acct_raw, dom_raw, ev_k, sid_raw, sess_raw = sst
        canon_p = resolver.resolve(acct_raw, domain=dom_raw, sid=sid_raw)
        if not canon_p:
            continue
        mkey = (sip_l, canon_p, sid_l, st_name, sess_l, ev_kind_l, ev_out)
        cur = merged_src.get(mkey)
        if cur is None:
            merged_src[mkey] = [bmap, sip_raw, acct_raw, dom_raw, ev_k, sid_raw, sess_raw]
        else:
            _merge_buckets(cur[0], bmap)
            if _preferred_spelling(acct_raw, cur[2]):
                cur[2] = acct_raw

    for (sip_l, canon_p, sid_l, st_name, sess_l, ev_kind_l, ev_out), sst in sorted(merged_src.items()):
        bmap, sip_raw, acct_raw, dom_raw, ev_k, sid_raw, sess_raw = sst
        ordered_b = sorted(bmap.values(), key=lambda x: (x[0], x[1]))
        if not ordered_b:
            continue
        t_first = ordered_b[0][0]
        ip_nid = reg_node("ip", sip_raw, t0=t_first)
        a_nid = reg_node("account", acct_raw, t0=t_first, domain=dom_raw, sid=sid_raw)
        if not ip_nid or not a_nid:
            continue
        src_occs = [(b0, b1, bcnt, pmin) for b0, b1, bcnt, pmin, _pmax in ordered_b]
        total_cnt = sum(b[2] for b in src_occs)
        prefs, min_pref = _proof_refs_from_occs(src_occs)
        oid_src = _stable_obs_id(
            "AUTH_SRC", sip_l, canon_p, sid_l, st_name, sess_l, ev_kind_l, ev_out, min_pref,
        )
        add_obs({
            "obs_id": oid_src,
            "kind": "logon_source",
            "event_kind": ev_k,
            "subject_typ": "ip", "subject_val": sip_raw,
            "target_typ": "account", "target_val": nodes[a_nid]["label"],
            "domain": dom_raw, "host": "", "sid": sid_raw,
            "source": st_name,
            "time_kind": "recurring",
            "t0": src_occs[0][0], "t1": src_occs[-1][1],
            "occurrences": src_occs,
            **prefs,
            "clock_skew_s": source_clock_skew_s(st_name),
            "session_id": sess_raw,
            "outcome": ev_out,
            "summary": f"Logon source IP ({total_cnt}×)" if ev_out == OUTCOME_EFFECT else f"Failed logon source IP ({total_cnt}×)",
        }, from_nid=ip_nid, to_nid=a_nid)

    # 3c. Fallback ONLY when `auth_block` is absent (summary fixtures without mapper.db):
    #     NEVER promote profile-wide flags (`p.after_lock`, `p.is_compromised`) onto unrelated targets,
    #     and NEVER invent timestamps/outcomes for summary-only `top_sources` or undated targets!
    if not has_auth_block:
        for p in (account_profiles or ()):
            acct = str(p.get("account") or "").strip()
            p_doms = [str(d).strip() for d in (p.get("domains") or ()) if str(d or "").strip()]
            p_dom = p_doms[0] if len(p_doms) == 1 else ""
            p_sid = str(p.get("sid") or "").strip()
            first_t = p.get("first_t") if p.get("first_t") is not None else p.get("first")
            src_p = ""
            tsts = p.get("top_sourcetypes") or ()
            if tsts and isinstance(tsts[0], (list, tuple)) and tsts[0]:
                src_p = str(tsts[0][0])
            src_p = src_p or "auth · log"
            p_tgts = list(p.get("targets") or ())
            p_default_host = str(p_tgts[0].get("host") or p_tgts[0].get("target") or "").strip() if len(p_tgts) == 1 else ""
            a_nid_default = reg_node("account", acct, t0=first_t, domain=p_dom, host=p_default_host, sid=p_sid)
            for t in p_tgts:
                host = str(t.get("host") or t.get("target") or "").strip()
                if not host:
                    continue
                t_raw_t0 = t.get("t0")
                a_nid = reg_node("account", acct, t0=t_raw_t0 if t_raw_t0 is not None else first_t,
                                 domain=p_dom, host=host, sid=p_sid)
                h_nid = reg_node("host", host, t0=t_raw_t0)
                if not a_nid or not h_nid:
                    continue
                canon_p = nodes[a_nid]["principal"]
                ok_n = int(t.get("ok") or 0)
                after_lk = bool(t.get("after_lock"))
                t_src = str(t.get("source") or src_p)
                t_sess = _norm_session_id(t.get("session_id"))
                if t_raw_t0 is None and not t.get("occurrences"):
                    # Summary-only item with unknown time -> canvas context only (never enables/orders!)
                    oid_pl = _stable_obs_id("PROF_LOGON", canon_p, host.lower(), t_src, t_sess, "context", "unknown")
                    add_obs({
                        "obs_id": oid_pl,
                        "kind": "context",
                        "subject_typ": "account", "subject_val": nodes[a_nid]["label"],
                        "target_typ": "host", "target_val": host,
                        "domain": p_dom, "host": host, "sid": p_sid,
                        "source": t_src,
                        "time_kind": "unknown",
                        "t0": None, "t1": None,
                        "occurrences": [],
                        "proof_refs": [],
                        "clock_skew_s": float(t["clock_skew_s"]) if t.get("clock_skew_s") is not None else source_clock_skew_s(t_src),
                        "session_id": t_sess,
                        "outcome": OUTCOME_INFO,
                        "summary": f"Summary target ({ok_n} OK)",
                    }, from_nid=a_nid, to_nid=h_nid)
                    continue
                ev_out = OUTCOME_EFFECT if (ok_n > 0 or after_lk) else OUTCOME_FAILED
                # Per-target `after_lock` ONLY — never bleed profile-wide `p.after_lock` or `p.is_compromised`!
                is_comp = bool(after_lk and ev_out == OUTCOME_EFFECT)
                occs = list(t.get("occurrences") or ())
                t0_v = float(t_raw_t0) if t_raw_t0 is not None else float(occs[0][0])
                t1_v = float(t["t1"]) if t.get("t1") is not None else (float(occs[-1][1]) if occs else t0_v)
                if is_comp:
                    mark_host_comp(host, t0_v)
                lbl_l = ("Logon after lockout" if after_lk else
                         (f"Logon ({ok_n} OK, {t.get('bad', 0)} fail)" if (t.get("locked") or t.get("bad"))
                          else f"Logged onto ({ok_n} OK)"))
                if not occs:
                    occs = [(t0_v, t1_v, max(1, ok_n))]
                obs_k = "compromise_logon" if is_comp else "logon"
                oid_pl = _stable_obs_id("PROF_LOGON", canon_p, host.lower(), t_src, t_sess, obs_k, ev_out, f"{t0_v:.3f}")
                add_obs({
                    "obs_id": oid_pl,
                    "kind": obs_k,
                    "subject_typ": "account", "subject_val": nodes[a_nid]["label"],
                    "target_typ": "host", "target_val": host,
                    "domain": p_dom, "host": host, "sid": p_sid,
                    "source": t_src,
                    "time_kind": "recurring" if len(occs) > 1 else "point",
                    "t0": t0_v, "t1": t1_v,
                    "occurrences": occs,
                    "proof_refs": [],
                    "clock_skew_s": float(t["clock_skew_s"]) if t.get("clock_skew_s") is not None else source_clock_skew_s(t_src),
                    "session_id": t_sess,
                    "outcome": ev_out,
                    "summary": lbl_l,
                }, from_nid=a_nid, to_nid=h_nid)
            # Summary-only `top_sources` (no per-IP timestamp or per-IP outcome): ALWAYS context / unknown / info!
            if a_nid_default:
                canon_d = nodes[a_nid_default]["principal"]
                for src_pair in (p.get("top_sources") or ()):
                    src_s = src_pair[0] if isinstance(src_pair, (list, tuple)) else src_pair
                    cnt = src_pair[1] if isinstance(src_pair, (list, tuple)) and len(src_pair) > 1 else 1
                    sip = str(src_s or "").split(" ", 1)[0].strip()
                    if sip and any(ch.isdigit() for ch in sip):
                        ip_nid = reg_node("ip", sip)
                        if ip_nid:
                            oid_ps = _stable_obs_id("PROF_SRC", sip.lower(), canon_d, src_p)
                            add_obs({
                                "obs_id": oid_ps,
                                "kind": "context",
                                "subject_typ": "ip", "subject_val": sip,
                                "target_typ": "account", "target_val": nodes[a_nid_default]["label"],
                                "domain": p_dom, "host": p_default_host, "sid": p_sid,
                                "source": src_p,
                                "time_kind": "unknown",
                                "t0": None, "t1": None,
                                "occurrences": [],
                                "proof_refs": [],
                                "clock_skew_s": source_clock_skew_s(src_p),
                                "session_id": "",
                                "outcome": OUTCOME_INFO,
                                "summary": f"Logon source IP summary ({cnt}×)",
                            }, from_nid=ip_nid, to_nid=a_nid_default)

    return unlocked_post_lockout, read_errors
