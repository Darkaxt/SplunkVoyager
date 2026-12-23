"""Causal behaviour profiling: which (entity, target, minute) to profile, and each one's regime from strictly earlier
bins (`ev_behaviour` rows, episode context, supporting facts)."""
from __future__ import annotations

import bisect
import functools
import json
from collections import defaultdict

from voyager import kinds
from voyager.analyzers.incident.behaviour.bins import _is_periodic_bins, _sparse_median_mad
from voyager.analyzers.incident.behaviour.origins import _stable_id
from voyager.analyzers.incident.behaviour.thresholds import (
    BASELINE_MIN_PRIOR_BINS,
    BASELINE_MIN_PRIOR_SPAN_S,
    COMMUNITY_MIN_SHARED_NEIGHBOURS,
    HUB_MIN_PRIOR_NEIGHBOURS,
    RARE_MAD_MULTIPLIER,
    RARE_PEER_MIN_COUNT,
    RATE_MAD_MULTIPLIER,
    RATE_MIN_PRIOR_WINDOWS,
    ROLE_CHANGE_MIN_PRIOR_EVENTS,
)
from voyager.analyzers.incident.behaviour.wording import _human_interval, _plain_behaviour_sentence


def collect_queries(observations: list[dict], steps: list[dict], episodes_list: list[dict],
                    post_reset_uses: list[dict]) -> dict:
    """The bounded profiling targets (from episodes and causal observations, one per subject, target and minute) and
    the entities, pairs and cutoffs the bin scan must read for them and for hub, chain and post-reset checks."""
    beh_queries: list[tuple[str, str, str, str, float, float, str, tuple[str, ...], str]] = []
    seen_bq: set[tuple[str, str, str, str, int]] = set()
    active_lows: set[str] = set()
    active_pairs: set[tuple[str, str]] = set()
    cutoffs: list[int] = []

    def _add_bq(
        e_typ: str,
        e_val: str,
        t_typ: str,
        t_val: str,
        t_v,
        ep_ref: str = "",
        *,
        dur_s: float = 60.0,
        kind_sigs: tuple[str, ...] = (),
        src_scope: str = "",
    ):
        ev = str(e_val or "").strip()
        tv = str(t_val or "").strip()
        if not ev or t_v is None:
            return
        ft = float(t_v)
        b_cut = int(ft // 60) * 60
        k = (e_typ.lower(), ev.lower(), t_typ.lower(), tv.lower(), b_cut)
        if k in seen_bq:
            return
        seen_bq.add(k)
        beh_queries.append((
            e_typ.lower(), ev, t_typ.lower(), tv, ft, max(60.0, float(dur_s or 60.0)),
            ep_ref, kind_sigs, str(src_scope or "").strip(),
        ))
        el_k = ev.lower()
        active_lows.add(el_k)
        if tv:
            tl_k = tv.lower()
            active_lows.add(tl_k)
            if el_k != tl_k:
                active_pairs.add((el_k, tl_k) if el_k < tl_k else (tl_k, el_k))
        cutoffs.append(b_cut)

    # Queries from episodes (keeps inline episode behavioural context exact and bounded)
    ep_group_by_id: dict[str, int | None] = {}
    for ep_o in episodes_list:
        ep_id = str(ep_o.get("id") or ep_o.get("n") or "")
        if ep_id:
            ep_group_by_id[ep_id] = ep_o.get("group")
        ep_t = ep_o.get("t")
        if ep_t is None:
            continue
        ep_t1 = ep_o.get("t1")
        ep_dur = max(60.0, float(ep_t1) - float(ep_t)) if ep_t1 is not None else 60.0
        k_sigs_raw = list(ep_o.get("kind_sigs") or ())
        if not k_sigs_raw and isinstance(ep_o.get("kinds"), list):
            for ki in ep_o["kinds"]:
                if isinstance(ki, dict) and ki.get("sig"):
                    k_sigs_raw.append(str(ki["sig"]))
        k_sigs = tuple(dict.fromkeys(kinds.same(str(x)) for x in k_sigs_raw if x))
        ep_hosts = [str(h).strip() for h in (ep_o.get("hosts") or ()) if str(h or "").strip()]
        ep_keys = [str(k).strip() for k in (ep_o.get("key_entities") or ()) if str(k or "").strip()]
        ep_src = str(ep_o.get("source") or "").strip()
        # Ensure all hosts & IPs referenced by episodes are in active_lows for hub neighbour checks
        for h_x in ep_hosts:
            active_lows.add(h_x.lower())
        for ent_x in (ep_o.get("ents") or ()):
            if isinstance(ent_x, dict) and ent_x.get("value"):
                active_lows.add(str(ent_x["value"]).strip().lower())
        # A17: avoid Cartesian product when multiple keys & multiple hosts appear on one episode;
        # pair observed (entity, host) from events when available, else only pair unambiguous 1:N / N:1.
        if ep_keys and ep_hosts and (len(ep_keys) == 1 or len(ep_hosts) == 1):
            for k_ep in ep_keys:
                for h_ep in ep_hosts:
                    _add_bq("entity", k_ep, "host", h_ep, ep_t, ep_id, dur_s=ep_dur, kind_sigs=k_sigs, src_scope=ep_src)
        elif ep_keys and ep_hosts:
            seen_ep_p: set[tuple[str, str]] = set()
            for ev in ep_o.get("events") or ():
                if not isinstance(ev, (list, tuple)) or len(ev) < 5:
                    continue
                ev_h = str(ev[1] or "").strip()
                flds = ev[4] if isinstance(ev[4], dict) else {}
                ev_a = str(flds.get("target_user") or flds.get("subject_user") or flds.get("src_ip") or "").strip()
                if ev_a and ev_h and (ev_a.lower(), ev_h.lower()) not in seen_ep_p:
                    seen_ep_p.add((ev_a.lower(), ev_h.lower()))
                    _add_bq("entity", ev_a, "host", ev_h, ep_t, ep_id, dur_s=ep_dur, kind_sigs=k_sigs, src_scope=ep_src)
            if not seen_ep_p:
                for k_ep in ep_keys:
                    _add_bq("entity", k_ep, "", "", ep_t, ep_id, dur_s=ep_dur, kind_sigs=k_sigs, src_scope=ep_src)
        elif len(ep_hosts) == 1:
            _add_bq("host", ep_hosts[0], "host", ep_hosts[0], ep_t, ep_id, dur_s=ep_dur, kind_sigs=k_sigs, src_scope=ep_src)
        elif ep_keys:
            for k_ep in ep_keys:
                _add_bq("entity", k_ep, "", "", ep_t, ep_id, dur_s=ep_dur, kind_sigs=k_sigs, src_scope=ep_src)

    # Also ensure hosts & IPs on steps are in active_lows for hub neighbour checks before chain linking
    for st in steps:
        f_s = st.get("f") or {}
        st_t0 = f_s.get("t0")
        if st_t0 is not None:
            cutoffs.append(int(float(st_t0) // 60) * 60)
        for h_x in list(st.get("hosts") or ()) + list(f_s.get("hosts") or ()):
            if h_x:
                active_lows.add(str(h_x).strip().lower())
        for addr_x in (f_s.get("addresses") or ()):
            if addr_x:
                active_lows.add(str(addr_x).strip().lower())
        for ek in (st.get("ents") or ()):
            if isinstance(ek, (list, tuple)) and len(ek) == 2 and ek[1]:
                active_lows.add(str(ek[1]).strip().lower())

    # Queries from causal/key observations (bounded deduplicated set by (subject, target, minute_bin))
    seen_obs_pair: set[tuple[str, str]] = set()
    for o in observations:
        ok = str(o.get("kind") or "").lower()
        if ok in ("anchor", "context"):
            continue
        t_v = o.get("t0")
        if t_v is None:
            continue
        t1_v = o.get("t1")
        o_dur = max(60.0, float(t1_v) - float(t_v)) if t1_v is not None else 60.0
        st_v = str(o.get("subject_typ") or "").lower()
        sv = str(o.get("subject_val") or "").strip()
        tt_v = str(o.get("target_typ") or "").lower()
        tv = str(o.get("target_val") or "").strip()
        if o.get("host"):
            active_lows.add(str(o["host"]).strip().lower())
        if not sv:
            continue
        pk = (sv.lower(), tv.lower())
        if ok in ("compromise_logon", "exploit", "execution", "cred_exposed", "revocation", "reactivation") or pk not in seen_obs_pair:
            seen_obs_pair.add(pk)
            _add_bq(st_v or "entity", sv, tt_v, tv, t_v, "", dur_s=o_dur, src_scope=str(o.get("source") or ""))

    # Also ensure post-reset accounts/hosts are in active_lows and cutoffs so prior-only history is checked!
    for pru in post_reset_uses:
        for p_ent in (pru.get("account"), pru.get("principal")):
            if p_ent:
                active_lows.add(str(p_ent).strip().lower())
        for ph in (pru.get("target_hosts") or ()):
            if ph:
                active_lows.add(str(ph).strip().lower())
        if pru.get("reset_at") is not None:
            cutoffs.append(int(float(pru["reset_at"]) // 60) * 60)
        if pru.get("used_at") is not None:
            cutoffs.append(int(float(pru["used_at"]) // 60) * 60)
    return {"queries": beh_queries, "active_lows": active_lows, "active_pairs": active_pairs, "cutoffs": cutoffs,
            "ep_group_by_id": ep_group_by_id}


def profile_queries(beh_queries: list[tuple], bin_scan: dict, compromised_hosts: dict[str, float]) -> dict:
    """Each query's regime and plain sentence from bins strictly before its minute (zero look-ahead)."""
    act_ent_bins = bin_scan["active_ent_bins"]
    entity_real_typ = bin_scan.get("entity_real_typ") or {}
    peer_stats = bin_scan["peer_stats"]
    co_first = bin_scan["co_first_bin"]
    co_pair_bins = bin_scan["co_pair_bins"]
    dir_src_first = bin_scan["dir_src_first"]
    dir_dst_first = bin_scan["dir_dst_first"]
    dir_dst_counts = bin_scan["dir_dst_counts"]
    dir_pair_bins = bin_scan["dir_pair_bins"]
    sequence_flags = bin_scan["sequence_flags"]

    bins_of: dict[str, list[tuple[str, dict[int, int]]]] = {}
    for (kt, kl), bmap in act_ent_bins.items():
        bins_of.setdefault(kl, []).append((kt, bmap))

    @functools.lru_cache(maxsize=None)
    def neighbour_times(low):
        return sorted(co_first.get(low, {}).values())

    def neighbours_before(low, cut):
        """How many other values were seen with this one before a time."""
        return bisect.bisect_left(neighbour_times(low), cut)

    @functools.lru_cache(maxsize=None)
    def received(low):
        """The times of the events sent to a value, and how many there were up to each."""
        times, total = [], [0]
        for b_x, n in sorted(dir_dst_counts.get(low, {}).items()):
            times.append(b_x)
            total.append(total[-1] + n)
        return times, total

    beh_rows: list[dict] = []
    episode_context: dict[str, str] = {}
    periodic_entities: set[str] = set()
    # Structured per-query supporting facts so each chain carries ONLY its own facts (zero global pooling!)
    beh_fact_records: list[dict] = []

    for i, (e_typ, e_val, t_typ, t_val, ft, dur_s, ep_ref, _, _) in enumerate(beh_queries):
        b_cut = int(ft // 60) * 60
        el = e_val.lower()
        tl = t_val.lower()

        # Gather strictly-prior bins (b < b_cut!) for primary entity (and target host if present)
        prior_map: dict[int, int] = {}
        for kt, bmap in bins_of.get(el, ()):
            if e_typ in ("entity", "") or kt == e_typ:
                for bi, ni in bmap.items():
                    if bi < b_cut:
                        prior_map[bi] = prior_map.get(bi, 0) + ni
        prior_bins_sorted = sorted(prior_map.keys())
        prior_bins_n = len(prior_bins_sorted)
        prior_span_s = float(b_cut - prior_bins_sorted[0]) if prior_bins_sorted else 0.0
        has_baseline = (prior_bins_n >= BASELINE_MIN_PRIOR_BINS and prior_span_s >= BASELINE_MIN_PRIOR_SPAN_S)
        is_novel = (prior_bins_n == 0)

        # Pair novelty & community strictly before b_cut!
        is_novel_pair = False
        cross_community = False
        if tl and tl != el:
            n_e, n_t = neighbours_before(el, b_cut), neighbours_before(tl, b_cut)
            if n_e or n_t:
                is_novel_pair = not co_first.get(el, {}).get(tl, b_cut) < b_cut
                if is_novel_pair and n_e >= COMMUNITY_MIN_SHARED_NEIGHBOURS and n_t >= COMMUNITY_MIN_SHARED_NEIGHBOURS:
                    few, many = sorted((co_first[el], co_first[tl]), key=len)
                    shared = sum(1 for nb, fb in few.items() if fb < b_cut and many.get(nb, b_cut) < b_cut)
                    if shared < COMMUNITY_MIN_SHARED_NEIGHBOURS:
                        cross_community = True
            elif has_baseline:
                is_novel_pair = True

        # Periodic cadence strictly from prior bins before b_cut
        is_periodic, med_gap_s = _is_periodic_bins(prior_bins_sorted)
        if is_periodic:
            periodic_entities.add(el)
            tgt_part = f" on {t_val}" if (t_val and tl != el) else ""
            gap_part = f" (about {_human_interval(med_gap_s)})" if med_gap_s > 0 else ""
            beh_fact_records.append({
                "ep_ref": ep_ref,
                "e_low": el,
                "t_low": tl,
                "e_val": e_val,
                "kind": "periodic",
                "text": f"{e_val}{tgt_part} matches an established repeating schedule{gap_part}",
            })

        # Peer comparison strictly before b_cut using the entity's real type from ent_bin (Minor 2)
        real_typ = entity_real_typ.get(el, "") if e_typ in ("entity", "") else e_typ
        p_typ = real_typ if (real_typ and (real_typ, b_cut) in peer_stats) else ""
        p_cnt, p_med, p_mad = peer_stats.get((p_typ, b_cut), (0, 0.0, 0.0)) if p_typ else (0, 0.0, 0.0)
        prior_total = float(sum(prior_map.values()))
        is_rare = False
        if p_cnt >= RARE_PEER_MIN_COUNT and prior_total > (p_med + RARE_MAD_MULTIPLIER * max(p_mad, 1.0)):
            is_rare = True

        # 3a. Role change strictly from prior canonical directional bins (`dir_bin`, b < b_cut) — NEVER reporting host!
        role_change = False
        role_measured = False
        if tl and tl != el:
            prior_src_tgts = any(fb < b_cut for fb in dir_src_first.get(el, {}).values())
            prior_dst_srcs = any(fb < b_cut for fb in dir_dst_first.get(el, {}).values())
            got_t, got_n = received(el)
            prior_dst_ev_n = got_n[bisect.bisect_left(got_t, b_cut)]
            if prior_src_tgts or prior_dst_srcs:
                role_measured = True
            # Destination-only -> initiator flip (canonical src/dst role fields only)
            if prior_dst_srcs and not prior_src_tgts and prior_dst_ev_n >= ROLE_CHANGE_MIN_PRIOR_EVENTS:
                role_change = True

        # 3b. The ordered history was evaluated at this exact query's cutoff during the scan.
        seq_measured, novel_transition = sequence_flags.get(i, (False, False))

        # 3c. Relationship rate: count in [cut - W, cut) against same-length windows before it (W >= 60 s)
        rate_change = False
        W_s = max(60, int(((max(0.0, dur_s) + 59.0) // 60.0) * 60))
        if tl and tl != el:
            pk_r = (el, tl) if el < tl else (tl, el)
            rel_bins = co_pair_bins.get(pk_r) or dir_pair_bins.get(pk_r) or {}
        else:
            rel_bins = prior_map
        if rel_bins:
            curr_w_cnt = sum(ni for bi, ni in rel_bins.items() if (b_cut - W_s) <= bi < b_cut)
            prior_w_counts: dict[int, int] = defaultdict(int)
            min_prior_b = None
            for bi, ni in rel_bins.items():
                if bi < b_cut - W_s and ni > 0:
                    w_idx = (b_cut - W_s - 1 - bi) // W_s
                    prior_w_counts[w_idx] += ni
                    if min_prior_b is None or bi < min_prior_b:
                        min_prior_b = bi
            if min_prior_b is not None:
                total_prior_w = (b_cut - W_s - 1 - min_prior_b) // W_s + 1
                if total_prior_w >= RATE_MIN_PRIOR_WINDOWS:
                    med_r, mad_r = _sparse_median_mad(list(prior_w_counts.values()), total_prior_w)
                    if curr_w_cnt > (med_r + RATE_MAD_MULTIPLIER * max(mad_r, 1.0)) and curr_w_cnt >= max(3.0, 2.0 * med_r):
                        rate_change = True

        if role_change:
            beh_fact_records.append({
                "ep_ref": ep_ref, "e_low": el, "t_low": tl, "e_val": e_val, "kind": "role",
                "text": f"{e_val} acted in a new role compared with earlier activity",
            })
        if novel_transition:
            beh_fact_records.append({
                "ep_ref": ep_ref, "e_low": el, "t_low": tl, "e_val": e_val, "kind": "sequence",
                "text": f"{e_val} followed an event sequence not seen before",
            })
        if rate_change:
            beh_fact_records.append({
                "ep_ref": ep_ref, "e_low": el, "t_low": tl, "e_val": e_val, "kind": "rate",
                "text": f"{e_val} showed a sudden rate change compared with earlier windows",
            })

        # Hub regime check (Adjustment #1: a hub WITH a prior compromise before ft is NOT 'shared_infra'!)
        target_prior_nbs = neighbours_before(tl or el, b_cut)
        target_comp_t = compromised_hosts.get(tl) if tl else compromised_hosts.get(el)
        has_prior_comp = (target_comp_t is not None and target_comp_t < ft)
        if target_prior_nbs >= HUB_MIN_PRIOR_NEIGHBOURS:
            regime = "compromised_hub" if has_prior_comp else "shared_infra"
        elif role_change:
            regime = "role_change"
        elif novel_transition:
            regime = "novel_sequence"
        elif rate_change:
            regime = "rate_change"
        elif not has_baseline:
            regime = "insufficient_baseline"
        elif is_periodic:
            regime = "periodic_cadence"
        elif is_rare:
            regime = "rare_volume"
        elif cross_community:
            regime = "cross_community"
        elif is_novel or is_novel_pair:
            regime = "novel"
        else:
            regime = "steady"

        plain_s = _plain_behaviour_sentence(
            entity_typ=e_typ, target_typ=t_typ, regime=regime, has_baseline=has_baseline,
            is_novel=is_novel, is_novel_pair=is_novel_pair, is_rare=is_rare,
            is_periodic=is_periodic, periodic_gap_s=med_gap_s, cross_community=cross_community,
            role_change=role_change, novel_transition=novel_transition, rate_change=rate_change,
        )
        beh_id = _stable_id("BEH", e_typ, el, t_typ, tl, b_cut)
        beh_rows.append({
            "beh_id": beh_id,
            "entity_typ": e_typ,
            "entity_val": e_val,
            "target_typ": t_typ,
            "target_val": t_val,
            "t": ft,
            "regime": regime,
            "prior_bins": prior_bins_n,
            "prior_span_s": prior_span_s,
            "peer_count": p_cnt,
            "is_novel": 1 if (is_novel or is_novel_pair) else 0,
            "is_rare": 1 if is_rare else 0,
            "is_periodic": 1 if is_periodic else 0,
            "cross_community": 1 if cross_community else 0,
            "plain_summary": plain_s,
            "meta_json": json.dumps({
                "ep_ref": ep_ref,
                "has_baseline": has_baseline,
                "is_novel_pair": is_novel_pair,
                "prior_neighbours": target_prior_nbs,
                "has_prior_compromise": has_prior_comp,
                "role_change": role_change,
                "role_measured": role_measured,
                "novel_transition": novel_transition,
                "sequence_measured": seq_measured,
                "rate_change": rate_change,
                "window_s": W_s,
            }, sort_keys=True),
        })
        if ep_ref and ep_ref not in episode_context and (
            regime != "insufficient_baseline" or role_change or novel_transition or rate_change
        ):
            episode_context[ep_ref] = plain_s
    return {"rows": beh_rows, "episode_context": episode_context, "periodic_entities": periodic_entities,
            "facts": beh_fact_records}
