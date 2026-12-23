"""Effects and chains: unlocks after lockouts, canonical principals per episode, effect origins (each counted once),
the gated hop context, post-reset weighing and witnessed time-respecting chains (no union-find over edges)."""
from __future__ import annotations

import functools
import heapq
from collections import defaultdict
from itertools import chain as itertools_chain

from voyager.analyzers.incident import temporal
from voyager.analyzers.incident.behaviour.bins import _is_periodic_bins
from voyager.analyzers.incident.behaviour.origins import _independent_source_id
from voyager.analyzers.incident.behaviour.thresholds import HUB_MIN_PRIOR_NEIGHBOURS


def compromised_hosts_of(ctx: dict, observations: list[dict]) -> dict[str, float]:
    """Host -> earliest compromise time: the caller's, then the earliest compromise observation of each host."""
    compromised_hosts = {
        str(k).strip().lower(): float(v)
        for k, v in (ctx.get("compromised_hosts") or {}).items()
        if k and v is not None
    }
    # Also incorporate earliest compromise observation timestamps from ev_model
    for o in observations:
        ok_l = str(o.get("kind") or "").lower()
        if ok_l in temporal._COMPROMISE_KINDS and str(o.get("outcome") or "").lower() in (temporal.OUTCOME_EFFECT, "success") and o.get("t0") is not None:
            ot = float(o["t0"])
            for tk, vk in (("target_typ", "target_val"), ("subject_typ", "subject_val")):
                if str(o.get(tk) or "").lower() in ("host", "domain", "site") and o.get(vk):
                    hl = str(o[vk]).strip().lower()
                    if hl not in compromised_hosts or ot < compromised_hosts[hl]:
                        compromised_hosts[hl] = ot
    return compromised_hosts


def unlocked_after_lockout(inference: dict, observations: list[dict]) -> list[dict]:
    """Stage C's per-witness, PrincipalResolver-scoped unlocked post-lockout records (B1). Only when called without
    Stage C inference, fall back strictly by exact principal and per-occurrence timestamps (never bare rsplit)."""
    unlocked_post_lockout: list[dict] = []
    if "unlocked_post_lockout" in inference:
        unlocked_post_lockout = list(inference.get("unlocked_post_lockout") or ())
    else:
        lockouts_by_prin: dict[str, list[float]] = defaultdict(list)
        reactivations_by_prin: dict[str, list[tuple[float, str, str]]] = defaultdict(list)
        for o in observations:
            ok = str(o.get("kind") or "").lower()
            if o.get("t0") is None:
                continue
            ot = float(o["t0"])
            prin = str(o.get("subject_val") or "").strip().lower()
            if not prin:
                continue
            rk = str(o.get("revocation_kind") or "").lower()
            if ok == "revocation" and rk == "account_lockout":
                lockouts_by_prin[prin].append(ot)
            elif ok == "reactivation" or rk in temporal._REACTIVATION_KINDS:
                reactivations_by_prin[prin].append((ot, rk or "account_unlocked", str(o.get("obs_id") or "")))
        for k_p in lockouts_by_prin:
            lockouts_by_prin[k_p].sort()
        for k_p in reactivations_by_prin:
            reactivations_by_prin[k_p].sort()
        for o in observations:
            if str(o.get("kind") or "").lower() != "compromise_logon":
                continue
            if str(o.get("outcome") or "").lower() not in (temporal.OUTCOME_EFFECT, "success"):
                continue
            acct_disp = str(o.get("subject_val") or "").strip()
            acct_l = acct_disp.lower()
            lks_all = lockouts_by_prin.get(acct_l) or ()
            reacts = reactivations_by_prin.get(acct_l) or ()
            if not lks_all or not reacts:
                continue
            occs_o = temporal._obs_occurrences(o)
            occ_ts = sorted({t for o0, o1, _ in occs_o for t in (o0, o1)}) if occs_o else (
                [float(o["t0"])] if o.get("t0") is not None else []
            )
            if not occ_ts:
                continue
            all_unlocked = True
            last_hit = None
            for t_ok in occ_ts:
                lks = [t for t in lks_all if t < t_ok]
                if not lks:
                    continue
                t_lk = lks[-1]
                intervening = [(tr, rk, roid) for tr, rk, roid in reacts if t_lk <= tr <= t_ok]
                if intervening:
                    last_hit = (t_lk, intervening[-1], t_ok)
                else:
                    all_unlocked = False
                    break
            if all_unlocked and last_hit is not None:
                t_lk, (tr, rk, roid), t_ok = last_hit
                unlocked_post_lockout.append({
                    "account": acct_disp,
                    "host": str(o.get("host") or o.get("target_val") or ""),
                    "source": str(o.get("source") or ""),
                    "t_lock": t_lk, "t_unlock": tr, "t_ok": t_ok,
                    "kind": rk, "logon_obs_id": o["obs_id"], "react_obs_id": roid,
                })
    return unlocked_post_lockout


def principal_resolver(alias_rows: list, observations: list[dict], steps: list[dict]):
    """The canonical PrincipalResolver for chain-scoped entity linking (never raw or bare string matching)."""
    prin_resolver = temporal.PrincipalResolver(explicit_aliases=alias_rows)
    for o in observations:
        h_c = temporal._obs_host_context(o)
        if h_c:
            prin_resolver.register_host(h_c)
        d_c = str(o.get("domain") or "").strip()
        is_loc = bool(o.get("is_local_sam"))
        for tk, vk, sk in (("subject_typ", "subject_val", "subject_sid"), ("target_typ", "target_val", "target_sid")):
            if str(o.get(tk) or "").lower() in ("account", "user") and o.get(vk):
                prin_resolver.observe(
                    o.get(vk), domain=d_c, host=h_c,
                    sid=str(o.get(sk) or o.get("sid") or ""),
                    is_local_sam=is_loc, scope=str(o.get("source") or ""),
                )
    for st in steps:
        f_s = st.get("f") or {}
        hs_s = [str(h).strip() for h in (st.get("hosts") or f_s.get("hosts") or ()) if str(h or "").strip()]
        for h in hs_s:
            prin_resolver.register_host(h)
        for a in (f_s.get("accounts") or ()):
            if a:
                prin_resolver.observe(a, host=(hs_s[0] if len(hs_s) == 1 else ""), scope=str(f_s.get("source") or ""))
    prin_resolver.finalize()
    return prin_resolver


def episode_entities(steps: list[dict], episodes_list: list[dict], prin_resolver) -> tuple[dict, dict, dict]:
    """Episode ID -> canonical accounts, hosts and addresses from steps and episodes (key entities included: story
    keeps seed key entities apart from ep["ents"])."""
    ep_accounts: dict[str, set[str]] = defaultdict(set)
    ep_hosts_map: dict[str, set[str]] = defaultdict(set)
    ep_ips_map: dict[str, set[str]] = defaultdict(set)
    for st in steps:
        ep_n = str(st.get("n") or "").strip()
        if not ep_n:
            continue
        f_s = st.get("f") or {}
        hs_s = [str(h).strip() for h in (st.get("hosts") or f_s.get("hosts") or ()) if str(h or "").strip()]
        for h in hs_s:
            ep_hosts_map[ep_n].add(h.lower())
        for a in (f_s.get("accounts") or ()):
            cp = prin_resolver.resolve(a, host=(hs_s[0] if len(hs_s) == 1 else ""))
            if cp:
                ep_accounts[ep_n].add(cp)
        for addr in (f_s.get("addresses") or ()):
            if addr:
                ep_ips_map[ep_n].add(str(addr).strip().lower())
        for ek in (st.get("ents") or ()):
            if isinstance(ek, (list, tuple)) and len(ek) == 2:
                et_l = str(ek[0]).lower()
                ev_s = str(ek[1]).strip()
                if et_l in ("account", "user") and ev_s:
                    cp = prin_resolver.resolve(ev_s, host=(hs_s[0] if len(hs_s) == 1 else ""))
                    if cp:
                        ep_accounts[ep_n].add(cp)
                elif et_l == "ip" and ev_s:
                    ep_ips_map[ep_n].add(ev_s.lower())
    for ep_o in episodes_list:
        ep_id = str(ep_o.get("id") or ep_o.get("n") or "").strip()
        if not ep_id:
            continue
        for h in (ep_o.get("hosts") or ()):
            if h:
                ep_hosts_map[ep_id].add(str(h).strip().lower())
        for ent_x in (ep_o.get("ents") or ()):
            if isinstance(ent_x, dict) and ent_x.get("value"):
                et_l = str(ent_x.get("typ") or "").lower()
                if et_l in ("account", "user"):
                    cp = prin_resolver.resolve(ent_x["value"])
                    if cp:
                        ep_accounts[ep_id].add(cp)
                elif et_l == "ip":
                    ep_ips_map[ep_id].add(str(ent_x["value"]).strip().lower())
        for ke in (ep_o.get("key_entities") or ()):
            ks = str(ke or "").strip()
            if not ks:
                continue
            if "\\" in ks or "@" in ks:
                cp = prin_resolver.resolve(ks)
                if cp:
                    ep_accounts[ep_id].add(cp)
            elif all(ch in "0123456789.:" for ch in ks) and ("." in ks or ":" in ks):
                ep_ips_map[ep_id].add(ks.lower())
            elif "." in ks:
                ep_hosts_map[ep_id].add(ks.lower())
            else:
                cp = prin_resolver.resolve(ks)
                if cp:
                    ep_accounts[ep_id].add(cp)
    return ep_accounts, ep_hosts_map, ep_ips_map


def _obs_eps_of(o: dict, obs_entity_meta: dict) -> list[str]:
    oid_k = str(o.get("obs_id") or "")
    meta_o = obs_entity_meta.get(oid_k) or {}
    out_e: list[str] = []
    for ep_x in list(meta_o.get("episodes") or ()) + list(o.get("episodes") or ()):
        sx = str(ep_x or "").strip()
        if sx and sx not in out_e:
            out_e.append(sx)
    return out_e


# Tools and changes administrators use every day: worth telling, but no sign of an attack by themselves.
_DUAL_USE = frozenset({"ps.lateral", "win.account", "win.group", "secrets.grant", "linux.privilege", "unix.sudo",
                       "cloud.api_change", "cloud.saas_change", "leak.secret", "leak.token", "leak.key"})


def shows_attack(kind: str, o: dict) -> bool:
    """Whether an effect is evidence of an attack, not only something the account did. A process, a task or a logon
    may extend a chain an attack is in, and never makes one."""
    if kind == "cred_exposed":                      # a password in a log: its use is judged by what it did
        return False
    if kind != "execution":
        return True
    step = o.get("step") or {}
    f = step.get("f") or {}
    rule = str(f.get("rule") or "").lower()
    if rule == "web.cmd":                           # a shell command that ran: whether a request had sent it
        return any(temporal._seen_channel(g.get("where")) == "sent" for g in step.get("patterns") or ())
    if f:
        return str(f.get("sev") or "").lower() == "high" and rule not in _DUAL_USE
    rules = set(o.get("rules") or ())               # a relation's: its detections, whose severity it does not say
    return not rules or not rules <= _DUAL_USE | {"web.cmd", "ps.discovery"}


def attack_step(s):
    """Whether a detection of the account's own is evidence of an attack: a guessed password is no effect of one."""
    f = s.get("f") or {}
    if f.get("rule") in ("auth.guessing", "auth.valid"):
        return f.get("sev") != "low"
    return shows_attack("execution", {"step": s})


def _register_effect_origin(effect_by_origin: dict[str, dict], links: dict, o: dict, eff_kind: str,
                            ind_src: str, orig_id: str):
    """Count `o` once under its origin: kinds, observations, episodes and canonical accounts, hosts and
    addresses (its own and its episodes')."""
    prin_resolver = links["resolver"]
    ep_accounts, ep_hosts_map, ep_ips_map = links["accounts"], links["hosts"], links["ips"]
    ep_group_by_id = links["groups"]
    rec = effect_by_origin.get(orig_id)
    eps_o = _obs_eps_of(o, links["obs_meta"])
    h_ctx = temporal._obs_host_context(o)
    d_ctx = str(o.get("domain") or "").strip()
    is_loc = bool(o.get("is_local_sam"))
    accts_c: set[str] = set()
    accts_disp: list[str] = []
    hosts_c: set[str] = set()
    hosts_disp: list[str] = []
    ips_c: set[str] = set()
    for tk, vk, sk in (("subject_typ", "subject_val", "subject_sid"), ("target_typ", "target_val", "target_sid")):
        t_o = str(o.get(tk) or "").lower()
        v_o = str(o.get(vk) or "").strip()
        if not v_o:
            continue
        if t_o in ("account", "user"):
            cp = prin_resolver.resolve(v_o, domain=d_ctx, host=h_ctx, sid=str(o.get(sk) or o.get("sid") or ""), is_local_sam=is_loc)
            if cp:
                accts_c.add(cp)
            accts_disp.append(v_o)
        elif t_o in ("host", "domain", "site"):
            hosts_c.add(v_o.lower())
            hosts_disp.append(v_o)
        elif t_o == "ip":
            ips_c.add(v_o.lower())
    oh = str(o.get("host") or "").strip()
    if oh:
        hosts_c.add(oh.lower())
        hosts_disp.append(oh)
    for ep_x in eps_o:
        accts_c.update(ep_accounts.get(ep_x, ()))
        hosts_c.update(ep_hosts_map.get(ep_x, ()))
        ips_c.update(ep_ips_map.get(ep_x, ()))
    ot0 = float(o["t0"]) if o.get("t0") is not None else None
    ot1 = float(o["t1"]) if o.get("t1") is not None else ot0
    oid_k = str(o.get("obs_id") or "")

    if rec is None:
        effect_by_origin[orig_id] = {
            "origin_id": orig_id,
            "ind_src": ind_src,
            "kinds": {eff_kind},
            "attack": shows_attack(eff_kind, o),
            "obs_ids": [oid_k] if oid_k else [],
            "obs_by_kind": {eff_kind: [oid_k] if oid_k else []},     # (h) which observation shows which kind
            "obs_start_t": ({oid_k: ot0} if oid_k else {}),
            "eps": set(eps_o),
            "ep_groups": {ep_group_by_id[e] for e in eps_o if ep_group_by_id.get(e) is not None},
            "accts_canon": accts_c,
            "accts_disp": list(dict.fromkeys(accts_disp)),
            "hosts_canon": hosts_c,
            "hosts_disp": list(dict.fromkeys(hosts_disp)),
            "ips_canon": ips_c,
            "t0": ot0,
            "t1": ot1,
            "obs_list": [o],
            # what is already in the lists above: an origin may take in thousands of observations
            "told": {(eff_kind, oid_k), *(("a", a.lower()) for a in accts_disp), *(("h", h.lower()) for h in hosts_disp)},
        }
    else:
        rec["kinds"].add(eff_kind)
        rec["attack"] = rec["attack"] or shows_attack(eff_kind, o)
        told = rec["told"]
        if oid_k and oid_k not in rec["obs_start_t"]:
            rec["obs_ids"].append(oid_k)
        by_k = rec["obs_by_kind"].setdefault(eff_kind, [])
        if oid_k and (eff_kind, oid_k) not in told:
            told.add((eff_kind, oid_k))
            by_k.append(oid_k)
        if oid_k and (oid_k not in rec["obs_start_t"] or (ot0 is not None and (rec["obs_start_t"][oid_k] is None or ot0 < rec["obs_start_t"][oid_k]))):
            rec["obs_start_t"][oid_k] = ot0
        rec["eps"].update(eps_o)
        for e in eps_o:
            if ep_group_by_id.get(e) is not None:
                rec["ep_groups"].add(ep_group_by_id[e])
        rec["accts_canon"].update(accts_c)
        for a_d in accts_disp:
            if ("a", a_d.lower()) not in told:
                told.add(("a", a_d.lower()))
                rec["accts_disp"].append(a_d)
        rec["hosts_canon"].update(hosts_c)
        for h_d in hosts_disp:
            if ("h", h_d.lower()) not in told:
                told.add(("h", h_d.lower()))
                rec["hosts_disp"].append(h_d)
        rec["ips_canon"].update(ips_c)
        if ot0 is not None and (rec["t0"] is None or ot0 < rec["t0"]):
            rec["t0"] = ot0
        if ot1 is not None and (rec["t1"] is None or ot1 > rec["t1"]):
            rec["t1"] = ot1
        rec["obs_list"].append(o)


def hop_context(ev_model: dict | None, observations: list[dict], alias_rows: list, compromised_hosts: dict,
                co_first: dict, cutoffs: list[int]) -> dict:
    """The single shared Stage C/D hop eligibility context, so `confirmed_downstream` and the witnessed paths evaluate
    every link through `temporal.hop_status`."""
    max_cut_all = max(cutoffs) if cutoffs else 0

    @functools.lru_cache(maxsize=None)
    def hub_from(ent_l):
        """The time a value's HUB_MIN_PRIOR_NEIGHBOURS-th neighbour was first seen: it is a hub after it."""
        times = heapq.nsmallest(HUB_MIN_PRIOR_NEIGHBOURS, co_first.get(ent_l, {}).values())
        return times[-1] if len(times) == HUB_MIN_PRIOR_NEIGHBOURS else float("inf")

    def _hub_before(ent_l: str, t_ref: float | None) -> bool:
        b_c = int(t_ref // 60) * 60 if t_ref is not None else max_cut_all
        return hub_from(ent_l) < b_c

    base_hop_ctx = (ev_model or {}).get("hop_ctx")
    if isinstance(base_hop_ctx, dict) and "comp_host_t" in base_hop_ctx:
        hop_ctx = dict(base_hop_ctx)
        hop_ctx["hub_before_fn"] = _hub_before
    else:
        hop_ctx = temporal.build_hop_context(
            observations,
            aliases=alias_rows,
            compromised_hosts=compromised_hosts,
            witness_resolver=(ev_model or {}).get("witness_resolver"),
            hub_before_fn=_hub_before,
        )
    return hop_ctx


def confirmed_downstream(ev_model: dict | None, hypotheses: dict, obs_by_id: dict, hop_ctx: dict) -> tuple[set, dict]:
    """Exposures with an eligible (`hop_status == "ok"`) outbound `enables` hop to a confirmed downstream effect (never
    a hop-0 anchor entry, a pre-exposure normal logon or a revoked hop), and the effects each one enables."""
    confirmed_downstream_from: set[str] = set()
    downstream_of: dict[str, list[str]] = {}         # exposure obs -> the confirmed effects it enables
    links = (ev_model or {}).get("links") or ()
    exposed = [oid for oid in getattr(links, "hub_of", ())
               if str((obs_by_id.get(oid) or {}).get("kind") or "").lower() == "cred_exposed"]
    for lk in itertools_chain(temporal.written_out(links), *(links.of_hub(oid) for oid in exposed)):
        if str(lk.get("edge_kind") or "").lower() != "enables":
            continue
        f_o = str(lk.get("from_obs") or "")
        t_o = str(lk.get("to_obs") or "")
        if not f_o or not t_o or (hypotheses.get(t_o) or {}).get("status") != "confirmed":
            continue
        fo_rec = obs_by_id.get(f_o) or {}
        to_rec = obs_by_id.get(t_o) or {}
        if str(fo_rec.get("kind") or "").lower() != "cred_exposed":
            continue
        to_k = str(to_rec.get("kind") or "").lower()
        if to_k in ("exploit", "execution", "compromise_logon", "cred_access", "exfil"):
            st_cd, _ = temporal.hop_status(fo_rec, to_rec, lk, hop_ctx)
            if st_cd == "ok":
                confirmed_downstream_from.add(f_o)
                downstream_of.setdefault(f_o, []).append(t_o)
    return confirmed_downstream_from, downstream_of


def classify_effects(observations: list[dict], obs_to_origin: dict, origin_by_id: dict, unlocked_post_lockout: list,
                     confirmed_downstream_from: set, links: dict) -> tuple[dict, list, set]:
    """Effect origins (each origin counted at most once, 18.93 1c), attempt-only observations and benign sources."""
    unlocked_obs_ids = {str(u.get("logon_obs_id") or "") for u in unlocked_post_lockout if u.get("logon_obs_id")}
    effect_by_origin: dict[str, dict] = {}
    attempt_only_obs: list[dict] = []
    benign_sources: set[str] = set()
    for o in observations:
        oid = str(o.get("obs_id") or "")
        ok = str(o.get("kind") or "").lower()
        o_out = str(o.get("outcome") or "").lower()
        if ok in ("anchor", "context"):
            continue
        orig_id = obs_to_origin.get(oid) or f"obs:{oid}"
        org = origin_by_id.get(orig_id)
        ind_src = _independent_source_id(org) if org else _independent_source_id(
            source=str(o.get("source") or ""), reporting_host=str(o.get("host") or "")
        ) or f"obs:{oid}"

        if oid in unlocked_obs_ids:
            benign_sources.add(ind_src)
            continue

        if ok in ("exploit", "execution", "compromise_logon", "cred_access", "exfil") and o_out in (temporal.OUTCOME_EFFECT, "success"):
            _register_effect_origin(effect_by_origin, links, o, ok, ind_src, orig_id)
        elif ok == "cred_exposed" and o_out == temporal.OUTCOME_EFFECT:
            # 18.93 (2): cred_exposed is ONLY a compromise effect when an outbound confirmed enables link
            # leads to a confirmed downstream attack/compromise effect (NEVER on passive exposure alone
            # and NEVER on standalone 'used_after_reset'!).
            if oid in confirmed_downstream_from:
                _register_effect_origin(effect_by_origin, links, o, "cred_exposed", ind_src, orig_id)
        elif ok == "reactivation":
            benign_sources.add(ind_src)
        elif o_out in (temporal.OUTCOME_ATTEMPT_SENT, temporal.OUTCOME_TRANSPORT_SUCCESS):
            attempt_only_obs.append(o)

    for u in unlocked_post_lockout:
        u_oid = str(u.get("logon_obs_id") or u.get("react_obs_id") or "")
        org = origin_by_id.get(obs_to_origin.get(u_oid, ""))
        u_src = _independent_source_id(org) if org else _independent_source_id(source=str(u.get("source") or ""))
        if u_src:
            benign_sources.add(u_src)
    return effect_by_origin, attempt_only_obs, benign_sources


def witnessed_adjacency(ev_model: dict | None, obs_by_id: dict, hop_ctx: dict, hypotheses: dict) -> tuple[dict, dict]:
    """One static-gated directed adjacency (`temporal.build_gated_adj`) plus Stage C's accepted anchor-path hops,
    verified hop by hop with propagated arrival times; and those hops' arrival times."""
    non_anchor_adj = temporal.build_gated_adj(
        (ev_model or {}).get("links") or (), obs_by_id, hop_ctx, exclude_anchor=True,
    )
    links_by_pair: dict[tuple[str, str, str], dict] = {}     # a hub's link is told whole by the hop that used it
    for lk in temporal.written_out((ev_model or {}).get("links")):
        u_id = str(lk.get("from_obs") or "")
        v_id = str(lk.get("to_obs") or "")
        ek = str(lk.get("edge_kind") or "").lower()
        if u_id and v_id:
            links_by_pair[(u_id, v_id, ek)] = lk

    # Verify Stage C accepted anchor paths (`confirmed` / `plausible`) reading the real `t0` key
    # written by `temporal.build_temporal_model` (`t0`, never `t`), propagating `prev_t = t_nx`.
    accepted_hop_arrivals: dict[tuple[str, str], float] = {}
    adj_pairs = {
        (u_id, str(lk.get("to_obs") or ""), str(lk.get("edge_kind") or "").lower())
        for u_id, lks in non_anchor_adj.rows.items()
        for lk in lks
    }
    # Verify Stage C accepted anchor paths (`confirmed` / `plausible`), visiting each shared _HopCell
    # at most once so walking all hypotheses stays O(N) with identical verified arrivals.
    _STOP = object()
    cell_arrival: dict[int, object] = {}

    def _apply_hop(h: dict, prev_t: float | None):
        u_id = str(h.get("from_obs") or "")
        v_id = str(h.get("to_obs") or "")
        ek = str(h.get("edge_kind") or "").lower()
        raw_t0 = h.get("t0")
        t_hop = float(raw_t0) if raw_t0 is not None else None
        u_o = obs_by_id.get(u_id)
        v_o = obs_by_id.get(v_id)
        if (
            not u_id or not v_id or u_id.startswith("ANCHOR:")
            or (u_o is not None and str(u_o.get("kind") or "").lower() == "anchor")
        ):
            return t_hop
        lk_full = links_by_pair.get((u_id, v_id, ek)) or h
        if lk_full.get("anchor_entry"):
            return t_hop
        if u_o is None or v_o is None:
            return _STOP
        st_h, t_nx = temporal.hop_status(u_o, v_o, lk_full, hop_ctx, u_arr_t=prev_t)
        if st_h != "ok" or t_nx is None:
            return _STOP
        accepted_hop_arrivals[(u_id, v_id)] = t_nx
        if (u_id, v_id, ek) not in adj_pairs:
            non_anchor_adj.add(u_id, lk_full)
            adj_pairs.add((u_id, v_id, ek))
        return t_nx

    for hyp in hypotheses.values():
        if str(hyp.get("status") or "").lower() not in ("confirmed", "plausible"):
            continue
        raw_h = hyp.get("hops")
        cell = getattr(raw_h, "_cell", None)
        if cell is not None:
            chain = []
            c = cell
            while c is not None and id(c) not in cell_arrival:
                chain.append(c)
                c = c.prev
            prev_t = None if c is None else cell_arrival[id(c)]
            for step_c in reversed(chain):
                if prev_t is _STOP:
                    cell_arrival[id(step_c)] = _STOP
                else:
                    prev_t = _apply_hop(step_c.hop, prev_t)
                    cell_arrival[id(step_c)] = prev_t
        else:
            prev_t = None
            for h in (raw_h or ()):
                prev_t = _apply_hop(h, prev_t)
                if prev_t is _STOP:
                    break
    return non_anchor_adj, accepted_hop_arrivals


def _build_same_origin_peers(effect_by_origin: dict[str, dict]) -> dict[str, tuple[str, ...]]:
    """Each observation's origin group, itself included: one tuple shared by its members (an origin may hold tens of
    thousands, and a list each is their square)."""
    peers: dict[str, tuple[str, ...]] = {}
    for rec in effect_by_origin.values():
        group = tuple(rec["obs_ids"])
        if len(group) > 1:
            peers.update(dict.fromkeys(group, group))
    return peers


def weigh_post_reset(post_reset_uses: list[dict], *, observations: list[dict], obs_to_origin: dict, origin_by_id: dict,
                     obs_by_id: dict, prin_resolver, bin_scan: dict, non_anchor_adj: dict, hop_ctx: dict,
                     effect_by_origin: dict, links: dict, periodic_entities: set, beh_fact_records: list,
                     benign_sources: set, benign_notes: list) -> dict:
    """Strict time-respecting post-reset weighing (18.97). Adds supporting anomalies, benign sources and notes, and
    corroborated post-reset uses as effects; returns the standalone and maintenance uses and the benign effect count."""
    co_first = bin_scan["co_first_bin"]
    dir_src_first = bin_scan["dir_src_first"]
    act_ent_bins = bin_scan["active_ent_bins"]
    same_origin_peers = _build_same_origin_peers(effect_by_origin)
    benign_effects = 0
    standalone_post_reset: list[dict] = []
    maintenance_post_reset: list[dict] = []

    for pru in post_reset_uses:
        l_oid = str(pru.get("logon_obs_id") or "")
        orig_id = obs_to_origin.get(l_oid) or f"pru:{l_oid or pru.get('principal')}"
        org = origin_by_id.get(orig_id)
        pru_src = _independent_source_id(org) if org else _independent_source_id(
            source=str((obs_by_id.get(l_oid) or {}).get("source") or "")
        ) or f"pru:{pru.get('principal')}"
        pru_acct = str(pru.get("account") or pru.get("principal") or "").strip()
        pru_prin = prin_resolver.resolve(pru_acct) or str(pru.get("principal") or pru_acct).strip().lower()
        pru_hosts = [str(h).strip() for h in (pru.get("target_hosts") or ()) if str(h or "").strip()]
        reset_at = float(pru["reset_at"]) if pru.get("reset_at") is not None else None
        used_at = float(pru["used_at"]) if pru.get("used_at") is not None else None
        reset_bin = int(reset_at // 60) * 60 if reset_at is not None else None

        # Collect prior hosts & source IPs used by this canonical principal STRICTLY BEFORE reset_at!
        prior_hosts_pre_reset: set[str] = set()
        prior_ips_pre_reset: set[str] = set()
        post_ips_after_reset: set[str] = set()
        if reset_at is not None:
            if reset_bin is not None:
                for al_cand in {pru_acct.lower(), pru_prin}:
                    for nb, fb in co_first.get(al_cand, {}).items():
                        if fb < reset_bin:
                            prior_hosts_pre_reset.add(nb)
                            prior_ips_pre_reset.add(nb)
                    for dst_h, fb in dir_src_first.get(al_cand, {}).items():
                        if fb < reset_bin:
                            prior_hosts_pre_reset.add(dst_h)
            for o in observations:
                ok_o = str(o.get("kind") or "").lower()
                if ok_o not in ("logon", "kerberos", "compromise_logon", "logon_source"):
                    continue
                if str(o.get("outcome") or "").lower() not in (temporal.OUTCOME_EFFECT, "success"):
                    continue
                o_accts = set()
                for tk, vk in (("subject_typ", "subject_val"), ("target_typ", "target_val")):
                    if str(o.get(tk) or "").lower() in ("account", "user") and o.get(vk):
                        cp_o = prin_resolver.resolve(o.get(vk), domain=str(o.get("domain") or ""), host=temporal._obs_host_context(o))
                        if cp_o:
                            o_accts.add(cp_o)
                if pru_prin not in o_accts:
                    continue
                occs_o = temporal._obs_occurrences(o)
                ts_o = [o0 for o0, _o1, _c in occs_o] if occs_o else ([float(o["t0"])] if o.get("t0") is not None else [])
                has_pre = any(t_x < reset_at for t_x in ts_o)
                has_post = any(t_x > reset_at for t_x in ts_o)
                if ok_o == "logon_source" and str(o.get("subject_typ") or "").lower() == "ip" and o.get("subject_val"):
                    ip_l = str(o["subject_val"]).strip().lower()
                    if has_pre:
                        prior_ips_pre_reset.add(ip_l)
                    if has_post:
                        post_ips_after_reset.add(ip_l)
                else:
                    th_l = str(o.get("target_val") or o.get("host") or "").strip().lower()
                    if th_l and has_pre:
                        prior_hosts_pre_reset.add(th_l)

        new_hosts_list = [h for h in pru_hosts if prior_hosts_pre_reset and h.lower() not in prior_hosts_pre_reset]
        new_ips_list = sorted(ip for ip in post_ips_after_reset if prior_ips_pre_reset and ip not in prior_ips_pre_reset)
        new_host_after_reset = bool(new_hosts_list)
        new_ip_after_reset = bool(new_ips_list)

        # Surface novel host/address strictly as a SUPPORTING ANOMALY (never an effect, never proof!)
        if new_host_after_reset or new_ip_after_reset:
            novel_parts = list(new_hosts_list) + [ip for ip in new_ips_list if ip not in {h.lower() for h in new_hosts_list}]
            novel_lbl = ", ".join(novel_parts)
            beh_fact_records.append({
                "ep_ref": "",
                "e_low": pru_acct.lower(),
                "t_low": "account",
                "e_val": pru_acct,
                "kind": "anomaly",
                "text": (
                    f"{pru_acct} logged on from a host or address not seen before the password reset "
                    f"({novel_lbl}) — supporting anomaly only, not proof of compromise"
                ),
            })

        # Witnessed time-respecting path starting strictly at `(l_oid, used_at)`:
        # An earlier pre-reset occurrence of `l_oid` can NEVER reach or eliminate post-reset recovery!
        reach_pru = (
            temporal.reachable_from([(l_oid, used_at)], non_anchor_adj, hop_ctx, same_origin_peers=same_origin_peers)
            if (l_oid and used_at is not None and l_oid in obs_by_id)
            else {}
        )
        has_linked_other_source_effect = bool(
            reach_pru
            and any(
                rec["ind_src"] != pru_src
                and rec["attack"]
                and bool(rec["kinds"] - {"used_after_reset", "cred_exposed"})
                and any(m_oid in reach_pru for m_oid in rec["obs_ids"])
                for rec in effect_by_origin.values()
            )
        )

        # Check established periodic cadence for this account (from prior ent_bin strictly before used_at)
        acct_periodic = (pru_acct.lower() in periodic_entities or pru_prin in periodic_entities)
        if not acct_periodic and used_at is not None:
            u_cut = int(used_at // 60) * 60
            p_bins = sorted({
                bi
                for (_kt, kl), bmap in act_ent_bins.items()
                if kl in (pru_acct.lower(), pru_prin)
                for bi in bmap
                if bi < u_cut
            })
            acct_periodic, _ = _is_periodic_bins(p_bins)

        if has_linked_other_source_effect:
            pru_oid = l_oid or f"PRU:{pru_prin}"
            pru_obs = {
                "obs_id": pru_oid,
                "kind": "used_after_reset",
                "subject_typ": "account",
                "subject_val": pru_acct,
                "target_typ": "host",
                "target_val": pru_hosts[0] if pru_hosts else "",
                "host": pru_hosts[0] if pru_hosts else "",
                "source": str((obs_by_id.get(l_oid) or {}).get("source") or ""),
                "t0": used_at,
                "t1": used_at,
            }
            _register_effect_origin(effect_by_origin, links, pru_obs, "used_after_reset", pru_src, orig_id)
            if orig_id in effect_by_origin and pru_oid:
                effect_by_origin[orig_id]["obs_start_t"][pru_oid] = used_at
                if used_at is not None:
                    effect_by_origin[orig_id]["t0"] = used_at
        else:
            if acct_periodic and not (new_host_after_reset or new_ip_after_reset):
                maintenance_post_reset.append(pru)
                benign_effects += 1
                benign_sources.add(pru_src)
                h_lbl = pru_hosts[0] if pru_hosts else "its usual host"
                benign_notes.append(
                    f"scheduled administration / maintenance: {pru_acct} logged on to {h_lbl} after password change "
                    f"matching its established repeating schedule"
                )
            else:
                standalone_post_reset.append(pru)
                h_lbl = pru_hosts[0] if pru_hosts else "its usual host"
                if new_host_after_reset or new_ip_after_reset:
                    benign_notes.append(
                        f"recovery: {pru_acct} logged on to {h_lbl} after the password change with no linked independent attack effect"
                    )
                else:
                    benign_notes.append(
                        f"recovery: {pru_acct} logged on again to {h_lbl} after the password change (no new host or address)"
                    )
    return {"standalone": standalone_post_reset, "maintenance": maintenance_post_reset, "benign_effects": benign_effects}


def effect_chains(effect_by_origin: dict, obs_by_id: dict, non_anchor_adj: dict, hop_ctx: dict) -> dict[int, list[dict]]:
    """Witnessed time-respecting causal chains (18.97): effect origins in time order; each unreached root claims what
    `temporal.reachable_from` reaches from it. Unlinked effects stay their own chains, never dropped."""
    same_origin_peers = _build_same_origin_peers(effect_by_origin)
    effect_list = sorted(
        effect_by_origin.values(),
        key=lambda r: (r["t0"] if r["t0"] is not None else float("inf"), r["origin_id"]),
    )
    obs_to_eff_indices: dict[str, list[int]] = defaultdict(list)
    for idx_e, rec in enumerate(effect_list):
        for oid_m in rec["obs_ids"]:
            obs_to_eff_indices[oid_m].append(idx_e)

    chains_by_root: dict[int, list[dict]] = {}
    claimed_eff: set[int] = set()
    covered = temporal.Covered(hop_ctx)              # what a claimed chain went through leads to nothing unclaimed
    for idx_e, rec in enumerate(effect_list):
        if idx_e in claimed_eff:
            continue
        starts_e: list[tuple[str, float]] = []
        for oid_m in rec["obs_ids"]:
            st_m = rec["obs_start_t"].get(oid_m)
            if st_m is None and oid_m in obs_by_id:
                st_m = temporal._first_obs_t(obs_by_id[oid_m])
            if st_m is not None:
                starts_e.append((oid_m, st_m))
        reach_e = (
            temporal.reachable_from(starts_e, non_anchor_adj, hop_ctx, same_origin_peers=same_origin_peers,
                                    covered=covered)
            if starts_e
            else {}
        )
        chain_indices: list[int] = [idx_e]
        claimed_eff.add(idx_e)
        reached_eff_set: set[int] = set()
        for r_oid in reach_e:
            for j in obs_to_eff_indices.get(r_oid, ()):
                if j not in claimed_eff:
                    reached_eff_set.add(j)
        for j in sorted(reached_eff_set):
            claimed_eff.add(j)
            chain_indices.append(j)
        chains_by_root[idx_e] = [effect_list[k] for k in chain_indices]
    return chains_by_root
