"""The model's links: from the anchor to what its entity does, observation to observation through a shared
entity (directed `enables`, scoped `precedes`, or canvas `context`), and same-account follow-ons in time order."""
from __future__ import annotations

import bisect

from voyager import memguard
from voyager.analyzers.incident.temporal.observations import (
    _canon_val, _first_obs_t, _obs_accounts, _obs_occurrences, _stable_obs_id,
)
from voyager.analyzers.incident.temporal.principals import PrincipalResolver
from voyager.analyzers.incident.temporal.validity import _pair_clock_skew
from voyager.analyzers.incident.temporal.vocab import _COMPROMISE_KINDS, OUTCOME_EFFECT

_SMALL_PAIR_LIMIT = 64
_HOST_PIVOT_V_KINDS = frozenset({"cred_exposed", "cred_access", "execution", "exploit", "logon", "compromise_logon"})


class Search:
    """What one search is done with: `settled(obs_id)` once no other way to an observation can better it. A hub's group
    whose every target is settled is not looked at again, so a search costs its targets, not sources x groups. `base`: a
    search whose settled targets are settled for this one too."""

    __slots__ = ("settled", "_open", "_base")

    def __init__(self, settled, base=None):
        self.settled, self._open, self._base = settled, {}, base

    def _left(self, hub):
        """[[a group that still holds an unsettled target, where the first one is]]."""
        still = self._open.get(id(hub))
        if still is None:
            still = [list(x) for x in self._base._left(hub)] if self._base is not None else [[g, 0] for g in hub.groups]
        left = []
        for item in still:
            (vt, _, vu, _), i = item
            n = len(vt)
            while i < n + len(vu) and self.settled((vt[i][1] if i < n else vu[i - n])["obs_id"]):
                i += 1
            if i < n + len(vu):
                item[1] = i
                left.append(item)
        self._open[id(hub)] = left
        return left

    def groups(self, hub):
        """The hub's groups that still hold an unsettled target."""
        return [item[0] for item in self._left(hub)]


class Hub:
    """A busy host or account whose links are not written out: each source observation reaches, in every group of
    targets, the first one after it (and the few others `_targets` names). Written out they are sources x groups; here
    they are the two lists, and a search asks for the ones of the observation it is at."""

    __slots__ = ("scope_kind", "shared", "us", "groups")

    def __init__(self, scope_kind, shared, us, groups):
        self.scope_kind, self.shared = scope_kind, shared
        self.us = us                                 # obs_id -> (the source observation, its edge kind, the reason)
        self.groups = groups                         # (its timed targets in order, their times, untimed, cutoffs)

    def links(self, u_id, search=None):
        """An observation's links, without the ones to a target the search has settled."""
        u, ek, reason = self.us[u_id]
        seen, tu = {u_id}, _first_obs_t(u)
        for vt, v_ts, vu, cutoffs in self.groups if search is None else search.groups(self):
            for v in _targets(u, tu, vt, v_ts, vu, cutoffs):
                v_id = v["obs_id"]
                if v_id not in seen:
                    seen.add(v_id)
                    if search is not None and search.settled(v_id):
                        continue
                    yield {"from_obs": u_id, "to_obs": v_id, "edge_kind": ek, "scope_kind": self.scope_kind,
                           "shared_entity": self.shared, "reason": str(v.get("summary") or reason),
                           "t0": v.get("t0"), "t1": v.get("t1"), "anchor_entry": False}


def link_id(lk: dict) -> str:
    """A link's stable id (one read from a hub gets it only when it is kept)."""
    return str(lk.get("link_id") or _stable_obs_id(
        "EL", lk.get("from_obs"), lk.get("to_obs"), lk.get("edge_kind"), lk.get("scope_kind"), lk.get("shared_entity")))


class Links:
    """The links of an extraction: the ones written out (`rows`) and the hubs', read as one sequence."""

    def __init__(self, rows, hubs=()):
        self.rows = rows
        self.hub_of = {u_id: h for h in hubs for u_id in h.us}
        self._told = {(lk["from_obs"], lk["to_obs"], lk["edge_kind"]) for lk in rows if lk["from_obs"] in self.hub_of}

    def of_hub(self, u_id, search=None):
        """An observation's links that are not written out."""
        h = self.hub_of.get(u_id)
        for lk in h.links(u_id, search) if h is not None else ():
            if (u_id, lk["to_obs"], lk["edge_kind"]) not in self._told:
                yield lk

    def __iter__(self):
        yield from self.rows
        for u_id in self.hub_of:
            yield from self.of_hub(u_id)

    def __len__(self):
        return sum(1 for _ in self)

    def __bool__(self):
        return bool(self.rows) or any(True for _ in self)


def written_out(links) -> list[dict]:
    """The links held one by one (all of a plain list)."""
    return links.rows if isinstance(links, Links) else list(links or ())


def _chain_sorted(group: list[dict], emit_fn, *, scope_kind: str, shared_ent: str, reason: str,
                  us_ids: set[str] | None = None):
    """Chain a time-sorted observation list in O(K) links while preserving earliest-arrival and
    timeless reachability (`impossible_before`)."""
    n = len(group)
    if n < 2:
        return
    last_eff = None
    first_timed_u = None
    for i in range(n):
        u = group[i]
        u_out = str(u.get("outcome") or "").lower()
        tu = _first_obs_t(u)
        if first_timed_u is None and tu is not None and (us_ids is None or u["obs_id"] in us_ids):
            first_timed_u = u
        if i + 1 < n:
            nxt = group[i + 1]
            ek = "enables" if u_out == OUTCOME_EFFECT else "precedes"
            emit_fn(u["obs_id"], nxt["obs_id"], ek, scope_kind, shared_ent,
                    str(nxt.get("summary") or reason), t0=nxt.get("t0"), t1=nxt.get("t1"))
            if tu is not None:
                _us, _ns, sk_n = _pair_clock_skew(u, nxt)
                tn = _first_obs_t(nxt)
                if tn is None or (sk_n > 0 and tn <= tu + sk_n):
                    for j in range(i + 2, n):
                        v = group[j]
                        tv = _first_obs_t(v)
                        if tv is None:
                            continue
                        _u2, _v2, sk_v = _pair_clock_skew(u, v)
                        if tv > tu + sk_v:
                            emit_fn(u["obs_id"], v["obs_id"], ek, scope_kind, shared_ent,
                                    str(v.get("summary") or reason), t0=v.get("t0"), t1=v.get("t1"))
                            break
        if last_eff is not None and last_eff is not group[i - 1] and u_out == OUTCOME_EFFECT:
            emit_fn(last_eff["obs_id"], u["obs_id"], "enables", scope_kind, shared_ent,
                    str(u.get("summary") or reason), t0=u.get("t0"), t1=u.get("t1"))
        if u_out == OUTCOME_EFFECT:
            last_eff = u
    # Preserve timeless reachability to the earliest observation when a later u is reached first
    if first_timed_u is not None and group[0] is not first_timed_u:
        ek0 = "enables" if str(first_timed_u.get("outcome") or "").lower() == OUTCOME_EFFECT else "precedes"
        emit_fn(first_timed_u["obs_id"], group[0]["obs_id"], ek0, scope_kind, shared_ent,
                str(group[0].get("summary") or reason), t0=group[0].get("t0"), t1=group[0].get("t1"))


def _targets(u: dict, tu: float | None, v_timed: list[tuple[float, dict]], v_ts: list[float], v_untimed: list[dict],
             extra_cutoffs: tuple[float, ...] = ()):
    """The observations of a time-sorted group one source observation `u` (first at `tu`) links to, in O(log K):
    earliest v >= t_u (+ skew-cleared successor), earliest v < t_u (for impossible_before),
    earliest v >= revoked_at (for used_after_reset), earliest v >= each extra cutoff (e.g. account
    revocations on host pivots), and first untimed v."""
    if v_timed:
        if tu is None:
            yield v_timed[0][1]
        else:
            pos = bisect.bisect_left(v_ts, tu)
            if pos < len(v_timed):
                v0 = v_timed[pos][1]
                yield v0
                _us, _vs, sk_0 = _pair_clock_skew(u, v0)
                if sk_0 > 0 and v_timed[pos][0] <= tu + sk_0:
                    pos2 = bisect.bisect_right(v_ts, tu + sk_0)
                    if pos2 < len(v_timed):
                        yield v_timed[pos2][1]
            if pos > 0:
                yield v_timed[0][1]
            rev_at = u.get("revoked_at")
            if rev_at is not None:
                rpos = bisect.bisect_left(v_ts, float(rev_at))
                if rpos < len(v_timed):
                    yield v_timed[rpos][1]
            for cut_t in extra_cutoffs:
                if cut_t > tu:
                    cpos = bisect.bisect_left(v_ts, cut_t)
                    if cpos < len(v_timed):
                        yield v_timed[cpos][1]
    if v_untimed:
        yield v_untimed[0]


def _emit_small_pairs(mid_typ: str, mid_val: str, us: list[dict], cand_vs: list[dict],
                      accts_cache: dict[str, set[str]], emit_fn):
    """Exact pairwise emission for small entities (<= _SMALL_PAIR_LIMIT pairs)."""
    for u in us:
        u_id = u["obs_id"]
        u_kind = str(u.get("kind") or "").lower()
        u_out = str(u.get("outcome") or "").lower()
        u_accts = accts_cache[u_id]
        u_sess = str(u.get("session_id") or "").strip().lower()
        for v in cand_vs:
            v_id = v["obs_id"]
            if v_id == u_id or v.get("kind") in ("revocation", "reactivation"):
                continue
            v_kind = str(v.get("kind") or "").lower()
            if v_kind == "context":
                emit_fn(u_id, v_id, "context", "", f"{mid_typ}:{mid_val}",
                        str(v.get("summary") or "context"), t0=v.get("t0"), t1=v.get("t1"))
                continue
            v_accts = accts_cache[v_id]
            v_sess = str(v.get("session_id") or "").strip().lower()
            same_acct = bool(u_accts & v_accts)
            same_sess = bool(u_sess and v_sess and u_sess == v_sess)
            if mid_typ == "host":
                if same_acct or same_sess:
                    ek = "enables" if u_out == OUTCOME_EFFECT else "precedes"
                    sk = "session" if same_sess else "credential"
                    emit_fn(u_id, v_id, ek, sk, f"host:{mid_val}",
                            str(v.get("summary") or "follow-on"), t0=v.get("t0"), t1=v.get("t1"))
                elif u_kind in _COMPROMISE_KINDS and u_out == OUTCOME_EFFECT and v_kind in _HOST_PIVOT_V_KINDS:
                    emit_fn(u_id, v_id, "enables", "host", f"host:{mid_val}",
                            str(v.get("summary") or "host pivot"), t0=v.get("t0"), t1=v.get("t1"))
                else:
                    emit_fn(u_id, v_id, "context", "", f"host:{mid_val}",
                            str(v.get("summary") or "shared host"), t0=v.get("t0"), t1=v.get("t1"))
            elif mid_typ == "account":
                if u_kind == "cred_exposed":
                    emit_fn(u_id, v_id, "enables", "credential", f"account:{mid_val}",
                            str(v.get("summary") or "credential use"), t0=v.get("t0"), t1=v.get("t1"))
                elif u_kind == "logon_source":
                    emit_fn(u_id, v_id, "precedes", "credential", f"account:{mid_val}",
                            str(v.get("summary") or "logon"), t0=v.get("t0"), t1=v.get("t1"))
                elif u_out == OUTCOME_EFFECT:
                    emit_fn(u_id, v_id, "enables", "credential", f"account:{mid_val}",
                            str(v.get("summary") or "account activity"), t0=v.get("t0"), t1=v.get("t1"))
                else:
                    emit_fn(u_id, v_id, "context", "", f"account:{mid_val}",
                            str(v.get("summary") or "co-occurrence"), t0=v.get("t0"), t1=v.get("t1"))
            elif same_sess:
                emit_fn(u_id, v_id, "precedes", "session", f"session:{u_sess}",
                        str(v.get("summary") or "session"), t0=v.get("t0"), t1=v.get("t1"))
            else:
                emit_fn(u_id, v_id, "context", "", f"{mid_typ}:{mid_val}",
                        str(v.get("summary") or "context"), t0=v.get("t0"), t1=v.get("t1"))


def _emit_large_hub(mid_typ: str, mid_val: str, us: list[dict], causal_vs: list[dict],
                    obs_entity_meta: dict[str, dict], accts_cache: dict[str, set[str]],
                    rev_ts_by_acct: dict[str, list[float]], emit_fn, hubs: list[Hub]):
    """The causal links of a busy entity: its same-account and same-session chains written out (O(K log K)), what its
    sources reach across accounts and hosts as one `Hub`."""
    us_ids = {u["obs_id"] for u in us}
    if mid_typ == "host":
        by_acct: dict[str, dict[str, dict]] = {}
        by_sess: dict[str, dict[str, dict]] = {}
        for o in us + causal_vs:
            oid = o["obs_id"]
            for a in accts_cache[oid]:
                by_acct.setdefault(a, {})[oid] = o
            s_id = str(o.get("session_id") or "").strip().lower()
            if s_id:
                by_sess.setdefault(s_id, {})[oid] = o
        for grp_map in by_acct.values():
            grp = sorted(grp_map.values(), key=lambda o: (_first_obs_t(o) is None, _first_obs_t(o) or 0.0, o["obs_id"]))
            _chain_sorted(grp, emit_fn, scope_kind="credential", shared_ent=f"host:{mid_val}",
                          reason="follow-on", us_ids=us_ids)
        for grp_map in by_sess.values():
            grp = sorted(grp_map.values(), key=lambda o: (_first_obs_t(o) is None, _first_obs_t(o) or 0.0, o["obs_id"]))
            _chain_sorted(grp, emit_fn, scope_kind="session", shared_ent=f"host:{mid_val}",
                          reason="follow-on", us_ids=us_ids)
        rep_comp_u: dict[str | None, dict] = {}
        for u in us:
            if str(u.get("kind") or "").lower() in _COMPROMISE_KINDS and str(u.get("outcome") or "").lower() == OUTCOME_EFFECT:
                fn = (obs_entity_meta.get(u["obs_id"]) or {}).get("from_nid")
                tu = _first_obs_t(u)
                prev = rep_comp_u.get(fn)
                if prev is None or (tu is not None and (_first_obs_t(prev) is None or tu < _first_obs_t(prev))):
                    rep_comp_u[fn] = u
        if rep_comp_u:
            piv_groups: dict[tuple, list[dict]] = {}
            for v in causal_vs:
                vk = str(v.get("kind") or "").lower()
                if vk in _HOST_PIVOT_V_KINDS:
                    va = tuple(sorted(accts_cache[v["obs_id"]])) or ((obs_entity_meta.get(v["obs_id"]) or {}).get("to_nid"),)
                    piv_groups.setdefault((va, vk), []).append(v)
            prepped = []
            for (va, _vk), v_lst in piv_groups.items():
                vt = sorted(((t, v) for v in v_lst for t in (_first_obs_t(v),) if t is not None),
                            key=lambda x: (x[0], x[1]["obs_id"]))
                vu = [v for v in v_lst if _first_obs_t(v) is None]
                cutoffs = tuple(sorted({rt for a in va if isinstance(a, str) for rt in rev_ts_by_acct.get(a, ())}))
                prepped.append((vt, [x[0] for x in vt], vu, cutoffs))
            hubs.append(Hub("host", f"host:{mid_val}",
                            {u["obs_id"]: (u, "enables", "host pivot") for u in rep_comp_u.values()}, prepped))
    elif mid_typ == "account":
        v_groups: dict[tuple, list[dict]] = {}
        for v in causal_vs:
            vk = str(v.get("kind") or "").lower()
            v_to = (obs_entity_meta.get(v["obs_id"]) or {}).get("to_nid")
            v_groups.setdefault((vk, v_to), []).append(v)
        prepped = []
        for v_lst in v_groups.values():
            vt = sorted(((t, v) for v in v_lst for t in (_first_obs_t(v),) if t is not None),
                        key=lambda x: (x[0], x[1]["obs_id"]))
            vu = [v for v in v_lst if _first_obs_t(v) is None]
            prepped.append((vt, [x[0] for x in vt], vu, ()))
        reached = {}
        for u in us:
            u_kind = str(u.get("kind") or "").lower()
            u_out = str(u.get("outcome") or "").lower()
            if u_kind == "cred_exposed":
                ek, rsn = "enables", "credential use"
            elif u_kind == "logon_source":
                ek, rsn = "precedes", "logon"
            elif u_out == OUTCOME_EFFECT:
                ek, rsn = "enables", "account activity"
            else:
                continue
            reached[u["obs_id"]] = u, ek, rsn
        hubs.append(Hub("credential", f"account:{mid_val}", reached, prepped))
    else:
        by_sess: dict[str, dict[str, dict]] = {}
        for o in us + causal_vs:
            s_id = str(o.get("session_id") or "").strip().lower()
            if s_id:
                by_sess.setdefault(s_id, {})[o["obs_id"]] = o
        for s_id, grp_map in by_sess.items():
            grp = sorted(grp_map.values(), key=lambda o: (_first_obs_t(o) is None, _first_obs_t(o) or 0.0, o["obs_id"]))
            _chain_sorted(grp, emit_fn, scope_kind="session", shared_ent=f"session:{s_id}",
                          reason="session", us_ids=us_ids)


def _emit_same_account_progression(by_from_entity: dict[tuple[str, str], list[dict]], emit_fn):
    """Linear O(K log K) same-canonical-account causal progression across effect observations
    (and logon -> effect follow-ons for the same canonical principal, NEVER logon -> logon)."""
    for (ek_typ, ek_val), obs_lst in by_from_entity.items():
        if ek_typ != "account":
            continue
        acct_eff = [
            o for o in obs_lst
            if str(o.get("kind") or "").lower() in ("execution", "exploit", "compromise_logon", "cred_access", "exfil")
            and str(o.get("outcome") or "").lower() == OUTCOME_EFFECT
        ]
        acct_eff.sort(key=lambda o: (_first_obs_t(o) is None, _first_obs_t(o) or 0.0, o["obs_id"]))
        n_ae = len(acct_eff)
        if n_ae >= 2:
            for i in range(n_ae - 1):
                u = acct_eff[i]
                tu = _first_obs_t(u)
                nxt = acct_eff[i + 1]
                emit_fn(
                    u["obs_id"], nxt["obs_id"], "precedes", "credential", f"account:{ek_val}",
                    str(nxt.get("summary") or "same-account follow-on"), t0=nxt.get("t0"), t1=nxt.get("t1"),
                )
                if tu is not None:
                    _us, _ns, sk_n = _pair_clock_skew(u, nxt)
                    tn = _first_obs_t(nxt)
                    if tn is None or (sk_n > 0 and tn <= tu + sk_n):
                        for j in range(i + 2, n_ae):
                            v = acct_eff[j]
                            tv = _first_obs_t(v)
                            if tv is None:
                                continue
                            _u2, _v2, sk_v = _pair_clock_skew(u, v)
                            if tv > tu + sk_v:
                                emit_fn(
                                    u["obs_id"], v["obs_id"], "precedes", "credential", f"account:{ek_val}",
                                    str(v.get("summary") or "same-account follow-on"), t0=v.get("t0"), t1=v.get("t1"),
                                )
                                break
        if n_ae >= 1:
            timed_eff = [(tv, o) for o in acct_eff for tv in (_first_obs_t(o),) if tv is not None]
            eff_ts = [x[0] for x in timed_eff]
            if eff_ts:
                acct_logons = [
                    o for o in obs_lst
                    if str(o.get("kind") or "").lower() == "logon"
                    and str(o.get("outcome") or "").lower() == OUTCOME_EFFECT
                ]
                for lg in acct_logons:
                    occs_lg = _obs_occurrences(lg)
                    occ_ts = sorted({o0 for o0, _o1, _c in occs_lg}) if occs_lg else (
                        [float(lg["t0"])] if lg.get("t0") is not None else []
                    )
                    for t_occ in occ_ts:
                        pos = bisect.bisect_left(eff_ts, t_occ)
                        if pos < len(timed_eff):
                            v0 = timed_eff[pos][1]
                            emit_fn(
                                lg["obs_id"], v0["obs_id"], "precedes", "credential", f"account:{ek_val}",
                                str(v0.get("summary") or "same-account follow-on"), t0=v0.get("t0"), t1=v0.get("t1"),
                            )
                            _us, _vs, sk_0 = _pair_clock_skew(lg, v0)
                            if sk_0 > 0 and timed_eff[pos][0] <= t_occ + sk_0:
                                pos2 = bisect.bisect_right(eff_ts, t_occ + sk_0)
                                if pos2 < len(timed_eff):
                                    v2 = timed_eff[pos2][1]
                                    emit_fn(
                                        lg["obs_id"], v2["obs_id"], "precedes", "credential", f"account:{ek_val}",
                                        str(v2.get("summary") or "same-account follow-on"), t0=v2.get("t0"), t1=v2.get("t1"),
                                    )


def causal_links(
    observations: list[dict],
    obs_entity_meta: dict[str, dict],
    nodes: dict[str, dict],
    resolver: PrincipalResolver,
    alias_map: dict[tuple[str, str], str],
    anc_nid: str,
    anc_obs_id: str,
) -> Links:
    """Every link of the extraction, once per (from, to, edge kind). What a busy entity's sources reach is kept as the
    entity itself (`Hub`), so what is held grows with the observations, not with their pairs."""
    links: list[dict] = []
    hubs: list[Hub] = []

    def _node_key(nid: str) -> tuple[str, str]:
        nd = nodes[nid]
        nt = nd["typ"]
        if nt == "account":
            return nt, nd.get("principal") or resolver.resolve(nd["label"])
        return nt, _canon_val(nt, nd["label"], alias_map)

    by_from_entity: dict[tuple[str, str], list[dict]] = {}
    by_host_target: dict[tuple[str, str], list[dict]] = {}
    by_to_entity: dict[tuple[str, str], list[dict]] = {}
    accts_cache: dict[str, set[str]] = {}
    rev_ts_by_acct: dict[str, list[float]] = {}
    for o in observations:
        oid = o["obs_id"]
        o_accts = _obs_accounts(o, alias_map, resolver)
        accts_cache[oid] = o_accts
        if str(o.get("kind") or "").lower() == "revocation" and o.get("t0") is not None:
            rt = float(o["t0"])
            for a in o_accts:
                rev_ts_by_acct.setdefault(a, []).append(rt)
        if oid == anc_obs_id:
            continue
        meta = obs_entity_meta.get(oid) or {}
        fn = meta.get("from_nid")
        tn = meta.get("to_nid")
        if fn and fn in nodes:
            by_from_entity.setdefault(_node_key(fn), []).append(o)
        if tn and tn in nodes:
            tk = _node_key(tn)
            if o.get("kind") not in ("context", "revocation", "reactivation"):
                by_to_entity.setdefault(tk, []).append(o)
            if tn != fn and tk[0] == "host" and str(o.get("kind") or "").lower() in _HOST_PIVOT_V_KINDS:
                by_host_target.setdefault(tk, []).append(o)

    seen_link_pairs = set()
    ops = 0

    def _emit_link(u_id: str, v_id: str, ek: str, scope_kind: str, shared_ent: str, reason: str,
                   t0=None, t1=None, anchor_entry: bool = False):
        nonlocal ops
        if u_id == v_id:
            return
        k_pair = (u_id, v_id, ek)
        if k_pair in seen_link_pairs:
            return
        seen_link_pairs.add(k_pair)
        links.append({
            "link_id": _stable_obs_id("EL", u_id, v_id, ek, scope_kind, shared_ent),
            "from_obs": u_id, "to_obs": v_id,
            "edge_kind": ek,
            "scope_kind": scope_kind,
            "shared_entity": shared_ent,
            "reason": reason,
            "t0": t0, "t1": t1,
            "anchor_entry": anchor_entry,
        })
        ops += 1
        if ops % 8192 == 0:
            memguard.check()

    # 8a. Anchor root -> every observation whose subject is the anchor canonical entity
    anc_key = _node_key(anc_nid)
    for o in by_from_entity.get(anc_key, ()):
        okind = str(o.get("kind") or "").lower()
        if okind in ("context", "revocation", "reactivation"):
            _emit_link(anc_obs_id, o["obs_id"], "context", "", f"{anc_key[0]}:{anc_key[1]}",
                       str(o.get("summary") or "context"), t0=o.get("t0"), t1=o.get("t1"))
        else:
            ek_a = "enables" if o.get("outcome") == OUTCOME_EFFECT else "context"
            _emit_link(anc_obs_id, o["obs_id"], ek_a,
                       "credential" if anc_key[0] == "account" else "host",
                       f"{anc_key[0]}:{anc_key[1]}",
                       str(o.get("summary") or "start"), t0=o.get("t0"), t1=o.get("t1"), anchor_entry=True)

    # 8b. Observation-to-observation strictly directed causal transitions
    for mid, us in by_to_entity.items():
        memguard.check()
        mid_typ, mid_val = mid
        cand_vs = list(by_from_entity.get(mid, ()))
        if mid_typ == "host":
            seen_v = {v["obs_id"] for v in cand_vs}
            for v in by_host_target.get(mid, ()):
                if v["obs_id"] not in seen_v:
                    cand_vs.append(v)
                    seen_v.add(v["obs_id"])
        if not cand_vs:
            continue
        if len(us) * len(cand_vs) <= _SMALL_PAIR_LIMIT:
            _emit_small_pairs(mid_typ, mid_val, us, cand_vs, accts_cache, _emit_link)
        else:
            causal_vs = [v for v in cand_vs if v.get("kind") not in ("context", "revocation", "reactivation")]
            if causal_vs:
                _emit_large_hub(mid_typ, mid_val, us, causal_vs, obs_entity_meta, accts_cache,
                                rev_ts_by_acct, _emit_link, hubs)

    # 8c. Linear O(K log K) same-canonical-account causal progression across effect observations
    _emit_same_account_progression(by_from_entity, _emit_link)
    return Links(links, hubs)
