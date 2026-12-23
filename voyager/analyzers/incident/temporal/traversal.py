"""The single hop decision (structure, principal, session, shared host, time) and the earliest-arrival
search both the chain model and behaviour use."""
from __future__ import annotations

import bisect
import heapq

from voyager.analyzers.incident.temporal.links import Links, Search, written_out
from voyager.analyzers.incident.temporal.observations import (
    _canon_ent_str, _canon_val, _first_obs_t, _is_successful_logon_obs, _obs_accounts, _obs_host_context,
    _obs_hosts, _obs_occurrences,
)
from voyager.analyzers.incident.temporal.principals import PrincipalResolver
from voyager.analyzers.incident.temporal.validity import _eval_hop_time
from voyager.analyzers.incident.temporal.vocab import (
    _COMPROMISE_KINDS, _PASSWORD_RESET_KINDS, _REACTIVATION_KINDS, _TEMP_BLOCK_KINDS, _TOKEN_SESSION_REV_KINDS,
    DEFAULT_SOURCE_CLOCK_SKEW_S,
    INFERENCE_EDGE_KINDS, NON_ENABLING_OUTCOMES, OUTCOME_EFFECT, OUTCOME_INFO, VALID_PRECEDES_SCOPES,
    revocation_kind_from_fields,
)


def _link_scope(lk: dict, alias_map: dict[tuple[str, str], str]) -> tuple[str, str]:
    """Return `(scope_kind, canon_scope_val)` for a link (`session`, `credential`, `host`, or '')."""
    sk = str(lk.get("scope_kind") or "").strip().lower()
    sh = _canon_ent_str(lk.get("shared_entity") or lk.get("scope_val") or "", alias_map)
    if not sk and ":" in sh:
        pref = sh.split(":", 1)[0]
        if pref in ("session", "logon_id"):
            sk = "session"
        elif pref in ("credential", "cred", "account"):
            sk = "credential"
        elif pref in ("host", "domain", "site"):
            sk = "host"
    return sk, sh


def build_hop_context(
    observations: list[dict],
    *,
    aliases: list[tuple] | None = None,
    shared_infra: set[str] | tuple[str, ...] | list[str] = (),
    compromised_hosts: dict[str, float] | None = None,
    witness_resolver=None,
    hub_before_fn=None,
) -> dict:
    """Build the single shared eligibility context used by BOTH Stage C's path search and Stage D's
    chain grouping (`hop_status`)."""
    alias_rows: list[tuple[str, str, str, str, str]] = []
    alias_map: dict[tuple[str, str], str] = {}
    for row in (aliases or ()):
        if len(row) >= 4:
            ct, cv = str(row[0]).strip().lower(), str(row[1]).strip().lower()
            at, av = str(row[2]).strip().lower(), str(row[3]).strip().lower()
            sc = str(row[4]).strip() if len(row) >= 5 else ""
            if ct and cv and at and av:
                alias_rows.append((ct, cv, at, av, sc))
                alias_map[(at, av)] = cv

    obs_by_id: dict[str, dict] = {}
    for raw_o in (observations or ()):
        oid = str(raw_o.get("obs_id") or "").strip()
        if not oid:
            continue
        obs_by_id[oid] = raw_o if raw_o["obs_id"] == oid else dict(raw_o, obs_id=oid)

    resolver = PrincipalResolver(explicit_aliases=alias_rows)
    for o in obs_by_id.values():
        h_ctx = _obs_host_context(o)
        if h_ctx:
            resolver.register_host(h_ctx)
        dom_ctx = str(o.get("domain") or "").strip()
        is_loc = bool(o.get("is_local_sam"))
        if str(o.get("subject_typ") or "").strip().lower() in ("account", "user"):
            resolver.observe(
                o.get("subject_val"),
                domain=dom_ctx, host=h_ctx,
                sid=str(o.get("subject_sid") or o.get("sid") or ""),
                is_local_sam=is_loc, scope=str(o.get("source") or ""),
            )
        if str(o.get("target_typ") or "").strip().lower() in ("account", "user"):
            resolver.observe(
                o.get("target_val"),
                domain=dom_ctx, host=h_ctx,
                sid=str(o.get("target_sid") or o.get("sid") or ""),
                is_local_sam=is_loc, scope=str(o.get("source") or ""),
            )
    resolver.finalize()
    existing_alias_keys = {(a[0], a[1], a[2], a[3]) for a in alias_rows}
    for row in resolver.context_free_aliases():
        if (row[0], row[1], row[2], row[3]) not in existing_alias_keys:
            alias_rows.append(row)
            existing_alias_keys.add((row[0], row[1], row[2], row[3]))
        alias_map.setdefault((row[2], row[3]), row[1])

    shared_set = {_canon_ent_str(x, alias_map) for x in (shared_infra or ()) if x}
    shared_vals = {s.split(":", 1)[-1] if ":" in s else s for s in shared_set}
    accts_by_obs: dict[str, set[str]] = {oid: _obs_accounts(o, alias_map, resolver) for oid, o in obs_by_id.items()}
    rev_ctx = {
        "accts_by_obs": accts_by_obs,
        "pw_resets": {},       # canonical_principal -> [t, ...]
        "acct_deletes": {},    # canonical_principal -> [t, ...]
        "temp_blocks": {},     # canonical_principal -> [t, ...]
        "reactivations": {},   # canonical_principal -> [t, ...]
        "token_revs": {},      # canonical_principal -> [(t, session_id_low), ...]
        "succ_logons": {},     # canonical_principal -> [t, ...]
    }
    for oid, o in obs_by_id.items():
        k_l = str(o.get("kind") or "").strip().lower()
        accts = accts_by_obs.get(oid) or set()
        if not accts:
            continue
        if k_l in ("revocation", "reactivation") and o.get("t0") is not None:
            rt = float(o["t0"])
            rk = str(o.get("revocation_kind") or "").strip().lower()
            if not rk:
                rk = revocation_kind_from_fields(o.get("source"), {"action": o.get("summary") or ""})
            rsess = str(o.get("session_id") or "").strip().lower()
            for a in accts:
                if rk in _PASSWORD_RESET_KINDS:
                    rev_ctx["pw_resets"].setdefault(a, []).append(rt)
                elif rk == "account_deleted":
                    rev_ctx["acct_deletes"].setdefault(a, []).append(rt)
                elif rk in _TEMP_BLOCK_KINDS:
                    rev_ctx["temp_blocks"].setdefault(a, []).append(rt)
                elif rk in _REACTIVATION_KINDS or k_l == "reactivation":
                    rev_ctx["reactivations"].setdefault(a, []).append(rt)
                elif rk in _TOKEN_SESSION_REV_KINDS:
                    rev_ctx["token_revs"].setdefault(a, []).append((rt, rsess))
        elif _is_successful_logon_obs(o):
            occs = _obs_occurrences(o)
            for a in accts:
                lst = rev_ctx["succ_logons"].setdefault(a, [])
                for o0, o1, _ in occs:
                    lst.append(o0)
                    if o1 > o0:
                        lst.append(o1)

    for k in ("pw_resets", "acct_deletes", "temp_blocks", "reactivations", "token_revs", "succ_logons"):
        for times in rev_ctx[k].values():
            times.sort()                             # looked up by bisection at every hop

    comp_host_t: dict[str, float] = {}
    for hk, ht in (compromised_hosts or {}).items():
        if ht is not None:
            ch = _canon_val("host", hk.split(":", 1)[-1] if ":" in str(hk) else hk, alias_map)
            if ch:
                comp_host_t[ch] = min(comp_host_t[ch], float(ht)) if ch in comp_host_t else float(ht)
    for o in obs_by_id.values():
        k_l = str(o.get("kind") or "").strip().lower()
        o_out = str(o.get("outcome") or "").strip().lower()
        if k_l in _COMPROMISE_KINDS and o_out in (OUTCOME_EFFECT, "success") and o.get("t0") is not None:
            ot = float(o["t0"])
            for h in _obs_hosts(o, alias_map):
                if h not in comp_host_t or ot < comp_host_t[h]:
                    comp_host_t[h] = ot

    return {
        "obs_by_id": obs_by_id,
        "alias_rows": alias_rows,
        "alias_map": alias_map,
        "resolver": resolver,
        "accts_by_obs": accts_by_obs,
        "rev_ctx": rev_ctx,
        "shared_set": shared_set,
        "shared_vals": shared_vals,
        "comp_host_t": comp_host_t,
        "witness_resolver": witness_resolver,
        "hub_before_fn": hub_before_fn,
    }


def hop_gate_ok(
    u_obs: dict,
    v_obs: dict,
    link: dict,
    ctx: dict,
    *,
    u_arr_t: float | None = None,
    check_hub_time: bool = True,
) -> tuple[bool, str]:
    """Single shared structural + principal + session + hub gating decision for one directed hop."""
    ek = str(link.get("edge_kind") or "").strip().lower()
    if ek not in INFERENCE_EDGE_KINDS:
        return False, "gated_out"
    u_id = str(u_obs.get("obs_id") or "")
    v_id = str(v_obs.get("obs_id") or "")
    if not u_id or not v_id or u_id == v_id:
        return False, "gated_out"

    u_out = str(u_obs.get("outcome") or OUTCOME_INFO).strip().lower()
    if ek == "enables" and u_out in NON_ENABLING_OUTCOMES:
        return False, "gated_out"

    alias_map = ctx["alias_map"]
    accts_by_obs = ctx["accts_by_obs"]
    u_accts = accts_by_obs.get(u_id) or set()
    v_accts = accts_by_obs.get(v_id) or set()
    same_acct = bool(u_accts & v_accts)
    diff_acct = bool(u_accts and v_accts and not same_acct)
    u_sess = str(u_obs.get("session_id") or "").strip().lower()
    v_sess = str(v_obs.get("session_id") or "").strip().lower()
    same_sess = bool(u_sess and v_sess and u_sess == v_sess)
    diff_sess = bool(u_sess and v_sess and u_sess != v_sess)

    scope_kind, sh = _link_scope(link, alias_map)
    if ek == "precedes" and (scope_kind not in VALID_PRECEDES_SCOPES or not sh):
        return False, "gated_out"
    if diff_acct and not same_sess and scope_kind == "credential":
        return False, "gated_out"
    if diff_sess and not (ek == "enables" and same_acct):
        return False, "gated_out"

    sh_val = sh.split(":", 1)[-1] if ":" in sh else sh
    is_shared = bool(sh and (sh in ctx["shared_set"] or sh_val in ctx["shared_vals"]))
    u_t_ref = float(u_arr_t) if u_arr_t is not None else _first_obs_t(u_obs)
    if not is_shared and sh_val and ctx.get("hub_before_fn") is not None:
        if ctx["hub_before_fn"](sh_val, u_t_ref):
            is_shared = True

    if (is_shared and not (same_acct or same_sess)) or (diff_acct and not same_sess and scope_kind == "host"):
        t_comp = ctx["comp_host_t"].get(sh_val)
        if t_comp is None:
            return False, "gated_out"
        if check_hub_time:
            if u_t_ref is None:
                return False, "ambiguous"
            if t_comp > u_t_ref:
                return False, "before"

    return True, ""


def hop_status(
    u_obs: dict,
    v_obs: dict,
    link: dict,
    ctx: dict,
    *,
    u_arr_t: float | None = None,
) -> tuple[str, float | None]:
    """Single shared hop eligibility decision used by BOTH Stage C's Dijkstra path search and Stage D's
    chain grouping. Returns `(status, t_next)` where `status` is `"ok"` iff the hop is eligible, else
    `"gated_out"`, `"ambiguous"`, `"revoked"`, `"before"`, `"incomplete"`, or `"used_after_reset"`."""
    ok_g, rej_st = hop_gate_ok(u_obs, v_obs, link, ctx, u_arr_t=u_arr_t, check_hub_time=True)
    if not ok_g:
        return rej_st, None
    arr_t = float(u_arr_t) if u_arr_t is not None else _first_obs_t(u_obs)
    if arr_t is None:
        return "ambiguous", None
    return _eval_hop_time(
        u_obs,
        arr_t,
        v_obs,
        anchor_link=bool(link.get("anchor_entry")),
        rev_ctx=ctx["rev_ctx"],
        witness_resolver=ctx["witness_resolver"],
    )


class Adjacency:
    """An observation's outgoing links that pass the static gate: the written-out ones, then its hub's as they are
    asked for."""

    def __init__(self, rows: dict[str, list[dict]], links, ctx: dict, obs_by_id: dict, blocked):
        self.rows, self._links, self._ctx, self._obs, self._blocked = rows, links, ctx, obs_by_id, blocked

    def add(self, u_id: str, lk: dict):
        self.rows.setdefault(u_id, []).append(lk)

    def get(self, u_id, default=(), search=None, gate=True):
        """`gate` False: for a caller that asks `hop_status`, which holds the gate."""
        yield from self.rows.get(u_id, default)
        u = self._obs.get(u_id)
        if u is None or self._blocked(u_id, u):
            return
        for lk in self._links.of_hub(u_id, search):
            v = self._obs.get(lk["to_obs"])
            if v is not None and (not gate or hop_gate_ok(u, v, lk, self._ctx, check_hub_time=False)[0]):
                yield lk


def build_gated_adj(
    links,
    obs_by_id: dict[str, dict],
    ctx: dict,
    *,
    exclude_anchor: bool = False,
) -> Adjacency:
    """Build static-gated directed inference adjacency using the single shared `hop_gate_ok`."""
    gated_adj: dict[str, list[dict]] = {}

    def is_anchor(u_id, u):
        return exclude_anchor and (u_id.startswith("ANCHOR:") or str(u.get("kind") or "").lower() == "anchor")

    for lk in written_out(links):
        if exclude_anchor and lk.get("anchor_entry"):
            continue
        u_id = str(lk.get("from_obs") or "")
        v_id = str(lk.get("to_obs") or "")
        if not u_id or not v_id or u_id == v_id:
            continue
        u = obs_by_id.get(u_id)
        v = obs_by_id.get(v_id)
        if u is None or v is None:
            continue
        if is_anchor(u_id, u):
            continue
        ok_g, _ = hop_gate_ok(u, v, lk, ctx, check_hub_time=False)
        if not ok_g:
            continue
        gated_adj.setdefault(u_id, []).append(lk)
    return Adjacency(gated_adj, links if isinstance(links, Links) else Links([]), ctx, obs_by_id, is_anchor)


def first_time(ctx: dict, obs_id: str) -> float:
    """An observation's first known time (before every time when it has none), kept: a search asks it at each link."""
    known = ctx.setdefault("first_t", {})
    got = known.get(obs_id)
    if got is None:
        t = _first_obs_t(ctx["obs_by_id"][obs_id])
        got = known[obs_id] = float("-inf") if t is None else t
    return got


def known_times(ctx: dict, obs_id: str) -> tuple[list[float], list[tuple[float, float]]] | None:
    """(the times an observation was seen at, in order; the spans whose inner times only the store holds, apart and in
    order), kept; None for one of unknown time."""
    known = ctx.setdefault("known_t", {})
    if obs_id in known:
        return known[obs_id]
    o = ctx["obs_by_id"][obs_id]
    occs = [] if first_time(ctx, obs_id) == -_NEVER else _obs_occurrences(o)
    spans: list[tuple[float, float]] = []
    for t0, t1, n in occs:
        if n > 2 and t0 < t1:
            if spans and t0 <= spans[-1][1]:
                spans[-1] = (spans[-1][0], max(spans[-1][1], t1))
            else:
                spans.append((t0, t1))
    ends = {t for t0, t1, _ in occs for t in (t0, t1)} | {float(o[k]) for k in ("t0", "t1") if o.get(k) is not None}
    known[obs_id] = got = (sorted(ends), spans) if occs else None
    return got


def next_time(ctx: dict, obs_id: str, t: float) -> float:
    """The earliest a link followed from `t` on can land on an observation (never, when all it was seen at is over)."""
    got = known_times(ctx, obs_id)
    if got is None:
        return t
    times, spans = got
    i = bisect.bisect_right(spans, (t, _NEVER)) - 1
    if i >= 0 and spans[i][1] >= t:
        return t
    i = bisect.bisect_left(times, t)
    return times[i] if i < len(times) else _NEVER


def gone(ctx: dict, obs_id: str, t: float) -> bool:
    """Whether an observation was over before `t`, whatever the clocks' doubt: every link followed from `t` on comes
    too late for it."""
    doubt = ctx.get("doubt")
    if doubt is None:
        doubt = ctx["doubt"] = 2 * max([DEFAULT_SOURCE_CLOCK_SKEW_S] + [
            float(o["clock_skew_s"]) for o in ctx["obs_by_id"].values() if o.get("clock_skew_s") is not None])
    got = known_times(ctx, obs_id)
    return got is not None and got[0][-1] < t - doubt


class Covered:
    """What earlier searches of one adjacency have been through: from an observation one of them reached no later,
    everything there is to reach was reached by it. That holds because an earlier arrival can go wherever a later one
    can, except across a password reset or an account's deletion (a search that met one covers nothing) and from an event
    on a host that is compromised only later (that event is not covered)."""

    def __init__(self, ctx):
        self.at: dict[str, float] = {}
        self._ctx = ctx
        self._ended = ctx["rev_ctx"]["pw_resets"].keys() | ctx["rev_ctx"]["acct_deletes"].keys()
        self.search = Search(lambda v_id: self.at.get(v_id, _NEVER) <= first_time(ctx, v_id))

    def add(self, reached: dict[str, float]):
        accts, comp, obs = self._ctx["accts_by_obs"], self._ctx["comp_host_t"], self._ctx["obs_by_id"]
        if self._ended and any(not self._ended.isdisjoint(accts.get(o) or ()) for o in reached):
            return
        for o, t in reached.items():
            if t < self.at.get(o, _NEVER) and not any(
                    comp.get(h, t) > t for h in _obs_hosts(obs[o], self._ctx["alias_map"])):
                self.at[o] = t


_NEVER = float("inf")


def reachable_from(
    starts: list[tuple[str, float]],
    gated_adj,
    ctx: dict,
    *,
    same_origin_peers: dict[str, tuple[str, ...]] | None = None,
    max_expansions: int | None = None,
    covered: Covered | None = None,
) -> dict[str, float]:
    """Exact earliest-arrival time-respecting traversal using the single shared `hop_status`.

    Propagates `u_arr_t = t_next` at every hop so a recurring node reached at a later occurrence
    can NEVER jump backward through an earlier occurrence. Returns `{obs_id: earliest_arr_t}` for
    every observation reachable via a witnessed time-respecting path from `starts`; with `covered`, without what only
    those earlier searches' observations lead to.
    """
    obs_by_id = ctx["obs_by_id"]
    best_t: dict[str, float] = {}
    pq: list[tuple[float, str]] = []
    for s_id, s_t in (starts or ()):
        if not s_id or s_t is None or s_id not in obs_by_id:
            continue
        st_f = float(s_t)
        if st_f < best_t.get(s_id, float("inf")):
            best_t[s_id] = st_f
            heapq.heappush(pq, (st_f, s_id))

    def settled(v_id):
        """Whether an observation is already reached at its first time or at its next one, or over: the search only moves
        forward, so no other way there is earlier."""
        got = min(best_t.get(v_id, _NEVER), before.get(v_id, _NEVER))
        if got == _NEVER:
            return gone(ctx, v_id, arr_t)
        return got <= arr_t or got <= first_time(ctx, v_id) or got <= next_time(ctx, v_id, arr_t)

    before = covered.at if covered is not None else {}
    arr_t = float("-inf")
    search = Search(settled, covered.search if covered is not None else None)
    expansions = 0
    told: set[int] = set()
    while pq:
        arr_t, u_id = heapq.heappop(pq)
        if arr_t > best_t.get(u_id, float("inf")) or before.get(u_id, _NEVER) <= arr_t:
            continue
        if max_expansions is not None and expansions >= int(max_expansions):
            break
        expansions += 1
        u_obs = obs_by_id.get(u_id)
        if u_obs is None:
            continue
        # Co-origin observations represent the exact same underlying event (same canonical origin_id)
        group = same_origin_peers.get(u_id, ()) if same_origin_peers else ()
        if group and id(group) not in told:              # its first member reached is the earliest: once is enough
            told.add(id(group))
            for sib_id in group:
                if sib_id not in obs_by_id:
                    continue
                sib_t = max(arr_t, first_time(ctx, sib_id))      # never before the record itself: what came between is not its
                if sib_t < best_t.get(sib_id, _NEVER):
                    best_t[sib_id] = sib_t
                    heapq.heappush(pq, (sib_t, sib_id))
        for lk in gated_adj.get(u_id, (), search, gate=False):
            if lk.get("anchor_entry"):
                continue
            v_id = str(lk.get("to_obs") or "")
            v_obs = obs_by_id.get(v_id)
            if v_obs is None or settled(v_id):
                continue
            st_h, nxt_t = hop_status(u_obs, v_obs, lk, ctx, u_arr_t=arr_t)
            if st_h != "ok" or nxt_t is None:
                continue
            if nxt_t < best_t.get(v_id, float("inf")):
                best_t[v_id] = nxt_t
                heapq.heappush(pq, (nxt_t, v_id))
    if covered is not None:
        covered.add(best_t)
    return best_t
