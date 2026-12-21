"""The dual-projection model: every observation and link for the canvas, and the anchor's directed
chain hypotheses for inference."""
from __future__ import annotations

import heapq

from voyager import memguard
from voyager.analyzers.incident.temporal.observations import (
    _is_successful_logon_obs, _obs_hosts, _obs_occurrences,
)
from voyager.analyzers.incident.temporal.traversal import build_gated_adj, build_hop_context, hop_status
from voyager.analyzers.incident.temporal.vocab import _PASSWORD_RESET_KINDS, STATUS_TEXT


def build_temporal_model(
    anchor_id: str,
    observations: list[dict],
    links: list[dict] | None = None,
    aliases: list[tuple] | None = None,
    *,
    shared_infra: set[str] | tuple[str, ...] | list[str] = (),
    compromised_hosts: dict[str, float] | None = None,
    max_expansions: int | None = None,
    witness_resolver=None,
    unlocked_post_lockout: list[dict] | None = None,
) -> dict:
    """Build dual-projection temporal evidence model (canvas + strictly directed causal inference).

    Shared-infrastructure rule (NO degree threshold):
      - Any host/proxy switching from account A to a different account B requires a compromise or
        credential-access observation on that host at or before A's time (unless same canonical
        account or same non-empty session_id).
    Scoped `precedes` rule:
      - `precedes` links are traversed ONLY when explicitly scoped (`session`, `credential`, or
        compromised `host`); unscoped co-occurrence is treated as `context` (canvas only).
    """
    hop_ctx = build_hop_context(
        observations,
        aliases=aliases,
        shared_infra=shared_infra,
        compromised_hosts=compromised_hosts,
        witness_resolver=witness_resolver,
    )
    obs_by_id = hop_ctx["obs_by_id"]
    alias_rows = hop_ctx["alias_rows"]
    alias_map = hop_ctx["alias_map"]
    accts_by_obs = hop_ctx["accts_by_obs"]
    rev_ctx = hop_ctx["rev_ctx"]

    all_links = [lk for lk in (links or ()) if lk.get("from_obs") and lk.get("to_obs")]

    # Build gated directed inference adjacency using shared `build_gated_adj` / `hop_gate_ok`
    gated_adj = build_gated_adj(all_links, obs_by_id, hop_ctx, exclude_anchor=False)

    anchor = obs_by_id.get(str(anchor_id))
    hypotheses: dict[str, dict] = {}
    search_incomplete = False
    incomplete_reason = ""

    if anchor is None:
        return {
            "anchor_id": str(anchor_id),
            "observations": list(obs_by_id.values()),
            "aliases": alias_rows,
            "links": all_links,
            "canvas": {"observations": list(obs_by_id.values()), "links": all_links},
            "inference": {
                "anchor_id": str(anchor_id),
                "hypotheses": {},
                "paths": [],
                "search_incomplete": False,
                "incomplete_reason": "",
            },
        }

    # Timeless reachability on gated causal graph so we distinguish "happened before" from "not linked"
    from collections import deque
    gated_reach: set[str] = {anchor["obs_id"]}
    q_r = deque([anchor["obs_id"]])
    bfs_steps = 0
    while q_r:
        cur = q_r.popleft()
        bfs_steps += 1
        if bfs_steps % 4096 == 0:
            memguard.check()
        for lk in gated_adj.get(cur, ()):
            nxt = str(lk["to_obs"])
            if nxt not in gated_reach:
                gated_reach.add(nxt)
                q_r.append(nxt)

    # Exact earliest-arrival Dijkstra on gated directed graph (NO hop cap, NO frontier[:12], NO score floor)
    anc_id = anchor["obs_id"]
    anc_occs = _obs_occurrences(anchor)
    anc_unknown = str(anchor.get("time_kind") or "point").lower() == "unknown" or not anc_occs

    best_state: dict[str, tuple[float, int, int, list[dict]]] = {}
    used_after_reset_nodes: dict[str, tuple[int, list[dict]]] = {}
    incomplete_nodes: dict[str, str] = {}
    ambiguous_nodes: dict[str, str] = {}
    revoked_nodes: dict[str, str] = {}
    before_nodes: dict[str, str] = {}

    if not anc_unknown:
        anc_t0 = anc_occs[0][0]
        best_state[anc_id] = (anc_t0, 0, 0, [])
        pq: list[tuple[float, int, int, str, list[dict]]] = [(anc_t0, 0, 0, anc_id, [])]
        expansions = 0
        while pq:
            arr_t, rank, hops, u_id, path = heapq.heappop(pq)
            cur_best = best_state.get(u_id)
            if cur_best is not None and (arr_t, rank, hops) > (cur_best[0], cur_best[1], cur_best[2]):
                continue
            if max_expansions is not None and expansions >= int(max_expansions):
                search_incomplete = True
                incomplete_reason = STATUS_TEXT["search_incomplete"]
                break
            expansions += 1
            if expansions % 4096 == 0:
                memguard.check()
            u = obs_by_id[u_id]
            in_path = {anc_id} | {h["to_obs"] for h in path}
            for lk in gated_adj.get(u_id, ()):
                v_id = str(lk["to_obs"])
                if v_id in in_path:
                    continue
                v = obs_by_id[v_id]
                is_anc_link = bool(lk.get("anchor_entry"))
                st, nxt_t = hop_status(u, v, lk, hop_ctx, u_arr_t=arr_t)
                if st == "gated_out":
                    continue
                if st == "used_after_reset":
                    ek = str(lk.get("edge_kind") or "").lower()
                    hop_rec = {
                        "link_id": str(lk.get("link_id") or ""),
                        "from_obs": u_id,
                        "to_obs": v_id,
                        "edge_kind": ek,
                        "shared_entity": str(lk.get("shared_entity") or ""),
                        "reason": STATUS_TEXT["used_after_reset"],
                        "t0": nxt_t,
                        "anchor_entry": is_anc_link,
                    }
                    nxt_path = path if is_anc_link else (path + [hop_rec])
                    nxt_hops = hops + (0 if is_anc_link else 1)
                    if v_id not in used_after_reset_nodes or nxt_hops < used_after_reset_nodes[v_id][0]:
                        used_after_reset_nodes[v_id] = (nxt_hops, nxt_path)
                    continue
                if st == "incomplete":
                    search_incomplete = True
                    w_errs = list(getattr(witness_resolver, "errors", ()) or ())
                    w_reason = w_errs[0] if w_errs else "stored evidence could not be fully read"
                    incomplete_reason = w_reason
                    incomplete_nodes.setdefault(v_id, w_reason)
                    continue
                if st == "ambiguous":
                    ambiguous_nodes.setdefault(v_id, STATUS_TEXT["ambiguous"])
                    continue
                if st == "revoked":
                    revoked_nodes.setdefault(v_id, STATUS_TEXT["impossible_revoked"])
                    continue
                if st == "before":
                    before_nodes.setdefault(v_id, STATUS_TEXT["impossible_before"])
                    continue
                assert nxt_t is not None
                ek = str(lk.get("edge_kind") or "").lower()
                nxt_rank = rank if ek == "enables" else 1
                nxt_hops = hops + (0 if is_anc_link else 1)
                prev = best_state.get(v_id)
                if prev is not None and (prev[0], prev[1], prev[2]) <= (nxt_t, nxt_rank, nxt_hops):
                    continue
                hop_rec = {
                    "link_id": str(lk.get("link_id") or ""),
                    "from_obs": u_id,
                    "to_obs": v_id,
                    "edge_kind": ek,
                    "shared_entity": str(lk.get("shared_entity") or ""),
                    "reason": str(lk.get("reason") or ""),
                    "t0": nxt_t,
                    "anchor_entry": is_anc_link,
                }
                nxt_path = path if is_anc_link else (path + [hop_rec])
                best_state[v_id] = (nxt_t, nxt_rank, nxt_hops, nxt_path)
                heapq.heappush(pq, (nxt_t, nxt_rank, nxt_hops, v_id, nxt_path))
    else:
        for oid in gated_reach:
            if oid != anc_id:
                ambiguous_nodes[oid] = STATUS_TEXT["ambiguous"]

    paths_out = []

    def hyp_for(oid: str, status: str, *, hop_count: int = 0, hops: list | None = None,
                blocked: str | None = None, incomplete: bool | None = None) -> dict:
        return {
            "hyp_id": f"{anc_id}->{oid}",
            "anchor_id": anc_id,
            "target_id": oid,
            "status": status,
            "status_text": STATUS_TEXT[status],
            "hop_count": hop_count,
            "hops": [] if hops is None else hops,
            "blocked_reason": STATUS_TEXT[status] if blocked is None else blocked,
            "incomplete": bool(search_incomplete) if incomplete is None else incomplete,
        }

    for oid in sorted(obs_by_id):
        if oid == anc_id:
            hyp = hyp_for(oid, "anchor", blocked="")
        elif oid in best_state:
            _, rank, hops, path = best_state[oid]
            hyp = hyp_for(oid, "confirmed" if rank == 0 else "plausible", hop_count=hops, hops=path, blocked="")
            paths_out.append(hyp)
        elif oid in incomplete_nodes:
            hyp = hyp_for(oid, "search_incomplete", blocked=incomplete_nodes[oid], incomplete=True)
        elif oid in used_after_reset_nodes:
            u_hops, u_path = used_after_reset_nodes[oid]
            hyp = hyp_for(oid, "used_after_reset", hop_count=u_hops, hops=u_path)
            paths_out.append(hyp)
        elif oid in ambiguous_nodes:
            hyp = hyp_for(oid, "ambiguous")
        elif oid in revoked_nodes:
            hyp = hyp_for(oid, "impossible_revoked")
        elif oid in before_nodes or (oid in gated_reach and not search_incomplete):
            hyp = hyp_for(oid, "impossible_before")
        else:
            hyp = hyp_for(oid, "search_incomplete" if (search_incomplete and oid in gated_reach) else "unlinked")
        hypotheses[oid] = hyp

    # Item A: Derive post-reset successful use directly from evidence, independent of Dijkstra hop status
    # (so recurring logons with occurrences BEFORE and AFTER a password reset keep their confirmed/plausible
    # hop status AND still surface "the account was used after its password was reset"!).
    post_reset_uses: list[dict] = []
    seen_pru: set[tuple[str, str]] = set()
    for oid_c, o_c in obs_by_id.items():
        if str(o_c.get("kind") or "").strip().lower() != "cred_exposed":
            continue
        if str(o_c.get("cred_kind") or "password").strip().lower() == "token":
            continue
        if o_c.get("t0") is None:
            continue
        exp_t = float(o_c["t0"])
        for acct in sorted(accts_by_obs.get(oid_c) or ()):
            res_times = [tr for tr in rev_ctx["pw_resets"].get(acct, ()) if tr >= exp_t]
            if (
                o_c.get("revoked_at") is not None
                and str(o_c.get("revoked_kind") or "").strip().lower() in _PASSWORD_RESET_KINDS
                and float(o_c["revoked_at"]) >= exp_t
            ):
                res_times.append(float(o_c["revoked_at"]))
            if not res_times:
                continue
            first_res = min(res_times)
            for oid_v, o_v in obs_by_id.items():
                if not _is_successful_logon_obs(o_v):
                    continue
                if acct not in (accts_by_obs.get(oid_v) or ()):
                    continue
                post_ts = [
                    max(o0, o1)
                    for o0, o1, _ in _obs_occurrences(o_v)
                    if o0 > first_res or o1 > first_res
                ]
                if not post_ts:
                    continue
                pk = (acct, oid_v)
                if pk in seen_pru:
                    continue
                seen_pru.add(pk)
                acct_lbl = (
                    str(o_v.get("subject_val") or "")
                    if str(o_v.get("subject_typ") or "").lower() in ("account", "user")
                    else str(o_c.get("target_val") or acct)
                )
                post_reset_uses.append({
                    "principal": acct,
                    "account": acct_lbl or acct,
                    "cred_obs_id": oid_c,
                    "logon_obs_id": oid_v,
                    "exposed_at": exp_t,
                    "reset_at": first_res,
                    "used_at": max(post_ts),
                    "target_hosts": sorted(_obs_hosts(o_v, alias_map)),
                    "message": STATUS_TEXT["used_after_reset"],
                })

    witness_errors = list(getattr(witness_resolver, "errors", ()) or ())
    if witness_errors and not search_incomplete:
        search_incomplete = True
        incomplete_reason = witness_errors[0]

    return {
        "anchor_id": anc_id,
        "observations": list(obs_by_id.values()),
        "aliases": alias_rows,
        "links": all_links,
        "canvas": {"observations": list(obs_by_id.values()), "links": all_links},
        "hop_ctx": hop_ctx,
        "inference": {
            "anchor_id": anc_id,
            "hypotheses": hypotheses,
            "paths": paths_out,
            "post_reset_uses": post_reset_uses,
            "unlocked_post_lockout": list(unlocked_post_lockout or ()),
            "search_incomplete": bool(search_incomplete),
            "incomplete_reason": incomplete_reason,
            "witness_errors": witness_errors,
        },
    }
