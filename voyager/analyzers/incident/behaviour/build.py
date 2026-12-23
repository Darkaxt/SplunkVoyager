"""The Stage D pipeline in order: origins, profiling, effects and chains, coverage, explanations and the verdict."""
from __future__ import annotations

from pathlib import Path

from voyager.analyzers.incident.behaviour import bins, coverage, effects, profile, verdict
from voyager.analyzers.incident.behaviour.origins import _build_origins


def build_behaviour_and_hypotheses(
    ed: str | Path | None,
    res: dict | None,
    model: dict | None,
    ev_model: dict | None,
    context: dict | None = None,
) -> dict:
    """Run the full Stage D pipeline (strictly read-only over `mapper.db`):
      1. Causal zero-lookahead behavioural profiling (`ev_behaviour`).
      2. Origin deduplication & source corroboration (`ev_origin`).
      3. Competing explanations with legitimate-reactivation weighing & non-account parity (`ev_explanation`).
      4. Compact report/workspace summary (`lead_line`, `status_line`, `contradictions`, `missing_prereqs`,
         `alternatives`, `episode_context`).
    """
    ctx = context or {}
    observations = list((ev_model or {}).get("observations") or ())
    inference = (ev_model or {}).get("inference") or {}
    hypotheses = inference.get("hypotheses") or {}
    post_reset_uses = list(inference.get("post_reset_uses") or ())
    steps = list((model or {}).get("steps") or ())
    episodes_list = list(ctx.get("episodes") or ())
    compromised_hosts = effects.compromised_hosts_of(ctx, observations)

    # 1. Build independent origins (`ev_origin`) referencing Stage C's stable `obs_id`s
    obs_entity_meta = ctx.get("obs_entity_meta") or {}
    origins, obs_to_origin = _build_origins(observations, obs_entity_meta=obs_entity_meta)
    origin_by_id = {r["origin_id"]: r for r in origins}

    # 2. Causal behavioural profiling (`ev_behaviour`) over strictly earlier bins
    queries = profile.collect_queries(observations, steps, episodes_list, post_reset_uses)
    bin_scan = bins._scan_bins_ro(ed, queries["active_lows"], queries["cutoffs"],
                                  active_pairs=queries["active_pairs"], queries=queries["queries"])
    prof = profile.profile_queries(queries["queries"], bin_scan, compromised_hosts)
    beh_fact_records = prof["facts"]

    # 3. Legitimate unlocks before post-lockout logons
    unlocked_post_lockout = effects.unlocked_after_lockout(inference, observations)

    # 4. Canonical principals, effect origins, witnessed hops, post-reset weighing and chains
    alias_rows = list((ev_model or {}).get("aliases") or ())
    prin_resolver = effects.principal_resolver(alias_rows, observations, steps)
    ep_accounts, ep_hosts_map, ep_ips_map = effects.episode_entities(steps, episodes_list, prin_resolver)
    links = {"obs_meta": obs_entity_meta, "resolver": prin_resolver, "accounts": ep_accounts, "hosts": ep_hosts_map,
             "ips": ep_ips_map, "groups": queries["ep_group_by_id"]}
    hop_ctx = effects.hop_context(ev_model, observations, alias_rows, compromised_hosts, bin_scan["co_first_bin"],
                                  queries["cutoffs"])
    obs_by_id = {str(o.get("obs_id") or ""): o for o in observations if o.get("obs_id")}
    confirmed_downstream_from, downstream_of = effects.confirmed_downstream(ev_model, hypotheses, obs_by_id, hop_ctx)
    effect_by_origin, attempt_only_obs, benign_sources = effects.classify_effects(
        observations, obs_to_origin, origin_by_id, unlocked_post_lockout, confirmed_downstream_from, links,
    )
    non_anchor_adj, accepted_hop_arrivals = effects.witnessed_adjacency(ev_model, obs_by_id, hop_ctx, hypotheses)
    benign_notes: list[str] = []
    post_reset = effects.weigh_post_reset(
        post_reset_uses, observations=observations, obs_to_origin=obs_to_origin, origin_by_id=origin_by_id,
        obs_by_id=obs_by_id, prin_resolver=prin_resolver, bin_scan=bin_scan, non_anchor_adj=non_anchor_adj,
        hop_ctx=hop_ctx, effect_by_origin=effect_by_origin, links=links, periodic_entities=prof["periodic_entities"],
        beh_fact_records=beh_fact_records, benign_sources=benign_sources, benign_notes=benign_notes,
    )
    chains_by_root = effects.effect_chains(effect_by_origin, obs_by_id, non_anchor_adj, hop_ctx)

    # 5. Coverage, chain summaries and competing explanations
    top_sev = verdict.top_severity(steps)
    cov_word, cov_reason, cov_incomplete, coverage_notes = coverage.behaviour_coverage(res, bin_scan)
    critical_gap = coverage.critical_gap(res, bin_scan)
    # Pre-resolve canonical principals for beh_fact_records so chain scoping is exact
    for fr in beh_fact_records:
        fr["e_prin"] = prin_resolver.resolve(fr["e_val"]) if fr.get("e_val") else ""
    chain_objs = verdict.chain_summaries(chains_by_root, beh_fact_records, top_sev, cov_incomplete, cov_reason,
                                         critical_gap)
    out = verdict.explain(
        chain_objs=chain_objs, beh_fact_records=beh_fact_records, unlocked_post_lockout=unlocked_post_lockout,
        attempt_only_obs=attempt_only_obs, standalone_post_reset=post_reset["standalone"],
        maintenance_post_reset=post_reset["maintenance"], periodic_entities=prof["periodic_entities"],
        hypotheses=hypotheses, downstream_of=downstream_of, benign_effects=post_reset["benign_effects"],
        benign_sources=benign_sources, benign_notes=benign_notes, steps=steps, top_sev=top_sev, cov_word=cov_word,
        cov_reason=cov_reason, cov_incomplete=cov_incomplete, critical_gap=critical_gap,
        # R1 (stage F): the lead is a chain a key entity takes part in; episodes from before the flag lead as before
        keyed_eps=({str(e.get("id")) for e in episodes_list if e.get("keyed")}
                   if any("keyed" in e for e in episodes_list) else None),
        keys=list((model or {}).get("keys") or ()),
        ordinary_only=bool(effect_by_origin) and not any(m["attack"] for m in effect_by_origin.values())
        and not any(effects.attack_step(s) for s in steps),
    )
    return {
        "verdict": out["verdict"],
        "lead": out["lead"],
        "lead_line": out["lead_line"],
        "status_line": out["status_line"],
        "contradictions": out["contradictions"],
        "missing_prereqs": out["missing_prereqs"],
        "alternatives": out["alternatives"],
        "unrelated": out["unrelated"],
        "coverage_notes": coverage_notes,
        "episode_context": prof["episode_context"],
        "unlocked_post_lockout": unlocked_post_lockout,
        "post_reset_recovery": out["post_reset_recovery"],
        "accepted_hop_arrivals": accepted_hop_arrivals,
        "behaviour": prof["rows"],
        "origins": origins,
        "explanations": out["explanations"],
        "errors": list(bin_scan["errors"]),
    }
