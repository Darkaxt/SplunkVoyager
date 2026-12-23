"""Competing explanations and the verdict: chain summaries, the explicit confidence rule table and outranking order
(zero hidden scores), the lead, status and unknown lines, and the `ev_explanation` rows."""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone

from voyager.analyzers.incident.behaviour.origins import _ep_sort_key, _stable_id
from voyager.analyzers.incident.behaviour.thresholds import CALIBRATION_NOTE
from voyager.analyzers.incident.behaviour.wording import _chain_lead_sentence, _facts_for_chain, _fmt_list_display

_CITE_INLINE_LIMIT = 6


def _format_ep_cite(eps: list[str], t0=None, t1=None) -> str:
    """Human-readable episode citation: list names inline when small, else count + UTC date span."""
    if not eps:
        return ""
    if len(eps) <= _CITE_INLINE_LIMIT:
        return f" ({', '.join(eps)})"
    span = ""
    if t0 is not None and t1 is not None:
        try:
            d0 = datetime.fromtimestamp(float(t0), timezone.utc).strftime("%Y-%m-%d")
            d1 = datetime.fromtimestamp(float(t1), timezone.utc).strftime("%Y-%m-%d")
            span = f", on {d0} UTC" if d0 == d1 else f", {d0} to {d1} UTC"
        except (TypeError, ValueError, OSError, OverflowError):
            span = ""
    return f" ({len(eps):,} episodes{span})"


def _confidence_for(
    *,
    fatal_contradictions: int,
    missing_prereqs: int,
    observed_effects: int,
    independent_sources: int,
    cov_incomplete: bool,
    cov_reason: str,
    is_unknown_tie: bool = False,
    tie_reason: str = "",
    critical_gap: str = "",
) -> tuple[str, str]:
    """Explicit Confidence Rule Table implementation (zero hidden scores). `critical_gap` names what a coverage gap
    stopped being checked (the links or the other explanations): it caps strong and moderate at limited (#48)."""
    if is_unknown_tie:
        return "insufficient", tie_reason or "the logs do not separate the competing explanations"
    if fatal_contradictions > 0:
        return "insufficient", f"contradicted by {fatal_contradictions} observed fact(s)"
    if critical_gap and missing_prereqs == 0 and (observed_effects >= 1 or independent_sources >= 2):
        return "limited", critical_gap
    if missing_prereqs == 0 and observed_effects >= 1 and independent_sources >= 2:
        return (
            "strong",
            f"observed effect across {independent_sources} independent sources, no contradiction",
        )
    if missing_prereqs == 0 and (observed_effects >= 1 or independent_sources >= 2):
        if observed_effects >= 1:
            src_w = f"{independent_sources} independent source" if independent_sources == 1 else f"{independent_sources} independent sources"
            return "moderate", f"observed effect on {src_w}, no contradiction"
        return "moderate", f"corroborated across {independent_sources} independent sources, no contradiction"
    if observed_effects == 0 and independent_sources == 0:
        return "insufficient", "no separating evidence observed"
    if missing_prereqs > 0:
        return "limited", f"missing {missing_prereqs} prerequisite(s) for confirmation"
    if cov_incomplete:
        return "limited", f"coverage incomplete ({cov_reason})"
    return "limited", "single-source context without an observed effect"


def _rank_key(exp: dict) -> tuple[int, int, int, int]:
    """Lower tuple wins! Fixed outranking order (Adjustment #2):
    1. fewest fatal contradictions
    2. fewest missing prerequisites
    3. most observed effects (negated)
    4. most independent sources (negated)
    """
    return (
        len(exp["contradictions"]),
        len(exp["missing_prereqs"]),
        -int(exp["observed_effects"]),
        -int(exp["independent_sources"]),
    )


def top_severity(steps: list[dict]) -> str:
    """The highest step severity (low when none is higher)."""
    sev_rank = {"high": 0, "medium": 1, "low": 2, "info": 3}
    top_sev = "low"
    for st in steps:
        s_sev = str((st.get("f") or {}).get("sev") or "low").lower()
        if sev_rank.get(s_sev, 3) < sev_rank.get(top_sev, 3):
            top_sev = s_sev
    return top_sev


def chain_summaries(chains_by_root: dict[int, list[dict]], beh_fact_records: list[dict], top_sev: str,
                    cov_incomplete: bool, cov_reason: str, critical_gap: str = "") -> list[dict]:
    """One summary per chain (every metric and supporting fact scoped to that chain), strongest first."""
    chain_objs: list[dict] = []
    for _root, members in chains_by_root.items():
        # what an attack shows is counted; ordinary actions linked to it are members, and alone they are no chain
        attack = [m for m in members if m.get("attack", True)]
        if not attack:
            continue
        c_sources = {m["ind_src"] for m in attack}
        c_eps = sorted({ep_x for m in members for ep_x in m["eps"]}, key=_ep_sort_key)
        c_obs_ids = [oid_x for m in members for oid_x in m["obs_ids"]]
        c_kinds = sorted({k for m in attack for k in m["kinds"]})
        c_accts_canon = {a for m in members for a in m["accts_canon"]}
        c_hosts_canon = {h for m in members for h in m["hosts_canon"]}
        c_ips_canon = {ip for m in members for ip in m["ips_canon"]}
        c_accts: list[str] = []
        seen_ca: set[str] = set()
        c_hosts: list[str] = []
        seen_ch: set[str] = set()
        for m in attack:                    # the sentence names what the attack touched, not where daily work ran
            for a_d in m["accts_disp"]:
                if a_d.lower() not in seen_ca:
                    seen_ca.add(a_d.lower())
                    c_accts.append(a_d)
            for h_d in m["hosts_disp"]:
                if h_d.lower() not in seen_ch:
                    seen_ch.add(h_d.lower())
                    c_hosts.append(h_d)
        c_t0 = min((m["t0"] for m in attack if m["t0"] is not None), default=float("inf"))
        c_obs_cnt = len(attack)             # strictly deduplicated by origin_id!
        c_src_cnt = len(c_sources)          # strictly within this one chain!
        c_sev = "high" if any(k in ("exploit", "execution", "compromise_logon", "used_after_reset", "exfil", "cred_access") for k in c_kinds) else top_sev
        c_title = (
            "Confirmed compromise activity"
            if (c_obs_cnt >= 1 and c_src_cnt >= 2 and not critical_gap)
            else "Suspicious compromise activity"
        )
        c_conf, c_conf_reason = _confidence_for(
            fatal_contradictions=0,
            missing_prereqs=0,
            observed_effects=c_obs_cnt,
            independent_sources=c_src_cnt,
            cov_incomplete=cov_incomplete,
            cov_reason=cov_reason,
            critical_gap=critical_gap,
        )
        ch_rec = {
            "chain_id": _stable_id("CHN", ",".join(sorted(m["origin_id"] for m in members))),
            "members": members,
            "observed_effects": c_obs_cnt,
            "independent_sources": c_src_cnt,
            "eps": c_eps,
            "obs_ids": c_obs_ids,
            "eff_kinds": set(c_kinds),
            "eff_kinds_sorted": c_kinds,
            "accts_canon": c_accts_canon,
            "hosts_canon": c_hosts_canon,
            "ips_canon": c_ips_canon,
            "accts_disp": c_accts,
            "hosts_disp": c_hosts,
            "t0": c_t0,
            "severity": c_sev,
            "title": c_title,
            "confidence": c_conf,
            "confidence_reason": c_conf_reason,
        }
        ch_rec["supporting_facts"] = _facts_for_chain(beh_fact_records, ch_rec, ("role", "sequence", "rate", "anomaly"))
        ch_rec["summary_line"] = _chain_lead_sentence(ch_rec)
        chain_objs.append(ch_rec)

    # Strongest chain first: most observed effects, most independent sources, earliest t0, stable chain_id
    chain_objs.sort(key=lambda c: (-c["observed_effects"], -c["independent_sources"], c["t0"], c["chain_id"]))
    return chain_objs


def _unrelated(unrelated_chains: list[dict]) -> tuple[list[dict], list[dict]]:
    """An `unrelated` explanation and summary item for every other chain (zero cap), each with only its own facts."""
    unrelated_exps: list[dict] = []
    unrelated_out: list[dict] = []
    for uch in unrelated_chains:
        u_facts = list(uch.get("supporting_facts") or ())
        u_facts_disp = _fmt_list_display(u_facts, limit=8)
        u_fact_tail = f"; supporting context: {u_facts_disp}" if u_facts_disp else ""
        u_reason = f"{uch['confidence_reason']}{u_fact_tail}"
        u_summary = f"{uch['summary_line'].rstrip('.')}{u_fact_tail}." if u_fact_tail else uch["summary_line"]
        u_exp = {
            "exp_id": _stable_id("EXP", "unrelated", uch["chain_id"]),
            "kind": "unrelated",
            "title": f"Unrelated: {uch['title']}",
            "verdict": "unrelated",
            "severity": uch["severity"],
            "confidence": uch["confidence"],
            "confidence_reason": u_reason,
            "observed_effects": uch["observed_effects"],
            "independent_sources": uch["independent_sources"],
            "contradictions": [],
            "missing_prereqs": [],
            "supporting_eps": list(uch["eps"]),
            "supporting_obs": list(uch["obs_ids"]),
            "supporting_facts": u_facts,
            "plain_summary": u_summary,
            "calibration_note": CALIBRATION_NOTE,
        }
        unrelated_exps.append(u_exp)
        unrelated_out.append({
            "chain_id": uch["chain_id"],
            "title": uch["title"],
            "severity": uch["severity"],
            "confidence": uch["confidence"],
            "observed_effects": uch["observed_effects"],
            "independent_sources": uch["independent_sources"],
            "accounts": list(uch["accts_disp"]),
            "hosts": list(uch["hosts_disp"]),
            "episodes": list(uch["eps"]),
            "reason": u_reason,
            "supporting_facts": u_facts,
            "summary": u_summary,
        })
    return unrelated_exps, unrelated_out


def _rank(candidates: list[dict]) -> tuple[str, dict | None, list[dict]]:
    """The verdict, the lead and the credible alternatives by the explicit outranking order (zero hidden scores)."""
    non_elim = [c for c in candidates if not c["contradictions"]]
    for c in candidates:
        if c["contradictions"]:
            c["verdict"] = "eliminated"

    verdict = "unknown"
    lead: dict | None = None
    alternatives: list[dict] = []

    if len(non_elim) == 1:
        lead = non_elim[0]
        lead["verdict"] = "lead"
        verdict = "benign" if lead["kind"] == "benign" else "lead"
    elif len(non_elim) >= 2:
        ranked = sorted(non_elim, key=_rank_key)
        best, second = ranked[0], ranked[1]
        best_k, sec_k = _rank_key(best), _rank_key(second)
        if best_k < sec_k and (best["observed_effects"] > 0 or best["independent_sources"] >= 2):
            lead = best
            lead["verdict"] = "lead"
            verdict = "benign" if lead["kind"] == "benign" else "lead"
            for r in ranked[1:]:
                if r["observed_effects"] >= 1 or r["independent_sources"] >= 1:
                    r["verdict"] = "credible_alternative"
                    alternatives.append({
                        "kind": r["kind"],
                        "title": r["title"],
                        "reason": r["plain_summary"] or r["confidence_reason"],
                    })
                else:
                    r["verdict"] = "unsupported"
        else:
            verdict = "unknown"
            for r in ranked:
                r["verdict"] = "unknown_rival"
                if r["observed_effects"] >= 1 or r["independent_sources"] >= 1:
                    alternatives.append({
                        "kind": r["kind"],
                        "title": r["title"],
                        "reason": r["plain_summary"] or r["confidence_reason"],
                    })
    else:
        verdict = "unknown"
    return verdict, lead, alternatives


def _recovery(standalone_post_reset: list[dict], maintenance_post_reset: list[dict], lead_chain: dict | None,
              benign_notes: list[str], alternatives: list[dict], critical_gap: str = "") -> tuple[list[dict], list[dict]]:
    """The post-reset recovery explanation, kept beside a lead chain (and added to the alternatives)."""
    # Preserve un-eliminated post-reset recovery explanation even when an earlier unlinked pre-reset
    # chain exists (18.97 (y)): pre-reset effects stay as their own chain, and post-reset recovery is
    # NOT eliminated unless a time-respecting path from `used_at` reaches an independent effect.
    recovery_exps: list[dict] = []
    post_reset_recovery_out: list[dict] = []
    if (standalone_post_reset or maintenance_post_reset) and lead_chain is not None:
        is_maint = bool(maintenance_post_reset and not standalone_post_reset)
        rec_verdict = "benign" if is_maint else "unknown"
        rec_title = (
            "Scheduled administration or maintenance after password change"
            if is_maint
            else "Authorized recovery after password change"
        )
        rec_summary = "; ".join(benign_notes) if benign_notes else (
            "recovery after password change with no linked post-reset attack effect"
        )
        rec_reason = (
            "post-reset logon matches established repeating maintenance schedule on usual host, no post-reset contradiction"
            if is_maint
            else "no independent attack effect reached from post-reset logon time; an execution or attack effect from another source linked to the post-reset session would separate them"
        )
        rec_exp = {
            "exp_id": _stable_id("EXP", "recovery", len(standalone_post_reset), len(maintenance_post_reset)),
            "kind": "recovery",
            "title": rec_title,
            "verdict": rec_verdict,
            "severity": "low",
            "confidence": ("limited" if critical_gap else "moderate") if is_maint else "insufficient",
            "confidence_reason": critical_gap if (is_maint and critical_gap) else rec_reason,
            "observed_effects": len(maintenance_post_reset),
            "independent_sources": len(maintenance_post_reset),
            "contradictions": [],
            "missing_prereqs": [],
            "supporting_eps": [],
            "supporting_obs": [str(p.get("logon_obs_id") or "") for p in (standalone_post_reset + maintenance_post_reset) if p.get("logon_obs_id")],
            "supporting_facts": [],
            "plain_summary": rec_summary,
            "calibration_note": CALIBRATION_NOTE,
        }
        recovery_exps.append(rec_exp)
        post_reset_recovery_out.append({
            "verdict": rec_verdict,
            "title": rec_title,
            "reason": rec_reason,
            "summary": rec_summary,
        })
        alternatives.append({
            "kind": "recovery",
            "title": rec_title,
            "reason": rec_summary,
        })
    return recovery_exps, post_reset_recovery_out


def _explanation_rows(all_exps: list[dict], unlocked_post_lockout: list[dict]) -> list[dict]:
    """The `ev_explanation` rows."""
    exp_rows = []
    for e in all_exps:
        exp_rows.append({
            "exp_id": e["exp_id"],
            "kind": e["kind"],
            "title": e["title"],
            "verdict": e["verdict"],
            "severity": e["severity"],
            "confidence": e["confidence"],
            "confidence_reason": e["confidence_reason"],
            "observed_effects": e["observed_effects"],
            "independent_sources": e["independent_sources"],
            "contradictions_json": json.dumps(e["contradictions"]),
            "missing_prereqs_json": json.dumps(e["missing_prereqs"]),
            "supporting_eps_json": json.dumps(e["supporting_eps"]),
            "supporting_obs_json": json.dumps(e["supporting_obs"]),
            "plain_summary": e["plain_summary"],
            "calibration_note": e["calibration_note"],
            "meta_json": json.dumps({
                "unlocked_post_lockout": unlocked_post_lockout if e["kind"] in ("compromise", "benign") else [],
                "supporting_facts": list(e.get("supporting_facts") or ()),
                "contradiction_obs": [list(x) for x in (e.get("contradiction_obs") or ())],
                "contradiction_eps": [list(x) for x in (e.get("contradiction_eps") or ())],
            }, sort_keys=True),
        })
    return exp_rows


def lead_and_unrelated(chain_objs: list[dict], keyed_eps: set | None, keys=()) -> tuple[dict | None, list[dict]]:
    """The lead chain: the strongest one a key entity takes part in, either through one of its episodes or, for a
    chain resting on no episode, directly (a key entity among its own accounts, hosts or addresses; #121); every
    other chain is unrelated. No key entities: the strongest chain. keyed_eps None (episodes without the flag): the
    strongest chain resting on episodes, or one on none the key entities are directly in."""
    from voyager.analyzers.incident.episodes import KeyEntities
    km = KeyEntities(keys)

    def direct(c):
        return (any(km.account(a) for a in (*c.get("accts_disp", ()), *c.get("accts_canon", ())))
                or any(km.name(h) for h in (*c.get("hosts_disp", ()), *c.get("hosts_canon", ())))
                or any(km.address(ip) for ip in c.get("ips_canon", ())))

    # a chain resting on no episode needs the key entities directly, whatever the episode model (none, empty or
    # flagged); one resting on episodes needs one of theirs, unless there is no flagged model
    lead = next((c for c in chain_objs if (set(c["eps"]) & keyed_eps if c["eps"] and keyed_eps is not None
                                           else bool(c["eps"]) or not km or direct(c))), None)
    return lead, [c for c in chain_objs if c is not lead]


def explain(*, chain_objs: list[dict], beh_fact_records: list[dict], unlocked_post_lockout: list[dict],
            attempt_only_obs: list[dict], standalone_post_reset: list[dict], maintenance_post_reset: list[dict],
            periodic_entities: set, hypotheses: dict, downstream_of: dict, benign_effects: int, benign_sources: set,
            benign_notes: list[str], steps: list[dict], top_sev: str, cov_word: str, cov_reason: str,
            cov_incomplete: bool, critical_gap: str = "", keyed_eps: set | None = None, keys=(),
            ordinary_only: bool = False) -> dict:
    """`ordinary_only`: effects were seen and none shows an attack. Compromise against benign (contradictions and missing prerequisites scoped to the lead chain), the other chains
    as unrelated, post-reset recovery kept when not eliminated, the lead and status lines and the explanation rows."""
    lead_chain, unrelated_chains = lead_and_unrelated(chain_objs, keyed_eps, keys)

    comp_obs_cnt = lead_chain["observed_effects"] if lead_chain else 0
    comp_src_cnt = lead_chain["independent_sources"] if lead_chain else 0
    comp_eps = list(lead_chain["eps"]) if lead_chain else []
    eff_kinds = list(lead_chain["eff_kinds_sorted"]) if lead_chain else []
    lead_facts = list(lead_chain["supporting_facts"]) if lead_chain else _facts_for_chain(beh_fact_records, None, ("role", "sequence", "rate", "anomaly"))

    # Contradictions & missing prerequisites (scoped to lead chain ONLY!)
    comp_contradictions: list[str] = []
    comp_missing: list[str] = []
    benign_contradictions: list[str] = []
    # (h) each contradiction's own observations & structured episode refs (same order as the texts)
    comp_contra_obs: list[list[str]] = []
    comp_contra_eps: list[list[str]] = []
    benign_contra_obs: list[list[str]] = []
    benign_contra_eps: list[list[str]] = []

    if unlocked_post_lockout and lead_chain is None:
        u0 = unlocked_post_lockout[0]
        benign_effects += len(unlocked_post_lockout)
        host_part = f" before logging on to {u0['host']}" if u0.get("host") else " before the successful logon"
        benign_notes.append(
            f"account {u0['account']} was unlocked{host_part}; lockout alone does not show compromise"
        )
        comp_contradictions.append(
            f"account {u0['account']} was unlocked{host_part}"
        )
        comp_contra_obs.append([str(x) for x in (u0.get("react_obs_id"), u0.get("logon_obs_id")) if x])
        comp_contra_eps.append([])
    elif unlocked_post_lockout:
        u0 = unlocked_post_lockout[0]
        benign_notes.append(f"account {u0['account']} had a legitimate unlock before an earlier logon")

    if attempt_only_obs and lead_chain is None:
        comp_missing.append("no observed execution, compromise logon, or application effect after the request/probe")
    if standalone_post_reset and lead_chain is None:
        comp_missing.append("no independent execution or attack effect from another source linked to the post-reset session")

    # Chain-scoped periodic cadence facts support benign / maintenance (never counted as effects!)
    benign_facts = _facts_for_chain(beh_fact_records, lead_chain, ("periodic",))
    if benign_facts and lead_chain is None and not maintenance_post_reset:
        for bf in benign_facts:
            if bf not in benign_notes:
                benign_notes.append(bf)
    elif periodic_entities and lead_chain is None and not maintenance_post_reset and not benign_facts:
        benign_notes.append("activity matches an established repeating schedule")

    # Contradictions for benign hypothesis: EVERY observed effect kind in lead_chain contradicts benign (B4),
    # keeping ALL effect episodes in structured `contradiction_eps` (no cap) while keeping the sentence readable!
    if lead_chain is not None:
        ep_cite = _format_ep_cite(comp_eps, lead_chain.get("t0"), lead_chain.get("t1"))
        obs_of_kind: dict[str, list[str]] = {}
        for m in lead_chain["members"]:
            for k, ids in (m.get("obs_by_kind") or {}).items():
                obs_of_kind.setdefault(k, []).extend(ids)
        # an exposure is not its own use: the use is witnessed by the effect it is linked to
        obs_of_kind["cred_exposed"] = [t for f in obs_of_kind.get("cred_exposed", ()) for t in downstream_of.get(f, ())]

        def _of(*kinds):
            return list(dict.fromkeys(x for k in kinds for x in obs_of_kind.get(k, ())))
        if "used_after_reset" in eff_kinds:
            benign_contradictions.append(f"corroborated post-reset logon activity{ep_cite}")
        if "execution" in eff_kinds or "exploit" in eff_kinds:
            benign_contradictions.append(f"observed exploitation or unexpected host execution{ep_cite}")
        if "compromise_logon" in eff_kinds:
            benign_contradictions.append(f"successful logon after account lockout with no intervening unlock{ep_cite}")
        if "cred_access" in eff_kinds:
            benign_contradictions.append(f"observed credential dumping or credential store access{ep_cite}")
        if "exfil" in eff_kinds:
            benign_contradictions.append(f"observed data collection or exfiltration activity{ep_cite}")
        if "cred_exposed" in eff_kinds:
            benign_contradictions.append(f"exposed credential was followed by linked downstream activity{ep_cite}")
        if not benign_contradictions:
            benign_contradictions.append(f"observed compromise effect ({', '.join(eff_kinds)}){ep_cite}")
        # the same order as the texts above
        for kinds in (("used_after_reset",), ("execution", "exploit"), ("compromise_logon",), ("cred_access",),
                      ("exfil",), ("cred_exposed",)):
            if any(k in eff_kinds for k in kinds):
                benign_contra_obs.append(_of(*kinds))
                benign_contra_eps.append(list(comp_eps))
        if len(benign_contra_obs) < len(benign_contradictions):
            benign_contra_obs.append(_of(*eff_kinds))
            benign_contra_eps.append(list(comp_eps))

    temporal_contradictions: list[str] = []
    revoked_cnt = sum(1 for h in hypotheses.values() if h.get("status") == "impossible_revoked")
    if revoked_cnt and lead_chain is None and not standalone_post_reset and not maintenance_post_reset:
        temporal_contradictions.append("credential was reset or expired before attempted use")
        comp_contra_obs.append(sorted(str(h.get("target_id")) for h in hypotheses.values()
                                      if h.get("status") == "impossible_revoked" and h.get("target_id")))
        comp_contra_eps.append([])

    benign_src_cnt = len(benign_sources)

    comp_title = (
        "Confirmed compromise activity"
        if (comp_obs_cnt >= 1 and comp_src_cnt >= 2 and not comp_contradictions and not critical_gap)
        else ("Suspicious compromise activity" if comp_obs_cnt >= 1 else "Possible unauthorized attempt")
    )
    comp_conf, comp_conf_reason = _confidence_for(
        fatal_contradictions=len(comp_contradictions),
        missing_prereqs=len(comp_missing),
        observed_effects=comp_obs_cnt,
        independent_sources=comp_src_cnt,
        cov_incomplete=cov_incomplete,
        cov_reason=cov_reason,
        critical_gap=critical_gap,
    )
    lead_facts_disp = _fmt_list_display(lead_facts, limit=8)
    lead_fact_tail = f"; supporting context: {lead_facts_disp}" if lead_facts_disp else ""
    if lead_fact_tail and comp_obs_cnt:
        comp_conf_reason = f"{comp_conf_reason}{lead_fact_tail}"
    exp_comp = {
        "exp_id": _stable_id("EXP", "compromise", comp_obs_cnt, comp_src_cnt, len(comp_contradictions)),
        "kind": "compromise",
        "title": comp_title,
        "verdict": "candidate",
        "severity": (lead_chain["severity"] if lead_chain else (top_sev if steps else "low")),
        "confidence": comp_conf,
        "confidence_reason": comp_conf_reason,
        "observed_effects": comp_obs_cnt,
        "independent_sources": comp_src_cnt,
        "contradictions": comp_contradictions + temporal_contradictions,
        "contradiction_obs": comp_contra_obs,
        "contradiction_eps": comp_contra_eps,
        "missing_prereqs": comp_missing,
        "supporting_eps": comp_eps,
        "supporting_obs": list(lead_chain["obs_ids"]) if lead_chain else [],
        "supporting_facts": lead_facts,
        "plain_summary": (
            f"{comp_title}: {comp_obs_cnt} observed effect(s) across {comp_src_cnt} independent source(s){lead_fact_tail}"
            if comp_obs_cnt else f"Request or anomaly seen with no confirmed downstream effect{lead_fact_tail}"
        ),
        "calibration_note": CALIBRATION_NOTE,
    }

    if unlocked_post_lockout and lead_chain is None:
        benign_title = "Authorized recovery after account unlock"
    elif maintenance_post_reset and lead_chain is None:
        benign_title = "Scheduled administration or maintenance after password change"
    elif standalone_post_reset and lead_chain is None:
        benign_title = "Authorized recovery after password change"
    else:
        benign_title = "Routine or authorized operational activity"

    benign_conf, benign_conf_reason = _confidence_for(
        fatal_contradictions=len(benign_contradictions),
        missing_prereqs=0,
        observed_effects=benign_effects,
        independent_sources=benign_src_cnt,
        cov_incomplete=cov_incomplete,
        cov_reason=cov_reason,
        critical_gap=critical_gap,
    )
    if unlocked_post_lockout and lead_chain is None:
        benign_fact = f"account {unlocked_post_lockout[0]['account']} was unlocked before the successful logon"
    elif maintenance_post_reset and lead_chain is None:
        benign_fact = "post-reset logon matches established repeating maintenance schedule on usual host"
    else:
        benign_fact = ""
    # capped by a critical gap: the reason stays what could not be checked, the unlock or schedule is supporting context
    capped = bool(critical_gap) and benign_conf_reason == critical_gap
    if benign_fact and not capped:
        benign_conf_reason = f"{benign_fact}, no contradiction"
    ben_facts_disp = _fmt_list_display(([benign_fact] if benign_fact and capped else []) + benign_facts, limit=8)
    if ben_facts_disp and not benign_contradictions:
        benign_conf_reason = f"{benign_conf_reason}; supporting context: {ben_facts_disp}"

    exp_benign = {
        "exp_id": _stable_id("EXP", "benign", benign_effects, benign_src_cnt, len(benign_contradictions)),
        "kind": "benign",
        "title": benign_title,
        "verdict": "candidate",
        "severity": "low",
        "confidence": benign_conf,
        "confidence_reason": benign_conf_reason,
        "observed_effects": benign_effects,
        "independent_sources": benign_src_cnt,
        "contradictions": benign_contradictions,
        "contradiction_obs": benign_contra_obs,
        "contradiction_eps": benign_contra_eps,
        "missing_prereqs": [],
        "supporting_eps": [],
        "supporting_obs": [u["react_obs_id"] for u in unlocked_post_lockout if u.get("react_obs_id")],
        "supporting_facts": benign_facts,
        "plain_summary": "; ".join(benign_notes) if benign_notes else "No confirmed attack effect contradicts routine activity",
        "calibration_note": CALIBRATION_NOTE,
    }

    unrelated_exps, unrelated_out = _unrelated(unrelated_chains)

    # Rank lead vs benign strictly via explicit outranking order (zero hidden scores!)
    candidates = [exp_comp, exp_benign]
    verdict, lead, alternatives = _rank(candidates)

    if verdict == "unknown" and ordinary_only and not (attempt_only_obs or standalone_post_reset or revoked_cnt
                                                       or benign_contradictions or comp_contradictions):
        verdict, lead, alternatives = "benign", exp_benign, []
        exp_benign["verdict"], exp_comp["verdict"] = "lead", "unsupported"
        exp_benign["confidence"], exp_benign["confidence_reason"] = "limited", "no attack was seen in the logs read"
        lead_line = ("No evidence of compromise: what the logs show is ordinary activity (logons, processes, "
                     "administration), and none of it is an attack by itself.")
        lead_sev, lead_conf, lead_conf_reason = "low", "limited", exp_benign["confidence_reason"]
    elif verdict == "unknown":
        a_lbl = exp_comp["title"].lower()
        b_lbl = exp_benign["title"].lower()
        if standalone_post_reset:
            sep_fact = " An independent execution or attack effect from another source linked to the post-reset session would separate them."
        elif attempt_only_obs:
            sep_fact = " Host execution or post-request confirmation logs would separate them."
        elif cov_incomplete:
            sep_fact = f" Complete logs ({cov_reason}) would separate them."
        elif revoked_cnt:
            sep_fact = " Post-reset authentication or host execution logs would separate them."
        else:
            sep_fact = " Corroborating host execution or authentication logs would separate them."
        lead_line = f"Unknown — the logs do not separate {a_lbl} from {b_lbl}.{sep_fact}"
        lead_sev = top_sev if steps else "low"
        lead_conf, lead_conf_reason = _confidence_for(
            fatal_contradictions=0, missing_prereqs=0, observed_effects=0, independent_sources=0,
            cov_incomplete=cov_incomplete, cov_reason=cov_reason, is_unknown_tie=True,
            tie_reason=f"the logs do not separate {a_lbl} from {b_lbl}",
        )
    else:
        assert lead is not None
        if lead["kind"] == "benign" and (unlocked_post_lockout or maintenance_post_reset):
            lead_line = f"{lead['title']}: {benign_notes[0]}."
        elif lead["kind"] == "compromise" and lead_chain is not None:
            lead_line = lead_chain["summary_line"]
        else:
            lead_line = f"{lead['title']}."
        lead_sev = lead["severity"]
        lead_conf = lead["confidence"]
        lead_conf_reason = lead["confidence_reason"]

    # the verdict's line stays short: its supporting facts are the episodes and tables, and what the coverage left
    # out is told once, under Scope and limits (a status line naming them was withheld whole in the digest)
    conf_core = re.sub(r"coverage incomplete \(.*\)$", "coverage incomplete",
                       lead_conf_reason.split("; supporting context:", 1)[0])
    # an unknown verdict's line already says what the logs do not separate: the status line does not repeat it
    conf_core = "" if verdict == "unknown" else f" ({conf_core})"
    status_line = f"Severity {lead_sev} · confidence {lead_conf}{conf_core} · coverage {cov_word}"

    shown_contradictions = list(lead["contradictions"]) if lead else list(comp_contradictions + temporal_contradictions)
    shown_missing = list(lead["missing_prereqs"]) if lead else list(comp_missing)

    recovery_exps, post_reset_recovery_out = _recovery(
        standalone_post_reset, maintenance_post_reset, lead_chain, benign_notes, alternatives, critical_gap,
    )
    exp_rows = _explanation_rows(candidates + recovery_exps + unrelated_exps, unlocked_post_lockout)
    return {
        "verdict": verdict,
        "lead": {
            "kind": lead["kind"], "title": lead["title"], "severity": lead["severity"],
            "confidence": lead["confidence"], "confidence_reason": lead["confidence_reason"],
            "observed_effects": lead["observed_effects"], "independent_sources": lead["independent_sources"],
            "supporting_facts": list(lead.get("supporting_facts") or ()),
            "supporting_eps": list(lead.get("supporting_eps") or ()),
        } if lead else None,
        "lead_line": lead_line,
        "status_line": status_line,
        "contradictions": shown_contradictions,
        "missing_prereqs": shown_missing,
        "alternatives": alternatives,
        "unrelated": unrelated_out,
        "post_reset_recovery": post_reset_recovery_out,
        "explanations": exp_rows,
    }
