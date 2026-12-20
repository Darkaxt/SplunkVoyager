"""Stage B2: Competing explanations and behavioural assessment for command evidence.

Separates potential security risk, malicious likelihood, operational abnormality, evidence confidence,
and observed impact independently. Evaluates variant-level deviations (true rare outliers amid repeats,
post-exposure emergence, active high-risk capabilities) without circular inference from Stage A's
suspicious/exception flags. Never treats 4648+periodicity alone as insecure, never treats missing flags
alone as expected noise, never lowers credential exposure risk because attempts failed, and never
invents percentages or inflates confidence from duplicate/repeated events.
"""
from collections import Counter, defaultdict
from .command_spool import volume

CATEGORIES = (
    "expected_noise",
    "insecure_automation",
    "malfunction",
    "unauthorized_or_suspicious",
    "insufficient_evidence",
)

CATEGORY_LABELS = {
    "expected_noise": "Expected noise / routine",
    "insecure_automation": "Insecure automation",
    "malfunction": "Malfunction / broken",
    "unauthorized_or_suspicious": "Unauthorized / suspicious",
    "insufficient_evidence": "Insufficient evidence",
}

_ACTIVE_MALICIOUS_REASONS = {
    "hidden_or_bypass",
    "download_cradle",
    "credential_access",
    "remote_exec_tool",
}


def _has_redacted_secret(g: dict) -> bool:
    for v in (g.get("variants") or ()):
        cmd = str(v.get("command_masked") or "")
        if "[masked]" in cmd or "[encoded-redacted:" in cmd:
            return True
    return False


def _family_peak(g):
    dominant = g.get("dominant_volume")
    if dominant is not None:
        return dominant
    return max((volume(v) for v in g.get("variants") or ()), default=0)


def _variant_deviations(g: dict, dominant: int, exp_rel: str) -> list:
    """Evaluate genuine variant-level deviations (rare outliers amid repeats, post-exposure emergence,
    or active high-risk patterns) without circularly trusting Stage A's repeated-suspicious exception flag."""
    from .command_evidence import rare_variant
    devs = []
    for v in (g.get("variants") or ()):
        vol = volume(v)
        reasons = set(v.get("suspicious_reasons") or ())
        active_reasons = sorted(reasons & _ACTIVE_MALICIOUS_REASONS)
        is_rare = rare_variant(vol, dominant)
        notes = []
        if is_rare:
            notes.append(f"rare outlier ({vol}x vs {dominant}x family baseline)")
        if active_reasons:
            notes.append(f"active high-risk patterns ({', '.join(active_reasons)})")
        if exp_rel == "after_exposure_only" and (is_rare or active_reasons):
            notes.append("observed after exposure in the retained period")
        if notes:
            devs.append({
                "variant_id": v.get("variant_id") or "",
                "volume": vol,
                "is_rare": is_rare,
                "active_reasons": active_reasons,
                "summary": "; ".join(notes),
            })
    return devs


def _explain(g, active_reasons, encoded_only, has_rare_outlier, deviations, exp_refs, exp_rel, secret_in_cmd,
             fail_n, effects, periodicity, linked, parent_known, unresolved_n, coverage, dominant, cohort_dom_vol):
    supporting = []
    contradicting = []
    missing = []

    if active_reasons:
        supporting.append(f"Active high-risk command indicators: {', '.join(active_reasons)}")
    elif encoded_only:
        supporting.append("Encoded command payload observed (requires decoded/authorization review)")
    if dominant == 1 and cohort_dom_vol >= 3:
        count = len(g.get("variants") or ())
        supporting.append(f"{count:,} one-off variant(s) in this family; another command family for the same "
                          f"executable, host and caller repeats {cohort_dom_vol:,} times.")
    if has_rare_outlier:
        supporting.append(f"{sum(1 for d in deviations if d['is_rare'])} rare variant outlier(s) within this command family")
    if exp_refs:
        supporting.append(f"Proven clear password exposure ({', '.join(exp_refs)}; timing: {exp_rel.replace('_', ' ')})")
    if secret_in_cmd:
        supporting.append("Redacted argument observed; redaction alone cannot establish cleartext exposure")
    if fail_n > 0:
        supporting.append(f"{fail_n} per-instance correlated authentication/execution failure(s)")
    if effects:
        supporting.append(f"{len(effects)} related authentication record(s) ({effects[0]['title']})")

    if periodicity == "periodic":
        contradicting.append(f"Regular cadence ({g.get('cadence') or 'periodic'}) consistent with scheduled automation")
    if g.get("scan_incomplete"):
        missing.append("Command scan incomplete: an encoded argument could not be fully interpreted")
    elif not active_reasons:
        contradicting.append("No active credential-access, download-cradle, bypass, or remote-exec patterns observed")
    if not effects and linked:
        contradicting.append("Explicit-credential attempt (4648) only; no independent logon or remote execution proven")
    if exp_rel == "before_exposure_only":
        contradicting.append("Command ran only before the earliest known clear credential exposure")

    if not parent_known:
        missing.append("Process ancestry not established")
    if unresolved_n > 0:
        missing.append(f"{unresolved_n} explicit-credential attempt(s) lack linked process launch telemetry")
    if not effects:
        missing.append("No independent target-side logon, network, or system-change confirmation")
    if periodicity == "unknown" or g.get("first_t") is None:
        missing.append("Missing or incomplete timestamps prevent cadence analysis")
    for cov_k, cov_v in (coverage or {}).items():
        if isinstance(cov_v, dict) and cov_v.get("status") in ("unobserved", "partial", "failed"):
            missing.append(f"Coverage gap in {cov_k}: {cov_v.get('status')}")
            break

    # 1. Observed impact (strictly independent of risk/malice)
    if effects:
        obs_impact = {
            "status": "corroborated_effect",
            "summary": f"{len(effects)} matching authentication record(s) within 120s after an attempt; causation and remote execution unproven.",
            "effects": [{"ref_id": e["ref_id"], "title": e["title"], "source": e["source"]} for e in effects],
        }
    elif linked:
        obs_impact = {
            "status": "attempt_only",
            "summary": "Explicit-credential attempt only; no successful logon or remote execution proven.",
            "effects": [],
        }
    elif not g.get("process_instances"):
        obs_impact = {"status": "record_only", "effects": [],
                      "summary": "Command recorded; process launch and completion unconfirmed."}
    else:
        obs_impact = {
            "status": "local_execution_only",
            "summary": "Local process launch observed; no downstream remote or persistent effect proven.",
            "effects": [],
        }

    return supporting, contradicting, missing, obs_impact


def _describe_lineage(g, parent_ctx, obs_impact, supporting, missing):
    descendants = parent_ctx.get("qualified_descendants") or ()
    if descendants:
        obs_impact["summary"] += (f" {len(descendants)} local descendant process(es) linked to sampled launches;"
                                  " their presence alone does not establish intent or lasting changes.")
    parent_images = {tree["ancestry"][0]["proc"].lower() for tree in (g.get("process_lineage") or {}).get("trees", ())
                     if tree.get("ancestry") and tree["ancestry"][0].get("proc")}
    parent_change = len(parent_images) > 1
    if parent_change:
        supporting.append(f"{len(parent_images)} distinct immediate parent images among sampled launches; "
                          "verify the change against the expected job configuration.")
    if parent_ctx.get("population_count", 0) > parent_ctx.get("sampled_count", 0):
        missing.append(parent_ctx["note"])
    return parent_change


def _assess_group(g: dict, corr: dict, explicit_by_id: dict, cohort_dom_vol: int, coverage: dict = None) -> dict:
    periodicity = str(g.get("periodicity") or "unknown")
    linked = bool(g.get("linked"))
    inst_n = int(g.get("process_instances") or 0)
    distinct_n = int(g.get("distinct_commands") or 0)

    exp_rel = str(corr.get("exposure_relation") or "none_known")
    exp_refs = list(corr.get("exposure_refs") or ())
    fail_n = int(corr.get("correlated_failures") or 0)
    effects = list(corr.get("observed_effects") or ())
    ctx_refs = list(corr.get("context_references") or ())
    parent_ctx = corr.get("parent_context") or {}
    parent_known = bool(parent_ctx.get("parent_known"))
    secret_in_cmd = _has_redacted_secret(g)
    has_proven_exposure = bool(exp_refs)

    unresolved_n = sum(int(explicit_by_id.get(ex_id, {}).get("unresolved_attempts") or 0)
                       for ex_id in g.get("explicit_ids") or ())
    all_reasons = {r for v in g.get("variants") or () for r in v.get("suspicious_reasons") or ()}
    active_reasons = sorted(all_reasons & _ACTIVE_MALICIOUS_REASONS)
    encoded_only = bool(all_reasons) and not active_reasons
    dominant = _family_peak(g)
    deviations = _variant_deviations(g, dominant, exp_rel)
    has_rare_outlier = any(d["is_rare"] for d in deviations)

    supporting, contradicting, missing, obs_impact = _explain(
        g, active_reasons, encoded_only, has_rare_outlier, deviations, exp_refs, exp_rel, secret_in_cmd,
        fail_n, effects, periodicity, linked, parent_known, unresolved_n, coverage, dominant, cohort_dom_vol)

    parent_change = _describe_lineage(g, parent_ctx, obs_impact, supporting, missing)

    if active_reasons or (has_rare_outlier and (encoded_only or exp_rel == "after_exposure_only")):
        category = "unauthorized_or_suspicious"
        security_risk = "high"
        malicious_likelihood = (
            "high"
            if ("credential_access" in active_reasons and effects and has_rare_outlier)
            else "moderate"
        )
        operational_abnormality = "anomalous"
        most_plausible = (
            "Suspicious command content; authorization and outcome require separate verification"
            + (" diverging as a rare outlier from a repeated baseline" if has_rare_outlier else "")
            + (" following proven clear credential exposure" if exp_rel == "after_exposure_only" else "")
            + "."
        )
        alternatives = [
            "Authorized administrative or security testing script using bypass or download mechanisms.",
            "Misconfigured deployment tool invoking non-standard arguments.",
        ]
    elif g.get("scan_incomplete"):
        category = "insufficient_evidence"
        security_risk = "high" if has_proven_exposure else "medium"
        malicious_likelihood = operational_abnormality = "unknown"
        most_plausible = "An unreadable argument prevents a complete assessment of command behaviour."
        alternatives = ["A malformed or incomplete record.", "An encoded payload with unverified intent."]
    elif fail_n >= 3 and inst_n >= 2 and not active_reasons:
        category = "malfunction"
        # Never lower credential exposure security risk just because attempts failed!
        security_risk = "high" if has_proven_exposure else ("medium" if linked else "low")
        malicious_likelihood = "low" if has_proven_exposure else "unlikely"
        operational_abnormality = "broken_failing"
        most_plausible = (
            "Possible misconfiguration: recurring activity coincides with repeated failures "
            f"({fail_n} per-instance correlated failure(s)), with no active malicious command patterns"
            + (f"; credential exposure ({', '.join(exp_refs)}) keeps security risk high." if exp_refs else ".")
        )
        alternatives = [
            "Expired or rotated service-account credential causing repeated failures.",
            "Unauthorized password reuse or spraying if caller is not authorized for target account.",
        ]
    elif periodicity == "periodic" and has_proven_exposure and not active_reasons and not has_rare_outlier:
        category = "insecure_automation"
        security_risk = "high"
        malicious_likelihood = "unlikely"
        operational_abnormality = "normal_recurring"
        most_plausible = (
            "Recurring activity involving an account with recorded password exposure"
            + (f" ({', '.join(exp_refs)})" if exp_refs else " (redacted secret in command line)")
            + "; high security exposure risk, but low likelihood of malicious intent."
        )
        alternatives = [
            "Persistent attacker task mimicking a regular schedule (cannot be ruled out without parent tree and authorization check).",
        ]
    elif encoded_only and periodicity == "periodic" and not has_rare_outlier:
        # Repeated encoded benign maintenance: do NOT call high malicious likelihood!
        category = "insufficient_evidence"
        security_risk = "high" if has_proven_exposure else "medium"
        malicious_likelihood = "low"
        operational_abnormality = "normal_recurring"
        most_plausible = (
            "Repeated periodic encoded command without active malicious patterns or rare outliers; "
            "consistent with encoded maintenance automation, though authorization and parent tree remain unverified."
        )
        alternatives = [
            "Legitimate scheduled maintenance wrapper using PowerShell encoding.",
            "Persistent scheduled task hiding benign-looking or staged logic (parent tree unknown).",
        ]
    elif unresolved_n or parent_change or not parent_known or periodicity != "periodic" or has_proven_exposure or fail_n or has_rare_outlier:
        category = "insufficient_evidence"
        security_risk = "high" if has_proven_exposure else ("medium" if (linked or encoded_only) else "low")
        malicious_likelihood = "low" if (periodicity == "periodic" and not active_reasons) else "unknown"
        operational_abnormality = "normal_recurring" if periodicity == "periodic" else "unknown"
        most_plausible = (
            "Insufficient retained evidence to confirm authorization or rule out misuse"
            + (f" ({unresolved_n} unresolved attempt(s))" if unresolved_n > 0 else "")
            + ("; periodic cadence alone does not prove benignity or insecurity." if periodicity == "periodic" else ".")
        )
        alternatives = [
            "Authorized routine administration or scheduled automation.",
            "Early reconnaissance or unauthorized credential use lacking target-side confirmation.",
        ]
    else:
        category = "expected_noise"
        security_risk = "low"
        malicious_likelihood = "unlikely"
        operational_abnormality = "normal_recurring" if periodicity == "periodic" else "elevated"
        most_plausible = "Routine command activity with corroborating context and no suspicious indicators, exposure, or failures."
        alternatives = [
            "Misuse of an authorized tool can resemble routine activity even with the same parent.",
        ]

    if parent_change and operational_abnormality in ("unknown", "normal_recurring"):
        operational_abnormality = "changed_parent"
    if effects and parent_known and not missing:
        evidence_confidence = "high"
    elif (effects or fail_n > 0 or has_proven_exposure or (active_reasons and inst_n > 0)) and unresolved_n == 0:
        evidence_confidence = "medium"
    else:
        evidence_confidence = "low"

    return {
        "group_id": g.get("group_id") or "",
        "category": category,
        "category_label": CATEGORY_LABELS[category],
        "security_risk": security_risk,
        "malicious_likelihood": malicious_likelihood,
        "operational_abnormality": operational_abnormality,
        "evidence_confidence": evidence_confidence,
        "observed_impact": obs_impact,
        "most_plausible": most_plausible,
        "alternatives": alternatives,
        "supporting_evidence": supporting,
        "contradicting_evidence": contradicting,
        "missing_evidence": missing,
        "variant_deviations": deviations,
        "context_reference_count": len(ctx_refs),
        "distinct_commands": distinct_n,
        "parent_known": parent_known,
    }


def _finding_time(g, assessment, corr):
    if assessment["category"] == "malfunction" and corr.get("failure_times"):
        return min(corr["failure_times"])
    deviations = assessment["variant_deviations"]
    for field in ("active_reasons", "is_rare"):
        ids = {d["variant_id"] for d in deviations if d[field]}
        if ids:
            return min((v["first_t"] for v in g["variants"] if v["variant_id"] in ids and v.get("first_t") is not None), default=None)
    return g.get("first_t")


def assess_command_evidence(
    command_evidence: dict,
    correlations: dict = None,
    *,
    coverage: dict = None,
) -> dict:
    """Assess all Stage A command groups and attach per-group and top-level assessment to command_evidence."""
    ce = command_evidence if isinstance(command_evidence, dict) else {}
    groups = ce.get("groups") or []
    by_group_corr = (correlations or {}).get("by_group") or {}
    explicit_by_id = {
        str(ex.get("explicit_id") or ""): ex
        for ex in (ce.get("explicit_links") or ())
        if ex.get("explicit_id")
    }

    # Neighbouring families supply context only, never per-variant rarity.
    cohort_max = defaultdict(int)
    for g in groups:
        # Many different one-off arguments are not a repeated baseline.
        vol = _family_peak(g)
        ck = (g.get("executable"), g.get("host"), g.get("caller"), bool(g.get("linked")))
        cohort_max[ck] = max(cohort_max[ck], vol)

    counts = Counter()
    corroborated_effects = 0
    parent_unknown = 0
    highlights = []
    timeline_markers = []

    for g in groups:
        g_id = g.get("group_id") or ""
        corr = by_group_corr.get(g_id) or g.get("correlation") or {}
        ck = (g.get("executable"), g.get("host"), g.get("caller"), bool(g.get("linked")))
        a = _assess_group(g, corr, explicit_by_id, cohort_max[ck], coverage=coverage)
        g["assessment"] = a
        counts[a["category"]] += 1
        if a["observed_impact"]["status"] == "corroborated_effect":
            corroborated_effects += 1
        if not a["parent_known"]:
            parent_unknown += 1
        if a["category"] in ("unauthorized_or_suspicious", "insecure_automation", "malfunction") or a["variant_deviations"]:
            hl = {
                "group_id": g_id,
                "executable": g.get("executable") or "unknown",
                "host": g.get("host") or "unknown",
                "category": a["category"],
                "category_label": a["category_label"],
                "security_risk": a["security_risk"],
                "malicious_likelihood": a["malicious_likelihood"],
                "evidence_confidence": a["evidence_confidence"],
                "observed_impact": a["observed_impact"]["status"],
                "most_plausible": a["most_plausible"],
                "first_t": g.get("first_t"),
                "last_t": g.get("last_t"),
            }
            hl["finding_t"] = _finding_time(g, a, corr)
            highlights.append(hl)
            if hl["finding_t"] is not None:
                timeline_markers.append({
                    "t": hl["finding_t"],
                    "group_id": g_id,
                    "label": f"{a['category_label']}: {g.get('executable') or 'command'} on {g.get('host') or 'host'}",
                    "category": a["category"],
                })

    priority = {"unauthorized_or_suspicious": 0, "insecure_automation": 1, "malfunction": 2}
    highlights.sort(key=lambda h: (priority.get(h["category"], 3), h["finding_t"] is None, h["finding_t"], h["group_id"]))
    timeline_markers.sort(key=lambda h: (h["t"], h["group_id"]))
    summary = {
        "version": 1,
        "counts_by_category": {cat: int(counts.get(cat, 0)) for cat in CATEGORIES},
        "corroborated_effects": corroborated_effects,
        "parent_unknown_groups": parent_unknown,
        "c_integration_ready": True,
        "highlights": highlights,
        "timeline_markers": timeline_markers,
    }
    ce["assessment"] = summary
    return summary
