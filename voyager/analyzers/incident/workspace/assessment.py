"""Exposure versus compromise: credential tiers, compromised and at-risk hosts, the blast radius."""
import re

from voyager.analyzers.incident.logons import _is_external_ip
from voyager.analyzers.incident.workspace.accounts import _bare_acct, _same_acct
from voyager.analyzers.incident.workspace.labels import _short_list


_TIER_LABELS = {
    "compromise": "Likely Compromise",
    "at_risk": "At Risk — Verify",
    "log_leak": "Log Leak (Hygiene)",
    "non_secret": "Verification Only",
}
_HOST_COMPROMISE_RULES = frozenset({
    "web.cmd", "web.shell", "web.sqli", "web.traversal", "web.injection",
    "unix.revshell", "unix.tmpexec", "win.webshell", "leak.tool", "ocsf.finding",
    "ps.encoded", "ps.cradle", "ps.evasion", "ps.creds", "ps.lateral", "ps.persistence",
    "net.access", "net.execution",
})
_HOST_AT_RISK_RULES = frozenset({
    "win.account", "win.group", "win.task", "win.service",
    "win.rc4", "win.kerb.asrep", "win.kerb.delegation", "win.kerb.ntlmv1", "leak.kerb_hash",
})


# a word of the source name (not inside another word: "ad" is no part of "download")
_AUTH_SRC_HINT = re.compile(r"(?i)(?<![a-z0-9])(?:win|ldap|idp|okta|entra|azuread|sso|cloud_audit|ocsf|auth|pam|ssh"
                            r"|kerberos|radius|vpn|(?:dc|ad)(?![a-z0-9]))")
_AUTO_PARENT_HINT = re.compile(r"(?i)(?:deploy|ansible|jenkins|gitlab|github|runner|puppet|chef|cron|systemd|terraform|packer|backup)")


def _assess_exposure_and_compromise(res, model, out_eps, account_profiles, http_analysis, cmd_ids_links, unpulled):
    """Release 18.23: Separate passive information leaks in logs (hygiene) from suspected/active compromise
    and build a concrete, auditable Blast-Radius ledger ("what could have been compromised").

    Security invariant (Y2/L2): NEVER puts clear-text credential values into this structure — only refs (K##),
    credential types, accounts, hosts, sources, episodes, and evidence reasons."""
    from voyager.analyzers import incident as inc
    from voyager.analyzers.incident import creds as cr

    hits = (res or {}).get("hits") or []
    read_sources = sorted(inc._sources_read(
        res or {},
        {"steps": (model or {}).get("steps") or [], "context": (model or {}).get("context") or []},
    ))
    has_auth_logs = bool((res or {}).get("logons", {}).get("analysis", {}).get("logons")) or any(
        _AUTH_SRC_HINT.search(s) for s in read_sources
    )
    unpulled_auth = [s for s in (unpulled or []) if _AUTH_SRC_HINT.search(str(s))]

    # Index account profiles by exact lowercase and bare username (list to avoid domain cross-matching)
    prof_by_low = {}
    prof_by_bare = {}
    for p in (account_profiles or []):
        low = str(p.get("account") or "").strip().lower()
        if low:
            prof_by_low[low] = p
            prof_by_bare.setdefault(_bare_acct(low), []).append(p)

    def _match_prof(acct_name):
        low = str(acct_name or "").strip().lower()
        if not low or low == "not named":
            return None
        exact = prof_by_low.get(low)
        if exact is not None:
            return exact
        cands = [p for p in prof_by_bare.get(_bare_acct(low), ()) if _same_acct(low, p.get("account"))]
        return cands[0] if len(cands) == 1 else None

    # Index active-attack / IDS / HTTP-exploit evidence by host and episode ID
    exploit_hosts = {}      # host_low -> [reason, ...]
    exploit_host_eps = {}   # host_low -> set(ep_ids)
    for it in (http_analysis or {}).get("items") or []:
        stage = str(it.get("stage") or "").lower()
        if stage in ("exploitation", "extraction"):
            site = str(it.get("site") or "").strip().lower()
            if site and site != "(unknown host)":
                cat_l = it.get("category_label") or it.get("category") or "HTTP attack"
                exploit_hosts.setdefault(site, []).append(f"HTTP {stage}: {cat_l}")
                exploit_host_eps.setdefault(site, set()).update(it.get("episodes") or [])

    ids_eps = set()
    ids_hosts = {}          # host_low -> set(ep_ids)
    for lk in (cmd_ids_links or []):
        for k in ("cmd_ep", "ids_ep"):
            if lk.get(k):
                ids_eps.add(lk[k])
    attack_hosts = {}       # host_low -> [title, ...] (direct host execution / exploitation)
    attack_host_eps = {}    # host_low -> set(ep_ids)
    admin_hosts = {}        # host_low -> [title, ...] (directory / service / ticket audit events -> at_risk only)
    admin_host_eps = {}     # host_low -> set(ep_ids)
    domain_ents = {
        str(x.get("value") or "").strip().lower()
        for e in (out_eps or [])
        for x in (e.get("ents") or [])
        if x.get("typ") == "domain" and str(x.get("value") or "").strip()
    }
    for e in (out_eps or []):
        if e.get("state") == "base":
            continue
        eid = e["id"]
        ehosts = [str(h).strip().lower() for h in (e.get("hosts") or []) if str(h or "").strip()]
        dets = e.get("det_items") or []
        is_ids = any(d.get("rule") == "ids.alert" for d in dets) or bool(e.get("ids_matches")) or bool(e.get("cmd_matches"))
        if is_ids:
            ids_eps.add(eid)
            for h in ehosts:
                ids_hosts.setdefault(h, set()).add(eid)
        for d in dets:
            rule = str(d.get("rule") or "")
            if rule in _HOST_COMPROMISE_RULES:
                for h in ehosts:
                    attack_hosts.setdefault(h, []).append(d.get("title") or rule)
                    attack_host_eps.setdefault(h, set()).add(eid)
            elif rule in _HOST_AT_RISK_RULES:
                for h in ehosts:
                    if h in domain_ents:
                        continue
                    admin_hosts.setdefault(h, []).append(d.get("title") or rule)
                    admin_host_eps.setdefault(h, set()).add(eid)

    cred_assessments = []
    by_ref = {}
    blast_by_key = {}       # (kind, asset_low) -> dict

    def upsert_blast(kind, asset, tier, exposure_vector, reason, touched=(), episodes=(), sources=(), post_use="", direct_abuse=False):
        from voyager import pivot_graph
        asset_s = str(asset or "").strip()
        if not asset_s or asset_s.lower() in ("not named", "(unknown host)", "—"):
            return
        if kind == "Account" and not pivot_graph.valid_entity("account", asset_s):
            return
        if kind in ("Host", "Host / Service", "Host / Web App") and not pivot_graph.valid_entity("host", asset_s):
            return
        tier_rank = {"compromise": 0, "at_risk": 1, "log_leak": 2, "non_secret": 3}
        canon_kind = "account" if "account" in kind.lower() else "host"
        k = (canon_kind, asset_s.lower())
        cur = blast_by_key.get(k)
        if cur is None:
            cur = blast_by_key[k] = {
                "kind": kind,
                "asset": asset_s,
                "tier": tier,
                "tier_label": _TIER_LABELS.get(tier, tier),
                "exposure_vector": exposure_vector,
                "reasons": [],
                "touched": [],
                "episodes": [],
                "sources": [],
                "post_use": post_use,
                "direct_abuse": bool(direct_abuse),
            }
        else:
            if tier_rank.get(tier, 3) < tier_rank.get(cur["tier"], 3):
                cur["tier"] = tier
                cur["tier_label"] = _TIER_LABELS.get(tier, tier)
                cur["kind"] = kind
            if direct_abuse:
                cur["direct_abuse"] = True
            if exposure_vector and not cur["exposure_vector"]:
                cur["exposure_vector"] = exposure_vector
            if post_use and not cur["post_use"]:
                cur["post_use"] = post_use
        if reason and reason not in cur["reasons"]:
            cur["reasons"].append(reason)
        for t_item in (touched or ()):
            ts = str(t_item or "").strip()
            if ts and ts not in cur["touched"]:
                cur["touched"].append(ts)
        for eid in (episodes or ()):
            if eid and eid not in cur["episodes"]:
                cur["episodes"].append(eid)
        for src in (sources or ()):
            if src and src not in cur["sources"]:
                cur["sources"].append(src)

    # 1. Assess every credential row
    raw_creds = list((model or {}).get("creds") or [])
    for r in raw_creds:
        ref = r["n"]
        verd = str(r.get("verdict") or "")
        ctype = cr.cred_type(r.get("value") or "", r.get("fields") or (), verd)
        pq = cr.password_quality(r.get("value") or "", verd=verd, ctype=ctype)
        acc = str(r.get("account") or "").strip()
        has_acc = bool(acc and acc.lower() != "not named")
        hosts = sorted(r.get("hosts") or ())
        hosts_low = [h.lower() for h in hosts]
        srcs = list(r.get("sources") or ())
        eps = list(dict.fromkeys(str(s["n"]) for s in (r.get("steps") or []) if "n" in s))
        channels = [inc._DISCLOSED_CELL[c] for c in (r.get("channels") or ())]
        t_leak = r.get("t0")

        # Inspect sample raw records for DEBUG / automation / SSO / ExecuteCommand context
        raw_samples = []
        for idx in sorted(r.get("hits") or ())[:5]:
            if 0 <= idx < len(hits):
                raw_samples.append(str(hits[idx].get("raw") or ""))
        joined_raw = " ".join(raw_samples)
        is_debug_log = bool(re.search(r'(?i)(?:\blevel[=:]\s*["\']?debug\b|"level"\s*:\s*"debug"|\bdebug\b.*\bprompt_token_ids\b)', joined_raw))
        is_auto_script = bool(_AUTO_PARENT_HINT.search(joined_raw))
        is_cloud_exec = "ExecuteCommand" in joined_raw
        is_cloud_sso = "ReservedSSO_" in joined_raw

        # Determine Exposure Vector & Who Could Have Seen It
        ch_low = " ".join(channels).lower()
        fld_low = " ".join(str(f).lower() for f in (r.get("fields") or ()))
        is_network_exposed = any(k in ch_low for k in ("request url", "url user", "http", "network", "header")) or "url" in fld_low
        is_cmdline_exposed = any(k in ch_low for k in ("command", "-u", "process")) or "-u" in fld_low or is_cloud_exec
        if is_network_exposed:
            exp_vec = "Transmitted in HTTP URL / network request"
            who_see = "Network path, proxies, remote server, and log readers"
        elif is_cmdline_exposed:
            exp_vec = "Passed on command line / container exec"
            who_see = "Host/container process table, audit logs, and Splunk log readers"
        else:
            exp_vec = "Logged in internal application / telemetry log"
            who_see = "Internal log storage and Splunk readers only"

        # Non-secret verification rows (hashes, redacted masks, placeholders, bare key IDs)
        if verd in (cr.HASHED, cr.REDACTED, cr.PLACEHOLDER, cr.KEY_ID):
            item = {
                "ref": ref, "cred_type": ctype, "verdict": verd, "account": acc or "not named",
                "hosts": hosts, "sources": srcs, "episodes": eps,
                "tier": "non_secret", "tier_label": _TIER_LABELS["non_secret"],
                "quality": "", "quality_label": "", "quality_detail": "",
                "exposure_vector": exp_vec, "who_could_see": who_see,
                "risk_reasons": [], "mitigating": [f"Value is {verd} ({r.get('why') or 'not a usable clear secret'})"],
                "blast_radius": [], "blind_spots": [],
            }
            cred_assessments.append(item)
            by_ref[ref] = item
            continue

        # Live secret (clear password, private key, API key, session token, JWT)
        is_reusable = ctype in ("Password", "Private Key", "API Key") or verd == cr.PRIVATE_KEY
        is_ephemeral = ctype in ("Session Token", "JWT", "Token", "UUID / ID")

        risk_reasons = []
        mitigating = []
        blind_spots = []
        touched = []
        post_use = ""

        # Check Account Profile correlation (abuse / post-exposure logons / blast radius)
        prof = _match_prof(acc) if has_acc else None
        direct_abuse = False
        active_compromise_signal = False
        medium_risk_signal = False

        if prof:
            if prof.get("after_lock"):
                direct_abuse = True
                active_compromise_signal = True
                risk_reasons.append("Succeeded logging on AFTER lockout")
            elif prof.get("after_failures"):
                direct_abuse = True
                active_compromise_signal = True
                risk_reasons.append("Succeeded logging on after repeated failures")
            ext_ips = [s.split(" ", 1)[0] for s, _ in (prof.get("top_sources") or []) if _is_external_ip(s)]
            if ext_ips:
                direct_abuse = True
                active_compromise_signal = True
                risk_reasons.append(f"Logged on from external IP(s): {', '.join(ext_ips[:3])}")
            if prof.get("locked") and not prof.get("after_lock") and not prof.get("unlocked_after_lock"):
                medium_risk_signal = True
                risk_reasons.append(f"Had {prof['locked']} lockout event(s)")
            # Post-exposure target / activity check
            if t_leak is not None:
                post_targets = [t["label"] for t in (prof.get("targets") or []) if t.get("t0") is not None and t["t0"] >= t_leak]
                seen_after = any((t.get("t1") or 0) >= t_leak for t in (prof.get("targets") or []))
                if post_targets:
                    tgt_list_s = ", ".join(post_targets) if len(post_targets) <= 10 else f"{len(post_targets)} target hosts"
                    post_use = f"{len(post_targets)} new target(s) accessed at/after exposure ({tgt_list_s})"
                    medium_risk_signal = True
                    risk_reasons.append(f"New target(s) accessed after first exposure: {tgt_list_s}")
                elif seen_after:
                    post_use = f"Ongoing logons after exposure ({prof['ok']:,} OK across {len(prof.get('targets') or [])} target(s))"
            for t in (prof.get("targets") or [])[:6]:
                touched.append(f"Target: {t['label']} ({t['ok']:,} OK)")
            for act in (prof.get("actions") or [])[:4]:
                obj_s = ", ".join((act.get("objects") or [])[:2])
                touched.append(f"{act.get('action') or 'action'}: {obj_s or act.get('summary') or act.get('source')}")
        else:
            if has_acc and is_reusable:
                if not has_auth_logs:
                    blind_spots.append(f"No logon/auth logs pulled to verify whether {acc} was used after exposure")
                elif unpulled_auth:
                    blind_spots.append(f"Unpulled auth source(s) ({_short_list(unpulled_auth, 2)}) may hold usage of {acc}")
            elif not has_acc and is_reusable:
                blind_spots.append(f"{ref} ({ctype}) has no named account in the log — check which service/user owns it")

        # Check Host & Episode active-attack correlation:
        # Only direct HTTP exploitation/extraction or direct episode-level IDS correlation marks compromise on its own;
        # host-only IDS/detection proximity (e.g. generic curl Suricata alert on same host) is At-Risk until
        # confirmed by a time-consistent compromise chain from the Main Anchor!
        for h in hosts_low:
            if h in exploit_hosts:
                active_compromise_signal = True
                risk_reasons.append(f"Host {h} had active {exploit_hosts[h][0]}")
            if h in attack_hosts:
                medium_risk_signal = True
                risk_reasons.append(f"Host {h} had attack detection ({attack_hosts[h][0]})")
            if h in ids_hosts:
                medium_risk_signal = True
                risk_reasons.append(f"Suricata/IDS alert on same host {h} ({', '.join(sorted(ids_hosts[h])[:3])})")
        if any(eid in ids_eps for eid in eps):
            medium_risk_signal = True
            risk_reasons.append("Directly correlated with Suricata/IDS alert episode")
        if is_network_exposed and is_reusable:
            risk_reasons.append("Reusable secret transmitted over HTTP URL / network channel")
            medium_risk_signal = True
        if is_cloud_exec:
            medium_risk_signal = True
            risk_reasons.append("Temporary cloud session credentials injected via interactive container ExecuteCommand shell")

        # Mitigating / passive log-hygiene factors
        if pq["code"] == "identifier_like":
            mitigating.append("Lowercase word + digits pattern — verify whether real password or non-secret identifier")
        if is_debug_log:
            mitigating.append("Logged inside DEBUG application output")
        if is_auto_script and not active_compromise_signal:
            mitigating.append("Appeared inside an internal automation/deployment script")
        if is_ephemeral:
            mitigating.append(f"Short-lived / non-human {ctype} (not a reusable user password)")
        if is_cloud_sso and not active_compromise_signal:
            mitigating.append("Initiated by a federated SSO role session (verify if authorized admin work)")
        if not is_network_exposed and not active_compromise_signal:
            mitigating.append("Observed in internal logs only (no external exposure or attack correlation seen)")
        if prof and not prof.get("after_lock") and not prof.get("after_failures") and (not prof.get("locked") or prof.get("unlocked_after_lock")) and not active_compromise_signal:
            mitigating.append(f"No failed-then-OK, lockout, or external-IP logon anomalies seen for {prof['account']}")

        # Final deterministic Tier assignment (will be reconciled with Time-Consistent Chains next!)
        if active_compromise_signal:
            tier = "compromise"
        elif is_ephemeral or verd == cr.TOKEN:
            # Tokens/JWTs/session tokens are a verdict of their own and are not expanded or promoted to
            # At Risk on host-proximity alone; keep in passive log_leak unless direct abuse/exploit occurred.
            tier = "log_leak"
        elif is_reusable and (medium_risk_signal or not is_debug_log):
            if (is_debug_log or is_auto_script or pq["code"] == "identifier_like") and not medium_risk_signal and not is_network_exposed:
                tier = "log_leak"
            else:
                tier = "at_risk"
                if not risk_reasons:
                    risk_reasons.append(f"Reusable {ctype} exposed in clear text; verify account activity and rotate")
        elif medium_risk_signal:
            tier = "at_risk"
        else:
            tier = "log_leak"

        if not touched:
            touched = [f"Host: {h}" for h in hosts[:5]] or [f"Source: {s}" for s in srcs[:3]]

        item = {
            "ref": ref, "cred_type": ctype, "verdict": verd, "account": acc or "not named",
            "hosts": hosts, "sources": srcs, "episodes": eps,
            "tier": tier, "tier_label": _TIER_LABELS[tier],
            "quality": pq["code"], "quality_label": pq["label"], "quality_detail": pq["detail"],
            "direct_abuse": bool(direct_abuse),
            "is_hygiene_ctx": bool(is_debug_log or is_auto_script or is_ephemeral or (pq["code"] == "identifier_like" and not direct_abuse)),
            "exposure_vector": exp_vec, "who_could_see": who_see,
            "risk_reasons": list(dict.fromkeys(risk_reasons))[:5],
            "mitigating": list(dict.fromkeys(mitigating))[:4],
            "blast_radius": touched[:8],
            "blind_spots": blind_spots[:3],
        }
        cred_assessments.append(item)
        by_ref[ref] = item

        if tier in ("compromise", "at_risk"):
            if has_acc:
                blast_acct = (prof.get("account") or acc) if prof else acc
                upsert_blast(
                    "Account", blast_acct, tier, exp_vec,
                    (risk_reasons[0] if risk_reasons else f"{ctype} exposed ({ref})"),
                    touched=touched, episodes=eps, sources=srcs, post_use=post_use,
                    direct_abuse=direct_abuse,
                )
            elif hosts:
                upsert_blast(
                    "Host / Service", hosts[0], tier, exp_vec,
                    (risk_reasons[0] if risk_reasons else f"Unnamed {ctype} exposed ({ref})"),
                    touched=touched, episodes=eps, sources=srcs, post_use=post_use,
                    direct_abuse=direct_abuse,
                )

    # 2. Add non-credential compromised/at-risk Accounts (from logon anomalies even without a clear password)
    for p in (account_profiles or []):
        acct = p.get("account") or ""
        if not acct:
            continue
        ext_ips = [s.split(" ", 1)[0] for s, _ in (p.get("top_sources") or []) if _is_external_ip(s)]
        acc_reasons = []
        acc_tier = "baseline"
        if p.get("after_lock"):
            acc_tier = "compromise"
            acc_reasons.append("Successful logon after account lockout")
        elif p.get("after_failures"):
            acc_tier = "compromise"
            acc_reasons.append(f"Successful logon after repeated failures ({p['bad']:,} failed)")
        elif ext_ips:
            acc_tier = "compromise"
            acc_reasons.append(f"Logons from external IP(s): {', '.join(ext_ips[:3])}")
        elif p.get("locked") and not p.get("unlocked_after_lock"):
            acc_tier = "at_risk"
            acc_reasons.append(f"Account locked out ({p['locked']:,} event(s))")
        acct_creds = [c for c in cred_assessments if _same_acct(c["account"], acct)]
        if any(c["tier"] == "compromise" for c in acct_creds):
            acc_tier = "compromise"
        elif acc_tier == "baseline" and any(c["tier"] == "at_risk" for c in acct_creds):
            acc_tier = "at_risk"
        elif acc_tier == "baseline" and any(c["tier"] == "log_leak" for c in acct_creds):
            acc_tier = "log_leak"
        p["compromise_tier"] = acc_tier
        p["is_compromised"] = acc_tier in ("compromise", "at_risk")
        if acc_tier in ("compromise", "at_risk") and acc_reasons:
            touched = [f"Target: {t['label']} ({t['ok']:,} OK)" for t in (p.get("targets") or [])[:6]]
            for act in (p.get("actions") or [])[:4]:
                obj_s = ", ".join((act.get("objects") or [])[:2])
                touched.append(f"{act.get('action') or 'action'}: {obj_s or act.get('summary') or act.get('source')}")
            upsert_blast(
                "Account", acct, acc_tier, "Authentication / logon telemetry",
                acc_reasons[0], touched=touched,
                sources=[s for s, _ in (p.get("top_sourcetypes") or [])[:3]],
                direct_abuse=(acc_tier == "compromise"),
            )

    # 3. Add compromised/at-risk Hosts from HTTP exploitation, attack detections, or correlated IDS
    for h_low, rlist in exploit_hosts.items():
        upsert_blast(
            "Host / Web App", h_low, "compromise", "External / HTTP attack traffic",
            rlist[0], touched=[f"Exploited endpoint on {h_low}"],
            episodes=sorted(exploit_host_eps.get(h_low, ())),
            direct_abuse=True,
        )
    for h_low, rlist in attack_hosts.items():
        upsert_blast(
            "Host", h_low, "compromise", "Host execution / persistence / exfil detection",
            rlist[0], touched=[f"Compromised/targeted host: {h_low}"],
            episodes=sorted(attack_host_eps.get(h_low, ())),
            direct_abuse=True,
        )
    for h_low, rlist in admin_hosts.items():
        if h_low not in exploit_hosts and h_low not in attack_hosts:
            upsert_blast(
                "Host", h_low, "at_risk", "Directory / admin audit event",
                rlist[0], touched=[f"Audited host: {h_low}"],
                episodes=sorted(admin_host_eps.get(h_low, ())),
                direct_abuse=False,
            )
    for h_low, eids in ids_hosts.items():
        if h_low not in exploit_hosts and h_low not in attack_hosts:
            upsert_blast(
                "Host", h_low, "at_risk", "Suricata / IDS network alert",
                f"Correlated IDS alert(s) on {h_low}", touched=[f"Flagged host: {h_low}"],
                episodes=sorted(eids),
            )

    # Aggregate overall verification blind spots
    global_blind_spots = []
    if unpulled_auth:
        global_blind_spots.append(
            f"Unpulled auth/identity log source(s) could confirm or rule out credential abuse: {_short_list(unpulled_auth, 4)}"
        )
    if any(c["tier"] in ("compromise", "at_risk") for c in cred_assessments) and not has_auth_logs:
        global_blind_spots.append(
            "No Windows/Linux/IdP logon telemetry was found in pulled sources — check authentication logs for exposed accounts."
        )
    unnamed_reusable = sum(
        1 for c in cred_assessments if c["account"] == "not named" and c["tier"] in ("compromise", "at_risk")
    )
    if unnamed_reusable:
        global_blind_spots.append(
            f"{unnamed_reusable} exposed reusable secret(s) have no account name in the log line — verify owning service/user."
        )

    tier_ord = {"compromise": 0, "at_risk": 1, "log_leak": 2, "non_secret": 3}
    blast_radius = sorted(blast_by_key.values(), key=lambda b: (tier_ord.get(b["tier"], 3), b["kind"], b["asset"].lower()))
    cred_assessments.sort(key=lambda c: (tier_ord.get(c["tier"], 3), c["ref"]))

    n_comp_creds = sum(1 for c in cred_assessments if c["tier"] == "compromise")
    n_risk_creds = sum(1 for c in cred_assessments if c["tier"] == "at_risk")
    n_leak_creds = sum(1 for c in cred_assessments if c["tier"] == "log_leak")
    n_comp_total = max(n_comp_creds, sum(1 for b in blast_radius if b["tier"] == "compromise"))
    n_risk_total = max(n_risk_creds, sum(1 for b in blast_radius if b["tier"] == "at_risk"))

    return {
        "summary": {
            "has_findings": bool(n_comp_total or n_risk_total or n_leak_creds),
            "compromise_count": n_comp_total,
            "at_risk_count": n_risk_total,
            "log_leak_count": n_leak_creds,
            "compromise_creds": n_comp_creds,
            "at_risk_creds": n_risk_creds,
            "non_secret_creds": sum(1 for c in cred_assessments if c["tier"] == "non_secret"),
            "quality_counts": {
                "strong": sum(1 for c in cred_assessments if c.get("quality") == "strong"),
                "moderate": sum(1 for c in cred_assessments if c.get("quality") == "moderate"),
                "weak": sum(1 for c in cred_assessments if c.get("quality") == "weak"),
                "identifier_like": sum(1 for c in cred_assessments if c.get("quality") == "identifier_like"),
            },
        },
        "blast_radius": blast_radius,
        "credentials": cred_assessments,
        "by_ref": by_ref,
        "blind_spots": global_blind_spots,
    }
