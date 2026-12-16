"""Plain words: intervals, a behaviour row's sentence, name lists, a chain's lead sentence and its own facts."""
from __future__ import annotations

def _human_interval(sec: float) -> str:
    s = max(1, int(round(sec)))
    if s < 90:
        return "every minute"
    if s < 2700:
        mins = max(1, int(round(s / 60.0)))
        return f"every {mins} minutes"
    if s < 5400:
        return "every hour"
    if s < 79200:
        hrs = max(1, int(round(s / 3600.0)))
        return f"every {hrs} hours"
    days = max(1, int(round(s / 86400.0)))
    return "every day" if days == 1 else f"every {days} days"


def _plain_behaviour_sentence(
    *,
    entity_typ: str,
    target_typ: str,
    regime: str,
    has_baseline: bool,
    is_novel: bool,
    is_novel_pair: bool,
    is_rare: bool,
    is_periodic: bool,
    periodic_gap_s: float,
    cross_community: bool,
    role_change: bool = False,
    novel_transition: bool = False,
    rate_change: bool = False,
) -> str:
    """Render purely plain-English behavioural context (ZERO enum names, %, or scores)."""
    clauses: list[str] = []
    if role_change:
        clauses.append("acted in a new role compared with earlier activity")
    if novel_transition:
        clauses.append("follows an event sequence not seen before")
    if rate_change:
        clauses.append("sudden change in activity rate compared with earlier windows of the same length")
    if is_novel_pair:
        if entity_typ == "account" and target_typ == "host":
            clauses.append("first time this account reached this host")
        elif target_typ == "host":
            clauses.append("seen on this host for the first time")
        else:
            clauses.append("first time these entities interacted")
    if is_novel and has_baseline:
        clauses.append("no earlier activity in the prior baseline")
    elif not has_baseline and not (role_change or novel_transition or rate_change):
        clauses.append("too little earlier activity to compare against a baseline")
    if is_periodic and periodic_gap_s > 0:
        clauses.append(f"runs about {_human_interval(periodic_gap_s)}, as before")
    if is_rare:
        clauses.append("unusually high activity compared with earlier hours and peers")
    if cross_community:
        clauses.append("connects hosts that had not communicated before")
    if regime == "compromised_hub":
        clauses.append("shared host that already showed an earlier compromise")
    elif regime == "shared_infra":
        clauses.append("shared host with no earlier compromise")
    if not clauses:
        clauses.append("consistent with earlier activity")
    return "; ".join(clauses)


def _fmt_names(items: list[str], noun_plural: str) -> str:
    if not items:
        return ""
    if len(items) == 1:
        return items[0]
    if len(items) == 2:
        return f"{items[0]} and {items[1]}"
    return f"{items[0]} and {len(items) - 1} other {noun_plural}"

def _fmt_list_display(items: list[str], limit: int = 8, sep: str = "; ") -> str:
    if not items:
        return ""
    if len(items) <= limit:
        return sep.join(items)
    return f"{sep.join(items[:limit])} (+{len(items) - limit} more)"


def _chain_lead_sentence(ch: dict) -> str:
    """Build a concrete sentence naming this chain's principal(s), host(s), and episodes (B5)."""
    acct_s = _fmt_names(ch["accts_disp"], "accounts")
    host_s = _fmt_names(ch["hosts_disp"], "hosts")
    c_eps = ch["eps"]
    if c_eps:
        ep_tail = f" ({', '.join(c_eps)})" if len(c_eps) <= 8 else f" ({', '.join(c_eps[:8])}, +{len(c_eps) - 8} more)"
    else:
        ep_tail = ""
    ek = ch["eff_kinds"]
    if "used_after_reset" in ek and not (ek & {"execution", "exploit"}):
        return f"{acct_s or 'An account'} continued logging on{f' to {host_s}' if host_s else ''} after a password reset{ep_tail}."
    if "execution" in ek or "exploit" in ek:
        if "exploit" in ek and "execution" in ek:
            what = "Exploitation and host execution"
        elif "execution" in ek:
            what = "Unexpected host execution"
        else:
            what = "Exploitation activity"
        where = f" on {host_s}" if host_s else ""
        who = f" involving {acct_s}" if acct_s else ""
        return f"{what}{where}{who}{ep_tail}."
    if "compromise_logon" in ek:
        return f"{acct_s or 'An account'} logged on{f' to {host_s}' if host_s else ''} after a lockout with no unlock{ep_tail}."
    if "exfil" in ek:
        where = f" on {host_s}" if host_s else ""
        who = f" involving {acct_s}" if acct_s else ""
        return f"Data collection or exfiltration observed{where}{who}{ep_tail}."
    if "cred_access" in ek:
        where = f" on {host_s}" if host_s else ""
        who = f" involving {acct_s}" if acct_s else ""
        return f"Credential access observed{where}{who}{ep_tail}."
    if "cred_exposed" in ek:
        where = f" on {host_s}" if host_s else ""
        return f"Exposed credential for {acct_s or 'an account'} was followed by linked downstream activity{where}{ep_tail}."
    where = f" on {host_s}" if host_s else ""
    who = f" involving {acct_s}" if acct_s else ""
    return f"{ch['title']}{where}{who}{ep_tail}."


def _facts_for_chain(beh_fact_records: list[dict], ch: dict | None, kinds: tuple[str, ...]) -> list[str]:
    """Collect ALL deduplicated supporting facts belonging strictly to `ch` (never pooled across chains, zero [:3] cap!)."""
    out_f: list[str] = []
    seen_f: set[str] = set()
    if ch is not None:
        c_eps_s = set(ch["eps"])
        c_accts_c = ch["accts_canon"]
        c_accts_d = {a.lower() for a in ch["accts_disp"]}
        c_hosts_c = ch["hosts_canon"]
        c_ips_c = ch["ips_canon"]
        for fr in beh_fact_records:
            if fr["kind"] not in kinds:
                continue
            ep_r = fr["ep_ref"]
            if ep_r:
                belongs = ep_r in c_eps_s
            else:
                belongs = (
                    (fr["e_prin"] and fr["e_prin"] in c_accts_c)
                    or fr["e_low"] in c_accts_d
                    or fr["e_low"] in c_hosts_c
                    or fr["e_low"] in c_ips_c
                )
            if belongs and fr["text"] not in seen_f:
                seen_f.add(fr["text"])
                out_f.append(fr["text"])
    else:
        for fr in beh_fact_records:
            if fr["kind"] in kinds and fr["text"] not in seen_f:
                seen_f.add(fr["text"])
                out_f.append(fr["text"])
    return out_f
