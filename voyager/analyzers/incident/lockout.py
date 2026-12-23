"""An account that is locked, disabled or whose password expired, and that something keeps trying.

That is what an outdated saved password looks like: a service, a scheduled task, a mapped drive or a phone goes on
with it after it stopped working. It is told as that only while the selected account's own logons agree with it from
their first to their last: a burst of wrong passwords, a client that fails against many accounts, or a logon that
succeeds from a new client while the account is refused each speak for guessing instead, and are never explained
away."""
from collections import Counter
import re

from voyager.analyzers.incident.fmt import when

MIN_REFUSED = 5             # refusals of one account before it is told as something that keeps trying
SPRAY = 3                   # accounts one client fails against besides the selected ones: not one saved password
CRITERION = (f"at least {MIN_REFUSED} logons refused because the account was locked, disabled or expired; no burst of "
             f"wrong passwords, no client of it failing against {SPRAY} or more other accounts, and no logon from a new "
             f"client that worked after wrong passwords, or between the first refusal and an unlock.")
_ANY = "locked, disabled or expired"
_STATE = {"locked": "locked", "expired": "with an expired password"}


def state(e):
    """Why a logon was refused whatever its password ("locked", "disabled", "with an expired password"), or None."""
    meaning = str(e.get("meaning") or "").lower()
    if "disabled/locked/expired" in meaning:      # one Kerberos answer for the three
        return _ANY
    if e.get("result") in _STATE:
        return _STATE[e["result"]]
    if "disabled" in meaning:
        return "disabled"
    return "with a password that must change" if "must change" in meaning else None


def domain(e):
    """The domain of a logon event's account: a Windows event's target; another source's is the system logged on to,
    and a lockout record's is the computer the tries came from."""
    return str(e.get("target") or "") if re.match(r"4(?!740)[67]\d\d\b", str(e.get("code") or "")) else ""


class Watch:
    """The selected accounts' logons in time order, kept as counts per client."""

    def __init__(self):
        self.accounts = {}      # user -> its records, one per domain
        self.locks = {}         # user -> [(t, computer)]: a lockout record does not say its account's domain

    def _account(self, e):
        """The record of an event's account: a Kerberos record gives no domain, another the short or the full name."""
        from voyager.cred_seeds import same_domain
        dom = domain(e).lower()
        mine = self.accounts.setdefault(str(e["account"]).lower(), [])
        a = next((x for x in mine if same_domain(x["domain"], dom)), None)
        if a is None:
            a = {"account": e["account"], "domain": dom, "event": e, "refused": Counter(), "clients": {}, "before": 0,
                 "after": 0, "wrong": 0, "first": None, "last": None, "used": set(), "failed": {}, "pending": None,
                 "guessed": [], "new": {}}
            mine.append(a)
        elif dom and not a["domain"]:
            a["domain"], a["event"] = dom, e
        return a

    def observe(self, e):
        if e.get("t") is None or not e.get("account"):
            return
        if str(e.get("code") or "").startswith("4740"):        # the lockout itself, not a try
            by = e.get("src_ip") or e.get("src_host") or e.get("target") or ""      # there, the calling computer
            self.locks.setdefault(str(e["account"]).lower(), []).append((e["t"], str(by)))
            return
        a = self._account(e)
        client = str(e.get("src_ip") or e.get("src_host") or "")
        name = str(e.get("src_host") or "") if e.get("src_ip") else ""
        if e["result"] == "success":
            a["before" if a["first"] is None else "after"] += 1
            if a["first"] is not None and client not in a["used"]:
                a["new"][client] = e["t"]              # its first logon from there, after the first refusal
            # a client's first logon after its own wrong passwords, or after anyone's since the last logon that worked
            wrong = a["failed"].get(client) or a["pending"]
            if wrong is not None and client not in a["used"]:
                a["guessed"].append((wrong, e["t"]))
            a["used"].add(client)
            a["pending"] = None
            return
        why = state(e)
        if why is None:
            a["wrong"] += e.get("result") == "invalid credentials"
            a["pending"] = a["failed"][client] = e["t"]
            return
        a["refused"][why] += 1
        a["first"] = e["t"] if a["first"] is None else a["first"]
        a["last"] = e["t"]
        c = a["clients"].setdefault(client, {"n": 0, "name": name, "hosts": Counter(), "last": None, "gaps": Counter()})
        c["n"] += 1
        c["name"] = c["name"] or name
        c["hosts"][str(e.get("target_host") or e.get("host") or "")] += 1
        if c["last"] is not None and e["t"] > c["last"]:
            gap = e["t"] - c["last"]
            c["gaps"][round(gap / 60) * 60 if gap >= 90 else round(gap)] += 1
        c["last"] = e["t"]


def _every(c):
    """", about every 5 min" when at least half of a client's tries come at one pace."""
    if sum(c["gaps"].values()) < 3:
        return ""
    gap, n = c["gaps"].most_common(1)[0]
    if gap <= 0 or 2 * n < sum(c["gaps"].values()):
        return ""
    return f", about every {gap} s" if gap < 90 else f", about every {round(gap / 60)} min" if gap < 5400 \
        else f", about every {gap / 3600:.1f} h"


def _against(a, others, unlocks, guessed):
    """Why an account's refusals are not told as an outdated password, or ""."""
    if a["account"].lower() in guessed:
        return "a burst of wrong passwords"
    if any(others.get(c, 0) >= SPRAY for c in (*a["clients"], *a["failed"])):
        return "a client that fails against many accounts"
    if any(not any(t0 <= u <= t for u in unlocks) for t0, t in a["guessed"]):
        return "a first logon from a client after wrong passwords"
    if any(not any(a["first"] <= u <= t for u in unlocks) for t in a["new"].values()):
        return "a logon from a new client while the account was refused"
    return ""


def explain(watch, lk_ctx, others, guessed):
    """One record per selected account that something keeps trying though it is refused, in the order of its first
    refusal: {"account", "first", "last", "refused", "text", "title"}. `others`: how many other accounts each client
    failed against; `guessed`: the accounts a password-guessing step names (lowercased)."""
    out = []
    for user, a, alone in ((u, a, len(mine) == 1) for u, mine in watch.accounts.items() for a in mine):
        n = sum(a["refused"].values())
        if n < MIN_REFUSED:
            continue
        unlocks = sorted((lk_ctx or {}).get("reacts_by_principal", {}).get(lk_ctx["resolve_event"](a["event"]), ())) \
            if lk_ctx else []
        unlocks = [u[0] if isinstance(u, (tuple, list)) else u for u in unlocks]
        if _against(a, others, unlocks, guessed):
            continue
        locks = watch.locks.get(user, ()) if alone else ()      # two accounts of one name: whose is not said
        lock = max((x for x in locks if x[0] <= a["first"]), default=min(locks, default=None))
        out.append({"account": a["account"], "first": a["first"], "last": a["last"], "refused": n,
                    "title": "Outdated saved password", "text": _text(a, n, unlocks, lock)})
    return sorted(out, key=lambda r: r["first"])


def _text(a, n, unlocks, lock):
    states = [s for s, _ in a["refused"].most_common()]
    if len(states) > 1:                         # said better by the answers that tell the three apart
        states = [s for s in states if s != _ANY] or states
    told = states[0] if len(states) == 1 else ", ".join(states[:-1]) + " and " + states[-1]
    clients = []
    for ip, c in sorted(a["clients"].items(), key=lambda kv: -kv[1]["n"]):
        who = f"{ip} ({c['name']})" if ip and c["name"] and c["name"] != ip else ip or "a client the logs do not name"
        hosts = ", ".join(h for h, _ in c["hosts"].most_common() if h)
        clients.append(f"{who}{' on ' + hosts if hosts else ''} ({c['n']:,}{_every(c)})")
    before, after = a["before"], a["after"]
    s = (f"The account {a['account']} is {told}, and something keeps trying it: {n:,} refused logons from "
         f"{when(a['first'])} to {when(a['last'])}, from {'; '.join(clients)}.")
    if lock:
        t, client = lock
        s += f" It was locked at {when(t)}" + (f" by tries from {client}" if client else "") + "."
    times = f"{before:,} time{'' if before == 1 else 's'}" if before else "never"
    s += (f" It logged on {times} before the first refusal and {after:,} after it, from clients it already used"
          + (" or after an unlock" if unlocks else "") + "." if after else
          f" It logged on {times} before the first refusal, and never since." if before else " None of its logons worked.")
    if a["wrong"]:
        s += f" {a['wrong']:,} other logon{'' if a['wrong'] == 1 else 's'} failed on a wrong password."
    return s + (" This is how an outdated saved password behaves (a service, a scheduled task, a mapped drive); the "
                "logs do not say which program sends it: look for it on those clients.")


def guesses(accounts, findings):
    """The detections of a guessed password (many wrong ones, or a logon after them) against one of these accounts."""
    from voyager.analyzers.incident.episodes import KeyEntities
    km = KeyEntities(accounts)
    return [f for f in findings or () if f.get("own", True) and f.get("sev") != "low"
            and f["rule"] in ("auth.guessing", "auth.valid") and any(km.account(a) for a in f.get("accounts") or ())]


def leads(refused, findings):
    """Whether the refused accounts may make the verdict: not while another selected account's logons show guessing or
    a logon after failed attempts, nor while the account's own do so strongly. (An outdated saved password is only
    told when the account's logons agree with it, so nothing of its own speaks against it.)"""
    def of(rows):
        return [a for r in rows for a in r.get("accounts") or (r["account"],)]
    told = {id(f) for f in guesses(of(refused), findings)}
    if not refused or any(id(f) not in told for f in findings or () if f.get("own") and f.get("sev") != "low"
                          and f["rule"] in ("auth.guessing", "auth.valid")):
        return False
    unsure = of(r for r in refused if r["title"] != "Outdated saved password")
    return not any(f["sev"] == "high" for f in guesses(unsure, findings))


def lead(refused, cov):
    """The verdict the records of explain() make: what replaces an undecided one."""
    who = ", ".join(r["account"] for r in refused)
    be = "are" if len({a for r in refused for a in r.get("accounts") or (r["account"],)}) > 1 else "is"
    n = sum(r["refused"] for r in refused)
    whole = (cov or {}).get("status") in ("complete", "verified_zero")
    if all(r["title"] == "Outdated saved password" for r in refused):
        title, sev = "Outdated saved password", "low"
        line = f"{title}: {who} {be} refused ({n:,} logons), and the same clients keep trying."
        reason = "every logon of the account agrees with it" + ("" if whole else ", in the logs that could be read")
    else:                                       # whose tries they were, the sign-in server does not say
        title, sev = "Account locked out", "medium"
        line = f"{title}: {who} {be} refused ({n:,} sign-ins)."
        reason = "the refusals are recorded, who made the tries is not"
    return {"verdict": "lead", "lead_line": line,
            "lead": {"kind": "refused_account", "title": title, "severity": sev,
                     "confidence": "moderate", "confidence_reason": reason, "observed_effects": 0,
                     "independent_sources": 1, "supporting_facts": [], "supporting_eps": []},
            "status_line": f"Severity {sev} \u00b7 confidence moderate ({reason}) \u00b7 coverage "
                           f"{'complete' if whole else 'partial'}",
            "contradictions": [], "missing_prereqs": []}
