"""The logons (J5), from the auth analyzer's events: two kinds of step, and what the summary and the Logons section
say. Password guessing: a source with at least GUESS_MIN failed logons within GUESS_WINDOW seconds. Logon after
failed attempts: an account's first successful logon after failed ones."""
from collections import Counter, deque
import ipaddress

from voyager.analyzers.auth import report as auth_report

GUESS_MIN = 10
GUESS_WINDOW = 600

GUESS_CRITERION = (f"a source with at least {GUESS_MIN} failed logons within {GUESS_WINDOW // 60} minutes, "
                   f"to any account; an account's tries refused because it is locked, disabled or expired count once; "
                   f"failures whose source is not named count per account.")
VALID_CRITERION = ("an account's first successful logon after failed ones, and each later one from a source that "
                   "had not logged it on before.")
_OTHER = "\0"               # ends the key of an account that is not a selected one
EXT_IP_CRITERION = "a key entity logged on successfully from a globally routable external IP address."


def _is_external_ip(val):
    s = str(val or "").strip().split(" ", 1)[0].split(":", 1)[0]
    if not s or not any(ch.isdigit() for ch in s):
        return False
    try:
        ip = ipaddress.ip_address(s)
        return ip.is_global and not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast)
    except ValueError:
        return False


def _matches_seed(acct, seeds_low, seeds_bare):
    low = str(acct or "").strip().lower()
    if not low:
        return False
    if low in seeds_low:
        return True
    bare = low.rsplit("\\", 1)[-1].split("@", 1)[0]
    return bool(bare and bare in seeds_bare)


def _src(e):
    return e.get("src_ip") or e.get("src_host") or "(unknown)"


def _plural(n, word):
    return f"{n:,} {word}{'' if n == 1 else 's'}"


def _counted(pairs):
    return ", ".join(f"{v} ({n:,})" for v, n in pairs)


def _context(evs):
    """How the logons were made and why the failed ones failed (spec R4): 'failure codes: ...; logon via ...'."""
    codes = Counter(" ".join(x for x in (e.get("code"), e.get("meaning")) if x) for e in evs
                    if e["result"] != "success")
    via = Counter(e.get("via") for e in evs if e.get("via"))
    parts = [f"failure codes: {_counted(codes.most_common())}" if codes else "",
             f"logon via {_counted(via.most_common())}" if via else ""]
    return "; ".join(p for p in parts if p)


def _finding(rule, title, sev, criterion, evs, t0, t1, count, detail, accounts, addresses):
    sts = sorted({e.get("sourcetype") or "" for e in evs} - {""})
    ctx = _context(evs)
    return {"cat": "logon", "sev": sev, "rule": rule, "title": title, "criterion": criterion, "idx": "",
            "st": ", ".join(sts), "value": "", "t0": t0, "t1": t1, "count": count, "detail": detail + (f" ({ctx})" if ctx else ""),
            "hits": [], "accounts": accounts, "addresses": addresses, "related": [], "detections": [],
            "source": "logons · " + (", ".join(sts) or "unknown"),
            "hosts": sorted({e.get("target_host") or e.get("host") or "" for e in evs} - {""}),
            # the logons themselves, for whoever checks the step (spec R4)
            "raw_events": [(e["t"], e.get("host") or e.get("target_host") or "", e.get("raw") or "") for e in evs],
            # whether one of them is a selected value's (absent: no value is selected)
            **({"own": any(e["own"] for e in evs)} if "own" in evs[0] else {})}


def steps(logons, seeds=None, all_events=None, lockout_ctx=None):
    """Finding dicts for the logon steps, in time order."""
    from voyager.analyzers.incident import lockout
    out = []
    by_src = {}
    for e in logons:
        if e["result"] != "success" and e["t"] is not None:
            # failures with no named source are not one source: they count per account
            src = _src(e)
            by_src.setdefault((src, e["account"] if src == "(unknown)" else ""), []).append(e)
    for (src, _), fails in sorted(by_src.items()):
        fails.sort(key=lambda e: e["t"])
        got = _burst((i, e["t"], e["account"], bool(lockout.state(e)), False) for i, e in enumerate(fails))
        if got:                                  # the step is the burst; the source's other failures are told
            lo, hi, *rest = got
            out.append(_guessing_finding(src, fails[lo:hi + 1], *rest))
    for a in after_failures(logons, all_events=all_events, lockout_ctx=lockout_ctx):
        out.append(_valid_finding(a))
    out.extend(_external_findings(logons, seeds))
    return sorted(out, key=lambda f: f["t0"])


def _burst(rows):
    """The strongest burst of a source's failures: (first key, last key, all its failures, first time, last time), or
    None when no window holds GUESS_MIN tries. `rows`: (key, t, account, refused, own) in time order. An account refused
    whatever its password says nothing of one more guess: its refusals count as one try. A burst that holds a selected
    value's failure goes before a stronger one that does not."""
    win, refused = deque(), Counter()            # per time: [t, first key, tries, own ones, {account: refusals}]
    tries = own = total = 0
    best = first = last = None
    for key, t, account, was_refused, mine in rows:
        first = t if first is None else first
        last = t
        total += 1
        while win and t - win[0][0] > GUESS_WINDOW:
            _, _, n, k, gone = win.popleft()
            tries, own = tries - n, own - k
            for a, c in gone.items():
                refused[a] -= c
                if not refused[a]:
                    del refused[a]
        if not win or win[-1][0] != t:
            win.append([t, key, 0, 0, Counter()])
        if was_refused:
            win[-1][4][account] += 1
            refused[account] += 1
        else:
            win[-1][2] += 1
            tries += 1
        win[-1][3] += bool(mine)
        own += bool(mine)
        rank = own > 0, tries + len(refused)
        if rank[1] >= GUESS_MIN and (best is None or rank > best[0]):
            best = rank, win[0][1], key
    return (best[1], best[2], total, first, last) if best else None


def _guessing_finding(src, burst, total, first, last):
    peak = len(burst)
    accts = sorted({e["account"] for e in burst})
    name = "an unnamed source" if src == "(unknown)" else src
    rest = (f"; {total:,} failed logons in all from {auth_report.utc(first)} UTC to "
            f"{auth_report.utc(last)} UTC" if total > peak else "")
    return _finding("auth.guessing", "Password guessing", "medium", GUESS_CRITERION, burst, burst[0]["t"],
                        burst[-1]["t"], peak,
                        f"{peak:,} failed logons within {GUESS_WINDOW // 60} minutes from "
                        f"{auth_report.utc(burst[0]['t'])} UTC, from {name}; accounts: {', '.join(accts)}{rest}",
                        accts, [src] if src != "(unknown)" else [])


def _after_severity(a):
    """How much a logon after failed ones says: high after a lockout nobody lifted, after a burst of tries or from
    outside; a user who mistyped a password a few times is no detection (relevance.ORDINARY)."""
    fails = [e["t"] for e in a["events"][:-1]]
    if a.get("unmitigated_lockout") or _is_external_ip(a["events"][-1].get("src_ip")) or any(
            t1 - t0 <= GUESS_WINDOW for t0, t1 in zip(fails, fails[GUESS_MIN - 1:])):
        return "high"
    return "medium" if len(fails) >= GUESS_MIN else "low"


def _valid_finding(a):
    return _finding("auth.valid", "Logon after failed attempts", _after_severity(a), VALID_CRITERION, a["events"], a["t"],
                        a["t"], 1, f"{a['account']} on {a['host'] or 'an unnamed host'} from {a['src']} after "
                                   f"{_plural(a['failed'], 'failed attempt')}"
                                   + ("; after a lockout" if a.get("unmitigated_lockout")
                                      else ""), [a["account"]],
                        [a["src"]] if a["src"] != "(unknown)" else [])


def _external_findings(logons, seeds):
    out = []
    if seeds:
        seeds_low = {str(s).strip().lower() for s in seeds if str(s).strip()}
        seeds_bare = {s.rsplit("\\", 1)[-1].split("@", 1)[0] for s in seeds_low if len(s.rsplit("\\", 1)[-1].split("@", 1)[0]) >= 2}
        ext_groups = {}
        for e in logons:
            if e.get("result") != "success" or e.get("t") is None:
                continue
            ip = str(e.get("src_ip") or "").strip()
            if not ip or not _is_external_ip(ip):
                continue
            if not _matches_seed(e.get("account"), seeds_low, seeds_bare):
                continue
            ext_groups.setdefault((str(e["account"]).strip().lower(), ip), []).append(e)
        for (_, ip), evs in sorted(ext_groups.items()):
            evs.sort(key=lambda x: x["t"])
            acct_shown = evs[0]["account"]
            out.append(_finding(
                "auth.external_ip", "Logon from external IP", "high", EXT_IP_CRITERION, evs,
                evs[0]["t"], evs[-1]["t"], len(evs),
                f"{acct_shown} logged on {_plural(len(evs), 'time')} from external IP {ip}",
                [acct_shown], [ip],
            ))
    return out


def after_failures(logons, all_events=None, lockout_ctx=None):
    """Each account's first successful logon after failed ones, and every later one from a source that had not
    logged the account on before: {account, host, t, src, failed, events}.
    Uses Stage C's canonical PrincipalResolver + classify_lockout_at so lockouts that were legitimately
    unlocked/re-enabled before the success are excluded with ONE unified identity rule."""
    from voyager.analyzers.incident import temporal
    lk_ctx = (
        lockout_ctx
        if lockout_ctx is not None
        else temporal.build_auth_lockout_context(all_events if all_events is not None else logons)
    )
    seq = {}
    for e in logons:
        if e["t"] is not None:
            seq.setdefault((e["account"], e.get("target_host") or ""), []).append(e)
    out = []
    for (acct, host), evs in sorted(seq.items()):
        evs.sort(key=lambda e: e["t"])
        fails, known = [], set()
        for e in evs:
            if e["result"] != "success":
                fails.append(e)
                continue
            if fails and (not known or _src(e) not in known):
                et = float(e["t"])
                active_fails = list(_active_failures(fails, et, lk_ctx))
                if active_fails:
                    out.append({
                        "account": acct, "host": host, "t": e["t"], "src": _src(e),
                        "failed": len(active_fails), "events": active_fails + [e],
                        "unmitigated_lockout": any(fe["result"] == "locked" for fe in active_fails),
                    })
            known.add(_src(e))
            fails = []
    return out


def _active_failures(fails, et, lk_ctx):
    from voyager.analyzers.incident import temporal

    resolve_ev = lk_ctx["resolve_event"]
    reacts_by_p = lk_ctx["reacts_by_principal"]
    for fe in fails:
        if fe["result"] == "locked":
            fcp = resolve_ev(fe)
            if fcp and temporal.classify_lockout_at(fcp, et, {fcp: [float(fe["t"])]}, reacts_by_p)[0] == "unlocked":
                continue
        yield fe


class StreamingSteps:
    """Scan chronologically; hold only selected successes and spool timed failures."""

    def __init__(self, replay, seeds):
        self.replay = replay
        self.seeds = seeds
        self.seeds_low = {str(s).strip().lower() for s in seeds or () if str(s).strip()}
        self.seeds_bare = {v for s in self.seeds_low if len(v := s.rsplit("\\", 1)[-1].split("@", 1)[0]) >= 2}
        self.external = []
        self.known = {}
        self.pending = {}
        self.candidates = {}

    def observe(self, e):
        """`e["own"]`, in a case with selected values: whether it is one's."""
        from voyager.analyzers.incident import lockout
        if e["t"] is None:
            return
        # a selected account and its namesake of another domain are two accounts
        k = (e["account"] or "") + ("" if e.get("own", True) else _OTHER), e.get("target_host") or ""
        src = _src(e)
        if e["result"] != "success":
            seq = self.replay.add(e, *k, src, refused=bool(lockout.state(e)), own=e.get("own", False))
            self.pending.setdefault(k, seq)
            return
        first_fail = self.pending.pop(k, None)
        known = self.known.setdefault(k, set())
        if first_fail is not None and src not in known:
            self.candidates.setdefault(k, []).append((first_fail, self.replay.seq, e, src))
        known.add(src)
        if _matches_seed(e["account"], self.seeds_low, self.seeds_bare) and _is_external_ip(e.get("src_ip")):
            self.external.append(e)

    def finish(self, lk_ctx):
        replay = self.replay
        out = []
        replay.index()
        for (src, unnamed), rows in replay.guessing():
            got = _burst(row[2:] for row in rows)
            if got:
                lo, hi, *rest = got
                out.append(_guessing_finding(src, list(replay.guess_range(src, unnamed, lo, hi)), *rest))

        after = []
        for (acct, host), successes in sorted(self.candidates.items()):
            for first, last, ev, src in successes:
                active = list(_active_failures(replay.account_range(acct, host, first, last), float(ev["t"]), lk_ctx))
                if active:
                    after.append({"account": acct.removesuffix(_OTHER), "host": host, "t": ev["t"], "src": src,
                                  "failed": len(active), "events": active + [ev],
                                  "unmitigated_lockout": any(e["result"] == "locked" for e in active)})
        out.extend(_valid_finding(a) for a in after)
        out.extend(_external_findings(self.external, self.seeds))
        return sorted(out, key=lambda f: f["t0"]), after


def analysis(events, lockout_ctx=None):
    """The auth analyzer's analysis of the logon events (accounts, sources, totals)."""
    return auth_report.analyse(events, lockout_ctx=lockout_ctx)


def failed(a):
    return a["attempts"] - a["success"]


def _failure_codes(a):
    """[(code meaning, n)] of an account's failed logons, most first."""
    c = Counter()
    for g in a["groups"]:
        if g["result"] != "success":
            c[" ".join(x for x in (g.get("code"), g.get("meaning")) if x)] += g["count"]
    return c.most_common()


def account_rows(an):
    """(account, host, successful, failed, locked, logon via, OS users, failure codes, success after lockout,
    sources, first, last) for every account: the logons with their context (spec R4)."""
    rows = []
    for a in an["accounts"]:
        ts = [t for t in (a["first_failure"], a["first_success"], a["last_failure"], a["last_success"])
              if t is not None]
        rows.append((a["account"], a["target_host"] or a["target"] or "", a["success"], failed(a), a["locked"],
                     _counted(a["via"]), _counted(a["os_users"]), _counted(_failure_codes(a)),
                     a["success_after_lock"],
                     _counted(a["sources"]), min(ts) if ts else None, max(ts) if ts else None))
    return rows
