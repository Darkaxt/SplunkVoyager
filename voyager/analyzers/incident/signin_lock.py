"""The accounts a sign-in server locked out for sign-ins from outside the network (its extranet lockout).

The server writes a notice of each sign-in it refuses to such an account (AD FS audit 1210: its records are described
at https://learn.microsoft.com/windows-server/identity/ad-fs/operations/configure-ad-fs-extranet-smart-lockout-protection).
It is no logon, as the password was not even checked, and the account goes on working inside the network: it is read
here from the kinds of events the pulls counted per minute, never as a lockout of the account itself."""
from collections import Counter
from pathlib import Path
import re
import sqlite3

from voyager.analyzers.incident.fmt import _plural, when

MARK = "ExtranetLockoutAudit"
GAP = 3600                                          # a longer pause between two notices starts another burst
TITLE = "Locked out at the sign-in server"
_THEIRS = re.compile(r"\bUserId(?:=|>|&gt;)\s*['\"]?[^\s'\"<>&]*<key>(?![\w$-])")
_FIELD = re.compile(r"(?<![/\w])(AuditResult|UserId|IpAddress|CurrentBadPasswordCount)(?:=|>|&gt;)\s*"
                    r"(?:'([^']*)'|\"([^\"]*)\"|([^\s'\"<>&]*))")


def _fields(raw):
    return {m[1]: next((x for x in m.group(2, 3, 4) if x is not None), "").strip() for m in _FIELD.finditer(raw)}


def notices(ed, sel):
    """{selected accounts: {"minutes": {minute: notices}, "clients": [address], "wrong": most wrong passwords counted}}
    of the notices that name one as the account signed in to. A kind of events is counted per search, and an account's
    search returns only events that name it. One for a host or an address returns everybody's: the accounts its examples
    name are told together, and "mixed" says that others of the case may be in the count."""
    db = Path(ed) / "mapper.db"
    out = {}
    if not sel or not db.is_file():
        return out
    from voyager import common, cred_seeds, mapper_store
    case = common.read_json(Path(ed) / "case.json", {}) or {}
    several = sum(cred_seeds.is_account(str(s.get("value") or "")) for s in case.get("seeds") or ()) > 1
    con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
    try:
        have = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        if not {"kind", "kind_bin", "kind_ex", "sample_ev"} <= have:
            return out
        for run, tag, sig, ev in con.execute(
                "SELECT run, tag, sig, ev FROM kind WHERE instr(sig, ?) > 0", (MARK,)).fetchall():
            if not _THEIRS.search(sig):
                continue
            raws = [r for (r,) in con.execute(
                "SELECT e.raw FROM sample_ev e WHERE e.id = ? OR e.id IN "
                "(SELECT ev FROM kind_ex WHERE run = ? AND tag = ? AND sig = ?) ORDER BY e.t, e.id", (ev, run, tag, sig))]
            told = [f for f in map(_fields, raws) if f.get("AuditResult", "Failure") == "Failure"]
            if raws and not told:
                continue                            # sign-ins the server let through
            searched = mapper_store.pull_tags(ed, Path(ed) / run, {"seeds": [tag] if tag else []}, case).get(tag) or ""
            named = [min(sel.account(f.get("UserId")), default="") for f in told]
            mine = min(sel.account(searched), default="") if cred_seeds.is_account(searched) else ""
            if cred_seeds.is_account(searched) and not mine and not any(named):
                continue                            # an account the app added by itself
            who = tuple(sorted({mine, *named} - {""}))
            if not who:
                continue
            a = out.setdefault(who, {"minutes": Counter(), "clients": {}, "wrong": 0, "mixed": False})
            a["mixed"] |= several and not cred_seeds.is_account(searched)
            for b, n in con.execute("SELECT b, n FROM kind_bin WHERE run = ? AND tag = ? AND sig = ?", (run, tag, sig)):
                a["minutes"][b] += n                # an event is stored once, whichever searches returned it
            for f, v in zip(told, named):
                if v not in who:
                    continue
                client = f.get("IpAddress", "").split(",")[0].strip()       # the client, then the proxies it came by
                if client and client != "N/A":
                    a["clients"][client] = None
                a["wrong"] = max(a["wrong"], int(n) if (n := f.get("CurrentBadPasswordCount", "")).isdigit() else 0)
    finally:
        con.close()
    return {who: {**a, "minutes": dict(sorted(a["minutes"].items())), "clients": list(a["clients"])}
            for who, a in out.items() if a["minutes"]}


def _bursts(minutes):
    out = []
    for b, n in minutes.items():
        if out and b - out[-1][1] <= GAP:
            out[-1][1], out[-1][2] = b, out[-1][2] + n
        else:
            out.append([b, b, n])
    return out


def _text(account, a, wrong, guessed):
    bursts = _bursts(a["minutes"])
    n = sum(b[2] for b in bursts)
    spans = [f"{when(t0)} to {when(t1)} ({c:,})" for t0, t1, c in bursts]
    s = (f"The sign-in server refused {_plural(n, 'sign-in')} of {account} as locked out, "
         + (f"in {len(bursts)} bursts: {'; '.join(spans)}" if len(bursts) > 1 else f"from {spans[0]}")
         + (f"; clients seen: {', '.join(a['clients'])}" if a["clients"] else "") + "."
         + (" The count may hold other accounts of this case." if a["mixed"] else ""))
    s += (" It refuses sign-ins from outside the network after too many wrong passwords"
          + (f" ({a['wrong']} counted)" if a["wrong"] else "") + "; the account goes on working inside.")
    if wrong:
        s += f" In the same logs {_plural(wrong, 'other logon')} failed on a wrong password."
    if guessed:
        return s + (" Something also tried its password many times, as somebody guessing it does (see Episodes): check "
                    "with its user whether those tries and the logons after them were theirs.")
    return s + (" This fits an outdated or expired password that a browser or a device keeps sending; the logs do not say "
                "whether it was its user or somebody else, so check that those clients are the user's own.")


def records(found, watch, steps):
    """The accounts of notices(), with the logon detections of `steps`, as lockout.explain() gives its own: {"account",
    "accounts", "first", "last", "refused", "text", "title"}, in the order of their first refusal."""
    from voyager.analyzers.incident.lockout import guesses
    out = []
    for who, a in found.items():
        mine = [x for v in who for x in watch.accounts.get(v.rsplit("\\", 1)[-1].split("@", 1)[0].lower(), ())]
        out.append({"account": " and ".join(who), "accounts": list(who), "first": min(a["minutes"]), "last": max(a["minutes"]),
                    "refused": sum(a["minutes"].values()), "title": TITLE,
                    "text": _text(" and ".join(who), a, sum(x["wrong"] for x in mine), bool(guesses(who, steps)))})
    return sorted(out, key=lambda r: r["first"])
