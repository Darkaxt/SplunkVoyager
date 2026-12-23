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
_THEIRS = re.compile(r"\bUserId(?:=|>|&gt;)\s*['\"]?[^\s'\"<>&]*<key>")
_FIELD = re.compile(r"(?<![/\w])(AuditResult|UserId|IpAddress|CurrentBadPasswordCount)(?:=|>|&gt;)\s*"
                    r"(?:'([^']*)'|\"([^\"]*)\"|([^\s'\"<>&]*))")


def _fields(raw):
    return {m[1]: next((x for x in m.group(2, 3, 4) if x is not None), "").strip() for m in _FIELD.finditer(raw)}


def notices(ed, sel):
    """{selected account: {"minutes": {minute: notices}, "clients": [address], "wrong": most wrong passwords counted}}
    of the notices that name one as the account signed in to."""
    db = Path(ed) / "mapper.db"
    out = {}
    if not sel or not db.is_file():
        return out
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
            who = sorted({v for f in told for v in sel.account(f.get("UserId"))})
            if not who:
                continue
            a = out.setdefault(who[0], {"runs": {}, "clients": {}, "wrong": 0})
            mins = a["runs"].setdefault(run, Counter())
            for b, n in con.execute("SELECT b, n FROM kind_bin WHERE run = ? AND tag = ? AND sig = ?", (run, tag, sig)):
                mins[b] += n
            for f in told:
                client = f.get("IpAddress", "").split(",")[0].strip()       # the client, then the proxies it came by
                if client and client != "N/A":
                    a["clients"][client] = None
                a["wrong"] = max(a["wrong"], int(n) if (n := f.get("CurrentBadPasswordCount", "")).isdigit() else 0)
    finally:
        con.close()
    for a in out.values():                          # two pulls may hold the same events: a minute's is the fullest
        runs = a.pop("runs").values()
        a["minutes"] = {b: max(r[b] for r in runs) for b in sorted({b for r in runs for b in r})}
        a["clients"] = list(a["clients"])
    return {k: a for k, a in out.items() if a["minutes"]}


def _bursts(minutes):
    out = []
    for b, n in minutes.items():
        if out and b - out[-1][1] <= GAP:
            out[-1][1], out[-1][2] = b, out[-1][2] + n
        else:
            out.append([b, b, n])
    return out


def _text(account, a, wrong):
    bursts = _bursts(a["minutes"])
    n = sum(b[2] for b in bursts)
    spans = [f"{when(t0)} to {when(t1)} ({c:,})" for t0, t1, c in bursts]
    s = (f"The sign-in server refused {_plural(n, 'sign-in')} of {account} as locked out, "
         + (f"in {len(bursts)} bursts: {'; '.join(spans)}" if len(bursts) > 1 else f"from {spans[0]}")
         + (f"; clients seen: {', '.join(a['clients'])}" if a["clients"] else "") + ".")
    s += (" It refuses sign-ins from outside the network after too many wrong passwords"
          + (f" ({a['wrong']} counted)" if a["wrong"] else "") + "; the account goes on working inside.")
    if wrong:
        s += f" In the same logs {_plural(wrong, 'other logon')} failed on a wrong password."
    return s + (" This fits an outdated or expired password that a browser or a device keeps sending; the logs do not say "
                "whether it was its user or somebody else, so check that those clients are the user's own.")


def records(found, watch):
    """The accounts of notices() as lockout.explain() gives its own: {"account", "first", "last", "refused", "text",
    "title"}, in the order of their first refusal."""
    out = []
    for value, a in found.items():
        user = value.rsplit("\\", 1)[-1].split("@", 1)[0].lower()
        mine = watch.accounts.get(user, ())
        out.append({"account": value, "first": min(a["minutes"]), "last": max(a["minutes"]),
                    "refused": sum(a["minutes"].values()), "title": TITLE,
                    "text": _text(value, a, sum(x["wrong"] for x in mine))})
    return sorted(out, key=lambda r: r["first"])
