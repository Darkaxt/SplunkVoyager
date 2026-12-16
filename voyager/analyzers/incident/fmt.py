"""How times, counts, hosts and episode amounts are said in the incident report."""
import re
from datetime import datetime, timezone


def _natural(s):
    """Sort key reading numbers as numbers: 2 before 10."""
    return [(0, int(x), "") if x.isdigit() else (1, 0, x) for x in re.split(r"(\d+)", s) if x]


def when(t):
    return "unknown time" if t is None else \
        datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def gap(s):
    s = abs(s)
    if s < 120:
        return f"{s:.0f} s"
    if s < 7200:
        return f"{s / 60:.0f} min"
    if s < 172800:
        return f"{s / 3600:.1f} h"
    return f"{s / 86400:.1f} days"


def _hosts_of(s):
    return ", ".join(s["hosts"]) if s["hosts"] else "no host named"


def _nums(steps):
    """The episodes holding these detections or changes: "E2, E5"."""
    return ", ".join(dict.fromkeys(str(s["n"]) for s in steps if s.get("n")))


def _span(steps):
    ts = [s["f"]["t0"] for s in steps if s["f"]["t0"] is not None] + \
         [s["f"]["t1"] for s in steps if s["f"]["t1"] is not None]
    return (min(ts) if ts else None), (max(ts) if ts else None)


def _where(steps):
    hosts = sorted({h for s in steps for h in s["hosts"]})
    return "on " + ", ".join(hosts) if hosts else "with no host named"


def _range(t0, t1):
    """One time for a single moment, else the two ends."""
    return when(t0) if t1 is None or t1 == t0 else f"{when(t0)} to {when(t1)}"


def _plural(n, word):
    return f"{n:,} {word}{'' if n == 1 else 's'}"


def _amount(f):
    if f["rule"] == "timeline.volume":
        return f"{f['count'] / 1e6:,.1f} MB"
    return _plural(f["count"], "request" if f["rule"].startswith("net.") else "event")


def _ep_amount(e):
    """An episode's amount: its change's, or the sum of its detections' (a recurring one folds many)."""
    from voyager.analyzers.incident import episodes
    if e["kind"] == "change":
        return _amount(e["obj"]["f"])
    steps = episodes.steps_of(e)
    return _amount(dict(steps[0]["f"], count=sum(fresh_counts(steps))))


def fresh_counts(steps, count=lambda s: s["f"]["count"]):
    """Each step's events not already told by an earlier step (in one pass): a step resting on evidence rows an
    earlier detection holds (a module finding on the same records as a rule's hit) adds only its records beyond
    those; a step with none of its own adds 0, and its distinct records stay counted."""
    seen, out = set(), []
    for s in steps:
        hits = set(s.get("hits") or ())
        out.append(max(count(s) - len(hits & seen), 0) if hits else count(s))
        seen |= hits
    return out


def _sev_word(e):
    return f"{e['sev']} severity"


def _clip(v, n=60):
    return v if len(v) <= n else v[:n - 1] + "…"
