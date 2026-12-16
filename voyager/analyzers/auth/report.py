"""Authentication analysis of an entity-mapper investigation: failed, locked and successful logons per account
and per source. Facts only, as an HTML report and a workbook of every parsed event.

Since Stage 4.3 the entity mapper parses the authentication events of each Splunk window as it arrives and keeps
them (raw text whole) in <entities>/mapper.db; nothing else of the pulled events is kept. A pull made by an
earlier version (part files) is read into the same table once.

  python auth_analysis.py data\\investigations\\<case>        -> <case>\\entities\\auth_report.html (+ auth_events.xlsx)

Parsers: voyager/analyzers/auth/parsers (Oracle audit, listener and alert logs, Windows Security, Linux auth).
The same event found under several mapped values is counted once.

`python -m voyager.auth_analysis` (Release 4) and `python -m voyager.analyzers.auth.cli report` run this.
"""
import argparse
import html
import sys
import time
from array import array
from collections import Counter, defaultdict, deque
from itertools import chain
from datetime import datetime, timezone
from pathlib import Path

from voyager import common
from voyager.analyzers.auth import store
from voyager.analyzers.auth.parsers import parser_for  # noqa: F401  (Release 4 names, kept for its callers)
from voyager.analyzers.auth.parsers.linux import SSH, p_linux  # noqa: F401
from voyager.analyzers.auth.parsers.oracle import (ORA, TNS, _cd, _client, ora_result, p_alert,  # noqa: F401
                                                   p_audit_db, p_audit_text, p_listener, text_fields)
from voyager.analyzers.auth.parsers.windows import WIN, p_windows  # noqa: F401
from voyager.htmlsafe import write_json_for_script

RESULTS = ("success", "invalid credentials", "locked", "expired", "other failure")


def _epoch(s):
    return common.to_epoch(s, naive="local")


def utc(t, fmt="%Y-%m-%d %H:%M:%S"):
    return datetime.fromtimestamp(t, timezone.utc).strftime(fmt) if t is not None else ""


# ------------------------------------------------------------------ reading what the pulls kept
def read_dump(case, log=print):
    """Every parsed authentication event of the investigation (each once, time order) and the counters, from
    <entities>/mapper.db; an earlier version's raw folders (seeds/*/raw/*, groups/*/raw/*) are read in first."""
    from voyager import mapper_store as ms
    root = Path(case)
    ed = root / "entities" if (root / "entities").is_dir() else root
    if not ms.has_pulls(ed):
        raise SystemExit(f"No raw folders under {ed / 'seeds'} or {ed / 'groups'}")
    n = ms.ingest_legacy(ed, log=log)
    events = list(store.events(ed))
    stats = store.stats(ed)
    log(f"{len(events):,} authentication / connection events of {stats.get('read', 0):,} events pulled"
        + (f" ({n} earlier pull(s) read now)" if n else ""))
    return events, stats


# ------------------------------------------------------------------ facts
def _src(e):
    return e["src_ip"] or e["src_host"] or "(unknown)"


def analyse(events, lockout_ctx=None, *, ordered=False):
    if not ordered:
        return _analyse_unordered(events, lockout_ctx)
    from voyager.analyzers.incident import temporal

    acc = defaultdict(lambda: {"n": Counter(), "first": {}, "last": {}, "src": Counter(),
                               "os_users": Counter(), "via": Counter(), "codes": Counter(), "groups": {},
                               "first_failure": None, "last_failure": None, "failed": False,
                               "last_timed_success": None, "after_failure": None,
                               "successes": {}, "locks": {}})
    srcs = defaultdict(lambda: {"n": Counter(), "accounts": set(), "failed_accounts": Counter(), "targets": set(),
                                "first": None, "last": None, "hosts": set(), "recent": deque(), "peak": 0,
                                "zero": 0, "near_zero": Counter(), "in_window": 0})
    conn = defaultdict(lambda: {"n": Counter(), "first": None, "last": None})
    out = defaultdict(lambda: {"n": 0, "first": None, "last": None})
    alerts, hourly = {}, defaultdict(Counter)
    totals, by_st = Counter(), Counter()
    count, untimed, first, last = 0, 0, None, None
    for e in events:
        kind, t = e["kind"], e["t"]
        if kind == "connection":
            c = conn[(e["src_ip"], e["src_host"], e["os_user"], e["program"], e["target"], e["target_host"])]
            c["n"][f"{e['code']} {e['meaning']}"] += 1
            c["first"] = c["first"] or t
            c["last"] = t
        elif kind == "outbound failure":
            o = out[(e["src_host"], e["target_host"], e["target"], f"{e['code']} {e['meaning']}")]
            o["n"] += 1
            o["first"] = o["first"] or t
            o["last"] = t
        elif kind == "alert logon":
            _add_group(alerts, e, ALERT_KEY)
        if kind != "logon":
            continue
        result = e["result"]
        count += 1
        totals[result] += 1
        by_st[e["sourcetype"]] += 1
        if t is None:
            untimed += 1
        else:
            first = t if first is None else first
            last = t
            if t:
                hourly[int(t // 3600) * 3600][result] += 1
        a = acc[e["account"], e["target"], e["target_host"]]
        a["n"][result] += 1
        a["first"].setdefault(result, t)
        a["last"][result] = t
        src = _src(e)
        a["src"][src + (f" ({e['src_host']})" if e["src_ip"] and e["src_host"] else "")] += 1
        if e["os_user"]:
            a["os_users"][e["os_user"]] += 1
        if e["via"]:
            a["via"][e["via"]] += 1
        a["codes"][f"{e['code']} {e['meaning']}"] += 1
        _add_group(a["groups"], e, EVENT_KEY)
        if result == "success" and t is not None:
            a["last_timed_success"] = t
            if a["failed"] and a["first_failure"] is not None and a["after_failure"] is None:
                a["after_failure"] = t
            ident = temporal._auth_identity(e)
            successes = a["successes"].get(ident)
            if successes is None:
                successes = a["successes"][ident] = []
            if not successes or successes[-1][-1] != t:
                if not successes or type(successes[-1][0]) is not type(t):
                    successes.append(array("q" if type(t) is int else "d"))
                successes[-1].append(t)
        elif result != "success":
            if not a["failed"]:
                a["failed"], a["first_failure"] = True, t
                if t is not None and a["last_timed_success"] == t:
                    a["after_failure"] = t    # same-time success may appear before the first failure
            a["last_failure"] = t
            if result == "locked" and t is not None:
                a["locks"][temporal._auth_identity(e)] = float(t)

        s = srcs[src]
        s["n"][result] += 1
        s["accounts"].add(e["account"])
        s["targets"].add(e["target"] or e["target_host"])
        if e["src_host"] and e["src_ip"]:
            s["hosts"].add(e["src_host"])
        if result != "success":
            s["failed_accounts"][e["account"]] += 1
            if t is None:
                s["zero"] += 1
            else:
                recent = s["recent"]
                while recent and t - recent[0][0] > 600:
                    s["in_window"] -= recent.popleft()[1]
                if recent and recent[-1][0] == t:
                    recent[-1][1] += 1
                else:
                    recent.append([t, 1])
                s["in_window"] += 1
                s["peak"] = max(s["peak"], s["in_window"])
                if -600 <= t <= 600:
                    s["near_zero"][t] += 1
        s["first"] = t if s["first"] is None else s["first"]
        s["last"] = t

    lk_ctx = lockout_ctx()
    resolver = lk_ctx["resolver"]
    lks_by_p = lk_ctx["lockouts_by_principal"]
    reacts_by_p = lk_ctx["reacts_by_principal"]

    def canonical(ident):
        a, d, h, sid = ident
        return resolver.resolve(a, domain=d, host=h, sid=sid)

    accounts = []
    for (account, target, th), a in acc.items():
        locked_t = a["first"].get("locked")
        succ_after, succ_after_lock = a["after_failure"], None
        if lks_by_p:
            for ident, runs in a["successes"].items():
                cp = canonical(ident)
                if cp not in lks_by_p:
                    continue
                for t in chain.from_iterable(runs):
                    if succ_after_lock is not None and t >= succ_after_lock:
                        break
                    if temporal.classify_lockout_at(cp, t, lks_by_p, reacts_by_p)[0] == "compromise":
                        succ_after_lock = t
                        break
        locks = {}
        if succ_after_lock is None:
            for ident, t in a["locks"].items():
                cp = canonical(ident)
                if cp:
                    locks[cp] = [max(t, locks[cp][0]) if cp in locks else t]
        unlocked_after_lock = bool(locks) and all(
            temporal.classify_lockout_at(cp, float("inf"), locks, reacts_by_p)[0] == "unlocked" for cp in locks)
        accounts.append({"account": account, "target": target, "target_host": th,
                         **{r: a["n"][r] for r in RESULTS}, "attempts": sum(a["n"].values()),
                         "first_failure": a["first_failure"], "last_failure": a["last_failure"],
                         "first_locked": locked_t, "first_success": a["first"].get("success"),
                         "last_success": a["last"].get("success"),
                         "success_after_failure": succ_after,
                         "success_after_lock": succ_after_lock,
                         "unlocked_after_lock": unlocked_after_lock,
                         "sources": a["src"].most_common(), "os_users": a["os_users"].most_common(),
                         "via": a["via"].most_common(), "codes": a["codes"].most_common(),
                         "groups": sorted(a["groups"].values(),
                                          key=lambda g: (g["result"] == "success", g["first"] is None, g["first"] or 0))})
    accounts.sort(key=lambda a: (-(a["invalid credentials"] + a["locked"] + a["expired"] + a["other failure"]), a["account"]))

    sources = []
    for k, s in srcs.items():
        peak = s["peak"]
        if s["zero"]:
            # The historical missing-time sentinel is timestamp zero, even though untimed rows arrive last.
            peak = max(peak, s["zero"] + _zero_peak(s["near_zero"]))
        fails = sum(v for r, v in s["n"].items() if r != "success")
        sources.append({"source": k, "hosts": sorted(s["hosts"]), **{r: s["n"][r] for r in RESULTS}, "failures": fails,
                        "accounts": len(s["accounts"]), "failed_accounts": len(s["failed_accounts"]),
                        "targets": len(s["targets"]), "target_list": sorted(t for t in s["targets"] if t),
                        "first": s["first"], "last": s["last"], "peak_10min": peak,
                        "max_per_account": max(s["failed_accounts"].values(), default=0)})
    sources.sort(key=lambda s: (-s["failures"], s["source"]))

    connections = sorted(({"src_ip": k[0], "src_host": k[1], "user": k[2], "program": k[3], "service": k[4], "listener": k[5],
                           "count": sum(v["n"].values()), "results": v["n"].most_common(), "first": v["first"], "last": v["last"]}
                          for k, v in conn.items()), key=lambda c: -c["count"])
    outbound = sorted(({"from": k[0], "to": k[1], "service": k[2], "error": k[3], "count": v["n"], "first": v["first"],
                        "last": v["last"]} for k, v in out.items()), key=lambda o: -o["count"])
    return {"accounts": accounts, "sources": sources, "hourly": sorted((h, dict(c)) for h, c in hourly.items()),
            "connections": connections, "outbound": outbound, "alert_logons": list(alerts.values()),
            "totals": dict(totals), "logons": count, "first": first, "last": last,
            "untimed": untimed, "by_sourcetype": dict(by_st)}


def _zero_peak(counts):
    """Largest timed failure count in a ten-minute window that also contains zero."""
    times = sorted(counts)
    j, peak, n = 0, 0, 0
    for i, t in enumerate(times):
        n += counts[t]
        while t - times[j] > 600:
            n -= counts[times[j]]
            j += 1
        peak = max(peak, n)
    return peak


def _analyse_unordered(events, lockout_ctx=None):
    from voyager.analyzers.incident import temporal
    logons = [e for e in events if e["kind"] == "logon"]
    lk_ctx = lockout_ctx if lockout_ctx is not None else temporal.build_auth_lockout_context(events)
    resolve_ev = lk_ctx["resolve_event"]
    lks_by_p = lk_ctx["lockouts_by_principal"]
    reacts_by_p = lk_ctx["reacts_by_principal"]

    acc = defaultdict(lambda: {"n": Counter(), "first": {}, "last": {}, "src": Counter(), "programs": Counter(),
                               "os_users": Counter(), "via": Counter(), "codes": Counter(), "seq": []})
    for e in logons:
        k = (e["account"], e["target"], e["target_host"])
        a = acc[k]
        a["n"][e["result"]] += 1
        a["first"].setdefault(e["result"], e["t"])
        a["last"][e["result"]] = e["t"]
        a["src"][_src(e) + (f" ({e['src_host']})" if e["src_ip"] and e["src_host"] else "")] += 1
        if e["os_user"]:
            a["os_users"][e["os_user"]] += 1
        if e["via"]:
            a["via"][e["via"]] += 1
        a["codes"][f"{e['code']} {e['meaning']}"] += 1
        a["seq"].append(e)
    accounts = []
    for (account, target, th), a in acc.items():
        fails = [x for x in a["seq"] if x["result"] != "success"]
        succ_after = next((x for x in a["seq"] if x["result"] == "success" and fails and x["t"] >= fails[0]["t"]), None)
        locked_t = a["first"].get("locked")
        succ_after_lock = None
        for x in a["seq"]:
            if x["result"] != "success" or x.get("t") is None:
                continue
            cp = resolve_ev(x)
            if cp and temporal.classify_lockout_at(cp, float(x["t"]), lks_by_p, reacts_by_p)[0] == "compromise":
                succ_after_lock = x["t"]
                break
        lock_evs = [x for x in a["seq"] if x["result"] == "locked" and x.get("t") is not None]
        unlocked_after_lock = False
        if lock_evs and succ_after_lock is None:
            lock_ts_by_cp = defaultdict(list)
            for lx in lock_evs:
                lcp = resolve_ev(lx)
                if lcp:
                    lock_ts_by_cp[lcp].append(float(lx["t"]))
            if lock_ts_by_cp:
                for lcp in lock_ts_by_cp:
                    lock_ts_by_cp[lcp].sort()
                unlocked_after_lock = all(
                    temporal.classify_lockout_at(lcp, float("inf"), lock_ts_by_cp, reacts_by_p)[0] == "unlocked"
                    for lcp in lock_ts_by_cp
                )
        accounts.append({"account": account, "target": target, "target_host": th,
                         **{r: a["n"][r] for r in RESULTS}, "attempts": sum(a["n"].values()),
                         "first_failure": fails[0]["t"] if fails else None, "last_failure": fails[-1]["t"] if fails else None,
                         "first_locked": locked_t, "first_success": a["first"].get("success"),
                         "last_success": a["last"].get("success"),
                         "success_after_failure": succ_after["t"] if succ_after else None,
                         "success_after_lock": succ_after_lock,
                         "unlocked_after_lock": unlocked_after_lock,
                         "sources": a["src"].most_common(), "os_users": a["os_users"].most_common(),
                         "via": a["via"].most_common(), "codes": a["codes"].most_common(),
                         "groups": sorted(_groups(a["seq"], EVENT_KEY),
                                          key=lambda g: (g["result"] == "success", g["first"] is None, g["first"] or 0))})
    accounts.sort(key=lambda a: (-(a["invalid credentials"] + a["locked"] + a["expired"] + a["other failure"]), a["account"]))

    srcs = defaultdict(lambda: {"n": Counter(), "accounts": set(), "failed_accounts": Counter(), "targets": set(),
                                "first": None, "last": None, "fail_times": [], "hosts": set()})
    for e in logons:
        s = srcs[_src(e)]
        s["n"][e["result"]] += 1
        s["accounts"].add(e["account"])
        s["targets"].add(e["target"] or e["target_host"])
        if e["src_host"] and e["src_ip"]:
            s["hosts"].add(e["src_host"])
        if e["result"] != "success":
            s["failed_accounts"][e["account"]] += 1
            s["fail_times"].append(e["t"] or 0)
        s["first"] = e["t"] if s["first"] is None else s["first"]
        s["last"] = e["t"]
    sources = []
    for k, s in srcs.items():
        ft, peak, j = sorted(s["fail_times"]), 0, 0
        for i in range(len(ft)):                       # most failures within any 10 minutes
            while ft[i] - ft[j] > 600:
                j += 1
            peak = max(peak, i - j + 1)
        fails = sum(v for r, v in s["n"].items() if r != "success")
        sources.append({"source": k, "hosts": sorted(s["hosts"]), **{r: s["n"][r] for r in RESULTS}, "failures": fails,
                        "accounts": len(s["accounts"]), "failed_accounts": len(s["failed_accounts"]),
                        "targets": len(s["targets"]), "target_list": sorted(t for t in s["targets"] if t),
                        "first": s["first"], "last": s["last"], "peak_10min": peak,
                        "max_per_account": max(s["failed_accounts"].values(), default=0)})
    sources.sort(key=lambda s: (-s["failures"], s["source"]))

    hourly = defaultdict(Counter)
    for e in logons:
        if e["t"]:
            hourly[int(e["t"] // 3600) * 3600][e["result"]] += 1

    conn = defaultdict(lambda: {"n": Counter(), "first": None, "last": None})
    for e in events:
        if e["kind"] == "connection":
            c = conn[(e["src_ip"], e["src_host"], e["os_user"], e["program"], e["target"], e["target_host"])]
            c["n"][f"{e['code']} {e['meaning']}"] += 1
            c["first"] = c["first"] or e["t"]
            c["last"] = e["t"]
    connections = sorted(({"src_ip": k[0], "src_host": k[1], "user": k[2], "program": k[3], "service": k[4], "listener": k[5],
                           "count": sum(v["n"].values()), "results": v["n"].most_common(), "first": v["first"], "last": v["last"]}
                          for k, v in conn.items()), key=lambda c: -c["count"])
    out = defaultdict(lambda: {"n": 0, "first": None, "last": None})
    for e in events:
        if e["kind"] == "outbound failure":
            o = out[(e["src_host"], e["target_host"], e["target"], f"{e['code']} {e['meaning']}")]
            o["n"] += 1
            o["first"] = o["first"] or e["t"]
            o["last"] = e["t"]
    outbound = sorted(({"from": k[0], "to": k[1], "service": k[2], "error": k[3], "count": v["n"], "first": v["first"],
                        "last": v["last"]} for k, v in out.items()), key=lambda o: -o["count"])
    alerts = _groups((e for e in events if e["kind"] == "alert logon"), ALERT_KEY)
    return {"accounts": accounts, "sources": sources, "hourly": sorted((h, dict(c)) for h, c in hourly.items()),
            "connections": connections, "outbound": outbound, "alert_logons": alerts,
            "totals": dict(Counter(e["result"] for e in logons)), "logons": len(logons),
            "first": min((e["t"] for e in logons if e["t"] is not None), default=None),
            "last": max((e["t"] for e in logons if e["t"] is not None), default=None),
            "untimed": sum(1 for e in logons if e["t"] is None),
            "by_sourcetype": dict(Counter(e["sourcetype"] for e in logons))}


# N1: an account's events, and the alert logons, are grouped by what they say (the source port and the time are not
# part of it): every event is in one group, with its count, first and last time and the first event's whole raw.
EVENT_KEY = ("result", "code", "meaning", "src_ip", "src_host", "os_user", "program", "privilege", "auth", "via",
             "sourcetype")
ALERT_KEY = ("target", "target_host", "account", "result", "meaning", "src_host", "src_ip", "os_user", "program")


def _add_group(out, e, key):
    k = tuple(e.get(f) or "" for f in key)
    g = out.get(k)
    if g is None:
        g = out[k] = dict(zip(key, k), count=0, first=None, last=None, raw=e.get("raw") or "")
    g["count"] += 1
    t = e.get("t")
    if t is not None:
        g["first"] = t if g["first"] is None else min(g["first"], t)
        g["last"] = t if g["last"] is None else max(g["last"], t)


def _groups(events, key):
    out = {}
    for e in events:
        _add_group(out, e, key)
    return list(out.values())


EVENT_COLS = ["time_utc", "kind", "result", "code", "meaning", "account", "target", "target_host", "src_ip", "src_port",
              "src_host", "os_user", "program", "privilege", "auth", "via", "sourcetype", "host"]


def event_row(e):
    return [utc(e["t"])] + [e.get(c, "") for c in EVENT_COLS[1:]]


def write_events(events, ed):
    """Every event: auth_events.xlsx for people (X2, values as text). The attack map reads the events from
    mapper.db (Stage 4.3), so no other copy is written."""
    from voyager.xlsx import write_xlsx
    write_xlsx(Path(ed) / "auth_events.xlsx", [("Auth events", EVENT_COLS, (event_row(e) for e in events))])


def template():
    """The report page, split where its data goes."""
    path = Path(__file__).resolve().parents[3] / "templates" / "reports" / "auth_report_template.html"
    return path.read_text(encoding="utf-8").split("__DATA__", 1)


def _report(fh, facts, stats, title):
    """The report into fh, its data streamed (N6: a report of every event is never held whole in memory)."""
    head, tail = template()
    data = {"title": title, "generated": utc(time.time()), "facts": facts,
            "stats": {k: v for k, v in stats.items()}, "ora": {str(k): v for k, v in ORA.items()}}
    t = html.escape(title)
    fh.write(head.replace("__TITLE__", t))
    write_json_for_script(fh, data, default=str)
    fh.write(tail.replace("__TITLE__", t))


def render(facts, stats, title):
    import io
    buf = io.StringIO()
    _report(buf, facts, stats, title)
    return buf.getvalue()


def write_report(out, facts, stats, title):
    out = Path(out)
    tmp = out.with_name(out.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        _report(fh, facts, stats, title)
    tmp.replace(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("case", help="investigation folder (or its entities folder)")
    ap.add_argument("-o", "--output", help="HTML report (default: <entities>/auth_report.html)")
    ap.add_argument("--title", default="Authentication analysis")
    a = ap.parse_args(argv)
    root = Path(a.case)
    ed = root / "entities" if (root / "entities").is_dir() else root
    log = lambda m: print(m, file=sys.stderr, flush=True)
    events, stats = read_dump(root, log)
    from voyager.analyzers.auth import ANALYZER
    out = Path(a.output) if a.output else ed / "auth_report.html"
    s = ANALYZER.analyze(events, out.parent, {"title": a.title, "output": out, "stats": stats})
    log(summary_line(s))


def summary_line(s):
    t = s["totals"]
    return (f"{s['logons']:,} logon attempts ({', '.join(f'{k} {v:,}' for k, v in sorted(t.items()))}), "
            f"{s['accounts']} account/target pairs, {s['sources']} sources, "
            f"{s['connections']} listener connection groups, {s['outbound']} outbound failure groups -> {s['report']}")


if __name__ == "__main__":
    main()
