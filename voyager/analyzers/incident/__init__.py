"""The `incident` analyzer (Stage 11.2, I1-I6): the anomalies of an investigation told as an incident report, from the
forest to the trees.

Layers, top down; each summarises the one beneath: the summary (labelled answers, only those the detections
give: how it started, commands (run or sent), credentials in clear, data taken out, IDS alerts, what was not seen), the
timeline of attack steps, the steps (each with its link to an earlier step) and, under each step, its evidence
(every distinct payload, decoded, and in the HTML its events). New sources and spikes are context, in a table of
their own, not steps. Then the indicators, recommended actions, and scope and limits. Credentials and key material
are masked everywhere (I4); nothing is capped (I6).

Links are inferred, and say on what: a shared indicator other than the investigated values ("most likely led to"),
a shared host ("then, on the same host"), or time alone ("followed").
"""
import bisect
import itertools
import json
import html
import os
import re
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from voyager.analyzers.base import Analyzer
from voyager.analyzers.incident import timechart

# (key, label, ATT&CK techniques, recommended action)
PHASES = (
    ("probing", "Probing and reconnaissance", "T1595",
     "Review the probed endpoints and block the probing addresses at the perimeter unless they are expected."),
    ("guessing", "Credential access", "T1110",
     "Block or rate-limit the guessing sources and review the targeted accounts' later logons."),
    ("valid", "Initial access", "T1078",
     "Confirm with each account's owner whether the logon was theirs; if not, disable the account, end its sessions "
     "and review what it did."),
    ("access", "Initial access", "T1190",
     "Check the targeted application for the exploited flaw (input handling, patch level), review what it returned "
     "to the requester, and look for accounts, files and sessions created after the step."),
    ("execution", "Execution", "T1059",
     "Inspect the host for processes, scheduled jobs and files created by the injected commands; block the "
     "addresses they downloaded from."),
    ("persistence", "Persistence", "T1505.003",
     "Search the web roots for unexpected script files; preserve a copy, then remove them."),
    ("credentials", "Credential access", "T1552",
     "Rotate every credential and key that appeared in clear, and stop the source from logging them."),
    ("exfil", "Collection and exfiltration", "T1560, T1048",
     "Establish what data left and where it went; block the destinations and review the accounts that ran the "
     "tools."),
    ("c2", "Command and control", "T1071",
     "Isolate the hosts that talked to the flagged destinations and block those destinations."),
    ("network", "Other network alerts", "",
     "Triage the IDS alerts against the hosts' own logs."),
    ("follow", "New sources and spikes", "",
     "Confirm whether they are expected changes or activity caused by the steps above."),
)
PHASE = {p[0]: p for p in PHASES}
ORDER = {p[0]: i for i, p in enumerate(PHASES)}
RULE_PHASE = {"web.sqli": "access", "web.traversal": "access", "web.xss": "access", "web.injection": "access",
              "web.cmd": "execution", "exec.download": "execution", "web.shell": "persistence", "leak.secret": "credentials",
              "leak.key": "credentials", "leak.tool": "exfil", "timeline.volume": "follow",    # a byte spike is not data taken out
              "timeline.new": "follow", "timeline.spike": "follow", "timeline.back": "follow", "timeline.busy": "follow",
              "timeline.offhours": "follow", "timeline.http": "follow", "timeline.secret": "follow",
              "timeline.size": "follow",
              # spec R3: detections read through the families
              "win.explicit": "valid", "win.privileges": "follow", "win.account": "persistence",
              "win.group": "persistence", "win.rc4": "credentials", "win.task": "persistence",
              "win.service": "persistence", "win.webshell": "execution", "unix.sudo": "execution",
              "unix.revshell": "execution", "unix.tmpexec": "execution", "leak.token": "credentials", "timeline.http": "follow", "timeline.secret": "follow",
              "timeline.size": "follow",
              # spec R3: detections read through the families
              "win.explicit": "valid", "win.privileges": "follow", "win.account": "persistence",
              "win.group": "persistence", "win.rc4": "credentials", "win.task": "persistence",
              "win.service": "persistence", "win.webshell": "execution", "unix.sudo": "execution",
              "unix.revshell": "execution", "unix.tmpexec": "execution", "leak.token": "credentials",
              "auth.guessing": "guessing", "auth.valid": "valid",
              # K3: a network analysis run's payloads by category and stage, and its credentials in URLs
              "net.probing": "probing", "net.access": "access", "net.execution": "execution",
              "net.creds": "credentials"}
ENTRY = ("probing", "valid", "access", "execution", "persistence")
# the report's format: raised when a release changes what the report says, so opening an investigation writes its
# report again once (L6); not the app version, so an unrelated update rewrites nothing
REPORT_VERSION = 12                       # Release 15.1: families, semantic detections, logon context (A2)
SEV_ORDER = {"high": 0, "medium": 1, "low": 2}

_KEY = re.compile(r"(-----BEGIN [A-Z ]*PRIVATE KEY-{0,5})(.*?)(-----END [A-Z ]*PRIVATE KEY-----|$)", re.S)
_SECRET = re.compile(r"(?i)(\b(?:[a-z0-9]+_)?(?:password|passwd|pass|pwd|secret|token|api[_-]?key|access[_-]?key"
                     r"|auth[_-]?token|client[_-]?secret|authorization)[\"']?\s*[=:]\s*[\"']?"
                     r"(?:(?:basic|bearer|digest|negotiate|ntlm|token)\s+)?)([^\s\"'&,;]+)")
# an auth scheme and its credential anywhere (field digest, 2026-12-10: "Authorization: Basic <credential>" kept it)
_SCHEME = re.compile(r"(?i)(\b(?:basic|bearer)\s+)([A-Za-z0-9+/._~-]{12,}=*)")
_AKID = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
# an Authorization header with any scheme word (field digest v6: "Authorization: ApiKey <credential>" kept it), and
# a long token right after a mask, whatever masked the word before it
_AUTHZ = re.compile(r"(?i)(\bauthorization[\"']?\s*[=:]\s*[\"']?[A-Za-z][\w-]*\s+)([A-Za-z0-9+/._~-]{12,}=*)")
_AFTER_MASK = re.compile(r"(\*{4}\s+)([A-Za-z0-9+/._~-]{16,}=*)")
# a secret joined to the account in a user field, "username":"<account>:<secret>" (field digest 23 kept it)
_USER_SECRET = re.compile(r"(?i)(\b(?:user(?:_?name)?|login|account)[\"']?\s*[=:]\s*[\"']?[^\s\"'&,;:]+:)"
                          r"(?!\*{4})([^\s\"'&,;]+)")
_REQUEST = re.compile(r"\b(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|PROPFIND|CONNECT|TRACE) \S.*? HTTP/\d(?:\.\d)?")


def mask(text):
    """I4: credentials in clear and private key material masked; the key or name and its separator stay."""
    from voyager import pivot_graph
    text = pivot_graph.RE_USEROPT.sub(lambda m: m.group(1) + "****", text)
    text = pivot_graph.redact(text)
    text = _KEY.sub(lambda m: f"{m.group(1)} [key material removed] {m.group(3)}".rstrip(), text)
    text = _AUTHZ.sub(lambda m: m.group(1) + "****", text)
    text = _SECRET.sub(lambda m: m.group(1) + "****", text)
    text = _SCHEME.sub(lambda m: m.group(1) + "****", text)
    text = _AFTER_MASK.sub(lambda m: m.group(1) + "****", text)
    text = _USER_SECRET.sub(lambda m: m.group(1) + "****", text)
    return _AKID.sub("AKIA****", text)


def isolate(raw, rule):
    """(payload, where) of an event the rule matched: in a web request, the decoded value of the parameter that
    matched (or the path); elsewhere, what the rule matched with its context (excerpt). Masked."""
    from urllib.parse import unquote_plus

    from voyager.analyzers.anomalies import rules
    r = rules.BY_ID.get(rule)
    hit = (lambda s: r.rx.search(s) is not None) if r is not None and r.rx is not None else (lambda s: True)
    from voyager import families
    got = None
    m = _REQUEST.search(raw)
    if m:
        method, target = m.group(0).split(" ", 1)[0], m.group(0).split(" ", 1)[1].rsplit(" HTTP/", 1)[0]
    else:
        # a request logged as a structured record (method and uri fields, no request line; field digest v9)
        _, got = families.read({"_raw": raw})
        got = got or {}
        method, target = got.get("method"), got.get("uri") or got.get("url")
        if not (method and target):
            method = target = None
    if target:
        path, _, query = target.partition("?")
        dpath = unquote_plus(path)
        for part in query.split("&") if query else ():
            k, eq, v = part.partition("=")
            dv = unquote_plus(v if eq else k)
            if hit(dv) or hit(unquote_plus(part)):
                return mask(dv), (f"in parameter {mask(unquote_plus(k))} of {mask(dpath)}" if eq
                                  else f"in the query of {mask(dpath)}")
        if hit(dpath):
            return mask(dpath), "in the path"
        if hit(unquote_plus(target)):
            return mask(unquote_plus(target)), "in the request"
    if not target:
        # a process record (an audit EXECVE, a process creation event): the command line it ran, as its family
        # parser reads it, is the payload, not the shell path the rule matched (field digest v6)
        cmd = (got or {}).get("command") or (got or {}).get("command_line")
        if cmd:
            return mask(_ESCAPED_BREAK.sub(" ", str(cmd)).strip()), "run as a process"
    # not a request, or the match is outside its URL (a body, another field): what matched, and the request that
    # carried it (a command carried by a request is not one that ran)
    return excerpt(rules._text(raw), rule), (f"outside the URL of {method} {mask(dpath)}" if target else "")


def pattern(payload):
    """A payload with its numbers as N: payloads that differ only by numbers (ids, delays, offsets) share one."""
    return re.sub(r"\d+", "N", payload)


def _natural(s):
    """Sort key reading numbers as numbers: 2 before 10."""
    return [(0, int(x), "") if x.isdigit() else (1, 0, x) for x in re.split(r"(\d+)", s) if x]


def patterns(payloads):
    """{(payload, where): [count, first, hosts]} as patterns in time order: [{pattern, where, count, first, items,
    hosts_of}], items being (payload, count, first) in time order and hosts_of each payload's hosts. Every payload
    stays in its pattern."""
    out = {}
    for (p, where), (c, t, *hs) in payloads.items():
        g = out.setdefault((pattern(p), where), {"pattern": pattern(p), "where": where, "count": 0, "first": None,
                                                 "items": [], "hosts_of": {}})
        g["count"] += c
        g["items"].append((p, c, t))
        if hs:
            g["hosts_of"][p] = sorted(set(g["hosts_of"].get(p, ())) | set(hs[0]))
        if t is not None and (g["first"] is None or t < g["first"]):
            g["first"] = t
    key = (lambda t: (t is None, t or 0))
    for g in out.values():
        g["items"].sort(key=lambda x: (*key(x[2]), _natural(x[0])))
    return sorted(out.values(), key=lambda g: (*key(g["first"]), g["pattern"]))


CONTEXT = 40    # characters kept on each side of what a rule matched, out to the nearest whole word
# a line break escaped once or more (JSON inside JSON: \n, \\n), read as a space; not when a lowercase letter or digit
# follows, so Windows paths (C:\new\tools) keep their backslashes
_ESCAPED_BREAK = re.compile(r"\\+[nrt](?![a-z0-9])")
_ESCAPES = re.compile(r"\\{2,}")                 # a backslash escaped once per level of nesting (field digest v12)


def excerpt(text, rule):
    """The evidence of an event that is not a web request: what its rule matched, from where the match starts (the
    payload starts there: the command, the key, the header) to CONTEXT characters after it, cut at a whole word,
    masked. The whole event stays in the report's appendix (owner, 2026-12-10: a step showed
    every event in full, not the relevant part)."""
    from voyager.analyzers.anomalies import rules
    text = _ESCAPES.sub(r"\\", _ESCAPED_BREAK.sub(" ", text))
    r = rules.BY_ID.get(rule)
    m = r.rx.search(text) if r is not None and r.rx is not None else None
    if m is None:
        return mask(text.strip())
    a, b = m.start(), min(len(text), m.end() + CONTEXT)
    if b < len(text):
        sp = [x.start() for x in re.finditer(r"\s", text[m.end():b])]
        b = m.end() + sp[-1] if sp else b                # one long token after the match: cut it at CONTEXT
    return ("… " if a > 0 else "") + mask(text[a:b].strip()) + (" …" if b < len(text) else "")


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


def phase_of(f):
    if f["rule"] == "ids.alert":
        text = f"{f.get('signature', '')} {f.get('detail', '')}".lower()
        if re.search(r"scan|recon|probe|enumerat", text):
            return "probing"
        if re.search(r"trojan|malware|botnet|\bc2\b|cnc|command and control|beacon", text):
            return "c2"
        if re.search(r"web ?shell", text):
            return "persistence"
        if re.search(r"exploit|attack|injection|web_server|overflow|rce|remote code execution", text):
            return "access"
        if re.search(r"\bexec\b|command|cmdlet|powershell", text):     # a command sent or its output returned
            return "execution"
        return "network"
    return RULE_PHASE.get(f["rule"], "follow")


def _seed_values(ed):
    from voyager.analyzers.anomalies import detect
    case = detect._case(ed)
    vals = [s.get("value", "") for s in case.get("seeds", [])]
    for g in (case.get("groups") or {}).values():
        vals += list(g.get("values") or [])
    return {v.lower() for v in vals if v}


# the Logons table: each account's logons with how they were made and why they failed (spec R4)
LOGON_COLS = ("Account", "Host", "Successful", "Failed", "Locked", "Logon via", "OS users", "Failure codes",
              "Success after lockout", "Sources", "First", "Last")


def build(res, seeds):
    """The report's model: steps (with payloads, indicators, links), phases, entry point and indicators."""
    from voyager import pivot_graph
    from voyager.analyzers.anomalies import rules
    from voyager.analyzers.incident import creds as cr
    hits = res["hits"]
    steps, context = [], []
    found = {}                                   # (value, account) -> its row in "Credentials found" (L2)

    def register(c, f, channel, host, t, hit=None, run=None, events=1):
        k = (c["value"], (c.get("account") or "").lower())
        r = found.get(k)
        if r is None:
            v, why = cr.verdict(c["value"])
            found[k] = r = {"value": c["value"], "account": c.get("account") or "", "verdict": v, "why": why,
                            "shape": cr.shape(c["value"]), "fields": {}, "channels": {}, "sources": {}, "hosts": set(),
                            "t0": None, "t1": None, "events": 0, "steps": [], "hits": set(), "runs": {}}
        r["fields"][c["field"]] = None
        r["channels"][channel] = None
        r["sources"][f["source"]] = None
        for x in ([host] if isinstance(host, str) else host or []):
            if x:
                r["hosts"].add(x)
        for x in (t if isinstance(t, (list, tuple)) else (t, t)):
            if x is not None:
                r["t0"] = x if r["t0"] is None or x < r["t0"] else r["t0"]
                r["t1"] = x if r["t1"] is None or x > r["t1"] else r["t1"]
        r["events"] += events
        if hit is not None:
            r["hits"].add(hit)
        if run:
            r["runs"][run] = None
        return r

    for f in res["findings"]:
        payloads, events, ents, hosts, sigs = {}, [], {}, set(), {}
        mine, mine_ids = [], set()              # a set beside the list: thousands of values in one step (review)
        for c in f.get("creds") or []:           # a network run's credentials, with their values (L4)
            r = register(c, f, "url", c.get("hosts"), (c.get("t0"), c.get("t1")), run=f.get("map"),
                         events=int(c.get("events") or 0))
            if id(r) not in mine_ids:
                mine_ids.add(id(r))
                mine.append(r)
        for i in f.get("hits") or []:
            h = hits[i]
            text = mask(rules._text(str(h["raw"] or "")))
            events.append((h["t"], h["host"], text))
            if h["host"]:
                hosts.add(h["host"])
            if f["rule"] == "ids.alert":
                a = rules.ids_alert(h["raw"]) or {}
                sig = a.get("signature") or "(unreadable)"
                sigs[sig] = sigs.get(sig, 0) + 1
                p = (sig + (f" ({a['category']})" if a.get("category") else "")
                     + f": {a.get('src') or '?'} -> {a.get('dst') or '?'}", "")
            else:
                p = isolate(str(h["raw"] or ""), f["rule"])
            for c in cr.collect(rules._text(str(h["raw"] or ""))):
                r = register(c, f, _channel(p[1]) if f["rule"] != "ids.alert" else "log", h["host"], h["t"], hit=i)
                if id(r) not in mine_ids:
                    mine_ids.add(id(r))
                    mine.append(r)
            slot = payloads.get(p)
            if slot is None:
                payloads[p] = slot = [1, h["t"], set()]
            else:
                slot[0] += 1
                if h["t"] is not None and (slot[1] is None or h["t"] < slot[1]):
                    slot[1] = h["t"]
            if h["host"]:
                slot[2].add(h["host"])
            for typ, val in pivot_graph.extract(text, h["host"] or None):
                if val.lower() not in seeds:
                    ents.setdefault((typ, val), []).append(h["t"])
        for t, h, raw in f.get("raw_events") or []:     # a logon step's own logons (spec R4)
            events.append((t, h, mask(rules._text(str(raw)))))
            if h:
                hosts.add(h)
        for a in f.get("addresses") or []:
            if a.lower() not in seeds:
                ents.setdefault(("ip", a), []).append(f["t0"])
        for a in f.get("accounts") or []:              # a logon step's accounts
            if a.lower() not in seeds:
                ents.setdefault(("account", a), []).append(f["t0"])
        hosts.update(f.get("hosts") or [])
        if f["rule"].startswith("net."):             # a network step's sites: the host its link can share (K3)
            for h in f.get("hosts") or []:
                ents.setdefault(("host", h), []).append(f["t0"])
        if f["rule"] == "web.cmd" and payloads and all(w == "run as a process" for _, w in payloads):
            # process records show a command that ran, not one injected through a request (field digest v13)
            f = dict(f, title="Shell command")
        pats = f.get("patterns")                   # a network step's patterns, read from its attack store (K3)
        s = {"f": f, "phase": phase_of(f), "hits": set(f.get("hits") or []), "hosts": sorted(hosts), "ents": ents, "sigs": sigs,
             "payloads": f.get("payloads", 0) if pats is not None else len(payloads),
             "patterns": pats if pats is not None else patterns(payloads),
             "events": sorted(events, key=lambda e: (e[0] is None, e[0] or 0)), "link": None, "led": [],
             "creds": mine}
        # L3: a credential step whose values are none in clear (a hash, a mask, a reference, a key ID) is not an
        # attack step; its values stay in "Credentials found" with their verdicts
        if f["rule"] in ("leak.secret", "net.creds") and mine and \
                all(r["verdict"] not in (cr.CLEAR, cr.TOKEN) for r in mine):
            continue
        for r in mine:
            r["steps"].append(s)
        # new sources and spikes are context: changes in the period, not attack patterns (owner, 2026-12-10:
        # clarity, less is better); they are listed apart, not told as steps
        (context if s["phase"] == "follow" else steps).append(s)
    for n, s in enumerate(steps, 1):
        s["n"] = n
    for n, s in enumerate(context, 1):
        s["n"] = f"C{n}"
    creds = sorted(found.values(), key=lambda r: (r["t0"] is None, r["t0"] or 0, r["verdict"] != cr.CLEAR,
                                                  r["value"], r["account"]))
    for n, r in enumerate(creds, 1):
        r["n"] = f"K{n}"

    # I3: each step's link to an earlier one
    for j, s in enumerate(steps):
        t = s["f"]["t0"]
        if t is None:
            continue
        mine = {k for k in s["ents"] if k[0] != "host"}
        myhosts = {k[1] for k in s["ents"] if k[0] == "host"}
        earlier = [e for e in steps[:j] if e["f"]["t0"] is not None and e["f"]["t0"] <= t]
        link = None
        # several rules can match the same events (an IDS alert on a request that carries a command): that is one
        # activity seen twice, said as such rather than as one step leading to another
        for e in reversed(earlier):
            same = s["hits"] & e["hits"]
            if same:
                link = {"kind": "same", "step": e, "shared": [], "events": len(same)}
                break
        if link is None:
            for e in reversed(earlier):
                shared = sorted(v for (typ, v) in mine & {k for k in e["ents"] if k[0] != "host"})
                if shared:
                    link = {"kind": "indicator", "step": e, "shared": shared}
                    break
        if link is None:
            for e in reversed(earlier):
                shared = sorted(myhosts & {k[1] for k in e["ents"] if k[0] == "host"})
                if shared:
                    link = {"kind": "host", "step": e, "shared": shared}
                    break
        if link is None and earlier:
            link = {"kind": "time", "step": earlier[-1], "shared": []}
        if link is not None:
            link["gap"] = t - link["step"]["f"]["t0"]
            s["link"] = link
            if link["kind"] != "time":
                link["step"]["led"].append(s)

    timed = sorted((s for s in steps if s["f"]["t0"] is not None), key=lambda s: s["f"]["t0"])
    # a step seen over at least half the period is background (scanning, a noisy rule): it comes before and after
    # everything else, so it cannot be shown to have started anything (owner, shapes #1: "the initial entry makes no
    # sense" for Path traversal seen over weeks). It stays a step; it is only not taken as how it started.
    p0, p1 = (res.get("period") or [None, None])[:2]
    def _span(f):                                  # a rule's episodes are judged by the rule's whole span
        a, b = f.get("span") or [f["t0"], f["t1"]]
        return (b - a) if a is not None and b is not None else 0
    wide = [s for s in timed if p0 is not None and p1 is not None and p1 > p0 and 2 * _span(s["f"]) >= p1 - p0]
    cand = [s for s in timed if s not in wide] or timed
    entry = next((s for s in cand if s["phase"] in ENTRY and s["led"]), None)
    sign = entry or next((s for s in cand if s["phase"] in ENTRY), None) \
        or next((s for s in cand if s["phase"] != "follow"), None) or (cand[0] if cand else None)

    phases = []
    for key, label, tech, action in PHASES:
        mine = [s for s in steps if s["phase"] == key]
        if not mine:
            continue
        ts = [s["f"]["t0"] for s in mine if s["f"]["t0"] is not None] + \
             [s["f"]["t1"] for s in mine if s["f"]["t1"] is not None]
        back = [s["link"] for s in mine if s["link"] and s["link"]["kind"] != "time"
                and s["link"]["step"]["phase"] != key]
        phases.append({"key": key, "label": label, "tech": tech, "action": action, "steps": mine,
                       "t0": min(ts) if ts else None, "t1": max(ts) if ts else None, "back": back})

    indicators = {}
    for s in steps:
        for k, ts in s["ents"].items():
            d = indicators.setdefault(k, {"ts": [], "steps": []})
            d["ts"] += [t for t in ts if t is not None]
            if s["n"] not in d["steps"]:
                d["steps"].append(s["n"])
    # a link names its most specific shared indicator first: the one the fewest steps hold
    spread = {}
    for (_, v), d in indicators.items():
        spread[v] = min(spread.get(v, len(d["steps"])), len(d["steps"]))
    for s in steps:
        if s["link"] and s["link"]["kind"] == "indicator":
            s["link"]["shared"].sort(key=lambda v: (spread.get(v, 0), v))
    return {"steps": steps, "context": context, "phases": phases, "entry": entry, "sign": sign,
            "indicators": indicators, "wide": wide, "creds": creds}


def _hosts_of(s):
    return ", ".join(s["hosts"]) if s["hosts"] else "no host named"


def _nums(steps):
    ns = [str(s["n"]) for s in steps]
    return ("step " if len(ns) == 1 else "steps ") + ", ".join(ns)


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


# how a command was seen, from where its evidence sat: (key, verb for many events, verb for one)
_SEEN = (("ran", "ran as processes", "ran as a process"),
         ("sent", "were sent in requests, not shown to have run", "was sent in a request, not shown to have run"),
         ("log", "were seen in logs", "was seen in a log"))


def _seen(where):
    if where == "run as a process":
        return "ran"
    return "sent" if where.startswith(("in ", "outside the URL")) else "log"


def how_commands_were_seen(steps):
    """The commands of these steps by how they were seen (owner: did commands run, or was the account only used for
    remote calls?): run as processes, sent in requests (injected in a parameter or carried in a body: an attempt),
    or seen in a log; each with its events and its most common pattern (the payload itself when it is the only
    one), and how many other patterns."""
    by = {}
    for x in steps:
        for g in x["patterns"]:
            by.setdefault(_seen(g["where"]), []).append(g)
    parts = []
    for key, many, one in _SEEN:
        gs = sorted(by.get(key, ()), key=lambda g: -g["count"])
        if not gs:
            continue
        n, g, more = sum(x["count"] for x in gs), gs[0], len(gs) - 1
        text = f"\"{g['items'][0][0] if len(g['items']) == 1 else g['pattern']}\"" + \
            (f" {g['where']}" if key == "sent" and g["where"] else "")
        parts.append(f"{_plural(n, 'event')} {one if n == 1 else many}"
                     + (f", most common {text} and {_plural(more, 'other pattern')}" if more else f": {text}"))
    return "; ".join(parts)


def _plural(n, word):
    return f"{n:,} {word}{'' if n == 1 else 's'}"


_CRED_NAME = re.compile(r"(?i)([a-z][\w.-]*)[\"']?\s*[=:]\s*[\"']?(?:(?:basic|bearer|digest|negotiate|ntlm|token)\s+)?"
                        r"\*\*\*\*")
_USER_MASKED = re.compile(r"""(?<![\w-])(?:-u|--user)(?:\s+|=|,\s*)['"]?([^\s:'"]+):\*\*\*\*""")
# a masked secret field beside an account field, in either order ('password":"****","username":"x' or
# 'user=x&passwd=****'): the secret is that account's (field digest v21)
_PAIR_ACCT = r"""["']?(?:user(?:_?name)?|login|account)["']?\s*[=:]\s*["']?([A-Za-z0-9][^\s"'&,;:]*)"""
_PAIR_SECRET = r"""["']?([a-z][\w.-]*)["']?\s*[=:]\s*["']?\*\*\*\*["']?"""
_FIELD_PAIR = re.compile(rf"(?i){_PAIR_SECRET}\s*[,&;]\s*{_PAIR_ACCT}|{_PAIR_ACCT}\s*[,&;]\s*{_PAIR_SECRET}")


def cred_kinds(steps):
    """What appeared in clear, by name (a field such as db_password, an Authorization header, an access key ID, a
    private key), read from the masked evidence."""
    kinds, seen = [], set()

    def add(k):
        if k.lower() not in seen:                # a Windows account named in two cases is one account
            seen.add(k.lower())
            kinds.append(k)
    for s in steps:
        for g in s["patterns"]:
            for p, _, _ in g["items"]:
                for m in _USER_MASKED.finditer(p):       # the account whose password a command was given
                    add(f"password of {m.group(1)}")
                p = _USER_MASKED.sub(" ", p)
                for m in _FIELD_PAIR.finditer(p):
                    add(f"{m.group(1) or m.group(4)} of {m.group(2) or m.group(3)}")
                p = _FIELD_PAIR.sub(" ", p)
                for m in _CRED_NAME.finditer(p):
                    name = m.group(1)
                    add("Authorization header" if name.lower() == "authorization" else name)
                if "AKIA****" in p:
                    add("access key ID")
                if "[key material removed]" in p:
                    add("private key")
    return kinds


def creds_by_host(steps, channel=None):
    """Each credential kind with the hosts of the evidence it appeared in ("db_password on web-01, private key on
    db-01"); the step's hosts when its evidence names no kind. Only the evidence disclosed that way when a channel
    is given."""
    by, low = {}, {}
    for s in steps:
        found = False
        for g in s["patterns"]:
            if channel is not None and _channel(g.get("where") or "") != channel:
                continue
            for p, _, _ in g["items"]:
                for k in cred_kinds([{"patterns": [{"items": [(p, 1, 0)]}]}]):
                    found = True
                    k = low.setdefault(k.lower(), k)          # one account named in two cases
                    by.setdefault(k, set()).update(g.get("hosts_of", {}).get(p) or s["hosts"])
        if not found and (channel is None or channel == _step_channel(s)):
            by.setdefault("credentials", set()).update(s["hosts"])
    return ", ".join(f"{k} {_where([{'hosts': sorted(hs)}])}" for k, hs in by.items())


# where a credential was disclosed, read from the record that showed it (owner, 2026-12-11: a credential in clear
# is not the same depending on where it was disclosed): (place, who had it and who can read it)
_DISCLOSED = {
    "log": ("in log records of {src}", "written into those logs (anyone who can read them has it)"),
    "ran": ("on process command lines logged by {src}", "held by whoever ran them (visible to other users of the "
            "host while they run, and kept in its audit logs and shell history)"),
    "body": ("in request bodies or headers logged by {src}", "held by whoever sent them (kept only where request "
             "bodies are logged)"),
    "url": ("in request URLs logged by {src}", "held by whoever sent them (kept in the logs of every server and "
            "proxy they passed)"),
}


def _channel(where):
    """How a record showed its evidence: run as a process, in a request's URL, elsewhere in a request, in a log."""
    if where == "run as a process":
        return "ran"
    if where.startswith("outside the URL"):
        return "body"
    return "url" if where.startswith("in ") else "log"


def _step_channel(s):
    return _channel((s["patterns"][0].get("where") or "") if s["patterns"] else "")


def creds_by_disclosure(steps):
    """The credentials in clear by where they were disclosed, in the order each way was first seen: the place and
    its sources, who had them and who can read them, and each credential with its hosts."""
    first, srcs = {}, {}
    for s in steps:
        named = bool(cred_kinds([s]))           # then only the evidence naming a credential says where it was
        chans = [(_channel(g.get("where") or ""), g.get("first")) for g in s["patterns"]
                 if not named or cred_kinds([{"patterns": [g]}])] or [(_step_channel(s), None)]
        for ch, t in chans:
            t = s["f"]["t0"] if t is None else t
            if ch not in first or (t is not None and (first[ch] is None or t < first[ch])):
                first[ch] = t
            srcs.setdefault(ch, {})[s["f"]["source"]] = None
    parts = []
    for ch in sorted(first, key=lambda c: (first[c] is None, first[c] or 0)):
        creds = creds_by_host(steps, ch)
        if creds:
            place, meaning = _DISCLOSED[ch]
            parts.append(f"{place.format(src=', '.join(srcs[ch]))}, {meaning}: {creds}")
    return "; ".join(parts)


# where a credential was disclosed, as a table cell
_DISCLOSED_CELL = {"log": "log record", "ran": "process command line", "body": "request body or header",
                   "url": "request URL"}


def _rows_text(hits):
    """The workbook's Events sheet rows of these hits (hit i is row i + 2), runs of rows joined."""
    rows = sorted(i + 2 for i in hits)
    parts, a = [], None
    for j, x in enumerate(rows):
        if a is None:
            a = x
        if j + 1 == len(rows) or rows[j + 1] != x + 1:
            parts.append(str(a) if a == x else f"{a}-{x}")
            a = None
    if not parts:
        return ""
    return f"Events sheet row{'s' if len(rows) > 1 else ''} {', '.join(parts)}"


def cred_value(r):
    """A credential value as the section shows it: as found; a private key by its first line and length."""
    v = r["value"]
    if r["verdict"] == "private key":            # a block of thousands of characters: its header and length; the
        m = _KEY.match(v)                         # whole block is in the raw events the row points to
        return f"{m.group(1) if m else 'private key'} ... ({len(v):,} characters)"
    return v


def cred_rows(model, secret=None):
    """The cells of "Credentials found", one row per distinct value and account: ref, value (through secret when
    given: the digest's placeholder), verdict and why, shape, account, field, where disclosed, sources, hosts, first,
    last, events, steps, where the raw events are."""
    out = []
    for r in model.get("creds") or []:
        raw = "; ".join(x for x in [_rows_text(r["hits"])] + [f"network run {j} (credentials.jsonl)" for j in r["runs"]]
                        if x)
        ref = r["n"]                    # the row's anchor (cred-K1): steps and the story link to it
        out.append([ref, secret(r) if secret else cred_value(r), f"{r['verdict']} ({r['why']})", r["shape"],
                    r["account"] or "not named", ", ".join(r["fields"]),
                    ", ".join(_DISCLOSED_CELL[c] for c in r["channels"]), ", ".join(r["sources"]),
                    ", ".join(sorted(r["hosts"])) or "no host named", when(r["t0"]), when(r["t1"]), f"{r['events']:,}",
                    ", ".join(str(s["n"]) for s in r["steps"]) or "none (not an attack step)", raw])
    return out


CRED_HEAD = ["Ref", "Value", "Verdict", "Shape", "Account", "Field", "Disclosed in", "Sources", "Hosts", "First",
             "Last", "Events", "Steps", "Raw events"]
CRED_NOTE = ("every credential value the detections' events hold, as found, with its verdict: only values in clear "
             "are leaks; a hash, a mask, a reference or a key ID is listed so the verdict can be checked. Values in "
             "clear appear only here; the steps name these rows")


def _md_text(s):
    return _cell(str(s).replace("\\", "\\\\"))


def _bare(excerpt):
    """An excerpt without the marks of the event text cut around it."""
    return excerpt.removeprefix("… ").removesuffix(" …")


def what_left(steps):
    """What each data-out step shows: its most common payload (how data was taken and where it went), else its
    title and amount (a volume spike); each with its hosts and step."""
    parts = []
    for x in steps:
        gs = sorted(x["patterns"], key=lambda g: -g["count"])
        if gs:
            g = gs[0]
            text = f"\"{_bare(g['items'][0][0] if len(g['items']) == 1 else g['pattern'])}\""
            if len(gs) > 1:
                text += f" and {_plural(len(gs) - 1, 'other pattern')}"
        else:
            text = f"{x['f']['title']} ({_amount(x['f'])})"
        parts.append(f"{text} {_where([x])} ({_nums([x])})")
    return "; ".join(parts)


def summary(res, model):
    """(label, text) answers, top down: how it started, what ran, what was exposed, what left, what the IDS saw,
    what else was tried, what was not seen. Only what the detections answer (generic: an investigation that is not
    about a compromise gets no empty answers); the steps behind each answer are named."""
    steps, context = model["steps"], model["context"]
    lg = res.get("logons")
    if not steps and not context and not (lg and lg["analysis"]["logons"]):
        p0, p1 = (res.get("period") or [None, None])[:2]
        return [("Result", f"No detections were found in the period from {when(p0)} to {when(p1)}: no attack "
                           f"pattern, IDS alert, new source or spike met the criteria listed under scope and limits.")]
    out = []
    s = model["entry"] or model["sign"]
    st = model.get("story")
    if st and st["items"]:
        from voyager.analyzers.incident import story
        what, ents, _ = story.item_parts(st["items"][0], _ref, mask)
        unproven = "" if any(i["link"] or i["led"] for i in st["items"]) else (
            "initial access not established: no item of What happened shares an entity with another; the earliest "
            "is ")
        out.append(("How it started", f"{unproven}{what} in {st['items'][0]['source']} at "
                                      f"{when(st['items'][0]['t'])}" + (f", with {ents}" if ents else "")
                                      + " (item 1 of What happened)."))
        s = None
    if s is not None:
        f = s["f"]
        text = f"{f['title']} {_where([s])} at {when(f['t0'])} (step {s['n']}), in {f['source']}"
        if model["entry"]:
            n = len(reached(s))
            text += f", is the probable entry point: {_plural(n, 'later step')} link back to it."
        else:
            text = ("initial access not established: no later step links to the earliest sign of attack, "
                    + text[0].lower() + text[1:] + "; the order rests on time alone.")
        out.append(("How it started", text))
    ids = [x for x in steps if x["f"]["rule"] == "ids.alert"]          # their own line, whatever their phase
    found = [x for x in steps if x not in ids]
    cmds = [x for x in found if x["phase"] in ("execution", "persistence")]
    # a credential step, or any other step whose evidence shows one (a password given to a command)
    creds = [x for x in found if x["phase"] == "credentials" or cred_kinds([x])]
    exfil = [x for x in found if x["phase"] == "exfil"]
    if cmds:
        t0, t1 = _span(cmds)
        titles = ", ".join(dict.fromkeys(x["f"]["title"] for x in cmds))
        span = f"at {when(t0)}" if t1 is None or t1 == t0 else f"from {when(t0)} to {when(t1)}"
        out.append(("Commands", f"{titles} {_where(cmds)} {span} ({_nums(cmds)}): {how_commands_were_seen(cmds)}."))
    if creds:
        t0, _ = _span(creds)
        text = f"{creds_by_disclosure(creds)}; first at {when(t0)} ({_nums(creds)})"
        if cmds:
            c0, _ = _span(cmds)
            if t0 is not None and c0 is not None and t0 != c0:     # the same time: given to the command
                text += (f"; they appeared {gap(c0 - t0)} before the first command, which may have used them"
                         if t0 < c0 else f"; they appeared {gap(t0 - c0)} after the first command")
        clear = [r["n"] for r in model.get("creds") or [] if r["verdict"] == "in clear"]
        if clear:
            text += f"; values in Credentials found {', '.join(clear)}"
        rest = {}
        for r in model.get("creds") or []:
            if r["verdict"] != "in clear":
                rest[r["verdict"]] = rest.get(r["verdict"], 0) + 1
        if rest:
            text += ("; " + _plural(sum(rest.values()), "other value") + " not in clear ("
                     + ", ".join(f"{v} {n:,}" for v, n in rest.items()) + "), listed there with their verdicts")
        out.append(("Credentials in clear", text + "."))
    if lg and lg["analysis"]["logons"]:
        out.append(("Logons", logon_line(lg, steps)))
    if exfil:
        out.append(("Data taken out", f"possibly: {what_left(exfil)}."))
    if ids:
        sigs = {}
        for x in ids:
            for sig, c in x["sigs"].items():
                sigs[sig] = sigs.get(sig, 0) + c
        out.append(("IDS alerts", "; ".join(f"{sig}: {_plural(c, 'alert')}" for sig, c in sorted(sigs.items(), key=lambda kv: -kv[1]))
                    + f" ({_nums(ids)})."))
    other = [x for x in steps if x not in cmds + creds + exfil + ids and x is not s
             and not x["f"]["rule"].startswith("auth.")]           # the logon steps: told by the Logons line
    if other:
        by = {}
        for x in other:
            by.setdefault(x["f"]["title"], []).append(x)
        out.append(("Other attack patterns", "; ".join(
            f"{t} ({_amount(dict(xs[0]['f'], count=sum(x['f']['count'] for x in xs)))}, {_nums(xs)})"
            for t, xs in by.items()) + "."))
    unseen = [label for label, xs in (("commands", cmds), ("credentials in clear", creds),
                                      ("data taken out", exfil), ("IDS alerts", ids)) if not xs]
    if unseen and steps:
        out.append(("Not seen", ", ".join(unseen) + "."))
    if context:
        out.append(("Changes in the period", changes(res, model)))
    return out


BURST_GAP = 12 * 3600       # changes whose first events are less than 12 hours apart are one burst
BUSY_MIN = 24               # a new source with events in at least half its hours, and 24 of them, stayed busy


CHANGE_KIND = {"timeline.new": "appeared", "timeline.back": "came back after a silence",
               "timeline.busy": "had a busy window"}          # any other change (spikes) "spiked"


def changes(res, model):
    """New sources and spikes as bursts in time, each naming the steps seen in its sources, and the new sources that
    stayed busy (owner, shapes #1: the activity centres on when new logs appeared and on very active windows)."""
    ctx = model["context"]
    timed = sorted((c for c in ctx if c["f"]["t0"] is not None), key=lambda c: c["f"]["t0"])
    bursts = []
    for c in timed:
        if bursts and c["f"]["t0"] - bursts[-1][-1]["f"]["t0"] < BURST_GAP:
            bursts[-1].append(c)
        else:
            bursts.append([c])
    parts = []
    for b in bursts:
        t0, t1 = b[0]["f"]["t0"], b[-1]["f"]["t0"]
        srcs = {c["f"]["source"] for c in b}
        # a step belongs to a change of its own source whose time holds it (time alone links nothing)
        held = [s for s in model["steps"] if s not in b and s["f"]["t0"] is not None
                and any(c["f"]["source"] == s["f"]["source"] and c["f"]["t0"] <= s["f"]["t0"]
                        <= (c["f"]["t1"] or c["f"]["t0"]) for c in b)]
        seen = f", where {_nums(held)} {'was' if len(held) == 1 else 'were'} seen" if held else ""
        parts.append(f"{when(t0) if t0 == t1 else f'{when(t0)} to {when(t1)}'} "
                     f"({', '.join(c['n'] for c in b)}{seen})")
    untimed = [c["n"] for c in ctx if c["f"]["t0"] is None]
    if untimed:
        parts.append(f"no time ({', '.join(untimed)})")
    kinds = {}
    for c in ctx:
        k = CHANGE_KIND.get(c["f"]["rule"], "spiked")
        kinds[k] = kinds.get(k, 0) + 1
    order = [k for k in (*CHANGE_KIND.values(), "spiked") if k in kinds]
    nb = _plural(len(bursts), 'burst')
    if len(order) == 1:
        head = f"{_plural(len(ctx), 'source')} {order[0]} in {nb}"
    else:
        head = f"{_plural(len(ctx), 'change')} in {nb} (" + ", ".join(
            f"{_plural(kinds[k], 'source')} {k}" if i == 0 else f"{kinds[k]:,} {k}" for i, k in enumerate(order)) + ")"
    text = f"{head}: " + "; ".join(parts)
    p1 = (res.get("period") or [None, None])[1]
    busy = []
    for c in timed:
        a = c["f"].get("active")
        if a and p1 is not None and c["f"]["rule"] == "timeline.new":
            after = round((p1 - c["f"]["t0"] + 1) / 3600)
            if a >= BUSY_MIN and 2 * a >= after:
                busy.append(f"{c['n']} (events every hour since it appeared)" if a >= after else
                            f"{c['n']} (events in {a:,} of the {after:,} hours after it appeared)")
    if busy:
        text += "; busy from then on: " + ", ".join(busy)
    return text + "."


def reached(entry):
    """The steps that link back to entry, directly or through each other, in time order."""
    seen, todo = {}, list(entry["led"])
    while todo:
        x = todo.pop()
        if x["n"] not in seen:
            seen[x["n"]] = x
            todo += x["led"]
    return sorted(seen.values(), key=lambda x: (x["f"]["t0"], x["n"]))


def _amount(f):
    if f["rule"] == "timeline.volume":
        return f"{f['count'] / 1e6:,.1f} MB"
    return _plural(f["count"], "request" if f["rule"].startswith("net.") else "event")


def _phase(s):
    label, tech = PHASE[s["phase"]][1], PHASE[s["phase"]][2]
    return label + (f" ({tech})" if tech else "")


def _shared(vals):
    """The most specific shared indicator, and how many others; every one is in the indicators table."""
    more = len(vals) - 1
    return vals[0] + (f" and {_plural(more, 'other shared indicator')} (listed under indicators)" if more else "")


def link_sentence(s):
    lk = s["link"]
    if lk is None:
        return "The first step found in the period."
    e = lk["step"]
    ref = f"step {e['n']} ({e['f']['title']})"
    if lk["kind"] == "same":
        return f"{lk['events']:,} of these events also matched {ref}."
    if lk["kind"] == "indicator":
        return f"{ref[0].upper()}{ref[1:]} most likely led to this step, {gap(lk['gap'])} later: both hold " \
               f"{_shared(lk['shared'])}."
    if lk["kind"] == "host":
        return f"Then, on the same host {', '.join(lk['shared'])}, {gap(lk['gap'])} after {ref}."
    return f"This followed {ref} by {gap(lk['gap'])}; no shared host or indicator was found."


def scope(res, model):
    out = []
    p0, p1 = (res.get("period") or [None, None])[:2]
    out.append(("Period", f"{when(p0)} to {when(p1)}."))
    # the profiled sources, and any a detection came from (a source read without an hourly series still was read)
    read = set(res.get("series") or {}) | {s["f"]["source"] for s in model["steps"] + model["context"]
                                           if s["f"].get("source")}
    out.append(("Sources read", (", ".join(sorted(read)) or "none") + "."))
    crit = {}                                      # one line per criterion, naming every title it was reported under
    for s in model["steps"] + model["context"]:
        crit.setdefault(s["f"]["criterion"], set()).add(s["f"]["title"])
    for ts, c in sorted((sorted(ts), c) for c, ts in crit.items()):
        out.append((f"Criterion: {', '.join(ts)}", c.rstrip(".") + "."))
    if model.get("wide"):
        out.append(("Criterion: How it started",
                    f"a step seen over at least half the period ({_nums(model['wide'])}) is background activity and "
                    f"is not taken as how it started."))
    if not _no_windows(model):
        from voyager.analyzers.incident import window
        out.append(("Criterion: Anomalous activity drivers", window.CRITERION))
    if model["context"]:
        out.append(("Criterion: Changes in the period",
                    f"new sources and spikes whose first events are less than {BURST_GAP // 3600} hours apart are "
                    f"one burst; a new source is busy when it has events in at least half the hours after it "
                    f"appeared, and in at least {BUSY_MIN} of them."))
    for n in res.get("notes") or []:
        out.append(("Note", n.rstrip(".") + "."))
    if model.get("cred_seeds"):
        from voyager import cred_seeds
        out.append(("Passwords searched", f"Passwords found in clear ({cred_seeds.MIN_LEN} characters or more) were "
                                          f"searched as mapped values; they are shown by their Credentials found row "
                                          f"(its ref and tag), never in clear outside it."))
    out.append(("Confidence", "Links between steps are inferred from time order and shared indicators or hosts; "
                              "they are not proven. A matched pattern shows an attempt, not its success."))
    return out


def indicator_groups(indicators):
    """Indicators grouped by the steps that hold them and their type: [(steps, type, first, last, values)], in time
    order. Every value is kept; values held by the same steps are one row (they tell the same thing)."""
    groups = {}
    for (typ, v), d in indicators.items():
        g = groups.setdefault((tuple(d["steps"]), typ), [None, None, []])
        for t in d["ts"]:
            g[0] = t if g[0] is None or t < g[0] else g[0]
            g[1] = t if g[1] is None or t > g[1] else g[1]
        g[2].append(v)
    rows = [(steps, typ, a, b, sorted(vs, key=_natural)) for (steps, typ), (a, b, vs) in groups.items()]
    return sorted(rows, key=lambda r: (r[2] is None, r[2] or 0, r[0], r[1]))


def actions(model):
    # each action names the steps and hosts it is about (field digest v21: "rotate every credential" said neither)
    acts = [(f"{p['label']} ({_nums(p['steps'])} {_where(p['steps'])})", p["action"]) for p in model["phases"]]
    if model["context"]:                                 # no attack steps: nothing "above" to have caused them
        acts.append((PHASE["follow"][1], PHASE["follow"][3] if model["steps"] else
                     "Confirm whether they are expected changes."))
    return acts


def logon_line(lg, steps):
    """J5: how many logons succeeded and failed, for how many accounts and sources, which were locked, and each
    account that logged on after failed attempts (when, from where, after how many)."""
    an = lg["analysis"]
    ok = an["totals"].get("success", 0)
    text = (f"{ok:,} successful and {an['logons'] - ok:,} failed logons, for "
            f"{_plural(len({a['account'] for a in an['accounts']}), 'account')} from "
            f"{_plural(len(an['sources']), 'source')}")
    locked = sorted({a["account"] for a in an["accounts"] if a["locked"]})
    text += f"; locked: {', '.join(locked)}" if locked else "; no account was locked"
    for a in lg["after"]:
        st = next((x for x in steps if x["f"]["rule"] == "auth.valid" and x["f"]["t0"] == a["t"]
                   and a["account"] in x["f"]["accounts"]), None)
        text += (f"; {a['account']} on {a['host'] or 'an unnamed host'} logged on at {when(a['t'])} from {a['src']} "
                 f"after {_plural(a['failed'], 'failed attempt')}" + (f" (step {st['n']})" if st else ""))
    return text + "."


def timeline(model):
    """J3: every attack step and every anomalous window in time order: (kind, item). At the same time, the window
    comes first: it holds the step."""
    rows = [("attack step", s) for s in model["steps"]] + [("anomalous activity", c) for c in model["context"]]
    return sorted(rows, key=lambda r: (r[1]["f"]["t0"] is None, r[1]["f"]["t0"] or 0, r[0] == "attack step",
                                       len(str(r[1]["n"])), str(r[1]["n"])))


def _why(kind, s):
    """Why a timeline row is anomalous: the detection's own numbers (a volume step is a window too)."""
    if kind == "anomalous activity" or s["f"]["rule"] == "timeline.volume":
        return _context_detail(s["f"])
    return ""


def _ref(s):
    return f"step {s['n']}" if isinstance(s["n"], int) else s["n"]


def _wref(w):
    return f"Step {w['n']}" if isinstance(w["n"], int) else w["n"]


def windows(res, model):
    """J4: each anomalous window (the context, and the volume steps) with what it holds: drivers, how many other
    values and how many first seen in it, and the steps and logons inside it."""
    cont = res.get("windows") or {}
    times = (res.get("logons") or {}).get("times") or []
    out = []
    items = model["context"] + [s for s in model["steps"] if s["f"]["rule"] == "timeline.volume"]
    for w in sorted(items, key=lambda x: (x["f"]["t0"] is None, x["f"]["t0"] or 0, str(x["n"]))):
        f = w["f"]
        t0, t1 = f["t0"], f["t1"]
        inside, ok, bad = [], 0, 0
        if t0 is not None and t1 is not None:
            inside = [s for s in model["steps"] if s is not w and s["f"]["t0"] is not None
                      and s["f"]["source"] == f["source"] and t0 <= s["f"]["t0"] <= t1]
            for _, r, st in times[bisect.bisect_left(times, (t0,)):bisect.bisect_right(times, (t1, "\uffff"))]:
                if st != f.get("st"):              # the logons of the window's own source only
                    continue
                if r == "success":
                    ok += 1
                else:
                    bad += 1
        out.append({"w": w, "contents": cont.get(f["id"]), "inside": inside,
                    "logons": f"{ok:,} successful and {bad:,} failed logons" if ok or bad else ""})
    return out


def driver_text(v, code=str):
    where = "none outside" if not v["out"] else f"{v['out']:,} outside in {_plural(v['out_hours'], 'active hour')}"
    return (f"{code(v['value'])} ({v['typ']}, {_plural(v['inn'], 'event')} in the window, {where}"
            + (", first seen in the window)" if v["new"] else ")"))


def others_text(c):
    if c is None:
        return "none recorded: the pulls of this source kept no events in it."
    n, k = c["others"], c["new"]
    if not n:
        return "none."
    return (f"{_plural(n, 'other value')}, {k:,} of them first seen in the window; every value is in the "
            f"workbook (sheet Anomalous windows).")


def _no_windows(model):
    return not model["context"] and not any(s["f"]["rule"] == "timeline.volume" for s in model["steps"])


# ---------------------------------------------------------------- markdown
def _code(s):
    s = s.replace("\r", " ").replace("\n", " ")
    ticks = max((len(m) for m in re.findall(r"`+", s)), default=0) + 1
    fence = "`" * ticks
    pad = " " if s.startswith("`") or s.endswith("`") or not s else ""
    return f"{fence}{pad}{s}{pad}{fence}"


def _cell(s):
    return str(s).replace("|", "\\|").replace("\n", " ")


def _evidence_count(s):
    n, k = s["payloads"], len(s["patterns"])
    return (f"{n:,} distinct payload{'s' if n != 1 else ''}" + (f" in {k:,} pattern{'s' if k != 1 else ''}"
                                                              if k != n else "") + ".")


def _item_lead(items):
    """Each folded payload's "Nx, first T: ", or nothing when all share them: the pattern line already says so."""
    if len({(c, t) for _, c, t in items}) == 1:
        return lambda c, t: ""
    return lambda c, t: f"{c:,}x, first {when(t)}: "


def _pattern_line(g, code, esc=str):
    """One pattern: its events, the pattern (or the payload, when it is the only one), where it sat, first time. A
    counted pattern (K3: what an attack tried) gives one example; its payloads are in the attack map."""
    n = g.get("distinct", len(g["items"]))
    text = g["items"][0][0] if n == 1 else g["pattern"]
    line = (f"{g['count']:,}x {code(text)}" + esc((f" {g['where']}" if g["where"] else "")
            + ("" if n == 1 else f", {n:,} distinct payloads")))
    if g.get("example"):
        line += esc(", for example ") + code(g["items"][0][0])
    return line + esc(f", first {when(g['first'])}")


def _folded(g):
    """Whether a pattern's payloads are listed under it: more than one, and not counted with an example."""
    return len(g["items"]) > 1 and not g.get("example")


MAP_NOTE = "every payload of this step is in the run's attack map"


def _map_href(f):
    return f"../../network/{f['map']}/map"


def _has_map(s):
    return bool(s["f"].get("map")) and s["f"]["rule"] != "net.creds"




def _context_detail(f):
    """A context row's detail without the first-event time the When column already shows (field digest v8)."""
    return mask(re.sub(r"^first event [^;]*;\s*", "", f.get("detail") or ""))


def what_happened(model, quote, examples=True):
    """Z6: the most likely scenario ([(line, kind lines)]) and the baseline line; None without a story (an older
    caller). quote(text) shows a kind or an example (masked)."""
    st = model.get("story")
    if st is None:
        return None
    from voyager.analyzers.incident import story
    return story.lines(st, _ref, when, mask, quote, examples)


def _md_quote(s):
    return _code(mask(s))


def _html_quote(s):
    return f"\u201c{mask(s)}\u201d"


KINDS_NOTE = ("Under each change, the kinds of the key entities' events in it: each message with its values replaced "
              "(<ip>, <n>, <time>, <v>, <email>, <hex>) and <key> where a key entity sits, with its count, when it "
              "was seen in the window, and its first event as the example.")
NO_CHANGE = ("No change in the behaviour of the key entities was found: no source new to them, no return after a "
             "silence and no spike met the criteria listed under scope and limits.")


def markdown(title, res, model, secret=None, examples=True):
    L = [f"# {title}", ""]
    wh = what_happened(model, _md_quote, examples)
    if wh is not None:                      # Z6: the scenario comes first
        items, base = wh
        L += ["## What happened", ""]
        if any(subs for _, subs in items):
            L += [KINDS_NOTE, ""]
        for n, (ln, subs) in enumerate(items, 1):
            L.append(f"{n}. {ln}")
            L += [f"   - {x}" for x in subs]
        if not items:
            L.append(NO_CHANGE)
        if base:
            L += ["", base]
        L.append("")
    L += ["## Summary", ""]
    L += [f"- **{k}**: {v}" for k, v in summary(res, model)]
    L += ["", "## Timeline", ""]
    rows = timeline(model)
    if rows:
        L += ["| When | Ref | Kind | Phase | What | Where | Amount | Why anomalous |",
              "| --- | --- | --- | --- | --- | --- | --- | --- |"]
        L += [f"| {when(s['f']['t0'])} | {s['n']} | {k} | {_cell(_phase(s)) if k == 'attack step' else ''} | "
              f"{_cell(s['f']['title'])} | {_cell(s['f']['source'])}"
              f"{', ' + _cell(_hosts_of(s)) if k == 'attack step' else ''} | {_amount(s['f'])} | "
              f"{_cell(_why(k, s))} |" for k, s in rows]
    else:
        L.append("No attack steps and no anomalous activity.")
    L += ["", "## Steps", ""]
    for s in model["steps"]:
        f = s["f"]
        L += [f"### Step {s['n']}: {f['title']} ({PHASE[s['phase']][1]})", "",
              f"- when: {_range(f['t0'], f['t1'])}; {_amount(f)}",
              f"- where: {f['source']}, {_hosts_of(s)}; {f['sev']} severity",
              f"- link: {link_sentence(s)}"]
        if s.get("creds"):
            L.append(f"- credentials: {', '.join(r['n'] for r in s['creds'])} (see Credentials found)")
        if not s["patterns"]:
            L.append(f"- detail: {mask(f.get('detail') or '')}")
        L.append("")
        if s["patterns"]:
            L += [f"Evidence: {_evidence_count(s)}", ""]
            for g in s["patterns"]:
                L.append(f"- {_pattern_line(g, _code)}")
                if _folded(g):                           # folded: the pattern line already counts them
                    L += [f"  <details><summary>The {len(g['items']):,} payloads</summary>", ""]
                    lead = _item_lead(g["items"])
                    L += [f"  - {lead(c, t)}{_code(p)}" for p, c, t in g["items"]]
                    L += ["", "  </details>"]
            if _has_map(s):
                L.append(f"- {MAP_NOTE[0].upper()}{MAP_NOTE[1:]}.")
            L.append("")
    if not model["steps"]:
        L += ["None.", ""]
    if model.get("creds"):
        L += ["## Credentials found", "", f"{CRED_NOTE[0].upper()}{CRED_NOTE[1:]}.", "",
              "| " + " | ".join(CRED_HEAD) + " |", "|" + " --- |" * len(CRED_HEAD)]
        for c in cred_rows(model, secret):
            c[1] = _cell(_code(c[1]))
            L.append("| " + " | ".join([c[0], c[1]] + [_md_text(x) for x in c[2:]]) + " |")
        L.append("")
    L += ["## Anomalous activity", ""]
    for x in windows(res, model):
        w, c = x["w"], x["contents"]
        f = w["f"]
        L += [f"### {_wref(w)}: {f['title']} in {f['source']}", "",
              f"- when: {_range(f['t0'], f['t1'])}; {_amount(f)}",
              f"- why anomalous: {_context_detail(f)}"]
        if c is not None:
            L.append("- drivers: " + ("; ".join(driver_text(v, _code) for v in c["drivers"])
                                      or "none met the criterion") + ".")
        L.append(f"- other values: {others_text(c)}")
        if x["inside"]:
            L.append("- inside it: " + "; ".join(f"{_ref(s)} ({s['f']['title']})" for s in x["inside"]) + ".")
        if x["logons"]:
            L.append(f"- logons in it: {x['logons']}.")
        L.append("")
    if _no_windows(model):
        L += ["No new sources, returns, busy windows or spikes.", ""]
    L += ["## Logons", ""]
    lg = res.get("logons")
    if lg and lg["rows"]:
        L += ["| " + " | ".join(LOGON_COLS) + " |", "|" + " --- |" * len(LOGON_COLS)]
        L += [f"| {_cell(a)} | {_cell(h)} | {ok:,} | {bad:,} | {lk:,} | {_cell(via)} | {_cell(osu)} | "
              f"{_cell(codes)} | {when(lock) if lock is not None else ''} | {_cell(src)} | {when(t0)} | {when(t1)} |"
              for a, h, ok, bad, lk, via, osu, codes, lock, src, t0, t1 in lg["rows"]]
    else:
        L.append("No logon events were read.")
    L.append("")
    L += ["", "## Indicators", ""]
    if model["indicators"]:
        L += ["| Steps | Type | First | Last | Values |", "| --- | --- | --- | --- | --- |"]
        for steps, typ, a, b, vs in indicator_groups(model["indicators"]):
            L.append(f"| {', '.join(map(str, steps))} | {typ} | {when(a)} | {when(b)} | "
                     f"{_cell(', '.join(vs))} |")
    else:
        L.append("None beyond the investigated values.")
    L += ["", "## Recommended actions", ""]
    L += [f"- {k}: {v}" for k, v in actions(model)] or ["- None: nothing was detected."]
    L += ["", "## Scope and limits", ""]
    L += [f"- {k}: {v}" for k, v in scope(res, model)]
    return "\n".join(L) + "\n"


# ---------------------------------------------------------------- html
CSS = """body{font:14px/1.5 system-ui,Segoe UI,Arial,sans-serif;color:#1d2430;max-width:1100px;margin:24px auto;padding:0 16px}
h1{font-size:22px}h2{font-size:18px;border-bottom:2px solid #d6dbe3;padding-bottom:4px;margin-top:28px}
h3{font-size:15px;margin:18px 0 4px}.sit{font-size:15px;background:#f3f5f8;border-left:4px solid #b4232a;padding:10px 14px 10px 30px}
.sev-high{color:#b4232a;font-weight:600}.sev-medium{color:#a35c00;font-weight:600}.sev-low{color:#4a5568}
.step{border:1px solid #d6dbe3;border-radius:6px;padding:4px 14px 10px;margin:10px 0}.link{font-style:italic}
code,pre{font:12px/1.4 Consolas,monospace;white-space:pre-wrap;word-break:break-all}
pre{background:#f6f7f9;padding:6px;margin:4px 0}table{border-collapse:collapse;width:100%}
td,th{border:1px solid #d6dbe3;padding:3px 6px;text-align:left;vertical-align:top;font-size:13px}
.kind-anom{color:#a35c00;font-weight:600}.anom{border-left:4px solid #a35c00}

summary{cursor:pointer}@media print{details{display:block}details>*{display:block}body{margin:0}.events{display:none}}"""


def _e(s):
    return html.escape(str(s), quote=True)


def _row(cells, tag="td"):
    return "<tr>" + "".join(f"<{tag}>{c}</{tag}>" for c in cells) + "</tr>"


def render_html(title, res, model):
    H = ["<!DOCTYPE html>", '<html lang="en"><head><meta charset="utf-8">',
         f'<meta name="voyager-report" content="{REPORT_VERSION}">', f"<title>{_e(title)}</title>",
         f"<style>{CSS}</style></head><body>", f"<h1>{_e(title)}</h1>"]
    wh = what_happened(model, _html_quote)
    if wh is not None:                      # Z6: the scenario comes first
        items, base = wh
        H.append("<h2>What happened</h2>")
        if any(subs for _, subs in items):
            H.append(f"<p>{_e(KINDS_NOTE)}</p>")
        H += (["<ol>"] + [f"<li>{_e(ln)}" + ("<ul>" + "".join(f"<li>{_e(x)}</li>" for x in subs) + "</ul>"
                                              if subs else "") + "</li>" for ln, subs in items] + ["</ol>"]
              if items else [f"<p>{_e(NO_CHANGE)}</p>"])
        if base:
            H.append(f"<p>{_e(base)}</p>")
    H += ["<h2>Summary</h2>", '<ul class="sit">']
    H += [f"<li><b>{_e(k)}</b>: {_e(v)}</li>" for k, v in summary(res, model)]
    H += ["</ul>", "<h2>Timeline</h2>"]
    H.append(timechart.html_block(res, model, when))     # drawn here, not a separate page (owner, #1)
    rows = timeline(model)
    if rows:
        H.append("<table>" + _row(["When", "Ref", "Kind", "Phase", "What", "Where", "Amount", "Why anomalous"], "th"))
        for k, s in rows:
            step = k == "attack step"
            H.append(_row([_e(when(s["f"]["t0"])), f'<a href="#{"step-" if step else "win-"}{s["n"]}">{_e(s["n"])}</a>',
                           f'<span class="{"kind-step" if step else "kind-anom"}">{_e(k)}</span>',
                           _e(_phase(s)) if step else "", _e(s["f"]["title"]),
                           _e(f"{s['f']['source']}, {_hosts_of(s)}" if step else s["f"]["source"]),
                           _e(_amount(s["f"])), _e(_why(k, s))]))
        H.append("</table>")
    else:
        H.append("<p>No attack steps and no anomalous activity.</p>")
    H.append("<h2>Steps</h2>")
    for s in model["steps"]:
        f = s["f"]
        H += [f'<div class="step" id="step-{s["n"]}">',
              f"<h3>Step {s['n']}: {_e(f['title'])} ({_e(PHASE[s['phase']][1])})</h3>",
              f"<p>when: {_e(_range(f['t0'], f['t1']))}; {_e(_amount(f))}<br>where: {_e(f['source'])}, "
              f'{_e(_hosts_of(s))}; <span class="sev-{_e(f["sev"])}">{_e(f["sev"])} severity</span></p>',
              f'<p class="link">{_e(link_sentence(s))}</p>']
        if s.get("creds"):
            H.append("<p>credentials: " + ", ".join(f'<a href="#cred-{r["n"]}">{r["n"]}</a>' for r in s["creds"])
                     + "</p>")
        if not s["patterns"]:
            H.append(f"<p>detail: {_e(mask(f.get('detail') or ''))}</p>")
        if s["patterns"]:
            H.append(f"<details open><summary>Evidence: {_e(_evidence_count(s))}</summary><ul>")
            for g in s["patterns"]:
                H.append(f"<li>{_pattern_line(g, lambda x: f'<code>{_e(x)}</code>', _e)}")
                if _folded(g):
                    H.append(f"<details><summary>The {len(g['items']):,} payloads</summary><ul>")
                    lead = _item_lead(g["items"])
                    H += [f"<li>{_e(lead(c, t))}<code>{_e(p)}</code></li>" for p, c, t in g["items"]]
                    H.append("</ul></details>")
                H.append("</li>")
            if _has_map(s):
                H.append(f'<li><a href="{_e(_map_href(f))}" target="_blank">{_e(MAP_NOTE[0].upper() + MAP_NOTE[1:])}'
                         '</a></li>')
            H.append("</ul>" + (f'<p><a href="#events-{s["n"]}">The {len(s["events"]):,} whole event'
                                f'{"s" if len(s["events"]) != 1 else ""}</a></p>' if s["events"] else "")
                     + "</details>")
        H.append("</div>")
    if not model["steps"]:
        H.append("<p>None.</p>")
    if model.get("creds"):
        H += ["<h2>Credentials found</h2>", f"<p>{_e(CRED_NOTE[0].upper() + CRED_NOTE[1:])}.</p>",
              "<table>" + _row(CRED_HEAD, "th")]
        for c in cred_rows(model):
            cells = [f'<span id="cred-{_e(c[0])}">{_e(c[0])}</span>', f"<code>{_e(c[1])}</code>"]
            H.append(_row(cells + [_e(x) for x in c[2:]]))
        H.append("</table>")
    H.append("<h2>Anomalous activity</h2>")
    for x in windows(res, model):
        w, c = x["w"], x["contents"]
        f = w["f"]
        H += [f'<div class="step anom" id="win-{_e(w["n"])}">',
              f"<h3>{_e(_wref(w))}: {_e(f['title'])} in {_e(f['source'])}</h3>",
              f"<p>when: {_e(_range(f['t0'], f['t1']))}; {_e(_amount(f))}<br>why anomalous: "
              f"{_e(_context_detail(f))}</p><ul>"]
        if c is not None:
            H.append("<li>drivers: " + ("; ".join(f"<code>{_e(v['value'])}</code>"
                                                  + _e(driver_text(v)[len(v['value']):]) for v in c["drivers"])
                                        or "none met the criterion") + ".</li>")
        H.append(f"<li>other values: {_e(others_text(c))}</li>")
        if x["inside"]:
            H.append("<li>inside it: " + "; ".join(
                f'<a href="#step-{s["n"]}">{_e(_ref(s))}</a> ({_e(s["f"]["title"])})' for s in x["inside"]) + ".</li>")
        if x["logons"]:
            H.append(f"<li>logons in it: {_e(x['logons'])}.</li>")
        H.append("</ul></div>")
    if _no_windows(model):
        H.append("<p>No new sources, returns, busy windows or spikes.</p>")
    H.append("<h2>Logons</h2>")
    lg = res.get("logons")
    if lg and lg["rows"]:
        H.append("<table>" + _row(list(LOGON_COLS), "th"))
        H += [_row([_e(a), _e(h), f"{ok:,}", f"{bad:,}", f"{lk:,}", _e(via), _e(osu), _e(codes),
                    _e(when(lock)) if lock is not None else "", _e(src), _e(when(t0)), _e(when(t1))])
              for a, h, ok, bad, lk, via, osu, codes, lock, src, t0, t1 in lg["rows"]]
        H.append("</table>")
    else:
        H.append("<p>No logon events were read.</p>")
    H.append("<h2>Indicators</h2>")
    if model["indicators"]:
        H.append("<table>" + _row(["Steps", "Type", "First", "Last", "Values"], "th"))
        for steps, typ, a, b, vs in indicator_groups(model["indicators"]):
            stp = ", ".join(f'<a href="#step-{n}">{n}</a>' for n in steps)
            H.append(_row([stp, _e(typ), _e(when(a)), _e(when(b)), ", ".join(f"<code>{_e(v)}</code>" for v in vs)]))
        H.append("</table>")
    else:
        H.append("<p>None beyond the investigated values.</p>")
    H.append("<h2>Recommended actions</h2><ul>")
    H += [f"<li><b>{_e(k)}</b>: {_e(v)}</li>" for k, v in actions(model)] or ["<li>None: nothing was detected.</li>"]
    H.append("</ul><h2>Scope and limits</h2><ul>")
    H += [f"<li><b>{_e(k)}</b>: {_e(v)}</li>" for k, v in scope(res, model)]
    H.append("</ul>")
    # every matched event, whole and masked, for whoever checks the evidence; left out when printed
    if any(s["events"] for s in model["steps"]):
        H.append('<section class="events"><h2>Events behind each step</h2>')
        for s in model["steps"]:
            if s["events"]:
                H.append(f'<details id="events-{s["n"]}"><summary>Step {s["n"]}: {_e(s["f"]["title"])} '
                         f'({len(s["events"]):,} event{"s" if len(s["events"]) != 1 else ""})</summary>')
                H += [f"<pre>{_e(when(t))} {_e(h)}\n{_e(raw)}</pre>" for t, h, raw in s["events"]]
                H.append("</details>")
        H.append("</section>")
    H.append("</body></html>")
    return "\n".join(H) + "\n"


def _write(path, text):
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")         # concurrent writers never share it
    tmp.write_text(text, encoding="utf-8", newline="\n")
    tmp.replace(path)


class Incident(Analyzer):
    name = "incident"
    title = "Incident report"
    outputs = ("incident_report.html", "incident_report.md", "incident_events.xlsx", "incident_facts.json")
    labels = {"incident_report.html": "Open incident report", "incident_report.md": "Incident report (Markdown)",
              "incident_events.xlsx": "Incident events (Excel)", "incident_facts.json": "Incident facts (JSON)"}
    automatic = True        # K1: every job that changes what it tells writes it again
    description = ("One report of the period: a summary, a timeline of the attack steps and the anomalous activity, "
                   "linked steps and their evidence, what each anomalous window holds, the logons, indicators and "
                   "actions")

    def open(self, con):
        """Keeps nothing at pull time: it reads the anomalies and auth analyzers' tables."""

    def ingest(self, con, run, event):
        return False

    def events(self, entities_dir):
        return iter(())

    def analyze(self, events, out_dir, options):
        ed = Path(options["entities_dir"])
        res, model, wins, lg = prepare(ed)
        title = options.get("title") or self.title
        out = Path(out_dir)
        from voyager import cred_seeds
        # Y1: the rows the next step searches; Y2: a value mapped as a credential is in clear only in its row
        _write(ed / cred_seeds.FOUND, json.dumps([{"ref": r["n"], "value": r["value"], "verdict": r["verdict"],
                                                    "shape": r["shape"], "account": r["account"]}
                                                   for r in model.get("creds") or []]))
        cmask = cred_seeds.masker(model["cred_seeds"], ed)
        _write(out / "incident_report.md", _outside(markdown(title, res, model), "\n## Credentials found", "\n## ",
                                                    cmask))
        _write(out / "incident_report.html", _outside(render_html(title, res, model), "<h2>Credentials found</h2>",
                                                      "<h2", cmask))
        write_workbook(out / "incident_events.xlsx", res, wins, ed)
        write_facts(out, res, lg)
        e = model["entry"] or model["sign"]
        return {"steps": len(model["steps"]), "phases": len(model["phases"]),
                "entry": e["f"]["id"] if e else None, "indicators": len(model["indicators"]),
                "windows": len(wins), "logons": res["logons"]["analysis"]["logons"]}


def _outside(text, start, end, mask):
    """text through mask, but for its section from start to the next end (the Credentials found table)."""
    a = text.find(start)
    if a < 0:
        return mask(text)
    b = text.find(end, a + len(start))
    b = len(text) if b < 0 else b
    return mask(text[:a]) + text[a:b] + mask(text[b:])


def prepare(ed, res=None):
    """(res, model, windows, logon events) of the investigation whose entities folder is ed: the anomalies'
    detections (res, when given, is not changed), the logon steps among them in time order (J5), the model, and what
    each anomalous window holds (J4). Only the logon events are held; the workbook streams the rest."""
    from voyager.analyzers.anomalies import detect
    from voyager.analyzers.auth import store
    from voyager.analyzers.incident import logons, network, window
    ed = Path(ed)
    res = dict(res or detect.analyse(ed))
    res["findings"] = list(res["findings"]) + network.findings(ed.parent)      # K3: the network analysis runs
    p0, p1 = (res.get("period") or [None, None])[:2]
    if p0 is None:                                  # no mapped values: the period the network runs cover (K5)
        ts = [t for f in res["findings"] for t in (f["t0"], f["t1"]) if t is not None]
        res["period"] = [min(ts), max(ts)] if ts else [None, None]
    # the logons the auth analyzer kept at pull time
    lg = [e for e in store.events(ed) if e["kind"] == "logon"]
    for i, f in enumerate(logons.steps(lg)):
        f["id"] = f"l{i + 1}"
        res["findings"].append(f)
    res["findings"].sort(key=lambda f: (f["t0"] if f["t0"] is not None else float("inf"),
                                        SEV_ORDER.get(f["sev"], 2), f["cat"], f["source"]))
    an = logons.analysis(lg)
    res["logons"] = {"analysis": an, "after": logons.after_failures(lg), "rows": logons.account_rows(an),
                     "times": sorted((e["t"], e["result"], e.get("sourcetype") or "") for e in lg
                                     if e["t"] is not None),
                     # the named sources (a parser may file a name as the address): the digest's placeholders
                     "src_hosts": sorted({v for e in lg for v in (e.get("src_host"), e.get("src_ip"))
                                          if v and not re.fullmatch(r"[0-9.]+|.*:.*", v)})}
    seeds = _seed_values(ed)
    model = build(res, seeds)
    from voyager import cred_seeds
    model["cred_seeds"] = cred_seeds.credential_values(ed)                   # Y2, Y3
    wins = model["context"] + [s for s in model["steps"] if s["f"]["rule"] == "timeline.volume"]
    res["windows"] = window.contents(ed, [(w["f"]["id"], w["f"]["idx"], w["f"]["st"], w["f"]["t0"], w["f"]["t1"])
                                         for w in wins], seeds)
    res["kinds"] = window.kinds(ed, [(w["f"]["id"], w["f"]["idx"], w["f"]["st"], w["f"]["t0"], w["f"]["t1"])
                                     for w in wins])                           # Z2
    from voyager.analyzers.incident import story
    model["story"] = story.build(res, model, seeds)                            # Z: forest to tree
    return res, model, wins, lg


WINDOW_COLS = ["Ref", "What", "Source", "Window from (UTC)", "Window to (UTC)", "Type", "Value", "Events in window",
               "Events outside", "Active hours outside", "First seen (UTC)", "First seen in window", "Driver"]


def _window_rows(res, wins):
    from voyager.analyzers.anomalies.report import utc
    for w in wins:
        f = w["f"]
        c = (res.get("windows") or {}).get(f["id"])
        for v in (c or {}).get("values") or []:
            yield [str(w["n"]), f["title"], f["source"], utc(f["t0"]), utc(f["t1"]), v["typ"], mask(v["value"]),
                   v["inn"], v["out"], v["out_hours"], utc(v["first"]), "yes" if v["new"] else "no",
                   "yes" if v["driver"] else "no"]


def _entity_rows(ed, xlsx):
    """The graph's entity list, header first: its workbook, or an older investigation's CSV (U1)."""
    import csv
    book, old = ed / "graph_entities.xlsx", ed / "graph_entities.csv"
    if book.is_file():
        try:
            rows = xlsx.read_rows(book, "Entities")
            head = next(rows, None)
        except (OSError, ValueError, KeyError, SyntaxError, zipfile.BadZipFile) as e:   # SyntaxError: ParseError
            print(f"the graph's entity list cannot be read ({e}); the Entities sheet is left empty", file=sys.stderr)
            return iter(())
        return itertools.chain([head], rows) if head is not None else iter(())
    if old.is_file():
        def from_csv():
            with open(old, encoding="utf-8", newline="") as fh:
                yield from csv.reader(fh)
        return from_csv()
    return iter(())


ENTITY_COLS = ["type", "value", "events", "first_utc", "last_utc", "infrastructure", "in_graph", "sources"]


def write_workbook(path, res, wins, ed):
    """J2: one workbook: every finding, every matched event, every value of every anomalous window, every
    authentication event (streamed from the auth analyzer's store of the entities folder ed); O2: every entity of
    the graph's list and every network run's findings."""
    from voyager.analyzers.auth import store
    from voyager.analyzers.anomalies import report as an_report
    from voyager.analyzers.auth import report as auth_report
    from voyager import xlsx
    from voyager.xlsx import write_xlsx
    from voyager.analyzers.incident import network
    from voyager.analyzers.anomalies import rules
    rows = _entity_rows(ed, xlsx)
    write_xlsx(path, [("Findings", an_report.FINDING_COLS, an_report._finding_rows(res["findings"])),
                      ("Events", an_report.EVENT_COLS, an_report._event_rows(res)),
                      ("Anomalous windows", WINDOW_COLS, _window_rows(res, wins)),
                      # every authentication event with its raw text, masked (spec R4)
                      ("Logon events", auth_report.EVENT_COLS + ["raw"],
                       (auth_report.event_row(e) + [mask(rules._text(str(e.get("raw") or "")))]
                        for e in store.events(ed))),
                      # O2: the graph's entity list (header and rows as the graph wrote them) and the network runs
                      ("Entities", next(rows, ENTITY_COLS), rows),
                      ("Network findings", network.FINDING_COLS, network.finding_rows(ed.parent))])


def write_facts(out, res, lg):
    """J2: both analyzers' facts in one incident_facts.json, their evidence the incident workbook."""
    from voyager.analyzers import facts as fx
    from voyager.analyzers.anomalies import report as an_report
    from voyager.analyzers.auth import facts_of
    ents, rels = {}, []
    for es, rs in (an_report._facts(res), facts_of(lg)):
        for e in es:
            ents.setdefault((e["kind"], e["id"]), e)
        rels += [dict(r, evidence="incident_events.xlsx") for r in rs]
    fx.write_facts(out, "incident", sorted(ents.values(), key=lambda e: (e["kind"], e["id"])), rels)


ANALYZER = Incident()
