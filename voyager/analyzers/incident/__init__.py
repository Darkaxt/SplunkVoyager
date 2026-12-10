"""The `incident` analyzer (Stage 11.2, I1-I6): the anomalies of an investigation told as an incident report, from the
forest to the trees.

Layers, top down; each summarises the one beneath: the Situation (one paragraph), the chain of kill-chain phases,
the steps (every detection in time order, with its link to an earlier step) and, under each step, its evidence
(every distinct payload, decoded, and in the HTML its events). Then the indicators, recommended actions, and scope
and limits. Credentials and key material are masked everywhere (I4); nothing is capped (I6).

Links are inferred, and say on what: a shared indicator other than the investigated values ("most likely led to"),
a shared host ("then, on the same host"), or time alone ("followed").
"""
import html
import re
from datetime import datetime, timezone
from pathlib import Path

from voyager.analyzers.base import Analyzer

# (key, label, ATT&CK techniques, recommended action)
PHASES = (
    ("probing", "Probing and reconnaissance", "T1595",
     "Review the probed endpoints and block the probing addresses at the perimeter unless they are expected."),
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
    ("follow", "Spread and follow-on activity", "",
     "Confirm whether the new sources and spikes are expected changes or activity caused by the steps above."),
)
PHASE = {p[0]: p for p in PHASES}
ORDER = {p[0]: i for i, p in enumerate(PHASES)}
RULE_PHASE = {"web.sqli": "access", "web.traversal": "access", "web.xss": "access", "web.injection": "access",
              "web.cmd": "execution", "web.shell": "persistence", "leak.secret": "credentials",
              "leak.key": "credentials", "leak.tool": "exfil", "timeline.volume": "exfil",
              "timeline.new": "follow", "timeline.spike": "follow"}
ENTRY = ("probing", "access", "execution", "persistence")
SEV_ORDER = {"high": 0, "medium": 1, "low": 2}

_KEY = re.compile(r"(-----BEGIN [A-Z ]*PRIVATE KEY-{0,5})(.*?)(-----END [A-Z ]*PRIVATE KEY-----|$)", re.S)
_SECRET = re.compile(r"(?i)(\b(?:[a-z0-9]+_)?(?:password|passwd|pass|pwd|secret|token|api[_-]?key|access[_-]?key"
                     r"|auth[_-]?token|client[_-]?secret|authorization)[\"']?\s*[=:]\s*[\"']?"
                     r"(?:(?:basic|bearer|digest|negotiate|ntlm|token)\s+)?)([^\s\"'&,;]+)")
# an auth scheme and its credential anywhere (field digest, 2026-12-10: "Authorization: Basic <credential>" kept it)
_SCHEME = re.compile(r"(?i)(\b(?:basic|bearer)\s+)([A-Za-z0-9+/._~-]{12,}=*)")
_AKID = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_REQUEST = re.compile(r"\b(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|PROPFIND|CONNECT|TRACE) \S.*? HTTP/\d(?:\.\d)?")


def mask(text):
    """I4: credentials in clear and private key material masked; the key or name and its separator stay."""
    from voyager import pivot_graph
    text = pivot_graph.redact(text)
    text = _KEY.sub(lambda m: f"{m.group(1)} [key material removed] {m.group(3)}".rstrip(), text)
    text = _SECRET.sub(lambda m: m.group(1) + "****", text)
    text = _SCHEME.sub(lambda m: m.group(1) + "****", text)
    return _AKID.sub("AKIA****", text)


def isolate(raw, rule):
    """(payload, where) of an event the rule matched: in a web request, the decoded value of the parameter that
    matched (or the path); elsewhere, what the rule matched with its context (excerpt). Masked."""
    from urllib.parse import unquote_plus

    from voyager.analyzers.anomalies import rules
    r = rules.BY_ID.get(rule)
    hit = (lambda s: r.rx.search(s) is not None) if r is not None and r.rx is not None else (lambda s: True)
    m = _REQUEST.search(raw)
    if m:
        target = m.group(0).split(" ", 1)[1].rsplit(" HTTP/", 1)[0]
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
    # not a request, or the match is outside its request line (a body, another field): what matched
    return excerpt(rules._text(raw), rule), ""


def pattern(payload):
    """A payload with its numbers as N: payloads that differ only by numbers (ids, delays, offsets) share one."""
    return re.sub(r"\d+", "N", payload)


def _natural(s):
    """Sort key reading numbers as numbers: 2 before 10."""
    return [(0, int(x), "") if x.isdigit() else (1, 0, x) for x in re.split(r"(\d+)", s) if x]


def patterns(payloads):
    """{(payload, where): [count, first]} as patterns in time order: [{pattern, where, count, first, items}], items
    being (payload, count, first) in time order. Every payload stays in its pattern."""
    out = {}
    for (p, where), (c, t) in payloads.items():
        g = out.setdefault((pattern(p), where), {"pattern": pattern(p), "where": where, "count": 0, "first": None,
                                                 "items": []})
        g["count"] += c
        g["items"].append((p, c, t))
        if t is not None and (g["first"] is None or t < g["first"]):
            g["first"] = t
    key = (lambda t: (t is None, t or 0))
    for g in out.values():
        g["items"].sort(key=lambda x: (*key(x[2]), _natural(x[0])))
    return sorted(out.values(), key=lambda g: (*key(g["first"]), g["pattern"]))


CONTEXT = 40    # characters kept on each side of what a rule matched, out to the nearest whole word


def excerpt(text, rule):
    """The evidence of an event that is not a web request: what its rule matched, from where the match starts (the
    payload starts there: the command, the key, the header) to CONTEXT characters after it, cut at a whole word,
    masked. The whole event stays in the report's appendix (owner, 2026-12-10: a step showed
    every event in full, not the relevant part)."""
    from voyager.analyzers.anomalies import rules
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
        if re.search(r"exploit|attack|injection|web_server|overflow|rce", text):
            return "access"
        return "network"
    return RULE_PHASE.get(f["rule"], "follow")


def _seed_values(ed):
    from voyager.analyzers.anomalies import detect
    case = detect._case(ed)
    vals = [s.get("value", "") for s in case.get("seeds", [])]
    for g in (case.get("groups") or {}).values():
        vals += list(g.get("values") or [])
    return {v.lower() for v in vals if v}


def build(res, seeds):
    """The report's model: steps (with payloads, indicators, links), phases, entry point and indicators."""
    from voyager import pivot_graph
    from voyager.analyzers.anomalies import rules
    hits = res["hits"]
    steps = []
    for n, f in enumerate(res["findings"], 1):
        payloads, events, ents, hosts = {}, [], {}, set()
        for i in f.get("hits") or []:
            h = hits[i]
            text = mask(rules._text(str(h["raw"] or "")))
            events.append((h["t"], h["host"], text))
            if h["host"]:
                hosts.add(h["host"])
            if f["rule"] == "ids.alert":
                a = rules.ids_alert(h["raw"]) or {}
                p = (f"{a.get('signature') or '(unreadable)'}" + (f" ({a['category']})" if a.get("category") else "")
                     + f": {a.get('src') or '?'} -> {a.get('dst') or '?'}", "")
            else:
                p = isolate(str(h["raw"] or ""), f["rule"])
            slot = payloads.get(p)
            if slot is None:
                payloads[p] = [1, h["t"]]
            else:
                slot[0] += 1
                if h["t"] is not None and (slot[1] is None or h["t"] < slot[1]):
                    slot[1] = h["t"]
            for typ, val in pivot_graph.extract(text, h["host"] or None):
                if val.lower() not in seeds:
                    ents.setdefault((typ, val), []).append(h["t"])
        for a in f.get("addresses") or []:
            if a.lower() not in seeds:
                ents.setdefault(("ip", a), []).append(f["t0"])
        steps.append({"n": n, "f": f, "phase": phase_of(f), "hosts": sorted(hosts), "ents": ents,
                      "payloads": len(payloads), "patterns": patterns(payloads),
                      "events": sorted(events, key=lambda e: (e[0] is None, e[0] or 0)), "link": None,
                      "led": []})

    # I3: each step's link to an earlier one
    for j, s in enumerate(steps):
        t = s["f"]["t0"]
        if t is None:
            continue
        mine = {k for k in s["ents"] if k[0] != "host"}
        myhosts = {k[1] for k in s["ents"] if k[0] == "host"}
        earlier = [e for e in steps[:j] if e["f"]["t0"] is not None and e["f"]["t0"] <= t]
        link = None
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
    entry = next((s for s in timed if s["phase"] in ENTRY and s["led"]), None)
    sign = entry or next((s for s in timed if s["phase"] in ENTRY), None) \
        or next((s for s in timed if s["phase"] != "follow"), None) or (timed[0] if timed else None)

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
    return {"steps": steps, "phases": phases, "entry": entry, "sign": sign, "indicators": indicators}


def _hosts_of(s):
    return ", ".join(s["hosts"]) if s["hosts"] else "no host named"


def situation(res, model):
    steps = model["steps"]
    if not steps:
        p0, p1 = (res.get("period") or [None, None])[:2]
        return (f"No detections were found in the period from {when(p0)} to {when(p1)}: no attack pattern, IDS "
                f"alert, new source or spike met the criteria listed under scope and limits.")
    s = model["entry"] or model["sign"]
    f = s["f"]
    out = [f"On {when(f['t0'])}, {f['title']} was detected in {f['source']} on {_hosts_of(s)} ({f['sev']} severity"
           + (f", events holding the investigated value {f['value']}" if f.get("value") else "") + ")."]
    if model["entry"]:
        reach = reached(s)
        out.append(f"It is the probable entry point, and most likely the root cause of what followed: "
                   f"{len(reach)} later step{'s' if len(reach) != 1 else ''} link back to it by a shared host or "
                   f"indicator: " + "; then ".join(
                       f"step {x['n']} {x['f']['title']} ({_how(x['link'])})" for x in reach) + ".")
    else:
        out.append("It is the earliest sign of attack; no link by a shared host or indicator was found from it to "
                   "a later step, so the order below rests on time alone.")
    ts = [x["f"]["t0"] for x in steps if x["f"]["t0"] is not None] + \
         [x["f"]["t1"] for x in steps if x["f"]["t1"] is not None]
    srcs = sorted({x["f"]["source"] for x in steps})
    hosts = sorted({h for x in steps for h in x["hosts"]})
    worst = min((x["f"]["sev"] for x in steps), key=lambda v: SEV_ORDER.get(v, 2))
    labels = [p["label"].lower() for p in model["phases"]]
    out.append(f"In all, {len(steps)} detection{'s' if len(steps) != 1 else ''} in {len(labels)} "
               f"phase{'s' if len(labels) != 1 else ''} ({', '.join(labels)}) were found between "
               f"{when(min(ts) if ts else None)} and {when(max(ts) if ts else None)}, in {len(srcs)} "
               f"source{'s' if len(srcs) != 1 else ''} and on {len(hosts)} host{'s' if len(hosts) != 1 else ''}"
               + (f" ({', '.join(hosts)})" if hosts else "") + f"; the highest severity is {worst}.")
    return " ".join(out)


def reached(entry):
    """The steps that link back to entry, directly or through each other, in time order."""
    seen, todo = {}, list(entry["led"])
    while todo:
        x = todo.pop()
        if x["n"] not in seen:
            seen[x["n"]] = x
            todo += x["led"]
    return sorted(seen.values(), key=lambda x: (x["f"]["t0"], x["n"]))


def _how(link):
    if link["kind"] == "indicator":
        return f"via {', '.join(link['shared'])}, after step {link['step']['n']}"
    return f"on the same host {', '.join(link['shared'])}, after step {link['step']['n']}"


def _amount(f):
    if f["rule"] == "timeline.volume":
        return f"{f['count'] / 1e6:,.1f} MB"
    return f"{f['count']:,} event{'s' if f['count'] != 1 else ''}"


def phase_sentence(p):
    titles = ", ".join(f"{s['n']} {s['f']['title']}" for s in p["steps"])
    text = (f"{p['label']}" + (f" ({p['tech']})" if p["tech"] else "") + f": {when(p['t0'])} to {when(p['t1'])}; "
            f"step{'s' if len(p['steps']) != 1 else ''} {titles}.")
    if p["back"]:
        b = p["back"][0]
        how = "the shared " + ("indicator" if b["kind"] == "indicator" else "host") + " " + ", ".join(b["shared"])
        text += f" Linked to {PHASE[b['step']['phase']][1].lower()} (step {b['step']['n']}) by {how}."
    else:
        text += " Placed by time; no shared host or indicator links it to an earlier phase."
    return text


def link_sentence(s):
    lk = s["link"]
    if lk is None:
        return "The first step found in the period."
    e = lk["step"]
    ref = f"step {e['n']} ({e['f']['title']}, {e['f']['source']})"
    if lk["kind"] == "indicator":
        return (f"{ref[0].upper()}{ref[1:]} most likely led to this step, {gap(lk['gap'])} later: both hold "
                f"{', '.join(lk['shared'])}.")
    if lk["kind"] == "host":
        return f"Then, on the same host {', '.join(lk['shared'])}, {gap(lk['gap'])} after {ref}."
    return f"This followed {ref} by {gap(lk['gap'])}; no shared host or indicator was found."


def _ind_text(s):
    items = sorted(f"{typ} {v}" for typ, v in s["ents"])
    return ", ".join(items) if items else "none beyond the investigated values"


def scope(res, model):
    out = []
    p0, p1 = (res.get("period") or [None, None])[:2]
    out.append(("Period", f"{when(p0)} to {when(p1)}."))
    out.append(("Sources read", ", ".join(sorted(res.get("series") or {})) or "none"))
    crit = {}
    for s in model["steps"]:
        crit.setdefault(s["f"]["title"], s["f"]["criterion"])
    for t, c in sorted(crit.items()):
        out.append((f"Criterion: {t}", c))
    for n in res.get("notes") or []:
        out.append(("Note", n))
    out.append(("Confidence", "Links between steps are inferred from time order and shared indicators or hosts; "
                              "they are not proven. A matched pattern shows an attempt, not its success."))
    return out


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


def _pattern_line(g, code, esc=str):
    """One pattern: its events, the pattern (or the payload, when it is the only one), where it sat, first time."""
    one = len(g["items"]) == 1
    text = g["items"][0][0] if one else g["pattern"]
    return (f"{g['count']:,}x {code(text)}" + esc((f" {g['where']}" if g["where"] else "")
            + ("" if one else f", {len(g['items']):,} distinct payloads") + f", first {when(g['first'])}"))


def markdown(title, res, model):
    L = [f"# {title}", "", "## Situation", "", situation(res, model), ""]
    L += ["## Chain of phases", ""]
    L += [f"{i}. {phase_sentence(p)}" for i, p in enumerate(model["phases"], 1)] or ["No phases."]
    L += ["", "## Steps", ""]
    for s in model["steps"]:
        f = s["f"]
        L += [f"### Step {s['n']}: {f['title']} ({PHASE[s['phase']][1]})", "",
              f"- when: {when(f['t0'])} to {when(f['t1'])}; {_amount(f)}",
              f"- where: {f['source']}, {_hosts_of(s)}; {f['sev']} severity",
              f"- link: {link_sentence(s)}",
              f"- indicators: {_ind_text(s)}",
              f"- detail: {mask(f.get('detail') or '')}", ""]
        if s["patterns"]:
            L += [f"Evidence: {_evidence_count(s)}", ""]
            for g in s["patterns"]:
                L.append(f"- {_pattern_line(g, _code)}")
                if len(g["items"]) > 1:
                    L += [f"  - {c:,}x, first {when(t)}: {_code(p)}" for p, c, t in g["items"]]
            L.append("")
    L += ["## Indicators", ""]
    if model["indicators"]:
        L += ["| Type | Value | First | Last | Steps |", "| --- | --- | --- | --- | --- |"]
        for (typ, v), d in sorted(model["indicators"].items(), key=lambda kv: (min(kv[1]["ts"], default=0), kv[0])):
            L.append(f"| {typ} | {_cell(v)} | {when(min(d['ts'], default=None))} | "
                     f"{when(max(d['ts'], default=None))} | {', '.join(map(str, d['steps']))} |")
    else:
        L.append("None beyond the investigated values.")
    L += ["", "## Recommended actions", ""]
    L += [f"- {p['label']}: {p['action']}" for p in model["phases"]] or ["- None: nothing was detected."]
    L += ["", "## Scope and limits", ""]
    L += [f"- {k}: {v}" for k, v in scope(res, model)]
    return "\n".join(L) + "\n"


# ---------------------------------------------------------------- html
CSS = """body{font:14px/1.5 system-ui,Segoe UI,Arial,sans-serif;color:#1d2430;max-width:1100px;margin:24px auto;padding:0 16px}
h1{font-size:22px}h2{font-size:18px;border-bottom:2px solid #d6dbe3;padding-bottom:4px;margin-top:28px}
h3{font-size:15px;margin:18px 0 4px}.sit{font-size:15px;background:#f3f5f8;border-left:4px solid #b4232a;padding:10px 14px}
.sev-high{color:#b4232a;font-weight:600}.sev-medium{color:#a35c00;font-weight:600}.sev-low{color:#4a5568}
.step{border:1px solid #d6dbe3;border-radius:6px;padding:4px 14px 10px;margin:10px 0}.link{font-style:italic}
code,pre{font:12px/1.4 Consolas,monospace;white-space:pre-wrap;word-break:break-all}
pre{background:#f6f7f9;padding:6px;margin:4px 0}table{border-collapse:collapse;width:100%}
td,th{border:1px solid #d6dbe3;padding:3px 6px;text-align:left;vertical-align:top;font-size:13px}
summary{cursor:pointer}@media print{details{display:block}details>*{display:block}body{margin:0}.events{display:none}}"""


def _e(s):
    return html.escape(str(s), quote=True)


def render_html(title, res, model):
    H = ["<!DOCTYPE html>", '<html lang="en"><head><meta charset="utf-8">', f"<title>{_e(title)}</title>",
         f"<style>{CSS}</style></head><body>", f"<h1>{_e(title)}</h1>",
         "<h2>Situation</h2>", f'<p class="sit">{_e(situation(res, model))}</p>', "<h2>Chain of phases</h2>"]
    if model["phases"]:
        H.append("<ol>")
        H += [f"<li>{_e(phase_sentence(p))}</li>" for p in model["phases"]]
        H.append("</ol>")
    else:
        H.append("<p>No phases.</p>")
    H.append("<h2>Steps</h2>")
    for s in model["steps"]:
        f = s["f"]
        H += [f'<div class="step" id="step-{s["n"]}">',
              f"<h3>Step {s['n']}: {_e(f['title'])} ({_e(PHASE[s['phase']][1])})</h3>",
              f"<p>when: {_e(when(f['t0']))} to {_e(when(f['t1']))}; {_e(_amount(f))}<br>where: {_e(f['source'])}, {_e(_hosts_of(s))}; "
              f'<span class="sev-{_e(f["sev"])}">{_e(f["sev"])} severity</span></p>',
              f'<p class="link">{_e(link_sentence(s))}</p>',
              f"<p>indicators: {_e(_ind_text(s))}<br>detail: {_e(mask(f.get('detail') or ''))}</p>"]
        if s["patterns"]:
            H.append(f"<details open><summary>Evidence: {_e(_evidence_count(s))}</summary><ul>")
            for g in s["patterns"]:
                H.append(f"<li>{_pattern_line(g, lambda x: f'<code>{_e(x)}</code>', _e)}")
                if len(g["items"]) > 1:
                    H.append(f"<details><summary>The {len(g['items']):,} payloads</summary><ul>")
                    H += [f"<li>{c:,}x, first {_e(when(t))}: <code>{_e(p)}</code></li>" for p, c, t in g["items"]]
                    H.append("</ul></details>")
                H.append("</li>")
            H.append(f'</ul><p><a href="#events-{s["n"]}">The {len(s["events"]):,} whole event'
                     f'{"s" if len(s["events"]) != 1 else ""}</a></p></details>')
        H.append("</div>")
    H.append("<h2>Indicators</h2>")
    if model["indicators"]:
        H.append("<table><tr><th>Type</th><th>Value</th><th>First</th><th>Last</th><th>Steps</th></tr>")
        for (typ, v), d in sorted(model["indicators"].items(), key=lambda kv: (min(kv[1]["ts"], default=0), kv[0])):
            stp = ", ".join(f'<a href="#step-{n}">{n}</a>' for n in d["steps"])
            H.append(f"<tr><td>{_e(typ)}</td><td><code>{_e(v)}</code></td><td>{_e(when(min(d['ts'], default=None)))}"
                     f"</td><td>{_e(when(max(d['ts'], default=None)))}</td><td>{stp}</td></tr>")
        H.append("</table>")
    else:
        H.append("<p>None beyond the investigated values.</p>")
    H.append("<h2>Recommended actions</h2><ul>")
    H += [f"<li><b>{_e(p['label'])}</b>: {_e(p['action'])}</li>" for p in model["phases"]] or \
        ["<li>None: nothing was detected.</li>"]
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
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8", newline="\n")
    tmp.replace(path)


class Incident(Analyzer):
    name = "incident"
    title = "Incident report"
    outputs = ("incident_report.html", "incident_report.md")
    labels = {"incident_report.html": "Open incident report", "incident_report.md": "Incident report (Markdown)"}
    description = ("The anomalies told as an incident: situation, chain of phases, linked steps and their "
                   "evidence, indicators and actions")

    def open(self, con):
        """Keeps nothing at pull time: it reads the anomalies analyzer's tables."""

    def ingest(self, con, run, event):
        return False

    def events(self, entities_dir):
        return iter(())

    def analyze(self, events, out_dir, options):
        from voyager.analyzers.anomalies import detect
        ed = Path(options["entities_dir"])
        res = detect.analyse(ed)
        model = build(res, _seed_values(ed))
        title = options.get("title") or self.title
        out = Path(out_dir)
        _write(out / "incident_report.md", markdown(title, res, model))
        _write(out / "incident_report.html", render_html(title, res, model))
        e = model["entry"] or model["sign"]
        return {"steps": len(model["steps"]), "phases": len(model["phases"]),
                "entry": e["f"]["id"] if e else None, "indicators": len(model["indicators"])}


ANALYZER = Incident()
