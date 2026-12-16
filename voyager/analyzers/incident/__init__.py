"""The `incident` analyzer: the anomalies of an investigation told as one incident report, from the forest to the
trees (spec R7: four levels, one renderer).

Every change of the key entities' behaviour and every detection is an episode (episodes.py, E1..En); credentials are
K1..Kn. Levels, top down, each summarising the one beneath: What happened (key figures, the most likely scenario,
the answers, what is not linked to it, the baseline folded), the timeline drawn with its episode table and filters,
one card per episode (why it stood out, its link, its entities and their role, the kinds of its events, the
detections in it and their evidence) and, in the HTML, every event behind them. Then the credentials found, the
logons, indicators, recommended actions, and scope and limits. The report is built once as blocks (doc.py) and
written as Markdown and HTML from them. Credentials and key material are masked everywhere but in their table (I4);
nothing is capped (I6). Links are inferred from shared entities and say on which.
"""
import bisect
import json
import html
import os
import re
import time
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
              "leak.key": "credentials", "leak.kerb_hash": "credentials", "leak.tool": "exfil", "timeline.volume": "follow",    # a byte spike is not data taken out
              "timeline.new": "follow", "timeline.spike": "follow", "timeline.back": "follow", "timeline.busy": "follow",
              "timeline.offhours": "follow", "timeline.http": "follow", "timeline.secret": "follow",
              "timeline.size": "follow",
              # spec R3: detections read through the families
              "win.explicit": "valid", "win.privileges": "valid", "win.account": "persistence",
              "win.group": "persistence", "win.rc4": "credentials", "win.kerb.asrep": "credentials",
              "win.kerb.delegation": "access", "win.kerb.ntlmv1": "credentials",
              "win.task": "persistence",
              "win.service": "persistence", "win.webshell": "execution", "unix.sudo": "execution",
              "unix.revshell": "execution", "unix.tmpexec": "execution", "leak.token": "credentials",
              "ps.encoded": "execution", "ps.cradle": "execution", "ps.evasion": "execution",
              "ps.creds": "credentials", "ps.lateral": "execution", "ps.persistence": "persistence",
              "ps.discovery": "follow",
              "ocsf.finding": "access",
              "auth.guessing": "guessing", "auth.valid": "valid", "auth.external_ip": "access",
              "kerb.kerberoast": "credentials", "kerb.asrep_roast": "credentials", "kerb.delegation": "access",
              "kerb.ntlmv1_downgrade": "credentials", "kerb.preauth_burst": "guessing", "kerb.privileged_sid": "valid",
              "kerb.hash_dump": "credentials", "kerb.rc4_downgrade": "credentials", "kerb.ticketless": "credentials",
              "kerb.explicit_remote": "valid",
              # K3: a network analysis run's payloads by category and stage, and its credentials in URLs
              "net.probing": "probing", "net.access": "access", "net.execution": "execution",
              "net.creds": "credentials"}
ENTRY = ("valid", "access", "execution")
_UNVERIFIED_BURST_RULES = frozenset({
    "kerb.kerberoast", "kerb.asrep_roast", "kerb.preauth_burst",
    "kerb.rc4_downgrade", "kerb.ntlmv1_downgrade", "kerb.ticketless",
    "kerb.privileged_sid", "kerb.hash_dump", "kerb.explicit_remote",
    "auth.guessing",
})
# the report's format: raised when a release changes what the report says, so opening an investigation writes its
# report again once (L6); not the app version, so an unrelated update rewrites nothing
REPORT_VERSION = 80                       # scope scenario references, coverage and credentials
SEV_ORDER = {"high": 0, "medium": 1, "low": 2}

_KEY = re.compile(r"(-----BEGIN [A-Z ]*PRIVATE KEY-{0,5})(.*?)(-----END [A-Z ]*PRIVATE KEY-----|$)", re.S)
_KRB5_HASH = re.compile(r"(\$krb5(?:tgs|asrep)\$\d+\$)([^\s\"'<>|;]{16,})", re.I)
_SECRET = re.compile(r"(?i)((?:\b|(?<=\\[rnt]))(?:[a-z0-9]+[_-]){0,3}(?:password|passwd|pass|pwd|secret|token|api[_-]?key|access[_-]?key"
                     r"|auth[_-]?token|client[_-]?secret|authorization)[\"']?\s*[=:]\s*[\"']?"
                     r"(?:(?:basic|bearer|digest|negotiate|ntlm|token|apikey|api[_-]?key|oauth|hawk|kerberos|wsse|[a-z]{2,6}4-[a-z0-9-]+|hmac-?sha-?\d+|scram-?sha-?\d+(?:-plus)?|dpop|vapid|hoba|mutual)\s+)?)((?:(?!\\+(?:[rnt]|[\"']|u00(?:26|22|27|20|3[ce]|0[ad]|09)))[^\s\"'&,;|])+)")
# an auth scheme and its credential anywhere (field digest, 2026-12-10: "Authorization: Basic <credential>" kept it)
_SCHEME = re.compile(r"(?i)(\b(?:basic|bearer)\s+)([A-Za-z0-9+/._~-]{12,}=*)")
_AKID = re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b")
# an Authorization header with any scheme word (field digest v6: "Authorization: ApiKey <credential>" kept it), and
# a long token right after a mask, whatever masked the word before it
_AUTHZ = re.compile(r"(?i)(\bauthorization[\"']?\s*[=:]\s*[\"']?[A-Za-z][\w-]*\s+)([A-Za-z0-9+/._~-]{12,}=*)")
_AFTER_MASK = re.compile(r"(\*{4}\s+)(?![A-Za-z0-9_.-]+[=:])([A-Za-z0-9+/._~-]{16,}=*)")
# a secret joined to the account in a user field, "username":"<account>:<secret>" (field digest 23 kept it)
# stops at escaped line breaks (\r, \n, \t), escaped quotes (\"), JSON \u00xx delimiters, backticks, and JSON/code brackets
_USER_SECRET = re.compile(r"(?i)(\b(?:user(?:_?name)?|login|account)[\"']?\s*[=:]\s*[\"']?"
                          r"(?:(?!\\+(?:[rnt]|[\"']|u00(?:26|22|27|20|3[ce]|0[ad]|09)))[^\s\"'`&,;|:{}\[\]()<>])+?:)"
                          r"(?!\*{4})((?:(?!\\+(?:[rnt]|[\"']|u00(?:26|22|27|20|3[ce]|0[ad]|09)))[^\s\"'&,;|])+)")
_REQUEST = re.compile(r"\b(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|PROPFIND|CONNECT|TRACE) \S.*? HTTP/\d(?:\.\d)?")


def mask(text):
    """I4: credentials in clear and private key material masked; the key or name and its separator stay."""
    from voyager import pivot_graph
    from voyager.analyzers.incident import fields

    text = fields.protect(text, _SECRET)
    text = pivot_graph.RE_USEROPT.sub(lambda m: m.group(1) + "****", text)
    text = pivot_graph.redact(text)
    text = _KEY.sub(lambda m: f"{m.group(1)} [key material removed] {m.group(3)}".rstrip(), text)
    text = _KRB5_HASH.sub(lambda m: f"{m.group(1)}[ticket hash removed]", text)
    text = _AUTHZ.sub(lambda m: m.group(1) + "****", text)
    text = _SECRET.sub(lambda m: m.group(1) + "****", text)
    text = _SCHEME.sub(lambda m: m.group(1) + "****", text)
    text = _AFTER_MASK.sub(lambda m: m.group(1) + "****", text)
    text = _USER_SECRET.sub(lambda m: m.group(1) + "****", text)
    return _AKID.sub(lambda m: m.group(1)[:4] + "****", text)


def _event_text(raw):
    from voyager.analyzers.anomalies import rules
    from voyager.analyzers.incident import fields

    return mask(rules.display_text(fields.protect(str(raw or ""), _SECRET)))


def isolate(raw, rule):
    """(payload, where) of an event the rule matched: in a web request, the decoded value of the parameter that
    matched (or the path); elsewhere, what the rule matched with its context (excerpt). Masked."""
    from voyager import families
    from voyager.analyzers.anomalies import encoded, rules
    from voyager.analyzers.incident import fields
    r = rules.BY_ID.get(rule)

    def matched(s):
        normal = encoded.url_text(s)
        if r is None or r.rx is None or r.rx.search(normal):
            return rules.display_text(s)
        return next((encoded.redact_blobs(text) for text in encoded.views(s) if r.rx.search(text)), None)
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
        dpath = rules.display_text(path)
        for part in encoded.query_parts(query):
            field = next(fields.sensitive_fields(part, _SECRET, query=True), None)
            if field and field.start == 0 and matched(part) is not None:
                return "****", f"in parameter {field.key} of {mask(dpath)}"
            k, eq, v = part.partition("=")
            key = encoded.query_key(k)
            value = v if eq else k
            hit = matched(value)
            if hit is None and (not eq or (matched(key + eq + v) is None and matched(part) is None)):
                continue
            payload = hit if hit is not None else rules.display_text(value)
            if eq:
                # Credential masks need the field name. Strip it only after masking the pair.
                return mask(key + eq + payload).partition(eq)[2], f"in parameter {mask(key)} of {mask(dpath)}"
            return mask(payload), f"in the query of {mask(dpath)}"
        hit = matched(path)
        if hit is not None:
            return mask(hit), "in the path"
        hit = matched(target)
        if hit is not None:
            return mask(hit), "in the request"
    if not target:
        # a process record (an audit EXECVE, a process creation event): the command line it ran, as its family
        # parser reads it, is the payload, not the shell path the rule matched (field digest v6)
        cmd = (got or {}).get("command") or (got or {}).get("command_line")
        if cmd:
            return mask(_ESCAPED_BREAK.sub(" ", rules.matching_text(str(cmd), rule)).strip()), "run as a process"
    # not a request, or the match is outside its URL (a body, another field): what matched, and the request that
    # carried it (a command carried by a request is not one that ran)
    return excerpt(rules.matching_text(fields.protect(raw, _SECRET), rule), rule), (
        f"outside the URL of {method} {mask(dpath)}" if target else "")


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
    """The report's model: the detections ("steps", with payloads, entities, credentials), the changes of the key
    entities' behaviour ("context"), phases, indicators and credentials. episodes.build turns them into the one
    episode model (spec R5): its numbers, links and scenario."""
    from voyager import pivot_graph
    from voyager.analyzers.anomalies import rules
    from voyager.analyzers.incident import creds as cr, episodes
    hits = res["hits"]
    steps, context = [], []
    found = {}                                   # (value, account) -> its row in "Credentials found" (L2)

    def register(c, f, channel, host, t, hit=None, run=None, events=1):
        if cr.is_noise_placeholder(c["value"]):
            return None
        k = (c["value"], (c.get("account") or "").lower())
        r = found.get(k)
        if r is None:
            v, why = cr.verdict(c["value"], fields=(c["field"],))
            found[k] = r = {"value": c["value"], "account": c.get("account") or "", "verdict": v, "why": why,
                            "shape": cr.shape(c["value"]), "fields": {}, "channels": {}, "sources": {}, "hosts": set(),
                            "t0": None, "t1": None, "events": 0, "steps": [], "hits": set(), "runs": {}}
        r["fields"][c["field"]] = None
        if r["verdict"] == cr.CLEAR:
            v2, why2 = cr.verdict(c["value"], fields=tuple(r["fields"]))
            if v2 != r["verdict"]:
                r["verdict"], r["why"] = v2, why2
        r["channels"][channel] = None
        r["sources"][f["source"]] = None
        for x in ([host] if isinstance(host, str) else host or []):
            if x:
                r["hosts"].add(x)
        for x in (t if isinstance(t, (list, tuple)) else (t, t)):
            if x is not None:
                r["t0"] = x if r["t0"] is None or x < r["t0"] else r["t0"]
                r["t1"] = x if r["t1"] is None or x > r["t1"] else r["t1"]
        if hit is None or hit not in r["hits"]:
            r["events"] += events
        if hit is not None:
            r["hits"].add(hit)
        if run:
            r["runs"][run] = None
        return r

    for f in res["findings"]:
        payloads, events, ents, hosts, sigs = {}, [], {}, set(), {}
        mine, mine_ids, saw_cred = [], set(), False  # a set beside the list: thousands of values in one step (review)
        for c in f.get("creds") or []:           # a network run's credentials, with their values (L4)
            saw_cred = True
            r = register(c, f, "url", c.get("hosts"), (c.get("t0"), c.get("t1")), run=f.get("map"),
                         events=int(c.get("events") or 0))
            if r is not None and id(r) not in mine_ids:
                mine_ids.add(id(r))
                mine.append(r)
        for i in f.get("hits") or []:
            h = hits[i]
            raw = str(h["raw"] or "")
            text = _event_text(raw)
            events.append((h["t"], h["host"], text))
            if h["host"]:
                hosts.add(h["host"])
            if f["rule"] == "ids.alert":
                a = rules.ids_alert(h["raw"]) or {}
                sig = a.get("signature") or f.get("signature") or "(unreadable)"
                sigs[sig] = sigs.get(sig, 0) + 1
                http_ctx = ""
                if a.get("http_host") or a.get("http_url"):
                    m_s = f"{a['http_method']} " if a.get("http_method") else ""
                    http_ctx = f" [{m_s}{a.get('http_host') or ''}{a.get('http_url') or ''}]"
                p = (sig + (f" ({a['category']})" if a.get("category") else "")
                     + f": {a.get('src') or '?'} -> {a.get('dst') or '?'}{http_ctx}", "")
                if a.get("http_host"):
                    ents.setdefault(("domain" if "." in a["http_host"] else "host", a["http_host"]), []).append(h["t"])
                if a.get("http_url") and a.get("http_host"):
                    ents.setdefault(("url", f"{a['http_host']}{a['http_url']}"), []).append(h["t"])
            else:
                p = isolate(raw, f["rule"])
            decoded = f["rule"] in ("leak.secret", "leak.token", "leak.key", "leak.kerb_hash")
            known = set()
            for c in cr.collect_event(raw, decoded=decoded):
                key = c["value"], (c.get("account") or "").lower(), c["field"]
                if key in known:
                    continue
                known.add(key)
                saw_cred = True
                r = register(c, f, _channel(p[1]) if f["rule"] != "ids.alert" else "log", h["host"], h["t"], hit=i)
                if r is not None and id(r) not in mine_ids:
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
            events.append((t, h, _event_text(raw)))
            if h:
                hosts.add(h)
        for a in f.get("addresses") or []:
            if a.lower() not in seeds:
                ents.setdefault(("ip", a), []).append(f["t0"])
        for a in f.get("accounts") or []:              # a logon step's accounts
            if a.lower() not in seeds and pivot_graph.valid_entity("account", a):
                ents.setdefault(("account", a), []).append(f["t0"])
        hosts.update(f.get("hosts") or [])
        if f["rule"].startswith("net."):             # a network step's sites: the host its link can share (K3)
            for h in f.get("hosts") or []:
                ents.setdefault(("host", h), []).append(f["t0"])
        if f.get("cat") == "kerberos":               # DC/target FQDNs can link to change-window domain drivers
            for h in f.get("hosts") or []:
                if "." in h and h.lower() not in seeds:
                    ents.setdefault(("domain", h), []).append(f["t0"])
        if f["rule"] == "web.cmd" and payloads and all(w == "run as a process" for _, w in payloads):
            # process records show a command that ran, not one injected through a request (field digest v13)
            f = dict(f, title="Shell command")
        pats = f.get("patterns")                   # a network step's patterns, read from its attack store (K3)
        s = {"f": f, "phase": phase_of(f), "hits": set(f.get("hits") or []), "hosts": sorted(hosts), "ents": ents, "sigs": sigs,
             "payloads": f.get("payloads", 0) if pats is not None else len(payloads),
             "patterns": pats if pats is not None else patterns(payloads),
             "events": sorted(events, key=lambda e: (e[0] is None, e[0] or 0)), "creds": mine}
        # L3: a credential step whose values are none in clear (a hash, a mask, a reference, a key ID, or dropped noise)
        # is not an attack step; verifiable non-clear values stay in "Credentials found" with their verdicts
        if f["rule"] in ("leak.secret", "leak.token", "net.creds") and (
                (saw_cred and not mine) or (mine and all(r["verdict"] not in (cr.CLEAR, cr.TOKEN) for r in mine))):
            continue
        for r in mine:
            r["steps"].append(s)
        # a change of the key entities' behaviour (a new source, a return, a busy window, a spike) or a detection:
        # both become episodes (spec R5); episodes.build numbers them
        (context if episodes.is_change(s) else steps).append(s)
    # Deduplicate unnamed row (val, "") into its named row (val, acct) when only one account is associated with val
    by_val = {}
    for (v, acct), r in list(found.items()):
        by_val.setdefault(v, []).append((acct, r))
    for v, pairs in by_val.items():
        named = [(a, r) for a, r in pairs if a]
        unnamed = [r for a, r in pairs if not a]
        if len(named) == 1 and unnamed:
            tgt = named[0][1]
            for u in unnamed:
                tgt["fields"].update(u["fields"])
                tgt["channels"].update(u["channels"])
                if tgt["verdict"] == cr.CLEAR:
                    v2, why2 = cr.verdict(tgt["value"], fields=tuple(tgt["fields"]))
                    if v2 != tgt["verdict"]:
                        tgt["verdict"], tgt["why"] = v2, why2
                tgt["sources"].update(u["sources"])
                tgt["hosts"].update(u["hosts"])
                tgt["events"] += u["events"] - len(tgt["hits"] & u["hits"])
                tgt["hits"].update(u["hits"])
                tgt["runs"].update(u["runs"])
                if u["t0"] is not None and (tgt["t0"] is None or u["t0"] < tgt["t0"]):
                    tgt["t0"] = u["t0"]
                if u["t1"] is not None and (tgt["t1"] is None or u["t1"] > tgt["t1"]):
                    tgt["t1"] = u["t1"]
                for st in u["steps"]:
                    if all(x is not st for x in tgt["steps"]):
                        tgt["steps"].append(st)
                    new_creds, seen_ids = [], set()
                    for x in st["creds"]:
                        item = tgt if x is u else x
                        if id(item) not in seen_ids:
                            seen_ids.add(id(item))
                            new_creds.append(item)
                    st["creds"] = new_creds
                found.pop((v, ""), None)
    creds = sorted(found.values(), key=lambda r: (r["t0"] is None, r["t0"] or 0, r["verdict"] != cr.CLEAR,
                                                  r["value"], r["account"]))
    for n, r in enumerate(creds, 1):
        r["n"] = f"K{n}"

    timed = sorted((s for s in steps if s["f"]["t0"] is not None), key=lambda s: s["f"]["t0"])
    # a step seen over at least half the period is background (scanning, a noisy rule): it comes before and after
    # everything else, so it cannot be shown to have started anything (owner, shapes #1: "the initial entry makes no
    # sense" for Path traversal seen over weeks). It stays a step; it is only not taken as how it started.
    p0, p1 = (res.get("period") or [None, None])[:2]
    def _span(f):                                  # a rule's episodes are judged by the rule's whole span
        a, b = f.get("span") or [f["t0"], f["t1"]]
        return (b - a) if a is not None and b is not None else 0
    wide = [s for s in timed if p0 is not None and p1 is not None and p1 > p0 and 2 * _span(s["f"]) >= p1 - p0]

    phases = []
    for key, label, tech, action in PHASES:
        mine = [s for s in steps if s["phase"] == key]
        if not mine:
            continue
        ts = [s["f"]["t0"] for s in mine if s["f"]["t0"] is not None] + \
             [s["f"]["t1"] for s in mine if s["f"]["t1"] is not None]
        phases.append({"key": key, "label": label, "tech": tech, "action": action, "steps": mine,
                       "t0": min(ts) if ts else None, "t1": max(ts) if ts else None})

    indicators = {}
    for s in steps:
        for k, ts in s["ents"].items():
            d = indicators.setdefault(k, {"ts": [], "steps": []})
            d["ts"] += [t for t in ts if t is not None]
            if all(x is not s for x in d["steps"]):
                d["steps"].append(s)                     # its episode is named when the report is written
    return {"steps": steps, "context": context, "phases": phases, "indicators": indicators, "wide": wide,
            "creds": creds, "keys": sorted(seeds), "episodes": None}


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


# how a command was seen, from where its evidence sat: (key, verb for many events, verb for one)
_SEEN = (("ran", "ran as processes", "ran as a process"),
         ("sent", "were sent in requests, not shown to have run", "was sent in a request, not shown to have run"),
         ("log", "were seen in logs", "was seen in a log"))


def _seen(where):
    if where == "run as a process":
        return "ran"
    return "sent" if where.startswith(("in ", "outside the URL")) else "log"


_NON_COMMAND_RULES = frozenset({"win.group", "win.account", "win.service", "win.task"})
_RAW_EVENT_HDR_RE = re.compile(r"\bEventID\s*=\s*.*\b(?:Channel|SystemTime|EventRecordID)\s*=", re.I)


def is_command_step(step):
    """True only for actual command-line, shell, script, or process execution steps — never Windows
    Security / directory audit events (group add, account change, service install, task create)."""
    if step.get("phase") not in ("execution", "persistence"):
        return False
    rule = (step.get("f") or {}).get("rule") or ""
    if rule in _NON_COMMAND_RULES:
        return any(g.get("where") == "run as a process" for g in (step.get("patterns") or ()))
    return True


def _is_raw_event_template(text):
    return bool(_RAW_EVENT_HDR_RE.search(str(text or "")))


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
        raw_pat = g["items"][0][0] if len(g["items"]) == 1 else g["pattern"]
        if _is_raw_event_template(raw_pat):
            parts.append(f"{_plural(n, 'event')} {one if n == 1 else many}")
            continue
        text = f"\"{raw_pat}\"" + \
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
_PAIR_ACCT = r"""["']?(?:user(?:_?name)?|login|account)["']?\s*[=:]\s*["']?([A-Za-z0-9](?:(?!\\+[rnt"'])[^\s"'`&,;:{}\[\]()<>])*)"""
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


def episodes_of(res, model):
    """The model's episodes (spec R5, R6), built once (prepare builds them; a caller of build alone gets them here)."""
    if model.get("episodes") is None:
        from voyager.analyzers.incident import episodes
        model["episodes"] = episodes.build(res, model)
    return model["episodes"]


def _linking_ents(e):
    """The entities that actually link episode e to other episodes (link, also, led, corr)."""
    out = set()
    for lk in ([e["link"]] if e.get("link") else []) + list(e.get("also") or ()):
        if lk and lk.get("via"):
            out.add(lk["via"][0])
    for o in (e.get("led") or ()):
        for lk in ([o["link"]] if o.get("link") else []) + list(o.get("also") or ()):
            if lk and lk.get("to") is e and lk.get("via"):
                out.add(lk["via"][0])
    for _, k in (e.get("corr") or ()):
        out.add(k)
    return out


_KIND_PLURAL = {"ip": "IPs", "url": "URLs", "domain": "domains", "host": "hosts",
                "account": "accounts", "email": "emails", "file": "files"}


def _kind_counts_text(keys):
    """Summarise a collection of (typ, low) entity keys by kind with counts (no numeric top-N caps)."""
    by = {}
    for typ, _ in keys:
        by[typ] = by.get(typ, 0) + 1
    parts = []
    for typ, n in sorted(by.items(), key=lambda kv: (-kv[1], kv[0])):
        lbl = _KIND_PLURAL.get(typ, f"{typ}s") if n != 1 else (typ.upper() if typ in ("ip", "url") else typ)
        parts.append(f"{n:,} {lbl}")
    return ", ".join(parts)


def _ent_text(e, keys):
    """Render episode entities inline: when an episode has many driver entities (>5), name only the shared/linking
    entities and summarise the remaining non-linking drivers by kind with counts."""
    keys = [k for k in sorted(keys) if k in e["ents"]]
    if not keys:
        return ""
    drivers = e.get("drivers") or set()
    if len(drivers) > 5:
        linking = _linking_ents(e)
        named_keys = [k for k in keys if k in linking]
        rest_drivers = [k for k in keys if k not in linking]
        parts = [f"{mask(e['ents'][k])} ({k[0]}" + (f", {e['notes'][k]}" if e["notes"].get(k) else "") + ")"
                 for k in named_keys]
        if rest_drivers:
            summary_s = f"{_kind_counts_text(rest_drivers)} as window drivers"
            parts.append(f"plus {summary_s}" if parts else summary_s)
        return ", ".join(parts)
    return ", ".join(f"{mask(e['ents'][k])} ({k[0]}" + (f", {e['notes'][k]}" if e["notes"].get(k) else "") + ")"
                     for k in keys)


def _cred_refs_inline(cred_list):
    """Render credential references for an episode line/card: list up to 3 directly, otherwise summarise as a
    range/count pointing to the Credentials found table (never dump hundreds of K-tags inline)."""
    ordered = sorted(cred_list, key=lambda r: _natural(r.get("n") or ""))
    if not ordered:
        return []
    clear_c = [r for r in ordered if r.get("verdict") == "in clear"]
    non_clear = [r for r in ordered if r.get("verdict") != "in clear"]
    if len(ordered) <= 3:
        return _id_links([(r["n"], "") for r in ordered], cred=True)
    first_n, last_n = ordered[0]["n"], ordered[-1]["n"]
    bits = []
    if clear_c:
        bits.append(f"{len(clear_c):,} in clear")
    if non_clear:
        by_v = {}
        for r in non_clear:
            v = str(r.get("verdict") or "other")
            by_v[v] = by_v.get(v, 0) + 1
        bits.append(", ".join(f"{n:,} {v}" for v, n in sorted(by_v.items(), key=lambda kv: (-kv[1], kv[0]))))
    detail = f": {', '.join(bits)}" if bits else ""
    return [f"{len(ordered):,} (", _ref(first_n, cred=True), "–", _ref(last_n, cred=True),
            f"{detail}; see Credentials found)"]


def _cred_refs_text(refs):
    """Plain-text range/count summary of credential refs (for Answers > Credentials in clear)."""
    ordered = sorted(refs, key=_natural)
    if not ordered:
        return ""
    if len(ordered) <= 3:
        return ", ".join(ordered)
    return f"{ordered[0]}–{ordered[-1]} ({len(ordered):,} total)"


def _named(e):
    """The entities an episode's line names: its change's drivers, the most specific one it follows through, and
    the most specific one each later episode follows it through; every other one is in its card and the workbook."""
    named = set(e["drivers"])
    for lk in ([e["link"]] if e["link"] else []) + e["also"]:
        named.add(lk["via"][0])
    for o in e["led"]:                           # the entity each later episode follows it through
        for lk in ([o["link"]] if o["link"] else []) + o["also"]:
            if lk["to"] is e:
                named.add(lk["via"][0])
    return named


def _via(o, e):
    """The entity later episode o follows e through (its link, or the extra link of an episode left alone)."""
    return next(lk["via"][0] for lk in ([o["link"]] if o["link"] else []) + o["also"] if lk["to"] is e)


def _ep_short(e):
    """"E4, Credential in clear in web · access at T, with x (ip)"."""
    ents = _ent_text(e, _named(e))
    return (f"{e['n']}, {mask(e['what'])} in {e['source']} at {when(e['t'])}" + (f", with {ents}" if ents else ""))


_NEGATIVE_OUTCOMES = frozenset({"fail", "failure", "failed", "denied", "blocked", "error", "locked"})
_FAILED_AUTH_RULES = frozenset({"auth.failed", "auth.fail", "auth.lockout", "auth.bruteforce", "auth.spray"})


def _step_time(step):
    f = (step or {}).get("f") or {}
    t = f.get("t0")
    if t is None:
        t = f.get("t1")
    return t


def _step_entities(step):
    """Extract normalized concrete entity sets directly from a single step (never transitively via a group):
    accounts, hosts (hosts/sites/domains), ips, and sessions (session/LogonId)."""
    accounts, hosts, ips, sessions = set(), set(), set(), set()
    if not isinstance(step, dict):
        return {"accounts": accounts, "hosts": hosts, "ips": ips, "sessions": sessions}

    def _add(bucket, val):
        if not val:
            return
        if isinstance(val, (list, tuple, set)):
            for x in val:
                _add(bucket, x)
            return
        s = str(val).strip().lower()
        if s:
            bucket.add(s)

    def _add_pair(typ, val):
        tl = str(typ or "").strip().lower()
        if tl in ("account", "user"):
            _add(accounts, val)
        elif tl in ("host", "domain", "site"):
            _add(hosts, val)
        elif tl == "ip":
            _add(ips, val)
        elif tl in ("session", "logon_id", "logonid"):
            _add(sessions, val)

    ents = step.get("ents")
    if isinstance(ents, dict):
        for k in ents:
            if isinstance(k, (tuple, list)) and len(k) >= 2:
                _add_pair(k[0], k[1])
    elif isinstance(ents, (list, tuple, set)):
        for item in ents:
            if isinstance(item, (tuple, list)) and len(item) >= 2:
                _add_pair(item[0], item[1])
            elif isinstance(item, dict):
                _add_pair(item.get("typ") or item.get("type"), item.get("value"))

    _add(hosts, step.get("hosts"))
    f = step.get("f") or {}
    if isinstance(f, dict):
        _add(accounts, f.get("accounts"))
        _add(accounts, f.get("account"))
        _add(accounts, f.get("user"))
        _add(hosts, f.get("hosts"))
        _add(hosts, f.get("host"))
        _add(hosts, f.get("sites"))
        _add(hosts, f.get("site"))
        _add(ips, f.get("addresses"))
        _add(ips, f.get("ips"))
        _add(ips, f.get("source_ips"))
        _add(ips, f.get("src_ip"))
        _add(ips, f.get("ip"))
        for sk in ("sessions", "session_id", "logon_ids", "logon_id", "subject_logon_id", "target_logon_id"):
            _add(sessions, f.get(sk))
    return {"accounts": accounts, "hosts": hosts, "ips": ips, "sessions": sessions}


_HOST_PROCESS_RULES = frozenset({
    "unix.sudo", "unix.revshell", "unix.tmpexec",
    "ps.encoded", "ps.cradle", "ps.evasion", "ps.lateral", "ps.persistence",
    "win.webshell", "win.task", "win.service", "win.account", "win.group",
})
_PROCESS_CATS = frozenset({"process", "proc_create", "process_creation", "auditd_execve"})


def _is_observed_execution(step):
    """Return True iff `step` records at least one OBSERVED host process/execution effect — scoped by
    `(provider/family, event_id)` (never ambiguous bare IDs such as '1'), never a bare phase label,
    never a command merely sent in a request (`seen == "sent"`), and never seen only in a log."""
    from voyager.analyzers.incident import temporal
    if not isinstance(step, dict):
        return False
    obs_list = temporal.observations_from_step(step)
    return any(o.get("seen") == "ran" and o.get("outcome") == temporal.OUTCOME_EFFECT for o in obs_list)


def _is_positive_follow_on(step, mech_src, mech_ents, mech_t=None, fallback_t=None):
    """Return True iff `step` contains at least one strictly-later (when `mech_t` is given) OBSERVED
    positive follow-on observation (a process/command that actually ran, a successful logon of the
    same account, or an explicit success outcome recording an effect) that shares a concrete entity
    DIRECTLY with the mechanism. Mixed sent/ran steps are split into separate observations so the
    ran observation can verify when strictly later while the sent observation never verifies."""
    from voyager.analyzers.incident import temporal
    f = (step or {}).get("f") or {}
    if not f or not mech_ents:
        return False
    rule = str(f.get("rule") or "").strip().lower()
    if rule in _UNVERIFIED_BURST_RULES or rule in _FAILED_AUTH_RULES:
        return False
    outcome = str(f.get("outcome") or "").strip().lower()
    if outcome in _NEGATIVE_OUTCOMES:
        return False
    ph = step.get("phase") or phase_of(f)
    if ph in ("guessing", "probing", "follow"):
        return False
    st_ents = _step_entities(step)
    same_account = bool(mech_ents["accounts"] & st_ents["accounts"])
    same_host = bool(mech_ents["hosts"] & st_ents["hosts"])
    same_session = bool(mech_ents["sessions"] & st_ents["sessions"])
    same_ip = bool(mech_ents["ips"] & st_ents["ips"])

    st_src = str(f.get("source") or "")
    independent = bool(st_src and mech_src and st_src != mech_src)
    cat = str(f.get("cat") or "").strip().lower()
    title_l = str(f.get("title") or "").lower()

    obs_list = temporal.observations_from_step(step)
    for obs in obs_list:
        obs_t = obs.get("t0") if obs.get("t0") is not None else fallback_t
        if mech_t is not None and (obs_t is None or obs_t <= mech_t):
            continue
        o_out = obs.get("outcome")
        if o_out in (temporal.OUTCOME_TRANSPORT_SUCCESS, temporal.OUTCOME_ATTEMPT_SENT, temporal.OUTCOME_FAILED):
            continue
        if cat == "logon" or ph == "valid":
            ok_n = int(f.get("ok") or 0)
            bad_n = int(f.get("bad") or 0)
            if ok_n == 0 and bad_n > 0:
                continue
            positive_logon = (
                ok_n > 0 or bool(f.get("after_lock")) or outcome == "success"
                or "4624" in rule or "4624" in title_l or "succeeded" in title_l or "successful logon" in title_l
            )
            if positive_logon and same_account and (independent or outcome == "success" or ok_n > 0):
                return True
            continue
        if obs.get("seen") == "ran" and o_out == temporal.OUTCOME_EFFECT:
            if same_account or same_host or same_session:
                return True
        if outcome in ("success", temporal.OUTCOME_EFFECT) and o_out == temporal.OUTCOME_EFFECT:
            if same_account or same_host or same_session or same_ip:
                return True
    return False


def entry_assessment(ep):
    """Separate first observation, suspected entry mechanism, and direct positive follow-on proof.
    Probing, persistence, unverified bursts, failed attempts, bare cross-source drift, transitive-only
    group neighbors, request-only commands, bare HTTP 2xx, and equal-timestamp events never verify
    probable entry."""
    groups = [g for g in ((ep or {}).get("groups") or ()) if g]
    s = (ep or {}).get("start") or (groups[0][0] if groups else None)
    if s is None:
        return {"start": None, "after": [], "inside_after": [], "mechanism": None, "verified": False,
                "open_rules": set()}
    scen = groups[0] if groups else [s]
    open_steps = ([s["obj"]] if s.get("kind") == "detection" and s.get("obj") else []) + list(s.get("inside") or ())
    open_steps.sort(key=lambda st: (_step_time(st) is None, _step_time(st) or 0))
    open_rules = {str((x.get("f") or {}).get("rule") or "") for x in open_steps}
    mechanism = next((x for x in open_steps
                      if x.get("f") and phase_of(x["f"]) in ENTRY
                      and str(x["f"].get("rule") or "") not in _UNVERIFIED_BURST_RULES),
                     None)
    mech_f = (mechanism or {}).get("f") or {}
    mech_t = _step_time(mechanism) if mechanism is not None else None
    if mech_t is None:
        mech_t = s.get("t")
    mech_src = str(mech_f.get("source") or s.get("source") or "")
    mech_ents = _step_entities(mechanism) if mechanism is not None else None
    after = [e for e in scen if e is not s and e.get("t") is not None and mech_t is not None and e["t"] > mech_t]
    inside_after = []
    # Positive compatible observation sharing a concrete entity directly with the mechanism, strictly later:
    # check both later steps inside the start episode itself and later episodes in the scenario.
    if mechanism is not None and mech_t is not None:
        for st in open_steps:
            if st is mechanism:
                continue
            if _is_positive_follow_on(st, mech_src, mech_ents, mech_t=mech_t, fallback_t=_step_time(st)):
                inside_after.append(st)
    verified = bool(inside_after)
    if mechanism is not None and mech_t is not None and not verified:
        for e in after:
            e_steps = ([e["obj"]] if e.get("kind") == "detection" and e.get("obj") else []) + list(e.get("inside") or ())
            for st in e_steps:
                eff_t = _step_time(st)
                if eff_t is None:
                    eff_t = e.get("t")
                if _is_positive_follow_on(st, mech_src, mech_ents, mech_t=mech_t, fallback_t=eff_t):
                    verified = True
                    break
            if verified:
                break
    return {"start": s, "after": after, "inside_after": inside_after, "mechanism": mechanism,
            "verified": verified, "open_rules": open_rules}


def how_it_started(ep):
    """The start of the scenario (its first linked episode), separating first observation, suspected mechanism,
    and whether success is shown by direct positive follow-on evidence."""
    info = entry_assessment(ep)
    s = info["start"]
    if s is None:
        rest = [e for e in ep["all"] if e["t"] is not None and e["state"] != "base"] or \
            [e for e in ep["all"] if e["t"] is not None]
        if not rest:
            return "initial access not established: no episode has a time."
        return (f"initial access not established: no episode shares an entity with another; the earliest is "
                f"{_ep_short(rest[0])}.")
    after = info["after"]
    entry = info["mechanism"]
    if entry is None and "kerb.kerberoast" in info["open_rules"]:
        text = "The first linked activity was a burst of service-ticket requests; the logs do not establish how access was obtained"
        if ep["threads"]:
            text += "; other linked episodes, not linked to it, begin at " + ", ".join(e["n"] for e in ep["threads"])
        return text + "."
    text = f"the scenario begins with {_ep_short(s)}"
    if entry is not None and info["verified"]:
        if after:
            follow = f"the probable entry point: {_plural(len(after), 'later episode')} of the scenario follow it"
        else:
            n_in = len(info.get("inside_after") or ())
            follow = (f"the probable entry point: {_plural(n_in, 'later follow-on detection')} inside the same "
                      f"window {'follows' if n_in == 1 else 'follow'} it")
        if entry is s["obj"]:
            text += ", " + follow
        else:                                       # a change whose window holds the attack detection
            text += f"; inside it, {mask(entry['f']['title'])} at {when(entry['f']['t0'])} is {follow}"
    elif entry is not None:
        mech_txt = mask(entry["f"]["title"])
        text += (f"; {mech_txt} is a suspected mechanism, but initial access success is not established by "
                 f"independent follow-on evidence")
    else:
        text += ("; how access was first gained is not established: nothing before it shares an entity with it "
                 "(the opening observation does not prove initial entry)")
    if ep["threads"]:
        text += "; other linked episodes, not linked to it, begin at " + ", ".join(e["n"] for e in ep["threads"])
    return text + "."


_CRED_DISCLOSURE_RULES = frozenset({"leak.secret", "leak.key", "leak.token", "leak.kerb_hash", "net.creds"})


def is_cred_disclosure_step(step):
    """True only when a step actually disclosed credential material (not Kerberos/AD ticket or cred-access alerts)."""
    if cred_kinds([step]):
        return True
    rule = (step.get("f") or {}).get("rule") or ""
    return rule in _CRED_DISCLOSURE_RULES


def summary(res, model):
    """(label, text) answers, top down: how it started, what ran, what was exposed, the logons, what left, what the
    IDS saw, what was not seen. Only what the detections answer (generic: an investigation that is not about a
    compromise gets no empty answers); the episodes behind each answer are named."""
    steps, context = model["steps"], model["context"]
    lg = res.get("logons")
    if not steps and not context and not (lg and lg["analysis"]["logons"]):
        p0, p1 = (res.get("period") or [None, None])[:2]
        out_empty = [("Result", f"No detections were found in the period from {when(p0)} to {when(p1)}: no attack "
                                f"pattern, IDS alert, new source or spike met the criteria listed under scope and limits.")]
        if res.get("post_reset_alerts"):
            alerts_s = ", ".join(dict.fromkeys(str(a) for a in res["post_reset_alerts"] if a))
            if alerts_s:
                out_empty.append(("Post-reset account activity",
                                  f"{alerts_s}: the account was used after its password was reset."))
        from voyager.analyzers.incident import coverage
        cov_map = res.get("coverage") or {}
        if any(isinstance(c, dict) and str(c.get("status") or "") in coverage.INCOMPLETE_STATES for c in cov_map.values()):
            unpulled = sorted(_unpulled(res, model))
            read_n = len(_sources_read(res, model))
            lims = coverage.limitation_reasons(cov_map, unpulled=unpulled, sources_read=read_n)
            if lims:
                out_empty.append(("Not fully checked", "coverage incomplete: " + "; ".join(lims) + "."))
        return out_empty
    ep = episodes_of(res, model)
    out = [("How it started", how_it_started(ep))]
    ids = [x for x in steps if x["f"]["rule"] == "ids.alert"]          # their own line, whatever their phase
    found = [x for x in steps if x not in ids]
    cmds = [x for x in found if is_command_step(x)]
    sys_changes = [x for x in found if x["phase"] in ("execution", "persistence") and not is_command_step(x)]
    # Only steps that actually disclosed credential material (not Kerberos/AD credential-access alerts)
    creds = [x for x in found if is_cred_disclosure_step(x)]
    if "creds" in model and not any(r.get("verdict") == "in clear" for r in (model.get("creds") or [])):
        creds = []
    exfil = [x for x in found if x["phase"] == "exfil"]
    if cmds:
        t0, t1 = _span(cmds)
        titles = ", ".join(dict.fromkeys(x["f"]["title"] for x in cmds))
        span = f"at {when(t0)}" if t1 is None or t1 == t0 else f"from {when(t0)} to {when(t1)}"
        out.append(("Commands", f"{titles} {_where(cmds)} {span} ({_nums(cmds)}): {how_commands_were_seen(cmds)}."))
    if sys_changes:
        t0, t1 = _span(sys_changes)
        by_title = {}
        for x in sys_changes:
            ttl = x["f"]["title"]
            cnt = int(x["f"].get("count") or len(x.get("events") or ()) or 1)
            by_title[ttl] = by_title.get(ttl, 0) + cnt
        det_summary = ", ".join(f"{ttl} ×{cnt:,}" for ttl, cnt in by_title.items())
        span = f"at {when(t0)}" if t1 is None or t1 == t0 else f"from {when(t0)} to {when(t1)}"
        out.append(("System / directory changes", f"{det_summary} {_where(sys_changes)} {span} ({_nums(sys_changes)})."))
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
            text += f"; values in Credentials found {_cred_refs_text(clear)}"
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
        out.append(("IDS alerts", "; ".join(f"{sig}: {_plural(c, 'alert')}"
                                            for sig, c in sorted(sigs.items(), key=lambda kv: -kv[1]))
                    + f" ({_nums(ids)})."))
    if res.get("post_reset_alerts"):
        alerts_s = ", ".join(dict.fromkeys(str(a) for a in res["post_reset_alerts"] if a))
        if alerts_s:
            out.append(("Post-reset account activity", f"{alerts_s}: the account was used after its password was reset."))
    unseen = [label for label, xs in (("commands", cmds), ("credentials in clear", creds),
                                      ("data taken out", exfil), ("IDS alerts", ids)) if not xs]
    from voyager.analyzers.incident import coverage
    cov_map = res.get("coverage") or {}
    has_incomplete_mod = any(
        isinstance(c, dict) and str(c.get("status") or "") in coverage.INCOMPLETE_STATES
        for c in cov_map.values()
    )
    if (unseen and steps) or has_incomplete_mod:
        unpulled = sorted(_unpulled(res, model))
        read_n = len(_sources_read(res, model))
        lims = coverage.limitation_reasons(cov_map, unpulled=unpulled, sources_read=read_n)
        if lims:
            prefix = (", ".join(unseen) + " — ") if (unseen and steps) else ""
            out.append(("Not fully checked", prefix + "coverage incomplete: " + "; ".join(lims) + "."))
        elif unseen and steps:
            out.append(("Not seen", ", ".join(unseen) + "."))
    return out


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
    return _amount(dict(steps[0]["f"], count=sum(s["f"]["count"] for s in steps)))


def _phase(s):
    label, tech = PHASE[s["phase"]][1], PHASE[s["phase"]][2]
    return label + (f" ({tech})" if tech else "")


def scope(res, model):
    from voyager.analyzers.incident import episodes
    out = []
    p0, p1 = (res.get("period") or [None, None])[:2]
    out.append(("Period", f"{when(p0)} to {when(p1)}."))
    read = _sources_read(res, model)
    out.append(("Sources read", (", ".join(sorted(read)) or "none") + "."))
    unpulled = sorted(_unpulled(res, model))
    if unpulled:
        out.append(("Sources not pulled", ", ".join(unpulled) + ": profiled, but no events of them were pulled, so "
                                                                 "nothing in them was read for this report."))
    cov_map = res.get("coverage") or {}
    if cov_map:
        from voyager.analyzers.incident import coverage
        for mod_key in ("splunk_export", "logons", "kerberos", "http", "windows", "temporal_evidence"):
            cov = cov_map.get(mod_key)
            if isinstance(cov, dict):
                out.append((f"Coverage: {coverage.MODULE_LABELS.get(mod_key, mod_key)}",
                            coverage.format_line(cov) + "."))
        for mod_key, cov in sorted(cov_map.items()):
            if mod_key not in coverage.MODULE_LABELS and isinstance(cov, dict):
                out.append((f"Coverage: {mod_key}", coverage.format_line(cov) + "."))
    beh_notes = ((res.get("behaviour") or {}).get("coverage_notes") or []) if isinstance(res.get("behaviour"), dict)         else []
    if beh_notes:
        out.append(("Coverage: behaviour", "; ".join(beh_notes) + "."))
    crit = {}                                      # one line per criterion, naming every title it was reported under
    for s in model["steps"] + model["context"]:
        crit.setdefault(s["f"]["criterion"], set()).add(s["f"]["title"])
    for ts, c in sorted((sorted(ts), c) for c, ts in crit.items()):
        out.append((f"Criterion: {', '.join(ts)}", c.rstrip(".") + "."))
    out.append(("Criterion: Episodes", "every change of a key entity's behaviour and every detection is an episode, "
                                       "numbered E1..En in time order; a detection inside a change's window in the "
                                       "same source that shares an entity with it is part of that change's episode; "
                                       "a detection that matched the same events as an earlier one is part of its episode."))
    out.append(("Criterion: Links", episodes.CRITERION_LINK + "; " + episodes.CRITERION_HOST + "."))
    out.append(("Criterion: Confirmed", episodes.CRITERION_CORR + "."))
    out.append(("Criterion: Not linked and baseline", episodes.CRITERION_REST
                + f"; a detection is background when it recurs over at least half the period"
                + (f" ({_nums(model['wide'])})" if model.get("wide") else "") + "."))
    if model["context"]:
        from voyager.analyzers.incident import window
        out.append(("Criterion: Change drivers", window.CRITERION))
    for n in res.get("notes") or []:
        out.append(("Note", n.rstrip(".") + "."))
    if model.get("cred_seeds"):
        from voyager import cred_seeds
        out.append(("Passwords searched", f"Passwords found in clear ({cred_seeds.MIN_LEN} characters or more) were "
                                          f"searched as mapped values; they are shown by their Credentials found row "
                                          f"(its ref and tag), never in clear outside it."))
    out.append(("Confidence", "Links between episodes are inferred from shared entities; they are not proven. A "
                              "matched pattern shows an attempt, not its success."))
    from voyager.analyzers.incident import behaviour as _beh
    out.extend(_beh.scope_criteria())
    return out


def _sources_read(res, model):
    """The profiled sources, and any a detection came from (a source read without an hourly series still was)."""
    return set(res.get("series") or {}) | {s["f"]["source"] for s in model["steps"] + model["context"]
                                           if s["f"].get("source") and s["f"].get("cat") != "logon"}


def _unpulled(res, model):
    """Profiled sources none of whose events were pulled and that no detection came from (a network run's
    detections come from the run, not from pulled events: that source was read)."""
    if res.get("pulled") is None:
        return set()
    found = {s["f"]["source"] for s in model["steps"] + model["context"] if s["f"].get("source")}
    return _sources_read(res, model) - set(res["pulled"]) - found


def indicator_groups(indicators):
    """Indicators grouped by the episodes that hold them and their type: [(episodes, type, first, last, values)], in
    time order. Every value is kept; values held by the same episodes are one row (they tell the same thing)."""
    groups = {}
    for (typ, v), d in indicators.items():
        eps = tuple(sorted({str(s["n"]) for s in d["steps"]}, key=_natural))
        g = groups.setdefault((eps, typ), [None, None, []])
        for t in d["ts"]:
            g[0] = t if g[0] is None or t < g[0] else g[0]
            g[1] = t if g[1] is None or t > g[1] else g[1]
        g[2].append(v)
    rows = [(eps, typ, a, b, sorted(vs, key=_natural)) for (eps, typ), (a, b, vs) in groups.items()]
    return sorted(rows, key=lambda r: (r[2] is None, r[2] or 0, r[0], r[1]))


def actions(model):
    # each action names the episodes and hosts it is about (field digest v21: "rotate every credential" said neither)
    acts = [(f"{p['label']} ({_nums(p['steps'])} {_where(p['steps'])})", p["action"]) for p in model["phases"]]
    if model["context"]:                                 # no attack steps: nothing "above" to have caused them
        acts.append((f"{PHASE['follow'][1]} ({_nums(model['context'])})",
                     PHASE["follow"][3].replace("the steps above", "the detections above") if model["steps"] else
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
                 f"after {_plural(a['failed'], 'failed attempt')}" + (f" ({st['n']})" if st and "n" in st else ""))
    return text + "."


def logon_times(lg):
    """{source: [successful logon times, other logon times]}, each sorted: what `_logons_in` counts. Numbers only, shared
    with the events (a (time, result, source) tuple per logon held as much again as the times themselves)."""
    out = {}
    for e in lg:
        if e["t"] is not None:
            out.setdefault(e.get("sourcetype") or "", [[], []])[e["result"] != "success"].append(e["t"])
    for ok, bad in out.values():
        ok.sort()
        bad.sort()
    return out


def _logons_in(res, f):
    """The logons of a change's own source inside its window: "N successful and M failed logons", or ""."""
    t0, t1 = f["t0"], f["t1"]
    ok = bad = 0
    if t0 is not None and t1 is not None:
        ok, bad = (bisect.bisect_right(ts, t1) - bisect.bisect_left(ts, t0)
                   for ts in ((res.get("logons") or {}).get("times") or {}).get(f.get("st"), ([], [])))
    return f"{ok:,} successful and {bad:,} failed logons" if ok or bad else ""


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


def _hider(steps):
    """text -> text with each credential value the detections hold named by its row ("password of jdoe (K1)"): a
    value isolated as a payload (a URL parameter's value) carries no name mask() could see; in clear only in
    Credentials found."""
    names = {}
    for s in steps:
        for r in s.get("creds") or []:
            if len(r["value"]) >= 4:
                acc = (r.get("account") or "").strip()
                names.setdefault(r["value"], f"password of {acc} ({r['n']})" if acc else f"password {r['n']}")
    if not names:
        return lambda text: text
    parts = []
    for v in sorted(names, key=len, reverse=True):
        left = r"(?<![A-Za-z0-9_./-])" if v[0].isalnum() else ""
        right = r"(?![A-Za-z0-9_/-]|\.[A-Za-z0-9])" if v[-1].isalnum() else ""
        parts.append(f"{left}{re.escape(v)}{right}")
    rx = re.compile("|".join(parts))
    return lambda text: rx.sub(lambda m: names[m.group(0)], text) if text else text


def _pattern_inl(g, hide=lambda x: x):
    """One pattern as inlines: its events, the pattern (or the payload, when it is the only one), where it sat, first
    time. A counted pattern (K3: what an attack tried) gives one example; its payloads are in the attack map."""
    n = g.get("distinct", len(g["items"]))
    text = g["items"][0][0] if n == 1 else g["pattern"]
    out = [f"{g['count']:,}x ", ("code", hide(text)),
           (f" {g['where']}" if g["where"] else "") + ("" if n == 1 else f", {n:,} distinct payloads")]
    if g.get("example"):
        out += [", for example ", ("code", hide(g["items"][0][0]))]
    return out + [f", first {when(g['first'])}"]


def _folded(g):
    """Whether a pattern's payloads are listed under it: more than one, and not counted with an example."""
    return len(g["items"]) > 1 and not g.get("example")


MAP_NOTE = "every payload of this detection is in the run's attack map"


def _map_href(f):
    return f"../../network/{f['map']}/map"


def _has_map(s):
    return bool(s["f"].get("map")) and s["f"]["rule"] != "net.creds"


def _context_detail(f):
    """A change's detail without the first-event time the card's when already shows (field digest v8)."""
    return mask(re.sub(r"^first event [^;]*;\s*", "", f.get("detail") or ""))


KINDS_NOTE = ("Each change lists the kinds of the key entities' events in it: each message with its values replaced "
              "(<ip>, <n>, <time>, <v>, <email>, <hex>) and <key> where a key entity sits, with its count, when it "
              "was seen in the window, the family that read it (what the event is and does), and its first event as "
              "the example.")
NO_EPISODE = ("No episode: no change in the behaviour of the key entities (no source new to them, no return after a "
              "silence, no spike) and no detection met the criteria listed under scope and limits.")


# ---------------------------------------------------------------- the report's four levels (spec R7)
def _refs(eps):
    out = []
    for i, n in enumerate(dict.fromkeys(eps)):
        out += ([", "] if i else []) + [("a", f"#{n}", n)]
    return out


def _sev_word(e):
    return f"{e['sev']} severity"


def _confirms(e):
    """The episodes of other sources confirming e, once each, but for the one it follows (its link names the
    entity)."""
    linked = ({id(e["link"]["to"])} if e["link"] else set()) | {id(lk["to"]) for lk in e["also"]}
    return [ok for i, ok in dict((id(o), (o, k)) for o, k in e["corr"]).items() if i not in linked]


def _ref(n, cred=False):
    return ("a", f"#cred-{n}" if cred else f"#{n}", n)


def _id_links(items, cred=False):
    """Inlines: the ids (with what follows each) as links, comma separated."""
    out = []
    for i, (n, after) in enumerate(items):
        out += ([", "] if i else []) + [_ref(n, cred)] + ([after] if after else [])
    return out


def _line(e, inside=True, tail="", ctx_note=""):
    """An episode in one line (the scenario, the lists) as a list item carrying its episode: id, time, source, what,
    the detections in it, its credentials, the key entity's role, the entities that link it, how it is linked and
    what confirms it; every episode and credential id a link (level 1 is clickable like the table and the cards)."""
    from voyager.analyzers.incident import episodes, story
    out = [_ref(e["n"]), f" · {when(e['t'])} · {e['source']}: {mask(e['what'])}"]
    steps = [s for s in episodes.steps_of(e) if s is not e["obj"]]
    if inside and steps:
        out.append("; detections in it: " + ", ".join(dict.fromkeys(s["f"]["title"] for s in steps)))
    if e["creds"]:
        out += ["; credentials "] + _cred_refs_inline(e["creds"])
    rl = story.roles_text(e)
    if rl:
        out.append(f"; {rl}")
    ents = _ent_text(e, _named(e))
    if ents:
        out.append(f"; with {ents}")
    if e["link"]:
        to = e["link"]["to"]
        out += ["; follows ", _ref(to["n"]), f", shown via {mask(to['ents'][e['link']['via'][0]])}"]
    elif e["led"]:                               # what follows it, through what (each episode's line says once)
        out += ["; followed by "] + _id_links([(o["n"], f" via {mask(e['ents'][_via(o, e)])}") for o in e["led"]])
    for o, k in _confirms(e):
        out += ["; confirmed by ", _ref(o["n"]), f" in {o['source']} via {mask(o['ents'][k])}"]
    if ctx_note:
        out.append(f"; {ctx_note}")
    return (out + [tail + "."], [], {"data-ep": e["n"]})


def _key_figures(res, model, ep):
    from voyager.analyzers.incident import creds as cr
    keys = res.get("keys") or sorted(model.get("keys") or ())
    p0, p1 = (res.get("period") or [None, None])[:2]
    read = _sources_read(res, model)
    parts = [f"key entities {', '.join(map(str, keys))}" if keys else "",
             f"{when(p0)} to {when(p1)}",
             _plural(len(read), "source") + " read" + (f", {len(_unpulled(res, model)):,} not pulled"
                                                       if _unpulled(res, model) else "")]
    eps = ep["all"]
    nc = sum(1 for e in eps if e["kind"] == "change")
    parts.append(f"{_plural(len(eps), 'episode')} ({_plural(nc, 'change')}, {_plural(len(eps) - nc, 'detection')})")
    parts.append(f"{len(ep['groups'][0]) if ep['groups'] else 0:,} in the most likely scenario"
                 + (f", {len(ep['chain']) - len(ep['groups'][0]):,} in {_plural(len(ep['groups']) - 1, 'other linked group')}"
                    if len(ep["groups"]) > 1 else ""))
    parts.append(f"{sum(1 for e in eps if e['sev'] == 'high'):,} high-severity")
    parts.append(f"{sum(1 for r in model.get('creds') or [] if r['verdict'] == cr.CLEAR):,} credential"
                 f"{'' if sum(1 for r in model.get('creds') or [] if r['verdict'] == cr.CLEAR) == 1 else 's'} in clear")
    return [("b", "Key figures"), ": " + "; ".join(p for p in parts if p) + "."]


def _forest(res, model, ep):
    """Level 1: what happened, in one screen: lead explanation + status line, key figures, the most likely scenario,
    the answers, what is not linked to it, and the baseline folded."""
    beh = (res or {}).get("behaviour") if isinstance(res, dict) else None
    ep_ctx = (beh or {}).get("episode_context") or {}
    B = [("h", 2, "What happened", None)]
    story_p = (res or {}).get("what_happened") if isinstance(res, dict) else None
    if story_p:                                  # the one story, the same in the report and its digest
        B.append(("p", story_p))
    if isinstance(beh, dict) and beh.get("lead_line"):
        lead = beh.get("lead") or {}
        if story_p and beh.get("verdict") == "lead" and lead.get("kind") == "compromise":
            # the story already tells the chain: the verdict alone, not the chain a second time
            B.append(("p", [("b", lead.get("title") or "Verdict"), ": " + (beh.get("status_line") or "")]))
        else:
            B.append(("p", [("b", beh["lead_line"])]))
            if beh.get("status_line"):
                B.append(("p", beh["status_line"]))
        c_bullets = []
        for c_txt in (beh.get("contradictions") or ()):
            c_bullets.append([("b", "Contradiction"), f": {c_txt}."])
        for m_txt in (beh.get("missing_prereqs") or ()):
            c_bullets.append([("b", "Missing prerequisite"), f": {m_txt}."])
        if c_bullets:
            B.append(("ul", c_bullets))
        alts = beh.get("alternatives") or []
        if alts:
            B += [("h", 3, "Credible alternatives", None),
                  ("ul", [[("b", a["title"]), f": {a['reason']}."] for a in alts])]
        # each thing said once: activity whose episodes the scenario or another linked group tells is not called
        # unrelated here as well
        told = {e["n"] for g in ep["groups"] for e in g}
        unrels = [u for u in beh.get("unrelated") or [] if not told & set(u.get("episodes") or ())]
        if unrels:
            B += [("h", 3, "Other unrelated activity", None),
                  ("ul", [[("b", u.get("title") or "Unrelated activity"), f": {u.get('summary') or ''}"] for u in unrels])]
    B += [("p", _key_figures(res, model, ep)), ("h", 3, "Most likely scenario", None)]
    if not ep["all"]:
        B.append(("p", NO_EPISODE))
    elif ep["groups"]:
        B.append(("ol", [_line(e, ctx_note=ep_ctx.get(e["n"], "")) for e in ep["groups"][0]]))
    else:
        B.append(("p", "No two episodes share an entity other than the key entities: no scenario links them. Every "
                       "episode is listed below and in the episode table, by time."))
    if len(ep["groups"]) > 1:
        B += [("h", 3, "Other linked episodes", None),
              ("p", "Episodes linked to each other through a shared entity, but not to the scenario above; each group "
                    "in time order.")]
        B.append(("ul", [(f"{g[0]['n']} to {g[-1]['n']} ({_plural(len(g), 'episode')})",
                          [("ol", [_line(e, ctx_note=ep_ctx.get(e["n"], "")) for e in g])])
                         for g in ep["groups"][1:]]))
    B += [("h", 3, "Answers", None), ("ul", [[("b", k), f": {v}"] for k, v in summary(res, model)])]
    if ep["unlinked"]:
        B += [("h", 3, "Not linked to the scenario", None),
              ("p", "Episodes no other episode shares an entity with; a high-severity one first."),
              ("ul", [_line(e, tail=f" ({_sev_word(e)})", ctx_note=ep_ctx.get(e["n"], "")) for e in ep["unlinked"]])]
    if ep["baseline"]:
        B.append(("details", f"Baseline: {_plural(len(ep['baseline']), 'episode')} recurring over the period or "
                             f"before the scenario began, sharing no entity with it",
                  [("ul", [([_ref(e["n"]), f" · {e['source']}: {mask(e['what'])} ({_ep_amount(e)} from "
                                     f"{when(e['t'])} to {when(e['t1'])})"], [], {"data-ep": e["n"]})
                           for e in ep["baseline"]])], False))
    return B


FILTERS = (("all", "All"), ("chain", "In the scenario"), ("drift", "Changes"), ("detect", "Detections"),
           ("unlinked", "Unlinked high"), ("base", "Baseline"))
STATE_WORD = {"chain": "in the scenario", "other": "in another linked group", "unlinked": "not linked",
              "base": "baseline"}


def _table(res, model, ep, html_out):
    """Level 2: the timeline drawn, with its zoom (HTML), and the episode table with its filters."""
    from voyager.analyzers.incident import episodes
    B = [("h", 2, "Timeline and episodes", None)]
    if html_out:
        B.append(("raw", timechart.html_block(res, model, when), None))
        B.append(("raw", '<p class="filters">Show: ' + "".join(
            f'<button type="button" data-filter="{k}"{" class=" + chr(34) + "on" + chr(34) if k == "all" else ""}>'
            f'{w}</button>' for k, w in FILTERS) + "</p>", None))
    if not ep["all"]:
        return B + [("p", NO_EPISODE)]
    rows, attrs = [], []
    for e in ep["all"]:
        inner = [s for s in episodes.steps_of(e) if s is not e["obj"]]
        link = [f"follows {e['link']['to']['n']} via {mask(e['link']['to']['ents'][e['link']['via'][0]])}"] \
            if e["link"] else []
        rows.append([[("a", f"#{e['n']}", e["n"])], _range(e["t"], e["t1"]), e["source"],
                     mask(e["what"]) + (f" (+{_plural(len(inner), 'detection')})" if inner else ""),
                     "change" if e["kind"] == "change" else "detection", e["sev"],
                     STATE_WORD["chain" if e in ep["groups"][0] else "other"] if e["state"] == "chain"
                     else STATE_WORD[e["state"]],
                     link[0] if link else ""])
        attrs.append({"class": " ".join(e["cats"]), "data-ep": e["n"]})
    B.append(("table", ["Episode", "When", "Source", "What", "Kind", "Severity", "Scenario", "Link"], rows, attrs))
    return B


def _kind_items(e, examples):
    """The kinds of a change's events (Z2), with the family that read each (spec R2: what it is, its action, the
    canonical fields of its example), as list items."""
    from voyager.analyzers.incident import story
    if not e["kinds"]:
        return []
    if isinstance(e["kinds"], dict):            # pulled before kinds were counted: the samples the map kept
        old = e["kinds"]["old"]
        head = story.OLD_PULL + (f"; the {len(old):,} sample events kept in it follow" if old else
                                 "; no sample event was kept in it")
        return [head] + ([[f"sample event ({when(t)}): ", ("code", mask(raw))] for t, raw in old] if examples else [])
    out = []
    for k in e["kinds"]:
        span = f"at {when(k['first'])}" if k["first"] == k["last"] else f"from {when(k['first'])} to {when(k['last'])}"
        inl = [f"{_plural(k['n'], 'event')} {span}: ", ("code", mask(k["sig"]))]
        fam = " · ".join(x for x in (k.get("fam"), k.get("action")) if x)
        if fam or k.get("role"):
            inl.append(f" (read as {fam or 'its family'}" + (f", the key entity as {k['role']}" if k.get("role") else "")
                       + ")")
        if examples and k.get("fields"):
            inl += ["; fields: "] + [x for i, (f, v) in enumerate(sorted(k["fields"].items()))
                                     for x in ([", "] if i else []) + [("code", f"{f}={_clip(mask(str(v)))}")]]
        if examples and k.get("raw"):
            early = k.get("t") is not None and e.get("t") is not None and k["t"] < e["t"]
            inl += [f"; example{' from before this change' if early else ''} ({when(k['t'])}): ",
                    ("code", mask(k["raw"]))]
        out.append(inl)
    return out


def _clip(v, n=60):
    return v if len(v) <= n else v[:n - 1] + "…"


def _detection_items(s):
    """One detection in a card: its title, amount, severity and hosts, then its evidence."""
    f = s["f"]
    sub = []
    hide = _hider([s])
    if s["patterns"]:
        ev = []
        for g in s["patterns"]:
            folded = []
            if _folded(g):
                lead = _item_lead(g["items"])
                folded = [("details", f"The {len(g['items']):,} payloads",
                           [("ul", [[lead(c, t), ("code", hide(p))] for p, c, t in g["items"]])], False)]
            ev.append((_pattern_inl(g, hide), folded))
        if _has_map(s):
            ev.append([("a", _map_href(f), MAP_NOTE[0].upper() + MAP_NOTE[1:])])
        sub.append(("ul", [(f"evidence: {_evidence_count(s)}", [("ul", ev)])]))
    elif f.get("detail"):
        sub.append(("ul", [f"detail: {mask(f['detail'])}"]))
    return (f"{f['title']} ({_phase(s)}; {_amount(f)} from {_range(f['t0'], f['t1'])}; {f['sev']} severity; "
            f"{_hosts_of(s)})", sub)


def _card(res, e, examples):
    """Level 3: one episode's card: when, where, why it stood out, how it links, its credentials, its entities and
    their role, the kinds of its events, the detections in it and their evidence."""
    from voyager.analyzers.incident import episodes, story
    f = e["obj"]["f"]
    steps = episodes.steps_of(e)
    hosts = sorted({h for s in steps for h in s["hosts"]})
    it = [f"when: {_range(e['t'], e['t1'])}; {_ep_amount(e)}; {_sev_word(e)}",
          f"where: {e['source']}" + (f", {', '.join(hosts)}" if hosts else "")]
    why = f"{mask(e['what'])}; {_context_detail(f)}" if e["kind"] == "change" else mask(f["criterion"])
    it.append(f"why it stood out: {why.rstrip('; ')}")
    if e["link"]:
        to, via = e["link"]["to"], e["link"]["via"]
        more = f" and {_plural(len(via) - 1, 'other shared entity')}" if len(via) > 1 else ""
        it.append(["link: follows ", ("a", f"#{to['n']}", to["n"]),
                   f" ({mask(to['what'])}), {gap(e['t'] - to['t'])} later, shown via "
                   f"{mask(to['ents'][via[0]])}{more}"])
    elif e["led"]:
        it.append(["link: followed by "] + [x for i, o in enumerate(e["led"]) for x in
                                             ([", "] if i else []) + [("a", f"#{o['n']}", o["n"]),
                                                                      f" via {mask(e['ents'][_via(o, e)])}"]])
    else:
        it.append("link: no entity shared with another episode (not linked to the scenario)")
    for lk in e["also"]:
        it.append(["also shares ", ("code", mask(lk["to"]["ents"][lk["via"][0]])), " with ",
                   ("a", f"#{lk['to']['n']}", lk["to"]["n"]), f" ({mask(lk['to']['what'])})"])
    for o, k in _confirms(e):
        it.append(["confirmed by ", ("a", f"#{o['n']}", o["n"]), f" in {o['source']} via {mask(o['ents'][k])}"])
    if e["creds"]:
        # Criterion-based display (no numeric cap): list small sets inline; summarise larger sets as a
        # range/count pointing to Credentials found so an episode never floods with hundreds of inline tags.
        clear_creds = [r for r in e["creds"] if r.get("verdict") == "in clear"]
        non_clear = [r for r in e["creds"] if r.get("verdict") != "in clear"]
        if clear_creds:
            if len(clear_creds) <= 3:
                items = [x for i, r in enumerate(clear_creds)
                         for x in ([", "] if i else []) + [("a", f"#cred-{r['n']}", r["n"])]]
            else:
                ordered_c = sorted(clear_creds, key=lambda r: _natural(r.get("n") or ""))
                items = [f"{len(ordered_c):,} in clear (", _ref(ordered_c[0]["n"], cred=True), "–",
                         _ref(ordered_c[-1]["n"], cred=True), ")"]
            if non_clear:
                by_v = {}
                for r in non_clear:
                    v = str(r.get("verdict") or "other")
                    by_v[v] = by_v.get(v, 0) + 1
                extra_s = ", ".join(f"{n:,} {v}" for v, n in sorted(by_v.items()))
                items.append(f"; plus {extra_s} (values in Credentials found)")
            else:
                items.append(" (values in Credentials found)")
            it.append(["credentials: "] + items)
        else:
            by_v = {}
            for r in non_clear:
                v = str(r.get("verdict") or "other")
                by_v[v] = by_v.get(v, 0) + 1
            extra_s = ", ".join(f"{n:,} {v}" for v, n in sorted(by_v.items()))
            it.append(f"credentials: {extra_s} (no clear secrets; see Credentials found)")
    rl = story.roles_text(e)
    if rl:
        it.append(f"role: {rl}")
    c = (res.get("windows") or {}).get(f.get("id")) if e["kind"] == "change" else None
    if c is not None:
        drvs = c["drivers"]
        if len(drvs) > 5:
            linking = _linking_ents(e)
            shown_drvs = [v for v in drvs if (v["typ"], str(v["value"]).lower()) in linking]
            other_drvs = [(v["typ"], str(v["value"]).lower()) for v in drvs
                          if (v["typ"], str(v["value"]).lower()) not in linking]
            drv_inlines = [x for i, v in enumerate(shown_drvs)
                           for x in (["; "] if i else []) + [("code", mask(v["value"])),
                                                            driver_text(v)[len(v["value"]):]]]
            if other_drvs:
                summary_s = f"{_kind_counts_text(other_drvs)} (all listed in workbook sheet Anomalous windows)"
                drv_inlines.append((f"; plus {summary_s}") if drv_inlines else summary_s)
            it.append(["drivers: "] + (drv_inlines or ["none met the criterion"]))
        else:
            it.append(["drivers: "] + ([x for i, v in enumerate(drvs)
                                        for x in (["; "] if i else []) + [("code", mask(v["value"])),
                                                                         driver_text(v)[len(v["value"]):]]]
                                       or ["none met the criterion"]))
        it.append(f"other values: {others_text(c)}")
    elif e["kind"] == "change":
        it.append(f"other values: {others_text(None)}")
    if e["kind"] == "change":
        lg = _logons_in(res, f)
        if lg:
            it.append(f"logons in it: {lg}")
    B = [("h", 3, f"{e['n']}: {f['title']} in {e['source']}", None), ("ul", it)]
    kinds = _kind_items(e, examples)
    if kinds:
        B.append(("ul", [(f"kinds of its events ({len(kinds):,}):", [("ul", kinds[:3])])]))
        if len(kinds) > 3:
            B.append(("details", f"{_plural(len(kinds) - 3, 'more kind')} of its events", [("ul", kinds[3:])], False))
    dets, seen = [], {}
    for s in steps:                                # a recurring rule: its first detection, then how often it recurs
        seen.setdefault((s["f"]["rule"], s["f"]["source"]), []).append(s)
    for same in seen.values():
        dets.append(_detection_items(same[0]))
        if len(same) > 1:
            dets.append(f"{same[0]['f']['title']} recurs: {_plural(len(same) - 1, 'more episode')} of it from "
                        f"{when(same[1]['f']['t0'])} to {when(max(x['f']['t1'] or x['f']['t0'] for x in same))}, "
                        f"{_plural(sum(x['f']['count'] for x in same[1:]), 'event')} (each in the workbook, sheet "
                        f"Findings)")
    if dets:
        B.append(("ul", [("detections in it:" if e["kind"] == "change" else "detection:", [("ul", dets)])]))
    return ("card", e["n"], e["cats"], B)


def report_blocks(title, res, model, secret=None, examples=True, html_out=False):
    """The whole report as blocks (doc): the four levels, then the evidence tables, scope and limits; the HTML gets
    the drawn timeline, the filters and every event behind each episode."""
    from voyager.analyzers.incident import doc
    ep = episodes_of(res, model)
    B = [("h", 1, title, None)]
    B += _forest(res, model, ep)
    B += _table(res, model, ep, html_out)
    B.append(("h", 2, "Episodes", None))
    if any(isinstance(e["kinds"], list) and e["kinds"] for e in ep["all"]):
        B.append(("p", KINDS_NOTE))
    B += [_card(res, e, examples) for e in ep["all"]] or [("p", NO_EPISODE)]
    if model.get("creds"):
        rows = []
        for c in cred_rows(model, secret):
            rows.append([[("id", f"cred-{c[0]}", c[0])], [("code", c[1])]] + [str(x) for x in c[2:]])
        B += [("h", 2, "Credentials found", None), ("p", f"{CRED_NOTE[0].upper()}{CRED_NOTE[1:]}."),
              ("table", CRED_HEAD, rows, None)]
    B.append(("h", 2, "Logons", None))
    lg = res.get("logons")
    if lg and lg["rows"]:
        B.append(("table", list(LOGON_COLS),
                  [[a, h, f"{ok:,}", f"{bad:,}", f"{lk:,}", via, osu, codes, when(lock) if lock is not None else "",
                    src, when(t0), when(t1)] for a, h, ok, bad, lk, via, osu, codes, lock, src, t0, t1 in lg["rows"]],
                  None))
    else:
        B.append(("p", "No logon events were read."))
    B.append(("h", 2, "Indicators", None))
    if model["indicators"]:
        B.append(("table", ["Episodes", "Type", "First", "Last", "Values"],
                  [[_refs(eps), typ, when(a), when(b),
                    [x for i, v in enumerate(vs) for x in ([", "] if i else []) + [("code", v)]]]
                   for eps, typ, a, b, vs in indicator_groups(model["indicators"])], None))
    else:
        B.append(("p", "None beyond the investigated values."))
    B.append(("h", 2, "Recommended actions", None))
    B.append(("ul", [[("b", k), f": {v}"] for k, v in actions(model)] or ["None: nothing was detected."]))
    B += [("h", 2, "Scope and limits", None), ("ul", [[("b", k), f": {v}"] for k, v in scope(res, model)])]
    if html_out and any(s["events"] for s in model["steps"]):
        # every matched event, whole and masked, for whoever checks the evidence; left out when printed
        H = ['<section class="events"><h2>Events behind each episode</h2>']
        for s in model["steps"]:
            if s["events"]:
                H.append(f'<details id="events-{doc._e(s["f"]["id"])}"><summary>{doc._e(s["n"])}: '
                         f'{doc._e(s["f"]["title"])} ({len(s["events"]):,} event{"s" if len(s["events"]) != 1 else ""})'
                         f'</summary>')
                H += [f"<pre>{doc._e(when(t))} {doc._e(h)}\n{doc._e(raw)}</pre>" for t, h, raw in s["events"]]
                H.append("</details>")
        H.append("</section>")
        B.append(("raw", "\n".join(H), None))
    return B


def markdown(title, res, model, secret=None, examples=True):
    from voyager.analyzers.incident import doc
    return doc.to_markdown(report_blocks(title, res, model, secret, examples))


# ---------------------------------------------------------------- html
CSS = """body{font:14px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:#1b2432;background:#f7f9fc;max-width:1120px;margin:24px auto;padding:0 20px 48px}
h1{font-size:24px;font-weight:700;letter-spacing:-.02em;color:#0f172a;margin:0 0 12px}
h2{font-size:17px;font-weight:700;color:#0f172a;border-bottom:2px solid #dbe2ec;padding-bottom:6px;margin-top:30px}
h3{font-size:14.5px;font-weight:600;color:#1e293b;margin:16px 0 6px}.sev-high{color:#b4232a;font-weight:600}
a{color:#2557d6;text-decoration:none}a:hover{text-decoration:underline}
div.card{background:#fff;border:1px solid #dbe2ec;border-radius:10px;padding:10px 16px 12px;margin:12px 0;box-shadow:0 1px 2px rgba(15,23,42,.04)}
div.card.chain{border-left:4px solid #dc2626}div.card.unlinked{border-left:4px solid #d97706}div.card.base{opacity:.75;border-left:4px solid #94a3b8}
code,pre{font:12px/1.45 ui-monospace,SFMono-Regular,Consolas,monospace;white-space:pre-wrap;word-break:break-word}
code{background:#eef2f7;color:#0f172a;padding:1px 5px;border-radius:4px}
pre{background:#f1f5f9;border:1px solid #e2e8f0;border-radius:6px;padding:8px 10px;margin:6px 0}
table{border-collapse:collapse;width:100%;background:#fff;border-radius:8px;overflow:hidden;box-shadow:0 1px 2px rgba(15,23,42,.04)}
td,th{border:1px solid #e2e8f0;padding:6px 9px;text-align:left;vertical-align:top;font-size:13px}
th{background:#f1f5f9;font-weight:600;color:#334155}
tr.chain td:first-child{border-left:4px solid #dc2626}tr.unlinked td:first-child{border-left:4px solid #d97706}
.filters button{font:inherit;font-size:12.5px;border:1px solid #cbd5e1;background:#fff;border-radius:999px;padding:3px 12px;margin:0 5px 6px 0;cursor:pointer;color:#334155}
.filters button:hover{border-color:#2557d6;color:#2557d6}
.filters button.on{background:#0f172a;color:#fff;border-color:#0f172a}
details{background:#fff;border:1px solid #e2e8f0;border-radius:8px;padding:8px 12px;margin:8px 0}
summary{cursor:pointer;font-weight:600;color:#334155}
@media print{body{background:#fff;margin:0;max-width:none}details{display:block;border:none;padding:0}details>*{display:block}.events,.filters,.tl-ctl{display:none}
tr,div.card{display:revert!important}div.card{break-inside:avoid;box-shadow:none}}"""


def _e(s):
    return html.escape(str(s), quote=True)


def render_html(title, res, model):
    from voyager.analyzers.incident import doc
    return page_of(title, doc.to_html(report_blocks(title, res, model, html_out=True)))


def page_of(title, body, css="", tail=""):
    """The report file around its body: style and script inside, nothing fetched (it opens offline)."""
    return "\n".join(["<!DOCTYPE html>", '<html lang="en"><head><meta charset="utf-8">',
                      f'<meta name="voyager-report" content="{REPORT_VERSION}">', f"<title>{_e(title)}</title>",
                      f"<style>{CSS}{css}</style></head><body>", body, f"<script>{timechart.SCRIPT}</script>",
                      tail, "</body></html>"]) + "\n"


MARKED_CSS = ("\n[data-ep].ws-marked{opacity:.45}\ndiv.card.ws-marked::before{content:\"Marked as baseline/expected in "
              "this investigation\";display:block;font-size:12px;color:#667085;font-style:italic}"
              "\np.ws-marks-note{color:#667085;font-style:italic}")
MARKED_JS = ("(function(){var m=JSON.parse(document.getElementById('ws-marks').textContent);"
             "document.querySelectorAll('[data-ep]').forEach(function(el){"
             "if(m.indexOf(el.getAttribute('data-ep'))>=0)el.classList.add('ws-marked');});})();")


def _asset(rel):
    """Read a workspace static asset for offline self-contained HTML export."""
    root = Path(__file__).resolve().parents[3]
    p = root / "app" / "static" / rel
    return p.read_text(encoding="utf-8") if p.is_file() else ""


PRINT_CSS = (
    "\n.ws-print-bar{position:sticky;top:0;z-index:99;display:flex;align-items:center;justify-content:space-between;"
    "gap:12px;padding:10px 18px;margin:-24px -24px 22px -24px;background:#0f172a;color:#e2e8f0;"
    "border-bottom:1px solid #334155;font-family:system-ui,-apple-system,sans-serif;font-size:13px}"
    "\n.ws-print-bar button{background:#38bdf8;color:#0f172a;border:0;border-radius:6px;padding:6px 14px;"
    "font-weight:600;cursor:pointer;font-size:13px}"
    "\n.ws-print-bar button:hover{background:#7dd3fc}"
    "\n@media print{.ws-print-bar{display:none!important}body{margin:0;padding:0;max-width:none}"
    "div.card,table,pre{break-inside:avoid}h1,h2,h3{break-after:avoid}}"
)
PRINT_JS = ("(function(){var b=document.getElementById('ws-do-print');"
            "if(b)b.addEventListener('click',function(){window.print();});})();")


def print_report_page(title, body, marked, snap=None, creds=None, slug="", positions=None, options=None):
    """PDF-ready executive & technical incident report (printable via browser Save as PDF), built directly from
    the Workspace snapshot (executive cards, vector/live graph & timeline visuals, focused spike charts,
    prioritized credentials by type, consolidated compromised account activity, interpreted key events, and
    HTTP/network payloads) with analyst baseline marks preserved."""
    if snap is not None:
        from voyager.analyzers.incident import pdf_report
        return pdf_report.render_pdf_report(title, snap, creds=creds, marked=marked, slug=slug,
                                            report_version=REPORT_VERSION, positions=positions, options=options)
    from voyager.htmlsafe import json_for_script
    marked = list(marked)
    bar = (
        '<div class="ws-print-bar">'
        f'<span><strong>SplunkVoyager Executive Report</strong> · {_e(title)}</span>'
        '<button type="button" id="ws-do-print">Print / Save as PDF</button>'
        '</div>'
    )
    if marked:
        note = (f'<p class="ws-marks-note">Marked as baseline/expected in this investigation: '
                f'{_e(", ".join(marked))} (dimmed below).</p>')
        at = body.find("</h1>")
        body = body[:at + 5] + note + body[at + 5:] if at >= 0 else note + body
    body = bar + body
    data = json_for_script(marked)
    tail = f'<script type="application/json" id="ws-marks">{data}</script><script>{MARKED_JS}{PRINT_JS}</script>'
    page = page_of(f"{title} · Executive PDF Report", body, MARKED_CSS + PRINT_CSS, tail)
    return page.replace('<meta charset="utf-8">',
                        '<meta charset="utf-8"><meta name="color-scheme" content="light"><meta name="darkreader-lock">', 1)


def export_page(title, body, marked, snap=None, creds=None):
    """One self-contained offline HTML export of the investigation workspace (OGI-style Maltego entity & log-source
    canvas, multi-tab investigation dock with NLE timeline, attack chain, key events, HTTP & Network analyzer,
    and context inspector), with all analyst baseline marks preserved and zero external dependencies."""
    from voyager.htmlsafe import json_for_script
    marked = list(marked)
    if snap is None:
        if marked:
            note = (f'<p class="ws-marks-note">Marked as baseline/expected in this investigation: '
                    f'{_e(", ".join(marked))} (dimmed below).</p>')
            at = body.find("</h1>")
            body = body[:at + 5] + note + body[at + 5:] if at >= 0 else note + body
        data = json_for_script(marked)
        tail = f'<script type="application/json" id="ws-marks">{data}</script><script>{MARKED_JS}</script>'
        return page_of(title, body, MARKED_CSS, tail)

    ws_css = _asset("css/workspace.css")
    ws_js = _asset("js/workspace.js").replace("</script", "<\\/script")
    meta = {"slug": "", "name": str(title), "offline": True}
    shell = """<div class="ws ws-offline" id="ws">
  <div class="ws-bar">
    <span class="ws-brand">splunk&gt;<b>voyager</b></span>
    <span class="ws-crumb"><strong id="ws-inv"></strong> · Offline Investigation Workstation</span>
    <span class="ws-sep"></span>
    <button id="ws-zoom-out" class="ws-ico" title="Zoom out">−</button>
    <button id="ws-zoom-in" class="ws-ico" title="Zoom in">+</button>
    <button id="ws-fit" class="ws-ico" title="Fit graph to view">⊡</button>
    <select id="ws-layout" class="ws-sel" title="Graph layout preset">
      <option value="force" selected>Force-directed</option>
      <option value="flow">Attack Flow (Layered)</option>
      <option value="concentric">Concentric (by degree)</option>
      <option value="sources">Log Source Hub</option>
      <option value="types">By Entity Type</option>
    </select>
    <button id="ws-relayout" class="ws-ico" title="Re-run layout">↻</button>
    <span class="ws-sep"></span>
    <button id="ws-focus" title="Cycle focus mode (Off / 1-hop / 2-hop)">◎ Focus: Off</button>
    <label class="ws-chk"><input type="checkbox" id="ws-show-base"> Baseline</label>
    <button id="ws-marked" title="Episodes marked as baseline/expected">Marked (0)</button>
    <button id="ws-hidden-btn" title="Restore hidden nodes" hidden>Hidden (0)</button>
    <span id="ws-status" class="ws-status"></span>
  </div>
  <div class="ws-shell" id="ws-grid">
    <aside class="ws-left" id="ws-palette" aria-label="Entities and log sources"></aside>
    <div class="ws-vsplit" id="ws-vsplit-l" role="separator" aria-orientation="vertical" title="Drag to resize"></div>
    <div class="ws-center" id="ws-center">
      <section class="ws-pane ws-stage" id="ws-canvas" aria-label="Maltego graph canvas">
        <canvas id="ws-graph"></canvas>
        <div class="ws-overlay-tl">
          <button id="ws-filters-btn" class="ws-pill-btn" title="Filter graph layers and severities">⧩ Filters</button>
          <div id="ws-filters-pop" class="ws-filters-pop" hidden></div>
        </div>
        <div class="ws-overlay-tc">
          <input type="search" id="ws-filter" placeholder="Search graph nodes (Ctrl+F)…" spellcheck="false">
        </div>
        <div class="ws-drop-hint" id="ws-drop-hint" hidden>Drop entity here to expand in Splunk</div>
        <div class="ws-drop-pop" id="ws-drop-pop" hidden></div>
        <div class="ws-empty" id="ws-empty" hidden></div>
      </section>
      <div class="ws-hsplit" id="ws-hsplit" role="separator" aria-orientation="horizontal" title="Drag to resize"></div>
      <section class="ws-dock" id="ws-dock" aria-label="Investigation dock">
        <div class="ws-dock-bar">
          <div class="ws-dock-tabs" id="ws-dock-tabs" role="tablist">
            <button data-tab="timeline" class="on" role="tab">Timeline</button>
            <button data-tab="chain" role="tab">Attack Chain</button>
            <button data-tab="events" role="tab">Key Events</button>
            <button data-tab="http" role="tab" hidden>HTTP &amp; Network</button>
            <button data-tab="powershell" role="tab" hidden>PowerShell &amp; Win</button>
            <button data-tab="kerberos" role="tab" hidden>Kerberos &amp; Auth</button>
            <button data-tab="creds" role="tab" hidden>Credentials</button>
            <button data-tab="entities" role="tab">Entities</button>
          </div>
          <div class="ws-dock-meta">
            <span id="ws-graph-stats" class="ws-stats"></span>
            <button id="ws-reset-view" class="ws-mini-btn" hidden>Reset Filter</button>
          </div>
        </div>
        <div class="ws-dock-body">
          <div class="ws-tl" id="ws-timeline" data-panel="timeline">
            <div class="ws-tl-bar">
              <button id="tl-prev" title="Previous signal episode">⏮</button>
              <button id="tl-play" title="Play through time">▶ Play</button>
              <button id="tl-step" title="Next signal episode">⏭</button>
              <select id="tl-mode" title="Playhead mode">
                <option value="cum">Cumulative</option>
                <option value="win">Sliding window</option>
              </select>
              <select id="tl-width" title="Sliding window width" disabled>
                <option value="900">15 min</option><option value="3600">1 hour</option>
                <option value="21600" selected>6 hours</option><option value="86400">1 day</option>
                <option value="604800">7 days</option>
              </select>
              <select id="tl-speed" title="Playback speed">
                <option value="60">0.5×</option><option value="20" selected>1×</option><option value="6">3×</option>
              </select>
              <span class="ws-sep"></span>
              <button id="tl-peak" title="Zoom to selected episode" disabled>Zoom to peak</button>
              <button id="tl-all" title="Full time range">Whole period</button>
              <button id="tl-live" title="Turn playhead filter off">Playhead off</button>
              <span id="tl-at" class="ws-status"></span>
            </div>
            <div id="tl-wrap"><svg id="tl-svg"></svg><div id="tl-tip" class="tl-tip" hidden></div></div>
          </div>
          <div class="ws-report-host" id="ws-report" data-panel="report" hidden></div>
        </div>
      </section>
    </div>
    <div class="ws-vsplit" id="ws-vsplit" role="separator" aria-orientation="vertical" title="Drag to resize"></div>
    <aside class="ws-right" id="ws-inspector" aria-label="Node inspector"></aside>
  </div>
  <div class="ws-menu" id="ws-menu" hidden></div>
  <div class="ws-drawer" id="ws-drawer" hidden></div>
</div>"""
    return "\n".join([
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8"><meta name="color-scheme" content="dark"><meta name="darkreader-lock">',
        f'<meta name="voyager-report" content="{REPORT_VERSION}">',
        f"<title>{_e(title)} · Voyager Workstation</title>",
        f"<style>body{{margin:0;padding:0;background:#0b0e17}}.ws.ws-offline{{height:100vh}}{ws_css}</style>",
        "</head><body>",
        shell,
        f'<script type="application/json" id="ws-data">{json_for_script(meta)}</script>',
        f'<script type="application/json" id="ws-marks">{json_for_script(marked)}</script>',
        f'<script type="application/json" id="ws-snap">{json_for_script(snap)}</script>',
        f'<script type="application/json" id="ws-creds">{json_for_script(list(creds or []))}</script>',
        f"<script>{ws_js}</script>",
        "</body></html>",
    ]) + "\n"


def _write(path, text):
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")         # concurrent writers never share it
    tmp.write_text(text, encoding="utf-8", newline="\n")
    tmp.replace(path)


class _ProgressLog:
    """Rate-limited timestamped progress logger + live stage updater for long Incident report runs.
    Emits only counts, stage names, sheet names and timings (never raw values or credentials)."""

    def __init__(self, log=None, *, stage_prefix=""):
        self.log = log
        self.stage_prefix = stage_prefix
        self.t0 = time.perf_counter()
        self._last_pulse = 0.0

    def _stamp(self):
        return time.strftime("%H:%M:%S")

    def emit(self, msg, stage=None, done=None, total=None):
        from voyager import progress
        if stage is not None:
            progress.stage(self.stage_prefix + stage, done, total)
        if self.log:
            self.log(f"[{self._stamp()}] [incident] {msg}")

    def pulse(self, stage, msg, done=None, total=None, every_sec=5.0):
        from voyager import progress
        progress.stage(self.stage_prefix + stage, done, total)
        now = time.perf_counter()
        if self.log and now - self._last_pulse >= every_sec:
            self._last_pulse = now
            self.log(f"[{self._stamp()}] [incident] {msg}")

    def elapsed(self, since=None):
        return f"{time.perf_counter() - (self.t0 if since is None else since):.1f}s"

    def wrap_rows(self, sheet, rows, every_rows=25000, every_sec=5.0):
        t0 = time.perf_counter()
        last = t0
        n = 0
        self.emit(f"Workbook sheet '{sheet}': streaming rows...", stage=f"Incident report: workbook · {sheet}")
        for row in rows:
            n += 1
            if n % every_rows == 0:
                now = time.perf_counter()
                if now - last >= every_sec:
                    last = now
                    self.emit(f"Workbook sheet '{sheet}': {n:,} rows written ({now - t0:.1f}s)...",
                              stage=f"Incident report: workbook · {sheet} ({n:,} rows)")
            yield row
        self.emit(f"Workbook sheet '{sheet}': {n:,} rows ({time.perf_counter() - t0:.1f}s)")


def _make_plog(log):
    return log if isinstance(log, _ProgressLog) else _ProgressLog(log)


class Incident(Analyzer):
    name = "incident"
    title = "Incident report"
    outputs = ("incident_report.html", "incident_report.md", "incident_events.xlsx", "incident_facts.json")
    labels = {"incident_report.html": "Open incident report", "incident_report.md": "Incident report (Markdown)",
              "incident_events.xlsx": "Incident events (Excel)", "incident_facts.json": "Incident facts (JSON)"}
    automatic = True        # K1: every job that changes what it tells writes it again
    description = ("One report of the period: what happened (the most likely scenario and the answers), the "
                   "timeline and its episodes, each episode's card with its evidence, the credentials found, the "
                   "logons, indicators and actions")

    def open(self, con):
        """Keeps nothing at pull time: it reads the anomalies and auth analyzers' tables."""

    def ingest(self, con, run, event):
        return False

    def events(self, entities_dir):
        return iter(())

    def analyze(self, events, out_dir, options):
        ed = Path(options["entities_dir"])
        plog = _make_plog(options.get("log"))
        plog.emit("Starting incident report generation...", stage="Incident report: starting")
        auth_handoff = {}
        res, model, wins, lg_facts = prepare(ed, log=plog, auth_handoff=auth_handoff)
        title = options.get("title") or self.title
        out = Path(out_dir)
        from voyager import cred_seeds
        from voyager.analyzers.incident import creds as cr
        t_ren = time.perf_counter()
        plog.emit(f"Stage 5/7: rendering Markdown & HTML reports ({len(model['steps'])} steps, "
                  f"{len(model.get('creds') or [])} credentials)...",
                  stage="Incident report: rendering HTML/MD")
        # Y1: the rows the next step searches; Y2: a value mapped as a credential is in clear only in its row
        _write(ed / cred_seeds.FOUND, json.dumps([{"ref": r["n"], "value": r["value"], "verdict": r["verdict"],
                                                    "shape": r["shape"], "account": r["account"],
                                                    "fields": list(r.get("fields") or ()),
                                                    "cred_type": cr.cred_type(r["value"], r.get("fields") or (), r["verdict"])}
                                                   for r in model.get("creds") or []]))
        cmask = cred_seeds.masker(model["cred_seeds"], ed)
        pages = {}

        def render():
            """The report as the analysis ends: the workspace save calls it once the snapshot has added the alerts,
            behaviour and coverage to res (again if storing the proof fails), so the body stored with the generation
            is the final one (audit A1)."""
            pages["html"] = _outside(render_html(title, res, model), "<h2>Credentials found</h2>", "<h2", cmask)
            return body_of(pages["html"])

        from voyager.analyzers.incident import workspace
        plog.emit("Stage 6/7: running workspace deep analyzers & saving workspace...",
                  stage="Incident report: workspace analyzers")
        # spec R8: the workspace's one store, its live report; E(h): one generation, committed at once
        gen, saved = workspace.save(ed, res, model, render, title=title, log=plog, auth_projection=auth_handoff.pop("projection", None))
        _write(out / "incident_report.md", _outside(markdown(title, res, model), "\n## Credentials found", "\n## ",
                                                    cmask))
        _write(out / "incident_report.html", pages["html"])
        plog.emit(f"Stages 5-6/7 done in {plog.elapsed(t_ren)} (HTML {len(pages['html']):,} bytes)")
        t_wb = time.perf_counter()
        plog.emit("Stage 7/7: writing Excel workbook (incident_events.xlsx)...",
                  stage="Incident report: writing workbook")
        # E(h): written beside, moved into place whole, then marked as this generation's (an export of another
        # generation's workbook is refused, never served as this one's)
        tmp = out / "incident_events.xlsx.tmp"
        write_workbook(tmp, res, wins, ed, cmask, log=plog, snap=saved)
        os.replace(tmp, out / "incident_events.xlsx")
        if out.resolve() == Path(ed).resolve():
            workspace.mark_workbook(ed, gen, os.stat(out / "incident_events.xlsx"))
        plog.emit(f"Stage 7/7 done in {plog.elapsed(t_wb)}")
        write_facts(out, res, lg_facts)
        ep = model["episodes"]
        plog.emit(f"Incident report complete in {plog.elapsed()} "
                  f"({len(model['steps'])} steps, {len(ep['all'])} episodes, {len(wins)} windows, "
                  f"{res['logons']['analysis']['logons']:,} logons)",
                  stage="Incident report: done")
        return {"steps": len(model["steps"]), "episodes": len(ep["all"]),
                "start": ep["start"]["obj"]["f"]["id"] if ep["start"] else None,
                "indicators": len(model["indicators"]),
                "windows": len(wins), "logons": res["logons"]["analysis"]["logons"]}


def body_of(page):
    """The report's body as render_html wrote it (what the workspace's live report pane shows)."""
    return page[page.index("<body>") + len("<body>"):page.index("<script>")].strip()


def _outside(text, start, end, mask):
    """text through mask, but for its section from start to the next end (the Credentials found table)."""
    a = text.find(start)
    if a < 0:
        return mask(text)
    b = text.find(end, a + len(start))
    b = len(text) if b < 0 else b
    return mask(text[:a]) + text[a:b] + mask(text[b:])


def _prepare_auth(ed, seeds, plog, started, handoff):
    from voyager.analyzers.auth import FactCollector, report, store
    from voyager.analyzers.auth.replay import FailureReplay
    from voyager.analyzers.incident import coverage, logons, temporal

    projection = temporal._AuthProjection() if handoff is not None else None
    locks = temporal._AuthLockoutCollector()
    facts = FactCollector() if handoff is not None else None
    n_ev = 0
    auth_err = ""
    with FailureReplay() as replay:
        findings = logons.StreamingSteps(replay, seeds)
        acct_hr, times, src_hosts = {}, {}, set()

        def measured():
            nonlocal n_ev, auth_err
            stream = store.events(ed, observe=projection.observe if projection is not None else None, intern=False)
            try:
                while True:
                    try:
                        ev = next(stream)
                    except StopIteration:
                        break
                    except Exception as exc:  # noqa: BLE001 - preserve partial coverage from the auth reader
                        auth_err = f"Auth event read failed ({type(exc).__name__})"
                        break
                    locks.observe(ev)
                    n_ev += 1
                    if n_ev % 50000 == 0:
                        plog.pulse("Incident report: reading auth events",
                                   f"Stage 2/7: {n_ev:,} auth events loaded ({plog.elapsed(started)})...", done=n_ev)
                    if ev["kind"] == "logon":
                        findings.observe(ev)
                        if facts is not None:
                            facts.add(ev)
                        t, result = ev["t"], ev["result"]
                        if t is not None:
                            if ev.get("account"):
                                ak = str(ev["account"]).strip().lower()
                                hc = acct_hr.setdefault(ak, {}).setdefault(int(t // 3600) * 3600, [0, 0, 0])
                                hc[result != "success"] += 1
                                hc[2] += result == "locked"
                            times.setdefault(ev.get("sourcetype") or "", [[], []])[result != "success"].append(t)
                        for v in (ev.get("src_host"), ev.get("src_ip")):
                            if v and not re.fullmatch(r"[0-9.]+|.*:.*", v):
                                src_hosts.add(v)
                    yield ev

            finally:
                stream.close()

        lk_ctx = None

        def final_context():
            nonlocal lk_ctx
            lk_ctx = locks.finish()
            return lk_ctx

        an = report.analyse(measured(), lockout_ctx=final_context, ordered=True)
        steps, after = findings.finish(lk_ctx)
        auth_facts = facts.finish() if facts is not None else None
        if handoff is not None and not auth_err:
            handoff["projection"] = projection
    rows = logons.account_rows(an)
    data = {"analysis": an, "after": after, "rows": rows,
            "acct_hourly": {k: [[h, *c] for h, c in sorted(v.items())] for k, v in acct_hr.items()},
            "times": times, "src_hosts": sorted(src_hosts)}
    cov = coverage.make("logons", eligible=n_ev, scanned=n_ev, skipped=0, failed=int(bool(auth_err)),
                        found=len(steps), reason=auth_err)
    plog.emit(f"Stage 2/7 done in {plog.elapsed(started)}: {n_ev:,} auth events ({an['logons']:,} logons, "
              f"{len(rows):,} account/host rows)")
    return steps, cov, auth_facts, data


def prepare(ed, res=None, log=None, *, auth_handoff=None, memo=None):
    """(res, model, windows, optional auth facts); never hold the source auth events in memory.

    `memo` (storage compaction's parity check): a dict kept by the caller while the tables the anomaly scan and
    the window contents read (ent, ent_bin, pt, pt_bin, kind, kind_fam, anom_*) cannot change; both are read
    once into it and copied from it after. Every other stage is read afresh each time."""
    import copy
    from voyager.analyzers.anomalies import detect
    from voyager.analyzers.incident import network, window
    ed = Path(ed)
    plog = _make_plog(log)
    t1 = time.perf_counter()
    plog.emit("Stage 1/7: scanning anomalies & timeline series...", stage="Incident report: anomalies & timeline")
    if res is None and memo is not None:
        if "detect" not in memo:
            memo["detect"] = detect.analyse(ed)
        res = copy.deepcopy(memo["detect"])
    res = dict(res or detect.analyse(ed))
    net_f = network.findings(ed.parent)
    res["findings"] = list(res["findings"]) + net_f      # K3: the network analysis runs
    plog.emit(f"Stage 1/7 done in {plog.elapsed(t1)}: {len(res['findings']):,} findings "
              f"({len(net_f):,} from network runs), {len(res.get('hits') or []):,} matched hits, "
              f"{len(res.get('series') or {}):,} timeline sources")
    p0, p1 = (res.get("period") or [None, None])[:2]
    if p0 is None:                                  # no mapped values: the period the network runs cover (K5)
        ts = [t for f in res["findings"] for t in (f["t0"], f["t1"]) if t is not None]
        res["period"] = [min(ts), max(ts)] if ts else [None, None]
    # the logons & listener connections the auth analyzer kept at pull time
    from voyager.analyzers.incident import coverage
    splunk_cov = coverage.splunk_export_coverage(ed)
    t2 = time.perf_counter()
    plog.emit("Stage 2/7: loading authentication & logon events...", stage="Incident report: reading auth events")
    seeds = _seed_values(ed)
    logon_steps, logon_cov, auth_facts, logon_data = _prepare_auth(ed, seeds, plog, t2, auth_handoff)
    for i, f in enumerate(logon_steps):
        f["id"] = f"l{i + 1}"
        res["findings"].append(f)
    from voyager.analyzers.incident import kerberos as _kerb
    try:
        ka = _kerb.analyze_kerberos(ed)
        res["kerberos_analysis"] = ka
        for i, f in enumerate(_kerb.findings_as_steps(ka)):
            f["id"] = f"k{i + 1}"
            res["findings"].append(f)
    except Exception as exc:                             # noqa: BLE001 - surface explicit failure, never silent zero
        ka = _kerb.failed_result(exc)
        res["kerberos_analysis"] = ka
    det_cov = (res.get("coverage") or {}).get("detections")
    res["coverage"] = {
        "splunk_export": splunk_cov,
        "logons": logon_cov,
        "kerberos": ka.get("coverage") or coverage.make("kerberos", status="unobserved"),
        **({"detections": det_cov} if isinstance(det_cov, dict) else {}),
    }
    res["findings"].sort(key=lambda f: (f["t0"] if f["t0"] is not None else float("inf"),
                                        SEV_ORDER.get(f["sev"], 2), f["cat"], f["source"]))
    res["logons"] = logon_data

    t3 = time.perf_counter()
    plog.emit("Stage 3/7: building attack model & extracting credentials...", stage="Incident report: model & credentials")
    model = build(res, seeds)
    from voyager import cred_seeds
    model["cred_seeds"] = cred_seeds.credential_values(ed)                   # Y2, Y3
    wins = model["context"]
    plog.emit(f"Stage 3/7 done in {plog.elapsed(t3)}: {len(model['steps']):,} steps, "
              f"{len(model.get('creds') or []):,} credentials, {len(wins):,} anomalous windows")

    t4 = time.perf_counter()
    win_specs = [(w["f"]["id"], w["f"]["idx"], w["f"]["st"], w["f"]["t0"], w["f"]["t1"]) for w in wins]
    plog.emit(f"Stage 4/7: querying window drivers & event kinds across {len(win_specs):,} window(s)...",
              stage="Incident report: window drivers", done=0, total=len(win_specs))
    ckey = ("contents", tuple(win_specs), frozenset(seeds))
    if memo is not None and ckey in memo:
        res["windows"] = copy.deepcopy(memo[ckey])
    else:
        res["windows"] = window.contents(
            ed, win_specs, seeds,
            on_progress=lambda done, total: plog.pulse(
                "Incident report: window drivers",
                f"Stage 4/7: window drivers {done}/{total} ({plog.elapsed(t4)})...",
                done=done, total=total,
            ),
        )
        if memo is not None:
            memo[ckey] = copy.deepcopy(res["windows"])
    res["kinds"] = window.kinds(
        ed, win_specs,
        on_progress=lambda done, total: plog.pulse(
            "Incident report: window event kinds",
            f"Stage 4/7: window event kinds {done}/{total} ({plog.elapsed(t4)})...",
            done=done, total=total,
        ),
    )                                                                          # Z2
    from voyager.analyzers.incident import episodes
    model["episodes"] = episodes.build(res, model, seeds)                      # spec R5, R6: one episode model
    plog.emit(f"Stage 4/7 done in {plog.elapsed(t4)}: {len(model['episodes']['all']):,} episodes built")
    return res, model, wins, auth_facts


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


def _entity_rows(ed, cmask):
    """Spec R13: every entity the entity mapper pulled (mapper.db, the one store), summed over its pulls, the busiest
    first, with the sources it was seen in; values masked (cmask: a mapped password shows as its label)."""
    import sqlite3
    from voyager.analyzers.anomalies.report import utc
    from voyager.analyzers.incident import window
    db = Path(ed) / "mapper.db"
    if not db.is_file():
        return
    con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
    try:
        try:
            src = window._sources(con, ed)
            cur = con.execute("SELECT typ, min(val), sum(n), min(tmin), max(tmax), group_concat(DISTINCT run) FROM ent "
                              "GROUP BY typ, low ORDER BY sum(n) DESC, typ, low")
        except sqlite3.Error:
            return
        for typ, val, n, t0, t1, runs in cur:
            names = {(src.get(r) or ("", ""))[1] or (src.get(r) or ("", ""))[0] or r for r in (runs or "").split(",")}
            yield [typ, cmask(mask(str(val or ""))), int(n or 0), utc(t0), utc(t1), " | ".join(sorted(names))]
    finally:
        con.close()


ENTITY_COLS = ["type", "value", "events", "first_utc", "last_utc", "sources"]


def write_workbook(path, res, wins, ed, cmask=None, log=None, snap=None):
    """J2: one workbook: every finding, every matched event, every value of every anomalous window, every
    authentication event (streamed from the auth analyzer's store of the entities folder ed); O2: every entity the
    entity mapper pulled (spec R13) and every network run's findings; E(h): with the saved snapshot `snap`, every
    claim and the evidence that bears on it (the same W#/G# ids as the report)."""
    from voyager.analyzers.auth import store
    from voyager.analyzers.anomalies import report as an_report
    from voyager.analyzers.auth import report as auth_report
    from voyager.xlsx import write_xlsx
    from voyager.analyzers.incident import network
    plog = _make_plog(log)
    sheets = [
        ("Findings", an_report.FINDING_COLS, an_report._finding_rows(res["findings"])),
        ("Events", an_report.EVENT_COLS[:-1] + ["Masked event"], an_report._event_rows(res, display=_event_text)),
        ("Anomalous windows", WINDOW_COLS, _window_rows(res, wins)),
        # every authentication event with its raw text, masked (spec R4)
        ("Logon events", auth_report.EVENT_COLS + ["raw"],
         (auth_report.event_row(e) + [_event_text(e.get("raw"))]
          for e in store.events(ed))),
        # O2: the entities the mapper pulled (spec R13) and the network runs
        ("Entities", ENTITY_COLS, _entity_rows(ed, cmask or (lambda s: s))),
        ("Network findings", network.FINDING_COLS, network.finding_rows(ed.parent)),
    ]
    if snap and snap.get("claims"):
        from voyager.analyzers.incident import claims as cl
        sheets.append(("Claims", cl.XREF_COLS, cl.xref(snap["claims"], snap.get("witnesses"), snap.get("gaps"))))
    write_xlsx(path, [(name, cols, plog.wrap_rows(name, gen)) for name, cols, gen in sheets])


def write_facts(out, res, lg_facts):
    """J2: both analyzers' facts in one incident_facts.json, their evidence the incident workbook. `lg_facts`: the
    logon events' facts (auth.facts_of)."""
    from voyager.analyzers import facts as fx
    from voyager.analyzers.anomalies import report as an_report
    ents, rels = {}, []
    for es, rs in (an_report._facts(res), lg_facts):
        for e in es:
            ents.setdefault((e["kind"], e["id"]), e)
        rels += [dict(r, evidence="incident_events.xlsx") for r in rs]
    fx.write_facts(out, "incident", sorted(ents.values(), key=lambda e: (e["kind"], e["id"])), rels,
                   coverage=res.get("coverage"))


ANALYZER = Incident()
