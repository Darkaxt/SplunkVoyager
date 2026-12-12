"""The investigation workspace store (v2): one structured snapshot of the analysis in mapper.db feeding the
Maltego-style entity canvas, the video-editor timeline, the native focused attack report pane, and the
self-contained offline HTML export.

Security invariant (Y2/L2): no clear-text credential value is ever stored in the main snapshot ('snapshot').
Every string in 'snapshot' passes through mask(), cred_seeds.masker(), and _hider(). Clear-text credential
values live solely in the dedicated 'creds_clear' entry (rendered exclusively inside Credentials found) and
in the standalone report's Credentials found table.

Analyst marks of episodes as baseline/expected are stored per investigation in ws_baseline by a stable key
(rule|source|t0) that survives re-analysis and are reversible.
"""
import ipaddress
import json
import re
import sqlite3
import time
from pathlib import Path

VERSION = 2
SCHEMA = """
CREATE TABLE IF NOT EXISTS ws_snapshot (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS ws_baseline (key TEXT PRIMARY KEY, at REAL);
"""

_DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$", re.I)
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_HOST_RE = re.compile(r"^(?:[a-z][a-z0-9]*[-_]\d+|[a-z]{2,8}\d{1,3}|(?:srv|web|app|db|dc|mx|fw|gw|proxy|portal|sensor|vault|mail|backup|bastion|jump|node|host|vm)[a-z0-9_-]*)$", re.I)

_CHANGE_TRIGGER = {
    "timeline.new": "New source",
    "timeline.back": "Return after silence",
    "timeline.busy": "Busy window",
    "timeline.spike": "Activity spike",
    "timeline.volume": "Volume spike",
    "timeline.offhours": "Off-hours activity",
    "timeline.http": "HTTP error burst",
    "timeline.secret": "Secret-read spike",
    "timeline.size": "Oversized responses",
}


def _db(ed):
    from voyager import mapper_store
    return mapper_store.path(ed)


def _connect(ed, create=False):
    p = _db(ed)
    if not create and not p.is_file():
        return None
    con = sqlite3.connect(p, timeout=60)
    con.executescript(SCHEMA)
    return con


def episode_key(e):
    """What identifies an episode across analyses (its E number can change when an episode is added before it)."""
    f = e["obj"]["f"]
    return f"{f['rule']}|{e['source']}|{f['t0']}"


def _ent(k, shown):
    return {"typ": k[0], "value": shown}


def infer_type(value):
    """Infer a Maltego-style entity icon category for a free-text key entity value."""
    v = str(value or "").strip()
    if not v:
        return "keyword"
    try:
        ipaddress.ip_address(v)
        return "ip"
    except ValueError:
        pass
    low = v.lower()
    if low.startswith(("http://", "https://", "ftp://")) or ("/" in v and not v.startswith("\\")):
        return "url"
    if _EMAIL_RE.match(v):
        return "email"
    if "\\" in v:
        return "account"
    if _DOMAIN_RE.match(v):
        return "domain"
    if _HOST_RE.match(v):
        return "host"
    if " " in v or len(v) > 48:
        return "keyword"
    return "account"


def keys_named(value, low_keys):
    """The key entities a detection's value names: one value, or several joined (" | " for a finding shared by
    mapped values, " + " for a grouped pull), each compared whole."""
    return [v for v in (x.strip().lower() for x in str(value or "").replace(" + ", " | ").split(" | "))
            if v in low_keys]


_WIN_EVENTS = {
    "4624": "Windows logon succeeded",
    "4625": "Windows logon failed",
    "4634": "Windows logoff",
    "4648": "Explicit credential logon",
    "4672": "Special privileges assigned at logon",
    "4688": "Process created",
    "4697": "Service installed",
    "4698": "Scheduled task created",
    "4720": "User account created",
    "4728": "Added to global security group",
    "4732": "Added to local security group",
    "4756": "Added to universal security group",
    "4768": "Kerberos TGT requested",
    "4769": "Kerberos service ticket requested",
    "4776": "NTLM credential validation",
    "7045": "Windows service installed",
    "1": "Sysmon process created",
    "3": "Sysmon network connection",
}


def _short_proc(p):
    s = str(p or "").strip().strip("\"'")
    if not s:
        return ""
    return s.replace("\\", "/").rsplit("/", 1)[-1]


def _interpret_event(raw, host="", headline=""):
    """Turn a raw log record into a human-readable 1-line interpreted summary plus top canonical fields,
    using voyager.families so analysts never have to decipher raw XmlWinEventLog/JSON headers first."""
    from voyager import families
    s = str(raw or "").strip()
    if not s:
        return str(headline or ""), {}
    try:
        fam, got = families.read({"_raw": s})
    except Exception:
        fam, got = None, {}
    got = {k: str(v).strip() for k, v in (got or {}).items()
           if v not in (None, "", "-", "N/A", "0x0") and str(v).strip()}
    name = fam.name if fam is not None else ""
    fields = {}

    if name == "windows":
        eid = got.get("event_id", "")
        title = _WIN_EVENTS.get(eid, f"Windows Event {eid}" if eid else (headline or "Windows event"))
        subj = got.get("subject_account", "")
        if subj and got.get("subject_domain"):
            subj = f"{got['subject_domain']}\\{subj}"
        tgt = got.get("target_account", "")
        if tgt and got.get("target_domain"):
            tgt = f"{got['target_domain']}\\{tgt}"
        parts = [f"{title} (Event {eid})" if eid else title]
        if subj and tgt and subj.lower() != tgt.lower():
            parts.append(f"{subj} → {tgt}")
        elif tgt or subj:
            parts.append(f"account {tgt or subj}")
        if got.get("process"):
            proc = _short_proc(got["process"])
            parent = _short_proc(got.get("parent_process"))
            parts.append(f"via {parent} → {proc}" if parent else f"via {proc}")
        if got.get("command_line"):
            cmd = got["command_line"]
            parts.append(f'cmd: {cmd[:140]}{"…" if len(cmd) > 140 else ""}')
        if got.get("service"):
            parts.append(f"service {got['service']}")
        if got.get("src_ip"):
            parts.append(f"from {got['src_ip']}")
        if got.get("workstation"):
            parts.append(f"workstation {got['workstation']}")
        if got.get("object"):
            parts.append(f"object {got['object'][:80]}")
        for k in ("event_id", "subject_account", "target_account", "logon_type", "src_ip",
                  "process", "parent_process", "service", "ticket_encryption", "workstation"):
            if got.get(k):
                fields[k] = _short_proc(got[k]) if k in ("process", "parent_process") else got[k][:90]
        return " · ".join(parts), fields

    if name == "http":
        method = got.get("method", "HTTP")
        uri = got.get("uri", "/")
        q = got.get("query", "")
        full_uri = f"{uri}?{q}" if q else uri
        status = got.get("status", "")
        parts = [f"{method} {full_uri[:140]}{'…' if len(full_uri) > 140 else ''}"]
        if status:
            parts.append(f"HTTP {status}")
        if got.get("client_ip"):
            parts.append(f"from {got['client_ip']}")
        if got.get("user"):
            parts.append(f"user {got['user']}")
        if got.get("host"):
            parts.append(f"host {got['host']}")
        if got.get("bytes_out"):
            parts.append(f"{got['bytes_out']} B")
        for k in ("method", "status", "client_ip", "host", "user", "bytes_out", "action"):
            if got.get(k):
                fields[k] = got[k][:90]
        return " · ".join(parts), fields

    if name == "unix":
        prog = got.get("program", "unix")
        act = got.get("action", "")
        parts = [f"{prog} {act}".strip()]
        if got.get("user") or got.get("target_user"):
            u = got.get("user", "")
            tu = got.get("target_user", "")
            parts.append(f"{u} → {tu}" if (u and tu and u != tu) else (u or tu))
        if got.get("command"):
            cmd = got["command"]
            parts.append(f'cmd: {cmd[:140]}{"…" if len(cmd) > 140 else ""}')
        if got.get("src_ip"):
            parts.append(f"from {got['src_ip']}")
        for k in ("program", "action", "user", "target_user", "src_ip", "command"):
            if got.get(k):
                fields[k] = got[k][:100]
        return " · ".join(parts), fields

    if got:
        act = got.get("action") or got.get("operation") or got.get("op") or headline or name or "Event"
        parts = [str(act)]
        for k in ("user", "target_account", "subject_account", "src_ip", "dst_ip", "host", "url", "object",
                  "process", "command", "status", "signature", "category"):
            if got.get(k):
                v = got[k][:100]
                fields[k] = v
                if len(parts) < 5:
                    parts.append(f"{k}={v}")
        return " · ".join(parts), fields

    # Fallback when no family matched: headline + concise snippet
    clean = re.sub(r"\s+", " ", s)
    if headline and headline.lower() not in clean.lower():
        return f"{headline} · {clean[:150]}{'…' if len(clean) > 150 else ''}", {}
    return clean[:180] + ("…" if len(clean) > 180 else ""), {}


def _ep_headline(e, res):
    """A concise, plain-English headline telling the analyst what actually happened in episode e."""
    from voyager.analyzers.incident import episodes
    f = e["obj"]["f"]
    steps = episodes.steps_of(e)
    hosts = sorted({h for s in steps for h in s["hosts"]})
    if e["kind"] == "detection":
        title = f.get("title") or f.get("rule") or "Detection"
        if f.get("rule") == "ids.alert":
            sigs = [sig for sig in (e["obj"].get("sigs") or {}) if sig and sig != "(unreadable)"]
            sig = sigs[0] if sigs else (f.get("signature") or "")
            if sig:
                return f"IDS alert: {sig}"
        if e["creds"]:
            parts = []
            for r in e["creds"][:2]:
                acc = (r.get("account") or "").strip()
                parts.append(f"{r['n']} ({acc})" if acc else r["n"])
            more = f" +{len(e['creds']) - 2}" if len(e["creds"]) > 2 else ""
            return f"{title} — {', '.join(parts)}{more}"
        if hosts:
            more = f" +{len(hosts) - 1}" if len(hosts) > 1 else ""
            return f"{title} on {hosts[0]}{more}"
        return title

    trigger = _CHANGE_TRIGGER.get(f.get("rule"), f.get("title") or "Behaviour change")
    if f.get("rule") == "timeline.new" and "spike" in (f.get("title") or "").lower():
        trigger = "New source + spike"
    if e["inside"]:
        det_titles = list(dict.fromkeys(s["f"]["title"] for s in e["inside"]))
        shown = ", ".join(det_titles[:2]) + (f" +{len(det_titles) - 2}" if len(det_titles) > 2 else "")
        return f"{trigger} + {shown}"
    if isinstance(e.get("kinds"), list) and e["kinds"]:
        top = e["kinds"][0]
        fam = " · ".join(x for x in (top.get("fam"), top.get("action")) if x)
        if fam:
            return f"{trigger}: {fam}"
    c = (res.get("windows") or {}).get(f.get("id"))
    if c and c.get("drivers"):
        top_drv = c["drivers"][0]["value"]
        more = f" (+{len(c['drivers']) - 1})" if len(c["drivers"]) > 1 else ""
        return f"{trigger} driven by {top_drv}{more}"
    return f"{trigger} in {e['source']}"


def _ep_summary(e, res, amount_text):
    """A single crisp plain-English sentence contextualizing what occurred in episode e."""
    from voyager.analyzers.incident import episodes, story
    f = e["obj"]["f"]
    steps = episodes.steps_of(e)
    hosts = sorted({h for s in steps for h in s["hosts"]})
    if e["kind"] == "change":
        who = story._who(f)
        c = (res.get("windows") or {}).get(f.get("id"))
        bits = [f"{amount_text} for {who} in {e['source']}"]
        if f.get("rule") == "timeline.new":
            bits[0] += " (first time seen in this source)"
        elif f.get("rule") == "timeline.back":
            bits[0] += " (returned after silence)"
        elif f.get("rule") == "timeline.offhours":
            bits[0] += " (unusual hours of day)"
        elif f.get("rule") in ("timeline.spike", "timeline.volume"):
            bits[0] += " (sharp activity peak)"
        if isinstance(e.get("kinds"), list) and e["kinds"]:
            top = e["kinds"][0]
            fam = " · ".join(x for x in (top.get("fam"), top.get("action")) if x)
            flds = ", ".join(f"{k}={v}" for k, v in sorted((top.get("fields") or {}).items())[:3])
            if fam:
                bits.append(f"top activity {fam}" + (f" ({flds})" if flds else ""))
        if c and c.get("drivers"):
            drvs = ", ".join(f"{d['value']} ({d['inn']} in window)" for d in c["drivers"][:2])
            bits.append(f"driven by {drvs}")
        if e["inside"]:
            bits.append("includes " + ", ".join(dict.fromkeys(s["f"]["title"] for s in e["inside"])))
        return "; ".join(bits) + "."

    parts = [f"{amount_text} in {e['source']}"]
    if hosts:
        parts.append("on " + ", ".join(hosts[:3]) + (f" (+{len(hosts) - 3})" if len(hosts) > 3 else ""))
    if e["obj"]["patterns"]:
        g = e["obj"]["patterns"][0]
        n = g.get("distinct", len(g["items"]))
        sample = g["items"][0][0] if n == 1 else g["pattern"]
        where = f" {g['where']}" if g.get("where") else ""
        parts.append(f"matched {sample}{where}")
    elif f.get("detail"):
        parts.append(str(f["detail"]))
    return " · ".join(parts)


def _structured_kinds(e):
    """Structured semantic event kinds for an episode (or {'old': ...} for legacy pulls)."""
    if not e.get("kinds"):
        return []
    if isinstance(e["kinds"], dict):
        return {"old": [[t, raw] for t, raw in (e["kinds"].get("old") or [])]}
    out = []
    for k in e["kinds"]:
        early = k.get("t") is not None and e.get("t") is not None and k["t"] < e["t"]
        out.append({
            "n": int(k.get("n") or 0),
            "first": k.get("first"),
            "last": k.get("last"),
            "sig": str(k.get("sig") or ""),
            "fam": str(k.get("fam") or ""),
            "action": str(k.get("action") or ""),
            "role": str(k.get("role") or ""),
            "fields": {str(fk): str(fv) for fk, fv in sorted((k.get("fields") or {}).items())},
            "raw": str(k.get("raw") or ""),
            "t": k.get("t"),
            "early": bool(early),
        })
    return out


def _structured_detections(e):
    """Structured detections inside an episode (deduplicated recurring rules, keeping full pattern evidence)."""
    from voyager.analyzers import incident as inc
    from voyager.analyzers.incident import episodes
    steps = episodes.steps_of(e)
    seen = {}
    for s in steps:
        seen.setdefault((s["f"]["rule"], s["f"]["source"]), []).append(s)
    out = []
    for same in seen.values():
        s0 = same[0]
        f = s0["f"]
        pats = []
        for g in s0["patterns"]:
            n = g.get("distinct", len(g["items"]))
            pats.append({
                "pattern": g["pattern"],
                "where": g.get("where") or "",
                "count": int(g["count"]),
                "first": g.get("first"),
                "distinct": int(n),
                "example": bool(g.get("example")),
                "items": [[p, int(c), t] for p, c, t in g["items"]],
            })
        rec = None
        if len(same) > 1:
            rec = {
                "more": len(same) - 1,
                "t0": same[1]["f"]["t0"],
                "t1": max(x["f"]["t1"] or x["f"]["t0"] for x in same),
                "events": sum(int(x["f"]["count"]) for x in same[1:]),
            }
        out.append({
            "id": f.get("id") or "",
            "rule": f["rule"],
            "title": f["title"],
            "phase": s0["phase"],
            "phase_label": inc._phase(s0),
            "sev": f.get("sev") or "low",
            "amount": inc._amount(f),
            "t0": f.get("t0"),
            "t1": f.get("t1"),
            "hosts": list(s0["hosts"]),
            "detail": str(f.get("detail") or ""),
            "map_href": inc._map_href(f) if inc._has_map(s0) else "",
            "payloads_count": int(s0.get("payloads") or 0),
            "patterns": pats,
            "recurring": rec,
        })
    return out


def _all_indicators(res, model, ep):
    """Indicators from BOTH detections and change episodes (drivers & first-seen values), grouped by
    (episodes, type), so change-only pivots (like vault · audit) are never omitted."""
    from voyager.analyzers import incident as inc
    by = {}

    def add(typ, val, ep_id, t0, t1):
        k = (typ, str(val))
        d = by.setdefault(k, {"eps": set(), "ts": []})
        d["eps"].add(ep_id)
        for t in (t0, t1):
            if t is not None:
                d["ts"].append(t)

    for s in model["steps"]:
        en = s.get("n")
        if not en:
            continue
        for (typ, val), ts in s["ents"].items():
            for t in ts or [s["f"].get("t0")]:
                add(typ, val, en, t, None)
    for e in ep["all"]:
        if e["kind"] != "change":
            continue
        for k, shown in e["ents"].items():
            if k in e["linkable"] or k in e["drivers"]:
                add(k[0], shown, e["n"], e["t"], e["t1"])

    groups = {}
    for (typ, v), d in by.items():
        eps = tuple(sorted(d["eps"], key=inc._natural))
        g = groups.setdefault((eps, typ), [None, None, []])
        for t in d["ts"]:
            g[0] = t if g[0] is None or t < g[0] else g[0]
            g[1] = t if g[1] is None or t > g[1] else g[1]
        g[2].append(v)
    rows = []
    for (eps, typ), (a, b, vs) in groups.items():
        rows.append({
            "episodes": list(eps),
            "typ": typ,
            "first": a,
            "last": b,
            "values": sorted(vs, key=inc._natural),
        })
    return sorted(rows, key=lambda r: (r["first"] is None, r["first"] or 0, r["episodes"], r["typ"]))


def _structured_actions(model):
    """Kill-chain ordered recommended actions with explicit episode IDs and hosts so the UI can filter out
    baseline/marked noise dynamically."""
    from voyager.analyzers import incident as inc
    out = []
    for p in model["phases"]:
        eps = list(dict.fromkeys(str(s["n"]) for s in p["steps"] if "n" in s))
        hosts = sorted({h for s in p["steps"] for h in s["hosts"]})
        out.append({
            "phase": p["key"],
            "label": p["label"],
            "tech": p["tech"],
            "episodes": eps,
            "hosts": hosts,
            "text": p["action"],
        })
    if model["context"]:
        eps = list(dict.fromkeys(str(s["n"]) for s in model["context"] if "n" in s))
        out.append({
            "phase": "follow",
            "label": inc.PHASE["follow"][1],
            "tech": "",
            "episodes": eps,
            "hosts": [],
            "text": (inc.PHASE["follow"][3].replace("the steps above", "the detections above")
                     if model["steps"] else "Confirm whether they are expected changes."),
        })
    return out


def _structured_answers(res, model, ep):
    """Structured Forest-level executive answers (How it started, Commands, Credentials, Logons, Exfil, IDS)."""
    from voyager.analyzers import incident as inc
    steps = model["steps"]
    lg = res.get("logons")
    ids = [x for x in steps if x["f"]["rule"] == "ids.alert"]
    found = [x for x in steps if x not in ids]
    cmds = [x for x in found if x["phase"] in ("execution", "persistence")]
    creds = [x for x in found if x["phase"] == "credentials" or inc.cred_kinds([x])]
    exfil = [x for x in found if x["phase"] == "exfil"]

    ep_map = {
        "How it started": [ep["start"]["n"]] if ep.get("start") else [],
        "Commands": list(dict.fromkeys(s["n"] for s in cmds if "n" in s)),
        "Credentials in clear": list(dict.fromkeys(s["n"] for s in creds if "n" in s)),
        "Logons": list(dict.fromkeys(s["n"] for s in steps if s["f"].get("cat") == "logon" and "n" in s)),
        "Data taken out": list(dict.fromkeys(s["n"] for s in exfil if "n" in s)),
        "IDS alerts": list(dict.fromkeys(s["n"] for s in ids if "n" in s)),
    }
    sev_map = {
        "How it started": "info",
        "Commands": "high",
        "Credentials in clear": "high",
        "Logons": "warn" if (lg and lg.get("after")) else "info",
        "Data taken out": "high",
        "IDS alerts": "warn",
        "Not seen": "muted",
        "Result": "muted",
    }
    out = []
    for label, text in inc.summary(res, model):
        out.append({
            "key": label.lower().replace(" ", "_"),
            "label": label,
            "text": text,
            "episodes": ep_map.get(label, []),
            "sev": sev_map.get(label, "info"),
        })
    return out


def _cred_excerpt(raw, value, limit=280):
    """Focused single-line snippet centered around value in raw so analysts can verify why it was matched."""
    s = re.sub(r"\s+", " ", str(raw or "")).strip()
    if len(s) <= limit:
        return s
    pos = s.find(value) if value else -1
    if pos < 0 and value:
        pos = s.lower().find(value.lower())
    if pos < 0:
        return s[:limit - 1] + "…"
    half = max(40, (limit - len(value)) // 2)
    a = max(0, pos - half)
    b = min(len(s), pos + len(value) + half)
    return ("…" if a > 0 else "") + s[a:b] + ("…" if b < len(s) else "")


def creds_payload(model, res=None):
    """Structured Credentials found rows (the ONLY payload that carries clear-text credential values)."""
    from voyager.analyzers import incident as inc
    from voyager.analyzers.incident import creds as cr
    hits = (res or {}).get("hits") or []
    out = []
    for r in model.get("creds") or []:
        raw_ref = "; ".join(x for x in [inc._rows_text(r["hits"])] +
                            [f"network run {j} (credentials.jsonl)" for j in r["runs"]] if x)
        samples, seen_snip = [], set()
        val = inc.cred_value(r)
        for idx in sorted(r.get("hits") or ()):
            if len(samples) >= 5 or not (0 <= idx < len(hits)):
                continue
            h = hits[idx]
            snip = _cred_excerpt(h.get("raw") or "", r.get("value") or "")
            if not snip or snip in seen_snip:
                continue
            seen_snip.add(snip)
            src = " · ".join(x for x in (h.get("idx"), h.get("st")) if x)
            samples.append([h.get("t"), h.get("host") or "", src, snip])
        out.append({
            "ref": r["n"],
            "cred_type": cr.cred_type(r.get("value") or "", r.get("fields") or (), r.get("verdict") or ""),
            "value": val,
            "verdict": r["verdict"],
            "why": r["why"],
            "shape": r["shape"],
            "account": r["account"] or "not named",
            "fields": list(r["fields"]),
            "channels": [inc._DISCLOSED_CELL[c] for c in r["channels"]],
            "sources": list(r["sources"]),
            "hosts": sorted(r["hosts"]),
            "t0": r["t0"],
            "t1": r["t1"],
            "events": int(r["events"]),
            "steps": list(dict.fromkeys(str(s["n"]) for s in r["steps"] if "n" in s)),
            "raw": raw_ref,
            "samples": samples,
        })
    return out


def _sources_graph(res, out_eps, ents, http_analysis):
    """Build first-class Log Source nodes (index · sourcetype) and their exact relationships to key entities,
    discovered signal entities, episodes, and HTTP payload matches so the Maltego canvas can represent the
    full log-source topology."""
    sev_rank = {"high": 0, "medium": 1, "low": 2}
    by = {}

    def ensure(name):
        s = str(name or "").strip()
        if not s:
            return None
        d = by.get(s)
        if d is None:
            idx, sep, st = s.partition(" · ")
            d = by[s] = {
                "name": s,
                "index": idx if sep else "",
                "sourcetype": st if sep else s,
                "events": 0,
                "peak": 0,
                "key_entities": [],
                "entities": [],
                "episodes": [],
                "sev": "low",
                "http_matches": 0,
                "first_t": None,
                "last_t": None,
            }
        return d

    for src, pts in (res.get("series") or {}).items():
        d = ensure(src)
        if d is None:
            continue
        for t, n in pts or []:
            ni = int(n or 0)
            d["events"] += ni
            if ni > d["peak"]:
                d["peak"] = ni
            if ni > 0 and t is not None:
                ti = int(t)
                d["first_t"] = ti if d["first_t"] is None else min(d["first_t"], ti)
                d["last_t"] = ti if d["last_t"] is None else max(d["last_t"], ti)

    for e in out_eps:
        d = ensure(e.get("source"))
        if d is None:
            continue
        if e["id"] not in d["episodes"]:
            d["episodes"].append(e["id"])
        if d["events"] == 0 and e.get("count"):
            d["events"] += int(e["count"])
        if sev_rank.get(e.get("sev"), 2) < sev_rank.get(d["sev"], 2):
            d["sev"] = e["sev"]
        for k in e.get("key_entities") or []:
            if k not in d["key_entities"]:
                d["key_entities"].append(k)
        for ent in e.get("ents") or []:
            v = ent.get("value")
            if v and (ent.get("linkable") or ent.get("driver")) and v not in d["entities"]:
                d["entities"].append(v)
        if e.get("t") is not None:
            d["first_t"] = e["t"] if d["first_t"] is None else min(d["first_t"], e["t"])
        t1 = e.get("t1") if e.get("t1") is not None else e.get("t")
        if t1 is not None:
            d["last_t"] = t1 if d["last_t"] is None else max(d["last_t"], t1)

    for ent in ents.values():
        for src in ent.get("sources") or []:
            d = ensure(src)
            if d is None:
                continue
            target_list = d["key_entities"] if ent.get("key") else d["entities"]
            if ent["value"] not in target_list:
                target_list.append(ent["value"])

    for hit in (http_analysis or {}).get("items") or []:
        for src in hit.get("log_sources") or [hit.get("log_source")]:
            d = ensure(src)
            if d is None:
                continue
            d["http_matches"] += 1
            if sev_rank.get(hit.get("sev"), 2) < sev_rank.get(d["sev"], 2):
                d["sev"] = hit["sev"]

    rows = sorted(by.values(), key=lambda x: (
        sev_rank.get(x["sev"], 2), -len(x["episodes"]), -x["http_matches"], -x["events"], x["name"]
    ))
    for i, r in enumerate(rows, 1):
        r["id"] = f"S{i}"
    return rows


def _build_relations(out_eps, raw_creds, cred_key_map, logon_rows, http_analysis, keys, label_to_cred=None):
    """Build direct semantic Entity -> Entity links (with severity, episodes, sources, and User <-> Password
    hard identity links) so detected events render as severity-colored links rather than extra graph nodes."""
    sev_rank = {"high": 0, "medium": 1, "low": 2}
    key_low = {k.lower(): k for k in (keys or ())}
    cred_key_map = cred_key_map or {}
    label_to_cred = label_to_cred or {}
    by_key = {}

    def norm_typ(t, val):
        t = str(t or "").strip().lower()
        if t in ("key", ""):
            return infer_type(val)
        if t in ("user", "username", "acct"):
            return "account"
        if t in ("ip_address", "client_ip", "src_ip"):
            return "ip"
        if t in ("site", "computer", "server"):
            return "host"
        return t

    def add_rel(ft, fv, tt, tv, label, cat, sev="low", *, hard=False, relevant=True,
                ep_id=None, ep_ids=None, source=None, sources=None, count=1, t0=None, t1=None, summary=""):
        fv, tv = str(fv or "").strip(), str(tv or "").strip()
        if not fv or not tv or fv.lower() == tv.lower():
            return
        if fv in ("(unknown host)", "not named", "-") or tv in ("(unknown host)", "not named", "-"):
            return
        if ft != "source" and fv.lower() in label_to_cred:
            fv = label_to_cred[fv.lower()]
            ft = "cred_key"
        if tt != "source" and tv.lower() in label_to_cred:
            tv = label_to_cred[tv.lower()]
            tt = "cred_key"
        if ft != "source" and fv.lower() in cred_key_map:
            fv = cred_key_map[fv.lower()]
            ft = "cred_key"
        if tt != "source" and tv.lower() in cred_key_map:
            tv = cred_key_map[tv.lower()]
            tt = "cred_key"
        ft = "cred_key" if ft == "cred_key" else norm_typ(ft, fv)
        tt = "cred_key" if tt == "cred_key" else norm_typ(tt, tv)
        if fv.lower() == tv.lower():
            return
        # Canonicalize mapped key entity casing
        if ft not in ("source", "cred", "cred_key") and fv.lower() in key_low:
            fv = key_low[fv.lower()]
        if tt not in ("source", "cred", "cred_key") and tv.lower() in key_low:
            tv = key_low[tv.lower()]
        # Merge identical (from, to, cat, short_label) links across episodes
        short_lbl = str(label or cat).strip()[:64]
        k = (ft, fv.lower(), tt, tv.lower(), cat, short_lbl.lower())
        r = by_key.get(k)
        if r is None:
            r = by_key[k] = {
                "from_typ": ft, "from_val": fv, "to_typ": tt, "to_val": tv,
                "label": short_lbl, "cat": cat, "sev": sev, "hard": bool(hard),
                "relevant": bool(relevant), "episodes": [], "sources": [],
                "count": 0, "t0": None, "t1": None, "summary": str(summary or ""),
            }
        else:
            if sev_rank.get(sev, 2) < sev_rank.get(r["sev"], 2):
                r["sev"] = sev
            if hard:
                r["hard"] = True
            if relevant:
                r["relevant"] = True
            if summary and not r["summary"]:
                r["summary"] = str(summary)
        r["count"] += max(1, int(count or 1))
        for eid in ([ep_id] if ep_id else []) + list(ep_ids or []):
            if eid and eid not in r["episodes"]:
                r["episodes"].append(eid)
        for src_name in ([source] if source else []) + list(sources or []):
            if src_name and src_name not in r["sources"]:
                r["sources"].append(src_name)
        if t0 is not None:
            r["t0"] = t0 if r["t0"] is None else min(r["t0"], t0)
        end_t = t1 if t1 is not None else t0
        if end_t is not None:
            r["t1"] = end_t if r["t1"] is None else max(r["t1"], end_t)

    # 1. User <-> Password HARD links (only when password is a mapped key entity; ZERO K## nodes on the graph!)
    #    For unmapped clear credentials with a named account + host, link Host -> Account directly without any K## node.
    from voyager.analyzers.incident import creds as cr
    for r in raw_creds or []:
        is_clear = r.get("verdict") == cr.CLEAR
        val = str(r.get("value") or "").strip()
        mapped_key = cred_key_map.get(val.lower())
        acc = (r.get("account") or "").strip()
        has_acc = bool(acc and acc.lower() != "not named")
        eps = list(dict.fromkeys(str(s["n"]) for s in (r.get("steps") or []) if "n" in s))
        srcs = list(r.get("sources") or [])
        hosts = sorted(r.get("hosts") or ())
        if mapped_key:
            if has_acc:
                add_rel("account", acc, "cred_key", mapped_key, "password", "user_cred",
                        "high" if is_clear else "low", hard=True, relevant=is_clear,
                        ep_ids=eps, sources=srcs,
                        count=r.get("events", 1), t0=r.get("t0"), t1=r.get("t1"),
                        summary=f"Hard credential link: mapped password belongs to account {acc}")
            for host in hosts:
                add_rel("host", host, "cred_key", mapped_key,
                        "Credential in clear" if is_clear else f"Credential ({r['verdict']})",
                        "cred", "high" if is_clear else "low", relevant=is_clear,
                        ep_ids=eps, sources=srcs,
                        count=r.get("events", 1), t0=r.get("t0"), t1=r.get("t1"),
                        summary=f"Disclosed credential ({r['verdict']}) seen on {host}")
            if not hosts and srcs:
                add_rel("source", srcs[0], "cred_key", mapped_key,
                        "Credential in clear" if is_clear else f"Credential ({r['verdict']})",
                        "cred", "high" if is_clear else "low", relevant=is_clear,
                        ep_ids=eps, sources=srcs,
                        count=r.get("events", 1), t0=r.get("t0"), t1=r.get("t1"),
                        summary=f"Disclosed credential ({r['verdict']}) seen in {srcs[0]}")
        elif is_clear and has_acc:
            for host in hosts:
                add_rel("host", host, "account", acc, "Credential in clear", "cred", "high",
                        relevant=True, ep_ids=eps, sources=srcs,
                        count=r.get("events", 1), t0=r.get("t0"), t1=r.get("t1"),
                        summary=f"Clear-text credential for account {acc} disclosed on {host}")
            if not hosts and srcs:
                add_rel("source", srcs[0], "account", acc, "Credential in clear", "cred", "high",
                        relevant=True, ep_ids=eps, sources=srcs,
                        count=r.get("events", 1), t0=r.get("t0"), t1=r.get("t1"),
                        summary=f"Clear-text credential for account {acc} disclosed in {srcs[0]}")

    # 2. HTTP & Network Payload Analyzer attack links (Source IP -> Target Site)
    for it in (http_analysis or {}).get("items") or []:
        stage = it.get("stage") or "probing"
        cat_lbl = it.get("category_label") or it.get("category") or "HTTP attack"
        lbl = f"{cat_lbl} ({stage})"
        rel_flag = stage != "probing"
        site = (it.get("site") or "").strip()
        ips = list(it.get("source_ips") or [])
        if not ips:
            # Fall back to IP key entity if the HTTP log omitted client_ip
            ips = [k for k in (keys or ()) if infer_type(k) == "ip"][:1]
        ep_list = list(it.get("episodes") or [])
        src_list = list(it.get("log_sources") or ([it.get("log_source")] if it.get("log_source") else []))
        src0 = src_list[0] if src_list else ""
        if ips and site and site != "(unknown host)":
            for ip in ips[:6]:
                add_rel("ip", ip, "host", site, lbl, "http", it.get("sev") or "medium",
                        relevant=rel_flag, ep_ids=ep_list, sources=src_list,
                        count=it.get("requests", 1), t0=it.get("t0"), t1=it.get("t1"),
                        summary=it.get("summary") or f"{lbl} on {site}{it.get('uri_path') or ''}")
        elif site and site != "(unknown host)" and src0:
            add_rel("source", src0, "host", site, lbl, "http", it.get("sev") or "medium",
                    relevant=rel_flag, ep_ids=ep_list, sources=src_list,
                    count=it.get("requests", 1), t0=it.get("t0"), t1=it.get("t1"),
                    summary=it.get("summary") or f"{lbl} on {site}")

    # 3. Detected Episodes -> Direct Entity-to-Entity severity links
    for ep in out_eps:
        is_base = ep.get("state") == "base"
        is_rel = (not is_base) and (ep.get("state") == "chain" or ep.get("group") is not None
                                    or ep.get("sev") == "high" or bool(ep.get("creds")))
        eid = ep["id"]
        src = ep.get("source") or ""
        sev = ep.get("sev") or "low"
        # Concise link label (prefer detection title over long headline)
        dets = ep.get("detections") or []
        short_lbl = dets[0] if dets else (ep.get("headline") or ep.get("what") or "Activity")
        if len(dets) > 1:
            short_lbl = f"{dets[0]} (+{len(dets) - 1})"
        emitted = 0

        # 3a. Direct semantic pairs from interpreted event fields
        seen_pairs = set()
        for ev in (ep.get("events") or [])[:40]:
            flds = ev[4] if len(ev) > 4 and isinstance(ev[4], dict) else {}
            ev_host = ev[1] or (ep.get("hosts") or [""])[0]
            subj = flds.get("subject_account") or flds.get("user") or ""
            tgt = flds.get("target_account") or flds.get("target_user") or ""
            sip = flds.get("src_ip") or flds.get("client_ip") or ""
            if subj and tgt and subj.lower() != tgt.lower():
                pair = ("account", subj.lower(), "account", tgt.lower())
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    add_rel("account", subj, "account", tgt, short_lbl, "detection", sev,
                            relevant=is_rel, ep_id=eid, source=src, count=1, t0=ev[0] or ep["t"], t1=ep["t1"],
                            summary=ev[3] if len(ev) > 3 else ep["summary"])
                    emitted += 1
            if sip and ev_host and sip.lower() != ev_host.lower():
                pair = ("ip", sip.lower(), "host", ev_host.lower())
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    add_rel("ip", sip, "host", ev_host, short_lbl, "detection", sev,
                            relevant=is_rel, ep_id=eid, source=src, count=1, t0=ev[0] or ep["t"], t1=ep["t1"],
                            summary=ev[3] if len(ev) > 3 else ep["summary"])
                    emitted += 1
            elif (tgt or subj) and ev_host:
                acct = tgt or subj
                pair = ("account", acct.lower(), "host", ev_host.lower())
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    add_rel("account", acct, "host", ev_host, short_lbl, "detection", sev,
                            relevant=is_rel, ep_id=eid, source=src, count=1, t0=ev[0] or ep["t"], t1=ep["t1"],
                            summary=ev[3] if len(ev) > 3 else ep["summary"])
                    emitted += 1

        # 3b. Episode-level entity relations (exfil/download, key -> host, key -> driver)
        ep_keys = list(ep.get("key_entities") or [])
        ep_hosts = list(ep.get("hosts") or [])
        ep_ents = [x for x in (ep.get("ents") or []) if x.get("linkable") or x.get("driver")]
        is_outbound = any(d.get("phase") in ("exfil", "c2") for d in (ep.get("det_items") or [])) or \
            any(w in short_lbl.lower() for w in ("upload", "exfil", "download", "dump", "archive", "reverse shell"))

        if is_outbound and ep_hosts:
            remote_ents = [x for x in ep_ents if x.get("typ") in ("ip", "url", "domain")
                           and x["value"].lower() not in {h.lower() for h in ep_hosts}][:4]
            for h in ep_hosts[:3]:
                for re_ent in remote_ents:
                    add_rel("host", h, re_ent["typ"], re_ent["value"], short_lbl, "exfil", sev,
                            relevant=is_rel, ep_id=eid, source=src, count=ep.get("count", 1),
                            t0=ep["t"], t1=ep["t1"], summary=ep.get("summary") or "")
                    emitted += 1

        ep_cat = "detection" if dets else ("change" if ep["kind"] == "change" else "detection")
        if emitted == 0 and ep_keys and ep_hosts:
            for k in ep_keys[:2]:
                for h in ep_hosts[:4]:
                    if k.lower() != h.lower():
                        add_rel(infer_type(k), k, "host", h, short_lbl,
                                ep_cat, sev,
                                relevant=is_rel, ep_id=eid, source=src, count=ep.get("count", 1),
                                t0=ep["t"], t1=ep["t1"], summary=ep.get("summary") or "")
                        emitted += 1

        if emitted == 0 and ep_keys and ep_ents:
            for k in ep_keys[:2]:
                for ent in ep_ents[:3]:
                    if k.lower() != ent["value"].lower():
                        add_rel(infer_type(k), k, ent["typ"], ent["value"], short_lbl,
                                ep_cat, sev,
                                relevant=is_rel, ep_id=eid, source=src, count=ep.get("count", 1),
                                t0=ep["t"], t1=ep["t1"], summary=ep.get("summary") or "")
                        emitted += 1

        # 3c. Source-level change fallback (spike / new source on one entity -> Log Source node)
        if emitted == 0 and not ep.get("creds") and src:
            actor_t, actor_v = None, None
            if ep_keys:
                actor_t, actor_v = infer_type(ep_keys[0]), ep_keys[0]
            elif ep_hosts:
                actor_t, actor_v = "host", ep_hosts[0]
            elif ep_ents:
                actor_t, actor_v = ep_ents[0]["typ"], ep_ents[0]["value"]
            if actor_v:
                add_rel(actor_t, actor_v, "source", src, short_lbl,
                        ep_cat, sev,
                        relevant=is_rel, ep_id=eid, source=src, count=ep.get("count", 1),
                        t0=ep["t"], t1=ep["t1"], summary=ep.get("summary") or "")

    # 4. Structured Logons (Account -> Host when notable)
    for row in logon_rows or []:
        acc, host = row.get("account") or "", row.get("host") or ""
        ok, bad, lk = int(row.get("ok") or 0), int(row.get("bad") or 0), int(row.get("locked") or 0)
        if not acc or not host:
            continue
        notable = bad >= 3 or lk > 0 or bool(row.get("after_lock")) or (ok > 0 and bad > 0)
        if not notable:
            continue
        sev = "high" if (row.get("after_lock") or (ok > 0 and bad >= 5)) else ("medium" if bad >= 3 else "low")
        bits = []
        if bad:
            bits.append(f"{bad} failed")
        if ok:
            bits.append(f"{ok} OK")
        if lk:
            bits.append("locked")
        add_rel("account", acc, "host", host, "Logon (" + ", ".join(bits) + ")", "logon", sev,
                relevant=(sev in ("high", "medium")), source=row.get("sources") or "",
                count=ok + bad, t0=row.get("t0"), t1=row.get("t1"),
                summary=f"{acc} on {host}: {', '.join(bits)}")

    rows = sorted(by_key.values(), key=lambda x: (
        not x["hard"], sev_rank.get(x["sev"], 2), not x["relevant"], -x["count"], x["t0"] is None, x["t0"] or 0
    ))
    for i, r in enumerate(rows, 1):
        r["id"] = f"R{i}"
    return rows


def snapshot(res, model, title=None, ed=None):
    """The workspace's complete structured data of one analysis (not yet masked; save() masks every string)."""
    from voyager import cred_seeds
    from voyager.analyzers import incident as inc
    from voyager.analyzers.incident import creds as cr, episodes, story
    ep = inc.episodes_of(res, model)
    group = {id(e): i for i, g in enumerate(ep["groups"]) for e in g}
    out_eps, links, ents = [], [], {}
    cred_seed_vals = [str(v).strip() for v in (model.get("cred_seeds") or ()) if str(v).strip()]
    cred_seed_low = {v.lower(): v for v in cred_seed_vals}
    # detect.py replaces mapped credential seeds in res["keys"] with "password of <user> (K##)" / "password K##"
    # for the standalone report; resolve them back to the real mapped password strings for the Maltego canvas so
    # they render as concrete password entities with hard User <-> Password links instead of K## placeholders.
    label_to_cred = {}
    for v in cred_seed_vals:
        if ed is not None:
            lbl_ed = cred_seeds.label(v, ed).lower()
            if lbl_ed != "a password found in clear":
                label_to_cred[lbl_ed] = v
    for r in model.get("creds") or []:
        rv = str(r.get("value") or "").strip()
        real_v = cred_seed_low.get(rv.lower())
        if not real_v:
            continue
        acc = (r.get("account") or "").strip()
        ref = (r.get("n") or "").strip()
        if acc and ref:
            label_to_cred[f"password of {acc} ({ref})".lower()] = real_v
        if acc:
            label_to_cred[f"password of {acc}".lower()] = real_v
        if ref:
            label_to_cred[f"password {ref}".lower()] = real_v

    keys, seen_keys = [], set()
    for raw_k in (res.get("keys") or model.get("keys") or ()):
        ks = str(raw_k).strip()
        if not ks or ks.lower() == "a password found in clear":
            continue
        real = label_to_cred.get(ks.lower(), ks)
        if real.lower() not in seen_keys:
            seen_keys.add(real.lower())
            keys.append(real)
    for v in cred_seed_vals:
        if v.lower() not in seen_keys:
            seen_keys.add(v.lower())
            keys.append(v)

    for k in keys:
        ents[("key", k.lower())] = {
            "typ": "key", "kind": "cred" if k.lower() in cred_seed_low else infer_type(k), "value": k, "key": True,
            "episodes": [], "drivers": [], "sources": [], "first_t": None, "last_t": None, "sev": "low", "count": 0,
        }
    key_lookup = {k.lower(): k.lower() for k in keys}
    for lbl, real_v in label_to_cred.items():
        if real_v.lower() in key_lookup:
            key_lookup[lbl] = real_v.lower()
    low_keys = set(key_lookup)
    sev_rank = {"high": 0, "medium": 1, "low": 2}

    def touch_ent(x, e, count_add=0):
        if e["n"] not in x["episodes"]:
            x["episodes"].append(e["n"])
        if e["source"] and e["source"] not in x["sources"]:
            x["sources"].append(e["source"])
        if e["t"] is not None:
            x["first_t"] = e["t"] if x["first_t"] is None else min(x["first_t"], e["t"])
        t1 = e["t1"] if e["t1"] is not None else e["t"]
        if t1 is not None:
            x["last_t"] = t1 if x["last_t"] is None else max(x["last_t"], t1)
        if sev_rank.get(e["sev"], 2) < sev_rank.get(x["sev"], 2):
            x["sev"] = e["sev"]
        x["count"] += int(count_add or 0)

    for e in ep["all"]:
        f = e["obj"]["f"]
        steps = episodes.steps_of(e)
        hosts = sorted({h for s in steps for h in s["hosts"]})
        mine = []
        c = (res.get("windows") or {}).get(f.get("id")) if e["kind"] == "change" else None
        drv_counts = {(v["typ"], str(v["value"]).lower()): v["inn"] for v in (c or {}).get("values") or []}
        for k, shown in sorted(e["ents"].items()):
            linkable, driver = k in e["linkable"], k in e["drivers"]
            mine.append(dict(_ent(k, shown), note=e["notes"].get(k, ""), driver=driver, linkable=linkable))
            if linkable or driver:              # the signal: what links or drives, never a steady value
                x = ents.setdefault(k, {
                    "typ": k[0], "kind": k[0], "value": shown, "key": False,
                    "episodes": [], "drivers": [], "sources": [], "first_t": None, "last_t": None,
                    "sev": "low", "count": 0,
                })
                touch_ent(x, e, drv_counts.get(k, f.get("count", 1)))
                if driver and e["n"] not in x["drivers"]:
                    x["drivers"].append(e["n"])
        ep_keys = []
        for s in steps:                         # the key entities' episodes: the value its detections are on
            sf = s["f"]
            for v in [sf.get("value"), *(sf.get("accounts") or ())]:
                for k in keys_named(v, low_keys):
                    x = ents[("key", key_lookup[k])]
                    touch_ent(x, e, sf.get("count", 1))
                    if x["value"] not in ep_keys:
                        ep_keys.append(x["value"])
        if e["kind"] == "change":
            fval_low = str(f.get("value") or "").lower()
            for match_k, target_low in key_lookup.items():
                if match_k and match_k in fval_low:
                    x = ents[("key", target_low)]
                    touch_ent(x, e, f.get("count", 1))
                    if x["value"] not in ep_keys:
                        ep_keys.append(x["value"])
        lk = e["link"]
        amount = inc._ep_amount(e)
        why = (f"{e['what']}; {inc._context_detail(f)}" if e["kind"] == "change" else str(f.get("criterion") or "")).rstrip("; ")
        # raw + interpreted events behind this episode's detections
        headline = _ep_headline(e, res)
        raw_events = []
        seen_ev = set()
        for s in steps:
            for t, h, raw in s["events"]:
                ev_key = (t, h, raw)
                if ev_key not in seen_ev:
                    seen_ev.add(ev_key)
                    interp_sum, interp_fields = _interpret_event(raw, h or "", headline)
                    raw_events.append([t, h or "", raw, interp_sum, interp_fields])
        raw_events.sort(key=lambda r: (r[0] is None, r[0] or 0))
        out_eps.append({
            "id": e["n"], "key": episode_key(e), "t": e["t"], "t1": e["t1"], "source": e["source"],
            "kind": e["kind"], "what": e["what"], "headline": headline,
            "summary": _ep_summary(e, res, amount), "amount": amount, "count": int(f.get("count") or 0),
            "sev": e["sev"], "state": e["state"], "cats": e["cats"], "group": group.get(id(e)),
            "hosts": hosts, "why": why, "roles": story.roles_text(e),
            "creds": [r["n"] for r in e["creds"]],
            "detections": list(dict.fromkeys(s["f"]["title"] for s in steps)),
            "det_items": _structured_detections(e),
            "drivers": [
                {"typ": v["typ"], "value": v["value"], "inn": int(v["inn"]), "out": int(v["out"]),
                 "out_hours": int(v["out_hours"]), "new": bool(v["new"])}
                for v in ((c or {}).get("drivers") or [])
            ],
            "others_text": inc.others_text(c) if e["kind"] == "change" else "",
            "logons_in": inc._logons_in(res, f) if e["kind"] == "change" else "",
            "kinds": _structured_kinds(e),
            "events": raw_events,
            "ents": mine,
            "key_entities": ep_keys,
            "link": {"to": lk["to"]["n"], "via": _ent(lk["via"][0], lk["to"]["ents"][lk["via"][0]])} if lk else None,
            "also": [{"to": a["to"]["n"], "via": _ent(a["via"][0], a["to"]["ents"][a["via"][0]])} for a in e["also"]],
            "confirms": [{"to": o["n"], "source": o["source"], "via": _ent(k, o["ents"][k])}
                         for o, k in inc._confirms(e)],
        })
        if lk:
            links.append({"from": lk["to"]["n"], "to": e["n"], "kind": "link",
                          "via": _ent(lk["via"][0], lk["to"]["ents"][lk["via"][0]])})
        for a in e["also"]:
            links.append({"from": a["to"]["n"], "to": e["n"], "kind": "also",
                          "via": _ent(a["via"][0], a["to"]["ents"][a["via"][0]])})
    order = {e["n"]: i for i, e in enumerate(ep["all"])}
    for e in ep["all"]:
        for o, k in e["corr"]:                  # each pair once, the earlier first
            if order[o["n"]] > order[e["n"]]:
                links.append({"from": e["n"], "to": o["n"], "kind": "corr", "via": _ent(k, e["ents"][k])})

    # Masked credential nodes for Maltego canvas & episode chips (NO clear-text values!)
    cred_nodes = []
    for r in model.get("creds") or []:
        acc = (r.get("account") or "").strip()
        label = f"{r['n']} · {acc}" if acc else f"{r['n']} · {r['verdict']}"
        cred_nodes.append({
            "ref": r["n"],
            "label": label,
            "verdict": r["verdict"],
            "why": r["why"],
            "shape": r["shape"],
            "account": acc or "not named",
            "channels": [inc._DISCLOSED_CELL[ch] for ch in r["channels"]],
            "sources": list(r["sources"]),
            "hosts": sorted(r["hosts"]),
            "t0": r["t0"],
            "t1": r["t1"],
            "events": int(r["events"]),
            "episodes": list(dict.fromkeys(str(s["n"]) for s in r["steps"] if "n" in s)),
        })

    # Structured logons
    lg = res.get("logons") or {}
    an = lg.get("analysis") or {}
    ok_logons = int((an.get("totals") or {}).get("success", 0))
    total_logons = int(an.get("logons") or 0)
    locked_accounts = sorted({a["account"] for a in (an.get("accounts") or []) if a.get("locked")})
    logon_rows = [
        {
            "account": a, "host": h, "ok": int(ok), "bad": int(bad), "locked": int(lk),
            "via": via, "os_users": osu, "codes": codes, "after_lock": lock,
            "sources": src, "t0": t0, "t1": t1,
        }
        for a, h, ok, bad, lk, via, osu, codes, lock, src, t0, t1 in (lg.get("rows") or [])
    ]

    read_sources = sorted(inc._sources_read(res, model))
    unpulled = sorted(inc._unpulled(res, model))
    clear_creds_count = sum(1 for r in model.get("creds") or [] if r["verdict"] == cr.CLEAR)

    http_analysis = {"stats": {"total_http_events": 0, "matched_payloads": 0, "from_http_logs": 0,
                               "from_network_runs": 0, "stages": {"exploitation": 0, "extraction": 0,
                               "enumeration": 0, "probing": 0}, "categories": {}, "sites": [], "source_ips": []},
                     "items": []}
    if ed is not None:
        from voyager.analyzers.incident import http_match
        http_analysis = http_match.match_http_logs(ed, out_eps)
    sources_graph = _sources_graph(res, out_eps, ents, http_analysis)
    cred_key_map = {k.lower(): k for k in keys if k.lower() in cred_seed_low}
    relations = _build_relations(out_eps, model.get("creds") or [], cred_key_map, logon_rows, http_analysis, keys,
                                 label_to_cred=label_to_cred)

    kpis = {
        "keys": keys,
        "period": list((res.get("period") or [None, None])[:2]),
        "sources_read": len(read_sources),
        "sources_unpulled": len(unpulled),
        "unpulled": unpulled,
        "episodes_total": len(ep["all"]),
        "episodes_signal": sum(1 for e in ep["all"] if e["state"] != "base"),
        "episodes_baseline": len(ep["baseline"]),
        "scenario_count": len(ep["groups"][0]) if ep["groups"] else 0,
        "other_groups_count": max(0, len(ep["groups"]) - 1),
        "unlinked_count": len(ep["unlinked"]),
        "high_sev_count": sum(1 for e in ep["all"] if e["sev"] == "high" and e["state"] != "base"),
        "clear_creds_count": clear_creds_count,
        "creds_total": len(model.get("creds") or []),
        "http_matches_count": http_analysis["stats"]["matched_payloads"],
        "logons_total": total_logons,
        "logons_ok": ok_logons,
        "logons_fail": max(0, total_logons - ok_logons),
        "logons_locked": locked_accounts,
    }

    return {
        "version": VERSION,
        "title": str(title or "Incident report"),
        "keys": keys,
        "period": list((res.get("period") or [None, None])[:2]),
        "series": {s: [[int(t), int(n)] for t, n in v] for s, v in (res.get("series") or {}).items()},
        "sources_graph": sources_graph,
        "relations": relations,
        "http_analysis": http_analysis,
        "kpis": kpis,
        "how_it_started": inc.how_it_started(ep),
        "answers": _structured_answers(res, model, ep),
        "episodes": out_eps,
        "links": links,
        "entities": sorted(ents.values(), key=lambda x: (not x["key"], x["typ"], str(x["value"]).lower())),
        "cred_nodes": cred_nodes,
        "logons": {
            "summary": inc.logon_line(lg, model["steps"]) if (lg and total_logons) else "",
            "rows": logon_rows,
        },
        "indicators": _all_indicators(res, model, ep),
        "actions": _structured_actions(model),
        "scope": [{"label": k, "text": v} for k, v in inc.scope(res, model)],
    }


def save(ed, res, model, report_html=None, title=None):
    """Keep the snapshot of this analysis in the investigation's store, every narrative/log text through the report's
    masks while keeping mapped key entities as their actual strings (so analysts can see and drop them on the canvas),
    the dedicated Credentials found table, and the report's body."""
    from voyager import cred_seeds
    from voyager.analyzers.incident import _hider, mask
    cmask = cred_seeds.masker(model.get("cred_seeds"), ed)
    hide = _hider(model.get("steps") or [])
    raw_snap = snapshot(res, model, title=title, ed=ed)
    orig_keys = list(raw_snap["keys"])
    orig_key_vals = [e["value"] for e in raw_snap["entities"] if e.get("key")]
    orig_rel_endpoints = [
        (r["from_val"] if r["from_typ"] == "cred_key" else None,
         r["to_val"] if r["to_typ"] == "cred_key" else None)
        for r in raw_snap.get("relations") or []
    ]
    orig_ep_keys = [list(e.get("key_entities") or []) for e in raw_snap.get("episodes") or []]
    orig_src_keys = [list(s.get("key_entities") or []) for s in raw_snap.get("sources_graph") or []]
    snap = cred_seeds.mask_data(raw_snap, lambda s: hide(cmask(mask(s))))
    # Keep explicitly mapped key entities (including auto-mapped passwords) as their real string on the canvas
    snap["keys"] = orig_keys
    if snap.get("kpis"):
        snap["kpis"]["keys"] = orig_keys
    ki = 0
    for e in snap["entities"]:
        if e.get("key") and ki < len(orig_key_vals):
            e["value"] = orig_key_vals[ki]
            ki += 1
    for r, (fv, tv) in zip(snap.get("relations") or [], orig_rel_endpoints):
        if fv is not None:
            r["from_val"] = fv
        if tv is not None:
            r["to_val"] = tv
    for ep_obj, ek in zip(snap.get("episodes") or [], orig_ep_keys):
        ep_obj["key_entities"] = ek
    for src_obj, sk in zip(snap.get("sources_graph") or [], orig_src_keys):
        src_obj["key_entities"] = sk
    snap["written"] = time.time()
    creds_clear = creds_payload(model, res)
    con = _connect(ed, create=True)
    try:
        with con:
            con.execute("INSERT OR REPLACE INTO ws_snapshot VALUES ('snapshot', ?)", (json.dumps(snap),))
            con.execute("INSERT OR REPLACE INTO ws_snapshot VALUES ('creds_clear', ?)", (json.dumps(creds_clear),))
            if report_html is not None:
                con.execute("INSERT OR REPLACE INTO ws_snapshot VALUES ('report_html', ?)", (report_html,))
    finally:
        con.close()


def read(ed):
    """The last snapshot with each episode's baseline mark ("marked"), None before the first analysis."""
    if not Path(ed).is_dir():
        return None
    con = _connect(ed)
    if con is None:
        return None
    try:
        row = con.execute("SELECT v FROM ws_snapshot WHERE k = 'snapshot'").fetchone()
        marked = {k for (k,) in con.execute("SELECT key FROM ws_baseline")}
    finally:
        con.close()
    if row is None:
        return None
    snap = json.loads(row[0])
    for e in snap["episodes"]:
        e["marked"] = e["key"] in marked
    return snap


def read_creds(ed):
    """The verifiable Credentials found rows (clear values only here); [] for older pre-v2 stores."""
    if not Path(ed).is_dir():
        return []
    con = _connect(ed)
    if con is None:
        return []
    try:
        row = con.execute("SELECT v FROM ws_snapshot WHERE k = 'creds_clear'").fetchone()
    finally:
        con.close()
    return json.loads(row[0]) if row else []


def read_report(ed):
    """The report's body as the last analysis wrote it, None before the first analysis."""
    if not Path(ed).is_dir():
        return None
    con = _connect(ed)
    if con is None:
        return None
    try:
        row = con.execute("SELECT v FROM ws_snapshot WHERE k = 'report_html'").fetchone()
    finally:
        con.close()
    return row[0] if row else None


def clear(ed):
    """Nothing left to tell: drop the snapshot and the report's body; the baseline marks stay with the investigation."""
    con = _connect(ed)
    if con is None:
        return
    try:
        with con:
            con.execute("DELETE FROM ws_snapshot")
    finally:
        con.close()


def mark(ed, key, on):
    """Mark an episode (by its key) as baseline/expected in this investigation, or clear the mark."""
    con = _connect(ed, create=True)
    try:
        with con:
            if on:
                con.execute("INSERT OR REPLACE INTO ws_baseline VALUES (?, ?)", (key, time.time()))
            else:
                con.execute("DELETE FROM ws_baseline WHERE key = ?", (key,))
    finally:
        con.close()
