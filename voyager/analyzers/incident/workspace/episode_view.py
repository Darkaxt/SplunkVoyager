"""One episode as the workspace shows it: headline, summary, event kinds, detections, indicators and recommended actions."""
import re

from voyager.analyzers.incident.workspace.interpret import _WIN_EVENTS, _interpret_json_event
from voyager.analyzers.incident.workspace.labels import _NUM_ARRAY_RE, _clean_who_text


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


_SUMMARY_FIELD_PRIO = (
    "command", "user", "parent", "event_id", "method", "uri", "url", "status", "host",
    "client_ip", "src_ip", "target_account", "subject_account", "process", "object",
    "component", "level", "message",
)


def _compact_field_val(k, v):
    s = re.sub(r"\s+", " ", str(v or "")).strip()
    if not s:
        return ""
    s = _NUM_ARRAY_RE.sub("[…numeric array…]", s)
    limit = 260 if k == "command" else 140
    return (s[:limit - 1] + "…") if len(s) > limit else s


def _ep_summary(e, res, amount_text):
    """A crisp plain-English sentence contextualizing what occurred in episode e (never dumping multi-KB debug blobs)."""
    from voyager.analyzers import incident as inc
    from voyager.analyzers.incident import episodes, relevance, story
    f = e["obj"]["f"]
    steps = episodes.steps_of(e)
    hosts = sorted({h for s in steps for h in s["hosts"]})
    if e["kind"] == "change":
        who = _clean_who_text(story._who(f))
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
            fam_name = str(top.get("fam") or "").lower()
            fam = " · ".join(x for x in (top.get("fam"), top.get("action")) if x)
            top_fields = dict(top.get("fields") or {})
            # Upgrade older PROCTITLE-truncated commands in auditd JSON kinds from the raw EXECVE record
            if top.get("raw") and ('"EXECVE"' in str(top["raw"]) or '"SYSCALL"' in str(top["raw"])):
                j_res = _interpret_json_event(str(top["raw"]))
                if j_res and j_res[1].get("command"):
                    top_fields["command"] = j_res[1]["command"]
                    if j_res[1].get("user"):
                        top_fields.setdefault("user", j_res[1]["user"])
                    if j_res[1].get("parent"):
                        top_fields.setdefault("parent", j_res[1]["parent"])
            if fam_name == "windows" or top_fields.get("event_id"):
                ev_bits = []
                for k_item in e["kinds"][:3]:
                    kf = k_item.get("fields") or {}
                    eid = str(kf.get("event_id") or k_item.get("action") or "").strip()
                    if not eid:
                        continue
                    ename = _WIN_EVENTS.get(eid, f"Event {eid}")
                    ev_bits.append(f"Event {eid} {ename} ({int(k_item.get('n') or 0):,}×)")
                if ev_bits:
                    bits.append("top Windows events: " + ", ".join(ev_bits))
            elif fam_name == "http":
                meth = top_fields.get("method") or top.get("action") or "HTTP"
                uri = top_fields.get("uri") or top_fields.get("url") or ""
                st = top_fields.get("status") or ""
                ip = top_fields.get("client_ip") or top_fields.get("src_ip") or ""
                h_bits = [f"{meth} {_compact_field_val('uri', uri)}".strip()]
                if st:
                    h_bits.append(f"HTTP {st}")
                if ip:
                    h_bits.append(f"from {ip}")
                bits.append("top activity " + " · ".join(x for x in h_bits if x))
            else:
                prio_keys = [k for k in _SUMMARY_FIELD_PRIO if top_fields.get(k)]
                other_keys = [k for k in sorted(top_fields) if k not in prio_keys and k not in ("bytes_in", "bytes_out") and top_fields.get(k)]
                chosen = (prio_keys + other_keys)[:4]
                flds = ", ".join(f"{k}={_compact_field_val(k, top_fields[k])}" for k in chosen if _compact_field_val(k, top_fields[k]))
                if fam:
                    bits.append(f"top activity {fam}" + (f" ({flds})" if flds else ""))
        lg_in = inc._logons_in(res, f)
        if lg_in:
            bits.append(f"logons in window: {lg_in}")
        if c and c.get("drivers"):
            drvs = ", ".join(f"{d['value']} ({d['inn']} in window)" for d in c["drivers"][:3])
            bits.append(f"driven by {drvs}")
        if e["inside"]:
            bits.append("includes " + ", ".join(relevance.titles(e["inside"])))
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
            "forms": int(k.get("forms") or 1),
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
