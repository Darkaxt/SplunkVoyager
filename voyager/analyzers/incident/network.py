"""K3: the investigation's network analysis runs as attack steps of the incident report.

Each run's attack store (attack.db) gives one step per attack category and stage, read with SQL and streamed: what the
attack did (extraction, exploitation) is listed payload by payload; what it tried (probing, enumeration) is counted
per pattern with one example, every payload being in the run's attack map. The credentials a run found in request
URLs are one step of their own, their values masked.
"""
import json
import sqlite3
import sys
from pathlib import Path

STAGES = ("probing", "enumeration", "extraction", "exploitation")
LISTED = ("extraction", "exploitation")          # every payload listed; the other stages are counted per pattern
SEV = {"probing": "low", "enumeration": "medium", "extraction": "high", "exploitation": "high"}
CRITERION = ("Payload Analyzer read the run's requests and classified each payload by attack category and stage; "
             "a step holds one category and stage of one run. Extraction and exploitation payloads are listed in "
             "full; probing and enumeration payloads are counted per pattern with one example; every payload is in "
             "the run's attack map")
CRED_CRITERION = "credentials the run's findings saw in request URLs (query strings, user information)"


def _labels():
    from voyager import vendored
    try:
        return vendored.module("report_builder").LABELS
    except Exception:                       # noqa: BLE001 - the category key is a name too
        return {}


def _rule(cat, stage):
    if stage == "probing":
        return "net.probing"
    return "net.execution" if cat == "rce" else "net.access"


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def runs(inv):
    """(job id, title, run folder) of each network run with an attack store or findings, in job id order."""
    nd = Path(inv) / "network"
    if not nd.is_dir():
        return []
    out = []
    for d in sorted(p for p in nd.iterdir() if p.is_dir()):
        try:
            title = json.loads((Path(inv) / "jobs" / d.name / "job.json").read_text(encoding="utf-8")).get("title")
        except (OSError, ValueError):
            title = None
        out.append((d.name, title or d.name, d))
    return out


FINDING_COLS = ["Run", "List", "Value", "Requests", "First (UTC)", "Last (UTC)", "Detail"]


def finding_rows(inv):
    """O2: every network run's findings lists (attack sources, callbacks, targets, credentials masked) as the run
    wrote them, one row per record, streamed."""
    from voyager import findings_store
    from voyager.analyzers.anomalies.report import utc
    for _jid, title, nd in runs(inv):
        loc = findings_store.location(nd)
        if loc is None:
            continue
        kind, where = loc
        if kind == "dir":
            s = findings_store.summary(where)
            lists = ((k, findings_store._records(findings_store.list_path(where, s, k)))
                     for k in findings_store.LISTS if k in (s.get("counts") or {}))
        else:
            old = findings_store._legacy(where)
            lists = ((k, iter(old.get(k) or [])) for k in findings_store.LISTS)
        for k, recs in lists:
            for r in recs:
                rest = {x: v for x, v in r.items() if x not in ("value", "requests", "first", "last")}
                yield [title, k, r.get("value", ""), r.get("requests"),
                       utc(r["first"]) if isinstance(r.get("first"), (int, float)) else r.get("first", ""),
                       utc(r["last"]) if isinstance(r.get("last"), (int, float)) else r.get("last", ""),
                       json.dumps(rest, ensure_ascii=False, sort_keys=True) if rest else ""]


def findings(inv):
    """The findings (steps) of every network run of the investigation folder inv."""
    from voyager.analyzers import incident
    out = []
    for jid, title, nd in runs(inv):
        source = f"network analysis · {title}"
        base = {"idx": "network", "st": jid, "value": "", "hits": [], "source": source, "map": jid}
        if (nd / "attack.db").is_file():
            try:
                out += _store_findings(nd / "attack.db", base, incident)
            except (sqlite3.Error, OSError) as e:       # one unreadable store must not sink the whole report
                print(f"network run {jid}: its attack store cannot be read ({e}); its steps are left out",
                      file=sys.stderr)
        out += _cred_findings(nd, base)
    for i, f in enumerate(out, 1):
        f["id"] = f"n{i}"
    return out


def _store_findings(db, base, incident):
    labels = _labels()
    con = sqlite3.connect(f"file:{Path(db).as_posix()}?mode=ro", uri=True)
    try:
        q = ",".join("?" * len(STAGES))
        steps = {}
        # per payload: its stage, parameter, value, first and last time and requests (over its request groups)
        cur = con.execute(
            "SELECT p.cat, p.phase, p.param, coalesce(p.value, p.raw, ''), min(g.t), max(coalesce(g.t_last, g.t)), "
            f"sum(g.requests) FROM payload p JOIN grp g ON g.payload = p.id WHERE p.phase IN ({q}) "
            "GROUP BY p.id ORDER BY p.cat, p.phase", STAGES)
        for cat, stage, param, value, t0, t1, req in cur:
            s = steps.get((cat, stage))
            if s is None:
                s = steps[(cat, stage)] = {"pats": {}, "t0": None, "t1": None, "count": 0, "payloads": 0}
            s["payloads"] += 1
            s["count"] += req or 0
            for t in (t0, t1):
                if t is not None:
                    s["t0"] = t if s["t0"] is None or t < s["t0"] else s["t0"]
                    s["t1"] = t if s["t1"] is None or t > s["t1"] else s["t1"]
            p = incident.mask(str(value))
            where = f"in parameter {incident.mask(param)}" if param else "in the request"
            key = (incident.pattern(p), where)
            g = s["pats"].get(key)
            if g is None:
                g = s["pats"][key] = {"pattern": key[0], "where": where, "count": 0, "first": None, "items": [],
                                      "hosts_of": {}, "distinct": 0}
            g["count"] += req or 0
            g["distinct"] += 1
            if t0 is not None and (g["first"] is None or t0 < g["first"]):
                g["first"] = t0
            if stage in LISTED or not g["items"]:
                g["items"].append((p, req or 0, t0))
            elif stage not in LISTED and t0 is not None and (g["items"][0][2] is None or t0 < g["items"][0][2]):
                g["items"][0] = (p, req or 0, t0)          # the example: the pattern's first payload
        sites = {}
        for cat, stage, site in con.execute(
                "SELECT DISTINCT p.cat, p.phase, t.site FROM grp g JOIN payload p ON p.id = g.payload "
                f"JOIN target t ON t.id = g.target WHERE p.phase IN ({q})", STAGES):
            if site:
                sites.setdefault((cat, stage), []).append(site)
        addrs = {}
        for cat, stage, ip in con.execute(
                "SELECT DISTINCT p.cat, p.phase, a.ip FROM grp g JOIN payload p ON p.id = g.payload "
                f"JOIN srcset_ip x ON x.srcset = g.srcset JOIN ip a ON a.id = x.ip WHERE p.phase IN ({q})", STAGES):
            addrs.setdefault((cat, stage), []).append(ip)
    finally:
        con.close()
    key = (lambda t: (t is None, t or 0))
    out = []
    for (cat, stage), s in steps.items():
        pats = list(s["pats"].values())
        for g in pats:
            g["items"].sort(key=lambda x: (*key(x[2]), incident._natural(x[0])))
            if stage not in LISTED and g["distinct"] > 1:
                g["example"] = True                    # one example of the pattern's payloads
        pats.sort(key=lambda g: (*key(g["first"]), g["pattern"]))
        label = labels.get(cat) or cat.replace("_", " ").capitalize()
        out.append(dict(base, cat="network", sev=SEV[stage], rule=_rule(cat, stage), title=f"{label} ({stage})",
                        criterion=CRITERION, t0=s["t0"], t1=s["t1"], count=s["count"],
                        hosts=sorted(sites.get((cat, stage), [])), addresses=sorted(addrs.get((cat, stage), [])),
                        patterns=pats, payloads=s["payloads"],
                        detail=f"{s['payloads']:,} payloads in {s['count']:,} requests"))
    return out


_CRED_FIELD = {"url-credentials": "URL user information", "basic-auth": "Basic value"}


def _cred_values(nd):
    """L4: the run's credentials with their values, from the credentials.jsonl its report wrote (the findings store
    holds them masked), for the report's "Credentials found" rows; none when the run wrote no such file."""
    path = next(iter(sorted(Path(nd).rglob("credentials.jsonl"))), None)
    if path is None:
        return []
    out = []
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                c = json.loads(line)
                if not c.get("secret"):
                    continue
                out.append({"value": str(c["secret"]), "account": str(c.get("user") or ""),
                            "field": _CRED_FIELD.get(c.get("kind"), f"{c.get('param') or 'credential'} parameter"),
                            "hosts": [c["site"]] if c.get("site") else [], "t0": _num(c.get("first")),
                            "t1": _num(c.get("last")), "events": int(c.get("requests") or 0)})
    except (OSError, ValueError) as e:
        print(f"{path}: the credentials cannot be read ({e}); their values are left out", file=sys.stderr)
        return []
    return out


def _cred_findings(nd, base):
    """The credentials the run's findings saw in request URLs: one step, each named by its field, masked."""
    from voyager import findings_store
    loc = findings_store.location(nd)
    if loc is None or loc[0] != "dir":
        return []
    try:
        s = findings_store.summary(loc[1])
    except (OSError, ValueError):
        return []
    if not (s.get("counts") or {}).get("credentials"):
        return []
    pats, t0, t1, n, sites = {}, None, None, 0, set()
    path = findings_store.list_path(loc[1], s, "credentials")
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            c = json.loads(line)
            req = int(c.get("requests") or 0)
            n += req
            a, b = _num(c.get("first")), _num(c.get("last"))
            t0 = a if a is not None and (t0 is None or a < t0) else t0
            t1 = b if b is not None and (t1 is None or b > t1) else t1
            site = c.get("site") or ""
            if site:
                sites.add(site)
            item = f"{c.get('param') or 'credential'}=****"         # the field's name, never the value
            where = f"in the URL of {site}"
            g = pats.setdefault(item + "\0" + where, {"pattern": item, "where": where, "count": 0, "first": None,
                                                      "items": [], "hosts_of": {}})
            g["count"] += req
            if a is not None and (g["first"] is None or a < g["first"]):
                g["first"] = a
            hs = g["hosts_of"].setdefault(item, [])
            if site and site not in hs:
                hs.append(site)
    for g in pats.values():
        g["items"] = [(g["pattern"], g["count"], g["first"])]
    k = s["counts"]["credentials"]
    base = dict(base, creds=_cred_values(nd))
    return [dict(base, cat="network", sev="high", rule="net.creds", title="Credentials in request URLs",
                 criterion=CRED_CRITERION, t0=t0, t1=t1, count=n, hosts=sorted(sites), addresses=[],
                 patterns=sorted(pats.values(), key=lambda g: ((g["first"] is None), g["first"] or 0, g["pattern"])),
                 payloads=len(pats), detail=f"{k:,} credential{'s' if k != 1 else ''} in request URLs of "
                                           f"{', '.join(sorted(sites)) or 'no named site'}; values masked")]
