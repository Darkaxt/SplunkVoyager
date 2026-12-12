"""Spec R8 (stage B1): the one store of the investigation workspace. Each analysis keeps a snapshot of what the
report is built on in the investigation's mapper.db: the key entities, the period, each source's series, every
episode (its id, time, source, state, group, entities, detections, credentials by reference), the entities that link
or drive episodes (never a value steady in its source), and the links between episodes. The workspace and the export
read only this. An analyst's marks of an episode as baseline are kept per investigation in the same store, by a key
that survives a new analysis (the rule, the source and the start), and are reversible.

No credential value is kept in the snapshot: every text goes through the report's masks; credentials are their K
references. The live report pane's body is kept beside it exactly as the report file has it (one renderer), so its
Credentials found table holds the values in clear as the local report does, and nothing else does."""
import json
import sqlite3
import time
from pathlib import Path

VERSION = 1
SCHEMA = """
CREATE TABLE IF NOT EXISTS ws_snapshot (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS ws_baseline (key TEXT PRIMARY KEY, at REAL);
"""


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


def keys_named(value, low_keys):
    """The key entities a detection's value names: one value, or several joined (" | " for a finding shared by
    mapped values, " + " for a grouped pull), each compared whole."""
    return [v for v in (x.strip().lower() for x in str(value or "").replace(" + ", " | ").split(" | "))
            if v in low_keys]


def snapshot(res, model):
    """The workspace's data of one analysis (see the module's docstring), not yet masked."""
    from voyager.analyzers.incident import episodes
    ep = model["episodes"]
    group = {id(e): i for i, g in enumerate(ep["groups"]) for e in g}
    out_eps, links, ents = [], [], {}
    keys = [str(k) for k in (res.get("keys") or model.get("keys") or ())]
    for k in keys:
        ents[("key", k.lower())] = {"typ": "key", "value": k, "key": True, "episodes": [], "drivers": []}
    low_keys = {k.lower() for k in keys}
    for e in ep["all"]:
        mine = []
        for k, shown in sorted(e["ents"].items()):
            linkable, driver = k in e["linkable"], k in e["drivers"]
            mine.append(dict(_ent(k, shown), note=e["notes"].get(k, ""), driver=driver, linkable=linkable))
            if linkable or driver:              # the signal: what links or drives, never a steady value
                x = ents.setdefault(k, {"typ": k[0], "value": shown, "key": False, "episodes": [], "drivers": []})
                x["episodes"].append(e["n"])
                if driver:
                    x["drivers"].append(e["n"])
        for s in episodes.steps_of(e):          # the key entities' episodes: the value its detections are on
            f = s["f"]
            for v in [f.get("value"), *(f.get("accounts") or ())]:
                for k in keys_named(v, low_keys):
                    x = ents[("key", k)]
                    if e["n"] not in x["episodes"]:
                        x["episodes"].append(e["n"])
        if e["kind"] == "change":
            for k in keys:
                x = ents[("key", k.lower())]
                if k.lower() in str(e["obj"]["f"].get("value") or "").lower() and e["n"] not in x["episodes"]:
                    x["episodes"].append(e["n"])
        lk = e["link"]
        out_eps.append({
            "id": e["n"], "key": episode_key(e), "t": e["t"], "t1": e["t1"], "source": e["source"],
            "kind": e["kind"], "what": e["what"], "sev": e["sev"], "state": e["state"], "cats": e["cats"],
            "group": group.get(id(e)), "creds": [r["n"] for r in e["creds"]],
            "detections": list(dict.fromkeys(s["f"]["title"] for s in episodes.steps_of(e))),
            "ents": mine,
            "link": {"to": lk["to"]["n"], "via": _ent(lk["via"][0], lk["to"]["ents"][lk["via"][0]])} if lk else None,
            "also": [{"to": a["to"]["n"], "via": _ent(a["via"][0], a["to"]["ents"][a["via"][0]])} for a in e["also"]],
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
    return {"version": VERSION, "keys": keys, "period": list((res.get("period") or [None, None])[:2]),
            "series": {s: [[int(t), int(n)] for t, n in v] for s, v in (res.get("series") or {}).items()},
            "episodes": out_eps, "links": links,
            "entities": sorted(ents.values(), key=lambda x: (not x["key"], x["typ"], str(x["value"]).lower()))}


def save(ed, res, model, report_html=None):
    """Keep the snapshot of this analysis in the investigation's store, every text through the report's masks, and
    the report's body (report_html, as written to the report file) for the workspace's live report."""
    from voyager import cred_seeds
    from voyager.analyzers.incident import mask
    cmask = cred_seeds.masker(model.get("cred_seeds"), ed)
    snap = cred_seeds.mask_data(snapshot(res, model), lambda s: cmask(mask(s)))
    snap["written"] = time.time()
    con = _connect(ed, create=True)
    try:
        with con:
            con.execute("INSERT OR REPLACE INTO ws_snapshot VALUES ('snapshot', ?)", (json.dumps(snap),))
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
