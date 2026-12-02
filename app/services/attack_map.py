"""The attack map of a network run, served from its store (attack.db): the page asks for what it shows."""
import json
import sqlite3
import threading
import time
from collections import defaultdict
from pathlib import Path

import attack_store
import network_map as nm

_cache, _lock = {}, threading.Lock()
PAGE = 300


def store(nd):
    p = Path(nd) / "attack.db"
    if not p.is_file():
        raise FileNotFoundError("This run has no attack store yet.")
    return p


def _db(p):
    return attack_store.connect_ro(p, timeout_s=120)


def _cached(p, key, fn):
    """Results per store file and question, kept while the file is unchanged."""
    st = p.stat()
    k = (str(p), st.st_mtime_ns, key)
    with _lock:
        if k in _cache:
            return _cache[k]
    v = fn()
    with _lock:
        if len(_cache) > 64:
            _cache.clear()
        _cache[k] = v
    return v


def _cats():
    rb = attack_store._rb()
    out = {}
    for c in getattr(rb, "CATS", []) or []:
        out[c[0]] = {"label": c[1], "color": c[2]}
    if not out:
        m = rb.build_model({"units": [], "meta": {}})
        out = {c[0]: {"label": c[1], "color": c[2]} for c in m.get("cats") or []}
    return out


def summary(nd, title=""):
    p = store(nd)

    def build():
        db = _db(p)
        try:
            meta = json.loads((db.execute("SELECT value FROM meta WHERE key = 'map'").fetchone() or ["{}"])[0])
            B = meta.get("bucket", 3600)
            t0, t1 = db.execute("SELECT min(first), max(last) FROM src").fetchone()
            sizes = db.execute("SELECT count(req_n), count(resp_n) FROM grp WHERE req_n > 0 OR resp_n > 0").fetchone()
            sources = [{"id": r[0], "payloads": r[1], "requests": r[2], "first": r[3], "level": r[4], "links": r[5],
                        "shown": bool(r[6])} for r in db.execute("SELECT ip, payloads, requests, first, level, links, shown FROM src")]
            sites = [{"id": r[0], "payloads": r[1], "requests": r[2], "first": r[3], "level": r[4], "links": r[5], "paths": r[6]}
                     for r in db.execute("SELECT site, payloads, requests, first, level, links, paths FROM site")]
            pairs = [{"src": r[0], "site": r[1], "payloads": r[2], "requests": r[3], "first": r[4], "last": r[5],
                      "level": r[6], "reasons": json.loads(r[7])}
                     for r in db.execute("SELECT ip, site, payloads, requests, first, last, level, reasons FROM pair")]
            tl = db.execute("SELECT bucket, cat, phase, new_payloads, requests, groups FROM tl ORDER BY bucket").fetchall()
            tl_src = db.execute("SELECT bucket, new_sources, active_sources FROM tl_src ORDER BY bucket").fetchall()
            totals = db.execute("SELECT count(*), sum(requests) FROM payload WHERE attack = 1").fetchone()
            return {"title": title or "Attack map", "cats": _cats(),
                    "levels": [{"name": n, "rule": r} for n, r in nm.LEVELS], "series_min": nm.SERIES_MIN,
                    "phase_rank": nm.PHASE_RANK, "bucket": B, "t0": t0, "t1": t1,
                    "sizes": {"req": bool(sizes[0]), "resp": bool(sizes[1])},
                    "sources": sources, "sites": sites, "pairs": pairs,
                    "hidden_sources": sum(1 for s in sources if not s["shown"]), "tl": tl, "tl_src": tl_src,
                    "totals": {"payloads": totals[0], "requests": totals[1] or 0}}
        finally:
            db.close()
    return _cached(p, ("summary", title), build)


def _sets(db):
    shown = {ip for (ip,) in db.execute("SELECT ip FROM src WHERE shown = 1")}
    sets = defaultdict(list)
    for sid, ip in db.execute("SELECT x.srcset, a.ip FROM srcset_ip x JOIN ip a ON a.id = x.ip"):
        sets[sid].append(ip)
    return sets, shown


def activity(nd, expanded=()):
    """Drawing activity: [source ('' = the other sources), site, path ('' = the whole site), bucket, category,
    phase, requests, request groups, request bytes, response bytes, last time seen]."""
    p = store(nd)
    expanded = sorted(set(expanded))

    def build():
        db = _db(p)
        try:
            rows = [list(r[:2]) + [""] + list(r[2:]) for r in db.execute(
                "SELECT s, site, bucket, cat, phase, requests, groups, bi, bo, t_end FROM act_site" +
                (f" WHERE site NOT IN ({','.join('?' * len(expanded))})" if expanded else ""), expanded)]
            if expanded:
                sets, shown = _sets(db)
                agg = {}
                q = ("SELECT a.srcset, t.site, t.path, a.bucket, a.cat, a.phase, a.requests, a.groups, a.bi, a.bo, a.t_end "
                     f"FROM act a JOIN target t ON t.id = a.target WHERE t.site IN ({','.join('?' * len(expanded))})")
                for sid, site, path, b, cat, ph, req, g, bi, bo, te in db.execute(q, expanded):
                    for ip in sets.get(sid) or ["unknown"]:
                        k = (ip if ip in shown else "", site, path, b, cat, ph)
                        x = agg.get(k)
                        if x is None:
                            agg[k] = [req, g, bi, bo, te]
                        else:
                            x[0] += req; x[1] += g; x[2] += bi; x[3] += bo; x[4] = max(x[4], te)
                rows += [list(k) + v for k, v in agg.items()]
            return rows
        finally:
            db.close()
    return _cached(p, ("act", tuple(expanded)), build)


def paths(nd, site):
    """Levels of a site's paths, and of each source on each of them."""
    p = store(nd)
    db = _db(p)
    try:
        pl = defaultdict(int)
        pp = []
        for ip, path, lvl, reasons, pay, req in db.execute(
                "SELECT ip, path, level, reasons, payloads, requests FROM pair_path WHERE site = ?", (site,)):
            pl[path] = max(pl[path], lvl)
            pp.append({"src": ip, "site": site, "path": path, "level": lvl, "reasons": json.loads(reasons),
                       "payloads": pay, "requests": req})
        return {"paths": [{"site": site, "path": k, "level": v} for k, v in sorted(pl.items())], "path_pairs": pp}
    finally:
        db.close()


def _where(sel, db=None):
    """SQL condition on request groups g (joined to payload p, target t) for a selection on the map. The address
    sets of a source are looked up first and passed as a list (as a subquery, the planner may re-run it per row)."""
    cond, args = ["p.attack = 1"], []
    s = sel.get("src")
    if s is not None and db is not None:
        q = ("SELECT DISTINCT x.srcset FROM srcset_ip x JOIN ip a ON a.id = x.ip JOIN src s ON s.ip = a.ip WHERE s.shown = 0"
             if s == "" else "SELECT x.srcset FROM srcset_ip x JOIN ip a ON a.id = x.ip WHERE a.ip = ?")
        ids = [r[0] for r in db.execute(q, () if s == "" else (s,))]
        cond.append("g.srcset IN (SELECT value FROM json_each(?))")
        args.append(json.dumps(ids))
    elif s == "":
        cond.append("g.srcset IN (SELECT x.srcset FROM srcset_ip x JOIN ip a ON a.id = x.ip JOIN src s ON s.ip = a.ip "
                    "WHERE s.shown = 0)")
    elif s:
        cond.append("g.srcset IN (SELECT x.srcset FROM srcset_ip x JOIN ip a ON a.id = x.ip WHERE a.ip = ?)")
        args.append(s)
    if sel.get("site"):
        cond.append("t.site = ?")
        args.append(sel["site"])
    if sel.get("path") is not None and sel.get("path") != "":
        cond.append("t.path = ?")
        args.append(sel["path"])
    return " AND ".join(cond), args


def detail(nd, sel, offset=0):
    """Exact figures for a source, site, path or source -> target, and its payloads in order (a page at a time)."""
    p = store(nd)
    db = _db(p)
    try:
        w, a = _where(sel, db)
        base = "FROM grp g JOIN payload p ON p.id = g.payload JOIN target t ON t.id = g.target WHERE " + w
        n_pay, req, t0, t1, bi, bo, groups = db.execute(
            "SELECT count(DISTINCT g.payload), sum(g.requests), min(g.t), max(g.t), "
            "sum(coalesce(p.req_avg, 0) * g.requests), sum(coalesce(p.resp_avg, 0) * g.requests), count(*) " + base, a).fetchone()
        phases = dict(db.execute("SELECT p.phase, min(g.t) " + base + " GROUP BY p.phase", a).fetchall())
        cats = db.execute("SELECT p.cat, count(*) n " + base + " GROUP BY p.cat ORDER BY n DESC", a).fetchall()
        statuses = sorted({x for (v,) in db.execute("SELECT DISTINCT g.statuses " + base, a) if v for x in v.split(",")})
        srcs = db.execute("SELECT count(DISTINCT x.ip) FROM srcset_ip x WHERE x.srcset IN (SELECT DISTINCT g.srcset "
                          + base + ")", a).fetchone()[0]
        targets = db.execute("SELECT count(DISTINCT g.target) " + base, a).fetchone()[0]
        points = []
        for site_, path_, param, n_ in db.execute("SELECT t.site, t.path, p.param, count(DISTINCT g.payload) n " + base
                                                 + " GROUP BY t.site, t.path, p.param ORDER BY n DESC LIMIT 200", a).fetchall():
            pt = db.execute("SELECT in_order, trend FROM point WHERE site = ? AND path = ? AND param = ?",
                            (site_, path_, param)).fetchone()
            points.append({"key": f"{site_}{path_} ? {param or '-'}", "payloads": n_,
                           "in_order": bool(pt[0]) if pt else None, "trend": pt[1] if pt else None})
        pays = []
        for r in db.execute(
                "SELECT p.id, min(g.t) ft, sum(g.requests), p.phase, p.cat, p.value, p.param, t.site || t.path, "
                "group_concat(DISTINCT g.statuses), p.req_avg, p.resp_avg, p.resp_max, p.resp_ratio, min(g.srcset) "
                + base + f" GROUP BY p.id ORDER BY ft, p.id LIMIT {PAGE} OFFSET ?", a + [int(offset)]):
            ips = [ip for (ip,) in db.execute("SELECT a.ip FROM srcset_ip x JOIN ip a ON a.id = x.ip WHERE x.srcset = ? "
                                              "ORDER BY a.ip LIMIT 6", (r[13],))]
            nips = db.execute("SELECT n FROM srcset WHERE id = ?", (r[13],)).fetchone()[0]
            pays.append({"id": r[0], "t": r[1], "n": r[2], "phase": r[3], "cat": r[4], "value": r[5], "param": r[6],
                         "target": r[7], "statuses": sorted({x for v in (r[8] or "").split(",") if v for x in [v]}),
                         "req_avg": r[9], "resp_avg": r[10], "resp_max": r[11], "resp_ratio": r[12],
                         "srcs": ips, "nsrcs": nips})
        level, reasons = 0, []
        if sel.get("src") and sel.get("site"):
            row = (db.execute("SELECT level, reasons FROM pair_path WHERE ip = ? AND site = ? AND path = ?",
                              (sel["src"], sel["site"], sel["path"])).fetchone() if sel.get("path")
                   else db.execute("SELECT level, reasons FROM pair WHERE ip = ? AND site = ?", (sel["src"], sel["site"])).fetchone())
            if row:
                level, reasons = row[0], json.loads(row[1])
        elif sel.get("src"):
            level = (db.execute("SELECT level FROM src WHERE ip = ?", (sel["src"],)).fetchone() or [0])[0]
        elif sel.get("path"):
            level = (db.execute("SELECT max(level) FROM pair_path WHERE site = ? AND path = ?",
                                (sel["site"], sel["path"])).fetchone() or [0])[0] or 0
        elif sel.get("site"):
            level = (db.execute("SELECT level FROM site WHERE site = ?", (sel["site"],)).fetchone() or [0])[0]
        return {"payloads": n_pay or 0, "requests": req or 0, "groups": groups or 0, "first": t0, "last": t1,
                "bi": bi or 0, "bo": bo or 0, "phases": phases, "cats": cats, "statuses": statuses, "sources": srcs,
                "targets": targets, "points": points, "list": pays, "offset": int(offset), "page": PAGE,
                "level": level, "reasons": reasons}
    finally:
        db.close()


def feed(nd, t0, t1, limit=120):
    """Request groups first seen in (t0, t1], oldest first."""
    p = store(nd)
    db = _db(p)
    try:
        out = []
        for t, cat, phase, site, path, param, value, sid in db.execute(
                "SELECT g.t, p.cat, p.phase, t.site, t.path, p.param, p.value, g.srcset FROM grp g "
                "JOIN payload p ON p.id = g.payload JOIN target t ON t.id = g.target "
                "WHERE p.attack = 1 AND g.t > ? AND g.t <= ? ORDER BY g.t LIMIT ?", (float(t0), float(t1), int(limit))):
            ips = [ip for (ip,) in db.execute("SELECT a.ip FROM srcset_ip x JOIN ip a ON a.id = x.ip WHERE x.srcset = ? "
                                              "ORDER BY a.ip LIMIT 3", (sid,))]
            n = db.execute("SELECT n FROM srcset WHERE id = ?", (sid,)).fetchone()[0]
            out.append({"t": t, "cat": cat, "phase": phase, "site": site, "path": path, "param": param,
                        "value": (value or "")[:300], "src": ", ".join(ips) + (f" +{n - len(ips)}" if n > len(ips) else "")})
        return out
    finally:
        db.close()


def sql(nd, text, limit=1000, timeout_s=60):
    p = store(nd)
    t = time.time()
    cols, rows, more = attack_store.query(p, text, limit=limit, timeout_s=timeout_s)
    return {"columns": cols, "rows": rows, "truncated": more, "seconds": round(time.time() - t, 2)}


def schema(nd):
    p = store(nd)
    db = _db(p)
    try:
        out = []
        for name, typ in db.execute("SELECT name, type FROM sqlite_master WHERE type IN ('table', 'view') "
                                    "AND name NOT LIKE 'sqlite_%' ORDER BY type DESC, name"):
            cols = [r[1] for r in db.execute(f"PRAGMA table_info('{name}')")]
            out.append({"name": name, "type": typ, "columns": cols})
        return out
    finally:
        db.close()


EXPORT_FEED_MAX = 50000          # request groups listed in an exported copy's live feed (more: no live feed)
EXPORT_PAIRS_MAX = 3000          # source -> site details included (highest levels first)
EXPORT_LIST = 100                # payloads per detail in an exported copy


def export(nd, title=""):
    """A copy of the map that opens without Voyager: (html, data.js) for attack_map.html + attack_map.data.js."""
    import base64
    import gzip
    root = Path(attack_store.__file__).resolve().parent
    summ = dict(summary(nd, title))
    sites = [s_["id"] for s_ in summ["sites"]]
    act = activity(nd, []) + [r for r in activity(nd, sites) if r[2]]
    paths_ = {s_: paths(nd, s_) for s_ in sites}
    details = {}

    def put(sel):
        d = detail(nd, sel)
        d["list"] = d["list"][:EXPORT_LIST]
        details[json.dumps([sel.get("src"), sel.get("site") or "", sel.get("path") or ""], separators=(",", ":"),
                           ensure_ascii=False)] = d
    for s_ in summ["sources"]:
        if s_["shown"]:
            put({"src": s_["id"]})
    if summ["hidden_sources"]:
        put({"src": ""})
    for s_ in sites:
        put({"site": s_})
    pairs = sorted((p_ for p_ in summ["pairs"] if any(x["id"] == p_["src"] and x["shown"] for x in summ["sources"])),
                   key=lambda p_: (-p_["level"], -p_["payloads"]))[:EXPORT_PAIRS_MAX]
    _pair_details(nd, pairs, details)
    db = _db(store(nd))
    try:
        n_groups = db.execute("SELECT count(*) FROM grp g JOIN payload p ON p.id = g.payload WHERE p.attack = 1").fetchone()[0]
    finally:
        db.close()
    fd = feed(nd, -1e18, 1e18, EXPORT_FEED_MAX) if n_groups <= EXPORT_FEED_MAX else []
    notes = []
    if n_groups > EXPORT_FEED_MAX:
        notes.append(f"live feed left out ({n_groups:,} request groups)")
    notes.append(f"details: sources, sites and {len(pairs):,} of {len(summ['pairs']):,} source → site pairs, "
                 f"first {EXPORT_LIST} payloads each")
    summ["export_note"] = "Exported copy · " + "; ".join(notes) + " · every figure covers the whole run"
    blob = json.dumps({"summary": summ, "act": act, "paths": paths_, "details": details, "feed": fd},
                      ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    data_js = "window.ATTACK_MAP_DATA_Z = \"" + base64.b64encode(gzip.compress(blob, 6)).decode("ascii") + "\";\n"
    html = (root / "attack_map_app.html").read_text(encoding="utf-8")
    html = html.replace('<body data-api="__API__">', '<body data-api="">\n<script src="attack_map.data.js"></script>', 1)
    return html, data_js


def _pair_details(nd, pairs, details):
    """Details of source -> site pairs for an export, in one pass: figures from the store's pair table, the first
    payloads of each pair from the request groups in time order."""
    want = {(p_["src"], p_["site"]) for p_ in pairs}
    db = _db(store(nd))
    try:
        sets = defaultdict(list)
        ips = {ip for ip, _ in want}
        for sid, ip in db.execute("SELECT x.srcset, a.ip FROM srcset_ip x JOIN ip a ON a.id = x.ip"):
            if ip in ips:
                sets[sid].append(ip)
        lists, full = defaultdict(list), set()
        seen = defaultdict(set)
        for pid, t, req, sid, site, path, phase, cat, value, param, sts, ra, oa, om, rr in db.execute(
                "SELECT p.id, g.t, g.requests, g.srcset, t.site, t.path, p.phase, p.cat, p.value, p.param, g.statuses, "
                "p.req_avg, p.resp_avg, p.resp_max, p.resp_ratio FROM grp g JOIN payload p ON p.id = g.payload "
                "JOIN target t ON t.id = g.target WHERE p.attack = 1 ORDER BY g.t"):
            for ip in sets.get(sid, ()):
                k = (ip, site)
                if k not in want or k in full or pid in seen[k]:
                    continue
                seen[k].add(pid)
                lists[k].append({"id": pid, "t": t, "n": req, "phase": phase, "cat": cat, "value": value, "param": param,
                                 "target": site + path, "statuses": sorted(set((sts or "").split(",")) - {""}),
                                 "req_avg": ra, "resp_avg": oa, "resp_max": om, "resp_ratio": rr, "srcs": [ip], "nsrcs": 1})
                if len(lists[k]) >= EXPORT_LIST:
                    full.add(k)
            if len(full) == len(want):
                break
        for ip, site, pay, req, t0, t1, cats, phases, sts, lvl, why, bi, bo in db.execute(
                "SELECT ip, site, payloads, requests, first, last, cats, phases, statuses, level, reasons, bi, bo FROM pair"):
            if (ip, site) not in want:
                continue
            details[json.dumps([ip, site, ""], separators=(",", ":"), ensure_ascii=False)] = {
                "payloads": pay, "requests": req, "groups": None, "first": t0, "last": t1, "bi": bi, "bo": bo,
                "phases": json.loads(phases), "cats": sorted(json.loads(cats).items(), key=lambda x: -x[1]),
                "statuses": json.loads(sts), "sources": 1, "targets": None, "points": [], "list": lists.get((ip, site), []),
                "offset": 0, "page": EXPORT_LIST, "level": lvl, "reasons": json.loads(why)}
    finally:
        db.close()


def export_zip(nd, title="", log=None):
    """Write <run>/attack_map_export.zip (attack_map/attack_map.html + attack_map.data.js)."""
    import zipfile
    log = log or (lambda m: print(m, flush=True))
    nd = Path(nd)
    t = time.time()
    log(f"Exporting the attack map of {nd.name}")
    html, data_js = export(nd, title)
    out = nd / "attack_map_export.zip"
    tmp = Path(str(out) + ".tmp")
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("attack_map/attack_map.html", html)
        z.writestr("attack_map/attack_map.data.js", data_js)
    tmp.replace(out)
    log(f"{out} ({out.stat().st_size / 2**20:,.1f} MB, {(time.time() - t) / 60:,.1f} min)")
    return out


if __name__ == "__main__":
    import argparse
    import sys
    ap = argparse.ArgumentParser(description="Export a run's attack map (opens without Voyager)")
    ap.add_argument("cmd", choices=["export"])
    ap.add_argument("run_dir")
    ap.add_argument("--title", default="")
    a = ap.parse_args()
    export_zip(a.run_dir, a.title)
