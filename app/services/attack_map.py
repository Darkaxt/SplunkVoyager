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
                                                 + " GROUP BY t.site, t.path, p.param ORDER BY n DESC", a).fetchall():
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
                         "srcs": ips, "nsrcs": nips, "srcset": r[13]})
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


def srcset(nd, sid, offset=0):
    """The addresses of one or more source sets (sid "1" or "1,2"), a page at a time (a payload row shows the first
    six and their number)."""
    ids = json.dumps(_srcset_ids(sid))
    db = _db(store(nd))
    try:
        ips = [ip for (ip,) in db.execute("SELECT DISTINCT a.ip FROM srcset_ip x JOIN ip a ON a.id = x.ip WHERE x.srcset "
                                          f"IN (SELECT value FROM json_each(?)) ORDER BY a.ip LIMIT {PAGE} OFFSET ?",
                                          (ids, int(offset)))]
        n = db.execute("SELECT count(DISTINCT ip) FROM srcset_ip WHERE srcset IN (SELECT value FROM json_each(?))",
                       (ids,)).fetchone()[0]
        return {"ips": ips, "total": n, "offset": int(offset), "page": PAGE}
    finally:
        db.close()


def feed(nd, t0, t1, limit=120):
    """Request groups first seen in (t0, t1], oldest first."""
    p = store(nd)
    db = _db(p)
    try:
        out, names = [], {}                     # a source set's addresses, read once per call
        for t, cat, phase, site, path, param, value, sid in db.execute(
                "SELECT g.t, p.cat, p.phase, t.site, t.path, p.param, p.value, g.srcset FROM grp g "
                "JOIN payload p ON p.id = g.payload JOIN target t ON t.id = g.target "
                "WHERE p.attack = 1 AND g.t > ? AND g.t <= ? ORDER BY g.t LIMIT ?", (float(t0), float(t1), int(limit))):
            if sid not in names:
                names[sid] = ([ip for (ip,) in db.execute("SELECT a.ip FROM srcset_ip x JOIN ip a ON a.id = x.ip "
                                                          "WHERE x.srcset = ? ORDER BY a.ip LIMIT 3", (sid,))],
                              db.execute("SELECT n FROM srcset WHERE id = ?", (sid,)).fetchone()[0])
            ips, n = names[sid]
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


def sql_xlsx(nd, text, timeout_s=300):
    """Every row of a SQL console statement as a workbook (X6); returns its temporary path (xlsx.stream_and_remove)."""
    from voyager import xlsx
    cols, rows = attack_store.iter_query(store(nd), text, timeout_s=timeout_s)
    try:
        return xlsx.write_temp([("Query", cols, rows)], "query.xlsx")
    finally:
        rows.close()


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
EXPORT_PART_BYTES = 16 * 2**20   # JSON per part of attack_map.data.js (each part is decoded on its own in the page)


class _Parts:
    """attack_map.data.js built a part at a time: each part a gzip + base64 JSON object of some keys; the page
    merges them. No part, and no whole-copy string, grows past EXPORT_PART_BYTES of JSON."""

    def __init__(self):
        import base64
        import gzip
        self._enc = lambda txt: base64.b64encode(gzip.compress(txt.encode("utf-8"), 6)).decode("ascii")
        self.parts, self.cur, self.size = [], {}, 0

    def add(self, kind, key, val):
        f = json.dumps(str(key)) + ":" + json.dumps(val, ensure_ascii=False, separators=(",", ":"))
        self.cur.setdefault(kind, []).append(f)
        self.size += len(f)
        if self.size >= EXPORT_PART_BYTES:
            self.flush()

    def flush(self):
        if self.cur:
            self.parts.append(self._enc("{" + ",".join(json.dumps(k) + ":{" + ",".join(v) + "}"
                                                       for k, v in self.cur.items()) + "}"))
        self.cur, self.size = {}, 0

    def whole(self, obj):
        self.parts.insert(0, self._enc(json.dumps(obj, ensure_ascii=False, separators=(",", ":"))))


def export(nd, title=""):
    """A copy of the ring map that opens without Voyager: (html, data.js). Every figure of the run; the activity
    per address and site (the page groups it as you open and close); details of every group, address and site, of
    what the payloads reached for and of the callback hosts, each with every payload. A payload's own fields are
    stored once (pays); a detail lists [id, first time, requests, statuses, source sets] as that node saw it, so the
    copy grows with the payloads, not with payloads x nodes. Each node takes one pass over its request groups."""
    root = Path(attack_store.__file__).resolve().parent
    summ = dict(summary2(nd, title))
    out = _Parts()
    seen, want = set(), set()
    p = store(nd)
    db = _db(p)
    try:
        act = [list(r) for r in db.execute(
            "SELECT ip, site, bucket, cat, phase, requests, groups, bi, bo, t_end FROM act_ip_site")]
        n_groups = db.execute("SELECT count(*) FROM grp g JOIN payload p ON p.id = g.payload WHERE p.attack = 1").fetchone()[0]

        def put(nid, sel):
            w, args = _where2(db, sel)
            d = _figures2(db, sel, w, args)
            ids = []
            for r in _rows2(db, w, args, limit=None):
                ids.append([r[0], r[1], r[2], r[3], r[4]])
                want.update(r[4])
                if r[0] not in seen:
                    seen.add(r[0])
                    out.add("pays", r[0], _pay(r))
            d.update(list=ids, offset=0)
            out.add("details", "node:" + nid, d)
        kids, kids_s, leaves = defaultdict(list), defaultdict(list), {}
        for n in summ["nodes_src"]:
            kids[n["parent"]].append(n)
        for n in summ["nodes_site"]:
            kids_s[n["parent"]].append(n)

        def lv(n, side):
            k = (side, n["id"])
            if k not in leaves:
                ch = (kids_s if side == "site" else kids)[n["id"]]
                leaves[k] = [x for c in ch for x in lv(c, side)] if ch else [n["label"] if side == "src" else n["site"]]
            return leaves[k]
        for side, nodes, key in (("src", summ["nodes_src"], "srcs"), ("site", summ["nodes_site"], "sites")):
            for n in nodes:
                put(n["id"], {key: lv(n, side)})
        for r in summ["res"]:
            put(r["id"], {"res": [int(r["id"][2:])]})
        for c in summ["callbacks"]:
            put(c["id"], {"res": c["ids"]})
        cur, ips = None, []                      # every address of the payloads' source sets (a row shows six)
        for sid, ip in db.execute("SELECT x.srcset, a.ip FROM srcset_ip x JOIN ip a ON a.id = x.ip "
                                  "WHERE x.srcset IN (SELECT value FROM json_each(?)) ORDER BY x.srcset, a.ip",
                                  (json.dumps(sorted(want)),)):
            if sid != cur:
                if cur is not None:
                    out.add("srcsets", cur, ips)
                cur, ips = sid, []
            ips.append(ip)
        if cur is not None:
            out.add("srcsets", cur, ips)
    finally:
        db.close()
    out.flush()
    by_host = defaultdict(list)                  # the authentication events, read once
    for e in _auth_events(nd):
        by_host[(e.get("target_host") or e.get("host") or "").strip()].append(e)
    dbs = {d["label"]: db_detail(nd, d["label"], events=by_host.get(d["label"], [])) for d in summ["dbs"]}
    fd = feed(nd, -1e18, 1e18, EXPORT_FEED_MAX) if n_groups <= EXPORT_FEED_MAX else []
    notes = []
    if n_groups > EXPORT_FEED_MAX:
        notes.append(f"live feed left out ({n_groups:,} request groups)")
    notes.append("details of every group, address, site, resource and callback with all their payloads; an arrow's "
                 "payloads are in its address's details")
    summ["export_note"] = "Exported copy · " + "; ".join(notes) + " · every figure covers the whole run"
    out.whole({"summary": summ, "act": act, "dbs": dbs, "feed": fd})
    data_js = "window.ATTACK_MAP_DATA_Z = " + json.dumps(out.parts) + ";\n"
    html = (root / "attack_map_app.html").read_text(encoding="utf-8")
    html = html.replace('<body data-api="__API__">', '<body data-api="">\n<script src="attack_map.data.js"></script>', 1)
    return html, data_js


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


# ================================================================== ring map (v2): groups, resources, callbacks
import re as _re
_USERINFO = _re.compile(r"(//[^/@\s:]*):[^/@\s]*@")


def mask_secret(v):
    """user:password@ in a URL shown on the map: the password is replaced (the store keeps the original)."""
    return _USERINFO.sub(r"\1:****@", str(v or ""))


def _auth_files(nd):
    ed = Path(nd).parent.parent / "entities"
    return ed / "auth_events.jsonl", ed / "auth_events.csv"


def _auth_db(nd):
    p = Path(nd).parent.parent / "entities" / "mapper.db"
    if not p.is_file():
        return None
    import sqlite3
    con = sqlite3.connect(f"file:{p.as_posix()}?mode=ro", uri=True, timeout=60)
    try:
        ok = con.execute("SELECT 1 FROM sqlite_master WHERE name = 'auth_block'").fetchone()
    finally:
        con.close()
    return p if ok else None


def _auth_events(nd):
    """The investigation's authentication events, streamed in time order: the entity mapper's table
    (entities/mapper.db, Stage 4.3), or an older investigation's auth_events.jsonl / auth_events.csv (U1)."""
    if _auth_db(nd):
        import auth_analysis as aa
        from voyager import mapper_store as ms
        for e in ms.auth_events(Path(nd).parent.parent / "entities"):
            yield dict(zip(aa.EVENT_COLS, aa.event_row(e)))
        return
    j, c = _auth_files(nd)
    if j.is_file():
        with open(j, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    yield json.loads(line)
    elif c.is_file():
        import csv
        with open(c, encoding="utf-8-sig", newline="") as fh:
            yield from csv.DictReader(fh)


def _auth_mtime(nd):
    if _auth_db(nd):
        ed = Path(nd).parent.parent / "entities"
        return max(p.stat().st_mtime_ns for p in (ed / "mapper.db", ed / "mapper.db-wal") if p.is_file())
    j, c = _auth_files(nd)
    return j.stat().st_mtime_ns if j.is_file() else c.stat().st_mtime_ns if c.is_file() else 0


def _epoch(s):
    from datetime import datetime, timezone
    try:
        return datetime.strptime(s[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
    except (TypeError, ValueError):
        return None


def summary2(nd, title=""):
    p = store(nd)
    if not attack_store.has_ring(p):
        raise LookupError("This store was built by an earlier version: it needs an update for the ring map.")

    def build():
        base = summary(nd, title)
        db = _db(p)
        try:
            fig = {(r[0], r[1]): r[2:] for r in db.execute(
                "SELECT side, id, payloads, requests, first, last, level, members FROM node_fig")}
            src_leaf = {r[0]: r for r in db.execute("SELECT ip, payloads, requests, first, last, level FROM src")}
            nodes_src = []
            for nid, par, kind, label, ip in db.execute("SELECT id, parent, kind, label, ip FROM src_node"):
                f = src_leaf.get(ip)
                f = (f[1], f[2], f[3], f[4], f[5], 1) if f else fig.get(("src", nid), (0, 0, None, None, 0, 0))
                nodes_src.append({"id": nid, "parent": par, "kind": kind, "label": label, "payloads": f[0],
                                  "requests": f[1], "first": f[2], "last": f[3], "level": f[4], "members": f[5]})
            site_leaf = {r[0]: r for r in db.execute("SELECT site, payloads, requests, first, last, level, paths FROM site")}
            nodes_site = []
            for nid, par, kind, label, site in db.execute("SELECT id, parent, kind, label, site FROM site_node"):
                f = site_leaf.get(site)
                paths_ = f[6] if f else 0
                f = (f[1], f[2], f[3], f[4], f[5], 1) if f else fig.get(("site", nid), (0, 0, None, None, 0, 0))
                nodes_site.append({"id": nid, "parent": par, "kind": kind, "label": label, "site": site, "paths": paths_,
                                   "payloads": f[0], "requests": f[1], "first": f[2], "last": f[3], "level": f[4],
                                   "members": f[5]})
            pairs = db.execute("SELECT ip, site, level, payloads, requests, first FROM pair").fetchall()
            res, res_links, cbs, cb_links = [], [], {}, []
            kinds = dict(db.execute("SELECT id, kind FROM res"))
            vals = dict(db.execute("SELECT id, value FROM res"))
            tot = dict(db.execute("SELECT res, count(DISTINCT payload) FROM res_pay GROUP BY res"))
            for rid, site, pay, req, first, last, rk in db.execute(
                    "SELECT res, site, payloads, requests, first, last, phase_rank FROM res_site"):
                k = kinds[rid]
                if k.startswith("callback_"):
                    host = attack_store._host_of(vals[rid]) or vals[rid]
                    c = cbs.setdefault(host, {"id": "cb:" + host, "host": host, "values": [], "payloads": 0, "ids": []})
                    if rid not in c["ids"]:
                        c["ids"].append(rid)
                    if mask_secret(vals[rid]) not in c["values"]:
                        c["values"].append(mask_secret(vals[rid]))
                    c["payloads"] += 0
                    cb_links.append(["cb:" + host, site, pay, req, first, last, rk])
                else:
                    res_links.append(["r:" + str(rid), site, pay, req, first, last, rk])
            for rid, k in kinds.items():
                if not k.startswith("callback_"):
                    res.append({"id": "r:" + str(rid), "kind": k, "label": mask_secret(vals[rid]), "payloads": tot.get(rid, 0)})
            for c in cbs.values():
                c["payloads"] = db.execute(
                    "SELECT count(DISTINCT rp.payload) FROM res_pay rp JOIN res r ON r.id = rp.res WHERE r.id IN "
                    "(SELECT value FROM json_each(?))",
                    (json.dumps([i for i, v in vals.items() if kinds[i].startswith("callback_")
                                 and (attack_store._host_of(v) or v) == c["host"]]),)).fetchone()[0]
        finally:
            db.close()
        # database servers from the investigation's authentication events (entity mapper)
        ips = {n["label"] for n in nodes_src if n["kind"] == "address"}
        short = {}
        for n in nodes_site:
            if n["kind"] == "site" and n["site"]:
                short.setdefault(n["site"].split(".")[0].lower(), n["site"])
        dbs, db_src, db_site = {}, defaultdict(lambda: {"failed": 0, "ok": 0, "other": 0, "first": None, "last": None}), defaultdict(int)
        for e in _auth_events(nd):
            host = (e.get("target_host") or e.get("host") or "").strip()
            if not host:
                continue
            d = dbs.setdefault(host, {"id": "db:" + host, "label": host, "events": 0, "failed": 0, "ok": 0, "sources": set()})
            d["events"] += 1
            res_ = (e.get("result") or "").lower()
            kind = "ok" if res_ in ("success", "ok") else "failed" if res_ in ("failure", "failed", "locked") else "other"
            d[kind if kind != "other" else "events"] += 0 if kind == "other" else 1
            src = (e.get("src_ip") or "").strip()
            if src:
                d["sources"].add(src)
            t = _epoch(e.get("time_utc"))
            if src in ips:
                x = db_src[(src, "db:" + host)]
                x[kind] += 1
                if t is not None:
                    x["first"] = t if x["first"] is None else min(x["first"], t)
                    x["last"] = t if x["last"] is None else max(x["last"], t)
            sh = (e.get("src_host") or "").split(".")[0].lower()
            if sh and sh in short:
                db_site[(short[sh], "db:" + host)] += 1
        for d in dbs.values():
            d["sources"] = len(d["sources"])
        out = dict(base)
        out.pop("sources", None), out.pop("sites", None), out.pop("pairs", None)
        out.update({"nodes_src": nodes_src, "nodes_site": nodes_site, "pairs": pairs, "res": res, "res_links": res_links,
                    "callbacks": list(cbs.values()), "cb_links": cb_links, "dbs": list(dbs.values()),
                    "db_src": [[k[0], k[1], v["failed"], v["ok"], v["other"], v["first"], v["last"]] for k, v in db_src.items()],
                    "db_site": [[k[0], k[1], n] for k, n in db_site.items()]})
        return out
    return _cached(p, ("summary2", title, _auth_mtime(nd)), build)


def act2(nd, src_map, site_map, path_sites=()):
    """Drawing activity between the nodes shown: src_map {address: node}, site_map {site: node}; sites in
    path_sites are drawn per path (node 'p:<site>\\t<path>'). Rows: [source node, target node, bucket, category,
    phase, requests, request groups, request bytes, response bytes, last time seen]."""
    p = store(nd)
    key = ("act2", json.dumps(src_map, sort_keys=True), json.dumps(site_map, sort_keys=True), tuple(sorted(path_sites)))

    def build():
        db = sqlite3.connect(f"file:{p.resolve().as_posix()}?mode=ro", uri=True, check_same_thread=False)
        try:
            db.executescript("CREATE TEMP TABLE ms(ip TEXT PRIMARY KEY, node TEXT); CREATE TEMP TABLE mt(site TEXT PRIMARY KEY, node TEXT);"
                             "CREATE TEMP TABLE mp(site TEXT PRIMARY KEY);")
            db.executemany("INSERT INTO ms VALUES (?,?)", list(src_map.items()))
            db.executemany("INSERT INTO mt VALUES (?,?)", list(site_map.items()))
            db.executemany("INSERT INTO mp VALUES (?)", [(s_,) for s_ in path_sites])
            rows = db.execute("""SELECT ms.node, mt.node, a.bucket, a.cat, a.phase, sum(a.requests), sum(a.groups), sum(a.bi),
                                 sum(a.bo), max(a.t_end) FROM act_ip_site a JOIN ms ON ms.ip = a.ip JOIN mt ON mt.site = a.site
                                 WHERE a.site NOT IN (SELECT site FROM mp) GROUP BY 1, 2, 3, 4, 5""").fetchall()
            if path_sites:
                rows += db.execute("""SELECT ms.node, 'p:' || t.site || char(9) || t.path, a.bucket, a.cat, a.phase,
                                      sum(a.requests), sum(a.groups), sum(a.bi), sum(a.bo), max(a.t_end)
                                      FROM act a JOIN target t ON t.id = a.target JOIN mp ON mp.site = t.site
                                      JOIN srcset_ip x ON x.srcset = a.srcset JOIN ip i ON i.id = x.ip JOIN ms ON ms.ip = i.ip
                                      GROUP BY 1, 2, 3, 4, 5""").fetchall()
            return [list(r) for r in rows]
        finally:
            db.close()
    return _cached(p, key, build)


def _where2(db, sel):
    cond, args = ["p.attack = 1"], []
    if sel.get("srcs") is not None:
        ids = [r[0] for r in db.execute("SELECT DISTINCT x.srcset FROM srcset_ip x JOIN ip i ON i.id = x.ip "
                                        "WHERE i.ip IN (SELECT value FROM json_each(?))", (json.dumps(sel["srcs"]),))]
        cond.append("g.srcset IN (SELECT value FROM json_each(?))")
        args.append(json.dumps(ids))
    if sel.get("sites") is not None:
        cond.append("t.site IN (SELECT value FROM json_each(?))")
        args.append(json.dumps(sel["sites"]))
    if sel.get("path"):
        cond.append("t.path = ?")
        args.append(sel["path"])
    if sel.get("res") is not None:
        cond.append("g.payload IN (SELECT payload FROM res_pay WHERE res IN (SELECT value FROM json_each(?)))")
        args.append(json.dumps(sel["res"]))
    return " AND ".join(cond), args


def _figures2(db, sel, w, args):
    """A selection's figures: totals, phases, categories, statuses, sources, targets, points and resources."""
    base = "FROM grp g JOIN payload p ON p.id = g.payload JOIN target t ON t.id = g.target WHERE " + w
    n_pay, req, t0, t1, bi, bo, groups = db.execute(
        "SELECT count(DISTINCT g.payload), sum(g.requests), min(g.t), max(g.t), "
        "sum(coalesce(p.req_avg, 0) * g.requests), sum(coalesce(p.resp_avg, 0) * g.requests), count(*) " + base, args).fetchone()
    phases = dict(db.execute("SELECT p.phase, min(g.t) " + base + " GROUP BY p.phase", args).fetchall())
    cats = db.execute("SELECT p.cat, count(*) n " + base + " GROUP BY p.cat ORDER BY n DESC", args).fetchall()
    statuses = sorted({x for (v,) in db.execute("SELECT DISTINCT g.statuses " + base, args) if v for x in v.split(",")})
    srcs = db.execute("SELECT count(DISTINCT x.ip) FROM srcset_ip x WHERE x.srcset IN (SELECT DISTINCT g.srcset "
                      + base + ")", args).fetchone()[0]
    targets = db.execute("SELECT count(DISTINCT g.target) " + base, args).fetchone()[0]
    points = [{"key": f"{site_}{path_} ? {param or '-'}", "payloads": n_,
               "in_order": bool(io_) if io_ is not None else None, "trend": tr}
              for site_, path_, param, n_, io_, tr in db.execute(
                  "SELECT x.site, x.path, x.param, x.n, pt.in_order, pt.trend FROM (SELECT t.site site, t.path path, "
                  "p.param param, count(DISTINCT g.payload) n " + base + " GROUP BY t.site, t.path, p.param) x "
                  "LEFT JOIN point pt ON pt.site = x.site AND pt.path = x.path AND pt.param = x.param "
                  "ORDER BY x.n DESC", args)]
    resources_ = [{"kind": k, "label": mask_secret(v), "payloads": n} for k, v, n in db.execute(
        "SELECT r.kind, r.value, count(DISTINCT g.payload) n FROM res_pay rp JOIN res r ON r.id = rp.res "
        "JOIN grp g ON g.payload = rp.payload JOIN payload p ON p.id = g.payload JOIN target t ON t.id = g.target "
        "WHERE " + w + " GROUP BY r.id ORDER BY n DESC", args)] if sel.get("res") is None else []
    return {"payloads": n_pay or 0, "requests": req or 0, "groups": groups or 0, "first": t0, "last": t1,
            "bi": bi or 0, "bo": bo or 0, "phases": phases, "cats": cats, "statuses": statuses, "sources": srcs,
            "targets": targets, "points": points, "resources": resources_, "page": PAGE}


def _rows2(db, w, args, offset=0, limit=PAGE):
    """A selection's payloads in order (all of them with limit None): (id, first time, requests, statuses, source set
    ids, phase, cat, value, param, target, req_avg, resp_avg, resp_max, resp_ratio) with its figures in the selection."""
    q = ("SELECT p.id, min(g.t) ft, sum(g.requests), group_concat(DISTINCT g.statuses), group_concat(DISTINCT g.srcset), "
         "p.phase, p.cat, p.value, p.param, t.site || t.path, p.req_avg, p.resp_avg, p.resp_max, p.resp_ratio "
         "FROM grp g JOIN payload p ON p.id = g.payload JOIN target t ON t.id = g.target WHERE " + w
         + " GROUP BY p.id ORDER BY ft, p.id")
    if limit is not None:
        q += f" LIMIT {int(limit)} OFFSET {int(offset)}"
    for r in db.execute(q, args):
        yield (r[0], r[1], r[2], sorted({x for v in (r[3] or "").split(",") if v for x in [v]}),
               sorted({int(x) for x in str(r[4] or "").split(",") if x}), *r[5:])


def _pay(r):
    """The payload's own fields (the same in every selection)."""
    return {"id": r[0], "phase": r[5], "cat": r[6], "value": mask_secret(r[7]), "param": r[8], "target": r[9],
            "req_avg": r[10], "resp_avg": r[11], "resp_max": r[12], "resp_ratio": r[13]}


def _srcset_ids(sid):
    try:
        return sorted({int(x) for x in str(sid).split(",") if x.strip()})
    except ValueError:
        return []


def detail2(nd, sel, offset=0):
    """Exact figures for any node or arrow of the ring map: sel has any of srcs (addresses), sites, path, res
    (resource ids), and the payloads in order, a page at a time; a payload row names the first six addresses of all
    the source sets that sent it in the selection, and their number."""
    p = store(nd)
    db = _db(p)
    try:
        w, args = _where2(db, sel)
        d = _figures2(db, sel, w, args)
        pays = []
        for r in _rows2(db, w, args, offset):
            ids = json.dumps(r[4])
            ips = [ip for (ip,) in db.execute("SELECT DISTINCT a.ip FROM srcset_ip x JOIN ip a ON a.id = x.ip "
                                              "WHERE x.srcset IN (SELECT value FROM json_each(?)) ORDER BY a.ip LIMIT 6",
                                              (ids,))]
            nips = (db.execute("SELECT n FROM srcset WHERE id = ?", (r[4][0],)).fetchone()[0] if len(r[4]) == 1 else
                    db.execute("SELECT count(DISTINCT ip) FROM srcset_ip WHERE srcset IN (SELECT value FROM json_each(?))",
                               (ids,)).fetchone()[0])
            pays.append(dict(_pay(r), t=r[1], n=r[2], statuses=r[3], srcs=ips, nsrcs=nips,
                             srcset=",".join(map(str, r[4]))))
        d.update(list=pays, offset=int(offset))
        return d
    finally:
        db.close()


def db_detail(nd, host, srcs=None, events=None):
    """A database server's authentication events from the entity mapper: per result, account and source, and every
    event, identical ones (the time aside) on one row with their count, first and last time."""
    from collections import Counter
    ev = [e for e in (_auth_events(nd) if events is None else events) if (e.get("target_host") or e.get("host") or "").strip() == host
          and (srcs is None or (e.get("src_ip") or "") in srcs)]
    res_, acc, src = Counter(), Counter(), Counter()
    for e in ev:
        res_[e.get("result") or "-"] += 1
        acc[e.get("account") or "-"] += 1
        src[(e.get("src_ip") or "-") + (" (" + e["src_host"] + ")" if e.get("src_host") else "")] += 1
    ts = sorted(e.get("time_utc") or "" for e in ev if e.get("time_utc"))
    rows = {}
    for e in ev:
        k = tuple(e.get(f) or "" for f in DB_EVENT_KEY)
        r = rows.get(k)
        if r is None:
            r = rows[k] = dict(zip(DB_EVENT_KEY, k), count=0, first=None, last=None)
        r["count"] += 1
        t = e.get("time_utc") or None
        if t:
            r["first"] = t if r["first"] is None else min(r["first"], t)
            r["last"] = t if r["last"] is None else max(r["last"], t)
    return {"events": len(ev), "results": res_.most_common(), "accounts": acc.most_common(),
            "sources": src.most_common(), "first": ts[0] if ts else None, "last": ts[-1] if ts else None,
            "list": sorted(rows.values(), key=lambda r: (r["first"] or "", r["account"]))}


DB_EVENT_KEY = ("kind", "result", "meaning", "account", "target", "privilege", "auth", "src_ip", "src_host", "os_user",
                "program", "via", "sourcetype")


if __name__ == "__main__":
    import argparse
    import sys
    ap = argparse.ArgumentParser(description="Export a run's attack map (opens without Voyager)")
    ap.add_argument("cmd", choices=["export"])
    ap.add_argument("run_dir")
    ap.add_argument("--title", default="")
    a = ap.parse_args()
    export_zip(a.run_dir, a.title)
