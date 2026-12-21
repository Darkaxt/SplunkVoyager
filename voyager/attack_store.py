"""Attack store: one SQLite file per network run with every payload and every request group of its analysis.

  python attack_store.py build analysis.json.gz [-o attack.db]
  python attack_store.py query attack.db "SELECT cat, count(*) FROM payload GROUP BY cat"

Built once from Payload Analyzer's full output (plain or .gz, read element by element) and the merged requests
(sizes, statuses), so the map, the report and SQL queries work on all of it instead of a sample.

Tables
  payload   one row per distinct payload (Payload Analyzer unit): category, phase, technique lane, rules,
            site/path/parameter (first target), decoded and raw value, first/last seen, requests, request groups,
            complexity, average request/response size, response vs the median of its site + path
  grp       one row per request group (a site + path + query string over the whole range, from the merge):
            the payload it carries, target, first/last seen, requests, source address set, line in
            requests.jsonl(.gz), request/response bytes, statuses, actions
  srcset    each distinct set of source addresses once (groups share them: a dozen or more addresses per group
            would otherwise mean a row per group and address)
  srcset_ip one row per set and address
  target    site + path
  detail    per payload, Payload Analyzer's analysis (steps, techniques, artifacts, decoding chain): zlib JSON
  meta      the analysis meta and how the store was built
Views for queries: payloads (payload + target), events (group + payload + target + addresses as text),
event_ips (one row per group and address).
"""
import argparse
from array import array
import json
import math
import os
import random
import sqlite3
import sys
import time
import zlib
from collections import defaultdict
from datetime import datetime
from pathlib import Path

from voyager import progress
from voyager import vendored
from voyager import common

HERE = Path(__file__).resolve().parents[1]          # the repository root
VERSION = 1
SCHEMA = """
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE target(id INTEGER PRIMARY KEY, site TEXT, path TEXT);
CREATE TABLE ip(id INTEGER PRIMARY KEY, ip TEXT);
CREATE TABLE srcset(id INTEGER PRIMARY KEY, n INTEGER);
CREATE TABLE srcset_ip(srcset INTEGER, ip INTEGER, PRIMARY KEY (srcset, ip)) WITHOUT ROWID;
CREATE TABLE payload(id INTEGER PRIMARY KEY, uid TEXT, cat TEXT, attack INTEGER, phase TEXT, lane TEXT, rule TEXT,
  rules TEXT, target INTEGER, param TEXT, value TEXT, raw TEXT, first REAL, last REAL,
  requests INTEGER, groups INTEGER, targets INTEGER, cx REAL, req_avg REAL, resp_avg REAL, resp_max INTEGER,
  resp_ratio REAL, series TEXT);
CREATE TABLE grp(id INTEGER PRIMARY KEY, payload INTEGER, target INTEGER, t REAL, t_last REAL, requests INTEGER,
  srcset INTEGER, line INTEGER, req_bytes INTEGER, req_n INTEGER, resp_bytes INTEGER, resp_n INTEGER,
  resp_max INTEGER, statuses TEXT, actions TEXT);
CREATE TABLE detail(payload INTEGER PRIMARY KEY, z BLOB);
"""
INDEXES = """
CREATE INDEX grp_payload ON grp(payload);
CREATE INDEX grp_target ON grp(target);
CREATE INDEX grp_srcset ON grp(srcset);
CREATE INDEX grp_t ON grp(t);
CREATE INDEX grp_line ON grp(line);
CREATE INDEX srcset_ip_ip ON srcset_ip(ip, srcset);
CREATE UNIQUE INDEX ip_ip ON ip(ip);
CREATE INDEX payload_cat ON payload(cat, phase);
CREATE INDEX payload_target ON payload(target, param);
CREATE INDEX target_site ON target(site, path);
CREATE VIEW payloads AS SELECT p.*, t.site, t.path FROM payload p JOIN target t ON t.id = p.target;
CREATE VIEW srcsets AS SELECT s.id, s.n, (SELECT group_concat(a.ip, ', ') FROM srcset_ip x JOIN ip a ON a.id = x.ip
  WHERE x.srcset = s.id) AS ips FROM srcset s;
CREATE VIEW events AS SELECT g.id, g.t, g.t_last, g.requests, g.req_bytes, g.resp_bytes, g.statuses, g.actions,
  g.line, t.site, t.path, p.id AS payload, p.cat, p.phase, p.param, p.value, g.srcset,
  (SELECT group_concat(a.ip, ', ') FROM srcset_ip x JOIN ip a ON a.id = x.ip WHERE x.srcset = g.srcset) AS ips
  FROM grp g JOIN target t ON t.id = g.target JOIN payload p ON p.id = g.payload;
CREATE VIEW event_ips AS SELECT g.id, g.t, g.requests, a.ip, t.site, t.path, p.id AS payload, p.cat, p.phase
  FROM grp g JOIN srcset_ip x ON x.srcset = g.srcset JOIN ip a ON a.id = x.ip JOIN target t ON t.id = g.target
  JOIN payload p ON p.id = g.payload;
"""


def _rb():
    return vendored.module("report_builder")


def _phase(item):
    """(phase, lane, primary rule) as the report computes them; None phase outside the attack categories."""
    cat, rules, analysis, value = item
    rb = _rb()
    if cat not in rb.ATTACK:
        return None, None, rules[0] if rules else None
    try:
        calls = rb.extract_error_channel(value, expressions=True, include_constants=True) if cat == "sqli" else []
        lane = rb.lane_of(cat, rules)
        phase = rb.phase_of(cat, lane, rules, analysis, value, calls)
        if cat == "sqli" and phase in ("enumeration", "extraction"):
            lane = rb.LANES["sqli"][2 if phase == "enumeration" else 3]
        return phase, lane, rules[0] if rules else None
    except Exception:
        return "probing", None, rules[0] if rules else None


# ------------------------------------------------------------------ resources the payloads reach for
RES_KINDS = ("db_object", "dbms", "file", "internal_host", "internal_url", "command", "callback_host", "callback_url")


def _host_of(v):
    from urllib.parse import urlsplit
    v = str(v).strip()
    try:
        h = urlsplit(v if "://" in v else "//" + v).hostname or ""
    except ValueError:
        h = ""
    return h.lower().strip(".")


def _internal(host, own):
    """Loopback, private, link-local addresses, single-label names, and names under one of the run's own domains
    (own: registered parents of the attacked sites) are internal; any other host is outside."""
    import ipaddress
    if not host:
        return False
    try:
        a = ipaddress.ip_address(host)
        return a.is_private or a.is_loopback or a.is_link_local or a.is_reserved or a.is_unspecified
    except ValueError:
        pass
    if host == "localhost" or "." not in host:
        return True
    return any(host == d or host.endswith("." + d) for d in own)


def resources_of(an, own):
    """[(kind, value)] of one payload's analysis: database objects and type, files, internal hosts and URLs,
    commands, and external hosts and URLs it calls back to."""
    a = an.get("artifacts") or {}
    out = []
    for v in a.get("db_objects") or []:
        out.append(("db_object", str(v)))
    if an.get("dbms_hint"):
        out.append(("dbms", str(an["dbms_hint"])))
    for v in a.get("file_paths") or []:
        v = str(v)
        if v.strip("./\\"):                          # a path, not just the traversal
            out.append(("file", v))
    cmds = [str(v) for v in a.get("commands") or []]
    for v in cmds:
        if " " in v.strip() or not any(v in c and c != v for c in cmds):     # 'curl' alone: part of 'curl http://…'
            out.append(("command", v))
    urls = [str(v) for v in a.get("urls") or []]
    for v in urls:
        out.append(("internal_url" if _internal(_host_of(v), own) else "callback_url", v))
    url_hosts = {_host_of(v) for v in urls}
    for v in a.get("hosts") or []:
        h = _host_of(v)
        if h and h not in url_hosts:
            out.append(("internal_host" if _internal(h, own) else "callback_host", h))
    return list(dict.fromkeys(out))


def _own_domains(sites):
    """Registered parents of the attacked sites (last two labels; three under a two-letter second level such as
    co.uk): hosts under them count as internal."""
    import ipaddress
    out = set()
    for s_ in sites:
        try:
            ipaddress.ip_address(s_)
            continue
        except ValueError:
            pass
        lab = s_.lower().strip(".").split(".")
        if len(lab) >= 2:
            k = 3 if len(lab) >= 3 and len(lab[-2]) <= 3 and len(lab[-1]) == 2 and lab[-2] in ("co", "com", "ac", "gov", "org", "net", "edu") else 2
            out.add(".".join(lab[-k:]))
    return out


def resources(db, log=None):
    """res (kind, value) and res_pay (resource, payload) from every payload's stored analysis."""
    progress.stage("Attack store: resources")
    log = log or (lambda m: None)
    db.executescript("""DROP TABLE IF EXISTS res; DROP TABLE IF EXISTS res_pay;
        CREATE TABLE res(id INTEGER PRIMARY KEY, kind TEXT, value TEXT);
        CREATE TABLE res_pay(res INTEGER, payload INTEGER);""")
    own = _own_domains(s_ for (s_,) in db.execute("SELECT DISTINCT site FROM target"))
    ids, rows, n, t0 = {}, [], 0, time.time()
    for pid, z in db.execute("SELECT d.payload, d.z FROM detail d JOIN payload p ON p.id = d.payload WHERE p.attack = 1"):
        n += 1
        an = (json.loads(zlib.decompress(z)) or {}).get("analysis") or {}
        for k in resources_of(an, own):
            i = ids.get(k)
            if i is None:
                i = ids[k] = len(ids) + 1
            rows.append((i, pid))
        if len(rows) > 100000:
            db.executemany("INSERT INTO res_pay VALUES (?,?)", rows)
            rows.clear()
        if n % 500000 == 0:
            log(f"[{datetime.now():%H:%M:%S}] Resources: {n:,} payloads read ({n / (time.time() - t0):,.0f}/s)")
    db.executemany("INSERT INTO res_pay VALUES (?,?)", rows)
    db.executemany("INSERT INTO res VALUES (?,?,?)", [(i, k, v) for (k, v), i in ids.items()])
    db.executescript("CREATE INDEX res_pay_res ON res_pay(res); CREATE INDEX res_pay_payload ON res_pay(payload);")
    log(f"[{datetime.now():%H:%M:%S}] Resources: {len(ids):,} distinct ("
        + ", ".join(f"{k} {c:,}" for k, c in db.execute("SELECT kind, count(*) FROM res GROUP BY kind")) + ")")


# ------------------------------------------------------------------ groupings (the map opens them as space allows)
CLUSTER_SHARE = 0.5     # two addresses are one campaign when they share this share of the smaller one's request groups


def groupings(db, log=None):
    """src_node / site_node: the hierarchy each ring of the map opens.
    Sources: campaign (addresses that keep appearing in the same request groups) > network (/24, /48) > address.
    Sites: the domain tree (a parent with a single child is skipped) > site; bare-address sites under their /24."""
    progress.stage("Attack store: groupings")
    import ipaddress
    log = log or (lambda m: None)
    db.executescript("""DROP TABLE IF EXISTS src_node; DROP TABLE IF EXISTS site_node;
        CREATE TABLE src_node(id TEXT PRIMARY KEY, parent TEXT, kind TEXT, label TEXT, ip TEXT);
        CREATE TABLE site_node(id TEXT PRIMARY KEY, parent TEXT, kind TEXT, label TEXT, site TEXT);""")
    # campaigns: union of addresses that co-occur in most of their request groups
    groups_of, co = defaultdict(int), defaultdict(int)
    for sid_, n, ips in db.execute(
            "SELECT g.srcset, count(*), (SELECT group_concat(a.ip, ',') FROM srcset_ip x JOIN ip a ON a.id = x.ip "
            "WHERE x.srcset = g.srcset) FROM grp g JOIN payload p ON p.id = g.payload WHERE p.attack = 1 GROUP BY g.srcset"):
        lst = sorted(set((ips or "").split(",")) - {""})
        for ip in lst:
            groups_of[ip] += n
        if 1 < len(lst) <= 64:
            for i, a in enumerate(lst):
                for b in lst[i + 1:]:
                    co[(a, b)] += n
    parent = {ip: ip for ip in groups_of}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    for (a, b), n in co.items():
        if n >= CLUSTER_SHARE * min(groups_of[a], groups_of[b]):
            ra, rb = find(a), find(b)
            if ra != rb:
                parent[rb] = ra
    clusters = defaultdict(list)
    for ip in groups_of:
        clusters[find(ip)].append(ip)

    def net(ip):
        try:
            a = ipaddress.ip_address(ip)
            return str(ipaddress.ip_network(f"{a}/{24 if a.version == 4 else 48}", strict=False))
        except ValueError:
            return "other"
    rows = []
    for k, (root, ips) in enumerate(sorted(clusters.items(), key=lambda x: -len(x[1]))):
        top = None
        if len(ips) > 1:
            top = f"c{k + 1}"
            nets = {net(i) for i in ips}
            rows.append((top, None, "campaign", f"campaign {k + 1}: {len(ips)} addresses"
                         + (f" in {nets.pop()}" if len(nets) == 1 else f", {len(nets)} networks"), None))
        by_net = defaultdict(list)
        for ip in ips:
            by_net[net(ip)].append(ip)
        for nw, members in by_net.items():
            nid = (top + "/" if top else "") + "n:" + nw
            par = top
            if len(members) > 1 or (top and len(by_net) > 1):
                rows.append((nid, top, "network", nw, None))
                par = nid
            for ip in members:
                rows.append((ip, par, "address", ip, ip))
    db.executemany("INSERT INTO src_node VALUES (?,?,?,?,?)", rows)
    # sites: domain tree
    sites = [s_ for (s_,) in db.execute("SELECT site FROM site")]
    tree, kind = {}, {}
    for s_ in sites:
        try:
            a = ipaddress.ip_address(s_)
            chain = ["addresses", "a:" + str(ipaddress.ip_network(f"{a}/{24 if a.version == 4 else 48}", strict=False))]
        except ValueError:
            lab = s_.lower().split(".")
            reg = 3 if len(lab) >= 3 and len(lab[-2]) <= 3 and len(lab[-1]) == 2 else 2
            chain = [".".join(lab[-k:]) for k in range(reg, len(lab))]
            chain = ["d:" + c for c in chain]
        prev = None
        for c in chain:
            tree.setdefault(c, set())
            if prev:
                tree[prev].add(c)
            prev = c
        tree.setdefault("s:" + s_, set())
        if prev:
            tree[prev].add("s:" + s_)
    par = {c: p for p, kids in tree.items() for c in kids}

    def up(n):                                     # skip parents with a single child
        p = par.get(n)
        while p is not None and len(tree[p]) == 1:
            p = par.get(p)
        return p
    rows = []
    for n in tree:
        if n.startswith("s:"):
            rows.append((n, up(n), "site", n[2:], n[2:]))
        elif len(tree[n]) > 1:
            rows.append((n, up(n), "addresses" if n == "addresses" else "network" if n.startswith("a:") else "domain",
                         "bare addresses" if n == "addresses" else n[2:], None))
    db.executemany("INSERT INTO site_node VALUES (?,?,?,?,?)", rows)
    db.executescript("CREATE INDEX src_node_parent ON src_node(parent); CREATE INDEX site_node_parent ON site_node(parent);")
    log(f"[{datetime.now():%H:%M:%S}] Groupings: {sum(1 for c in clusters.values() if len(c) > 1):,} campaigns, "
        f"{db.execute('SELECT count(*) FROM site_node WHERE kind != ' + chr(39) + 'site' + chr(39)).fetchone()[0]:,} site groups")


def ring(db, log=None):
    """What the ring map needs beyond the pair tables: figures of every group (exact distinct payloads over the
    group's members), drawing activity per address and site, and which sites each resource was asked for on."""
    progress.stage("Attack store: ring figures")
    log = log or (lambda m: None)
    from voyager import network_map as nm
    db.executescript("""DROP TABLE IF EXISTS node_fig; DROP TABLE IF EXISTS act_ip_site; DROP TABLE IF EXISTS res_site;
        CREATE TABLE node_fig(side TEXT, id TEXT, payloads INTEGER, requests INTEGER, first REAL, last REAL,
          level INTEGER, members INTEGER, PRIMARY KEY (side, id));
        CREATE TABLE act_ip_site(ip TEXT, site TEXT, bucket INTEGER, cat TEXT, phase TEXT, requests INTEGER,
          groups INTEGER, bi REAL, bo REAL, t_end REAL);
        CREATE TABLE res_site(res INTEGER, site TEXT, payloads INTEGER, requests INTEGER, first REAL, last REAL,
          phase_rank INTEGER);""")
    rank = "CASE p.phase " + " ".join(f"WHEN '{k}' THEN {v}" for k, v in nm.PHASE_RANK.items()) + " ELSE 0 END"
    db.execute("""INSERT INTO act_ip_site SELECT i.ip, t.site, a.bucket, a.cat, a.phase, sum(a.requests), sum(a.groups),
                  sum(a.bi), sum(a.bo), max(a.t_end) FROM act a JOIN srcset_ip x ON x.srcset = a.srcset
                  JOIN ip i ON i.id = x.ip JOIN target t ON t.id = a.target GROUP BY 1, 2, 3, 4, 5""")
    db.execute("CREATE INDEX act_ip_site_ip ON act_ip_site(ip)")
    db.execute(f"""INSERT INTO res_site SELECT r.res, t.site, count(DISTINCT g.payload), sum(g.requests), min(g.t),
                   max(g.t), max({rank}) FROM res_pay r JOIN grp g ON g.payload = r.payload
                   JOIN payload p ON p.id = g.payload JOIN target t ON t.id = g.target GROUP BY 1, 2""")
    # groups: members, then exact figures
    kids = defaultdict(list)
    for nid, par in db.execute("SELECT id, parent FROM src_node"):
        kids[par].append(nid)
    leaf_ip = dict(db.execute("SELECT id, ip FROM src_node WHERE kind = 'address'"))

    def leaves(n, kd, leaf):
        if n in leaf:
            return [leaf[n]]
        return [x for c in kd.get(n, ()) for x in leaves(c, kd, leaf)]
    # each side: the group -> leaf pairs in a temp table, then ONE aggregation over grp for every group (C3)
    lv_ip = dict(db.execute("SELECT ip, level FROM src"))
    rows = []
    src_groups = [nid for (nid,) in db.execute("SELECT id FROM src_node WHERE kind != 'address'").fetchall()]
    db.execute("DROP TABLE IF EXISTS temp.ip_node")
    db.execute("CREATE TEMP TABLE ip_node(ip TEXT, node TEXT)")
    members = {}
    for nid in src_groups:
        ips = leaves(nid, kids, leaf_ip)
        members[nid] = (max((lv_ip.get(i, 0) for i in ips), default=0), len(ips))
        db.executemany("INSERT INTO temp.ip_node VALUES (?, ?)", [(i, nid) for i in ips])
    db.executescript("""DROP TABLE IF EXISTS temp.srcset_node;
        CREATE TEMP TABLE srcset_node(srcset INTEGER, node TEXT, PRIMARY KEY (srcset, node)) WITHOUT ROWID;
        INSERT OR IGNORE INTO temp.srcset_node SELECT x.srcset, n.node FROM temp.ip_node n
          JOIN ip i ON i.ip = n.ip JOIN srcset_ip x ON x.ip = i.id;
        DROP TABLE temp.ip_node;""")
    figs = {r[0]: r[1:] for r in db.execute(
        "SELECT s.node, count(DISTINCT g.payload), sum(g.requests), min(g.t), max(g.t) FROM temp.srcset_node s "
        "JOIN grp g ON g.srcset = s.srcset JOIN payload p ON p.id = g.payload WHERE p.attack = 1 GROUP BY s.node")}
    db.execute("DROP TABLE temp.srcset_node")
    for nid in src_groups:
        f = figs.get(nid, (0, None, None, None))
        rows.append(("src", nid, f[0], f[1], f[2], f[3], *members[nid]))
    kids = defaultdict(list)
    for nid, par in db.execute("SELECT id, parent FROM site_node"):
        kids[par].append(nid)
    leaf_site = dict(db.execute("SELECT id, site FROM site_node WHERE kind = 'site'"))
    lv_site = dict(db.execute("SELECT site, level FROM site"))
    site_groups = [nid for (nid,) in db.execute("SELECT id FROM site_node WHERE kind != 'site'").fetchall()]
    db.execute("DROP TABLE IF EXISTS temp.site_node_leaf")
    db.execute("CREATE TEMP TABLE site_node_leaf(site TEXT, node TEXT, PRIMARY KEY (site, node)) WITHOUT ROWID")
    members = {}
    for nid in site_groups:
        sites = leaves(nid, kids, leaf_site)
        members[nid] = (max((lv_site.get(x, 0) for x in sites), default=0), len(sites))
        db.executemany("INSERT OR IGNORE INTO temp.site_node_leaf VALUES (?, ?)", [(x, nid) for x in sites])
    figs = {r[0]: r[1:] for r in db.execute(
        "SELECT l.node, count(DISTINCT g.payload), sum(g.requests), min(g.t), max(g.t) FROM temp.site_node_leaf l "
        "JOIN target t ON t.site = l.site JOIN grp g ON g.target = t.id JOIN payload p ON p.id = g.payload "
        "WHERE p.attack = 1 GROUP BY l.node")}
    db.execute("DROP TABLE temp.site_node_leaf")
    for nid in site_groups:
        f = figs.get(nid, (0, None, None, None))
        rows.append(("site", nid, f[0], f[1], f[2], f[3], *members[nid]))
    db.executemany("INSERT INTO node_fig VALUES (?,?,?,?,?,?,?,?)", rows)
    db.commit()
    log(f"[{datetime.now():%H:%M:%S}] Ring map: {len(rows):,} groups, "
        f"{db.execute('SELECT count(*) FROM act_ip_site').fetchone()[0]:,} activity rows, "
        f"{db.execute('SELECT count(*) FROM res_site').fetchone()[0]:,} resource links")


RING_TABLES = ("res", "res_pay", "src_node", "site_node", "node_fig", "act_ip_site", "res_site")


def update(path, log=None):
    """Add what a newer Voyager needs to an existing store (no rebuild): resources, groupings, ring figures."""
    import shutil
    log = log or (lambda m: print(m, file=sys.stderr, flush=True))
    path = Path(path)
    # Work on a copy, swapped in at the end: without a journal (fast), a crash or a kill in the middle would
    # otherwise leave the only store half updated, and the map pages would read it while it changes.
    tmp = Path(str(path) + ".update.tmp")
    tmp.unlink(missing_ok=True)
    shutil.copyfile(path, tmp)
    db = sqlite3.connect(tmp)
    try:
        db.executescript("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA cache_size=-262144;")
        t0 = time.time()
        resources(db, log)
        groupings(db, log)
        ring(db, log)
        db.execute("INSERT OR REPLACE INTO meta VALUES ('ring', ?)", (json.dumps({"version": VERSION}),))
        db.commit()
    except BaseException:
        db.close()
        tmp.unlink(missing_ok=True)      # the store is left as it was
        raise
    db.close()
    for _ in range(120):                 # Windows: a map page may have the store open for a moment
        try:
            os.replace(tmp, path)
            break
        except PermissionError:
            time.sleep(0.5)
    else:
        raise PermissionError(f"could not replace {path}: it stayed open (updated copy kept as {tmp})")
    log(f"Store updated in {(time.time() - t0) / 60:,.1f} min")


def has_ring(path):
    db = sqlite3.connect(f"file:{Path(path).resolve().as_posix()}?mode=ro", uri=True)
    try:
        return db.execute("SELECT 1 FROM meta WHERE key = 'ring'").fetchone() is not None
    finally:
        db.close()


def _ts(rb, v):
    t = rb.parse_ts(v) if v else None
    return float(t) if t is not None else None


def store_path(analysis):
    return Path(analysis).with_name("attack.db")


def build(analysis, out=None, requests=None, log=None, workers=None, batch=20000):
    """Build the store beside the analysis (attack.db). Returns its path."""
    progress.stage("Attack store: reading the analysis")
    from voyager import network_feed as nf
    from concurrent.futures import ProcessPoolExecutor
    log = log or (lambda m: print(m, file=sys.stderr, flush=True))
    rb = _rb()
    src = Path(analysis)
    if not src.is_file() and Path(str(src) + ".gz").is_file():
        src = Path(str(src) + ".gz")
    out = Path(out) if out else store_path(src if not src.name.endswith(".gz") else Path(str(src)[:-3]))
    tmp = Path(str(out) + ".tmp")
    tmp.unlink(missing_ok=True)
    db = sqlite3.connect(tmp)
    db.executescript("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA cache_size=-262144; PRAGMA temp_store=FILE;")
    db.executescript(SCHEMA)
    t0 = last = time.time()
    targets, srcsets, ips_ = {}, {}, {}
    meta = {}
    n_pay = n_grp = 0
    pay_rows, grp_rows, det_rows, items = [], [], [], []
    from voyager import memguard
    workers = memguard.pool_workers(workers, per_worker_mb=512, max_workers=4, cpu_divisor=2)

    def tid(site, path):
        k = (site, path)
        i = targets.get(k)
        if i is None:
            i = targets[k] = len(targets) + 1
            db.execute("INSERT INTO target VALUES (?,?,?)", (i, site, path))
        return i

    def sid(ips):
        key = ",".join(ips)
        i = srcsets.get(key)
        if i is None:
            i = srcsets[key] = len(srcsets) + 1
            db.execute("INSERT INTO srcset VALUES (?,?)", (i, len(ips)))
            ids = []
            for a in ips:
                j = ips_.get(a)
                if j is None:
                    j = ips_[a] = len(ips_) + 1
                    db.execute("INSERT INTO ip VALUES (?,?)", (j, a))
                ids.append(j)
            db.executemany("INSERT INTO srcset_ip VALUES (?,?)", [(i, j) for j in set(ids)])
        return i

    def write(batch_):
        it, (prow, grow, drow) = batch_
        for row, (phase, lane, rule) in zip(prow, it):
            row[4], row[5], row[6] = phase, lane, rule
        db.executemany("INSERT INTO payload VALUES (" + ",".join("?" * 23) + ")", prow)
        db.executemany("INSERT INTO grp VALUES (" + ",".join("?" * 15) + ")", grow)
        db.executemany("INSERT INTO detail VALUES (?,?)", drow)

    with memguard.track_children(), ProcessPoolExecutor(workers) as pool:
        pending = None              # the batch whose phases are being computed while the next one is read
        for key, u in nf.iter_analysis(src):
            if key == "meta":
                meta = u or {}
                continue
            if key != "units":
                continue
            n_pay += 1
            an = u.get("analysis") or {}
            cat = u.get("effective_category") or an.get("category") or ""
            rules = list(an.get("rule_ids") or [])
            value = str(u.get("final_decoded_value") or u.get("url_decoded_value") or "")
            occ = u.get("occurrences") or []
            reqs, tgts = 0, set()
            raw = None
            for o in occ:
                tg = o.get("target") or {}
                act = o.get("activity") or {}
                t = tid(str(tg.get("site") or ""), str(tg.get("uri_path") or ""))
                tgts.add(t)
                n = int(act.get("request_count") or 1)
                reqs += n
                raw = raw if raw is not None else o.get("raw_value")
                n_grp += 1
                grp_rows.append((n_grp, n_pay, t, _ts(rb, act.get("first_seen")), _ts(rb, act.get("last_seen")), n,
                                 sid(sorted(str(i) for i in act.get("source_ips") or [])), o.get("source_jsonl_line"),
                                 None, None, None, None, None, ",".join(map(str, act.get("statuses") or [])) or None,
                                 ",".join(map(str, act.get("actions") or [])) or None))
            first_t = None
            if occ:
                tg = occ[0].get("target") or {}
                first_t = tid(str(tg.get("site") or ""), str(tg.get("uri_path") or ""))
            pay_rows.append([n_pay, rb.short(u.get("unit_id")), cat, int(cat in rb.ATTACK), None, None, None,
                             json.dumps(rules), first_t, str(u.get("parameter_name") or ""), value,
                             None if raw is None else str(raw),
                             _ts(rb, u.get("first_seen")), _ts(rb, u.get("last_seen")), reqs, len(occ), len(tgts),
                             round(len(rules) + math.log10(1 + len(value)), 3), None, None, None, None,
                             u.get("series_id")])
            det_rows.append((n_pay, zlib.compress(json.dumps(
                {"analysis": an, "decoding_chain": u.get("decoding_chain"), "url_decoded_value": u.get("url_decoded_value"),
                 "series_role": u.get("series_role")}, ensure_ascii=False).encode("utf-8"), 6)))
            items.append((cat, rules, {"artifacts": an.get("artifacts") or {}, "shell_segments": an.get("shell_segments") or []},
                          value))
            if len(items) >= batch:
                nxt = (pool.map(_phase, items, chunksize=500), (pay_rows, grp_rows, det_rows))
                pay_rows, grp_rows, det_rows, items = [], [], [], []
                if pending:
                    write(pending)
                pending = nxt
            if time.time() - last > 30:
                last = time.time()
                log(f"[{datetime.now():%H:%M:%S}] Store: {n_pay:,} payloads, {n_grp:,} request groups read "
                    f"({n_pay / (last - t0):,.0f}/s)")
        if pending:
            write(pending)
        if items:
            write((pool.map(_phase, items, chunksize=500), (pay_rows, grp_rows, det_rows)))
    db.commit()
    log(f"[{datetime.now():%H:%M:%S}] Store: {n_pay:,} payloads, {n_grp:,} request groups, {len(targets):,} targets, "
        f"{len(srcsets):,} distinct address sets")
    _sizes(db, src, meta, requests, log)
    log(f"[{datetime.now():%H:%M:%S}] Store: indexing")
    db.executescript(INDEXES)
    _payload_sizes(db)
    db.execute("ANALYZE")                  # the planner needs the statistics for the aggregate queries
    aggregates(db, log)
    resources(db, log)
    groupings(db, log)
    ring(db, log)
    db.execute("INSERT OR REPLACE INTO meta VALUES ('ring', ?)", (json.dumps({"version": VERSION}),))
    info = {"version": VERSION, "built": datetime.now().isoformat(timespec="seconds"), "analysis": src.name,
            "payloads": n_pay, "groups": n_grp, "targets": len(targets), "srcsets": len(srcsets)}
    db.executemany("INSERT INTO meta VALUES (?,?)", [("analysis_meta", json.dumps(meta, ensure_ascii=False)),
                                                    ("store", json.dumps(info))])
    db.execute("ANALYZE")
    db.commit()
    db.close()
    _replace(tmp, out)
    log(f"[{datetime.now():%H:%M:%S}] Store: {out} ({out.stat().st_size / 2**30:,.2f} GB, "
        f"{(time.time() - t0) / 60:,.1f} min)")
    return out


_replace = common.replace_retry


def _sizes(db, src, meta, requests, log):
    """Request/response sizes, from the merged requests line each group came from; per site + path, a sample
    of response sizes over all its requests (for the median a payload's response is compared with)."""
    from voyager import network_feed as nf
    rq = Path(requests) if requests else nf._requests_for(src, {"meta": meta})
    sdb = src.with_name("stream.db")
    if (not rq or not rq.is_file()) and not requests and sdb.is_file():
        return _sizes_stream(db, sdb, log)
    if not rq or not rq.is_file():
        log("Store: no merged requests beside the analysis: sizes left out")
        return
    want = meta.get("source_sha256")
    if want and nf.requests_info(rq)["sha256"] != want:
        log(f"Store: {rq} is not the file the analysis was made from (sha256 differs): sizes left out")
        return
    mx = db.execute("SELECT max(line) FROM grp").fetchone()[0] or 0
    if not mx:
        return
    bits = bytearray(mx // 8 + 1)
    for (ln,) in db.execute("SELECT line FROM grp WHERE line IS NOT NULL"):
        bits[ln >> 3] |= 1 << (ln & 7)
    tgt = {(s, p): i for i, s, p in db.execute("SELECT id, site, path FROM target")}
    samples, seen = defaultdict(lambda: array("d")), defaultdict(int)     # 8 bytes a value, not a float object
    rnd = random.Random(7)
    upd, t0, last = [], time.time(), time.time()
    db.execute("CREATE TEMP TABLE sz(line INTEGER PRIMARY KEY, rb INTEGER, rn INTEGER, ob INTEGER, onn INTEGER, om INTEGER)")
    with nf._open_text(rq) as fh:
        for i, line in enumerate(fh, 1):
            if '_bytes"' not in line:
                continue
            hit = i <= mx and bits[i >> 3] >> (i & 7) & 1
            r = json.loads(line)
            k = tgt.get((r.get("site") or "", r.get("uri_path") or ""))
            if k is not None and r.get("resp_n"):
                v = r["resp_bytes"] / r["resp_n"]
                seen[k] += 1
                s = samples[k]
                if len(s) < 501:
                    s.append(v)
                else:
                    j = rnd.randrange(seen[k])
                    if j < 501:
                        s[j] = v
            if hit:
                upd.append((i, r.get("req_bytes"), r.get("req_n"), r.get("resp_bytes"), r.get("resp_n"), r.get("resp_max")))
                if len(upd) >= 50000:
                    db.executemany("INSERT OR REPLACE INTO sz VALUES (?,?,?,?,?,?)", upd)
                    upd.clear()
            if time.time() - last > 30:
                last = time.time()
                log(f"[{datetime.now():%H:%M:%S}] Store: sizes, {i:,} request lines read")
    if upd:
        db.executemany("INSERT OR REPLACE INTO sz VALUES (?,?,?,?,?,?)", upd)
    db.execute("UPDATE grp SET req_bytes = sz.rb, req_n = sz.rn, resp_bytes = sz.ob, resp_n = sz.onn, resp_max = sz.om "
               "FROM sz WHERE sz.line = grp.line")
    import statistics
    db.execute("CREATE TABLE target_median(target INTEGER PRIMARY KEY, resp_median REAL, requests_seen INTEGER)")
    db.executemany("INSERT INTO target_median VALUES (?,?,?)",
                   [(k, statistics.median(v), seen[k]) for k, v in samples.items() if v])
    db.commit()


def _sizes_stream(db, sdb, log):
    """_sizes for a run analysed window by window: the groups' sizes and the response-size samples are in its
    stream.db (a group's line in the analysis is its id there)."""
    import statistics
    s = sqlite3.connect(sdb, timeout=60)
    try:
        db.execute("CREATE TEMP TABLE sz(line INTEGER PRIMARY KEY, rb INTEGER, rn INTEGER, ob INTEGER, onn INTEGER, om INTEGER)")
        cur = s.execute("SELECT id, req_bytes, req_n, resp_bytes, resp_n, resp_max FROM grp")
        while True:
            rows = cur.fetchmany(50000)
            if not rows:
                break
            db.executemany("INSERT INTO sz VALUES (?,?,?,?,?,?)",
                           [(i, int(rb) if rn else None, int(rn) if rn else None, int(ob) if on else None,
                             int(on) if on else None, int(om or 0) if on else None) for i, rb, rn, ob, on, om in rows])
        tgt = {(si, p): i for i, si, p in db.execute("SELECT id, site, path FROM target")}
        med = []
        for site, path, n, res in s.execute("SELECT site, path, n, reservoir FROM target_size"):
            k = tgt.get((site, path))
            v = json.loads(res)
            if k is not None and v:
                med.append((k, statistics.median(v), n))
    finally:
        s.close()
    db.execute("UPDATE grp SET req_bytes = sz.rb, req_n = sz.rn, resp_bytes = sz.ob, resp_n = sz.onn, resp_max = sz.om "
               "FROM sz WHERE sz.line = grp.line")
    db.execute("CREATE TABLE target_median(target INTEGER PRIMARY KEY, resp_median REAL, requests_seen INTEGER)")
    db.executemany("INSERT INTO target_median VALUES (?,?,?)", med)
    db.commit()
    log(f"Store: sizes from {sdb.name}")


def _payload_sizes(db):
    db.execute("""UPDATE payload SET req_avg = s.rb * 1.0 / s.rn, resp_avg = s.ob * 1.0 / s.onn, resp_max = s.om
                  FROM (SELECT payload, sum(req_bytes) rb, sum(req_n) rn, sum(resp_bytes) ob, sum(resp_n) onn,
                        max(resp_max) om FROM grp GROUP BY payload) s
                  WHERE s.payload = payload.id AND (s.rn > 0 OR s.onn > 0)""")
    if db.execute("SELECT name FROM sqlite_master WHERE name='target_median'").fetchone():
        db.execute("""UPDATE payload SET resp_ratio = round(resp_avg / m.resp_median, 2) FROM target_median m
                      WHERE m.target = payload.target AND payload.resp_avg IS NOT NULL AND m.resp_median > 0""")
    db.commit()


# ------------------------------------------------------------------ map aggregates
AGG_SCHEMA = """
CREATE TABLE pair(ip TEXT, site TEXT, payloads INTEGER, requests INTEGER, first REAL, last REAL, cats TEXT,
  phases TEXT, statuses TEXT, level INTEGER, reasons TEXT, bi REAL, bo REAL, PRIMARY KEY (ip, site));
CREATE TABLE pair_path(ip TEXT, site TEXT, path TEXT, payloads INTEGER, requests INTEGER, first REAL, last REAL,
  cats TEXT, phases TEXT, statuses TEXT, level INTEGER, reasons TEXT, bi REAL, bo REAL);
CREATE TABLE point(site TEXT, path TEXT, param TEXT, payloads INTEGER, requests INTEGER, sources INTEGER,
  phases TEXT, trend REAL, in_order INTEGER, level INTEGER, reasons TEXT);
CREATE TABLE src(ip TEXT PRIMARY KEY, payloads INTEGER, requests INTEGER, first REAL, last REAL, level INTEGER, links INTEGER,
  shown INTEGER);
CREATE TABLE act_site(s TEXT, site TEXT, bucket INTEGER, cat TEXT, phase TEXT, requests INTEGER, groups INTEGER,
  bi REAL, bo REAL, t_end REAL);
CREATE TABLE site(site TEXT PRIMARY KEY, payloads INTEGER, requests INTEGER, first REAL, last REAL, level INTEGER, links INTEGER,
  paths INTEGER);
CREATE TABLE act(srcset INTEGER, target INTEGER, bucket INTEGER, cat TEXT, phase TEXT, requests INTEGER, groups INTEGER,
  bi REAL, bo REAL, t_end REAL);
CREATE TABLE tl(bucket INTEGER, cat TEXT, phase TEXT, new_payloads INTEGER, requests INTEGER, groups INTEGER);
CREATE TABLE tl_src(bucket INTEGER PRIMARY KEY, new_sources INTEGER, active_sources INTEGER);
"""
AGG_INDEXES = """
CREATE INDEX pair_path_site ON pair_path(site, path);
CREATE INDEX pair_path_ip ON pair_path(ip);
CREATE INDEX point_site ON point(site, path);
CREATE INDEX act_bucket ON act(bucket);
CREATE INDEX act_target ON act(target);
"""


TOP_SOURCES = 80          # sources drawn one by one on the map; the others are drawn together


def bucket_size(db):
    t0, t1 = db.execute("SELECT min(g.t), max(g.t) FROM grp g JOIN payload p ON p.id = g.payload WHERE p.attack = 1").fetchone()
    return 300 if t0 is not None and t1 - t0 <= 3 * 86400 else 3600


def aggregates(db, log=None):
    """What the attack map shows, computed once over every attack payload: per source + site pair and per
    source + site + path (payloads, requests, sizes, categories, phases, level and why), per injection point,
    per source and per site, the drawing activity per address set + target + time bucket, and the global
    timeline. Distinct payloads are counted exactly: pass 1 walks the request groups payload by payload,
    pass 2 walks them injection point by injection point (site, path, parameter, time)."""
    progress.stage("Attack store: aggregates")
    from voyager import network_map as nm
    log = log or (lambda m: print(m, file=sys.stderr, flush=True))
    for t in ("pair", "pair_path", "point", "src", "site", "act", "act_site", "tl", "tl_src"):
        db.execute(f"DROP TABLE IF EXISTS {t}")
    db.executescript(AGG_SCHEMA)
    B = bucket_size(db)
    ipn = {i: a for i, a in db.execute("SELECT id, ip FROM ip")}
    sets = defaultdict(list)
    for sid_, ipid in db.execute("SELECT srcset, ip FROM srcset_ip"):
        sets[sid_].append(ipn[ipid])
    tg = {i: (s_, p_) for i, s_, p_ in db.execute("SELECT id, site, path FROM target")}
    R = nm.PHASE_RANK
    cols = ("SELECT g.payload, g.target, g.t, g.requests, g.srcset, g.statuses, p.cat, p.phase, p.cx, "
            "coalesce(p.req_avg, 0), coalesce(p.resp_avg, 0), p.param FROM grp g JOIN payload p ON p.id = g.payload "
            "WHERE p.attack = 1 AND g.t IS NOT NULL")

    def acc():
        return {"payloads": 0, "requests": 0, "first": None, "last": None, "cats": defaultdict(int), "phases": {},
                "statuses": set(), "bi": 0.0, "bo": 0.0}

    def add(a, t, n, cat, phase, sts, ra, oa):
        a["requests"] += n
        a["bi"] += ra * n
        a["bo"] += oa * n
        a["first"] = t if a["first"] is None else min(a["first"], t)
        a["last"] = t if a["last"] is None else max(a["last"], t)
        a["cats"][cat] += 1
        a["phases"][phase] = min(a["phases"].get(phase, t), t)
        if sts:
            a["statuses"].update(sts.split(","))

    # Work is done per distinct address set and expanded to its addresses afterwards (groups share their sets);
    # sums, minima and maxima expand exactly. Distinct payloads: a payload whose request groups carry different
    # sets could be counted twice for an address in two of them, so those addresses get the union of the sets'
    # payloads instead of the sum.

    # pass 1: per address set and site (pairs, sources), per site
    pair, srcs, sites = defaultdict(acc), defaultdict(acc), defaultdict(acc)
    links_s, links_t, site_paths = defaultdict(set), defaultdict(set), defaultdict(set)
    per = {}                                       # (srcset, site) -> acc with "pay" (payload ids) when needed
    multi = {pid for (pid,) in db.execute("SELECT id FROM payload WHERE attack = 1 AND groups > 1")}
    t0, last, n = time.time(), time.time(), 0
    for pid, tid_, t, req, sid_, sts, cat, phase, cx, ra, oa, param in db.execute(cols):
        n += 1
        site_, path_ = tg[tid_]
        site_paths[site_].add(path_)
        a = per.get((sid_, site_))
        if a is None:
            a = per[(sid_, site_)] = acc()
            a["pay"], a["multi"] = set(), set()
        add(a, t, req, cat, phase, sts, ra, oa)
        if pid in multi:
            a["multi"].add(pid)
        else:
            a["payloads"] += 1
        sa = sites[site_]
        add(sa, t, req, cat, phase, sts, ra, oa)            # the site's own requests: not once per address
        sa.setdefault("pay", set())
        if pid in multi:
            sa["pay"].add(pid)
        else:
            sa["payloads"] += 1
        if time.time() - last > 30:
            last = time.time()
            log(f"[{datetime.now():%H:%M:%S}] Map aggregates, pass 1/2: {n:,} request groups")
    for s_, a in sites.items():
        a["payloads"] += len(a.pop("pay", ()))

    def merge(dst, a):
        dst["requests"] += a["requests"]
        dst["bi"] += a["bi"]
        dst["bo"] += a["bo"]
        dst["first"] = a["first"] if dst["first"] is None else min(dst["first"], a["first"])
        dst["last"] = a["last"] if dst["last"] is None else max(dst["last"], a["last"])
        for k, v in a["cats"].items():
            dst["cats"][k] += v
        for k, v in a["phases"].items():
            dst["phases"][k] = min(dst["phases"].get(k, v), v)
        dst["statuses"] |= a["statuses"]
        dst["payloads"] += a["payloads"]
        dst.setdefault("multi", set()).update(a["multi"])

    src_sites = defaultdict(set)
    for (sid_, site_), a in per.items():
        for ip in sets.get(sid_) or ["unknown"]:
            merge(pair[(ip, site_)], a)
            src_sites[ip].add(site_)
            links_s[ip].add(site_), links_t[site_].add(ip)
    for (ip, site_), a in pair.items():
        a["payloads"] += len(a.pop("multi", ()))
        sa = srcs[ip]
        merge(sa, {**a, "multi": set()})
    # a source's payloads: distinct over its sites (a payload on two sites is one payload)
    src_multi = defaultdict(set)
    for (sid_, site_), a in per.items():
        if a["multi"]:
            for ip in sets.get(sid_) or ["unknown"]:
                src_multi[ip].update(a["multi"])
    srcs_pay = defaultdict(int)
    for (sid_, site_), a in per.items():
        for ip in sets.get(sid_) or ["unknown"]:
            srcs_pay[ip] += a["payloads"]
    for ip, sa in srcs.items():
        sa["payloads"] = srcs_pay[ip] + len(src_multi.get(ip, ()))
    per = None

    # pass 2: injection point by injection point (progression; path pairs), per address set then per address
    reasons_pair = defaultdict(list)
    pp_rows, pt_rows = [], []
    n = 0

    def flush_rows(final=False):
        if final or len(pp_rows) > 50000:
            db.executemany("INSERT INTO pair_path VALUES (" + ",".join("?" * 14) + ")", pp_rows)
            pp_rows.clear()
        if final or len(pt_rows) > 50000:
            db.executemany("INSERT INTO point VALUES (" + ",".join("?" * 11) + ")", pt_rows)
            pt_rows.clear()

    def progression(items):
        seen, cx, ph = set(), [], {}
        for t, c, uid, phase in sorted(items):
            if uid not in seen:
                seen.add(uid)
                cx.append((t, c))
            ph[phase] = min(ph.get(phase, t), t)
        return {"payloads": len(seen), "trend": nm._trend(cx), "in_order": nm._in_order(ph)}

    def do_path(site_, path_, rows):
        # rows: (param, t, pid, cx, phase, srcset, req, cat, ra, oa, sts), ordered by param, t
        pp_set = {}                                 # srcset -> acc with pay set
        by_param = defaultdict(list)
        for r in rows:
            by_param[r[0]].append(r)
        path_reasons = defaultdict(list)            # ip -> reasons on this path
        for param, prow in by_param.items():
            key = f"{site_}{path_} ? {param or '-'}"
            pay, srcs_, phases, cxs, req_ = set(), set(), {}, [], 0
            own_set = defaultdict(list)             # srcset -> [(t, cx, pid, phase)]
            for _, t, pid, cx, phase, sid_, req, cat, ra, oa, sts in prow:
                if pid not in pay:
                    cxs.append((t, cx))
                pay.add(pid)
                req_ += req
                phases[phase] = min(phases.get(phase, t), t)
                own_set[sid_].append((t, cx, pid, phase))
            ip_sets = defaultdict(list)
            for sid_ in own_set:
                for ip in sets.get(sid_) or ["unknown"]:
                    ip_sets[ip].append(sid_)
            info = {"payloads": len(pay), "trend": nm._trend(cxs), "in_order": nm._in_order(phases)}
            lvl, why = nm.level_of(phases, {key: info})
            pt_rows.append((site_, path_, param, len(pay), req_, len(ip_sets), json.dumps(phases), info["trend"],
                            int(info["in_order"]), lvl, json.dumps(why)))
            cache = {}
            for ip, sids in ip_sets.items():
                k = tuple(sorted(sids))
                if k not in cache:
                    o = progression([x for sid_ in k for x in own_set[sid_]])
                    cache[k] = nm.level_of({"extraction": 0}, {key: o})[1]
                if cache[k]:
                    reasons_pair[(ip, site_)].extend(cache[k])
                    path_reasons[ip].extend(cache[k])
        for _, t, pid, cx, phase, sid_, req, cat, ra, oa, sts in rows:
            a = pp_set.get(sid_)
            if a is None:
                a = pp_set[sid_] = acc()
                a["pay"] = set()
            add(a, t, req, cat, phase, sts, ra, oa)
            a["pay"].add(pid)
        ip_sets = defaultdict(list)
        for sid_ in pp_set:
            for ip in sets.get(sid_) or ["unknown"]:
                ip_sets[ip].append(sid_)
        for ip, sids in ip_sets.items():
            a = acc()
            pays = set()
            for sid_ in sids:
                b = pp_set[sid_]
                merge(a, {**b, "multi": set()})
                pays |= b["pay"]
            top = max((R.get(ph, 0) for ph in a["phases"]), default=0)
            why = path_reasons.get(ip, [])
            pp_rows.append((ip, site_, path_, len(pays), a["requests"], a["first"], a["last"], json.dumps(dict(a["cats"])),
                            json.dumps(a["phases"]), json.dumps(sorted(a["statuses"])), 3 if top == 2 and why else top,
                            json.dumps(why), a["bi"], a["bo"]))
        flush_rows()

    blk, rows = None, []
    q2 = ("SELECT tt.site, tt.path, p.param, g.t, g.payload, p.cx, p.phase, g.srcset, g.requests, p.cat, "
          "coalesce(p.req_avg, 0), coalesce(p.resp_avg, 0), g.statuses FROM grp g JOIN payload p ON p.id = g.payload "
          "JOIN target tt ON tt.id = g.target WHERE p.attack = 1 AND g.t IS NOT NULL ORDER BY tt.site, tt.path, p.param, g.t")
    for site_, path_, param, t, pid, cx, phase, sid_, req, cat, ra, oa, sts in db.execute(q2):
        if (site_, path_) != blk:
            if blk:
                do_path(*blk, rows)
            blk, rows = (site_, path_), []
        rows.append((param, t, pid, cx, phase, sid_, req, cat, ra, oa, sts))
        n += 1
        if time.time() - last > 30:
            last = time.time()
            log(f"[{datetime.now():%H:%M:%S}] Map aggregates, pass 2/2: {n:,} request groups")
    if blk:
        do_path(*blk, rows)
    flush_rows(True)

    lv_src, lv_site = defaultdict(int), defaultdict(int)
    rows = []
    for (ip, site_), a in pair.items():
        top = max((R.get(ph, 0) for ph in a["phases"]), default=0)
        why = reasons_pair.get((ip, site_), [])
        lvl = 3 if top == 2 and why else top
        lv_src[ip], lv_site[site_] = max(lv_src[ip], lvl), max(lv_site[site_], lvl)
        rows.append((ip, site_, a["payloads"], a["requests"], a["first"], a["last"], json.dumps(dict(a["cats"])),
                     json.dumps(a["phases"]), json.dumps(sorted(a["statuses"])), lvl, json.dumps(why), a["bi"], a["bo"]))
    db.executemany("INSERT INTO pair VALUES (" + ",".join("?" * 13) + ")", rows)
    ranked = sorted(srcs, key=lambda ip: (-lv_src[ip], -srcs[ip]["payloads"], srcs[ip]["first"] or 0, ip))
    shown = set(ranked[:TOP_SOURCES])
    db.executemany("INSERT INTO src VALUES (?,?,?,?,?,?,?,?)",
                   [(ip, a["payloads"], a["requests"], a["first"], a["last"], lv_src[ip], len(links_s[ip]), int(ip in shown))
                    for ip, a in srcs.items()])
    db.executemany("INSERT INTO site VALUES (?,?,?,?,?,?,?,?)",
                   [(s_, a["payloads"], a["requests"], a["first"], a["last"], lv_site[s_], len(links_t[s_]), len(site_paths[s_]))
                    for s_, a in sites.items()])
    # drawing activity and the global timeline
    db.execute(f"""INSERT INTO act SELECT g.srcset, g.target, CAST(g.t / {B} AS INTEGER) * {B}, p.cat, p.phase,
                   sum(g.requests), count(*), sum(coalesce(p.req_avg, 0) * g.requests),
                   sum(coalesce(p.resp_avg, 0) * g.requests), max(max(coalesce(g.t_last, g.t), coalesce(p.last, g.t)))
                   FROM grp g JOIN payload p ON p.id = g.payload WHERE p.attack = 1 AND g.t IS NOT NULL
                   GROUP BY 1, 2, 3, 4, 5""")
    db.execute(f"""INSERT INTO tl SELECT b, cat, phase, sum(rn = 1), sum(req), count(*) FROM (
                     SELECT CAST(g.t / {B} AS INTEGER) * {B} b, p.cat, p.phase, g.requests req,
                       row_number() OVER (PARTITION BY g.payload ORDER BY g.t, g.id) rn
                     FROM grp g JOIN payload p ON p.id = g.payload WHERE p.attack = 1 AND g.t IS NOT NULL)
                   GROUP BY 1, 2, 3""")
    # drawing activity per site for the sources drawn one by one; the others together as "" (the map's other sources)
    agg = {}
    for sid_, site_, b, cat, phase, req, grps, bi, bo, te in db.execute(
            "SELECT a.srcset, t.site, a.bucket, a.cat, a.phase, a.requests, a.groups, a.bi, a.bo, a.t_end "
            "FROM act a JOIN target t ON t.id = a.target"):
        for ip in sets.get(sid_) or ["unknown"]:
            k = (ip if ip in shown else "", site_, b, cat, phase)
            x = agg.get(k)
            if x is None:
                agg[k] = [req, grps, bi, bo, te]
            else:
                x[0] += req; x[1] += grps; x[2] += bi; x[3] += bo; x[4] = max(x[4], te)
    db.executemany("INSERT INTO act_site VALUES (?,?,?,?,?,?,?,?,?,?)", [(*k, *v) for k, v in agg.items()])
    agg = None
    first_src, active = {}, defaultdict(set)
    for b, sid_, tmin in db.execute(f"""SELECT CAST(g.t / {B} AS INTEGER) * {B}, g.srcset, min(g.t) FROM grp g
                                         JOIN payload p ON p.id = g.payload WHERE p.attack = 1 AND g.t IS NOT NULL
                                         GROUP BY 1, 2"""):
        for ip in sets.get(sid_) or ["unknown"]:
            active[b].add(ip)
            if ip not in first_src or tmin < first_src[ip]:
                first_src[ip] = tmin
    newb = defaultdict(int)
    for ip, t in first_src.items():
        newb[int(t // B * B)] += 1
    db.executemany("INSERT INTO tl_src VALUES (?,?,?)", [(b, newb.get(b, 0), len(v)) for b, v in sorted(active.items())])
    db.executescript(AGG_INDEXES)
    db.execute("INSERT OR REPLACE INTO meta VALUES ('map', ?)", (json.dumps({"bucket": B, "version": VERSION}),))
    db.commit()
    log(f"[{datetime.now():%H:%M:%S}] Map aggregates: {len(pair):,} source + site pairs, {len(srcs):,} sources, "
        f"{len(sites):,} sites (time buckets of {B // 60} min)")


# ------------------------------------------------------------------ reading
def connect_ro(path, timeout_s=None):
    """Read-only connection (the SQL console and the pages): the file can't be changed through it."""
    db = sqlite3.connect(f"file:{Path(path).resolve().as_posix()}?mode=ro", uri=True, check_same_thread=False)
    db.execute("PRAGMA query_only = ON")
    # ATTACH opens (and creates) any file read-write: the console may not reach past this store
    db.set_authorizer(lambda action, *_: sqlite3.SQLITE_DENY if action == sqlite3.SQLITE_ATTACH else sqlite3.SQLITE_OK)
    if timeout_s:
        deadline = time.time() + timeout_s
        db.set_progress_handler(lambda: 1 if time.time() > deadline else 0, 10000)
    return db


def query(path, sql, params=(), limit=1000, timeout_s=30):
    """(columns, rows, truncated) of one read-only statement."""
    db = connect_ro(path, timeout_s)
    try:
        cur = db.execute(sql, params)
        cols = [d[0] for d in cur.description or []]
        rows = cur.fetchmany(limit + 1)
        return cols, [list(r) for r in rows[:limit]], len(rows) > limit
    finally:
        db.close()


def iter_query(path, sql, params=(), timeout_s=300):
    """(columns, rows) of one read-only statement, every row: rows is an iterator fetching a batch at a time, and
    the connection closes when it runs out (or is abandoned)."""
    db = connect_ro(path, timeout_s)
    try:
        cur = db.execute(sql, params)
    except BaseException:
        db.close()
        raise
    cols = [d[0] for d in cur.description or []]

    def rows():
        try:
            while True:
                batch = cur.fetchmany(2000)
                if not batch:
                    return
                yield from batch
        finally:
            db.close()
    return cols, rows()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("analysis")
    b.add_argument("-o", "--output")
    b.add_argument("--requests")
    u = sub.add_parser("update", help="add what a newer Voyager needs to an existing store")
    u.add_argument("store")
    q = sub.add_parser("query")
    q.add_argument("store")
    q.add_argument("sql")
    q.add_argument("--limit", type=int, default=50)
    a = ap.parse_args()
    if a.cmd == "build":
        from contextlib import nullcontext
        from voyager import memguard, workslot
        with workslot.heavy_slot(workslot.infer_slot_dir(Path(a.analysis).resolve().parent), kind="network"):
            with (memguard.MemoryGuard() if memguard.current() is None else nullcontext()):
                build(a.analysis, a.output, a.requests)
    elif a.cmd == "update":
        from contextlib import nullcontext
        from voyager import memguard, workslot
        with workslot.heavy_slot(workslot.infer_slot_dir(Path(a.store).resolve().parent), kind="network"):
            with (memguard.MemoryGuard() if memguard.current() is None else nullcontext()):
                update(a.store)
    else:
        cols, rows, more = query(a.store, a.sql, limit=a.limit)
        print("\t".join(cols))
        for r in rows:
            print("\t".join("" if v is None else str(v) for v in r))
        if more:
            print(f"... (first {a.limit} rows)")


if __name__ == "__main__":
    main()
