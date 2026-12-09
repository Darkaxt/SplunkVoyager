"""Stage 7 (C3): the ring map's group figures come from one aggregation per side, not one query per group node,
and equal what the per-node queries gave."""
import json
import random
import sqlite3
import sys
import tempfile
import unittest
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import attack_store  # noqa: E402

SITES = ["a.shop.example", "b.shop.example", "c.shop.example", "files.example.org", "x.files.example.org",
         "y.files.example.org", "192.0.2.10", "192.0.2.11", "198.51.100.7", "lonely.example.net"]


def make_store(path, seed=7):
    """A ring-ready attack.db: overlapping source sets of 1-4 addresses over two /24s and a /48, a domain tree of
    sites, and some payloads that are not attacks (the two 192.0.2.x sites get only those)."""
    rnd = random.Random(seed)
    db = sqlite3.connect(path)
    db.executescript(attack_store.SCHEMA + attack_store.AGG_SCHEMA
                     + "CREATE TABLE res(id INTEGER PRIMARY KEY, kind TEXT, value TEXT);"
                       "CREATE TABLE res_pay(res INTEGER, payload INTEGER);")
    ips = [f"10.0.0.{i}" for i in range(1, 31)] + [f"10.0.1.{i}" for i in range(1, 11)] + \
          [f"2001:db8::{i}" for i in range(1, 4)]
    db.executemany("INSERT INTO ip VALUES (?, ?)", list(enumerate(ips, 1)))
    sets = []
    for s in range(1, 61):
        members = sorted(rnd.sample(range(1, len(ips) + 1), rnd.randint(1, 4)))
        sets.append(s)
        db.execute("INSERT INTO srcset VALUES (?, ?)", (s, len(members)))
        db.executemany("INSERT INTO srcset_ip VALUES (?, ?)", [(s, m) for m in members])
    for t, site in enumerate(SITES, 1):
        db.execute("INSERT INTO target VALUES (?, ?, ?)", (t, site, f"/p{t}"))
    for pid in range(1, 401):
        t = rnd.randint(1, len(SITES))
        attack = 0 if SITES[t - 1].startswith("192.0.2.") or pid % 5 == 0 else 1
        db.execute("INSERT INTO payload (id, uid, cat, attack, phase, target, param, value, requests, cx) "
                   "VALUES (?, ?, 'sqli', ?, 'probing', ?, 'q', ?, 1, ?)",
                   (pid, f"u{pid}", attack, t, f"v{pid}", 1 + (pid % 7) / 10))
        for _ in range(rnd.randint(1, 3)):
            db.execute("INSERT INTO grp (payload, target, t, requests, srcset, statuses) VALUES (?, ?, ?, ?, ?, '200')",
                       (pid, t, 1000 + rnd.randint(0, 5000), rnd.randint(1, 9), rnd.choice(sets)))
    try:
        attack_store.aggregates(db, log=lambda m: None)
        db.commit()
    finally:
        db.close()
    attack_store.update(path, log=lambda m: None)


def per_node_figures(db):
    """node_fig as Release 4 computed it: one query per group node (the reference)."""
    def leaves(n, kd, leaf):
        if n in leaf:
            return [leaf[n]]
        return [x for c in kd.get(n, ()) for x in leaves(c, kd, leaf)]
    rows = []
    kids = defaultdict(list)
    for nid, par in db.execute("SELECT id, parent FROM src_node"):
        kids[par].append(nid)
    leaf_ip = dict(db.execute("SELECT id, ip FROM src_node WHERE kind = 'address'"))
    lv_ip = dict(db.execute("SELECT ip, level FROM src"))
    for nid, _kind in db.execute("SELECT id, kind FROM src_node WHERE kind != 'address'").fetchall():
        ips = leaves(nid, kids, leaf_ip)
        sets = [r[0] for r in db.execute("SELECT DISTINCT x.srcset FROM srcset_ip x JOIN ip i ON i.id = x.ip "
                                         "WHERE i.ip IN (SELECT value FROM json_each(?))", (json.dumps(ips),))]
        f = db.execute("SELECT count(DISTINCT g.payload), sum(g.requests), min(g.t), max(g.t) FROM grp g "
                       "JOIN payload p ON p.id = g.payload WHERE p.attack = 1 AND g.srcset IN "
                       "(SELECT value FROM json_each(?))", (json.dumps(sets),)).fetchone()
        rows.append(("src", nid, f[0], f[1], f[2], f[3], max((lv_ip.get(i, 0) for i in ips), default=0), len(ips)))
    kids = defaultdict(list)
    for nid, par in db.execute("SELECT id, parent FROM site_node"):
        kids[par].append(nid)
    leaf_site = dict(db.execute("SELECT id, site FROM site_node WHERE kind = 'site'"))
    lv_site = dict(db.execute("SELECT site, level FROM site"))
    for nid, _kind in db.execute("SELECT id, kind FROM site_node WHERE kind != 'site'").fetchall():
        sites = leaves(nid, kids, leaf_site)
        f = db.execute("SELECT count(DISTINCT g.payload), sum(g.requests), min(g.t), max(g.t) FROM grp g "
                       "JOIN payload p ON p.id = g.payload JOIN target t ON t.id = g.target "
                       "WHERE p.attack = 1 AND t.site IN (SELECT value FROM json_each(?))",
                       (json.dumps(sites),)).fetchone()
        rows.append(("site", nid, f[0], f[1], f[2], f[3], max((lv_site.get(x, 0) for x in sites), default=0), len(sites)))
    return sorted(rows)


class RingFiguresTest(unittest.TestCase):
    def test_ring_runs_one_query_per_side_with_the_same_figures(self):
        with tempfile.TemporaryDirectory() as t:
            path = Path(t) / "attack.db"
            make_store(path)
            db = sqlite3.connect(path)
            try:
                expected = per_node_figures(db)
                self.assertGreater(sum(1 for r in expected if r[0] == "src"), 2)
                self.assertGreater(sum(1 for r in expected if r[0] == "site"), 2)
                seen = []
                db.set_trace_callback(seen.append)
                attack_store.ring(db)
                db.set_trace_callback(None)
                got = sorted(db.execute("SELECT * FROM node_fig").fetchall())
                self.assertEqual(got, expected)
                grp_statements = [s for s in seen if " grp " in f" {s} ".replace("\n", " ")]
                self.assertLessEqual(len(grp_statements), 4, grp_statements)
            finally:
                db.close()


if __name__ == "__main__":
    unittest.main()
