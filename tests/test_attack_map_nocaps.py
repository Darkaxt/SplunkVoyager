"""N3: the attack map reaches every injection point, resource, address and authentication event."""
import csv
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import attack_store  # noqa: E402
from app.services import attack_map as am  # noqa: E402


def make_store(nd, points=201, resources=61, ips=7):
    """A small attack.db: one payload per path of s.example, all from one srcset of `ips` addresses."""
    nd.mkdir(parents=True)
    db = sqlite3.connect(nd / "attack.db")
    db.executescript(attack_store.SCHEMA + attack_store.AGG_SCHEMA
                     + "CREATE TABLE res(id INTEGER PRIMARY KEY, kind TEXT, value TEXT);"
                       "CREATE TABLE res_pay(res INTEGER, payload INTEGER);")
    db.executemany("INSERT INTO ip VALUES (?, ?)", [(i, f"10.0.0.{i}") for i in range(1, ips + 1)])
    db.execute("INSERT INTO srcset VALUES (1, ?)", (ips,))
    db.executemany("INSERT INTO srcset_ip VALUES (1, ?)", [(i,) for i in range(1, ips + 1)])
    for i in range(1, points + 1):
        db.execute("INSERT INTO target VALUES (?, 's.example', ?)", (i, f"/p{i}"))
        db.execute("INSERT INTO payload (id, uid, cat, attack, phase, target, param, value, requests) "
                   "VALUES (?, ?, 'sqli', 1, 'probing', ?, 'q', ?, 1)", (i, f"u{i}", i, f"' or {i}=1"))
        db.execute("INSERT INTO grp (payload, target, t, requests, srcset, statuses) VALUES (?, ?, ?, 1, 1, '200')",
                   (i, i, 1000 + i))
    for i in range(1, resources + 1):
        db.execute("INSERT INTO res VALUES (?, 'file', ?)", (i, f"/etc/f{i}"))
        db.execute("INSERT INTO res_pay VALUES (?, ?)", (i, i))
    db.commit()
    db.close()


class AttackMapNoCapsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.nd = Path(self.tmp.name) / "inv" / "network" / "j1"
        make_store(self.nd)

    def test_every_point_and_resource(self):
        d = am.detail2(self.nd, {"sites": ["s.example"]})
        self.assertEqual(len(d["points"]), 201)
        self.assertEqual(len(d["resources"]), 61)
        self.assertEqual(len(am.detail(self.nd, {"site": "s.example"})["points"]), 201)

    def test_every_address_of_a_payload(self):
        row = am.detail2(self.nd, {"sites": ["s.example"]})["list"][0]
        rest = am.srcset(self.nd, row["srcset"], len(row["srcs"]))
        self.assertEqual(rest["total"], 7)
        self.assertEqual(row["srcs"] + rest["ips"], [f"10.0.0.{i}" for i in range(1, 8)])

    def test_every_auth_event_of_a_database(self):
        ed = self.nd.parent.parent / "entities"
        ed.mkdir()
        with open(ed / "auth_events.csv", "w", encoding="utf-8-sig", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["time_utc", "kind", "result", "meaning", "account", "target_host", "src_ip", "src_host",
                        "program", "sourcetype"])
            for i in range(301):
                w.writerow([f"2026-11-26 00:{i // 60:02d}:{i % 60:02d}", "logon", "invalid credentials", "bad",
                            f"U{i % 31}", "dbh", f"10.1.0.{i % 31}", "", "", "oracle:audit:db"])
        d = am.db_detail(self.nd, "dbh")
        self.assertEqual(d["events"], 301)
        self.assertEqual(len(d["accounts"]), 31)
        self.assertEqual(len(d["sources"]), 31)
        self.assertEqual(sum(e["count"] for e in d["list"]), 301)


def make_export_store(nd, addresses=401, heavy=301):
    """A ring-ready attack.db: `addresses` addresses, each its own source set; the first sends `heavy` payloads, every
    other address one."""
    nd.mkdir(parents=True)
    db = sqlite3.connect(nd / "attack.db")
    db.executescript(attack_store.SCHEMA + attack_store.AGG_SCHEMA
                     + "CREATE TABLE res(id INTEGER PRIMARY KEY, kind TEXT, value TEXT);"
                       "CREATE TABLE res_pay(res INTEGER, payload INTEGER);")
    for i in range(1, addresses + 1):
        db.execute("INSERT INTO ip VALUES (?, ?)", (i, f"10.0.{i // 256}.{i % 256}"))
        db.execute("INSERT INTO srcset VALUES (?, 1)", (i,))
        db.execute("INSERT INTO srcset_ip VALUES (?, ?)", (i, i))
    owners = [1] * heavy + list(range(2, addresses + 1))
    for pid, sid in enumerate(owners, 1):
        db.execute("INSERT INTO target VALUES (?, 's.example', ?)", (pid, f"/p{pid}"))
        db.execute("INSERT INTO payload (id, uid, cat, attack, phase, target, param, value, requests) "
                   "VALUES (?, ?, 'sqli', 1, 'probing', ?, 'q', ?, 1)", (pid, f"u{pid}", pid, f"' or {pid}=1"))
        db.execute("INSERT INTO grp (payload, target, t, requests, srcset, statuses) VALUES (?, ?, ?, 1, ?, '200')",
                   (pid, pid, 1000 + pid, sid))
    attack_store.aggregates(db, log=lambda m: None)
    db.commit()
    db.close()
    attack_store.update(nd / "attack.db", log=lambda m: None)


class AttackMapExportNoCapsTest(unittest.TestCase):
    def test_export_holds_every_address_and_payload(self):
        from export_data import read_export
        with tempfile.TemporaryDirectory() as t:
            nd = Path(t) / "inv" / "network" / "j1"
            make_export_store(nd)
            _html, data_js = am.export(nd)
        blob = read_export(data_js)
        det, pays = blob["details"], blob["pays"]
        self.assertIn("node:10.0.1.145", det)                       # the 401st address
        heavy = det["node:10.0.0.1"]
        self.assertEqual(len(heavy["list"]), 301)
        self.assertEqual(len({r[0] for r in heavy["list"]}), 301)
        self.assertTrue(all(str(r[0]) in pays for r in heavy["list"]))
        self.assertEqual(len(pays), 301 + 400)                      # each payload stored once
        self.assertEqual(blob["srcsets"][str(heavy["list"][0][4][0])], ["10.0.0.1"])
        note = blob["summary"]["export_note"]
        self.assertNotIn("most active", note)
        self.assertNotIn("payloads each", note)


class WholeValuesTest(unittest.TestCase):
    """N4: values are kept whole (pages collapse long ones)."""

    def test_resources_keep_whole_values(self):
        cmd = "curl " + "a" * 695
        url = "http://cb.example/" + "b" * 882
        out = attack_store.resources_of({"artifacts": {"commands": [cmd], "urls": [url]}}, set())
        self.assertIn(("command", cmd), out)
        self.assertIn(("callback_url", url), out)

    def test_network_map_unit_keeps_whole_value(self):
        import json
        import unittest.mock
        import network_map
        value, summary = "v" * 1000, "s" * 500
        rb = type("RB", (), {"build_model": staticmethod(lambda report: {
            "cats": [], "events": [], "units": [{"id": "u1", "cat": "sqli", "value": value, "summary": summary}]})})
        with tempfile.TemporaryDirectory() as t:
            a = Path(t) / "analysis.json"
            a.write_text("{}", encoding="utf-8")
            with unittest.mock.patch.object(network_map, "load_builder", lambda: rb):
                s = json.dumps(network_map.build(a, requests=False))
        self.assertIn(json.dumps(value), s)
        self.assertIn(json.dumps(summary), s)


if __name__ == "__main__":
    unittest.main()
