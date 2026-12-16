"""Stage 8 (T1): the attack map's routes on a run's store in a temporary investigation: summary, summary2 (409 for a
store built before the ring map), act2, detail2, db, the SQL console (sql, sql.xlsx) and what answers 404."""
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from voyager import voyager_settings  # noqa: E402
from test_attack_map_nocaps import make_export_store, make_store  # noqa: E402

API = "/api/inv/case/network/network-1/map/"


class AttackMapRoutesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from app.models import database as _db
        from app.services import session as _sess
        from app.services import workbench as wb
        cls.tmp = tempfile.TemporaryDirectory()
        d = cls.d = Path(cls.tmp.name)
        cls._paths = (_db, _sess, _db.DB_PATH, _sess.COOKIE_DIR)
        cls.patches = [mock.patch.object(voyager_settings, "SETTINGS_PATH", d / "settings.json"),
                       mock.patch.object(wb.core, "INV_ROOT", d / "investigations")]
        for p in cls.patches:
            p.start()
        from app import create_app
        app = create_app(data_dir=cls.tmp.name)
        cls.c = app.test_client()
        cls.c.environ_base["HTTP_X_VOYAGER_TOKEN"] = app.config["VOYAGER_TOKEN"]
        inv = cls.inv = d / "investigations" / "case"
        (inv / "jobs").mkdir(parents=True)
        (inv / "investigation.json").write_text(json.dumps({"slug": "case", "name": "case", "version": 1}))
        cls.nd = inv / "network" / "network-1"
        make_export_store(cls.nd, addresses=4, heavy=3)          # 10.0.0.1 sends payloads 1-3, the others one each
        make_store(inv / "network" / "network-old", points=3, resources=2, ips=2)     # built before the ring map
        (inv / "network" / "network-empty").mkdir()
        ed = inv / "entities"
        ed.mkdir()
        ev = [{"time_utc": f"2026-11-26 00:00:0{i}", "kind": "logon", "result": "invalid credentials", "meaning": "bad",
               "account": "APP" if i < 2 else "SYS", "target_host": "dbh", "src_ip": "10.0.0.1" if i else "10.0.0.2",
               "sourcetype": "oracle:audit:db"} for i in range(3)]
        (ed / "auth_events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in ev), encoding="utf-8")

    @classmethod
    def tearDownClass(cls):
        for p in cls.patches:
            p.stop()
        _db, _sess, db_path, cookie_dir = cls._paths
        _db.DB_PATH, _sess.COOKIE_DIR = db_path, cookie_dir
        cls.tmp.cleanup()

    def get(self, url, **kw):
        r = self.c.get(url, **kw)
        self.addCleanup(r.close)
        return r

    def post(self, url, **kw):
        r = self.c.post(url, **kw)
        self.addCleanup(r.close)
        return r

    def test_summary(self):
        r = self.get(API + "summary")
        self.assertEqual(r.status_code, 200, r.data[:300])
        self.assertEqual(r.json["title"], "case · network-1")
        self.assertEqual(sorted(s["id"] for s in r.json["sources"]), [f"10.0.0.{i}" for i in range(1, 5)])
        self.assertEqual([s["id"] for s in r.json["sites"]], ["s.example"])

    def test_summary2_and_its_409(self):
        r = self.get(API + "summary2")
        self.assertEqual(r.status_code, 200, r.data[:300])
        src = {n["label"]: n for n in r.json["nodes_src"] if n["kind"] == "address"}
        self.assertEqual(sorted(src), [f"10.0.0.{i}" for i in range(1, 5)])
        self.assertEqual(src["10.0.0.1"]["payloads"], 3)
        r = self.get("/api/inv/case/network/network-old/map/summary2")       # an earlier store: it needs an update
        self.assertEqual(r.status_code, 409)
        self.assertIn("update", r.json["message"])
        r = self.get("/api/inv/case/network/network-empty/map/summary2")     # no store at all
        self.assertEqual(r.status_code, 404)
        self.assertIn("no attack store", r.json["message"])

    def test_act2(self):
        r = self.post(API + "act2", json={"src": {"10.0.0.1": "a", "10.0.0.2": "b"}, "site": {"s.example": "S"}})
        self.assertEqual(r.status_code, 200, r.data[:300])
        self.assertEqual(sorted(r.json), [["a", "S", 900, "sqli", "probing", 3, 3, 0.0, 0.0, 1003.0],
                                          ["b", "S", 900, "sqli", "probing", 1, 1, 0.0, 0.0, 1004.0]])

    def test_detail2(self):
        r = self.post(API + "detail2", json={"sel": {"srcs": ["10.0.0.1"]}})
        self.assertEqual(r.status_code, 200, r.data[:300])
        self.assertEqual([p["id"] for p in r.json["list"]], [1, 2, 3])
        self.assertEqual({tuple(p["srcs"]) for p in r.json["list"]}, {("10.0.0.1",)})
        self.assertEqual(r.json["cats"], [["sqli", 3]])
        self.assertEqual(self.post(API + "detail2", json={"sel": {"srcs": ["10.0.0.1"]}, "offset": 2}).json["offset"], 2)

    def test_db(self):
        r = self.get(API + "db", query_string={"host": "dbh"})
        self.assertEqual(r.status_code, 200, r.data[:300])
        self.assertEqual(r.json["events"], 3)
        self.assertEqual(r.json["accounts"], [["APP", 2], ["SYS", 1]])
        self.assertEqual(r.json["sources"], [["10.0.0.1", 2], ["10.0.0.2", 1]])
        r = self.get(API + "db", query_string={"host": "dbh", "srcs": json.dumps(["10.0.0.2"])})
        self.assertEqual(r.json["events"], 1)
        self.assertEqual(self.get(API + "db", query_string={"host": "other"}).json["events"], 0)

    def test_sql_console_reads(self):
        r = self.post(API + "sql", json={"sql": "SELECT id, ip FROM ip ORDER BY id"})
        self.assertEqual(r.status_code, 200, r.data[:300])
        self.assertEqual(r.json["columns"], ["id", "ip"])
        self.assertEqual(r.json["rows"], [[i, f"10.0.0.{i}"] for i in range(1, 5)])
        self.assertFalse(r.json["truncated"])
        r = self.post(API + "sql", json={"sql": "WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM c "
                                                "WHERE n < 1500) SELECT n FROM c"})
        self.assertEqual((len(r.json["rows"]), r.json["truncated"]), (1000, True))          # the console's page

    def test_sql_console_refuses_writes(self):
        outside = self.d / "attached.db"
        for q in ("INSERT INTO ip VALUES (99, '10.9.9.9')", "DELETE FROM ip", "CREATE TABLE z(a)",
                  "PRAGMA user_version = 7", f"ATTACH DATABASE '{outside.as_posix()}' AS x",
                  f"VACUUM INTO '{outside.as_posix()}'"):
            r = self.post(API + "sql", json={"sql": q})
            self.assertEqual(r.status_code, 400, (q, r.data[:300]))
        self.assertFalse(outside.exists())                       # ATTACH would create a file anywhere on the disk
        r = self.post(API + "sql", json={"sql": "SELECT count(*), max(id) FROM ip"})
        self.assertEqual(r.json["rows"], [[4, 4]])
        r = self.post(API + "sql", json={"sql": "PRAGMA user_version"})
        self.assertEqual(r.json["rows"], [[0]])

    def test_sql_xlsx_streams_every_row(self):
        import openpyxl
        r = self.post(API + "sql.xlsx", json={"sql": "WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM c "
                                                     "WHERE n < 1500) SELECT n FROM c"})
        self.assertEqual(r.status_code, 200, r.data[:300])
        self.assertIn('filename="case_network-1_query.xlsx"', r.headers["Content-Disposition"])
        rows = [[c.value for c in row] for row in openpyxl.load_workbook(io.BytesIO(r.data)).active.iter_rows()]
        self.assertEqual(rows[0], ["n"])
        self.assertEqual([x[0] for x in rows[1:]], list(range(1, 1501)))             # past the console's 1,000
        self.assertEqual(self.post(API + "sql.xlsx", json={"sql": "DELETE FROM ip"}).status_code, 400)

    def test_unknown_what_and_runs_outside_answer_404(self):
        self.assertEqual(self.get(API + "nope").status_code, 404)
        self.assertEqual(self.post(API + "act2x", json={}).status_code, 404)
        # a store in the investigation's own folder (not a run): ".." must not reach it
        shutil.copy(self.nd / "attack.db", self.inv / "attack.db")
        self.addCleanup((self.inv / "attack.db").unlink)
        for jid in ("..", "%2E%2E", ".", "network-9"):
            self.assertEqual(self.get(f"/api/inv/case/network/{jid}/map/summary").status_code, 404, jid)
        self.assertEqual(self.get("/api/inv/other/network/network-1/map/summary").status_code, 404)
        self.assertEqual(self.get("/api/inv/%2E%2E/network/network-1/map/summary").status_code, 404)


if __name__ == "__main__":
    unittest.main()
