"""Stage 7 (H4, H5, U1): a completed query's rows live in their own table and are read page by page; a Release 4
database (rows inline in query_definitions.results) still pages and exports, and can be converted; the app database
carries user_version 1 and refuses a newer one."""
import io
import json
import re
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.models import database as db  # noqa: E402
from voyager import voyager_settings  # noqa: E402

FIELDS = [{"name": "host"}, {"name": "n"}, {"name": "raw"}]


def make_rows(n):
    return [[f"h{i}", i, "a\tb\nc" if i % 7 == 0 else None if i % 11 == 0 else f"v{i}"] for i in range(n)]


def results(n, **extra):
    return {"fields": FIELDS, "rows": make_rows(n), "total_count": n, "expected_count": n, "partial": False,
            "job_completed": True, "query_sid": "sid-1", **extra}


# Release 4's schema for the two query tables (app/models/database.py at Release 4), user_version 0.
RELEASE4_SQL = """
CREATE TABLE query_definitions (
    id INTEGER PRIMARY KEY AUTOINCREMENT, query_hash TEXT UNIQUE NOT NULL, query_text TEXT NOT NULL,
    earliest_time TEXT, latest_time TEXT, status TEXT NOT NULL, sid TEXT, results TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, completed_at TIMESTAMP);
CREATE TABLE query_executions (
    id INTEGER PRIMARY KEY AUTOINCREMENT, query_definition_id INTEGER NOT NULL, username TEXT NOT NULL,
    domain TEXT NOT NULL, execution_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP, session_id INTEGER,
    FOREIGN KEY (query_definition_id) REFERENCES query_definitions(id) ON DELETE CASCADE);
"""


def release4_db(path, res):
    """A Release 4 app database holding one completed definition with its rows inline, and one execution."""
    conn = sqlite3.connect(path)
    conn.executescript(RELEASE4_SQL)
    conn.execute("INSERT INTO query_definitions (query_hash, query_text, status, results) VALUES (?, ?, ?, ?)",
                 ("h4", "search index=old", "completed", json.dumps(res)))
    conn.execute("INSERT INTO query_executions (query_definition_id, username, domain) VALUES (1, 'u', 'd')")
    conn.commit()
    conn.close()


def tsv(res):
    cell = lambda v: "" if v is None else re.sub(r"[\n\r\t]", " ", str(v))   # noqa: E731
    return "\n".join(["\t".join(f["name"] for f in res["fields"])] +
                     ["\t".join(cell(c) for c in r) for r in res["rows"]]) + "\n"


class QueryRowsTest(unittest.TestCase):
    def setUp(self):
        from app.services import session as _sess
        self.tmp = tempfile.TemporaryDirectory()
        self.d = Path(self.tmp.name)
        self._paths = (db.DB_PATH, _sess.COOKIE_DIR)
        self.patches = [mock.patch.object(voyager_settings, "SETTINGS_PATH", self.d / "settings.json")]
        for p in self.patches:
            p.start()

    def tearDown(self):
        from app.services import session as _sess
        db.DB_PATH, _sess.COOKIE_DIR = self._paths
        for p in self.patches:
            p.stop()
        self.tmp.cleanup()

    def app(self):
        from app import create_app
        app = create_app(data_dir=str(self.d))
        c = app.test_client()
        c.environ_base["HTTP_X_VOYAGER_TOKEN"] = app.config["VOYAGER_TOKEN"]
        return c

    def column(self, did):
        conn = sqlite3.connect(db.DB_PATH)
        try:
            return json.loads(conn.execute("SELECT results FROM query_definitions WHERE id = ?", (did,)).fetchone()[0])
        finally:
            conn.close()

    def table_count(self, did):
        conn = sqlite3.connect(db.DB_PATH)
        try:
            return conn.execute("SELECT COUNT(*) FROM query_result_rows WHERE definition_id = ?", (did,)).fetchone()[0]
        finally:
            conn.close()

    def completed(self, c, n):
        did, _ = db.QueryDefinition.create_pending(f"search index=t n={n}")
        db.QueryDefinition.update_status(did, "completed", results(n))
        sid = db.Session.create("splunk.invalid", "u")
        eid = db.QueryExecution.insert_user_execution(did, "u", "d", sid)
        return did, eid

    def test_an_export_fails_loudly_when_the_results_change_under_it(self):
        """A re-run while an export streams replaces the rows: the export must not end early or mix two runs."""
        self.app()
        for n in (300, 2500):
            with self.subTest(rerun_rows=n):
                did, _ = self.completed(None, 2500)
                it = db.QueryDefinition.iter_rows(did)
                got = [next(it) for _ in range(1500)]
                self.assertEqual(got, make_rows(2500)[:1500])
                db.QueryDefinition.update_status(did, "completed", results(n))
                with self.assertRaises(RuntimeError):
                    list(it)

    def test_completed_results_are_stored_as_rows_and_paged(self):
        c = self.app()
        did, _ = self.completed(c, 2500)
        col = self.column(did)
        self.assertNotIn("rows", col)
        self.assertEqual((col["row_count"], col["rows_table"], col["fields"], col["query_sid"]), (2500, True, FIELDS, "sid-1"))
        self.assertEqual(self.table_count(did), 2500)
        rows = make_rows(2500)
        self.assertEqual(db.QueryDefinition.rows(did, 1000, 1000), rows[1000:2000])
        self.assertEqual(db.QueryDefinition.row_count(did), 2500)
        self.assertEqual(list(db.QueryDefinition.iter_rows(did)), rows)
        r = c.get(f"/api/query/definition/{did}/rows", query_string={"offset": 2000, "limit": 5000})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertEqual(r.get_json(), {"fields": FIELDS, "rows": rows[2000:2500], "offset": 2000, "total": 2500})
        r = c.get(f"/api/query/definition/{did}/rows", query_string={"offset": 0, "limit": 5000})
        self.assertEqual(len(r.get_json()["rows"]), 1000)                     # a page is at most 1 000 rows
        self.assertEqual(c.get(f"/api/query/definition/{did}/rows?offset=x").status_code, 400)
        self.assertEqual(c.get("/api/query/definition/999/rows").status_code, 404)

    def test_release4_inline_results_still_page_and_export(self):
        import openpyxl
        res = results(1500)
        release4_db(self.d / "voyager.db", res)
        db.DB_PATH = str(self.d / "voyager.db")
        c = self.app()
        self.assertEqual(db.DB_PATH, str(self.d / "voyager.db"))
        self.assertEqual(db.QueryDefinition.row_count(1), 1500)
        page = c.get("/api/query/definition/1/rows", query_string={"offset": 1000, "limit": 1000}).get_json()
        self.assertEqual((page["rows"], page["total"]), (res["rows"][1000:], 1500))
        r = c.get("/api/query/execution/1/export/xlsx")
        self.assertEqual(r.status_code, 200)
        got = [[cl.value for cl in row] for row in openpyxl.load_workbook(io.BytesIO(r.data)).active.iter_rows()]
        self.assertEqual(len(got), 1501)
        self.assertEqual([row[0] for row in got[1:]], [row[0] for row in res["rows"]])
        r = c.get("/api/query/execution/1/export/json")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(json.loads(r.get_data(as_text=True)), res)
        r = c.get("/api/query/execution/1/export/tsv")
        self.assertEqual(r.get_data(as_text=True), tsv(res))
        conn = sqlite3.connect(db.DB_PATH)
        self.assertIsNone(conn.execute("SELECT 1 FROM query_result_rows").fetchone())   # nothing moved without Convert
        conn.close()

    def test_convert_moves_inline_rows_and_keeps_the_view(self):
        res = results(1200)
        release4_db(self.d / "voyager.db", res)
        db.DB_PATH = str(self.d / "voyager.db")
        c = self.app()
        before = [c.get("/api/query/definition/1/rows", query_string={"offset": o, "limit": 1000}).get_json()
                  for o in (0, 1000)]
        r = c.post("/api/query/definition/1/convert", json={})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertEqual(r.get_json()["status"], "converted")
        col = self.column(1)
        self.assertNotIn("rows", col)
        self.assertEqual((col["row_count"], col["rows_table"]), (1200, True))
        self.assertEqual(self.table_count(1), 1200)
        self.assertEqual([c.get("/api/query/definition/1/rows", query_string={"offset": o, "limit": 1000}).get_json()
                          for o in (0, 1000)], before)
        self.assertEqual(json.loads(c.get("/api/query/execution/1/export/json").get_data(as_text=True)), res)
        self.assertFalse(db.QueryDefinition.convert_results(1))               # already converted
        self.assertEqual(c.post("/api/query/definition/1/convert", json={}).status_code, 400)

    def test_init_db_sets_user_version_and_refuses_newer(self):
        db.DB_PATH = str(self.d / "voyager.db")
        db.init_db()
        conn = sqlite3.connect(db.DB_PATH)
        self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 1)
        conn.execute("PRAGMA user_version = 2")
        conn.commit()
        conn.close()
        with self.assertRaisesRegex(RuntimeError, "newer Voyager"):
            db.init_db()
        release4_db(self.d / "r4.db", results(3))
        db.DB_PATH = str(self.d / "r4.db")
        db.init_db()                                                           # a Release 4 database is upgraded
        conn = sqlite3.connect(db.DB_PATH)
        self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 1)
        self.assertEqual(json.loads(conn.execute("SELECT results FROM query_definitions").fetchone()[0]), results(3))
        conn.close()

    def test_rerun_clears_old_rows(self):
        self.app()
        did, _ = self.completed(None, 300)
        db.QueryDefinition.set_running_with_sid(did, "sid-2")
        self.assertEqual((self.table_count(did), db.QueryDefinition.row_count(did)), (0, 0))
        db.QueryDefinition.update_status(did, "completed", results(40))
        self.assertEqual(self.table_count(did), 40)
        db.QueryDefinition.update_status(did, "running")
        self.assertEqual(self.table_count(did), 0)
        db.QueryDefinition.update_status(did, "completed", results(5))
        db.QueryDefinition.update_status(did, "failed", {"error": "boom"})
        self.assertEqual(self.table_count(did), 0)
        db.QueryDefinition.update_status(did, "completed", results(5))
        db.QueryDefinition.delete(did)
        self.assertEqual(self.table_count(did), 0)

    def test_execution_page_embeds_only_the_first_page(self):
        c = self.app()
        _, eid = self.completed(c, 5000)
        r = c.get(f"/query/execution/{eid}")
        self.assertEqual(r.status_code, 200)
        m = re.search(r"results: (.*),\n\s*executionId:", r.get_data(as_text=True))
        embedded = json.loads(m.group(1))
        self.assertEqual((len(embedded["rows"]), embedded["row_count"]), (1000, 5000))
        self.assertEqual(embedded["rows"], make_rows(1000))
        self.assertEqual(c.get(f"/api/query/execution/{eid}").status_code, 200)
        self.assertLess(len(r.data), 400_000)


if __name__ == "__main__":
    unittest.main()
