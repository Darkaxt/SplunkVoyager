"""App database (R1) and row-cap truncation (R7) tests."""
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.models import database as db  # noqa: E402
from app.services import splunk  # noqa: E402


class DbTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="appdb-test-")
        self.patch = mock.patch.object(db, "DB_PATH", os.path.join(self.tmp, "app.db"))
        self.patch.start()
        db.init_db()

    def tearDown(self):
        self.patch.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)


class AppDbTests(DbTestCase):
    def test_wal_enabled(self):
        conn = sqlite3.connect(db.DB_PATH)
        try:
            self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone()[0].lower(), "wal")
        finally:
            conn.close()

    def test_concurrent_writers_lose_nothing(self):
        threads_n, per_thread = 2, 150
        def_ids = [db.QueryDefinition.create_pending(f"search index=t{i}")[0] for i in range(threads_n)]
        errors = []
        barrier = threading.Barrier(threads_n)

        def worker(n):
            try:
                barrier.wait()
                for k in range(per_thread):
                    db.QueryExecution.insert_user_execution(def_ids[n], f"user{n}", "dom")
                    db.QueryDefinition.update_status(def_ids[n], "running" if k % 2 else "completed",
                                                     {"k": k})
            except Exception as e:  # pragma: no cover - reported below
                errors.append(e)

        threads = [threading.Thread(target=worker, args=(n,)) for n in range(threads_n)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [])
        for n in range(threads_n):
            self.assertEqual(db.QueryExecution.count_for_definition(def_ids[n]), per_thread)
            d = db.QueryDefinition.get_by_id(def_ids[n])
            self.assertEqual(d["results"], {"k": per_thread - 1})
            self.assertEqual(d["status"], "running")

    def test_forced_write_failure_propagates(self):
        def_id, _ = db.QueryDefinition.create_pending("search index=x")

        class BrokenConn:
            def execute(self, *a, **k):
                raise sqlite3.OperationalError("disk I/O error")
            executemany = execute
            commit = rollback = close = lambda self: None

        with mock.patch.object(db, "get_connection", return_value=BrokenConn()):
            with self.assertRaises(sqlite3.OperationalError):
                db.QueryDefinition.update_status(def_id, "completed", {"rows": []})
            with self.assertRaises(sqlite3.OperationalError):
                db.Session.update_status(1, True)
            with self.assertRaises(sqlite3.OperationalError):
                db.Cookie.add_cookies(1, {"a": "b"})
            with self.assertRaises(sqlite3.OperationalError):
                db.QueryDefinition.get_by_id(def_id)  # reads don't hide real errors either
        self.assertEqual(db.QueryDefinition.get_by_id(def_id)["status"], "pending")

    def test_locked_write_retries_then_raises(self):
        def_id, _ = db.QueryDefinition.create_pending("search index=y")
        with mock.patch.object(db, "BUSY_TIMEOUT", 0), mock.patch.object(db.time, "sleep"):
            blocker = sqlite3.connect(db.DB_PATH)
            blocker.execute("BEGIN IMMEDIATE")
            try:
                with self.assertRaises(sqlite3.OperationalError) as cm:
                    db.QueryDefinition.update_status(def_id, "failed", {"error": "x"})
                self.assertIn("locked", str(cm.exception))
            finally:
                blocker.rollback()
                blocker.close()
        self.assertEqual(db.QueryDefinition.get_by_id(def_id)["status"], "pending")

    def test_cookie_replace_is_atomic(self):
        sid = db.Session.create("splunk.example", "alice", is_active=True)
        db.Cookie.add_cookies(sid, {"a": "1", "b": "2"})
        db.Cookie.replace_for_session(sid, {"c": "3"})
        self.assertEqual(db.Cookie.get_for_session(sid), {"c": "3"})
        with self.assertRaises(Exception):   # the insert fails after the DELETE ran
            db.Cookie.replace_for_session(sid, {"d": object()})
        self.assertEqual(db.Cookie.get_for_session(sid), {"c": "3"})

    def test_not_found_reads_are_empty(self):
        self.assertIsNone(db.QueryDefinition.get_by_id(999))
        self.assertEqual(db.Cookie.get_for_session(999), {})
        self.assertEqual(db.QueryDefinition.get_by_status("running"), [])


class FakeResponse:
    status_code = 200
    text = ""

    def __init__(self, rows):
        self._rows = rows

    def json(self):
        return {"fields": ["n"], "rows": self._rows}


class FakeSession:
    def __init__(self, total):
        self.total = total

    def get(self, url, headers=None, params=None, timeout=None):
        off, cnt = params["offset"], params["count"]
        return FakeResponse([[i] for i in range(off, min(off + cnt, self.total))])


class TruncationTests(DbTestCase):
    def _run(self, total, cap):
        status = {"result_count": total}
        with mock.patch.object(splunk, "check_job_status", return_value=(True, True, True, status, None)), \
                mock.patch.object(splunk, "get_session", return_value=FakeSession(total)), \
                mock.patch.object(splunk, "splunk_url", side_effect=lambda p: "http://x/" + p):
            return splunk.get_all_job_results({}, "sid1", app="search", username="u",
                                              max_results=cap, batch_size=100)

    def test_truncated_result_is_partial_with_counts(self):
        ok, valid, results, err = self._run(total=1234, cap=500)
        self.assertTrue(ok and valid, err)
        self.assertTrue(results["partial"])
        self.assertEqual(results["total_count"], 500)
        self.assertEqual(results["expected_count"], 1234)

        def_id, _ = db.QueryDefinition.create_pending("search index=big")
        db.QueryDefinition.update_status(def_id, "completed", results)
        stored = db.QueryDefinition.get_by_id(def_id)
        self.assertEqual(stored["status"], "completed")
        self.assertTrue(stored["results"]["partial"])
        self.assertEqual((stored["results"]["total_count"], stored["results"]["expected_count"]), (500, 1234))

    def test_complete_result_is_not_partial(self):
        ok, valid, results, err = self._run(total=250, cap=500)
        self.assertTrue(ok, err)
        self.assertFalse(results["partial"])
        self.assertEqual(results["total_count"], 250)


if __name__ == "__main__":
    unittest.main()
