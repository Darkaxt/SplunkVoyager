"""Regression tests for investigation storage endpoint latency: once warm, neither busy polls
(?summary=1) nor stale refreshes after a job/WAL update may walk the investigation tree or open
mapper.db on the request thread. Invented values only."""
import json
import os
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from voyager import storage_compact as sc  # noqa: E402
from voyager import voyager_settings  # noqa: E402


def _make_large_inv(root: Path, slug: str = "case-lat", n_files: int = 300) -> Path:
    inv = root / "investigations" / slug
    ed = inv / "entities"
    ed.mkdir(parents=True)
    (inv / "jobs" / "j1").mkdir(parents=True)
    (inv / "jobs" / "j1" / "job.json").write_text(
        json.dumps({"id": "j1", "kind": "entities", "title": "Map entities", "status": "done"}),
        encoding="utf-8",
    )
    (inv / "investigation.json").write_text(
        json.dumps({"slug": slug, "name": slug, "version": 1}), encoding="utf-8"
    )
    (ed / "case.json").write_text(
        json.dumps({"seeds": [{"value": "alice@example.com", "slug": "01_alice"}]}),
        encoding="utf-8",
    )
    for i in range(n_files):
        sub = ed / "seeds" / f"s{i % 10}" / "raw" / f"r{i // 10}"
        sub.mkdir(parents=True, exist_ok=True)
        (sub / f"part-{i}.json").write_bytes(b'{"k":"v"}\n')
    nd = inv / "network" / "net-1"
    nd.mkdir(parents=True)
    (nd / "requests.jsonl").write_bytes(b'{"site":"app.example.com","uri_path":"/login"}\n' * 20)
    con = sqlite3.connect(str(ed / "mapper.db"))
    con.execute("CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT)")
    con.execute("CREATE TABLE kind_ex (run TEXT, tag TEXT, sig TEXT, ex TEXT)")
    con.execute("CREATE TABLE auth_block (run TEXT, data TEXT)")
    con.execute("CREATE TABLE pt (run TEXT, nev INT)")
    con.executemany(
        "INSERT INTO kind_ex VALUES (?, ?, ?, ?)",
        [(f"r{j % 3}", "t", f"s{j % 20}", "x" * 64) for j in range(200)],
    )
    con.executemany(
        "INSERT INTO auth_block VALUES (?, ?)",
        [(f"r{j % 3}", "a" * 128) for j in range(100)],
    )
    con.executemany("INSERT INTO pt VALUES (?, ?)", [(f"r{j % 3}", 1) for j in range(200)])
    con.commit()
    con.close()
    return inv


class StorageEndpointLatencyTest(unittest.TestCase):
    def setUp(self):
        from app.models import database as _db
        from app.services import session as _sess
        from app.services import workbench as wb

        sc.clear_inspection_cache()
        self.wb = wb
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self._paths = (_db, _sess, _db.DB_PATH, _sess.COOKIE_DIR)
        self.patches = [
            mock.patch.object(voyager_settings, "SETTINGS_PATH", d / "settings.json"),
            mock.patch.object(wb.core, "INV_ROOT", d / "investigations"),
        ]
        for p in self.patches:
            p.start()
        from app import create_app

        self.app = create_app(data_dir=self.tmp.name)
        self.c = self.app.test_client()
        self.c.environ_base["HTTP_X_VOYAGER_TOKEN"] = self.app.config["VOYAGER_TOKEN"]
        self.inv = _make_large_inv(d, n_files=300)

    def tearDown(self):
        # Wait briefly for any background refresh thread before removing temp dir
        deadline = time.monotonic() + 5.0
        while getattr(sc.inspection, "_REFRESHING", set()) and time.monotonic() < deadline:
            time.sleep(0.02)
        for p in self.patches:
            p.stop()
        _db, _sess, db_path, cookie_dir = self._paths
        _db.DB_PATH, _sess.COOKIE_DIR = db_path, cookie_dir
        sc.clear_inspection_cache()
        self.tmp.cleanup()

    def test_busy_summary_poll_uses_cache_without_walking_tree(self):
        # Warm the summary cache
        r0 = self.c.get("/api/inv/case-lat/storage?summary=1")
        self.assertEqual(r0.status_code, 200)
        warm = r0.get_json()

        # Simulate an active job writing to the investigation
        (self.inv / "entities" / "mapper.db-wal").write_bytes(b"w" * 4096)
        (self.inv / "jobs" / "j1" / "job.json").write_text(
            json.dumps({
                "id": "j1", "kind": "entities", "title": "Active job",
                "status": "queued", "steps": [],
            }),
            encoding="utf-8",
        )

        scandirs = {"n": 0}
        real_scandir = os.scandir

        def counting_scandir(p="."):
            scandirs["n"] += 1
            return real_scandir(p)

        with mock.patch.object(os, "scandir", counting_scandir), \
             mock.patch.object(sc.inspection.sqlite3, "connect", side_effect=AssertionError("opened mapper.db")):
            r1 = self.c.get("/api/inv/case-lat/storage?summary=1")

        self.assertEqual(r1.status_code, 200)
        body = r1.get_json()
        self.assertTrue(body["busy"])
        self.assertTrue(body.get("stale"))
        self.assertIn("cached_age_s", body)
        self.assertEqual(body["total_bytes"], warm["total_bytes"])
        self.assertLessEqual(scandirs["n"], 10)

    def test_stale_full_request_refreshes_in_background_and_matches_exact_sizes(self):
        # Warm the full cache
        r0 = self.c.get("/api/inv/case-lat/storage")
        self.assertEqual(r0.status_code, 200)
        warm = r0.get_json()

        # Mutate the investigation while idle
        (self.inv / "entities" / "extra.bin").write_bytes(b"e" * 8192)

        req_tid = threading.get_ident()
        scandirs = {"n": 0}
        req_inspect = {"n": 0}
        real_scandir = os.scandir
        real_inspect = sc.inspection._inspect_investigation_now

        def counting_scandir(p="."):
            if threading.get_ident() == req_tid:
                scandirs["n"] += 1
            return real_scandir(p)

        def counting_inspect(*a, **k):
            if threading.get_ident() == req_tid:
                req_inspect["n"] += 1
            return real_inspect(*a, **k)

        # Request thread must return stale immediately without walking or opening mapper.db
        with mock.patch.object(os, "scandir", counting_scandir), \
             mock.patch.object(sc.inspection, "_inspect_investigation_now", counting_inspect):
            r1 = self.c.get("/api/inv/case-lat/storage")

        self.assertEqual(r1.status_code, 200)
        body = r1.get_json()
        self.assertTrue(body.get("stale"))
        self.assertTrue(body.get("refreshing"))
        self.assertIn("cached_age_s", body)
        self.assertEqual(body["total_bytes"], warm["total_bytes"])
        self.assertEqual(req_inspect["n"], 0)
        self.assertLessEqual(scandirs["n"], 15)

        # Wait for background refresh to finish, then verify exact equality with direct inspection
        deadline = time.monotonic() + 5.0
        while getattr(sc.inspection, "_REFRESHING", set()) and time.monotonic() < deadline:
            time.sleep(0.02)

        r2 = self.c.get("/api/inv/case-lat/storage")
        self.assertEqual(r2.status_code, 200)
        fresh = r2.get_json()
        expected = sc.inspection._inspect_investigation_now(self.inv, verify=False, summary=False)
        for field in ("total_bytes", "mapper_db_bytes", "network_bytes", "staging_bytes", "legacy_parts_bytes"):
            self.assertEqual(fresh[field], expected[field], field)
        self.assertEqual(fresh["total_bytes"], warm["total_bytes"] + 8192)


if __name__ == "__main__":
    unittest.main()
