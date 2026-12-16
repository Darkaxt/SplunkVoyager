"""Storage status at scale: an unchanged poll costs a handful of stats, not a walk of every pulled file; it is
measured again as soon as the entity database (or its write-ahead log), a network run's inputs or a job changes;
concurrent cold requests measure once; and a slow measurement never holds up another page. Invented values only."""
import json
import os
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


def make_inv(root, raw_folders=10):
    inv = Path(root) / "investigations" / "case"
    ed = inv / "entities"
    ed.mkdir(parents=True)
    (inv / "jobs" / "j1").mkdir(parents=True)
    (inv / "jobs" / "j1" / "job.json").write_text(json.dumps({"id": "j1", "status": "done"}), encoding="utf-8")
    (inv / "investigation.json").write_text("{}", encoding="utf-8")
    (ed / "case.json").write_text("{}", encoding="utf-8")
    (ed / "mapper.db").write_bytes(b"\0" * 4096)
    for i in range(raw_folders):
        d = ed / "seeds" / f"s{i % 5}" / "raw" / f"r{i}"
        d.mkdir(parents=True)
        (d / "node.json").write_text("{}", encoding="utf-8")
    nd = inv / "network" / "net-1"
    nd.mkdir(parents=True)
    (nd / "requests.jsonl").write_bytes(b"{}\n" * 10)
    return inv


class CheapGenerationTest(unittest.TestCase):
    def setUp(self):
        sc.clear_inspection_cache()
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        sc.clear_inspection_cache()
        self.tmp.cleanup()

    def scandirs(self, inv):
        n = {"c": 0}
        real = os.scandir

        def counting(p="."):
            n["c"] += 1
            return real(p)
        with mock.patch.object(os, "scandir", counting):
            sc._generation(inv)
        return n["c"]

    def test_an_unchanged_poll_does_not_grow_with_the_pulled_folders(self):
        small = self.scenario(10)
        large = self.scenario(400)
        self.assertEqual(small, large)

    def scenario(self, n):
        root = Path(self.tmp.name) / str(n)
        return self.scandirs(make_inv(root, n))

    def test_the_answer_changes_with_the_database_its_log_network_inputs_and_jobs(self):
        inv = make_inv(self.tmp.name)
        ed, nd = inv / "entities", inv / "network" / "net-1"
        first = sc.inspect_investigation(inv, verify=False)
        (ed / "mapper.db-wal").write_bytes(b"w" * 1000)
        a = sc.inspect_investigation(inv, verify=False)
        self.assertEqual(a["mapper_db_bytes"], first["mapper_db_bytes"] + 1000)
        (nd / "requests.jsonl").write_bytes(b"{}\n" * 500)
        b = sc.inspect_investigation(inv, verify=False)
        self.assertEqual(b["network_bytes"], a["network_bytes"] + 490 * 3)
        deep = ed / "seeds" / "s0" / "raw" / "r0" / "node.json"
        deep.write_text("{" + " " * 300 + "}", encoding="utf-8")         # written by a job ...
        (inv / "jobs" / "j1" / "job.json").write_text(json.dumps({"id": "j1", "status": "done", "ended": "x"}),
                                                      encoding="utf-8")   # ... which records that it ended
        c = sc.inspect_investigation(inv, verify=False)
        self.assertGreater(c["total_bytes"], b["total_bytes"] + 290)

    def test_legacy_part_files_are_found_in_the_same_walk(self):
        inv = make_inv(self.tmp.name)
        raw = inv / "entities" / "seeds" / "s1" / "raw" / "r1"
        (raw / "part-0001.jsonl").write_bytes(b"x" * 700)
        (raw / "part-0002.csv.zip").write_bytes(b"x" * 300)
        s1 = inv / "entities" / "groups" / "g1" / "stage1"
        s1.mkdir(parents=True)
        (s1 / "export.zip").write_bytes(b"x" * 200)
        info = sc.inspect_investigation(inv, verify=False)
        self.assertEqual((info["legacy_part_folders"], info["legacy_parts_bytes"]), (2, 1200))
        self.assertTrue(info["needs_compaction"])

    def test_concurrent_cold_requests_measure_once(self):
        inv = make_inv(self.tmp.name)
        real = sc._inspect_investigation_now
        n = {"c": 0}

        def slow(*a, **k):
            n["c"] += 1
            time.sleep(0.5)
            return real(*a, **k)
        out = []
        with mock.patch.object(sc.inspection, "_inspect_investigation_now", slow):
            ts = [threading.Thread(target=lambda: out.append(sc.inspect_investigation(inv, verify=False)))
                  for _ in range(4)]
            for t in ts:
                t.start()
            for t in ts:
                t.join()
        self.assertEqual(n["c"], 1)
        self.assertEqual(len(out), 4)


class UnrelatedPageTest(unittest.TestCase):
    def setUp(self):
        from app.models import database as _db
        from app.services import session as _sess
        from app.services import workbench as wb
        sc.clear_inspection_cache()
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self._paths = (_db, _sess, _db.DB_PATH, _sess.COOKIE_DIR)
        self.patches = [mock.patch.object(voyager_settings, "SETTINGS_PATH", d / "settings.json"),
                        mock.patch.object(wb.core, "INV_ROOT", d / "investigations")]
        for p in self.patches:
            p.start()
        from app import create_app
        self.app = create_app(data_dir=self.tmp.name)
        self.token = self.app.config["VOYAGER_TOKEN"]
        make_inv(d)

    def tearDown(self):
        for p in self.patches:
            p.stop()
        _db, _sess, db_path, cookie_dir = self._paths
        _db.DB_PATH, _sess.COOKIE_DIR = db_path, cookie_dir
        sc.clear_inspection_cache()
        self.tmp.cleanup()

    def client(self):
        c = self.app.test_client()
        c.environ_base["HTTP_X_VOYAGER_TOKEN"] = self.token
        return c

    def test_a_slow_cold_measurement_does_not_hold_up_another_page(self):
        real = sc._inspect_investigation_now

        def slow(*a, **k):
            time.sleep(2)
            return real(*a, **k)
        with mock.patch.object(sc.inspection, "_inspect_investigation_now", slow):
            t = threading.Thread(target=lambda: self.client().get("/api/inv/case/storage"))
            t.start()
            time.sleep(0.2)
            t0 = time.perf_counter()
            r = self.client().get("/investigations")
            took = time.perf_counter() - t0
            t.join()
        self.assertEqual(r.status_code, 200)
        self.assertLess(took, 1.0)


if __name__ == "__main__":
    unittest.main()
