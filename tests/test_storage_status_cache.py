"""The storage status of an investigation is worked out once per generation of its files: asking again while nothing
changed returns the same answer without reading the mapper database or the network runs again; any change to a file
(a new pull, a compaction, an edited case) gives a fresh answer. Invented values only."""
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from voyager import storage_compact as sc


def make_inv(root):
    inv = Path(root) / "case-cache"
    ed = inv / "entities"
    ed.mkdir(parents=True)
    (inv / "investigation.json").write_text("{}", encoding="utf-8")
    (ed / "case.json").write_text(json.dumps({"seeds": [{"value": "alice", "slug": "01_alice"}]}), encoding="utf-8")
    con = sqlite3.connect(str(ed / "mapper.db"))
    con.execute("CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT)")
    con.commit()
    con.close()
    return inv, ed


class StorageStatusCacheTest(unittest.TestCase):
    def setUp(self):
        sc.clear_inspection_cache()
        self.tmp = tempfile.TemporaryDirectory()
        self.inv, self.ed = make_inv(self.tmp.name)

    def tearDown(self):
        sc.clear_inspection_cache()
        self.tmp.cleanup()

    def test_an_unchanged_investigation_is_not_inspected_again(self):
        with mock.patch.object(sc.inspection, "_parsers_status", wraps=sc._parsers_status) as ps, \
                mock.patch.object(sqlite3, "connect", wraps=sqlite3.connect) as conn:
            first = sc.inspect_investigation(self.inv)
            n_ps, n_conn = ps.call_count, conn.call_count
            first["busy"] = True                      # a caller adding its own fields does not change the cached answer
            second = sc.inspect_investigation(self.inv)
            self.assertEqual((ps.call_count, conn.call_count), (n_ps, n_conn))
        self.assertNotIn("busy", second)
        self.assertEqual(second["total_bytes"], first["total_bytes"])

    def test_a_changed_file_gives_a_fresh_answer(self):
        before = sc.inspect_investigation(self.inv)
        (self.ed / "case.json").write_text(json.dumps({"seeds": [{"value": "alice", "slug": "01_alice"},
                                                                  {"value": "bob", "slug": "02_bob"}]}), encoding="utf-8")
        after = sc.inspect_investigation(self.inv)
        self.assertGreater(after["total_bytes"], before["total_bytes"])
        con = sqlite3.connect(str(self.ed / "mapper.db"))
        con.execute("CREATE TABLE extra (x TEXT)")
        con.executemany("INSERT INTO extra VALUES (?)", [("x" * 200,)] * 200)
        con.commit()
        con.close()
        again = sc.inspect_investigation(self.inv)
        self.assertGreater(again["mapper_db_bytes"], after["mapper_db_bytes"])

    def test_a_rewrite_of_the_same_size_is_seen(self):
        p = self.ed / "case.json"
        sc.inspect_investigation(self.inv)
        with mock.patch.object(sc.inspection, "_parsers_status", wraps=sc._parsers_status) as ps:
            st = p.stat()
            p.write_text(p.read_text(encoding="utf-8").replace("alice", "carol"), encoding="utf-8")
            os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns + 10_000_000))
            sc.inspect_investigation(self.inv)
            self.assertEqual(ps.call_count, 1)


if __name__ == "__main__":
    unittest.main()
