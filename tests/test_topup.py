"""Auto top-up, item 1: a typed analyzer's own rows of one window can be read again without doubling and without
losing what was held. Invented events only (example hosts, 192.0.2.x)."""
import json
import shutil
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))
from test_analyzer_interface import T0, Typed  # noqa: E402

from voyager import analyzers, mapper_store  # noqa: E402

W1 = {"n": 1, "earliest": int(T0 - 3600), "latest": int(T0 + 3600)}
W2 = {"n": 2, "earliest": int(T0 + 3600), "latest": int(T0 + 7200)}


def logon(user, t):
    raw = json.dumps({"winlog": {"event_id": 4624, "computer_name": "dc.example.net",
                                 "event_data": {"TargetUserName": user, "IpAddress": "192.0.2.10", "LogonType": "3"}}})
    return {"_time": t, "host": "collector01.example", "sourcetype": "corp:sec", "index": "main", "_raw": raw}


class TopUpTables(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        self.ed = Path(tmp) / "entities"
        self.folder = self.ed / "seeds" / "01_k" / "raw" / "a"
        self.folder.mkdir(parents=True)
        self.typed = Typed()

    def install(self, *plugins):
        return mock.patch.object(analyzers, "installed", return_value={a.name: a for a in plugins})

    def window(self, w, events, records=None):
        sink = mapper_store.RawSink(self.ed, self.folder, {"index": "main", "sourcetype": "corp:sec"})
        try:
            sink.begin(w)
            sink.rows(events)
            sink.commit(w, len(events) if records is None else records)
        finally:
            sink.close()

    def q(self, sql, *args):
        con = sqlite3.connect(self.ed / "mapper.db")
        try:
            return con.execute(sql, args).fetchall()
        finally:
            con.close()

    def seen(self):
        return self.typed.coverage(self.ed)["eligible"]

    def kept(self):
        return sorted(o["body"]["fields"].get("target_account") for o in self.typed.observations(self.ed))

    def test_a_window_read_again_replaces_its_own_rows(self):
        a, b = logon("alice", T0), logon("bob", T0 + 60)
        with self.install(self.typed):
            self.window(W1, [a, b])
            self.window(W2, [logon("carol", T0 + 4000)])
            self.window(W1, [a, b])                         # the same window, read again
        self.assertEqual(self.seen(), 3)
        self.assertEqual(self.kept(), ["alice", "bob", "carol"])
        self.assertEqual(self.q("SELECT count(*) FROM an_obs"), [(3,)])

    def test_a_window_read_later_by_a_new_module_counts_once_and_leaves_the_others(self):
        with self.install():
            self.window(W1, [logon("alice", T0)])           # read while the module was not installed
        with self.install(self.typed):
            self.window(W2, [logon("carol", T0 + 4000)])
            self.window(W1, [logon("alice", T0)])           # its rows arrive later
        cov = self.typed.coverage(self.ed)
        self.assertEqual((cov["eligible"], cov["skipped"]), (2, 0))
        self.assertEqual(self.kept(), ["alice", "carol"])

    def test_a_window_cut_short_by_retention_keeps_what_was_held(self):
        a, b = logon("alice", T0), logon("bob", T0 + 60)
        with self.install(self.typed):
            self.window(W1, [a, b])
            self.window(W1, [b])                            # alice aged out of the index meanwhile
        self.assertEqual(self.kept(), ["alice", "bob"])     # nothing held is lost, nothing doubled
        self.assertEqual(self.seen(), 2)

    def test_a_window_of_an_older_selection_is_replaced(self):
        a, b = logon("alice", T0), logon("bob", T0 + 60)
        with self.install(self.typed):
            self.window(W1, [a, b])                         # selection v1
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            self.assertIn("not measured under current selection", self.typed.coverage(self.ed)["reason"])
            self.window(W1, [a, b])
            cov = self.typed.coverage(self.ed)
        self.assertEqual((cov["eligible"], cov["skipped"]), (2, 0))
        self.assertEqual(self.kept(), ["alice", "bob"])
        self.assertEqual(self.q("SELECT ver FROM an_win WHERE n = 1"), [(2,)])

    def test_a_window_of_an_older_store_without_window_records_is_replaced(self):
        """A store written before the per-window records: the run's counts are not split by window."""
        a, b = logon("alice", T0), logon("bob", T0 + 60)
        with self.install(self.typed):
            self.window(W1, [a, b])
        con = sqlite3.connect(self.ed / "mapper.db")
        with con:
            con.execute("DROP TABLE IF EXISTS an_wcov")
        con.close()
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            self.window(W1, [a, b])
        self.assertEqual(self.seen(), 2)
        self.assertEqual(self.kept(), ["alice", "bob"])


if __name__ == "__main__":
    unittest.main()
