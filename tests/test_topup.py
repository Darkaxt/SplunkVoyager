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


class _Store(unittest.TestCase):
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



class TopUpTables(_Store):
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


class TopUpSinkTest(_Store):
    """The top-up's sink: only the named modules read the window again; the graph side, the parser record and
    every other module's rows stay as they are; a window is done once each named module measured it at its
    current selection."""

    GRAPH = ("pt", "pt_bin", "seen", "kind", "kind_bin", "ent", "window_parsers", "pull_window")

    def topup(self, w, events, names, records=None):
        sink = mapper_store.topup_sink(self.ed, self.folder, {"index": "main", "sourcetype": "corp:sec"}, names)
        try:
            if sink.done(w["n"]):
                return False
            sink.begin(w)
            sink.rows(events)
            sink.commit(w, len(events) if records is None else records)
            return True
        finally:
            sink.close()

    def graph(self):
        out = {}
        for t in self.GRAPH:
            out[t] = sorted(map(repr, self.q(f"SELECT * FROM {t}")))
        return out

    def test_a_top_up_reads_the_window_for_the_named_module_only(self):
        other = Typed("other_t")
        a, b = logon("alice", T0), logon("bob", T0 + 60)
        with self.install(self.typed, other):
            self.window(W1, [a, b])
            before = self.graph()
            other_rows = self.q("SELECT * FROM an_obs WHERE analyzer = 'other_t' ORDER BY rowid")
        with self.install(self.typed, other), mock.patch.object(Typed, "selection_version", 2):
            self.assertTrue(self.topup(W1, [a, b], ["typed_t"]))
            self.assertFalse(self.topup(W1, [a, b], ["typed_t"]))      # done at the new selection
        self.assertEqual(self.graph(), before)
        self.assertEqual(self.q("SELECT * FROM an_obs WHERE analyzer = 'other_t' ORDER BY rowid"), other_rows)
        self.assertEqual(self.q("SELECT analyzer, ver FROM an_win ORDER BY analyzer"),
                         [("other_t", 1), ("typed_t", 2)])
        self.assertEqual(self.seen(), 2)
        self.assertEqual(self.kept(), ["alice", "bob"])

    def test_a_window_cut_short_by_retention_says_so(self):
        a, b = logon("alice", T0), logon("bob", T0 + 60)
        with self.install(self.typed):
            self.window(W1, [a, b])
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            self.topup(W1, [b], ["typed_t"])
            cov = self.typed.coverage(self.ed)
        self.assertIn("INCOMPLETE (retention) in 1 window", cov["reason"])
        self.assertEqual(self.q("SELECT records FROM pull_window"), [(2,)])     # what was held
        self.assertEqual(self.kept(), ["alice", "bob"])


class _Group(_Store):
    """A pull of a group search (groups/<gid>/raw/<pull>): what a top-up reads again."""
    def setUp(self):
        super().setUp()
        self.folder = self.ed / "groups" / "g1" / "raw" / "a"
        self.folder.mkdir(parents=True)
        self.run = mapper_store.run_of(self.ed, self.folder)


class TopUpPlanTest(_Group):
    def test_the_plan_names_the_windows_a_module_has_not_measured(self):
        from voyager import topup
        with self.install():
            self.window(W1, [logon("alice", T0)])           # read while the module was not installed
        with self.install(self.typed):
            self.window(W2, [logon("carol", T0 + 4000)])
            self.assertEqual(topup.plan(self.ed, ["typed_t"]), {self.run: [1]})
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            self.assertEqual(topup.plan(self.ed, ["typed_t"]), {self.run: [1, 2]})

    def test_a_pull_of_a_store_without_window_shares_is_read_whole(self):
        """Its counts are not split by window: the windows already measured are read again with the others."""
        from voyager import topup
        with self.install():
            self.window(W1, [logon("alice", T0)])
        with self.install(self.typed):
            self.window(W2, [logon("carol", T0 + 4000)])
        con = sqlite3.connect(self.ed / "mapper.db")
        with con:
            con.execute("DROP TABLE an_wcov")
        con.close()
        with self.install(self.typed):
            self.assertEqual(topup.plan(self.ed, ["typed_t"]), {self.run: [1, 2]})

    def test_a_single_value_search_is_not_in_the_plan(self):
        from voyager import topup
        self.folder = self.ed / "seeds" / "01_k" / "raw" / "a"
        with self.install():
            self.window(W1, [logon("alice", T0)])
        with self.install(self.typed):
            self.assertEqual(topup.plan(self.ed, ["typed_t"]), {})


class TopUpPullTest(_Group):
    Q = 'index=main sourcetype="corp:sec" ("alice") | eval voyager_seeds=if(searchmatch("alice"),"1",null())'

    def manifest(self, query):
        from voyager import splunk_export
        w = [{"n": n, "earliest": x["earliest"], "latest": x["latest"], "state": "done", "sid": "s%d" % n,
              "attempts": 1, "records": 1, "file": None, "notes": []} for n, x in ((1, W1), (2, W2))]
        (self.folder / "manifest.json").write_text(json.dumps(
            {"version": 1, "query": query, "query_sha256": splunk_export.query_hash(query), "windows": w}))
        (self.folder / "node.json").write_text(json.dumps({"index": "main", "sourcetype": "corp:sec"}))

    def pull(self, plan):
        import argparse
        from voyager import pivot_graph as pg
        args = argparse.Namespace(case=str(self.ed), dry_run=False)
        top = {"names": ["typed_t"], "plan": plan}
        seen = []

        def export(args, q, out, earliest, latest, chunk, fmt, masks=(), windows=None, sink=None):
            s = sink()
            seen.append((json.loads((Path(out) / "manifest.json").read_text())["windows"], type(s).__name__))
            s.close()
            return 0
        with mock.patch.object(pg, "run_export", side_effect=export), \
                mock.patch.object(pg, "_reset_export_dir") as reset:
            rc = pg._topup_pull(args, top, self.Q, self.folder, W1["earliest"], W2["latest"], [], [], {"index": "main"})
        self.assertFalse(reset.called)
        return rc, seen

    def test_a_top_up_reads_only_its_windows_again(self):
        with self.install(self.typed):
            self.window(W1, [logon("alice", T0)])
        self.manifest(self.Q)
        rc, seen = self.pull({self.run: [1]})
        self.assertEqual(rc, 0)
        (windows, sink), = seen
        self.assertEqual([w["state"] for w in windows], ["pending", "done"])
        self.assertEqual(sink, "TopUpSink")

    def test_a_pull_whose_search_changed_is_never_reset_nor_read(self):
        with self.install(self.typed):
            self.window(W1, [logon("alice", T0)])
        self.manifest(self.Q + " bob")
        before = (self.folder / "manifest.json").read_text()
        rc, seen = self.pull({self.run: [1]})
        self.assertEqual((rc, seen), (0, []))
        self.assertEqual((self.folder / "manifest.json").read_text(), before)
        self.assertEqual(self.kept(), ["alice"])


if __name__ == "__main__":
    unittest.main()


class TopUpUnreadTest(_Group):
    def test_the_windows_a_module_still_lacks_are_counted_wherever_they_are(self):
        """After a top-up: every window, of a group search or a single-value search, the module has not measured
        under its current selection; a rebuild reads them."""
        from voyager import topup
        with self.install():
            self.window(W1, [logon("alice", T0)])
        self.folder = self.ed / "seeds" / "01_k" / "raw" / "a"
        with self.install():
            self.window(W1, [logon("bob", T0)])
        with self.install(self.typed):
            self.window(W2, [logon("carol", T0 + 4000)])
            self.assertEqual(topup.unread(self.ed, ["typed_t"]), 2)
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            self.assertEqual(topup.unread(self.ed, ["typed_t"]), 3)

    def test_nothing_to_count_once_every_window_is_measured(self):
        from voyager import topup
        with self.install(self.typed):
            self.window(W1, [logon("alice", T0)])
            self.assertEqual(topup.unread(self.ed, ["typed_t"]), 0)
        self.assertEqual(topup.unread(self.ed / "missing", ["typed_t"]), 0)
