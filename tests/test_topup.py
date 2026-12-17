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
        self.assertEqual((cov["status"], cov["gaps"]), ("incomplete", {"short": 1, "multiplicity": 1}))
        self.assertIn("1 window(s) returned fewer records when read again than they held", cov["reason"])
        self.assertNotIn("retention", cov["reason"])            # the cause is not known
        self.assertEqual(self.q("SELECT records FROM pull_window"), [(2,)])     # what was held
        self.assertEqual(self.kept(), ["alice", "bob"])


class Twice(Typed):
    """Two observations of one kind from one event (one envelope, two children, the same event id)."""
    def __init__(self, same=False, **kw):
        super().__init__(**kw)
        self.same = same

    def observe(self, con, run, r):
        for child in (0, 1):
            self.keep(con, run, r, "seen", {"child": 0 if self.same else child,
                                            "user": r["fields"].get("target_account")}, cite=True)
        return True


class TopUpAdditive(TopUpSinkTest):
    """#148: a top-up adds to what each window held, observation by observation (kind, event, references, body),
    as often as the most either reading had it: what it read again replaces nothing it did not find, an event seen
    only now is kept, and what was held but not found again is a gap, even when the totals match."""

    def obs(self):
        return self.q("SELECT kind, body FROM an_obs ORDER BY t, body")

    def gaps(self):
        return self.q("SELECT analyzer, n, kind, held, got FROM an_gap ORDER BY analyzer, n, kind")

    def test_another_set_of_the_same_size_keeps_what_was_held(self):
        a, b, c = logon("alice", T0), logon("bob", T0 + 60), logon("carol", T0 + 120)
        with self.install(self.typed):
            self.window(W1, [a, b])
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            self.topup(W1, [b, c], ["typed_t"])
        self.assertEqual(self.kept(), ["alice", "bob", "carol"])
        self.assertEqual(self.gaps(), [("typed_t", 1, "multiplicity", 2, 1)])
        self.assertEqual(self.q("SELECT count(*) FROM an_evidence"), [(3,)])

    def test_an_occurrence_held_and_not_found_again_is_kept(self):
        a, b = logon("alice", T0), logon("bob", T0 + 60)
        with self.install(self.typed):
            self.window(W1, [a, a, b])
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            self.topup(W1, [a, b], ["typed_t"])
        self.assertEqual(self.kept(), ["alice", "alice", "bob"])
        self.assertEqual(self.gaps(), [("typed_t", 1, "multiplicity", 3, 2), ("typed_t", 1, "short", 3, 2)])

    def x(self, sql):
        con = sqlite3.connect(self.ed / "mapper.db")
        with con:
            con.execute(sql)
        con.close()

    def identical(self, same):
        a, b = logon("alice", T0), logon("bob", T0 + 60)
        twice = Twice(same=same)
        with self.install(twice):
            self.window(W1, [a, a, b])
            held = self.obs()
        with self.install(twice), mock.patch.object(Typed, "selection_version", 2):
            self.assertTrue(self.topup(W1, [a, a, b], ["typed_t"]))
        self.assertEqual(len(held), 6)
        self.assertEqual(self.obs(), held)
        self.assertEqual(self.gaps(), [])

    def test_an_identical_reading_is_no_gap_and_doubles_nothing(self):
        self.identical(False)

    def test_identical_children_of_one_event_are_no_gap_either(self):
        self.identical(True)

    def test_an_event_seen_only_now_is_kept_with_its_proof(self):
        a, d = logon("alice", T0), logon("dave", T0 + 300)
        with self.install(self.typed):
            self.window(W1, [a])
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            self.topup(W1, [a, d], ["typed_t"])
        self.assertEqual(self.kept(), ["alice", "dave"])
        self.assertEqual(self.gaps(), [])
        self.assertEqual(self.q("SELECT count(*) FROM an_evidence WHERE t = ?", T0 + 300), [(1,)])

    def test_a_module_failing_in_a_top_up_keeps_everything_it_held(self):
        with self.install(self.typed):
            self.window(W1, [logon("alice", T0), logon("bob", T0 + 60)])
            self.window(W2, [logon("carol", T0 + 4000)])
        held = (self.q("SELECT * FROM an_obs ORDER BY rowid"), self.q("SELECT * FROM an_evidence ORDER BY eid"),
                self.q("SELECT * FROM an_cov ORDER BY family, event_type, view"))
        failing = Typed(fail_at=2)
        with self.install(failing), mock.patch.object(Typed, "selection_version", 2):
            self.topup(W1, [logon("alice", T0), logon("bob", T0 + 60), logon("erin", T0 + 90)], ["typed_t"])
        self.assertEqual((self.q("SELECT * FROM an_obs ORDER BY rowid"), self.q("SELECT * FROM an_evidence ORDER BY eid"),
                          self.q("SELECT * FROM an_cov ORDER BY family, event_type, view")), held)
        self.assertEqual(self.q("SELECT n, ver FROM an_win ORDER BY n"), [(1, 1), (2, 1)])   # not measured anew
        self.assertEqual(self.gaps(), [("typed_t", 0, "failed", None, None)])

    def test_a_window_held_by_a_store_without_shares_never_loses_its_counts(self):
        a, b = logon("alice", T0), logon("bob", T0 + 60)
        with self.install(self.typed):
            self.window(W1, [a, b])
        self.x("DELETE FROM an_wcov")
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            self.topup(W1, [b], ["typed_t"], records=2)
        self.assertEqual(self.seen(), 2)
        self.assertEqual(self.kept(), ["alice", "bob"])


class TopUpGapCoverage(TopUpSinkTest):
    """#149: a gap a top-up left is incomplete coverage with its kind, never a verified zero, whatever was found."""
    gaps, x = TopUpAdditive.gaps, TopUpAdditive.x

    def cov(self):
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            return self.typed.coverage(self.ed)

    def test_a_short_reading_at_first_measurement_is_a_gap(self):
        with self.install():
            self.window(W1, [logon("alice", T0), logon("bob", T0 + 60)])       # held without the module
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            self.topup(W1, [logon("bob", T0 + 60)], ["typed_t"])
        self.assertEqual(self.gaps(), [("typed_t", 1, "short", 2, 1)])
        cov = self.cov()
        self.assertEqual((cov["status"], cov["gaps"], cov["skipped"]), ("incomplete", {"short": 1}, 0))

    def test_observations_not_found_again_are_incomplete_even_with_nothing_found(self):
        a, b, c = logon("alice", T0), logon("bob", T0 + 60), logon("carol", T0 + 120)
        with self.install(self.typed):
            self.window(W1, [a, b])
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            self.topup(W1, [b, c], ["typed_t"])
            cov = self.typed.coverage(self.ed, found=0)
        self.assertEqual((cov["status"], cov["gaps"]), ("incomplete", {"multiplicity": 1}))
        self.assertIn("1 window(s) read again did not return 1 observation(s) they held", cov["reason"])

    def test_a_module_failing_in_a_top_up_is_counted_by_pull(self):
        with self.install(self.typed):
            self.window(W1, [logon("alice", T0)])
            self.window(W2, [logon("carol", T0 + 4000)])
        with self.install(Typed(fail_at=1)), mock.patch.object(Typed, "selection_version", 2):
            self.topup(W1, [logon("alice", T0)], ["typed_t"])
        cov = self.cov()
        self.assertEqual((cov["status"], cov["gaps"]), ("incomplete", {"failed": 1}))
        self.assertIn("failed while reading 1 pull(s) again", cov["reason"])

    def test_a_store_from_before_the_gaps_still_says_short(self):
        with self.install(self.typed):
            self.window(W1, [logon("alice", T0)])
        self.x("INSERT INTO an_short VALUES ('typed_t', 'seeds/01_k/raw/a', 1, 5, 3)")
        self.x("DROP TABLE an_gap")
        with self.install(self.typed):
            cov = self.typed.coverage(self.ed)
        self.assertEqual((cov["status"], cov["gaps"]), ("incomplete", {"short": 1}))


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
    """#150: the windows are read again into a replay of their own (<pull>/.topup/<key>): the pull's manifest, its
    window records, the export coverage, the file enumerations and the pull's own resume state are the same after a
    top-up that finished, one Splunk rejected and one that was stopped. Only windows the pull itself finished are
    read again, by their own bounds; a replay resumes only under the same search, modules and windows."""
    Q = 'index=main sourcetype="corp:sec" ("alice") | eval voyager_seeds=if(searchmatch("alice"),"1",null())'

    def manifest(self, query, w2="done"):
        from voyager import splunk_export
        w = [{"n": n, "earliest": x["earliest"], "latest": x["latest"], "state": st, "sid": "s%d" % n,
              "attempts": 1, "records": 1, "file": None, "notes": [], "outcome": "complete"}
             for n, x, st in ((1, W1, "done"), (2, W2, w2))]
        (self.folder / "manifest.json").write_text(json.dumps(
            {"version": 1, "query": query, "query_sha256": splunk_export.query_hash(query), "windows": w}))
        (self.folder / "node.json").write_text(json.dumps({"index": "main", "sourcetype": "corp:sec"}))

    def state(self):
        """Everything of the pull a top-up must leave as it was."""
        from voyager import exportfiles
        from voyager import pivot_graph as pg
        from voyager.analyzers.incident import coverage
        swept = []
        with mock.patch.object(exportfiles, "pack_done", side_effect=lambda f, log=None: swept.append(str(f)) or 0):
            exportfiles.sweep(self.ed)
        return {"manifest": (self.folder / "manifest.json").read_bytes(),
                "pull_window": self.q("SELECT * FROM pull_window ORDER BY run, n"),
                "coverage": coverage.splunk_export_coverage(self.ed),
                "manifests": sorted(str(m) for m in exportfiles.manifests(self.ed)),
                "swept": swept,
                "resume": pg._manifest_state(self.folder, self.Q)}

    def pull(self, plan, events=None, mode="ok"):
        """_topup_pull with an exporter that plans and keeps its manifest as splunk_export does, giving each window
        the events of its bounds: "reject" (Splunk refuses the search before any window), "stop" (killed in the
        first window)."""
        import argparse
        from voyager import pivot_graph as pg
        from voyager import pull as _pull
        from voyager import splunk_export as se
        events = events if events is not None else {}
        args = argparse.Namespace(case=str(self.ed), dry_run=False, max_jobs=1, app="search", poll=1)
        top = {"names": ["typed_t"], "plan": plan}
        seen = []

        def run_pull(se_sp, query, out_dir, earliest, latest, sink, *, windows=None, **kw):
            man = se.Manifest(out_dir)
            if man.exists():
                man.load()
            else:
                man.data = se.plan(argparse.Namespace(query=query, earliest=earliest, latest=latest, chunk=None,
                                                      windows=windows, format="jsonl", app="search", mask=None,
                                                      search_level="fast"), None)
                man.save()
            seen.append({"dir": Path(out_dir), "windows": [(w["earliest"], w["latest"]) for w in man.windows],
                         "sink": type(sink).__name__})
            if mode == "reject":
                return 1
            for w in man.windows:
                if w["state"] == "done" or sink.done(w["n"]):
                    w["state"] = "done"
                    continue
                sink.begin(w)
                got = events.get((w["earliest"], w["latest"]), [])
                sink.rows(got)
                if mode == "stop":
                    sink.abort(w)
                    return 1
                sink.commit(w, len(got))
                w["state"] = "done"
                man.save()
            return 0
        with mock.patch.object(pg, "exporter", return_value=(se, None)), \
                mock.patch.object(_pull, "run_pull", side_effect=run_pull), \
                mock.patch.object(pg, "run_export") as old, \
                mock.patch.object(pg, "_reset_export_dir") as reset:
            rc = pg._topup_pull(args, top, self.Q, self.folder, str(W1["earliest"]), str(W2["latest"]), [], [],
                                {"index": "main"})
        self.assertFalse(reset.called)
        self.assertFalse(old.called)
        return rc, seen

    def held(self):
        with self.install(self.typed):
            self.window(W1, [logon("alice", T0)])
            self.window(W2, [logon("carol", T0 + 4000)])
        self.manifest(self.Q)

    def test_a_top_up_reads_its_windows_into_a_replay_and_leaves_the_pull_as_it_was(self):
        self.held()
        before = self.state()
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            rc, seen = self.pull({self.run: [1]}, {(W1["earliest"], W1["latest"]): [logon("alice", T0)]})
        self.assertEqual(rc, 0)
        (call,) = seen
        self.assertEqual(call["sink"], "TopUpSink")
        self.assertEqual(call["windows"], [(W1["earliest"], W1["latest"])])     # its own bounds, nothing else
        self.assertEqual(call["dir"].parent, self.folder / ".topup")
        self.assertEqual(self.state(), before)
        self.assertEqual(self.q("SELECT analyzer, n, ver FROM an_win ORDER BY n"),
                         [("typed_t", 1, 2), ("typed_t", 2, 1)])
        self.assertEqual(self.kept(), ["alice", "carol"])

    def test_a_rejected_top_up_leaves_the_pull_as_it_was(self):
        self.held()
        before = self.state()
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            rc, _ = self.pull({self.run: [1]}, mode="reject")
        self.assertEqual(rc, 1)
        self.assertEqual(self.state(), before)
        self.assertEqual(self.q("SELECT analyzer, n, ver FROM an_win ORDER BY n"),
                         [("typed_t", 1, 1), ("typed_t", 2, 1)])

    def test_a_stopped_top_up_leaves_the_pull_as_it_was_and_resumes_its_own_replay(self):
        self.held()
        before = self.state()
        ev = {(W1["earliest"], W1["latest"]): [logon("alice", T0)], (W2["earliest"], W2["latest"]): []}
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            rc, first = self.pull({self.run: [1, 2]}, ev, mode="stop")
            self.assertEqual(rc, 1)
            self.assertEqual(self.state(), before)
            rc, again = self.pull({self.run: [1, 2]}, ev)
        self.assertEqual(rc, 0)
        self.assertEqual(again[0]["dir"], first[0]["dir"])                      # the same replay goes on
        self.assertEqual(self.state(), before)
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 3):
            _, other = self.pull({self.run: [1, 2]}, ev)                       # another selection: a replay of its own
        self.assertNotEqual(other[0]["dir"], first[0]["dir"])
        self.assertFalse(first[0]["dir"].exists())
        self.assertEqual(self.state(), before)

    def test_only_windows_the_pull_finished_are_read_again(self):
        with self.install(self.typed):
            self.window(W1, [logon("alice", T0)])
        self.manifest(self.Q, w2="pending")                     # W2 planned but never finished by the pull
        before = self.state()
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            rc, seen = self.pull({self.run: [1, 2]}, {(W2["earliest"], W2["latest"]): [logon("carol", T0 + 4000)]})
        self.assertEqual(rc, 0)
        self.assertEqual(seen[0]["windows"], [(W1["earliest"], W1["latest"])])
        self.assertEqual(self.state(), before)
        self.assertEqual(self.q("SELECT n FROM pull_window"), [(1,)])
        self.assertEqual(self.kept(), ["alice"])

    def test_a_window_whose_bounds_disagree_with_its_record_is_not_read(self):
        self.held()
        con = sqlite3.connect(self.ed / "mapper.db")
        with con:
            con.execute("UPDATE pull_window SET latest = latest + 60 WHERE n = 2")
        con.close()
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            _, seen = self.pull({self.run: [1, 2]})
        self.assertEqual(seen[0]["windows"], [(W1["earliest"], W1["latest"])])

    def test_a_replay_manifest_is_never_counted_as_the_pulls(self):
        from voyager import exportfiles
        from voyager.analyzers.incident import coverage
        self.held()
        before = (coverage.splunk_export_coverage(self.ed), sorted(map(str, exportfiles.manifests(self.ed))))
        rd = self.folder / exportfiles.REPLAY_DIR / "k1"
        rd.mkdir(parents=True)
        (rd / "manifest.json").write_text(json.dumps({"windows": [{"n": 1, "state": "pending"}]}))
        (rd / "part-0001.jsonl").write_text("{}")
        self.assertEqual((coverage.splunk_export_coverage(self.ed), sorted(map(str, exportfiles.manifests(self.ed)))),
                         before)
        with mock.patch.object(exportfiles, "pack_done", return_value=0) as packed:
            exportfiles.sweep(self.ed)
        self.assertFalse(packed.called)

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

    def test_what_is_left_is_counted_by_kind_and_legacy_pulls_as_pulls(self):
        """#149: windows not measured, an earlier version's pulls (no window records: counted as pulls), and the
        gaps a top-up left (short and multiplicity by window, a failure by pull)."""
        from voyager import topup
        with self.install(self.typed):
            self.window(W1, [logon("alice", T0)])
            self.window(W2, [logon("carol", T0 + 4000)])
        con = sqlite3.connect(self.ed / "mapper.db")
        with con:
            con.execute("INSERT INTO run_parsers VALUES ('groups/g1/raw/old', '{}', 0)")
            con.executemany("INSERT INTO an_gap VALUES ('typed_t', ?, ?, ?, NULL, NULL)",
                            [(self.run, 1, "short"), (self.run, 2, "multiplicity"), (self.run, 0, "failed")])
            con.execute("INSERT INTO an_short VALUES ('typed_t', ?, 1, 4, 2)", (self.run,))
        con.close()
        with self.install(self.typed):
            self.assertEqual(topup.left(self.ed, ["typed_t"]),
                             {"windows": 0, "pulls": 1, "short": 1, "multiplicity": 1, "failed": 1})
            self.assertEqual(topup.unread(self.ed, ["typed_t"]), 1)
            cov = self.typed.coverage(self.ed)
        self.assertIn("1 pull(s) from an earlier version", cov["reason"])
        self.assertEqual(cov["gaps"], {"short": 1, "multiplicity": 1, "failed": 1})

    def test_nothing_to_count_once_every_window_is_measured(self):
        from voyager import topup
        with self.install(self.typed):
            self.window(W1, [logon("alice", T0)])
            self.assertEqual(topup.unread(self.ed, ["typed_t"]), 0)
        self.assertEqual(topup.unread(self.ed / "missing", ["typed_t"]), 0)
