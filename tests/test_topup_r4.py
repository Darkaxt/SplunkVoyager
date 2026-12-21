"""Auto top-up, round 4 (the Auditor's ruling D1-D7, ADD-1, ADD-2, Risk 3): the store is the only truth of what a
top-up still has to read; one admission, at dispatch, by the runner; a fresh attempt owns its replay folders; a
committed unit reaches the report through a local refresh (the store's top-up revision); a refusal, a failure and
the owner's Stop latch until the owner resumes. Each test is named after the reproducer it answers. Invented cases
only (example hosts, 192.0.2.x); no Splunk, no real runner."""
import argparse
import json
import os
import re
import sqlite3
import subprocess
import sys
import threading
import time
from collections import Counter
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from test_analyzer_interface import T0, Typed  # noqa: E402
from test_topup import META, W1, W2, ActionsV1, _Group, logon, win  # noqa: E402

from voyager import analyzers, jobrun, topup  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
Q = 'index=main sourcetype="corp:sec" ("alice") | eval voyager_seeds=if(searchmatch("alice"),"1",null())'
LAB = {"name": "lab", "base": "https://splunk.example:8089", "locale": "en-US"}


def rec_of(d, jid):
    """The attempt's record, in the case's top-up folder beside the store (R-STORE)."""
    return topup.Record(topup.home(d, jid) / "topup.json")


class FakeSplunk:
    """Splunk's REST answers, in memory, the only fake of the integration tests: a stage-1 search gets the events'
    hourly counts, a raw search the events of its window."""
    default_app = "search"

    def __init__(self, events):
        self.events, self.jobs, self.created = events, {}, []

    def create(self, app, query, earliest, latest, ttl, max_time=0, level="fast", marker=None):
        e, lt = float(earliest), float(latest)
        got = [r for r in self.events if e <= r["_time"] < lt]
        kind = "stage1" if "| stats count" in query else "raw"
        if kind == "stage1":
            bins = Counter(int(r["_time"] // 3600 * 3600) for r in got)
            got = [{"index": "main", "sourcetype": "corp:win", "_time": str(b), "count": str(n), "s0": str(n)}
                   for b, n in sorted(bins.items())]
        sid = f"sid-{len(self.jobs) + 1}"
        self.jobs[sid] = {"marker": marker, "rows": got}
        self.created.append((kind, app))
        return sid

    def job(self, sid):
        n = len(self.jobs[sid]["rows"])
        return {"isDone": True, "dispatchState": "DONE", "resultCount": n, "eventCount": n, "messages": []}

    def control(self, sid, action, **extra):
        return True, ""

    def find_jobs(self, marker):
        return [s for s, j in self.jobs.items() if j["marker"] == marker]

    def results_page(self, sid, app, offset, n, fmt, endpoint):
        rows = self.jobs[sid]["rows"][offset:offset + n]
        return type("Page", (), {"json": lambda self: {"results": rows}})()


def manifest(folder, query=Q, windows=(W1, W2), app="search"):
    from voyager import splunk_export
    w = [{"n": x["n"], "earliest": x["earliest"], "latest": x["latest"], "state": "done", "sid": "s%d" % x["n"],
          "attempts": 1, "records": 1, "file": None, "notes": [], "outcome": "complete"} for x in windows]
    data = {"version": 1, "query": query, "query_sha256": splunk_export.query_hash(query), "windows": w}
    if app is not None:
        data["app"] = app
    (folder / "manifest.json").write_text(json.dumps(data))
    (folder / "node.json").write_text(json.dumps({"index": "main", "sourcetype": "corp:sec"}))


# ============================================================================ D1 / D5 / ADD-1: the store and a unit
class StoreTest(_Group):
    def test_a8_149_an_unavailable_module_is_unknown_never_done(self):
        with self.install(self.typed):
            self.window(W1, [logon("alice", T0)])
        with self.install():                                    # the module is not installed here
            self.assertIsNone(topup.left(self.ed, ["typed_t"]))
            self.assertEqual(topup.plan(self.ed, ["typed_t"]), {})
        with self.install(self.typed):
            self.assertIsNone(topup.left(self.ed / "missing", ["typed_t"]))     # no store: unknown, not zero

    def test_add1_a_commit_and_a_new_or_changed_gap_bump_the_revision_an_identical_gap_does_not(self):
        from voyager import topup_unit
        with self.install(self.typed, Typed("other_t")):
            self.window(W1, [logon("alice", T0)])
        self.assertEqual(topup.revision(self.ed), 0)            # no table: 0
        self.assertEqual(topup.revision(self.ed / "missing"), 0)
        with self.install(self.typed, Typed("other_t")), mock.patch.object(Typed, "selection_version", 2):
            self.assertEqual(topup_unit.topup_unit(self.ed, self.folder, META, "typed_t",
                                                   [(W1, [[logon("alice", T0)]])]), ("committed", None))
        self.assertEqual(topup.revision(self.ed), 1)
        topup_unit.topup_gap(self.ed, self.folder, ["other_t"], "not read: why")
        self.assertEqual(topup.revision(self.ed), 2)
        topup_unit.topup_gap(self.ed, self.folder, ["other_t"], "not read: why")      # identical: no change
        self.assertEqual(topup.revision(self.ed), 2)
        topup_unit.topup_gap(self.ed, self.folder, ["other_t"], "not read: another reason")
        self.assertEqual(topup.revision(self.ed), 3)

    def test_a3_163_bounds_or_query_changed_while_the_batches_are_read_rolls_back(self):
        from voyager import splunk_export, topup_replay, topup_unit
        a, c = logon("alice", T0), logon("carol", T0 + 4000)
        with self.install(self.typed):
            self.window(W1, [a])
            self.window(W2, [c])
        for change in ("bounds", "query"):
            with self.subTest(change=change):
                manifest(self.folder)
                held = self.held()
                still = topup_replay.still_of(self.folder)

                def first():
                    yield [a]
                    m = json.loads((self.folder / "manifest.json").read_text())
                    if change == "bounds":
                        m["windows"][1]["latest"] += 60
                    else:
                        m["query_sha256"] = splunk_export.query_hash(Q + " bob")
                    (self.folder / "manifest.json").write_text(json.dumps(m))
                with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
                    got = topup_unit.topup_unit(self.ed, self.folder, META, "typed_t", [(W1, first()), (W2, [[c]])],
                                                still=still)
                self.assertEqual(got, ("not updated", "not read: the pull changed while it was read"))
                self.assertEqual(self.held(), held)

    def test_a10_167_a_failed_open_is_a_named_gap_unrelated_modules_are_not_opened_others_continue(self):
        from voyager import topup_unit

        class BadOpen(Typed):
            def open(self, con):
                raise RuntimeError("invented open failure")

        class Counted(Typed):
            opened = 0

            def open(self, con):
                type(self).opened += 1
                return super().open(con)
        other = Counted("other_t")
        with self.install(self.typed, other):
            self.window(W1, [logon("alice", T0)])
        Counted.opened = 0
        with self.install(BadOpen(), other), mock.patch.object(Typed, "selection_version", 2):
            status, why = topup_unit.topup_unit(self.ed, self.folder, META, "typed_t", [(W1, [[logon("alice", T0)]])])
            self.assertEqual(Counted.opened, 0)                 # a unit opens its own module only
            self.assertEqual(status, "not updated")
            self.assertTrue(why.startswith("could not be opened: ") and "invented open failure" in why, why)
            self.assertEqual(self.gaps(), [("typed_t", self.rid, why)])
            self.assertEqual(topup_unit.topup_unit(self.ed, self.folder, META, "other_t",
                                                   [(W1, [[logon("alice", T0)]])]), ("committed", None))

    def test_d5_a_store_that_cannot_write_its_gap_is_a_failure_never_a_success(self):
        from voyager import topup_unit
        with self.install(self.typed):
            self.window(W1, [logon("alice", T0)])
        held = self.held()
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2), \
                mock.patch.object(topup_unit, "write_gap", side_effect=sqlite3.OperationalError("disk I/O error")), \
                pytest.raises(topup.StoreFailed):
            topup_unit.topup_unit(self.ed, self.folder, META, "typed_t", [(W1, [[]])])     # fewer records: a gap
        self.assertEqual(self.held(), held)


# ============================================================================ D4 / D3: one attempt's replay of a pull
class ReplayTest(_Group):
    def setUp(self):
        super().setUp()
        self.exports = []
        self.checked = []

    def held_pull(self, app="search"):
        with self.install(self.typed, Typed("other_t")):
            self.window(W1, [logon("alice", T0)])
            self.window(W2, [logon("carol", T0 + 4000)])
        manifest(self.folder, app=app)

    def attempt(self, names, check=None, halt=None, rederive=None, guard=None, jid="entities-20260101-000000"):
        from voyager import topup_replay
        rec = rec_of(self.ed.parent, jid)
        return topup_replay.Attempt(self.ed, jid, sorted(names), {self.rid: sorted(names)}, rec,
                                    check=check or (lambda app: self.checked.append(app)),
                                    halt=halt or (lambda: None), rederive=rederive or (lambda run, ns: list(ns)),
                                    guard=guard or (lambda: None))

    def pull(self, att, mode="ok", during=None, exporter=None):
        """topup_replay.pull with an exporter that plans and keeps its manifest as splunk_export does: "reject"
        (refused before any window), "stop" (killed in the first window, its search left running), "full" (the disk
        fills while writing)."""
        from voyager import pivot_graph as pg
        from voyager import pull as _pull
        from voyager import splunk_export as se
        from voyager import topup_replay
        ev = {(W1["earliest"], W1["latest"]): [logon("alice", T0)],
              (W2["earliest"], W2["latest"]): [logon("carol", T0 + 4000)]}
        args = argparse.Namespace(case=str(self.ed), dry_run=False, max_jobs=1, app=None, poll=1)

        def run_pull(se_sp, query, out_dir, earliest, latest, sink, *, windows=None, app=None, **kw):
            man = se.Manifest(out_dir)
            man.data = se.plan(argparse.Namespace(query=query, earliest=earliest, latest=latest, chunk=None,
                                                  windows=windows, format="jsonl", app=app, mask=None,
                                                  search_level="fast"), None)
            man.save()
            self.exports.append({"dir": Path(out_dir), "app": app, "sink": type(sink).__name__})
            if during is not None:
                during()
            if mode == "reject":
                return 1
            for w in man.windows:
                w.update(state="running", sid=f"replay-{w['n']}")
                man.save()
                sink.begin(w)
                if mode == "full":
                    sink.abort(w)
                    raise OSError(28, "No space left on device")
                if mode == "stop":
                    sink.abort(w)
                    return 1
                got = ev.get((w["earliest"], w["latest"]), [])
                sink.rows(got)
                sink.commit(w, len(got))
                w["state"] = "done"
                man.save()
            return 0
        with mock.patch.object(pg, "exporter", side_effect=exporter or (lambda a: (se, None))), \
                mock.patch.object(_pull, "run_pull", side_effect=run_pull):
            return topup_replay.pull(args, att, Q, self.folder, str(W1["earliest"]), str(W2["latest"]), [],
                                     {"index": "main", "sourcetype": "corp:sec"})

    def test_d4_one_fresh_attempt_folder_counted_per_window_and_removed_after_its_last_unit(self):
        self.held_pull()
        att = self.attempt(["typed_t", "other_t"])
        seen = []
        orig = topup.Record.window

        def window(rec, run):
            orig(rec, run)
            seen.append(rec.data["pulls"][run]["done"])
        with self.install(self.typed, Typed("other_t")), mock.patch.object(Typed, "selection_version", 2), \
                mock.patch.object(topup.Record, "window", window):
            self.assertEqual(self.pull(att), 0)
        (call,) = self.exports
        self.assertEqual(call["dir"], self.folder / ".topup" / att.attempt)
        self.assertTrue(att.attempt.startswith("entities-20260101-000000-"))
        self.assertFalse(call["dir"].exists() or (self.folder / ".topup").exists())
        self.assertEqual(seen, [1, 2])                          # durable windows counted during the export
        p = att.record.data["pulls"][self.rid]
        self.assertEqual((p["done"], p["windows"], p["units"]),
                         (2, 2, {"other_t": "committed", "typed_t": "committed"}))
        self.assertEqual(self.q("SELECT DISTINCT ver FROM an_win"), [(2,)])

    def test_a11_168_a2_150_a_failed_export_is_cleaned_its_own_sids_kept_and_never_adopted(self):
        self.held_pull()
        sibling = self.folder / ".topup" / "entities-20251231-000000-feedface"
        sibling.mkdir(parents=True)
        (sibling / "manifest.json").write_text(json.dumps({"windows": [{"n": 1, "state": "running",
                                                                        "sid": "foreign-1"}]}))
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            for mode in ("reject", "stop", "full"):
                with self.subTest(mode=mode):
                    att = self.attempt(["typed_t"])
                    self.assertEqual(self.pull(att, mode), 1)
                    self.assertFalse(self.exports[-1]["dir"].exists())
                    self.assertEqual(att.record.data["pulls"][self.rid]["units"], {})
                    self.assertNotIn("foreign-1", att.record.sids())
                    if mode == "stop":
                        self.assertEqual(att.record.data["sids"], ["replay-1"])     # kept before the folder went
            self.assertTrue((sibling / "manifest.json").is_file())                  # another attempt's: untouched
            att = self.attempt(["typed_t"])
            self.assertEqual(self.pull(att), 0)
        self.assertEqual(len({x["dir"] for x in self.exports}), 4)                  # a fresh folder every attempt
        self.assertEqual(self.q("SELECT DISTINCT ver FROM an_win WHERE analyzer = 'typed_t'"), [(2,)])

    def test_a4_151_dispatch_checks_the_manifests_app_and_a_refusal_exports_nothing(self):
        self.held_pull(app="search")
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            att = self.attempt(["typed_t"], check=lambda app: "its Splunk instance or options changed")
            with pytest.raises(topup.Refused, match="options changed"):
                self.pull(att)
            self.assertEqual(self.exports, [])
            self.assertFalse((self.folder / ".topup").exists())
            att = self.attempt(["typed_t"])
            self.assertEqual(self.pull(att), 0)
        self.assertEqual(self.checked, ["search"])                  # the pull's own app, argv left it out
        self.assertEqual(self.exports[0]["app"], "search")

    def test_review_f2_stop_before_second_create(self):
        from voyager import pivot_graph as pg, splunk_export as se, topup_replay as tr
        self.held_pull()
        sp = FakeSplunk([])
        create = sp.create
        att = self.attempt(["typed_t"], halt=lambda: "stopped" if topup.stopped(att.record.path.parent) else None)

        def stop(*args, **kw):
            sid = create(*args, **kw)
            topup.mark_stop(att.record.path.parent)
            return sid
        sp.create = stop
        args = argparse.Namespace(case=str(self.ed), dry_run=False, max_jobs=2, poll=1)
        with mock.patch.object(pg, "exporter", return_value=(se, sp)), mock.patch.object(se, "keep_awake"), \
                mock.patch.object(se.time, "sleep"), self.assertRaises(topup.Stopped):
            tr.pull(args, att, Q, self.folder, str(W1["earliest"]), str(W2["latest"]), [], META)
        self.assertEqual(sp.created, [("raw", "search")])

    def test_r5_1_the_real_exporter_reads_a_fresh_attempts_windows(self):
        """Audit r4 #1: topup_replay.pull through the real pull.run_pull and splunk_export.run (only Splunk's HTTP
        is faked): a fresh attempt's sink holds no window done, every window is exported once and read."""
        from voyager import pivot_graph as pg
        from voyager import splunk_export as se
        from voyager import topup_replay
        self.held_pull()
        ev = {(W1["earliest"], W1["latest"]): [logon("alice", T0)],
              (W2["earliest"], W2["latest"]): [logon("carol", T0 + 4000)]}

        class Page:
            def __init__(self, rows):
                self.rows = rows

            def json(self):
                return {"results": self.rows}

        class Splunk:                                   # Splunk's REST answers, in memory
            def __init__(self):
                self.jobs, self.created = {}, []

            def create(self, app, query, earliest, latest, ttl, max_time=0, level="fast", marker=None):
                sid = f"replay-{len(self.jobs) + 1}"
                self.jobs[sid] = {"marker": marker, "rows": ev.get((float(earliest), float(latest)), [])}
                self.created.append((app, float(earliest), float(latest)))
                return sid

            def job(self, sid):
                n = len(self.jobs[sid]["rows"])
                return {"isDone": True, "dispatchState": "DONE", "resultCount": n, "eventCount": n,
                        "messages": []}

            def control(self, sid, action, **extra):
                return True, ""

            def find_jobs(self, marker):
                return [s for s, j in self.jobs.items() if j["marker"] == marker]

            def results_page(self, sid, app, offset, n, fmt, endpoint):
                return Page(self.jobs[sid]["rows"][offset:offset + n])

        sp = Splunk()
        args = argparse.Namespace(case=str(self.ed), dry_run=False, max_jobs=1, app=None, poll=1)
        att = self.attempt(["typed_t"])
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2), \
                mock.patch.object(pg, "exporter", return_value=(se, sp)), \
                mock.patch.object(se, "keep_awake", lambda on: None), \
                mock.patch.object(se.time, "sleep", lambda s: None):
            rc = topup_replay.pull(args, att, Q, self.folder, str(W1["earliest"]), str(W2["latest"]), [],
                                   {"index": "main", "sourcetype": "corp:sec"})
        self.assertEqual(rc, 0)
        self.assertEqual(sorted(sp.created), sorted([("search", float(W1["earliest"]), float(W1["latest"])),
                                                     ("search", float(W2["earliest"]), float(W2["latest"]))]))
        p = att.record.data["pulls"][self.rid]
        self.assertEqual((p["done"], p["units"]), (2, {"typed_t": "committed"}))
        self.assertFalse((self.folder / ".topup").exists())
        self.assertEqual(self.q("SELECT DISTINCT ver FROM an_win WHERE analyzer = 'typed_t'"), [(2,)])

    def test_r5_2_a_manifest_with_a_done_window_twice_is_not_read(self):
        """Audit r4 #2: duplicate done window ids (conflicting bounds, or the same twice) are never collapsed into
        one: the pull is not read, nothing is exported, its gap says why."""
        from voyager import topup_replay
        self.held_pull()
        m = json.loads((self.folder / "manifest.json").read_text())
        for extra in ({**m["windows"][1], "earliest": W2["earliest"] + 60}, dict(m["windows"][1])):
            with self.subTest(extra=extra["earliest"]):
                data = {**m, "windows": m["windows"] + [extra]}
                (self.folder / "manifest.json").write_text(json.dumps(data))
                got, why = topup_replay._valid(argparse.Namespace(case=str(self.ed)), Q, self.folder, self.rid)
                self.assertIsNone(got)
                self.assertIn("disagree", why)
                self.assertFalse(topup_replay.still_of(self.folder)())       # an unreadable pull is never "still"

    def test_a4_178_a_case_guard_or_a_stop_after_the_exporters_waits_dispatches_nothing(self):
        """A rebuild marked after the admission refuses the next export; a Stop given while the exporter waited
        (its sign-in) stops it before any search."""
        from voyager import rebuild
        from voyager import splunk_export as se
        from voyager import topup_replay
        self.held_pull()
        d = self.ed.parent
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            att = self.attempt(["typed_t"], guard=lambda: topup_replay._guard(d, self.ed))
            (d / rebuild.MARK).write_text("{}")
            with pytest.raises(topup.Refused):
                self.pull(att)
            (d / rebuild.MARK).unlink()
            flag = {}

            def wait(args):
                flag["stop"] = "stopped by the owner"
                return se, None
            with pytest.raises(topup.Stopped):
                self.pull(self.attempt(["typed_t"], halt=lambda: flag.get("stop")), exporter=wait)
        self.assertEqual(self.exports, [])
        self.assertNotIn((2,), self.q("SELECT DISTINCT ver FROM an_win WHERE analyzer = 'typed_t'"))

    def test_a5_163_a_held_count_changed_during_the_export_is_not_committed(self):
        """The pull's windows and counts are pinned before the export and compared inside the swap transaction."""
        from voyager import topup_unit
        from voyager.mapper_store import path
        self.held_pull()

        def during():
            con = sqlite3.connect(path(self.ed))
            con.execute("UPDATE pull_window SET records = 0 WHERE run = ? AND n = 1", (self.rid,))
            con.commit()
            con.close()
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            att = self.attempt(["typed_t"])
            self.assertEqual(self.pull(att, during=during), 0)
        self.assertEqual(att.record.data["pulls"][self.rid]["units"], {"typed_t": f"not updated: {topup_unit.CHANGED}"})
        self.assertNotIn((2,), self.q("SELECT DISTINCT ver FROM an_win WHERE analyzer = 'typed_t'"))

    def test_d3_a_stop_before_the_export_or_a_dropped_module_searches_nothing(self):
        self.held_pull()
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            with pytest.raises(topup.Stopped):
                self.pull(self.attempt(["typed_t"], halt=lambda: "stopped by the owner"))
            self.assertEqual(self.pull(self.attempt(["typed_t"], rederive=lambda run, ns: [])), 0)
        self.assertEqual(self.exports, [])


# ============================================================================ Risk 3 / A5 (#153): the locks
_HOLD = """
import sys, time
sys.path.insert(0, sys.argv[1])
from voyager import topup
locks = topup.acquire(sys.argv[2], "entities-x", lambda: None)
print("held", flush=True)
time.sleep(120)
"""


def test_a5_153_one_case_at_a_time_a_waiting_case_stays_usable_stop_while_waiting_holder_death(tmp_path):
    a, b, c = (tmp_path / n for n in ("case-a", "case-b", "case-c"))
    for x in (a, b, c):
        x.mkdir()
    child = subprocess.Popen([sys.executable, "-c", _HOLD, str(ROOT), str(a)], stdout=subprocess.PIPE, text=True)
    try:
        assert child.stdout.readline().strip() == "held"
        waits, flag, out = [], {}, {}

        def wait_b():
            try:
                out["locks"] = topup.acquire(b, "entities-b", lambda: flag.get("stop"), waits.append, pause=0.05)
            except topup.Stopped as e:
                out["stopped"] = str(e)
        t = threading.Thread(target=wait_b)
        t.start()
        for _ in range(100):
            if waits:
                break
            time.sleep(0.05)
        assert waits == ["waiting behind another investigation's update"]
        fd = os.open(b / ".entities.lock", os.O_CREAT | os.O_RDWR)       # the waiting case's own lock is free
        try:
            assert jobrun._try_lock(fd)
            jobrun._unlock(fd)
        finally:
            os.close(fd)
        flag["stop"] = "stopped by the owner"
        t.join(5)
        assert out == {"stopped": "stopped by the owner"}
    finally:
        child.kill()
        child.wait()
    topup.release(topup.acquire(b, "entities-b", lambda: None, pause=0.05))     # its holder died: free again
    # an ordinary job holds case b: b's top-up waits without the machine's lock, and case c goes ahead
    lk = os.open(b / ".entities.lock", os.O_CREAT | os.O_RDWR)
    assert jobrun._try_lock(lk)
    waits, got = [], {}
    t = threading.Thread(target=lambda: got.update(locks=topup.acquire(b, "entities-b2", lambda: None,
                                                                       waits.append, pause=0.05)))
    try:
        t.start()
        for _ in range(100):
            if waits:
                break
            time.sleep(0.05)
        assert waits == ["waiting for another job of this investigation"]
        other = topup.acquire(c, "entities-c", lambda: None, pause=0.05)
        topup.release(other)
    finally:
        jobrun._unlock(lk)
        os.close(lk)
    t.join(5)
    assert not t.is_alive() and got["locks"]
    topup.release(got["locks"])


# ============================================================================ D2 / D6 / ADD-2: the app's one state
from app.services import workbench as wb  # noqa: E402
from app.services.workbench import reports  # noqa: E402
from voyager import report_scope  # noqa: E402
from voyager.analyzers import incident  # noqa: E402

V = 9001
SCOPE = {V: {"families": {"windows"}, "rebuild": True, "analyzer": "typed_t", "module": "the example module"}}
WINDOWS = {"families": {"windows"}, "unread": False, "network": False}
RUN = "groups/g1/raw/a"


@pytest.fixture
def root(tmp_path, monkeypatch):
    from voyager import voyager_settings
    r = tmp_path / "investigations"
    r.mkdir()
    monkeypatch.setattr(wb.core, "INV_ROOT", r)
    monkeypatch.setattr(wb.jobs, "_spawn", mock.Mock())
    monkeypatch.setattr(report_scope, "facts", lambda d: WINDOWS)
    monkeypatch.setattr(report_scope, "_unmeasured", lambda d, a: True)
    store = {"plan": {RUN: ["typed_t"]}, "left": {"windows": 1, "pulls": 0, "not_updated": 0, "unread": 0,
                                                   "failed": 0}, "rev": 0, "check": None}
    monkeypatch.setattr(topup, "plan", lambda ed, names: store["plan"])
    monkeypatch.setattr(topup, "left", lambda ed, names, *, unread_by_view=None: store["left"])
    monkeypatch.setattr(topup, "reasons", lambda ed, names: {"not read: the pull's search changed": 1})
    monkeypatch.setattr(topup, "revision", lambda ed: store["rev"])
    monkeypatch.setattr(topup, "check_instance", lambda d, argv, app=None: store["check"])
    monkeypatch.setattr(voyager_settings, "load", lambda: {"instances": [LAB], "default": LAB,
                                                           "default_instance": "lab", "max_jobs": 2})
    typed = {v: s for v, s in incident.REPORT_SCOPE.items() if isinstance(s, dict) and s.get("analyzer")}
    with mock.patch.dict(incident.REPORT_SCOPE, {**{v: {k: x for k, x in s.items() if k != "analyzer"}
                                                    for v, s in typed.items()}, **SCOPE}), \
            mock.patch.object(analyzers, "installed", return_value={"typed_t": Typed()}):
        yield r, store


def case(root, slug="case-a"):
    r, _ = root
    d = r / slug
    (d / "jobs").mkdir(parents=True)
    raw = d / "entities/groups/g1/raw/a"
    raw.mkdir(parents=True)
    jobrun.write(raw / "manifest.json", {"app": "search"})
    jobrun.write(d / "investigation.json", {"slug": slug, "name": slug, "instance": "lab", "earliest": "-7d",
                                            "latest": "now", "created": "2026-01-01T00:00:00", "version": 1})
    jobrun.write(d / "entities" / "case.json", {"seeds": [{"slug": "01_k", "value": "alice"}], "groups": {}})
    return d


def states(d):
    return [(s["state"], s.get("reason")) for s in reports.topup_state(d)]


def _set(d, jid, **kw):
    jd = d / "jobs" / jid
    jobrun.write(jd / "job.json", {**jobrun.read(jd / "job.json"), **kw})


def _ended(d, jid, outcome=None, **rec):
    """The job's runner gone; its record as the runner left it."""
    _set(d, jid, status="running", pid=None)
    r = rec_of(d, jid)
    r.data.update({"outcome": outcome, "started": 1.0, **rec})
    r.save()


def test_d2_one_job_per_case_lock_none_its_record_and_one_step(root):
    d = case(root)
    assert states(d) == [("eligible", None)]
    jid = reports.queue_topup(d)
    job = jobrun.read(d / "jobs" / jid / "job.json")
    assert (job["kind"], job["lock"], job["meta"]["topup"], job["meta"]["analyzers"]) == ("entities", None, V,
                                                                                          ["typed_t"])
    (step,) = job["steps"]
    argv = step["argv"]
    assert argv[argv.index("voyager.pivot_graph") + 1] == "topup" and argv[argv.index("--job") + 1] == jid
    assert "--owner" not in argv and "--record" not in argv
    rec = rec_of(d, jid).data
    assert (rec["job"], rec["names"], rec["sel"], rec["transport"]["base"]) == (jid, ["typed_t"], {"typed_t": 1},
                                                                                LAB["base"])
    assert reports.queue_topup(d) is None                   # coalesced: one queued or live attempt per case
    wb.jobs._spawn.assert_called_once()
    assert states(d)[0][0] == "waiting"                     # queued is not fetching
    rec_of(d, jid).save(started=time.time())
    with topup.attempt_lock(topup.home(d, jid)):            # its runner holds the attempt's lock
        assert states(d)[0][0] == "fetching"


def test_a_compaction_wait_does_not_expire_a_live_launch(root):
    d = case(root)
    jid = reports.queue_topup(d)
    rec_of(d, jid).save(queued=time.time() - 300, runner=123, runner_ctime=1.0)
    with mock.patch.object(jobrun, "launch_state", return_value="ours"):
        assert states(d)[0][0] == "waiting"
        assert reports.queue_topup(d) is None
    with mock.patch.object(jobrun, "launch_state", return_value="gone"):
        assert states(d)[0][0] == "eligible"


def test_d2_a_spawn_error_is_a_failure_that_latches(root, monkeypatch):
    d = case(root)
    monkeypatch.setattr(wb.jobs, "_spawn", mock.Mock(side_effect=OSError("invented launch failure")))
    jid = reports.queue_topup(d)
    assert rec_of(d, jid).data["outcome"] == "failed"
    (st,) = reports.topup_state(d)
    assert st["state"] == "paused" and "invented launch failure" in st["reason"]
    assert reports.queue_topup(d) is None


def test_d2_failed_attempt_with_store_progress_resumes_automatically_then_latches_without_progress(root):
    d, (_, store) = case(root), root
    store["rev"] = 51
    jid = reports.queue_topup(d)
    _ended(d, jid, "failed", reason="OperationalError: database is locked", rev0=51, admitted=True)
    store["rev"] = 133                                       # durable progress (e.g. 40/50 pulls committed)
    assert states(d) == [("eligible", None)]
    nxt = reports.queue_topup(d)
    assert nxt is not None and nxt != jid
    _ended(d, nxt, "failed", reason="OperationalError: database is locked", rev0=133, admitted=True)
    # Same failure again with NO store progress: now it latches so it does not loop forever.
    (st,) = reports.topup_state(d)
    assert st["state"] == "paused" and "OperationalError" in st["reason"]
    assert reports.queue_topup(d) is None


def test_d2_three_deaths_without_store_progress_latch_one_does_not(root):
    d, (_, store) = case(root), root
    jids = []
    for i in range(3):
        assert states(d) == [("eligible", None)], i
        jid = reports.queue_topup(d)
        _ended(d, jid, rev0=0, admitted=True)                # died with no outcome, the store unchanged
        jids.append(jid)
    (st,) = reports.topup_state(d)
    assert (st["state"], st["reason"]) == ("paused", "it stopped 3 times without finishing")
    assert reports.queue_topup(d) is None
    store["rev"] = 1                                         # durable progress since: the deaths no longer count
    assert states(d) == [("eligible", None)]


def test_a6_165_a_refusal_latches_until_the_owners_resume_is_admitted(root):
    d, (_, store) = case(root), root
    jid = reports.queue_topup(d)
    _ended(d, jid, "refused", reason="its Splunk instance or options changed since it was queued", rev0=0)
    assert states(d) == [("paused", "its Splunk instance or options changed since it was queued")]
    assert reports.queue_topup(d) is None                    # settings restored: still no automatic search
    assert wb.jobs._spawn.call_count == 1
    new = wb.jobs.start_job("case-a", jid)                   # the owner's Resume: a new attempt
    assert new != jid
    job = jobrun.read(d / "jobs" / new / "job.json")
    assert job["meta"]["resume_of"] == jid and "--owner" not in job["steps"][0]["argv"]
    assert rec_of(d, new).data["supersedes"] == jid
    _ended(d, new, None, rev0=0, admitted=False)             # died before its admission: the latch stays
    assert states(d)[0][0] == "paused"
    _ended(d, new, "ok", rev0=0, admitted=True)              # admitted afresh: superseded
    assert states(d) == [("eligible", None)]


def test_add2_the_owners_stop_is_recorded_before_the_job_is_revoked_and_archive_is_not_a_stop(root, monkeypatch):
    d = case(root)
    jid = reports.queue_topup(d)
    jd = d / "jobs" / jid
    orig = wb.jobs._modify_job
    seen = []
    monkeypatch.setattr(wb.jobs, "_modify_job",
                        lambda p, fn: seen.append((topup.home(d, jid) / "stop.json").is_file()) or orig(p, fn))
    wb.jobs.stop_job("case-a", jid, owner=True)
    assert seen and all(seen)                                # the marker was there before the revocation
    assert states(d) == [("paused", "stopped by the owner")]
    other = case(root, "case-b")
    jid = reports.queue_topup(other)
    wb.jobs.stop_job("case-b", jid)                          # Archive and delete: not the owner's Stop
    assert not (topup.home(other, jid) / "stop.json").exists()
    assert states(other) == [("eligible", None)]


def test_d4_stop_cancels_only_the_attempts_own_searches_through_its_transport(root):
    d = case(root)
    jid = reports.queue_topup(d)
    rd = d / "entities" / "groups" / "g1" / "raw" / "a" / ".topup" / f"{jid}-0badf00d"
    rd.mkdir(parents=True)
    jobrun.write(rd / "manifest.json", {"windows": [{"n": 1, "state": "running", "sid": "replay-1"}]})
    foreign = rd.parent / "entities-20251231-000000-feedface"
    foreign.mkdir()
    jobrun.write(foreign / "manifest.json", {"windows": [{"n": 1, "state": "running", "sid": "foreign-1"}]})
    rec = rec_of(d, jid)
    rec.pull(RUN, rd, [1])
    rec.save(sids=["replay-0"])
    with mock.patch.object(wb.jobs.subprocess, "Popen") as popen:
        wb.jobs.stop_job("case-a", jid, owner=True)
    (argv,), _ = popen.call_args
    assert sorted(argv[argv.index("delete") + 1:argv.index("--verify-minutes")]) == ["replay-0", "replay-1"]
    assert argv[argv.index("--base") + 1] == LAB["base"] and argv.index("--base") < argv.index("delete")


def test_r_store_the_attempt_lives_beside_the_store_never_under_jobs(root):
    d = case(root)
    jid = reports.queue_topup(d)
    wb.jobs.stop_job("case-a", jid, owner=True)
    assert (topup.home(d, jid) / "topup.json").is_file() and (topup.home(d, jid) / "stop.json").is_file()
    assert topup.home(d, jid).parent == d / "entities" / "topup"
    assert not [p.name for p in (d / "jobs" / jid).iterdir() if p.name.startswith(("topup", "stop"))]


def test_a2_153_one_resume_per_stopped_attempt_under_the_one_admission(root):
    d = case(root)
    jid = reports.queue_topup(d)
    wb.jobs.stop_job("case-a", jid, owner=True)
    new = wb.jobs.start_job("case-a", jid)
    with pytest.raises(RuntimeError):
        wb.jobs.start_job("case-a", jid)                     # the same stopped attempt again, its resume queued
    assert wb.jobs._spawn.call_count == 2
    _ended(d, new, "ok", admitted=True, rev0=0)
    with pytest.raises(RuntimeError):
        wb.jobs.start_job("case-a", jid)                     # already superseded by an admitted attempt
    assert wb.jobs._spawn.call_count == 2


def test_a7_165_the_owners_stop_outlives_its_job_and_only_its_admitted_resume_clears_it(root):
    d = case(root)
    jid = reports.queue_topup(d)
    wb.jobs.stop_job("case-a", jid, owner=True)
    assert states(d) == [("paused", "stopped by the owner")]
    wb.jobs.delete_job("case-a", jid)                         # the job and its log removed
    assert not (d / "jobs" / jid).exists()
    assert states(d) == [("paused", "stopped by the owner")]
    assert reports.queue_topup(d) is None and wb.jobs._spawn.call_count == 1
    assert reports.topup_state(d)[0]["job"] == jid
    new = wb.jobs.start_job("case-a", jid)                   # same action as the button after deletion
    _ended(d, new, "archived", admitted=False, rev0=0)
    assert states(d) == [("paused", "stopped by the owner")]
    again = reports.resume_topup(d, jid)                     # not admitted: the owner may resume again
    _ended(d, again, "ok", admitted=True, rev0=0)
    assert states(d) == [("eligible", None)]


def test_a7_165_an_archive_interruption_is_neither_a_clearance_nor_a_death(root):
    d = case(root)
    for _ in range(3):
        jid = reports.queue_topup(d)
        _ended(d, jid, "archived", admitted=True, rev0=0)
    assert states(d) == [("eligible", None)]


def test_a8_149_unread_records_with_nothing_to_fetch_are_gaps_never_quiet(root, monkeypatch):
    d, (_, store) = case(root), root
    monkeypatch.setattr(report_scope, "_unmeasured", lambda d, a: False)      # every window measured
    store["plan"] = {}
    store["left"] = {"windows": 0, "pulls": 0, "not_updated": 0, "unread": 1, "failed": 0}
    (st,) = reports.topup_state(d)
    assert st["state"] == "gaps" and st["left"]["unread"] == 1
    assert reports.queue_topup(d) is None
    store["left"] = {k: 0 for k in topup.KINDS}
    assert reports.topup_state(d) == []                      # genuinely complete: quiet


def test_a6_164_an_unreadable_store_revision_is_unknown_never_zero(tmp_path):
    ed = tmp_path / "entities"
    ed.mkdir()
    assert topup.revision(ed) == 0
    (ed / "mapper.db").write_bytes(b"not a database " * 100)
    assert topup.revision(ed) is None


def test_a6_164_deleting_the_job_keeps_the_revision_and_an_unknown_one_is_never_current(root):
    d, (_, store) = case(root), root
    jid = reports.queue_topup(d)
    _ended(d, jid, None, rev0=0, admitted=True)
    store["plan"] = {}
    store["left"] = {k: 0 for k in topup.KINDS}
    with mock.patch.object(incident, "REPORT_VERSION", 97):
        _report(d, 97)
        assert reports.report_status("case-a")["current"] is True
        store["rev"] = 1                                     # a unit committed; the runner died before its report
        wb.jobs.delete_job("case-a", jid)
        assert reports.report_status("case-a")["current"] is False
        got = reports.refresh_report("case-a", False)
        meta = jobrun.read(d / "jobs" / got / "job.json")["meta"]
        assert got and meta.get("report") == 97 and meta.get("rev") == 1
        _set(d, got, status="failed", pid=None)
        store["rev"] = None                                  # the store cannot be read: unknown
        assert reports.report_status("case-a")["current"] is False
        more = []
        for _ in range(4):
            j = reports.refresh_report("case-a", False)
            if not j:
                break
            _set(d, j, status="failed", pid=None)
            more.append(j)
        assert len(more) == reports.REPORT_AUTO_RETRIES - 1  # bounded: never a loop


def test_a9_168_a_removal_that_failed_keeps_the_locator_and_a_stop_after_exit_cleans(root):
    d = case(root)
    jid = reports.queue_topup(d)
    r = rec_of(d, jid)
    r.save(started=time.time())
    rd = d / "entities" / "groups" / "g1" / "raw" / "a" / ".topup" / f"{jid}-0badf00d"
    rd.mkdir(parents=True)
    (rd / "r1-w1.jsonl").write_text("{}\n")
    r.pull(RUN, rd, [1])
    with mock.patch.object(Path, "unlink", side_effect=PermissionError("busy")):
        r.drop(RUN)
    assert rd.is_dir() and rec_of(d, jid).data["pulls"][RUN]["dir"] == str(rd)
    _set(d, jid, status="running", pid=None)                 # its runner was killed
    with mock.patch.object(wb.jobs.subprocess, "Popen"):
        wb.jobs.stop_job("case-a", jid, owner=True)
    assert not rd.exists() and rec_of(d, jid).data["pulls"][RUN]["dir"] is None


def test_a9_168_a_deleted_job_keeps_its_replay_folders_locator(root):
    d = case(root)
    jid = reports.queue_topup(d)
    rd = d / "entities" / "groups" / "g1" / "raw" / "a" / ".topup" / f"{jid}-0badf00d"
    rd.mkdir(parents=True)
    (rd / "r1-w1.jsonl").write_text("{}\n")
    rec_of(d, jid).pull(RUN, rd, [1])
    _ended(d, jid, None, admitted=True, rev0=0)
    wb.jobs.delete_job("case-a", jid)
    reports.topups_cleanup(d)
    assert not rd.exists() and rec_of(d, jid).data["pulls"][RUN]["dir"] is None


def test_a7_152_reading_the_state_writes_nothing(root):
    d = case(root)
    jid = reports.queue_topup(d)
    _ended(d, jid, "failed", reason="invented", rev0=0)

    def tree():
        return sorted((str(p), p.stat().st_mtime_ns, p.stat().st_size) for p in d.rglob("*") if p.is_file())
    before = tree()
    reports.report_status("case-a")
    reports.topup_state(d)
    assert tree() == before


def test_a9_166_waiting_ineligible_unknown_and_gaps_are_told_apart(root):
    from voyager import archive
    d, (_, store) = case(root), root
    store["check"] = "its Splunk instance is no longer in Settings"
    assert states(d) == [("ineligible", "its Splunk instance is no longer in Settings")]
    assert reports.queue_topup(d) is None and not wb.jobs._spawn.called      # a preview: no attempt, no latch
    store["check"] = None
    store["plan"], store["left"] = {}, {"windows": 0, "pulls": 0, "not_updated": 1, "unread": 0, "failed": 0}
    (st,) = reports.topup_state(d)
    assert st["state"] == "gaps" and st["left"]["not_updated"] == 1 and st["reasons"]
    store["plan"], store["left"] = {RUN: ["typed_t"]}, None
    assert states(d)[0][0] == "unknown"
    store["left"] = {"windows": 1}
    with mock.patch.object(analyzers, "installed", return_value={}):           # unavailable: unknown, never done
        assert states(d)[0][0] == "unknown"
    archive.mark(d, {"at": "2026-01-02T00:00:00", "report_version": None, "token": "t"})
    assert states(d)[0][0] == "ineligible"
    assert reports.queue_topup(d) is None


def test_a12_169_the_etag_follows_the_attempts_progress_without_a_log_write(root):
    from app.services.workbench import investigations
    d = case(root)
    jid = reports.queue_topup(d)
    rec = rec_of(d, jid)
    rec.save(attempt=f"{jid}-0badf00d", plan={RUN: 3})
    rec.pull(RUN, d / "entities" / "x", [1, 2, 3])
    log = (d / "jobs" / jid / "log.txt")
    log.write_text("")
    st = log.stat()
    tags = [investigations.investigation_etag("case-a")]
    for _ in range(3):
        rec.window(RUN)
        os.utime(log, ns=(st.st_atime_ns, st.st_mtime_ns))
        tags.append(investigations.investigation_etag("case-a"))
    assert len(set(tags)) == 4


# ============================================================================ ADD-1: a committed unit reaches the report
def _report(d, version, rev=None):
    page = (f'<!DOCTYPE html>\n<html><head><meta name="voyager-report" content="{version}">'
            + (f'<meta name="voyager-evidence" content="{rev}">' if rev else "") + "</head><body>"
            + "x" * 600 + "</body></html>\n")
    (d / "entities" / "incident_report.html").write_text(page, encoding="utf-8")


@pytest.mark.parametrize("version", [96, 97])
def test_add1_an_evidence_revision_the_report_lacks_makes_it_due_and_counts_its_own_retries(root, version):
    d, (_, store) = case(root), root
    jid = reports.queue_topup(d)
    _ended(d, jid, None, rev0=0, admitted=True)
    store["plan"] = {}
    store["left"] = {k: 0 for k in topup.KINDS}
    with mock.patch.object(incident, "REPORT_VERSION", 97):
        _report(d, version)
        assert reports.report_status("case-a")["current"] is (version == 97)
        store["rev"] = 1                                     # a unit committed; the runner died before its report
        assert reports.report_status("case-a")["current"] is False
        old = wb.jobs._new_job(d, "entities", "Incident report", [], meta={"report": 97, "rev": 0})
        old2 = wb.jobs._new_job(d, "entities", "Incident report", [], meta={"report": 97, "rev": 0})
        for j in (old, old2):
            _set(d, j, status="failed", pid=None)
        got = reports.refresh_report("case-a", False)       # an earlier revision's failures do not count
        meta = jobrun.read(d / "jobs" / got / "job.json")["meta"]
        assert got and meta.get("report") == 97 and meta.get("rev") == 1
        _report(d, 97, 1)
        _set(d, got, status="done", pid=None)
        assert reports.report_status("case-a")["current"] is True
        assert reports.refresh_report("case-a", False) is None


def test_add1_the_report_is_stamped_with_the_revision_it_read():
    from voyager.analyzers.incident import pages
    assert '<meta name="voyager-evidence" content="4">' in pages.page_of("t", "<p>x</p>", evidence_rev=4)
    assert "voyager-evidence" not in pages.page_of("t", "<p>x</p>", evidence_rev=0)


# ============================================================================ the highest-value check
def _stored(tmp_path, monkeypatch, *, launch=True):
    """A case whose group search was made by the real search path (stage 1, then its pull), under the actions
    module as first shipped (v1); only Splunk's answers are faked (FakeSplunk), here and in the top-up."""
    from test_kerberos import ExplicitTargetCommandTest as E

    from voyager import pivot_graph as pg, splunk_export as se, voyager_settings
    from voyager.analyzers.actions import Actions
    r = tmp_path / "investigations"
    d = r / "case-a"
    ed = d / "entities"
    ed.mkdir(parents=True)
    (d / "jobs").mkdir()
    jobrun.write(d / "investigation.json", {"slug": "case-a", "name": "case-a", "instance": "lab", "version": 1})
    o = {"earliest": int(T0 - 86400), "latest": int(T0 + 86400), "base_search": "", "chunk_stage1": "1d",
         "no_variants": True, "include": [], "stage1_only": False, "max_events": 500000, "min_window_events": 1,
         "max_window_events": 50000, "gap_hours": 4}
    jobrun.write(ed / "case.json", {"seeds": [{"slug": "01_k", "value": "alice", "group": "g1", "gi": 0}],
                                    "groups": {"g1": {"search": o, "earliest": o["earliest"], "latest": o["latest"],
                                                     "values": ["alice"], "rebuild_transport": {"base": LAB["base"],
                                                                                         "locale": "en-US"}}}})
    events = [{**win(E.launch(10, "notepad.exe", pid="0x10")), "voyager_seeds": "0"},
              {**win(E.explicit(30)), "voyager_seeds": "0"}]                       # its own launch not held (v1)
    sp = FakeSplunk(events if launch else events[1:])
    monkeypatch.setattr(pg, "exporter", lambda args: (se, sp))
    monkeypatch.setattr(se, "keep_awake", lambda on: None)
    monkeypatch.setattr(se.time, "sleep", lambda s: None)
    monkeypatch.setattr(wb.core, "INV_ROOT", r)
    monkeypatch.setattr(wb.jobs, "_spawn", mock.Mock())
    monkeypatch.setattr(voyager_settings, "load", lambda: {"instances": [LAB], "default": LAB,
                                                           "default_instance": "lab", "max_jobs": 2})
    args = argparse.Namespace(case=str(ed), dry_run=False, app=None, max_jobs=1, poll=1, base=LAB["base"],
                              locale="en-US")
    with mock.patch.object(analyzers, "installed", return_value={**analyzers.installed(), "actions": ActionsV1()}):
        assert pg.run_group(args, "g1") == 0
    assert [k for k, _ in sp.created][-2:] == ["stage1", "raw"]            # stage 1 by day, then the pull
    assert Actions().selection_version > 1
    sp.created.clear()
    return d, ed, sp


def _run_topup(d, jid, *patches):
    """The queued job's own step, in this process (pivot_graph topup ... --job <jid>): its exit code."""
    from voyager import pivot_graph as pg
    argv = jobrun.read(d / "jobs" / jid / "job.json")["steps"][0]["argv"]
    with mock.patch.object(sys, "argv", ["pivot_graph", *argv[argv.index("voyager.pivot_graph") + 1:]]), \
            pytest.raises(SystemExit) as ex:
        for p in patches:
            p.start()
        try:
            pg.main()
        finally:
            for p in patches:
                p.stop()
    return ex.value.code


def test_highest_value_admit_commit_crash_local_publication_no_second_export(tmp_path, monkeypatch):
    """A stored case: admitted, its v1 launches committed as v2 through the real group routing, pull and exporter
    (#162: only Splunk is faked), the runner dies before its outcome; the next refresh publishes the new evidence
    locally, with no second export; the refresh after that changes nothing."""
    from test_kerberos import ExplicitTargetCommandTest as E
    from voyager import published
    from voyager.analyzers import run
    from voyager.analyzers.incident import workspace
    d, ed, sp = _stored(tmp_path, monkeypatch)
    from voyager import cred_seeds
    cred_seeds.dismiss(ed, ["bob"])  # isolate recovery from a separate first search for this account
    incident.ANALYZER.analyze(iter(()), ed, {"entities_dir": str(ed)})
    first = published.path(ed, "incident_report.html").read_text(encoding="utf-8")
    assert 'voyager-command-history" content="incomplete"' in first and "voyager-evidence" not in first
    assert [s["state"] for s in reports.topup_state(d)] == ["eligible"]
    jid = reports.queue_topup(d)

    # The original launch has another PID. Only the replay returns the matching launch.
    assert workspace.read(ed)["kerberos_analysis"]["explicit_targets"][0]["commands"] == []
    sp.events.append({**win(E.launch(20, "runas /user:bob cmd.exe")), "voyager_seeds": "0"})

    def crash(rec, run, name, status):
        raise SystemExit("the runner died")                     # after the unit's commit, before any outcome
    assert _run_topup(d, jid, mock.patch.object(topup.Record, "unit", crash)) == "the runner died"
    assert sp.created == [("raw", "search")]
    assert topup.revision(ed) == 1 and topup.plan(ed, ["actions"]) == {}
    rec = rec_of(d, jid).data
    assert rec["admitted"] and rec.get("outcome") is None
    _set(d, jid, status="running", pid=None)
    assert reports.report_status("case-a")["current"] is False             # due by its revision alone
    rep = reports.refresh_report("case-a", False)
    assert rep and jobrun.read(d / "jobs" / rep / "job.json")["meta"]["rev"] == 1
    run.main(jobrun.read(d / "jobs" / rep / "job.json")["steps"][0]["argv"][3:])
    target = workspace.read(ed)["kerberos_analysis"]["explicit_targets"][0]
    assert [(c["command"], c["how"]) for c in target["commands"]] == [("runas /user:bob cmd.exe", "process launch")]
    assert not target["command_gaps"]
    _set(d, rep, status="done", pid=None)
    page = published.path(ed, "incident_report.html").read_text(encoding="utf-8")
    assert '<meta name="voyager-evidence" content="1">' in page
    assert 'voyager-command-history" content="incomplete"' not in page    # the launch history is complete now
    assert sp.created == [("raw", "search")]                              # no second export to publish it
    assert reports.report_status("case-a")["current"] is True
    assert reports.refresh_report("case-a", False) is None
    assert published.path(ed, "incident_report.html").read_text(encoding="utf-8") == page
    assert reports.topup_state(d) == []


def test_a3_177_a_planned_pull_its_group_search_did_not_reach_is_a_gap_not_a_success(tmp_path, monkeypatch):
    """Stage 1 and raw proof missing: the real top-up command searches nothing, and the pull it planned is a named gap (partial),
    never a success that is eligible and queued again."""
    d, ed, sp = _stored(tmp_path, monkeypatch)
    (ed / "groups" / "g1" / "stage1" / "manifest.json").unlink()
    path = ed / next(iter(topup.plan(ed, ["actions"]))) / "manifest.json"
    jobrun.write(path, {**jobrun.read(path), "query_sha256": None})
    jid = reports.queue_topup(d)
    assert _run_topup(d, jid) == 0
    assert sp.created == []
    rec = rec_of(d, jid).data
    assert rec["outcome"] == "partial"
    (units,) = [p["units"] for p in rec["pulls"].values()]
    assert units["actions"].startswith("not updated: not read: ")
    assert topup.plan(ed, ["actions"]) == {}
    assert [s["state"] for s in reports.topup_state(d)] == ["gaps"]
    assert reports.queue_topup(d) is None


# ============================================================================ D6 / #142: both notices rendered
def _node(states_, *calls):
    js = (ROOT / "app" / "static" / "js" / "topup.js").read_text(encoding="utf-8")
    prog = ("globalThis.window = globalThis;\n" + js + "\nconst s = " + json.dumps(states_) + ";\n"
            + "console.log(JSON.stringify([" + ", ".join(f"window.Voyager.topup.{c}(s)" for c in calls) + "]));")
    out = subprocess.run(["node", "-"], input=prog.encode("utf-8"), capture_output=True, timeout=60)
    assert out.returncode == 0, out.stderr.decode("utf-8", "replace")
    return json.loads(out.stdout.decode("utf-8"))


@pytest.mark.skipif(not __import__("shutil").which("node"), reason="node is not installed")
@pytest.mark.parametrize("st,line,badge", [
    ({"state": "eligible", "launch": True}, "The automatic top-up will fetch the missing launch records.",
     "An update for the example module will fetch the records it lacks."),
    ({"state": "waiting", "reason": "waiting behind another investigation's update"},
     "The automatic top-up is waiting (waiting behind another investigation's update).",
     "The update for the example module is waiting (waiting behind another investigation's update)."),
    ({"state": "fetching", "progress": {"done": 1, "total": 3}},
     "The automatic top-up is fetching the missing launch records.",
     "Updating for the example module (1/3). The current report stays until the update finishes."),
    ({"state": "paused", "reason": "stopped by the owner"},
     "The automatic top-up is paused (stopped by the owner); resume it in Jobs.",
     "The update for the example module is paused (stopped by the owner); resume it in Jobs. The current report is "
     "kept."),
    ({"state": "ineligible", "reason": "its Splunk instance is no longer in Settings"},
     "The automatic top-up cannot fetch them (its Splunk instance is no longer in Settings).",
     "The update for the example module cannot run (its Splunk instance is no longer in Settings). The current "
     "report is kept."),
    ({"state": "unknown", "reason": "its module is not available here"},
     "Whether the automatic top-up can fetch them is not known (its module is not available here).",
     "The update for the example module cannot be checked (its module is not available here)."),
    ({"state": "gaps", "left": {"not_updated": 1, "windows": 0}, "reasons": {"not read: the pull changed": 1}},
     "The automatic top-up finished with gaps; the update notice says what it could not read.",
     "The update for the example module finished with gaps: 1 pull(s) not updated (not read: the pull changed). "
     "What was held is kept; the report says where it is incomplete."),
])
def test_a9_166_both_notices_render_one_state(st, line, badge):
    st = {"module": "the example module", "analyzer": "actions", "reason": None, **st}
    assert _node([st], "line", "badge") == [line, badge]
    for got in (line, badge):
        assert "Rebuild" not in got and "rebuild" not in got


@pytest.mark.skipif(not __import__("shutil").which("node"), reason="node is not installed")
def test_a9_166_no_state_is_no_promise_and_every_module_is_shown():
    assert _node([], "line", "badge") == [None, None]
    two = [{"state": "paused", "module": "module one", "reason": "stopped by the owner"},
           {"state": "eligible", "module": "module two", "launch": True}]
    line, badge = _node(two, "line", "badge")
    assert "module one" in badge and "module two" in badge


@pytest.mark.skipif(not __import__("shutil").which("node"), reason="node is not installed")
def test_a11_166_the_launch_line_is_the_actions_modules_own_state():
    assert _node([{"state": "eligible", "analyzer": "other_t", "module": "another module"}], "line") == [None]
    two = [{"state": "eligible", "analyzer": "other_t", "module": "another module"},
           {"state": "paused", "analyzer": "actions", "module": "launches", "reason": "stopped by the owner"}]
    line, badge = _node(two, "line", "badge")
    assert line == "The automatic top-up is paused (stopped by the owner); resume it in Jobs."
    assert "another module" in badge and "launches" in badge


@pytest.mark.skipif(not __import__("shutil").which("node"), reason="node is not installed")
def test_a10_169_a_top_up_transition_or_progress_refreshes_both_notices():
    """The jobs poll's key for a storage (report state) refresh changes with a top-up's progress and its end."""
    js = (ROOT / "app" / "static" / "js" / "workbench_inv.js").read_text(encoding="utf-8")
    m = re.search(r"const storageJobs = (data => .*?);\n", js, re.S)
    assert m
    prog = ("const ACTIVE = new Set(['queued', 'running', 'waiting']);\n"
            + "const key = " + m[1] + ";\n"
            + "const inv = (status, done) => ({jobs: [{id: 'entities-1', kind: 'entities', status, meta: {topup: 9},"
            + " progress: done === null ? null : {done, total: 3}}]});\n"
            + "console.log(JSON.stringify([key(inv('queued', null)), key(inv('running', 0)), key(inv('running', 1)),"
            + " key(inv('stopped', 1))]));")
    out = subprocess.run(["node", "-"], input=prog.encode("utf-8"), capture_output=True, timeout=60)
    assert out.returncode == 0, out.stderr.decode("utf-8", "replace")
    assert len(set(json.loads(out.stdout.decode("utf-8")))) == 4


def test_d7_topup_js_loads_before_workbench_js_and_the_notices_use_it():
    html = (ROOT / "app" / "templates" / "investigation.html").read_text(encoding="utf-8")
    assert html.index("js/topup.js") < html.index("js/workbench.js")
    assert html.index("js/workbench.js") < html.index("js/workbench_inv_storage.js") < html.index("js/workbench_inv_findings.js") < html.index("js/workbench_inv.js")
    js = "\n".join(p.read_text(encoding="utf-8") for p in sorted((ROOT / "app" / "static" / "js").glob("workbench*.js")))
    assert js.count("window.Voyager?.topup") >= 2 and "rs.topup" in js
    assert "pending release" not in js
    assert "data-rebuild-action" in js and "dataset.rebuildAction" in js            # #142 kept


def test_d7_size_against_main():
    """Each existing oversize file grows by at most 2,048 bytes net against main 8f78a8b; new files stay small."""
    base = {"app/static/js/workbench.js": 94177, "voyager/pivot_graph.py": 127813, "voyager/mapper_store.py": 73964}
    for f, n in base.items():
        assert (ROOT / f).stat().st_size - n <= 2048, f
    for f in ("voyager/topup.py", "voyager/topup_replay.py", "voyager/topup_unit.py", "voyager/mapper_legacy.py",
              "voyager/mapper_drop.py", "voyager/mapper_directions.py", "voyager/mapper_reader.py",
              "app/static/js/topup.js", "app/static/js/workbench_inv_storage.js",
              "app/static/js/workbench_inv_findings.js", "app/static/js/workbench_inv.js"):
        p = ROOT / f
        assert p.stat().st_size <= 49152 and len(p.read_text(encoding="utf-8").splitlines()) <= 1000, f


@pytest.mark.parametrize("when", ["create", "batch", "gap", "stop"])
def test_review_f1_no_commits_after_archive_or_stop(tmp_path, monkeypatch, when):
    from voyager import archive, topup_replay as tr
    d, ed, sp = _stored(tmp_path, monkeypatch)
    plan = topup.plan(ed, ["actions"])
    jid = reports.queue_topup(d)
    create, batches, bump = sp.create, tr.batches, topup.bump

    def freeze():
        archive.mark(d, {"at": "2026-01-02T00:00:00", "token": "test"})

    def submit(*args, **kw):
        sid = create(*args, **kw)
        freeze()
        return sid

    def consume(path):
        yield from batches(path)
        if when == "stop":
            topup.mark_stop(topup.home(d, jid))
        else:
            freeze()

    def revision(con):
        bump(con)
        freeze()

    if when == "create":
        monkeypatch.setattr(sp, "create", submit)
    elif when == "gap":
        path = ed / next(iter(plan)) / "manifest.json"
        jobrun.write(path, {**jobrun.read(path), "query_sha256": None})
        monkeypatch.setattr(topup, "bump", revision)
    else:
        monkeypatch.setattr(tr, "batches", consume)
    assert _run_topup(d, jid) == 0
    assert topup.revision(ed) == 0 and topup.plan(ed, ["actions"]) == plan
    rec = rec_of(d, jid).data
    assert rec["outcome"] == ("stopped" if when == "stop" else "archived")
    if when in ("batch", "create"):
        (pull,) = rec["pulls"].values()
        assert pull["done"] == int(when == "batch")
        folder = Path(pull["dir"])
        assert folder.is_dir()
        archive.clear(d)
        reports.topups_cleanup(d)
        assert not folder.exists()


def test_review_f2_reauth_lost_scope_refuses_before_retry(tmp_path, monkeypatch):
    from voyager import splunk_export as se
    d, ed, sp = _stored(tmp_path, monkeypatch)
    jid = reports.queue_topup(d)
    sp.create = mock.Mock(side_effect=[se.AuthError("expired"), "unexpected"])
    sp.reauth_wait = lambda why: monkeypatch.setattr(topup, "wanted", lambda *a: False)
    assert _run_topup(d, jid) == 2
    assert sp.create.call_count == 1 and topup.revision(ed) == 0


def test_review_f3_missing_manifest_app_never_promises_a_fetch(tmp_path, monkeypatch):
    d, ed, sp = _stored(tmp_path, monkeypatch)
    path = ed / next(iter(topup.plan(ed, ["actions"]))) / "manifest.json"
    m = jobrun.read(path)
    del m["app"]
    jobrun.write(path, m)
    (st,) = reports.topup_state(d)
    assert st["state"] == "ineligible" and "app" in st["reason"]
    assert reports.queue_topup(d) is None and not sp.created


def test_review_parity_counts_gaps_and_revision():
    from contextlib import closing
    from voyager.storage_compact import parity
    with closing(sqlite3.connect(":memory:")) as con:
        con.execute("CREATE TABLE an_gap(reason TEXT)")
        topup.bump(con)
        assert parity._invariant_counts(con, {"an_gap", "topup_rev"}) == {"an_gap": 0, "topup_rev": 1}


@pytest.mark.parametrize("route", ["drop", "cleanup", "abort"])
def test_review_f1_archive_cannot_win_between_check_and_unlink(root, monkeypatch, route):
    from voyager import archive, topup_replay as tr
    d = case(root)
    jid = reports.queue_topup(d)
    rec = rec_of(d, jid)
    att = tr.Attempt(d / "entities", jid, [], {}, rec, lambda app: None, lambda: None)
    rd = att.ed / RUN / ".topup" / att.attempt
    rd.mkdir(parents=True)
    rec.pull(RUN, rd, [1])
    sink = tr.ReplayFiles(rd, {(0, 1): 1}, attempt=att)
    sink.begin({"earliest": 0, "latest": 1, "n": 1})
    sink.close()
    part = sink.part
    unlink, seen = os.unlink, []

    def race(path, *args, **kw):
        if Path(path).name == part.name:
            seen.append(path)
            try:
                with jobrun.locked(d / "investigation.json", timeout=0):
                    pass
            except jobrun.LockBusy:
                pass  # Archive must wait until the unlink is over
            else:
                archive.mark(d, {"at": "2026-01-02T00:00:00", "token": "race"})
        return unlink(path, *args, **kw)

    monkeypatch.setattr(os, "unlink", race)
    if route == "abort":
        sink.abort()
    elif route == "cleanup":
        tr.cleanup(rec.path.parent)
    else:
        rec.drop(RUN)
    assert seen and (archive.frozen(d) is None or part.exists())
    if archive.frozen(d) is not None:
        assert rec_of(d, jid).data["pulls"][RUN]["dir"] == str(rd)


@pytest.mark.parametrize("legacy", [False, True])
def test_explicit_target_without_any_launch_queues_and_recovers_command(tmp_path, monkeypatch, legacy):
    from contextlib import closing
    from test_kerberos import ExplicitTargetCommandTest as E
    from voyager.analyzers.incident import workspace
    d, ed, sp = _stored(tmp_path, monkeypatch, launch=False)
    with closing(sqlite3.connect(ed / "mapper.db")) as con, con:
        if legacy:
            con.execute("DELETE FROM window_parsers")  # only the committed pull windows remain
        assert not con.execute("SELECT 1 FROM kind_fam WHERE action = '4688'").fetchone()
    incident.ANALYZER.analyze(iter(()), ed, {"entities_dir": str(ed)})
    assert workspace.read(ed)["kerberos_analysis"]["explicit_targets"][0]["launch_history_gap"]
    assert [s["state"] for s in reports.topup_state(d)] == ["eligible"]
    sp.events.append({**win(E.launch(20, "example.exe /check")), "voyager_seeds": "0"})
    jid = reports.queue_topup(d)
    assert _run_topup(d, jid) == 0
    assert sp.created == [("raw", "search")]
    target = workspace.read(ed)["kerberos_analysis"]["explicit_targets"][0]
    assert target["commands"][0]["command"] == "example.exe /check"
    assert target["commands"][0]["how"] == "process launch"
    assert reports.queue_topup(d) is None


def test_explicit_target_fallback_rechecks_evidence_not_banner_or_family(tmp_path, monkeypatch):
    from contextlib import closing
    d, ed, sp = _stored(tmp_path, monkeypatch, launch=False)
    incident.ANALYZER.analyze(iter(()), ed, {"entities_dir": str(ed)})
    jid = reports.queue_topup(d)
    assert jid
    with closing(sqlite3.connect(ed / "mapper.db")) as con, con:
        con.execute("DELETE FROM auth_sample")
        con.execute("UPDATE kind_fam SET action = '4624', fields = '{}'")
    assert _run_topup(d, jid) == 0
    assert not sp.created and reports.queue_topup(d) is None


def test_phase_transition_releases_machine_before_local_report(tmp_path, monkeypatch):
    from voyager import topup_replay as tr
    d, ed, sp = _stored(tmp_path, monkeypatch)
    jid = reports.queue_topup(d)
    stages = []
    create = sp.create

    def phase():
        rec = rec_of(d, jid).data
        stages.append((rec.get('phase'), rec.get('phase_started')))

    def submit(*a, **kw):
        phase()
        return create(*a, **kw)

    def report(_):
        phase()
        other = d.parent / 'case-b'
        other.mkdir()
        locks = topup.acquire(other, 'entities-b', lambda: None,
                              waiting=lambda _: pytest.fail('the local report blocked another case'))
        topup.release(locks)

    monkeypatch.setattr(sp, 'create', submit)
    monkeypatch.setattr(tr, '_report', report)
    assert _run_topup(d, jid) == 0
    assert [name for name, _ in stages] == ['export', 'local report']
    assert 0 < stages[0][1] <= stages[1][1]


@pytest.mark.parametrize('error', [OSError('private-alice'), SystemExit('private-alice')])
def test_local_publish_failure_is_not_a_success_or_a_second_fetch(tmp_path, monkeypatch, error):
    from app.services.workbench.status import _topup_lines
    from voyager import published
    from voyager.analyzers import run
    d, ed, sp = _stored(tmp_path, monkeypatch)
    jid = reports.queue_topup(d)
    with mock.patch.object(published, 'commit', side_effect=error):
        rc = _run_topup(d, jid)
    assert rc == 1
    rec = rec_of(d, jid).data
    assert rec['outcome'] == 'ok' and rec['report_result'] == 'failed'
    line, = _topup_lines(d)
    assert 'local report failed' in line and 'private-alice' not in line
    assert 'report_rev unknown' in line and not reports.queue_topup(d)
    _set(d, jid, status='failed', pid=None, rc=rc)
    rep = reports.refresh_report(d.name, False)
    assert rep and jobrun.read(d / 'jobs' / rep / 'job.json')['meta']['rev'] == 1
    run.main(jobrun.read(d / 'jobs' / rep / 'job.json')['steps'][0]['argv'][3:])
    assert 'report_rev 1' in _topup_lines(d)[0] and sp.created == [('raw', 'search')]
