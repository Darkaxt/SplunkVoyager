"""Stage 4.3 (W0, W1): the exporter hands each window to a sink in the same process, newest first; no part file."""
import json
import sqlite3
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
import splunk_export  # noqa: E402
from test_export_reliability import FakeSplunk, args_for  # noqa: E402
from voyager.pull import WindowSink  # noqa: E402

ROWS = 5


class Page:
    def __init__(self, rows):
        self.rows = rows

    def json(self):
        return {"results": self.rows}


class PagedSplunk(FakeSplunk):
    """FakeSplunk whose jobs have ROWS results each, served in pages; can fail one page once."""

    def __init__(self):
        super().__init__()
        self.windows, self.pages, self.fail_page = {}, [], None

    def create(self, app, query, earliest, latest, ttl, max_time=0, level="fast", marker=None):
        sid = super().create(app, query, earliest, latest, ttl, max_time, level, marker)
        self.windows[sid] = earliest
        return sid

    def job(self, sid):
        c = super().job(sid)
        if c:
            c["resultCount"] = ROWS
        return c

    def results_page(self, sid, app, offset, count, fmt, endpoint):
        if endpoint != "results":
            return None
        self.pages.append((sid, offset))
        if self.fail_page == (sid, offset) and count > 1:
            self.fail_page = None
            raise requests.exceptions.ConnectionError("dropped")
        e = self.windows[sid]
        return Page([{"w": e, "i": i} for i in range(offset, min(offset + count, ROWS))])


class KeepSink(WindowSink):
    def __init__(self, path, fail_rows=False):
        super().__init__(path)
        self.fail_rows = fail_rows
        self.con.execute("CREATE TABLE IF NOT EXISTS kept (n INTEGER, w INTEGER, i INTEGER)")

    def on_rows(self, rows):
        if self.fail_rows:
            raise ValueError("analysis failed")
        self.con.executemany("INSERT INTO kept VALUES (?, ?, ?)", [(self.window["n"], r["w"], r["i"]) for r in rows])


class PullTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.out = Path(self.tmp.name) / "run"
        self.db = Path(self.tmp.name) / "keep.db"
        for target, value in (("log", lambda m="": None), ("summarize", lambda *a, **k: None),
                              ("keep_awake", lambda on: None)):
            p = unittest.mock.patch.object(splunk_export, target, value)
            p.start()
            self.addCleanup(p.stop)
        p = unittest.mock.patch.object(splunk_export.time, "sleep", lambda s: None)
        p.start()
        self.addCleanup(p.stop)

    def args(self, **kw):
        return args_for(str(self.out), latest=str(1792454400 + 3 * 3600), page_size=2, keep_jobs=False, **kw)

    def kept(self):
        con = sqlite3.connect(self.db)
        try:
            return sorted(con.execute("SELECT n, w, i FROM kept"))
        finally:
            con.close()

    def manifest(self):
        return json.loads((self.out / "manifest.json").read_text(encoding="utf-8"))

    def test_windows_newest_first_by_default(self):
        ws = splunk_export.plan(self.args(), FakeSplunk())["windows"]
        self.assertEqual([w["earliest"] for w in ws], [1792454400 + 2 * 3600, 1792454400 + 3600, 1792454400])
        old = splunk_export.plan(self.args(oldest_first=True), FakeSplunk())["windows"]
        self.assertEqual([w["earliest"] for w in old], [1792454400, 1792454400 + 3600, 1792454400 + 2 * 3600])
        explicit = [(1792454400, 1792455000), (1792460000, 1792461000)]
        ws = splunk_export.plan(self.args(windows=explicit, chunk=None), FakeSplunk())["windows"]
        self.assertEqual([w["earliest"] for w in ws], [1792460000, 1792454400])

    def test_sink_run_writes_no_part_file(self):
        sp, sink = PagedSplunk(), KeepSink(self.db)
        splunk_export.run(self.args(), sp, sink=sink)
        sink.close()
        self.assertEqual(sorted(p.name for p in self.out.iterdir()), ["manifest.json"])
        ws = self.manifest()["windows"]
        self.assertEqual([w["state"] for w in ws], ["done"] * 3)
        self.assertTrue(all(w["file"] is None and w["records"] == ROWS for w in ws))
        self.assertEqual(len(self.kept()), 3 * ROWS)
        again = KeepSink(self.db)
        self.addCleanup(again.close)
        self.assertEqual(sorted(again.covered()),
                         [(1792454400 + k * 3600, 1792454400 + (k + 1) * 3600) for k in range(3)])
        self.assertEqual(sorted(sp.cancelled), sorted(sp.windows))          # quota: every job freed once read

    def test_commit_then_kill_not_counted_twice(self):
        sp, sink = PagedSplunk(), KeepSink(self.db)
        real_save, state = splunk_export.Manifest.save, {"commits": 0, "killed": False}
        real_commit = sink.on_commit

        def on_commit(w):
            real_commit(w)
            state["commits"] += 1

        def save(man):
            if state["commits"] == 1 and not state["killed"]:
                state["killed"] = True
                raise KeyboardInterrupt          # the process dies after the commit, before the manifest says done
            real_save(man)

        sink.on_commit = on_commit
        with unittest.mock.patch.object(splunk_export.Manifest, "save", save), self.assertRaises(KeyboardInterrupt):
            splunk_export.run(self.args(), sp, sink=sink)
        sink.close()
        pages_before = len(sp.pages)
        sink = KeepSink(self.db)
        splunk_export.run(self.args(), sp, sink=sink)
        sink.close()
        first = sp.pages[0][0]
        self.assertNotIn(first, [sid for sid, _ in sp.pages[pages_before:]])   # not fetched again
        self.assertEqual(len(self.kept()), 3 * ROWS)                           # nor counted twice
        self.assertEqual([w["state"] for w in self.manifest()["windows"]], ["done"] * 3)

    def test_abort_rolls_back_partial_window(self):
        sp, sink = PagedSplunk(), KeepSink(self.db)
        sp.fail_page = ("job.1", 2)              # the first window's second page drops once
        splunk_export.run(self.args(), sp, sink=sink)
        sink.close()
        got = self.kept()
        self.assertEqual(len(got), 3 * ROWS)
        self.assertEqual(len(set(got)), len(got))
        self.assertEqual([o for sid, o in sp.pages if sid == "job.1"].count(0), 4)   # (probe, page 0) twice

    def test_sink_error_cancels_jobs(self):
        sp, sink = PagedSplunk(), KeepSink(self.db, fail_rows=True)
        with self.assertRaises(ValueError):
            splunk_export.run(self.args(), sp, sink=sink)
        sink.close()
        self.assertEqual(sorted(sp.cancelled), sorted(sp.windows))
        self.assertTrue(all(w["state"] in ("pending", "done") for w in self.manifest()["windows"]))
        self.assertEqual(self.kept(), [])

    def test_cli_export_still_writes_jsonl(self):
        sp = PagedSplunk()
        splunk_export.run(self.args(), sp)
        parts = sorted(p.name for p in self.out.glob("part-*.jsonl"))
        self.assertEqual(len(parts), 3)
        self.assertEqual(sum(1 for p in parts for _ in open(self.out / p, encoding="utf-8")), 3 * ROWS)


if __name__ == "__main__":
    unittest.main()
