"""The console's running jobs: every investigation, live jobs only, finished ones read once, drawn without the disk."""
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.services.workbench import jobs, running  # noqa: E402
from voyager import health, keep_awake  # noqa: E402


class RunningJobsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root, self.src = Path(tmp.name) / "inv", Path(tmp.name) / "sources"
        for slug, name in (("one", "Case one"), ("two", "Case two")):
            (self.root / slug).mkdir(parents=True)
            (self.root / slug / "investigation.json").write_text(json.dumps({"name": name}), encoding="utf-8")
        self.addCleanup(patch.stopall)
        patch.object(jobs, "_shown_alive", lambda pid, jid, started=None: pid == os.getpid()).start()

    def job(self, case, jid, status, *, stage=None, **kv):
        jd = case / "jobs" / jid
        jd.mkdir(parents=True)
        rec = {"id": jid, "kind": "entities", "title": "Incident report", "status": status, "pid": os.getpid(),
               "started": "2026-01-02T10:00:00", "step": 0, "steps": [{"name": "Search", "argv": []},
                                                                      {"name": "Report", "argv": []}], **kv}
        (jd / "job.json").write_text(json.dumps(rec), encoding="utf-8")
        if stage:
            (jd / "stage.json").write_text(json.dumps(stage), encoding="utf-8")

    def test_lists_the_live_jobs_of_every_case_and_reads_finished_ones_once(self):
        self.job(self.root / "one", "a", "done")
        self.job(self.root / "one", "b", "running", step=1, stage={"stage": "window drivers", "done": 5, "total": 20})
        self.job(self.root / "one", "dead", "running", pid=1)
        self.job(self.root / "two", "c", "waiting", waiting_reason="Waiting for the report of Case one")
        self.job(self.src, "p", "running", title="Profile sources", started="2026-01-02T11:00:00")
        listing = running.RunningJobs(self.root, self.src)
        rows = listing()
        self.assertEqual([(r["name"], r["status"], r["profiler"]) for r in rows],
                         [("Case one", "running", False), ("Sources", "running", True), ("Case two", "waiting", False)])
        self.assertEqual((rows[0]["step"], rows[0]["steps"], rows[0]["done"], rows[0]["total"]), (2, 2, 5, 20))
        with patch.object(running, "_read", wraps=running._read) as read:
            self.assertEqual(listing(), rows)
        self.assertNotIn("job.json", [c.args[0].name for c in read.call_args_list])     # nothing changed

    def test_one_pass_counts_the_jobs_and_keeps_their_names_out_of_the_health_page(self):
        self.job(self.root / "one", "b", "running")
        self.job(self.src, "p", "queued")
        tracker = health.HealthTracker()
        mon = keep_awake.KeepAwakeMonitor(health_tracker=tracker, running=running.RunningJobs(self.root, self.src))
        with patch.object(keep_awake, "set_execution_state", return_value=1), \
                patch.object(keep_awake, "is_enabled", return_value=True), \
                patch.object(keep_awake, "in_process_count", return_value=0):
            state = mon.poll_once()
        self.assertEqual((state["total"], state["jobs"]), (2, 2))
        self.assertEqual([r["name"] for r in tracker.jobs], ["Case one", "Sources"])
        self.assertNotIn("Case one", json.dumps(tracker.snapshot(), default=str))

    def test_a_searched_value_is_never_named(self):
        self.job(self.root / "one", "m", "running", title="Map Ex4mple!Pass", meta={"values": ["Ex4mple!Pass"]},
                 steps=[{"name": "Search Ex4mple!Pass", "argv": []}, {"name": "Report", "argv": []}])
        row = running.RunningJobs(self.root)()[0]
        self.assertEqual((row["title"], row["step_name"]), ("Search 1 value", "Search"))
        self.assertNotIn("Ex4mple", json.dumps(row))

    def test_a_typed_search_is_never_quoted_and_plain_titles_stay(self):
        for jid, kind in (("n", "network"), ("r", "reanalysis")):
            self.job(self.root / "one", jid, "running", kind=kind, title='index=web "Ex4mple!Pass"')
        self.job(self.root / "two", "x", "running", title="Extend 2 search value(s) backwards to -30d",
                 meta={"values": ["a1", "b2"]})
        self.assertEqual([r["title"] for r in running.RunningJobs(self.root)()],
                         ["Network search", "Network analysis", "Extend 2 search value(s) backwards to -30d"])

    def test_one_odd_record_never_hides_the_others(self):
        self.job(self.root / "one", "a", "running")
        self.job(self.root / "two", "odd", "running", steps="x")
        self.job(self.root / "two", "number", "running", meta={"values": 7}, started=12)
        self.job(self.root / "two", "gone", "running", steps="x", pid=1)
        self.assertEqual(sorted(r["name"] for r in running.RunningJobs(self.root)()),
                         ["Case one", "Case two", "Case two"])

    def test_a_fault_of_the_list_never_lets_the_laptop_sleep(self):
        self.job(self.root / "one", "b", "running")

        def broken():
            raise OSError
        tracker, said = health.HealthTracker(), []
        tracker.record_jobs([{"name": "of an earlier pass"}])
        mon = keep_awake.KeepAwakeMonitor(inv_root=self.root, running=broken, health_tracker=tracker, log=said.append)
        with patch.object(keep_awake, "set_execution_state", return_value=1),                 patch.object(keep_awake, "is_enabled", return_value=True),                 patch.object(keep_awake, "_is_live_job", return_value=True),                 patch.object(keep_awake, "in_process_count", return_value=0):
            self.assertEqual(mon.poll_once()["total"], 1)
            mon.poll_once()
        self.assertIsNone(tracker.jobs)
        self.assertEqual(sum("Listing the running jobs failed" in s for s in said), 1)


class JobsPanelTest(unittest.TestCase):
    ROW = {"profiler": False, "name": "Case one", "title": "Incident report", "status": "running",
           "started": "2026-01-02T10:00:00", "step": 2, "steps": 2, "step_name": "Report", "stage": "window drivers",
           "done": 1190, "total": 2380, "reason": ""}

    def draw(self, rows, height=40):
        from monitors import terminal_ui as ui
        lines = {}

        class Screen:
            def addstr(self, y, x, text, *_):
                lines[y] = lines.get(y, "").ljust(x) + str(text)
        view = ui.TerminalUI.__new__(ui.TerminalUI)
        view.screen, view.max_y, view.max_x = Screen(), height, 160
        with patch.object(health.tracker, "jobs", rows), patch.object(ui.curses, "color_pair", return_value=0):
            end = view._render_jobs(0, 0)
        return [lines.get(i, "") for i in range(end)]

    def test_a_line_says_how_long_whose_what_and_where(self):
        from monitors.terminal_ui import job_line
        self.assertEqual(job_line(self.ROW, now=datetime(2026, 1, 2, 11, 2, 3)),
                         " 1:02:03 | Case one | Incident report | step 2/2: Report | window drivers | 1,190/2,380 (50%)")
        self.assertIn("Waiting for a Splunk search slot",
                      job_line({**self.ROW, "status": "waiting", "reason": "Waiting for a Splunk search slot"}))
        self.assertTrue(job_line({**self.ROW, "started": None}).strip().startswith("- | Case one"))

    def test_none_yet_none_and_more_than_the_window_holds(self):
        self.assertIn("not listed yet", self.draw(None)[1])
        self.assertIn("No running jobs", self.draw([])[1])
        out = self.draw([self.ROW] * 30, height=30)
        self.assertEqual(sum("Case one" in line for line in out), 9)
        self.assertIn("... and 21 more", " ".join(out))

    def test_a_control_character_never_reaches_the_screen(self):
        from monitors.terminal_ui import job_line
        self.assertTrue(job_line({**self.ROW, "name": "a\0b\x1b[2J\ud800"}).isprintable())


if __name__ == "__main__":
    unittest.main()
