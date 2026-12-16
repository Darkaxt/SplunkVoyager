"""Visible automatic compaction jobs, safe yields and interrupted-round recovery (synthetic only)."""
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from app.services import workbench as wb
from tests.test_compact_recovery import _kind_ex_rows, _make_inv
from voyager import jobrun, storage_compact as sc, updater


class CompactJobTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.inv = _make_inv(Path(temp.name), "corp-case")
        jobrun.write(self.inv / "investigation.json", {"name": "corp case"})

    def test_auto_pass_lists_compaction_and_stops_after_a_proven_round(self):
        seen = []

        def spawn(jd):
            job = jobrun.read(jd / "job.json")
            self.assertEqual(job["meta"], {"compact": True, "by": "automatic"})
            self.assertEqual(job["kind"], "compact")
            self.assertEqual(job["steps"][0]["argv"][-1], "--automatic")
            jobrun.modify(jd / "job.json", lambda j: j.update(status="running", pid=123, step_started=1))

            def proof(*args, **kwargs):
                st = wb.job_status(self.inv, jd.name, tail=0)
                seen.append(st["stage"]["stage"])
                if st["stage"]["stage"] == "report check after round 1":
                    wb.stop_job(self.inv.name, jd.name, d=self.inv)
                    self.assertEqual(wb.job_status(self.inv, jd.name, tail=0)["yield_reason"], "stopped by you")
                return ("stable", [])

            with mock.patch.dict(os.environ, VOYAGER_STAGE_FILE=str(jd / "stage.json")), \
                    mock.patch.object(sc, "_round_budget", return_value=1), \
                    mock.patch.object(sc, "_report_parity_digest", side_effect=proof):
                self.assertEqual(sc.main(["compact", str(self.inv), "--automatic"]), 0)
            jobrun.modify(jd / "job.json", lambda j: j.update(status="done", pid=None, rc=0))

        with mock.patch.object(wb, "INV_ROOT", self.inv.parent), mock.patch.object(wb, "_spawn", side_effect=spawn), \
                mock.patch.object(jobrun, "job_process", return_value=True), \
                mock.patch.object(sc, "inspect_investigation", return_value={"needs_compaction": True}):
            (result,) = wb.compact_idle_tick(threading.Event())
        self.assertIn("report check before pruning", seen)
        self.assertTrue(result["aborted"])
        self.assertFalse(result["failed"])
        self.assertEqual(result["status"], "stopped")
        self.assertEqual(result["rounds"], 1)
        self.assertIn("stopped at a safe point after 1 round(s): stopped by you", result["reason"])
        self.assertTrue(sc.last_compaction(self.inv)["retry"])
        self.assertLess(_kind_ex_rows(self.inv), 40)
        (jd,) = (self.inv / "jobs").iterdir()
        self.assertEqual(wb.job_status(self.inv, jd.name, tail=0)["status"], "stopped")

    def test_detached_job_holds_update_and_requests_a_safe_yield(self):
        jid = wb._new_job(self.inv, "compact", "Compact", [], meta={"by": "automatic", "compact": True})
        jd = self.inv / "jobs" / jid
        jobrun.modify(jd / "job.json", lambda j: j.update(status="running", pid=123))
        updater.holding.set()
        self.addCleanup(updater.holding.clear)
        with mock.patch.object(wb, "INV_ROOT", self.inv.parent), mock.patch.object(jobrun, "job_process", return_value=True):
            self.assertTrue(wb.compaction_running())
        self.assertEqual(jobrun.read(jd / "yield.json"), {"reason": "an update is waiting"})

    def test_terminal_automatic_result_ignores_runner_history_changes(self):
        jid = wb._new_job(self.inv, "compact", "Compact", [], meta={"by": "automatic", "compact": True})
        jd = self.inv / "jobs" / jid
        sc.compact_investigation(self.inv, by="automatic")
        self.assertFalse(sc.last_compaction(self.inv)["retry"])
        jobrun.modify(jd / "job.json", lambda j: j.update(status="done", pid=None, rc=0))
        with mock.patch.object(wb, "INV_ROOT", self.inv.parent), \
                mock.patch.object(sc, "inspect_investigation", return_value={"needs_compaction": True}), \
                mock.patch.object(wb, "_spawn", side_effect=AssertionError("unchanged case was queued")):
            self.assertEqual(wb.compact_idle_tick(), [])

    def test_interrupted_job_is_visible_and_next_job_recovers_its_undo(self):
        def make_job():
            jid = wb._new_job(self.inv, "compact", "Automatic storage compaction", [],
                              meta={"by": "automatic", "compact": True})
            return self.inv / "jobs" / jid

        jd = make_job()
        jobrun.modify(jd / "job.json", lambda j: j.update(status="running", pid=123))
        before = _kind_ex_rows(self.inv)
        with mock.patch.dict(os.environ, VOYAGER_STAGE_FILE=str(jd / "stage.json")), \
                mock.patch.object(sc, "_report_parity_digest", side_effect=[("stable", []), KeyboardInterrupt]):
            with self.assertRaises(KeyboardInterrupt):
                sc.main(["compact", str(self.inv), "--automatic"])
        with mock.patch.object(jobrun, "job_process", return_value=False):
            self.assertEqual(wb.job_status(self.inv, jd.name, tail=0)["status"], "interrupted")
            self.assertLess(_kind_ex_rows(self.inv), before)
            fresh = make_job()
            jobrun.modify(fresh / "job.json", lambda j: j.update(status="running", pid=124))
            seen = []

            def proof(*args, **kwargs):
                seen.append(_kind_ex_rows(self.inv))
                return ("stable", [])

            with mock.patch.dict(os.environ, VOYAGER_STAGE_FILE=str(fresh / "stage.json")), \
                    mock.patch.object(sc, "_report_parity_digest", side_effect=proof):
                self.assertEqual(sc.main(["compact", str(self.inv), "--automatic"]), 0)
        self.assertEqual(seen[0], before)
        self.assertFalse((self.inv / "entities" / sc.UNDO_NAME).exists())
        self.assertTrue(jobrun.read(fresh / "outcome.json")["recovered"])
