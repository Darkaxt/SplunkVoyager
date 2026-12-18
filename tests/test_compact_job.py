"""Visible automatic compaction jobs, safe yields and interrupted-round recovery (synthetic only)."""
import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from contextlib import closing, contextmanager
from pathlib import Path
from unittest import mock

from app.services import workbench as wb
from tests.test_compact_recovery import _kind_ex_rows, _make_inv
from voyager import jobrun, storage_compact as sc, updater


@contextmanager
def _runner(alive):
    """The job's recorded runner is (or is not) running: both the process check and the launch's own rule
    (jobrun.launch_state, which the shown status uses alone)."""
    with mock.patch.object(jobrun, "job_process", return_value=alive),             mock.patch.object(jobrun, "launch_state", return_value="ours" if alive else "gone"):
        yield


class CompactJobTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.inv = _make_inv(Path(temp.name), "corp-case")
        jobrun.write(self.inv / "investigation.json", {"name": "corp case"})

    def _stop_blocked_worker(self, detached):
        import psutil
        # A second writer blocks access to the schema. No SQLite VM progress
        # handler runs during the busy wait. Keep the writer open until the job has exited.
        exited = threading.Event()
        watch = wb.jobs._watch_runner

        def watched(*args):
            try:
                watch(*args)
            finally:
                exited.set()

        with closing(sqlite3.connect(self.inv / "entities" / "mapper.db")) as writer, \
                mock.patch.object(wb.jobs, "_watch_runner", watched), \
                mock.patch.object(wb.core, "INV_ROOT", self.inv.parent):
            writer.execute("BEGIN EXCLUSIVE")
            jd = wb.compaction._spawn_compact(self.inv, automatic=True)
            try:
                until = time.monotonic() + 10
                while True:
                    self.assertFalse(exited.wait(0.05), wb.job_status(self.inv, jd.name))
                    self.assertLess(time.monotonic(), until)
                    pid = jobrun.optional(jd / "job.json").get("pid")
                    if pid and any(Path(f.path) == self.inv / "entities" / "mapper.db"
                                   for child in psutil.Process(pid).children(recursive=True) for f in child.open_files()):
                        break
                self.assertTrue(sc.is_compaction_locked(self.inv))
                if detached:
                    wb._request_compact_yield(jd, wb.compaction.USER_STOP_REASON)
                    wb.compact_idle_tick(recovery_only=True)  # a restarted server inherits the request
                else:
                    wb.stop_job(self.inv.name, jd.name)
                self.assertTrue(exited.wait(7), "Stop is still waiting for the unrelated database writer")
                self.assertFalse(sc.is_compaction_locked(self.inv))
                self.assertTrue(writer.in_transaction)
                self.assertEqual(wb.job_status(self.inv, jd.name)["status"], "stopped")
            finally:
                writer.rollback()
                self.assertTrue(exited.wait(10))
        self.assertEqual(_kind_ex_rows(self.inv), 40)
        self.assertTrue(wb.compaction._user_stopped(self.inv))

    def test_stop_exits_while_another_writer_still_owns_sqlite(self):
        self._stop_blocked_worker(False)

    def test_restart_completes_a_detached_workers_pending_user_stop(self):
        self._stop_blocked_worker(True)

    def _stop_in_round(self, during_prune):
        jid = wb._new_job(self.inv, "compact", "Compact", [], meta={"by": "automatic", "compact": True})
        jd = self.inv / "jobs" / jid
        jobrun.modify(jd / "job.json", lambda j: j.update(status="running", pid=123))
        wb._request_compact_yield(jd, "an update is waiting")
        prune = sc.prune._compact_kind_ex

        def proof(*args, **kwargs):
            if not during_prune:
                wb.stop_job(self.inv.name, jid, d=self.inv)
            return ("stable", [])

        def drop(*args, **kwargs):
            n = prune(*args, **kwargs)
            if during_prune:
                self.assertGreater(n, 0)
                wb.stop_job(self.inv.name, jid, d=self.inv)
            return n

        with mock.patch.dict(os.environ, VOYAGER_STAGE_FILE=str(jd / "stage.json")), \
                mock.patch.object(sc.parity, "_report_parity_digest", side_effect=proof), \
                mock.patch.object(sc.prune, "_compact_kind_ex", side_effect=drop):
            self.assertEqual(sc.main(["compact", str(self.inv), "--automatic"]), 0)
        result = jobrun.read(jd / "outcome.json")
        self.assertEqual((result["status"], result["rounds"], _kind_ex_rows(self.inv)), ("stopped", 0, 40))
        self.assertIn("stopped by you", result["reason"])
        self.assertFalse((self.inv / "entities" / sc.UNDO_NAME).exists())

    def test_stop_during_initial_report_prevents_the_first_round(self):
        self._stop_in_round(False)

    def test_stop_during_uncommitted_pruning_rolls_back(self):
        self._stop_in_round(True)

    def test_stop_during_the_report_check_after_a_round_undoes_that_round(self):
        # the check after a committed round rebuilds the whole report (hours on a large case): a Stop must end it at
        # its next window or stage boundary, and the round it could not prove is undone, never left half-checked
        jid = wb._new_job(self.inv, "compact", "Compact", [], meta={"by": "automatic", "compact": True})
        jd = self.inv / "jobs" / jid
        jobrun.modify(jd / "job.json", lambda j: j.update(status="running", pid=123))
        calls = []

        def proof(ed, errors=None, memo=None, *, phase="", check=None):
            calls.append(phase)
            if phase.startswith("report check after round"):
                wb.stop_job(self.inv.name, jid, d=self.inv)
                if check:                        # the report's next window or stage boundary
                    check(force=True)
            return ("stable", [])

        with mock.patch.dict(os.environ, VOYAGER_STAGE_FILE=str(jd / "stage.json")), \
                mock.patch.object(sc.parity, "_report_parity_digest", side_effect=proof):
            self.assertEqual(sc.main(["compact", str(self.inv), "--automatic"]), 0)
        result = jobrun.read(jd / "outcome.json")
        self.assertEqual(calls[:2], ["report check before pruning", "report check after round 1"])
        self.assertEqual((result["status"], result["rounds"], _kind_ex_rows(self.inv)), ("stopped", 0, 40))
        self.assertIn("stopped by you", result["reason"])
        self.assertFalse((self.inv / "entities" / sc.UNDO_NAME).exists())
        self.assertFalse(sc.recovery._recovery_status(self.inv / "entities")[0])

    def test_stop_during_queue_revokes_launch_and_stale_idle_candidate(self):
        jid = wb._new_job(self.inv, "compact", "Compact", [], meta={"by": "automatic", "compact": True})
        wb.stop_job(self.inv.name, jid, d=self.inv)
        self.assertEqual(wb.job_status(self.inv, jid, tail=0)["status"], "stopped")
        with mock.patch.object(wb.jobs, "_spawn", side_effect=AssertionError("restarted after Stop")):
            self.assertTrue(wb.compaction._compact_job(self.inv, None, None)["busy"])

    def test_stop_during_compaction_allows_only_the_confirmed_stage_after_exit(self):
        from tests.test_storage_auto_guard import _export_run, _stage
        nd = _export_run(self.inv)
        stage = _stage(nd)
        jid = wb._new_job(self.inv, "compact", "Compact", [], meta={"by": "automatic", "compact": True})
        jd = self.inv / "jobs" / jid
        jobrun.modify(jd / "job.json", lambda j: j.update(status="running", pid=123))
        slug = self.inv.name
        with mock.patch.object(wb.core, "inv_dir", return_value=self.inv), _runner(True):
            info = wb.storage_info(slug, summary=True)
            self.assertEqual(info.get("stop_compact"), jid)
            stamp = info["conversion_runs"][0]["discard_preview"]["stamp"]
            wb.stop_job(slug, jid)
            self.assertTrue(wb.job_status(self.inv, jid, tail=0)["stop_requested"])
            with self.assertRaises(RuntimeError):
                wb.discard_convert_stage(slug, nd.name, stamp=stamp)
            self.assertTrue((stage / "stream.db").exists())
            jobrun.modify(jd / "job.json", lambda j: j.update(status="stopped", pid=None))
            with (stage / "stream.db").open("ab") as f:
                f.write(b"new work")
            with self.assertRaisesRegex(RuntimeError, "changed"):
                wb.discard_convert_stage(slug, nd.name, stamp=stamp)
            self.assertTrue((stage / "stream.db").exists())
            sc.clear_inspection_cache()
            fresh = wb.storage_info(slug, summary=True)["conversion_runs"][0]["discard_preview"]["stamp"]
            self.assertTrue(wb.discard_convert_stage(slug, nd.name, stamp=fresh)["ok"])
            self.assertFalse(stage.exists())
            self.assertTrue((nd / "export" / "part-0001.jsonl").is_file())

    def test_auto_pass_lists_compaction_and_stops_after_a_proven_round(self):
        seen = []

        def spawn(jd):
            job = jobrun.read(jd / "job.json")
            self.assertEqual(job["meta"], {"compact": True, "by": "automatic"})
            self.assertEqual(job["kind"], "compact")
            self.assertEqual(job["steps"][0]["argv"][-1], "--automatic")
            jobrun.modify(jd / "job.json", lambda j: j.update(status="running", pid=123, step_started=1))
            wb._request_compact_yield(jd, "an update is waiting")

            def proof(*args, **kwargs):
                st = wb.job_status(self.inv, jd.name, tail=0)
                seen.append(st["stage"]["stage"])
                if st["stage"]["stage"] == "report check after round 1":
                    wb.stop_job(self.inv.name, jd.name, d=self.inv)
                    self.assertEqual(wb.job_status(self.inv, jd.name, tail=0)["yield_reason"], "stopped by you")
                return ("stable", [])

            with mock.patch.dict(os.environ, VOYAGER_STAGE_FILE=str(jd / "stage.json")), \
                    mock.patch.object(sc.prune, "_round_budget", return_value=1), \
                    mock.patch.object(sc.parity, "_report_parity_digest", side_effect=proof):
                self.assertEqual(sc.main(["compact", str(self.inv), "--automatic"]), 0)
            jobrun.modify(jd / "job.json", lambda j: j.update(status="done", pid=None, rc=0))

        with mock.patch.object(wb.core, "INV_ROOT", self.inv.parent), mock.patch.object(wb.jobs, "_spawn", side_effect=spawn), \
                _runner(True), \
                mock.patch.object(wb.compaction, "_idle_estimate", return_value={"needs_compaction": True}):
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

    def test_detached_archive_does_not_hold_or_receive_an_update_stop(self):
        jid = wb._new_job(self.inv, "compact", "Compact", [], meta={"by": "Archive", "compact": True})
        jd = self.inv / "jobs" / jid
        jobrun.modify(jd / "job.json", lambda j: j.update(status="running", pid=123))
        updater.holding.set()
        self.addCleanup(updater.holding.clear)
        with mock.patch.object(wb.core, "INV_ROOT", self.inv.parent), _runner(True), \
                mock.patch.object(sc, "is_compaction_locked", return_value=True):
            self.assertFalse(wb.compaction_running())
            self.assertFalse((jd / "yield.json").exists())
            jobrun.modify(jd / "job.json", lambda j: j.update(status="done", pid=None))
            self.assertTrue(wb.compaction_running())  # unknown lock holder still protected

    def test_detached_job_holds_update_and_requests_a_safe_yield(self):
        jid = wb._new_job(self.inv, "compact", "Compact", [], meta={"by": "automatic", "compact": True})
        jd = self.inv / "jobs" / jid
        jobrun.modify(jd / "job.json", lambda j: j.update(status="running", pid=123))
        updater.holding.set()
        self.addCleanup(updater.holding.clear)
        with mock.patch.object(wb.core, "INV_ROOT", self.inv.parent), _runner(True):
            self.assertTrue(wb.compaction_running())
        self.assertEqual(jobrun.read(jd / "yield.json"), {"reason": "an update is waiting"})

    def test_terminal_automatic_result_ignores_runner_history_changes(self):
        jid = wb._new_job(self.inv, "compact", "Compact", [], meta={"by": "automatic", "compact": True})
        jd = self.inv / "jobs" / jid
        sc.compact_investigation(self.inv, by="automatic")
        self.assertFalse(sc.last_compaction(self.inv)["retry"])
        jobrun.modify(jd / "job.json", lambda j: j.update(status="done", pid=None, rc=0))
        with mock.patch.object(wb.core, "INV_ROOT", self.inv.parent), \
                mock.patch.object(wb.compaction, "_idle_estimate", return_value={"needs_compaction": True}), \
                mock.patch.object(wb.jobs, "_spawn", side_effect=AssertionError("unchanged case was queued")):
            self.assertEqual(wb.compact_idle_tick(), [])

    def test_update_during_inspection_allows_one_proven_round(self):
        def inspect(*_args, **_kwargs):
            updater.holding.set()
            return {"needs_compaction": True}

        def spawn(jd):
            jobrun.modify(jd / "job.json", lambda j: j.update(status="running", pid=123))
            self.assertTrue(wb.compaction_running())

        def wait(_seconds):
            (jd,) = (self.inv / "jobs").iterdir()
            with mock.patch.dict(os.environ, VOYAGER_STAGE_FILE=str(jd / "stage.json")), \
                    mock.patch.object(sc.prune, "_round_budget", return_value=1), \
                    mock.patch.object(sc.parity, "_report_parity_digest", return_value=("stable", [])):
                self.assertEqual(sc.main(["compact", str(self.inv), "--automatic"]), 0)
            jobrun.modify(jd / "job.json", lambda j: j.update(status="done", pid=None, rc=0))
            return False

        self.addCleanup(updater.holding.clear)
        stop = mock.Mock()
        stop.is_set.return_value = False
        stop.wait.side_effect = wait
        with mock.patch.object(wb.core, "INV_ROOT", self.inv.parent), mock.patch.object(wb.jobs, "_spawn", side_effect=spawn), \
                _runner(True), \
                mock.patch.object(wb.compaction, "_idle_estimate", side_effect=inspect):
            (result,) = wb.compact_idle_tick(stop)
        self.assertEqual(result["rounds"], 1, result)
        self.assertEqual(result["status"], "stopped")
        self.assertIn("an update is waiting", result["reason"])

    def test_update_yields_after_one_legacy_import_not_the_whole_batch(self):
        raw = self.inv / "entities" / "seeds" / "01_alice" / "raw"
        for name in ("one", "two"):
            folder = raw / f"app__{name}"
            folder.mkdir()
            (folder / "node.json").write_text(json.dumps({"index": "app", "sourcetype": f"app:{name}"}), encoding="utf-8")
            (folder / "part-0001.jsonl").write_text(json.dumps({"_time": "2026-12-10T10:00:00Z",
                                                               "_raw": "user=alice ok"}) + "\n", encoding="utf-8")
        jid = wb._new_job(self.inv, "compact", "Compact", [], meta={"by": "automatic", "compact": True})
        jd = self.inv / "jobs" / jid
        wb._request_compact_yield(jd, "an update is waiting")
        with mock.patch.dict(os.environ, VOYAGER_STAGE_FILE=str(jd / "stage.json")):
            self.assertEqual(sc.main(["compact", str(self.inv), "--automatic"]), 0)
        with closing(sqlite3.connect(self.inv / "entities" / "mapper.db")) as con:
            self.assertEqual(con.execute("SELECT count(*) FROM legacy_import").fetchone()[0], 1)
        self.assertEqual(jobrun.read(jd / "outcome.json")["status"], "stopped")

    def _interrupt_compact(self):
        argv = [wb.PY, "-m", "voyager.storage_compact", "compact", str(self.inv), "--automatic"]
        jid = wb._new_job(self.inv, "compact", "Automatic storage compaction",
                          [{"name": "Compact storage", "argv": argv}], meta={"by": "automatic", "compact": True})
        jd = self.inv / "jobs" / jid
        jobrun.modify(jd / "job.json", lambda j: j.update(status="running", pid=123))
        with mock.patch.dict(os.environ, VOYAGER_STAGE_FILE=str(jd / "stage.json")), \
                mock.patch.object(sc.parity, "_report_parity_digest", side_effect=[("stable", []), KeyboardInterrupt]):
            with self.assertRaises(KeyboardInterrupt):
                sc.main(argv[3:])
        self.assertEqual(_kind_ex_rows(self.inv), 8)
        return jd

    def _run_compact_step(self, jd):
        argv = jobrun.read(jd / "job.json")["steps"][0]["argv"]
        with mock.patch.dict(os.environ, VOYAGER_STAGE_FILE=str(jd / "stage.json")), \
                mock.patch.object(sc.parity, "_report_parity_digest", side_effect=AssertionError("recovery repruned")):
            self.assertEqual(sc.main(argv[3:]), 0)
        status = jobrun.read(jd / "outcome.json")["status"]
        jobrun.modify(jd / "job.json", lambda j: j.update(status=status, pid=None, rc=0))

    def test_idle_recovers_after_resume_is_stopped_while_queued(self):
        owner = self._interrupt_compact()
        slug = self.inv.name
        with mock.patch.object(wb.core, "INV_ROOT", self.inv.parent), mock.patch.object(wb.core, "inv_dir", return_value=self.inv), \
                _runner(False), mock.patch.object(wb.jobs, "_spawn") as spawn:
            resumed = wb.start_job(slug, owner.name)
            self.assertNotEqual(resumed, owner.name)
            spawn.assert_called_once_with(self.inv / "jobs" / resumed)
            self.assertEqual(wb.job_status(self.inv, resumed)["status"], "queued")
            wb.stop_job(slug, resumed)
            self._run_compact_step(self.inv / "jobs" / resumed)
            self.assertEqual(wb.job_status(self.inv, resumed)["status"], "stopped")
            self.assertEqual(_kind_ex_rows(self.inv), 8)
            spawn.side_effect = self._run_compact_step
            results = wb.compact_idle_tick(recovery_only=True)
        self.assertEqual(_kind_ex_rows(self.inv), 40, results)
        self.assertTrue(results[0]["recovered"])
        self.assertTrue(wb.job_status(self.inv, owner.name)["recovered"])

    def test_stopped_owner_cannot_be_deleted_while_undo_is_pending(self):
        owner = self._interrupt_compact()
        for status in ("stopped", "failed"):
            with self.subTest(status=status), mock.patch.object(wb.core, "inv_dir", return_value=self.inv):
                jobrun.modify(owner / "job.json", lambda j: j.update(status=status, pid=None))
                jobrun.write(owner / "outcome.json", {"status": status})
                self.assertEqual(sc.interrupted_undo(self.inv), owner)
                with self.assertRaisesRegex(RuntimeError, "undo|recover"):
                    wb.delete_job(self.inv.name, owner.name)
        (self.inv / "entities" / sc.UNDO_REASON).write_text("restore conflict\n", encoding="utf-8")
        self.assertIsNone(sc.interrupted_undo(self.inv))
        with mock.patch.object(wb.core, "inv_dir", return_value=self.inv):
            with self.assertRaisesRegex(RuntimeError, "undo|recover"):
                wb.delete_job(self.inv.name, owner.name)
        self.assertTrue((owner / "job.json").is_file())

    def test_interrupted_job_is_visible_and_next_job_recovers_its_undo(self):
        before = _kind_ex_rows(self.inv)
        jd = self._interrupt_compact()
        with _runner(False):
            self.assertEqual(wb.job_status(self.inv, jd.name, tail=0)["status"], "interrupted")
            self.assertEqual(_kind_ex_rows(self.inv), 8)
            with mock.patch.object(wb.core, "inv_dir", return_value=self.inv):
                try:
                    wb.resolve_compact_recovery(self.inv.name, "keep")
                except RuntimeError:
                    pass
                self.assertTrue((self.inv / "entities" / sc.UNDO_NAME).is_file(),
                                "Keep discarded the only undo with only 8 of 40 examples left")
                info = wb.storage_info(self.inv.name)
                self.assertTrue(info["interrupted_recovery"])
                self.assertFalse(info["recovery_pending"])
            def spawn(fresh):
                self.assertIn("--recover-only", jobrun.read(fresh / "job.json")["steps"][0]["argv"])
                with mock.patch.dict(os.environ, VOYAGER_STAGE_FILE=str(fresh / "stage.json")), \
                        mock.patch.object(sc.parity, "_report_parity_digest", side_effect=AssertionError("recovery repruned")):
                    self.assertEqual(sc.main(["compact", str(self.inv), "--automatic", "--recover-only"]), 0)
                jobrun.modify(fresh / "job.json", lambda j: j.update(status="done", pid=None, rc=0))

            with mock.patch.object(wb.core, "INV_ROOT", self.inv.parent), mock.patch.object(wb.jobs, "_spawn", side_effect=spawn):
                (outcome,) = wb.compact_idle_tick(recovery_only=True)
        self.assertEqual(_kind_ex_rows(self.inv), before)
        self.assertFalse((self.inv / "entities" / sc.UNDO_NAME).exists())
        self.assertTrue(outcome["recovered"])
        self.assertTrue(wb.job_status(self.inv, jd.name, tail=0)["recovered"])
