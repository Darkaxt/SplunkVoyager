"""Unit tests for voyager.keep_awake, jobrun integration, settings toggle, and health/TUI visibility."""
import json
import sqlite3
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from voyager import health, jobrun, keep_awake, voyager_settings  # noqa: E402


class KeepAwakeUnitTest(unittest.TestCase):
    def test_hold_acquires_and_releases_on_normal_and_error_exit(self):
        calls = []
        with mock.patch.object(keep_awake, "set_execution_state", side_effect=lambda f: calls.append(f) or True):
            with keep_awake.hold(display=True, enabled=True) as held:
                self.assertTrue(held)
            self.assertEqual(calls, [keep_awake.ACTIVE_FLAGS, keep_awake.IDLE_FLAGS])

        calls.clear()
        with mock.patch.object(keep_awake, "set_execution_state", side_effect=lambda f: calls.append(f) or True):
            with self.assertRaises(RuntimeError):
                with keep_awake.hold(display=False, enabled=True):
                    raise RuntimeError("boom")
            self.assertEqual(calls, [keep_awake.SYSTEM_ONLY_FLAGS, keep_awake.IDLE_FLAGS])

        calls.clear()
        with mock.patch.object(keep_awake, "set_execution_state", side_effect=lambda f: calls.append(f) or True):
            with keep_awake.hold(display=True, enabled=False) as held:
                self.assertFalse(held)
            self.assertEqual(calls, [])

    def test_nested_splunk_export_release_does_not_drop_outer_hold(self):
        from voyager import splunk_export
        calls = []
        with (
            mock.patch.object(keep_awake, "is_enabled", return_value=True),
            mock.patch.object(keep_awake, "set_execution_state", side_effect=lambda f: calls.append(f) or True),
        ):
            splunk_export.keep_awake(True)       # outer (e.g. profiler.main)
            splunk_export.keep_awake(True)       # inner (e.g. splunk_export.run)
            splunk_export.keep_awake(False)      # inner finishes: must NOT clear OS state yet
            self.assertNotIn(keep_awake.IDLE_FLAGS, calls)
            splunk_export.keep_awake(False)      # outer finishes: now clears OS state
            self.assertEqual(calls[-1], keep_awake.IDLE_FLAGS)

    def test_count_active_jobs_across_investigations_profiler_db_and_tasks(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            inv_root = root / "investigations"
            src_dir = root / "sources"
            db_path = root / "voyager.db"

            # Investigation jobs: 1 live running, 1 queued, 1 done, 1 stale dead PID
            def write_job(base, jid, payload):
                d = base / "jobs" / jid
                d.mkdir(parents=True, exist_ok=True)
                (d / "job.json").write_text(json.dumps(payload), encoding="utf-8")

            write_job(inv_root / "case-a", "job-live", {"status": "running", "pid": 1111})
            write_job(inv_root / "case-a", "job-queued", {"status": "queued"})
            write_job(inv_root / "case-a", "job-done", {"status": "done", "pid": 1111})
            write_job(inv_root / "case-b", "job-stale", {"status": "running", "pid": 9999})
            # Profiler job: 1 live running
            write_job(src_dir, "profiler-1", {"status": "running", "pid": 2222})

            # SQLite query_executions: 1 running, 1 pending, 1 completed
            conn = sqlite3.connect(str(db_path))
            conn.execute("CREATE TABLE query_executions (id INTEGER PRIMARY KEY, status TEXT)")
            conn.executemany(
                "INSERT INTO query_executions (status) VALUES (?)",
                [("running",), ("pending",), ("completed",), ("failed",)],
            )
            conn.commit()
            conn.close()

            live_pids = {1111, 2222}
            with mock.patch.object(jobrun, "job_process", side_effect=lambda pid, jid=None: int(pid) in live_pids):
                c1 = keep_awake.count_active_jobs(inv_root, src_dir, db_path)
                self.assertEqual(c1, {"jobs": 2, "profiler": 1, "queries": 2, "in_process": 0, "total": 5})

                with keep_awake.track_task("report-refresher"):
                    c2 = keep_awake.count_active_jobs(inv_root, src_dir, db_path)
                    self.assertEqual(c2["in_process"], 1)
                    self.assertEqual(c2["total"], 6)
                self.assertEqual(keep_awake.in_process_count(), 0)

    def test_monitor_transitions_and_releases_on_idle_disable_and_stop(self):
        calls = []
        logs = []
        ht = health.HealthTracker()
        counts = {"jobs": 0, "profiler": 0, "queries": 0, "in_process": 0, "total": 0}
        enabled = [True]

        mon = keep_awake.KeepAwakeMonitor(interval=1.0, log=logs.append, health_tracker=ht)
        with (
            mock.patch.object(keep_awake, "set_execution_state", side_effect=lambda f: calls.append(f) or True),
            mock.patch.object(keep_awake, "is_supported", return_value=True),
            mock.patch.object(keep_awake, "is_enabled", side_effect=lambda: enabled[0]),
            mock.patch.object(keep_awake, "count_active_jobs", side_effect=lambda *a: dict(counts)),
        ):
            # Idle initially -> no OS calls
            st = mon.poll_once()
            self.assertFalse(st["active"])
            self.assertEqual(calls, [])
            self.assertEqual(ht.snapshot()["keep_awake"]["active"], False)

            # Job starts -> acquires awake state
            counts["jobs"] = 1
            counts["total"] = 1
            st = mon.poll_once()
            self.assertTrue(st["active"])
            self.assertTrue(st["holding"])
            self.assertEqual(calls, [keep_awake.ACTIVE_FLAGS])
            self.assertEqual(ht.snapshot()["keep_awake"]["total"], 1)

            # Disabled in Settings mid-job -> releases immediately
            enabled[0] = False
            st = mon.poll_once()
            self.assertFalse(st["active"])
            self.assertEqual(calls[-1], keep_awake.IDLE_FLAGS)

            # Re-enabled -> re-acquires, then jobs finish -> releases
            enabled[0] = True
            mon.poll_once()
            self.assertEqual(calls[-1], keep_awake.ACTIVE_FLAGS)
            counts["jobs"] = 0
            counts["total"] = 0
            mon.poll_once()
            self.assertFalse(mon.active)
            self.assertEqual(calls[-1], keep_awake.IDLE_FLAGS)

            # Stop event while active -> releases in finally
            counts["jobs"] = 1
            counts["total"] = 1
            stop = threading.Event()

            def stop_soon():
                stop.set()

            calls.clear()
            with mock.patch.object(stop, "wait", side_effect=lambda _t: (stop_soon(), True)[1]):
                mon.run(stop)
            self.assertEqual(calls, [keep_awake.ACTIVE_FLAGS, keep_awake.IDLE_FLAGS])
            self.assertFalse(mon.active)

    def test_jobrun_holds_and_releases_awake_around_steps(self):
        with tempfile.TemporaryDirectory() as td:
            jd = Path(td) / "job1"
            jd.mkdir()
            (jd / "job.json").write_text(json.dumps({
                "id": "job1", "kind": "test", "title": "Quick", "status": "queued", "step": 0,
                "steps": [{"name": "ok", "argv": ["{python}", "-c", "print('hi')"]}],
            }), encoding="utf-8")

            calls = []
            job = jobrun.Job(jd)
            try:
                with (
                    mock.patch.object(keep_awake, "is_enabled", return_value=True),
                    mock.patch.object(keep_awake, "set_execution_state", side_effect=lambda f: calls.append(f) or True),
                ):
                    rc = job.run()
            finally:
                job.log.close()
            self.assertEqual(rc, 0)
            self.assertGreaterEqual(len(calls), 2)
            self.assertEqual(calls[0], keep_awake.ACTIVE_FLAGS)
            self.assertEqual(calls[-1], keep_awake.IDLE_FLAGS)

    def test_terminal_ui_renders_keep_awake_status(self):
        from monitors.terminal_ui import TerminalUI

        class FakeScreen:
            def __init__(self):
                self.lines = []

            def addstr(self, y, x, text, *attr):
                self.lines.append(str(text))

        ui = TerminalUI.__new__(TerminalUI)
        ui.max_x = 140
        for ka, expected in (
            ({"enabled": True, "active": True, "total": 2}, "Awake: ON (2 jobs)"),
            ({"enabled": True, "active": False, "total": 0}, "Awake: idle"),
            ({"enabled": False, "active": False, "total": 0}, "Awake: off"),
        ):
            ui.screen = FakeScreen()
            ui.stability = {"status": "HEALTHY", "web_thread_alive": True, "probe_ok": True,
                            "probe_ms": 5.0, "in_flight": 0, "max_threads": 24, "peak_in_flight": 1,
                            "slow_requests": 0, "http_5xx": 0, "db_locks": 0, "issues": [], "keep_awake": ka}
            with mock.patch("monitors.terminal_ui.curses.color_pair", return_value=0):
                ui._render_stability(0, 0)
            self.assertIn(expected, " ".join(ui.screen.lines))

    def test_settings_default_and_persistence_for_keep_awake(self):
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "settings.json"
            with mock.patch.object(voyager_settings, "SETTINGS_PATH", sp):
                self.assertTrue(voyager_settings.load()["keep_awake"])
                saved = voyager_settings.save({"keep_awake": False})
                self.assertFalse(saved["keep_awake"])
                self.assertFalse(voyager_settings.load()["keep_awake"])
                saved2 = voyager_settings.save({"keep_awake": True})
                self.assertTrue(saved2["keep_awake"])


if __name__ == "__main__":
    unittest.main()
