"""Job state files and stores under concurrent use and failures (maturation R4, R5, R6, R8)."""
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import jobrun  # noqa: E402


class JobFileTest(unittest.TestCase):
    def test_concurrent_changes_are_all_kept(self):
        """R4: the runner and the web app change job.json at once; no update is lost."""
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "job.json")
            jobrun.write(p, {"a": 0, "b": 0})

            def bump(k):
                for _ in range(40):
                    jobrun.modify(p, lambda j: j.update({k: j[k] + 1}))
            ts = [threading.Thread(target=bump, args=(k,)) for k in ("a", "b", "a", "b")]
            for t in ts:
                t.start()
            for t in ts:
                t.join()
            self.assertEqual(jobrun.read(p), {"a": 80, "b": 80})
            self.assertFalse(Path(d, "job.json.lock").exists())

    def test_lock_left_by_a_killed_process_is_taken_over(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "job.json")
            jobrun.write(p, {"n": 1})
            lock = Path(d, "job.json.lock")
            lock.write_text("")
            old = time.time() - jobrun.LOCK_STALE_S - 5
            os.utime(lock, (old, old))
            t = time.time()
            jobrun.modify(p, lambda j: j.update(n=2))
            self.assertLess(time.time() - t, 2)
            self.assertEqual(jobrun.read(p)["n"], 2)

    def test_write_never_falls_back_to_writing_in_place(self):
        """R8: a file that stays in use makes the write fail; the old content stays whole."""
        from app.services import workbench as wb
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "x.json")
            p.write_text('{"old": true}', encoding="utf-8")
            with unittest.mock.patch("os.replace", side_effect=PermissionError("in use")), \
                    unittest.mock.patch("time.sleep"):
                with self.assertRaises(PermissionError):
                    wb._write(p, {"new": True})
                with self.assertRaises(PermissionError):
                    jobrun.write(p, {"new": True})
            self.assertEqual(json.loads(p.read_text(encoding="utf-8")), {"old": True})
            self.assertEqual(sorted(x.name for x in Path(d).iterdir()), ["x.json"])

    def test_read_of_a_broken_file_does_not_sleep_long(self):
        from app.services import workbench as wb
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "x.json")
            p.write_text("{half", encoding="utf-8")
            t = time.time()
            self.assertEqual(wb._read(p, "default"), "default")
            self.assertLess(time.time() - t, 0.5)


class StopJobTest(unittest.TestCase):
    def test_stop_releases_locks_and_logs(self):
        """R5: on Windows terminate() is a hard kill; the web app removes the runner's lock and logs the stop."""
        from app.services import workbench as wb
        with tempfile.TemporaryDirectory() as d:
            inv = Path(d)
            jd = inv / "jobs" / "entities-7"
            jd.mkdir(parents=True)
            # looks like a runner of this job to the process check (command line names jobrun.py and the job)
            runner = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)", "jobrun.py", "entities-7"])
            try:
                jobrun.write(jd / "job.json", {"id": "entities-7", "status": "running", "pid": runner.pid, "steps": []})
                (inv / ".entities.lock").write_text(f"{runner.pid} entities-7")
                (inv / ".other.lock").write_text("1 someone-else")
                with unittest.mock.patch.object(wb, "inv_dir", return_value=inv):
                    wb.stop_job("x", "entities-7")
                runner.wait(timeout=15)
                self.assertFalse((inv / ".entities.lock").exists())
                self.assertTrue((inv / ".other.lock").exists())
                self.assertEqual(jobrun.read(jd / "job.json")["status"], "stopped")
                self.assertIn("Stopped.", (jd / "log.txt").read_text(encoding="utf-8"))
            finally:
                runner.kill()
                runner.wait()


class StoreUpdateTest(unittest.TestCase):
    def test_failed_update_leaves_the_store_as_it_was(self):
        """R6: the update works on a copy; a failure in the middle changes nothing."""
        import attack_store
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "attack.db")
            db = sqlite3.connect(p)
            db.execute("CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT)")
            db.execute("INSERT INTO meta VALUES ('store', '{}')")
            db.commit()
            db.close()
            before = p.read_bytes()
            with unittest.mock.patch.object(attack_store, "resources", side_effect=RuntimeError("killed")):
                with self.assertRaises(RuntimeError):
                    attack_store.update(p, log=lambda m: None)
            self.assertEqual(p.read_bytes(), before)
            self.assertEqual([x.name for x in Path(d).iterdir()], ["attack.db"])

    def test_update_replaces_the_store(self):
        import attack_store
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "attack.db")
            db = sqlite3.connect(p)
            db.execute("CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT)")
            db.commit()
            db.close()
            noop = lambda db, log: None  # noqa: E731
            with unittest.mock.patch.multiple(attack_store, resources=noop, groupings=noop, ring=noop):
                attack_store.update(p, log=lambda m: None)
            self.assertTrue(attack_store.has_ring(p))
            self.assertEqual([x.name for x in Path(d).iterdir()], ["attack.db"])


if __name__ == "__main__":
    unittest.main()
