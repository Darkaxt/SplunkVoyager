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

ROOT = Path(__file__).resolve().parent.parent


def hold_lock(lock_files, *extra_argv):
    """A process holding jobrun's locks on lock_files ('|'-separated) until killed; returns once they are taken."""
    code = ("import os, sys, time; sys.path.insert(0, sys.argv[1]); import jobrun; "
            "fds = [os.open(f, os.O_CREAT | os.O_RDWR) for f in sys.argv[2].split('|')]; "
            "assert all(jobrun._try_lock(fd) for fd in fds); print('held', flush=True); time.sleep(120)")
    p = subprocess.Popen([sys.executable, "-c", code, str(ROOT), lock_files, *extra_argv],
                         stdout=subprocess.PIPE, text=True)
    assert p.stdout.readline().strip() == "held"
    return p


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
            with jobrun.locked(p, timeout=0.5):     # and the lock is free again
                pass

    def test_lock_of_a_killed_process_is_free_at_once(self):
        """The lock is the holder's open file: killing the holder frees it, with nothing stale to break."""
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "job.json")
            jobrun.write(p, {"n": 1})
            holder = hold_lock(str(p) + ".lock")
            try:
                with self.assertRaises(TimeoutError):          # held by a live process: waited for
                    with jobrun.locked(p, timeout=0.3):
                        pass
                holder.kill()
                holder.wait()
                t = time.time()
                jobrun.modify(p, lambda j: j.update(n=2))
                self.assertLess(time.time() - t, 2)
                self.assertEqual(jobrun.read(p)["n"], 2)
            finally:
                holder.kill()
                holder.wait()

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
        """R5: on Windows terminate() is a hard kill. A runner killed while it holds its investigation lock and
        is in the middle of a job.json change leaves neither lock held, and the stop is logged."""
        from app.services import workbench as wb
        with tempfile.TemporaryDirectory() as d:
            inv = Path(d)
            jd = inv / "jobs" / "entities-7"
            jd.mkdir(parents=True)
            jobrun.write(jd / "job.json", {"id": "entities-7", "status": "running", "steps": []})
            # looks like a runner of this job to the process check (command line names jobrun.py and the job)
            runner = hold_lock(f"{inv / '.entities.lock'}|{jd / 'job.json.lock'}", "jobrun.py", "entities-7")
            try:
                j = jobrun.read(jd / "job.json")
                j["pid"] = runner.pid
                jobrun.write(jd / "job.json", j)
                t = time.time()
                with unittest.mock.patch.object(wb.core, "inv_dir", return_value=inv):
                    wb.stop_job("x", "entities-7")
                self.assertLess(time.time() - t, 15)        # no wait for a lock the killed runner held
                runner.wait(timeout=15)
                self.assertEqual(jobrun.read(jd / "job.json")["status"], "stopped")
                self.assertIn("Stopped.", (jd / "log.txt").read_text(encoding="utf-8"))
            finally:
                runner.kill()
                runner.wait()

    def test_next_job_takes_the_lock_of_a_stopped_one(self):
        with tempfile.TemporaryDirectory() as d:
            inv = Path(d)
            (inv / "jobs" / "entities-8").mkdir(parents=True)
            jobrun.write(inv / "jobs" / "entities-8" / "job.json", {"id": "entities-8", "status": "queued", "steps": []})
            runner = hold_lock(str(inv / ".entities.lock"))
            runner.kill()
            runner.wait()
            j = jobrun.Job(inv / "jobs" / "entities-8")
            try:
                t = time.time()
                j.acquire("entities")
                self.assertLess(time.time() - t, 3)
                self.assertNotIn("Waiting", (inv / "jobs" / "entities-8" / "log.txt").read_text(encoding="utf-8"))
                self.assertEqual((inv / ".entities.lock").read_text(), f"{os.getpid()} entities-8")
                j.release()
                self.assertEqual((inv / ".entities.lock").read_text(), "")
            finally:
                j.release()
                j.log.close()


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
