"""The job runner's lock: one runner per job.  (Moved from tests/test_voyager.py, Stage 8 T1.)"""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))



class JobLockTest(unittest.TestCase):
    def test_stale_lock_with_a_reused_process_number(self):
        """After a restart the number in a lock can belong to an unrelated process: the lock is taken over,
        and Stop does not terminate that process."""
        import jobrun
        from app.services import workbench as wb
        with tempfile.TemporaryDirectory() as d:
            jd = Path(d, "jobs", "entities-1")
            jd.mkdir(parents=True)
            (jd / "job.json").write_text(json.dumps({"id": "entities-1", "status": "queued", "steps": []}))
            other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])   # alive, not a job runner
            try:
                Path(d, ".entities.lock").write_text(f"{other.pid} entities-0")
                j = jobrun.Job(jd)
                t = time.time()
                j.acquire("entities")
                self.assertLess(time.time() - t, 3)
                self.assertEqual(Path(d, ".entities.lock").read_text(), f"{os.getpid()} entities-1")
                j.release()
                self.assertEqual(Path(d, ".entities.lock").read_text(), "")   # the file stays, unlocked
                self.assertFalse(jobrun.job_process(other.pid))
                self.assertFalse(wb._alive(other.pid, "entities-0"))
                # a job record pointing at that process: shown as interrupted, and Stop leaves the process alone
                inv = Path(d)
                (jd / "job.json").write_text(json.dumps({"id": "entities-1", "status": "running", "pid": other.pid, "steps": []}))
                self.assertEqual(wb.job_status(inv, "entities-1", tail=0)["status"], "interrupted")
                with unittest.mock.patch.object(wb.core, "inv_dir", return_value=inv):
                    wb.stop_job("x", "entities-1")
                self.assertIsNone(other.poll())                # still running
                self.assertEqual(json.loads((jd / "job.json").read_text())["status"], "stopped")
            finally:
                other.kill()
                other.wait()
                if "j" in locals():
                    j.log.close()       # the runner's log stays open for its whole life; close it before cleanup


if __name__ == "__main__":
    unittest.main()
