"""updater.py against a throwaway remote.  (Moved from tests/test_voyager.py, Stage 8 T1.)"""
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))



class UpdaterTest(unittest.TestCase):
    """updater.py against a throwaway remote: update, local-edit guard, rollback and skip."""

    def git(self, cwd, *a):
        return subprocess.run(["git", "-C", str(cwd), "-c", "user.name=t", "-c", "user.email=t@t", *a],
                              capture_output=True, text=True, check=True).stdout.strip()

    def test_update_cycle(self):
        import importlib.util
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            src = t / "src"
            src.mkdir()
            (src / "voyager").mkdir()
            (src / "voyager" / "updater.py").write_text((ROOT / "voyager" / "updater.py").read_text())
            (src / "requirements.lock").write_text("")     # empty lock: no install
            self.git(src, "init", "-q", "-b", "main")
            self.git(src, "add", "-A")
            self.git(src, "commit", "-qm", "one")
            subprocess.run(["git", "clone", "-q", "--bare", str(src), str(t / "remote.git")], check=True)
            subprocess.run(["git", "clone", "-q", str(t / "remote.git"), str(t / "inst")], check=True)
            subprocess.run(["git", "clone", "-q", str(t / "remote.git"), str(t / "dev")], check=True)
            spec = importlib.util.spec_from_file_location("updater_t", t / "inst" / "voyager" / "updater.py")
            up = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(up)
            self.assertEqual(up.check(), 0)
            (t / "dev" / "f.txt").write_text("two")
            self.git(t / "dev", "add", "-A"); self.git(t / "dev", "commit", "-qm", "two"); self.git(t / "dev", "push", "-q")
            self.assertEqual(up.check(), 1)
            self.assertIsNone(up.status["blocked"])
            (t / "inst" / "voyager" / "updater.py").write_text((t / "inst" / "voyager" / "updater.py").read_text() + "\n# local edit\n")
            up.check()
            self.assertIn("edited locally", up.status["blocked"])
            self.assertFalse(up.apply(log=lambda m: None))
            self.git(t / "inst", "checkout", "-q", "voyager/updater.py")
            self.assertTrue(up.apply(log=lambda m: None))
            self.assertEqual((t / "inst" / "f.txt").read_text(), "two")
            self.assertTrue(up.rollback(log=lambda m: None))        # as if the new version had not started
            self.assertFalse((t / "inst" / "f.txt").exists())
            up.check()
            self.assertIn("rolled back", up.status["blocked"])     # that version is not retried
            # S3: a new version that changes the lock installs from it with --require-hashes ...
            (t / "dev" / "requirements.lock").write_text("certifi==1 --hash=sha256:00\n")
            (t / "dev" / "f3.txt").write_text("three")
            self.git(t / "dev", "add", "-A"); self.git(t / "dev", "commit", "-qm", "three"); self.git(t / "dev", "push", "-q")
            up.check()
            self.assertIsNone(up.status["blocked"])
            # ... unless update_require_signed is on and the commit is not signed
            notes = []
            self.assertFalse(up.apply(log=notes.append, require_signed=True))
            self.assertIn("not signed", up.status["blocked"])
            self.assertIn("refused", notes[-1])
            self.assertFalse((t / "inst" / "f3.txt").exists())
            real_run, pip_calls = subprocess.run, []

            def fake_run(cmd, *a, **kw):
                if cmd[:3] == [sys.executable, "-m", "pip"]:
                    pip_calls.append(cmd)
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                return real_run(cmd, *a, **kw)
            up.check()
            with unittest.mock.patch.object(up.subprocess, "run", fake_run):
                self.assertTrue(up.apply(log=lambda m: None, require_signed=False))
            self.assertTrue((t / "inst" / "f3.txt").exists())
            self.assertEqual(len(pip_calls), 1)
            self.assertIn("--require-hashes", pip_calls[0])
            self.assertEqual(pip_calls[0][-1], str(up.LOCK))
            self.assertNotIn("requirements.txt", " ".join(pip_calls[0]))

    def test_missing_tracked_file_auto_recovers_and_force_handles_edits_and_divergence(self):
        import importlib.util
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            src = t / "src"
            (src / "voyager").mkdir(parents=True)
            (src / "voyager" / "updater.py").write_text((ROOT / "voyager" / "updater.py").read_text())
            (src / "voyager" / "mod.py").write_text("v = 1\n")
            (src / "requirements.lock").write_text("")
            self.git(src, "init", "-q", "-b", "main")
            self.git(src, "add", "-A")
            self.git(src, "commit", "-qm", "one")
            subprocess.run(["git", "clone", "-q", "--bare", str(src), str(t / "remote.git")], check=True)
            subprocess.run(["git", "clone", "-q", str(t / "remote.git"), str(t / "inst")], check=True)
            subprocess.run(["git", "clone", "-q", str(t / "remote.git"), str(t / "dev")], check=True)
            # Untracked user data must survive every reset/update path
            (t / "inst" / "data").mkdir()
            (t / "inst" / "data" / "keep.txt").write_text("user-data")
            spec = importlib.util.spec_from_file_location("updater_t2", t / "inst" / "voyager" / "updater.py")
            up = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(up)

            # 1. Missing tracked file only (e.g. AV quarantine deleted voyager/mod.py): NOT blocked, auto-recovers
            (t / "dev" / "voyager" / "mod.py").write_text("v = 2\n")
            self.git(t / "dev", "add", "-A"); self.git(t / "dev", "commit", "-qm", "two"); self.git(t / "dev", "push", "-q")
            (t / "inst" / "voyager" / "mod.py").unlink()
            self.assertEqual(up.check(), 1)
            self.assertIsNone(up.status["blocked"])
            self.assertEqual(up.status["missing"], 1)
            notes = []
            self.assertTrue(up.apply(log=notes.append))
            self.assertEqual((t / "inst" / "voyager" / "mod.py").read_text(), "v = 2\n")
            self.assertTrue(any("restored 1 missing" in n for n in notes))
            self.assertEqual((t / "inst" / "data" / "keep.txt").read_text(), "user-data")

            # 2. Real local edit still blocks normal apply, but force=True resets & updates (while still enforcing signing)
            (t / "dev" / "voyager" / "mod.py").write_text("v = 3\n")
            self.git(t / "dev", "add", "-A"); self.git(t / "dev", "commit", "-qm", "three"); self.git(t / "dev", "push", "-q")
            (t / "inst" / "voyager" / "mod.py").write_text("v = 999\n")
            self.assertEqual(up.check(), 1)
            self.assertIn("edited locally", up.status["blocked"])
            self.assertTrue(up.status["can_force"])
            self.assertFalse(up.apply(log=lambda m: None))
            self.assertFalse(up.apply(log=lambda m: None, require_signed=True, force=True))
            self.assertIn("not signed", up.status["blocked"])
            self.assertEqual(up.check(), 1)
            self.assertTrue(up.apply(log=lambda m: None, require_signed=False, force=True))
            self.assertEqual((t / "inst" / "voyager" / "mod.py").read_text(), "v = 3\n")
            self.assertEqual((t / "inst" / "data" / "keep.txt").read_text(), "user-data")

            # 3. Diverged local commit still blocks normal apply, but force=True realigns to upstream
            (t / "inst" / "local.txt").write_text("diverged")
            self.git(t / "inst", "add", "local.txt"); self.git(t / "inst", "commit", "-qm", "local")
            (t / "dev" / "voyager" / "mod.py").write_text("v = 4\n")
            self.git(t / "dev", "add", "-A"); self.git(t / "dev", "commit", "-qm", "four"); self.git(t / "dev", "push", "-q")
            self.assertEqual(up.check(), 1)
            self.assertIn("local commits", up.status["blocked"])
            self.assertTrue(up.status["can_force"])
            self.assertFalse(up.apply(log=lambda m: None))
            self.assertTrue(up.apply(log=lambda m: None, require_signed=False, force=True))
            self.assertEqual((t / "inst" / "voyager" / "mod.py").read_text(), "v = 4\n")
            self.assertFalse((t / "inst" / "local.txt").exists())
            self.assertEqual((t / "inst" / "data" / "keep.txt").read_text(), "user-data")


if __name__ == "__main__":
    unittest.main()
