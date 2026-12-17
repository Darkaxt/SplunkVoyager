"""updater.py against a throwaway remote.  (Moved from tests/test_voyager.py, Stage 8 T1.)"""
import shutil
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

import pytest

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


def test_failed_install_is_not_reported_as_available(monkeypatch, tmp_path):
    from voyager import updater
    from app.services.workbench.status import _update_line
    monkeypatch.setattr(updater, "STATE", tmp_path / "state.json")
    monkeypatch.setattr(updater, "status", dict(updater.status, checked="2026-01-01T10:00:00Z", behind=1, blocked=None))
    monkeypatch.setattr(updater, "check", lambda fetch: 1)
    monkeypatch.setattr(updater, "running_version", lambda: {"sha": "abcdef1"})
    monkeypatch.setitem(updater.status, "install_failed", False)
    monkeypatch.setattr(updater, "_git", unittest.mock.Mock(side_effect=RuntimeError("private.example.com")))
    assert not updater.apply(log=lambda _: None, require_signed=False)
    line = _update_line({"auto_update": "apply"}, updater.status)
    assert "install failed" in line and "example.com" not in line
    assert updater.status["error"]


def test_failed_diagnostic_state_read_preserves_skipped_commit(monkeypatch, tmp_path):
    from voyager import updater

    state = tmp_path / "update_state.json"
    monkeypatch.setattr(updater, "STATE", state)
    monkeypatch.setattr(updater, "status", updater.status.copy())
    monkeypatch.setattr(updater, "is_checkout", lambda: True)
    monkeypatch.setattr(updater, "_dirty_state", lambda: ([], []))
    responses = iter(["", "old", "candidate", "1", "0", "candidate"])
    monkeypatch.setattr(updater, "_git", lambda *args, **kwargs: next(responses))
    updater.write_state(previous="old", applied="new", skip=["candidate"])
    before = state.read_bytes()
    read_text = Path.read_text
    reads = 0

    def fail_first_state_read(path, *args, **kwargs):
        nonlocal reads
        if path == state:
            reads += 1
            if reads == 1:
                raise PermissionError("simulated access conflict")
        return read_text(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", fail_first_state_read)
    updater._save_check_status(last_auto_check="now", next_check="later")
    updater.check()
    assert (state.read_bytes(), updater.status["blocked"]) == (
        before, "this version failed to start before and was rolled back")


def test_turning_off_during_final_hold_check_prevents_apply(monkeypatch, tmp_path):
    from flask import Flask

    from app.routes import workbench
    from voyager import updater, voyager_settings

    monkeypatch.setattr(voyager_settings, "SETTINGS_PATH", tmp_path / "settings.json")
    monkeypatch.setattr(workbench, "_secrets_status", lambda: {})
    voyager_settings.save({"auto_update": "apply", "update_interval": 5})
    app = Flask(__name__)
    now = 0

    class EndSimulation(BaseException):
        pass

    wake = updater.threading.Event()
    def wait(delay=None):
        nonlocal now
        if delay is None:
            raise EndSimulation
        if wake.is_set():
            return True
        now += delay
        return False

    def finish_compaction():
        nonlocal now
        if now == 30:
            return True
        now += 1
        with app.test_request_context("/api/settings", method="POST", json={"auto_update": "off"}):
            assert workbench.api_settings().status_code == 200
        return False

    monkeypatch.setattr(updater, "STATE", tmp_path / "update_state.json")
    monkeypatch.setattr(updater, "status", updater.status.copy())
    monkeypatch.setattr(updater, "holding", updater.threading.Event())
    monkeypatch.setattr(updater, "_wake", wake)
    monkeypatch.setattr(wake, "wait", wait)
    monkeypatch.setattr(updater.time, "monotonic", lambda: now)
    monkeypatch.setattr(updater, "hold_hook", finish_compaction)
    monkeypatch.setattr(updater, "check", lambda: 1)
    install = unittest.mock.Mock(return_value=True)
    restart = unittest.mock.Mock()
    monkeypatch.setattr(updater, "apply", install)
    try:
        updater.loop(restart, lambda _: None, "apply", 5)
    except EndSimulation:
        pass
    assert voyager_settings.load()["auto_update"] == "off"
    install.assert_not_called()
    restart.assert_not_called()
    assert not updater.holding.is_set()
    assert not updater.read_state().get("hold_reason")


@pytest.mark.parametrize("mode, interval, change, limit, expected, busy_until, hold_max, applied", [
    ("off", 5, {"auto_update": "check"}, 100, [60], 1000, 3600, None),
    ("check", 30, {"update_interval": 5}, 400, [30, 60, 360], 1000, 3600, None),
    ("apply", 5, {}, 720, [30, 330, 630], 1000, 3600, None),
    ("apply", 5, {}, 100, [30], 90, 3600, 90),
    ("apply", 5, {"auto_update": "off"}, 100, [30], 1000, 3600, None),
    ("apply", 5, {}, 100, [30], 1000, 50, 80),
    ("apply", 7, {}, 400, [30], 1000, None, 330),
    ("apply", 5, {}, 100, [30], 0, 3600, 30),
], ids=["off-at-start", "shorter-interval", "compaction-hold", "compaction-finishes", "turn-off-during-hold",
        "hold-timeout", "bounded-default", "no-hold"])
def test_background_cadence(monkeypatch, tmp_path, mode, interval, change, limit, expected, busy_until, hold_max,
                            applied):
    from voyager import updater, voyager_settings

    settings = {"auto_update": mode, "update_interval": interval}
    now = 0
    checks, applies, restarts = [], [], []

    class EndSimulation(BaseException):
        pass

    def advance(delay=None, interruptible=True):
        nonlocal now
        target = now + delay if delay is not None else limit + 1
        if change and now < 60 <= target:
            settings.update(change)
            if interruptible:
                now = 60
                return True
        if target > limit:
            raise EndSimulation
        now = target
        return False

    def check():
        checks.append(now)
        return 1

    def hold():
        assert checks and updater.holding.is_set()
        return now < busy_until

    def apply(_log):
        assert updater.holding.is_set()
        applies.append(now)
        return True

    event = updater.threading.Event()
    wake = unittest.mock.Mock(wraps=event)

    def wait(delay=None):
        if event.is_set():
            return True
        if advance(delay):
            event.set()
            return True
        return False

    wake.wait.side_effect = wait
    monkeypatch.setattr(updater, "_wake", wake, raising=False)
    monkeypatch.setattr(updater.time, "monotonic", lambda: now)
    monkeypatch.setattr(updater.time, "sleep", lambda delay: advance(delay, interruptible=False))
    monkeypatch.setattr(updater, "STATE", tmp_path / "update_state.json")
    monkeypatch.setattr(updater, "status", updater.status.copy())
    monkeypatch.setattr(updater, "holding", updater.threading.Event())
    monkeypatch.setattr(updater, "hold_hook", hold)
    if hold_max is not None:
        monkeypatch.setattr(updater, "HOLD_MAX", hold_max)
    monkeypatch.setattr(updater, "check", check)
    monkeypatch.setattr(updater, "apply", apply)
    monkeypatch.setattr(voyager_settings, "load", lambda: settings.copy())
    try:
        updater.loop(lambda: restarts.append(now), lambda _: None, mode, interval)
    except EndSimulation:
        pass
    assert checks == expected
    assert applies == restarts == ([] if applied is None else [applied])
    still_waiting = settings["auto_update"] == "apply" and applied is None
    assert updater.holding.is_set() == (still_waiting or applied is not None)
    saved = updater.read_state()
    assert saved["last_auto_check"]
    assert bool(saved["next_check"]) == (settings["auto_update"] != "off")
    assert bool(saved.get("hold_reason")) == still_waiting
    assert bool(updater.status.get("hold_reason")) == still_waiting


@pytest.mark.skipif(not shutil.which("node"), reason="needs node")
def test_updates_panel_refreshes_without_posting_a_check():
    script = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const box = {style: {}}, calls = [], timers = [];
let stamp = 'first check';
const element = {style: {}, querySelector: () => ({}), appendChild() {}};
const sandbox = {
  window: {},
  document: {
    querySelector: sel => sel === '#u-state' ? box : /^(#u-|#inst-|#[sba]-save$)/.test(sel) ? element : null,
    createElement: () => element,
  },
  fetch: async (url, opts) => {
    calls.push([url, opts.method]);
    return {ok: true, headers: {get: () => 'application/json'},
      json: async () => ({checkout: true, supervised: true, last_auto_check: stamp})};
  },
  setTimeout: fn => timers.push(fn),
  setInterval: fn => timers.push(fn),
};
(async () => {
  vm.runInNewContext(fs.readFileSync(process.argv[1], 'utf8'), sandbox);
  sandbox.window.WB.settingsPage([], '', 'check');
  await new Promise(resolve => setImmediate(resolve));
  assert.ok(timers.length, 'the settings panel must schedule a status refresh');
  stamp = 'second check';
  timers.shift()();
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(calls, [['/api/update', 'GET'], ['/api/update', 'GET']]);
  assert.match(box.textContent, /second check/);
})().catch(err => { console.error(err); process.exitCode = 1; });
"""
    result = subprocess.run(["node", "-e", script, str(ROOT / "app/static/js/workbench.js")],
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr


if __name__ == "__main__":
    unittest.main()
