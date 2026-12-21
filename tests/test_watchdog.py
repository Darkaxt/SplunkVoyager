import http.server
import json
import subprocess
import sys
import threading
import time
from types import SimpleNamespace

import psutil

from voyager import memguard, updater, voyager_settings


def test_memory_ceiling_reuses_memguard_and_requires_consecutive_samples(monkeypatch):
    from voyager import watchdog

    monkeypatch.setenv(memguard.LIMIT_ENV, "256")
    assert watchdog.memory_limit_mb() == 256

    samples = iter([100, 300, 300, 200, 300, 300, 300])
    proc = SimpleNamespace(pid=99999, poll=lambda: None, returncode=None,
                           wait=lambda timeout=None: (_ for _ in ()).throw(subprocess.TimeoutExpired("p", timeout)))
    terminated = []
    rc, reason = watchdog.wait_or_trip(
        proc,
        host="127.0.0.1",
        port=0,
        poll_interval_s=0.0,
        memory_consecutive=3,
        rss_fn=lambda _pid: next(samples, 300),
        probe_fn=lambda _h, _p, _t: True,
        terminate_fn=lambda p: terminated.append(p.pid),
    )
    assert reason == "memory"
    assert terminated == [99999]
    assert rc is None


def test_memory_limit_zero_disables_memory_watchdog(monkeypatch):
    from voyager import watchdog

    monkeypatch.setenv(memguard.LIMIT_ENV, "0")
    assert watchdog.memory_limit_mb() == 0

    calls = {"n": 0}

    def fake_wait(timeout=None):
        calls["n"] += 1
        if calls["n"] >= 5:
            return 0
        raise subprocess.TimeoutExpired("p", timeout)

    proc = SimpleNamespace(pid=99999, poll=lambda: None if calls["n"] < 5 else 0, returncode=0, wait=fake_wait)
    rc, reason = watchdog.wait_or_trip(
        proc,
        host="127.0.0.1",
        port=0,
        poll_interval_s=0.0,
        memory_consecutive=2,
        rss_fn=lambda _pid: 999999,
        probe_fn=lambda _h, _p, _t: True,
        terminate_fn=lambda _p: (_ for _ in ()).throw(AssertionError("should not terminate")),
    )
    assert rc == 0
    assert reason is None


def test_unresponsive_requires_prior_answer_and_completed_failed_probes(monkeypatch):
    from voyager import watchdog

    monkeypatch.setenv(memguard.LIMIT_ENV, "0")
    # 5 startup failures before ever answering, then 1 answer, then 2 failures, then 1 slow answer,
    # then 3 consecutive failures -> trips on the 3rd consecutive failure after answering.
    probes = iter([False, False, False, False, False, True, False, False, True, False, False, False])
    count = {"n": 0}

    def probe(_h, _p, _t):
        count["n"] += 1
        return next(probes)

    proc = SimpleNamespace(pid=88888, poll=lambda: None, returncode=None,
                           wait=lambda timeout=None: (_ for _ in ()).throw(subprocess.TimeoutExpired("p", timeout)))
    terminated = []
    _, reason = watchdog.wait_or_trip(
        proc,
        host="127.0.0.1",
        port=0,
        poll_interval_s=0.0,
        unresponsive_failures=3,
        rss_fn=lambda _pid: 10,
        probe_fn=probe,
        terminate_fn=lambda p: terminated.append(p.pid),
    )
    assert reason == "unresponsive"
    assert count["n"] == 12
    assert terminated == [88888]


def test_suspend_resume_clock_jump_does_not_count_as_unresponsive(monkeypatch):
    from voyager import watchdog

    monkeypatch.setenv(memguard.LIMIT_ENV, "0")
    # Simulate: probe 1 answers, then laptop suspends 3 hours (monotonic jumps +10800s),
    # probe 2 fails once, then process exits cleanly. Must NOT trip unresponsive.
    clock = iter([0.0, 0.1, 10800.0, 10800.2, 10800.3, 10800.4])
    probes = iter([True, False, True])
    ticks = {"n": 0}

    def fake_wait(timeout=None):
        ticks["n"] += 1
        if ticks["n"] > 3:
            return 0
        raise subprocess.TimeoutExpired("p", timeout)

    proc = SimpleNamespace(pid=77777, poll=lambda: None if ticks["n"] <= 3 else 0, returncode=0, wait=fake_wait)
    rc, reason = watchdog.wait_or_trip(
        proc,
        host="127.0.0.1",
        port=0,
        poll_interval_s=15.0,
        unresponsive_failures=40,
        rss_fn=lambda _pid: 10,
        probe_fn=lambda _h, _p, _t: next(probes),
        monotonic_fn=lambda: next(clock, 10801.0),
        terminate_fn=lambda _p: (_ for _ in ()).throw(AssertionError("suspend/resume must not trip")),
    )
    assert rc == 0
    assert reason is None


def test_probe_health_accepts_401_and_403_without_token():
    from voyager import watchdog

    codes = [401, 403, 200]

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            code = codes.pop(0) if codes else 200
            self.send_response(code)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *_args):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        assert watchdog.probe_health("127.0.0.1", port, timeout=2.0) is True
        assert watchdog.probe_health("127.0.0.1", port, timeout=2.0) is True
        assert watchdog.probe_health("127.0.0.1", port, timeout=2.0) is True
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=3)
    assert watchdog.probe_health("127.0.0.1", port, timeout=1.0) is False


def test_detached_job_runner_survives_watchdog_termination(tmp_path):
    from voyager import watchdog

    pid_file = tmp_path / "job_pid.txt"
    # Stand-in server spawns a detached stand-in job runner with the exact flags from app/services/workbench/jobs.py
    job_code = "import time; time.sleep(60)"
    server_code = (
        "import os, subprocess, sys, time\n"
        "kw = {'stdin': subprocess.DEVNULL, 'stdout': subprocess.DEVNULL, 'stderr': subprocess.DEVNULL, 'close_fds': True}\n"
        "if os.name == 'nt':\n"
        "    kw['creationflags'] = 0x00000200 | 0x08000000 | 0x00004000\n"
        "else:\n"
        "    kw['start_new_session'] = True\n"
        f"job = subprocess.Popen([sys.executable, '-c', {job_code!r}], **kw)\n"
        f"open({str(pid_file)!r}, 'w', encoding='utf-8').write(str(job.pid))\n"
        "time.sleep(60)\n"
    )
    server = subprocess.Popen(
        [sys.executable, "-c", server_code],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    job_pid = None
    try:
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline and not pid_file.is_file():
            time.sleep(0.05)
        assert pid_file.is_file(), "stand-in server did not launch detached job"
        job_pid = int(pid_file.read_text(encoding="utf-8").strip())
        assert psutil.pid_exists(job_pid)

        # RSS helper must read the server process itself
        rss = watchdog.process_rss_mb(server.pid)
        assert isinstance(rss, int) and rss > 0

        watchdog.terminate_server_only(server, grace_s=3.0)
        assert server.poll() is not None
        time.sleep(0.3)
        assert psutil.pid_exists(job_pid), "detached job runner must survive server termination"
        assert psutil.Process(job_pid).is_running()
    finally:
        if server.poll() is None:
            server.kill()
            server.wait(timeout=5)
        if job_pid is not None and psutil.pid_exists(job_pid):
            try:
                p = psutil.Process(job_pid)
                for ch in p.children(recursive=True):
                    try:
                        ch.kill()
                    except psutil.Error:
                        pass
                p.kill()
                p.wait(timeout=5)
            except psutil.Error:
                pass


def test_restart_backoff_grows_and_resets_after_quiet_period():
    from voyager import watchdog

    now = [100.0]
    backoff = watchdog.RestartBackoff(rapid_window_s=300.0, base_s=5.0, max_s=20.0, monotonic_fn=lambda: now[0])
    assert backoff.next_delay() == 0.0
    now[0] += 30.0
    assert backoff.next_delay() == 5.0
    now[0] += 30.0
    assert backoff.next_delay() == 10.0
    now[0] += 30.0
    assert backoff.next_delay() == 20.0
    now[0] += 30.0
    assert backoff.next_delay() == 20.0
    now[0] += 301.0
    assert backoff.next_delay() == 0.0


def test_backoff_applies_to_consecutive_unresponsive_trips():
    from voyager import watchdog

    assert watchdog.RAPID_WINDOW_S > watchdog.UNRESPONSIVE_WINDOW_S
    now = [1000.0]
    backoff = watchdog.RestartBackoff(monotonic_fn=lambda: now[0])
    assert backoff.next_delay() == 0.0
    # Second unresponsive trip happens ~11 minutes later (> 600s unresponsive window)
    now[0] += watchdog.UNRESPONSIVE_WINDOW_S + 60.0
    assert backoff.next_delay() == watchdog.BACKOFF_BASE_S
    # Third unresponsive trip ~11 minutes after the second
    now[0] += watchdog.UNRESPONSIVE_WINDOW_S + 60.0
    assert backoff.next_delay() == watchdog.BACKOFF_BASE_S * 2
    # Quiet period longer than RAPID_WINDOW_S resets backoff
    now[0] += watchdog.RAPID_WINDOW_S + 1.0
    assert backoff.next_delay() == 0.0


def test_process_rss_mb_uses_larger_of_rss_and_private_bytes(monkeypatch):
    from voyager import watchdog

    fake_proc = SimpleNamespace(
        memory_info=lambda: SimpleNamespace(rss=100 * 1048576, private=512 * 1048576),
    )
    monkeypatch.setattr(watchdog, "_server_process", lambda _pid: fake_proc)
    assert watchdog.process_rss_mb(1234) == 512

    posix_proc = SimpleNamespace(
        memory_info=lambda: SimpleNamespace(rss=250 * 1048576),
    )
    monkeypatch.setattr(watchdog, "_server_process", lambda _pid: posix_proc)
    assert watchdog.process_rss_mb(1234) == 250


def test_ctrl_c_on_hung_server_closes_after_grace_without_relaunch(monkeypatch, capsys):
    from voyager import watchdog

    monkeypatch.setenv(memguard.LIMIT_ENV, "0")
    now = [0.0]
    wait_calls = {"n": 0}

    def fake_wait(timeout=None):
        wait_calls["n"] += 1
        if wait_calls["n"] == 1:
            raise KeyboardInterrupt
        now[0] += max(0.0, float(timeout or 0.0))
        raise subprocess.TimeoutExpired("p", timeout)

    proc = SimpleNamespace(pid=4242, poll=lambda: None, returncode=1, wait=fake_wait)
    terminated = []
    rc, reason = watchdog.wait_or_trip(
        proc,
        host="127.0.0.1",
        port=0,
        poll_interval_s=5.0,
        interrupt_grace_s=30.0,
        rss_fn=lambda _pid: 10,
        probe_fn=lambda _h, _p, _t: True,
        terminate_fn=lambda p: terminated.append(p.pid),
        monotonic_fn=lambda: now[0],
    )
    assert reason is None
    assert rc == 0
    assert terminated == [4242]
    assert now[0] >= 30.0
    out = capsys.readouterr().out.lower()
    assert "closing" in out


def test_second_ctrl_c_closes_hung_server_immediately(monkeypatch, capsys):
    from voyager import watchdog

    monkeypatch.setenv(memguard.LIMIT_ENV, "0")
    now = [0.0]
    wait_calls = {"n": 0}

    def fake_wait(timeout=None):
        wait_calls["n"] += 1
        if wait_calls["n"] in (1, 2):
            raise KeyboardInterrupt
        raise subprocess.TimeoutExpired("p", timeout)

    proc = SimpleNamespace(pid=4343, poll=lambda: None, returncode=1, wait=fake_wait)
    terminated = []
    rc, reason = watchdog.wait_or_trip(
        proc,
        host="127.0.0.1",
        port=0,
        poll_interval_s=5.0,
        interrupt_grace_s=30.0,
        rss_fn=lambda _pid: 10,
        probe_fn=lambda _h, _p, _t: True,
        terminate_fn=lambda p: terminated.append(p.pid),
        monotonic_fn=lambda: now[0],
    )
    assert reason is None
    assert rc == 0
    assert terminated == [4343]
    assert now[0] == 0.0
    out = capsys.readouterr().out.lower()
    assert "closing" in out


def test_ctrl_c_during_probe_and_terminate_does_not_escape(monkeypatch, capsys):
    from voyager import watchdog

    monkeypatch.setenv(memguard.LIMIT_ENV, "0")
    now = [0.0]
    wait_calls = {"n": 0}

    def fake_wait(timeout=None):
        wait_calls["n"] += 1
        if wait_calls["n"] > 1:
            now[0] += max(0.0, float(timeout or 0.0))
        raise subprocess.TimeoutExpired("p", timeout)

    def interrupting_probe(_h, _p, _t):
        raise KeyboardInterrupt

    term_calls = {"n": 0}

    def flaky_terminate(p):
        term_calls["n"] += 1
        if term_calls["n"] == 1:
            raise KeyboardInterrupt

    proc = SimpleNamespace(pid=4444, poll=lambda: None, returncode=1, wait=fake_wait)
    rc, reason = watchdog.wait_or_trip(
        proc,
        host="127.0.0.1",
        port=0,
        poll_interval_s=0.0,
        interrupt_grace_s=30.0,
        rss_fn=lambda _pid: 10,
        probe_fn=interrupting_probe,
        terminate_fn=flaky_terminate,
        monotonic_fn=lambda: now[0],
    )
    assert reason is None
    assert rc == 0
    assert term_calls["n"] == 2
    assert now[0] >= 30.0
    out = capsys.readouterr().out.lower()
    assert "closing" in out


def test_supervise_watchdog_restart_updates_no_rollback_and_backs_off(tmp_path, monkeypatch, capsys):
    import run as run_mod
    from voyager import watchdog

    monkeypatch.setattr(voyager_settings, "SETTINGS_PATH", tmp_path / "settings.json")
    voyager_settings.save({"auto_update": "apply"})

    events = []
    monkeypatch.setattr(updater, "is_checkout", lambda: True)
    monkeypatch.setattr(updater, "status", {"blocked": None, "error": None})

    def fake_check():
        events.append("check")
        return 1 if len(events) > 1 else 0

    def fake_apply(log=print):
        events.append("apply")
        return True

    def fake_rollback(log=print):
        events.append("rollback")
        return True

    monkeypatch.setattr(updater, "check", fake_check)
    monkeypatch.setattr(updater, "apply", fake_apply)
    monkeypatch.setattr(updater, "rollback", fake_rollback)

    # Launch 1: trips memory; Launch 2: trips unresponsive (rapid -> backoff); Launch 3: clean exit 0
    outcomes = iter([(1, "memory"), (1, "unresponsive"), (0, None)])
    launches = []

    class FakePopen:
        def __init__(self, argv, env=None):
            launches.append(list(argv))
            self.pid = 1000 + len(launches)
            self.returncode = None

    sleeps = []
    monkeypatch.setattr(subprocess, "Popen", FakePopen)
    monkeypatch.setattr(watchdog, "wait_or_trip", lambda _p, **_kw: next(outcomes))
    monkeypatch.setattr(watchdog, "sleep_interruptible", lambda secs: sleeps.append(secs))

    rc = run_mod.supervise([])
    assert rc == 0
    assert len(launches) == 3
    assert "--no-browser" in launches[1]
    assert "rollback" not in events
    # Initial check + 2 watchdog-restart check/apply cycles
    assert events.count("check") == 3
    assert events.count("apply") == 2
    # Rapid second watchdog restart backs off
    assert sleeps == [watchdog.BACKOFF_BASE_S]

    out = capsys.readouterr().out
    assert "memory" in out
    assert "unresponsive" in out
    assert "waiting" in out.lower()

    state = json.loads((tmp_path / "watchdog_state.json").read_text(encoding="utf-8"))
    assert state["reason"] == "unresponsive"
    assert state["count"] == 2
    assert state["at"].endswith("Z")
