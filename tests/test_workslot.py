"""Cross-investigation coordination tests (workslot, shared search bound, memory ceiling, no deadlock)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from unittest import mock

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _spawn_helper(code: str, env_extra: dict[str, str] | None = None) -> subprocess.Popen:
    env = dict(os.environ, PYTHONPATH=str(ROOT), PYTHONUNBUFFERED="1")
    env.pop("VOYAGER_WORKSLOT_HELD", None)
    if env_extra:
        env.update(env_extra)
    return subprocess.Popen(
        [sys.executable, "-B", "-c", code],
        cwd=str(ROOT),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )


def _make_inv(root: Path, slug: str, name: str) -> Path:
    inv = root / slug
    (inv / "jobs").mkdir(parents=True, exist_ok=True)
    (inv / "entities").mkdir(parents=True, exist_ok=True)
    (inv / "investigation.json").write_text(json.dumps({"name": name, "earliest": "-7d"}), encoding="utf-8")
    return inv


def test_two_investigations_never_overlap_heavy_phase(tmp_path):
    """Two separate processes for different investigations serialize their heavy phases with zero overlap."""
    from voyager import workslot  # noqa: F401

    root = tmp_path / "investigations"
    _make_inv(root, "case-a", "Case Alpha")
    _make_inv(root, "case-b", "Case Beta")
    events = tmp_path / "events.jsonl"

    worker = """
import json, sys, time
from pathlib import Path
from voyager import workslot
root, slug, name, ev = Path(sys.argv[1]), sys.argv[2], sys.argv[3], Path(sys.argv[4])
with workslot.heavy_slot(root, kind="report", inv=slug, inv_name=name, poll_s=0.05):
    t0 = time.monotonic()
    with open(ev, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"slug": slug, "event": "enter", "t": t0}) + "\\n")
    time.sleep(0.5)
    t1 = time.monotonic()
    with open(ev, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"slug": slug, "event": "exit", "t": t1}) + "\\n")
"""
    env = dict(os.environ, PYTHONPATH=str(ROOT), VOYAGER_MIN_FREE_RAM_MB="0")
    p1 = subprocess.Popen([sys.executable, "-B", "-c", worker, str(root), "case-a", "Case Alpha", str(events)],
                          cwd=str(ROOT), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    p2 = subprocess.Popen([sys.executable, "-B", "-c", worker, str(root), "case-b", "Case Beta", str(events)],
                          cwd=str(ROOT), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        out1, err1 = p1.communicate(timeout=15)
        out2, err2 = p2.communicate(timeout=15)
        assert p1.returncode == 0, err1
        assert p2.returncode == 0, err2
    finally:
        for p in (p1, p2):
            if p.poll() is None:
                p.kill()
                p.wait()

    rows = [json.loads(line) for line in events.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(rows) == 4
    # Strict non-overlap: first exits before second enters
    assert rows[0]["event"] == "enter"
    assert rows[1]["event"] == "exit"
    assert rows[0]["slug"] == rows[1]["slug"]
    assert rows[2]["event"] == "enter"
    assert rows[3]["event"] == "exit"
    assert rows[2]["slug"] == rows[3]["slug"]
    assert rows[0]["slug"] != rows[2]["slug"]


def test_killed_holder_frees_heavy_slot(tmp_path):
    """Hard-killing the heavy slot holder releases the OS lock immediately so a waiter proceeds."""
    from voyager import workslot

    root = tmp_path / "investigations"
    _make_inv(root, "case-a", "Case Alpha")
    _make_inv(root, "case-b", "Case Beta")
    ready = tmp_path / "held.flag"

    holder_code = f"""
import time
from pathlib import Path
from voyager import workslot
with workslot.heavy_slot(Path({str(root)!r}), kind="report", inv="case-a", inv_name="Case Alpha"):
    Path({str(ready)!r}).write_text("held", encoding="utf-8")
    time.sleep(30)
"""
    p = _spawn_helper(holder_code, {"VOYAGER_MIN_FREE_RAM_MB": "0"})
    try:
        deadline = time.monotonic() + 10
        while not ready.is_file() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert ready.is_file(), "holder never acquired slot"
        assert workslot.status_snapshot(root)["busy"] is True
        p.kill()
        p.wait(timeout=5)
        t0 = time.monotonic()
        with workslot.heavy_slot(root, kind="report", inv="case-b", inv_name="Case Beta", poll_s=0.05):
            acquired_in = time.monotonic() - t0
        assert acquired_in < 3.0
        assert workslot.status_snapshot(root)["busy"] is False
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()


def test_export_proceeds_while_heavy_slot_busy(tmp_path):
    """Splunk downloads (search slots) are not blocked by a held heavy slot."""
    from voyager import workslot

    root = tmp_path / "investigations"
    _make_inv(root, "case-a", "Case Alpha")
    with mock.patch.dict(os.environ, {"VOYAGER_MIN_FREE_RAM_MB": "0"}):
        with workslot.heavy_slot(root, kind="report", inv="case-a", inv_name="Case Alpha"):
            s0 = workslot.try_acquire_search_slot(root, limit=2)
            assert s0 is not None
            try:
                assert workslot.status_snapshot(root)["busy"] is True
            finally:
                s0.release()


def test_user_priority_ahead_of_background_and_no_starvation(tmp_path):
    """User jobs jump ahead of background refreshes, but background is never starved past MAX_USER_STREAK."""
    from voyager import workslot

    root = tmp_path / "investigations"
    _make_inv(root, "case-a", "Case Alpha")
    order_file = tmp_path / "order.txt"
    ready_dir = tmp_path / "ready"
    ready_dir.mkdir()

    waiter_code = """
import sys, time
from pathlib import Path
from voyager import workslot
root, label, prio, ready_path, order_path = Path(sys.argv[1]), sys.argv[2], sys.argv[3], Path(sys.argv[4]), Path(sys.argv[5])
def on_wait(reason, kind):
    if not ready_path.exists():
        ready_path.write_text(reason, encoding="utf-8")
with workslot.heavy_slot(root, kind="report", priority=prio, inv=label, inv_name=label, on_wait=on_wait, poll_s=0.05):
    with open(order_path, "a", encoding="utf-8") as fh:
        fh.write(label + "\\n")
    time.sleep(0.15)
"""
    env = dict(os.environ, PYTHONPATH=str(ROOT), VOYAGER_MIN_FREE_RAM_MB="0")
    procs = []
    try:
        with mock.patch.dict(os.environ, {"VOYAGER_MIN_FREE_RAM_MB": "0"}):
            with workslot.heavy_slot(root, kind="report", inv="holder", inv_name="Holder"):
                # Enqueue bg-1 first, then user-1, user-2, user-3, user-4 while slot is held
                specs = [
                    ("bg-1", "background"),
                    ("user-1", "user"),
                    ("user-2", "user"),
                    ("user-3", "user"),
                    ("user-4", "user"),
                ]
                for label, prio in specs:
                    rp = ready_dir / f"{label}.ready"
                    p = subprocess.Popen(
                        [sys.executable, "-B", "-c", waiter_code, str(root), label, prio, str(rp), str(order_file)],
                        cwd=str(ROOT), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                    )
                    procs.append(p)
                    deadline = time.monotonic() + 10
                    while not rp.is_file() and time.monotonic() < deadline:
                        time.sleep(0.05)
                    assert rp.is_file(), f"{label} did not enter wait queue"
                    time.sleep(0.05)  # distinct enqueued timestamps
        for p in procs:
            _, err = p.communicate(timeout=20)
            assert p.returncode == 0, err
    finally:
        for p in procs:
            if p.poll() is None:
                p.kill()
                p.wait()

    order = [line.strip() for line in order_file.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(order) == 5
    # user-1 goes before bg-1; and bg-1 is NOT starved behind all 4 user jobs (MAX_USER_STREAK == 3)
    assert order[0] == "user-1"
    assert order.index("bg-1") <= workslot.MAX_USER_STREAK


def test_stop_works_while_waiting_for_heavy_slot(tmp_path):
    """A job waiting on the heavy slot shows waiting + plain reason and stops cleanly via stop_job."""
    from app.services import workbench as wb
    from voyager import workslot

    root = tmp_path / "investigations"
    inv_a = _make_inv(root, "case-a", "Case Alpha")
    inv_b = _make_inv(root, "case-b", "Case Beta")
    jd = inv_b / "jobs" / "entities-wait"
    jd.mkdir(parents=True)
    # A heavy step (analyzers.run) that will wait on the heavy slot
    job = {
        "id": "entities-wait",
        "kind": "entities",
        "title": "Incident report",
        "status": "queued",
        "step": 0,
        "lock": "entities",
        "meta": {"report": 1},
        "steps": [{"name": "Incident report", "argv": ["{python}", "-m", "voyager.analyzers.run", "incident", str(inv_b)]}],
    }
    (jd / "job.json").write_text(json.dumps(job), encoding="utf-8")

    env = dict(os.environ, PYTHONPATH=str(ROOT), VOYAGER_MIN_FREE_RAM_MB="0")
    with mock.patch.dict(os.environ, {"VOYAGER_MIN_FREE_RAM_MB": "0"}):
        with workslot.heavy_slot(root, kind="report", inv="case-a", inv_name="Case Alpha"):
            p = subprocess.Popen(
                [sys.executable, "-B", "-m", "voyager.jobrun", str(jd)],
                cwd=str(ROOT), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                deadline = time.monotonic() + 10
                st = {}
                while time.monotonic() < deadline:
                    st = wb.job_status(inv_b, "entities-wait", tail=0)
                    if st.get("status") == "waiting" and st.get("waiting_reason"):
                        break
                    time.sleep(0.1)
                assert st.get("status") == "waiting", st
                assert "Case Alpha" in (st.get("waiting_reason") or "")

                # Status line for #325 must have fixed words and counts only, never investigation names!
                sline = workslot.status_line(root)
                assert "Heavy slot: busy (report); waiting 1" == sline
                assert "Case Alpha" not in sline and "Case Beta" not in sline
                assert "case-a" not in sline and "case-b" not in sline

                with mock.patch.object(wb.core, "inv_dir", return_value=inv_b):
                    wb.stop_job("case-b", "entities-wait")
                p.wait(timeout=10)
                st_after = wb.job_status(inv_b, "entities-wait", tail=0)
                assert st_after["status"] == "stopped"
                assert workslot.status_snapshot(root)["waiting"] == 0
            finally:
                if p.poll() is None:
                    p.kill()
                    p.wait()


def test_same_investigation_report_and_topup_no_deadlock(tmp_path):
    """Same-investigation report + top-up (both orders, even with another case holding heavy slot) never deadlocks."""
    from voyager import workslot

    root = tmp_path / "investigations"
    inv_a = _make_inv(root, "case-a", "Case Alpha")
    inv_b = _make_inv(root, "case-b", "Case Beta")

    # Scenario: inv_b holds heavy_slot; inv_a report acquires .entities.lock and waits for heavy_slot;
    # inv_a top-up tries topup.acquire() -> must NOT deadlock when inv_b releases heavy_slot.
    report_waiting = tmp_path / "report_waiting.flag"
    report_done = tmp_path / "report_done.flag"
    topup_done = tmp_path / "topup_done.flag"

    report_code = f"""
import time
from pathlib import Path
from voyager import jobrun, workslot
inv = Path({str(inv_a)!r})
root = Path({str(root)!r})
jd = inv / "jobs" / "entities-rep"
jd.mkdir(parents=True, exist_ok=True)
(jd / "job.json").write_text('{{"id":"entities-rep","status":"running"}}')
j = jobrun.Job(jd)
try:
    j.acquire("entities")
    with workslot.heavy_slot(root, kind="report", inv="case-a", inv_name="Case Alpha",
                             on_wait=lambda r, k: Path({str(report_waiting)!r}).write_text(r), poll_s=0.05):
        time.sleep(0.15)
    Path({str(report_done)!r}).write_text("done")
finally:
    j.release()
    j.log.close()
"""
    topup_code = f"""
import time
from pathlib import Path
from voyager import topup, workslot
inv = Path({str(inv_a)!r})
root = Path({str(root)!r})
locks = topup.acquire(inv, "entities-top", lambda: None, pause=0.05)
try:
    with workslot.heavy_slot(root, kind="topup", inv="case-a", inv_name="Case Alpha", poll_s=0.05):
        time.sleep(0.1)
    Path({str(topup_done)!r}).write_text("done")
finally:
    topup.release(locks)
"""
    with mock.patch.dict(os.environ, {"VOYAGER_MIN_FREE_RAM_MB": "0"}):
        with workslot.heavy_slot(root, kind="report", inv="case-b", inv_name="Case Beta"):
            p_rep = _spawn_helper(report_code, {"VOYAGER_MIN_FREE_RAM_MB": "0"})
            try:
                deadline = time.monotonic() + 10
                while not report_waiting.is_file() and time.monotonic() < deadline:
                    time.sleep(0.05)
                assert report_waiting.is_file()
                p_top = _spawn_helper(topup_code, {"VOYAGER_MIN_FREE_RAM_MB": "0"})
                time.sleep(0.2)
                # Now release inv_b's heavy slot: both inv_a report and inv_a top-up must complete without deadlock
            except BaseException:
                p_rep.kill()
                p_rep.wait()
                raise
        try:
            _, err_rep = p_rep.communicate(timeout=15)
            _, err_top = p_top.communicate(timeout=15)
            assert p_rep.returncode == 0, err_rep
            assert p_top.returncode == 0, err_top
            assert report_done.is_file()
            assert topup_done.is_file()
        finally:
            for p in (p_rep, p_top):
                if p.poll() is None:
                    p.kill()
                    p.wait()


def test_global_search_slot_bound_across_processes(tmp_path):
    """Total concurrent Splunk searches across separate processes never exceeds max_jobs; kill frees slot."""
    from voyager import workslot

    root = tmp_path / "investigations"
    root.mkdir(parents=True)
    ready = tmp_path / "slots_held.flag"

    holder_code = f"""
import time
from pathlib import Path
from voyager import workslot
root = Path({str(root)!r})
s1 = workslot.try_acquire_search_slot(root, limit=2)
s2 = workslot.try_acquire_search_slot(root, limit=2)
assert s1 is not None and s2 is not None
assert workslot.try_acquire_search_slot(root, limit=2) is None
Path({str(ready)!r}).write_text("2", encoding="utf-8")
time.sleep(30)
"""
    p = _spawn_helper(holder_code)
    try:
        deadline = time.monotonic() + 10
        while not ready.is_file() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert ready.is_file()
        # With limit=2 both slots are held by the other process -> third search cannot start
        assert workslot.try_acquire_search_slot(root, limit=2) is None
        # Killing holder frees both slots shortly after process exit
        p.kill()
        p.wait(timeout=5)
        s = None
        deadline = time.monotonic() + 3.0
        while s is None and time.monotonic() < deadline:
            s = workslot.try_acquire_search_slot(root, limit=2)
            if s is None:
                time.sleep(0.05)
        assert s is not None
        s.release()
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()


def test_low_free_ram_waits_with_reason_and_resumes_when_ram_frees(tmp_path):
    """When free RAM is below threshold, heavy_slot reports waiting (low_memory) and proceeds once RAM frees."""
    from voyager import memguard, workslot

    root = tmp_path / "investigations"
    _make_inv(root, "case-a", "Case Alpha")
    samples = iter([100, 100, 16384])
    reasons = []

    def fake_avail():
        try:
            return next(samples)
        except StopIteration:
            return 16384

    with mock.patch.dict(os.environ, {"VOYAGER_MIN_FREE_RAM_MB": "512"}), \
            mock.patch.object(memguard, "available_physical_mb", side_effect=fake_avail):
        with workslot.heavy_slot(root, kind="report", inv="case-a", inv_name="Case Alpha",
                                 on_wait=lambda r, k: reasons.append((r, k)), poll_s=0.05):
            pass

    assert any(k == "low_memory" and "free memory" in r.lower() for r, k in reasons), reasons


def test_digest_fallback_defers_non_blocking_when_heavy_slot_busy(tmp_path):
    """digest_fallback must not block on heavy_slot while digest_tick holds result_access."""
    from voyager import workslot
    from voyager.sources import digest_fallback

    root = tmp_path / "investigations"
    inv = _make_inv(root, "case-a", "Case Alpha")
    _make_inv(root, "case-b", "Case Beta")
    ed = inv / "entities"
    ready = tmp_path / "digest_holder.flag"

    holder_code = f"""
import time
from pathlib import Path
from voyager import workslot
with workslot.heavy_slot(Path({str(root)!r}), kind="report", inv="case-b", inv_name="Case Beta"):
    Path({str(ready)!r}).write_text("held", encoding="utf-8")
    time.sleep(30)
"""
    p = _spawn_helper(holder_code, {"VOYAGER_MIN_FREE_RAM_MB": "0"})
    try:
        deadline = time.monotonic() + 10
        while not ready.is_file() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert ready.is_file()
        with mock.patch.dict(os.environ, {"VOYAGER_MIN_FREE_RAM_MB": "0"}):
            t0 = time.monotonic()
            with pytest.raises(workslot.SlotBusy):
                digest_fallback.resolve(ed, None, 1000.0, None)
            assert time.monotonic() - t0 < 2.0
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()


def test_memguard_pool_workers_and_available_ram():
    """memguard exposes available_physical_mb and bounds ProcessPoolExecutor workers to the shared ceiling."""
    from voyager import memguard

    avail = memguard.available_physical_mb()
    assert isinstance(avail, int) and avail >= 0
    with mock.patch.dict(os.environ, {"VOYAGER_MEMORY_LIMIT_MB": "1024"}):
        assert memguard.pool_workers(4, per_worker_mb=512) == 2
        assert memguard.pool_workers(4, per_worker_mb=1024) == 1


def test_two_threads_in_one_process_do_not_overlap_heavy_slot(tmp_path):
    """Per-thread ownership: a second thread in the same process never re-enters or overlaps the heavy slot."""
    import threading
    from voyager import workslot

    root = tmp_path / "investigations"
    _make_inv(root, "case-a", "Case Alpha")
    events = []
    entered = threading.Event()

    def t1():
        with workslot.heavy_slot(root, kind="digest", inv="case-a", poll_s=0.02):
            events.append(("t1", "enter"))
            entered.set()
            time.sleep(0.25)
            events.append(("t1", "exit"))

    def t2():
        entered.wait(timeout=5)
        with pytest.raises(workslot.SlotBusy):
            with workslot.heavy_slot(root, kind="report", inv="case-a", blocking=False):
                pass
        with workslot.heavy_slot(root, kind="report", inv="case-a", poll_s=0.02):
            events.append(("t2", "enter"))
            time.sleep(0.05)
            events.append(("t2", "exit"))

    with mock.patch.dict(os.environ, {"VOYAGER_MIN_FREE_RAM_MB": "0"}):
        a = threading.Thread(target=t1)
        b = threading.Thread(target=t2)
        a.start()
        b.start()
        a.join(timeout=10)
        b.join(timeout=10)
    assert events == [("t1", "enter"), ("t1", "exit"), ("t2", "enter"), ("t2", "exit")]


def test_spawned_job_does_not_inherit_server_heavy_slot_token(tmp_path):
    """Holding heavy_slot in the server never leaks HELD_ENV via os.environ to spawned jobs."""
    from voyager import workslot

    root = tmp_path / "investigations"
    _make_inv(root, "case-a", "Case Alpha")
    _make_inv(root, "case-b", "Case Beta")
    child_status = tmp_path / "child.txt"

    code = f"""
from pathlib import Path
from voyager import workslot
try:
    with workslot.heavy_slot(Path({str(root)!r}), kind="report", inv="case-b", blocking=False):
        Path({str(child_status)!r}).write_text("bypassed", encoding="utf-8")
except workslot.SlotBusy:
    Path({str(child_status)!r}).write_text("blocked", encoding="utf-8")
"""
    with mock.patch.dict(os.environ, {"VOYAGER_MIN_FREE_RAM_MB": "0"}):
        with workslot.heavy_slot(root, kind="digest", inv="case-a"):
            assert workslot.HELD_ENV not in os.environ
            # Spawn directly with current os.environ (no stripping) — child must still be blocked
            p = subprocess.Popen([sys.executable, "-B", "-c", code], cwd=str(ROOT),
                                 env=dict(os.environ, PYTHONPATH=str(ROOT)),
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            _, err = p.communicate(timeout=10)
            assert p.returncode == 0, err
    assert child_status.read_text(encoding="utf-8") == "blocked"


def test_low_memory_wait_throttles_rewrites_to_30s(tmp_path):
    """Fluctuating free RAM below threshold must NOT rewrite queue/job.json or log on every poll."""
    from voyager import memguard, workslot

    root = tmp_path / "investigations"
    _make_inv(root, "case-a", "Case Alpha")
    # 6 fluctuating low-RAM readings in < 0.3s, then enough RAM
    samples = iter([100, 105, 110, 115, 120, 125, 16384])
    waits = []

    def fake_avail():
        try:
            return next(samples)
        except StopIteration:
            return 16384

    with mock.patch.dict(os.environ, {"VOYAGER_MIN_FREE_RAM_MB": "512"}), \
            mock.patch.object(memguard, "available_physical_mb", side_effect=fake_avail):
        with workslot.heavy_slot(root, kind="report", inv="case-a",
                                 on_wait=lambda r, k: waits.append((r, k)), poll_s=0.02):
            pass

    assert len(waits) == 1, f"expected 1 throttled wait callback, got {len(waits)}: {waits}"


def test_memguard_caps_limit_to_available_ram_minus_margin():
    """Admitted job's memguard ceiling is capped by available RAM minus margin, never below FLOOR_MB."""
    from voyager import memguard

    with mock.patch.dict(os.environ, {}, clear=False):
        os.environ.pop(memguard.LIMIT_ENV, None)
        # 32 GB total -> base 6144 MB; only 1800 MB free -> margin 1024 -> capped to max(1024, 776) = 1024
        assert memguard.default_limit_mb(total_phys_mb=32768, avail_phys_mb=1800) == memguard.FLOOR_MB
        # 32 GB total, 3000 MB free -> margin 1024 -> capped to 1976 MB
        assert memguard.default_limit_mb(total_phys_mb=32768, avail_phys_mb=3000) == 1976
        # 32 GB total, 20000 MB free -> base 6144 MB wins
        assert memguard.default_limit_mb(total_phys_mb=32768, avail_phys_mb=20000) == memguard.CAP_MB


def test_compaction_yields_to_waiting_user_job_of_another_investigation(tmp_path):
    """At its safe point, compaction's JobCheck yields when a user-priority job waits in the heavy queue."""
    from voyager import storage_compact as sc, workslot

    root = tmp_path / "investigations"
    inv_a = _make_inv(root, "case-a", "Case Alpha")
    _make_inv(root, "case-b", "Case Beta")
    jd = inv_a / "jobs" / "compact-1"
    jd.mkdir(parents=True)
    (jd / "job.json").write_text(json.dumps({"id": "compact-1", "kind": "compact", "status": "running"}),
                                 encoding="utf-8")
    waiter_ready = tmp_path / "user_waiter.ready"
    waiter_code = f"""
from pathlib import Path
from voyager import workslot
with workslot.heavy_slot(Path({str(root)!r}), kind="report", priority="user", inv="case-b",
                         on_wait=lambda r, k: Path({str(waiter_ready)!r}).write_text(r), poll_s=0.05):
    pass
"""
    check = sc.JobCheck(jd)
    with mock.patch.dict(os.environ, {"VOYAGER_MIN_FREE_RAM_MB": "0"}):
        with workslot.heavy_slot(root, kind="compact", priority="background", inv="case-a"):
            assert check() is True  # no user waiter yet
            p = _spawn_helper(waiter_code, {"VOYAGER_MIN_FREE_RAM_MB": "0"})
            try:
                deadline = time.monotonic() + 10
                while not waiter_ready.is_file() and time.monotonic() < deadline:
                    time.sleep(0.05)
                assert waiter_ready.is_file()
                # Before completing one unit, compaction keeps going so it makes progress
                assert check() is True
                # After completing one unit, it yields cleanly at its safe point
                assert check.completed_unit() is False
                assert "user" in check.reason.lower()
            finally:
                if p.poll() is None:
                    p.kill()
                    p.wait()


def test_pdf_slot_works_while_heavy_slot_busy(tmp_path):
    """PDF export has its own 1-at-a-time lock and is never blocked by the heavy slot."""
    from voyager import workslot

    root = tmp_path / "investigations"
    _make_inv(root, "case-a", "Case Alpha")
    with mock.patch.dict(os.environ, {"VOYAGER_MIN_FREE_RAM_MB": "0"}):
        with workslot.heavy_slot(root, kind="report", inv="case-a"):
            with workslot.pdf_slot(root):
                assert workslot.status_snapshot(root)["busy"] is True


def test_search_slot_profiler_and_resumed_export_and_wait_log(tmp_path):
    """Profiler (max_jobs=1) gets slot-1 while slot-0 is held; resumed running window claims slot & logs wait."""
    import argparse
    from voyager import splunk_export as se, voyager_settings, workslot

    root = tmp_path / "investigations"
    inv = _make_inv(root, "case-a", "Case Alpha")
    out_dir = inv / "pull"
    out_dir.mkdir(parents=True)
    # Installation max_jobs = 2
    with mock.patch.object(voyager_settings, "load", return_value={"max_jobs": 2}):
        # Hold slot-0 (e.g. another investigation)
        s0 = workslot.try_acquire_search_slot(root, limit=2)
        assert s0 is not None and s0.index == 0
        try:
            # Profiler with per-process max_jobs=1 still gets slot-1 (installation limit is 2)
            s1 = workslot.try_acquire_search_slot(root)
            assert s1 is not None and s1.index == 1
            s1.release()

            # Resumed export with 1 running window + 1 pending window while slot-0 is held:
            # resumed window claims slot-1, pending window cannot submit -> logs wait once, never cancels resumed!
            man = se.Manifest(out_dir)
            man.data = {
                "version": 1, "query": "index=main", "query_sha256": se.query_hash("index=main"),
                "earliest": 100, "latest": 300, "chunk": "100s", "format": "jsonl", "app": "search",
                "search_level": "fast",
                "windows": [
                    {"n": 1, "earliest": 100, "latest": 200, "state": "running", "sid": "sid-resumed",
                     "attempts": 1, "notes": []},
                    {"n": 2, "earliest": 200, "latest": 300, "state": "pending", "sid": None,
                     "attempts": 0, "notes": []},
                ],
            }
            man.save()
            logs = []
            polls = [0]

            class FakeSp:
                def __init__(self):
                    self.created = []
                    self.cancelled = []

                def create(self, *a, **kw):
                    self.created.append(a)
                    return f"sid-new-{len(self.created)}"

                def job(self, sid):
                    polls[0] += 1
                    # Keep resumed window running for 2 polls, then finish both
                    done = polls[0] >= 3 or sid.startswith("sid-new-")
                    return {"isDone": done, "resultCount": 0, "diskUsage": 0}

                def control(self, sid, action, **kw):
                    if action == "cancel":
                        self.cancelled.append(sid)

            sp = FakeSp()
            args = argparse.Namespace(
                query="index=main", out_dir=str(out_dir), earliest="100", latest="300", chunk="100s",
                format="jsonl", app="search", max_jobs=2, poll=0.01, job_ttl=600, max_attempts=2,
                accept_incomplete=False, keep_jobs=False, page_size=100, merge=False, no_pack=True,
                retry_failed=False, search_level="fast", quota_mb=0,
            )
            with mock.patch.object(se, "log", side_effect=logs.append), \
                    mock.patch.object(se, "download_job", return_value=0), \
                    mock.patch.object(se, "summarize"):
                se.run(args, sp)
            # Pending window waited while slot-0 + resumed slot-1 filled global_limit=2, logged once, then ran
            wait_msgs = [m for m in logs if "Waiting for a Splunk search slot" in m]
            assert len(wait_msgs) == 1, logs
            assert len(sp.created) == 1
        finally:
            s0.release()


def test_watchdog_memory_limit_ignores_low_free_ram():
    """Supervisor watchdog ceiling stays at physical-RAM share even when free RAM is very low."""
    from voyager import memguard, watchdog

    with mock.patch.dict(os.environ, {}, clear=False):
        os.environ.pop(memguard.LIMIT_ENV, None)
        with mock.patch.object(memguard, "total_physical_mb", return_value=32768), \
                mock.patch.object(memguard, "available_physical_mb", return_value=200):
            assert watchdog.memory_limit_mb() == memguard.CAP_MB


def test_owner_compact_yields_and_resumes_when_slot_frees(tmp_path):
    """Owner-started Compact that yields to a waiting user job returns to waiting and resumes itself to done."""
    from app.services import workbench as wb

    root = tmp_path / "investigations"
    inv_a = _make_inv(root, "case-a", "Case Alpha")
    _make_inv(root, "case-b", "Case Beta")
    jd = inv_a / "jobs" / "compact-owner"
    jd.mkdir(parents=True)
    runs_log = tmp_path / "compact_runs.txt"
    yielded_flag = tmp_path / "compact_yielded.flag"

    # Simulated owner-started compact step that exits YIELD_SLOT_CODE on first run, 0 on second run
    step_script = tmp_path / "fake_compact.py"
    step_script.write_text(
        f"""
import sys
from pathlib import Path
from voyager import jobrun
log = Path({str(runs_log)!r})
n = len(log.read_text(encoding="utf-8").splitlines()) if log.is_file() else 0
with open(log, "a", encoding="utf-8") as fh:
    fh.write(f"run-{{n + 1}}\\n")
if n == 0:
    Path({str(yielded_flag)!r}).write_text("yielded", encoding="utf-8")
    sys.exit(jobrun.YIELD_SLOT_CODE)
sys.exit(0)
""",
        encoding="utf-8",
    )
    job = {
        "id": "compact-owner",
        "kind": "compact",
        "title": "Compact storage",
        "status": "queued",
        "step": 0,
        "meta": {"compact": True, "by": "Compact"},
        "steps": [{"name": "Compact storage", "argv": ["{python}", "-m", "voyager.storage_compact", "compact", str(inv_a)]}],
    }
    (jd / "job.json").write_text(json.dumps(job), encoding="utf-8")

    # Run jobrun with step argv overridden to fake_compact.py (still classified as heavy kind="compact" via a wrapper)
    runner_code = f"""
import sys
from pathlib import Path
from voyager import jobrun, workslot
orig = workslot.step_heavy_kind
workslot.step_heavy_kind = lambda argv: "compact"
job = jobrun.Job({str(jd)!r})
d = jobrun.read(job.path)
d["steps"][0]["argv"] = [sys.executable, "-B", {str(step_script)!r}]
jobrun.write(job.path, d)
sys.exit(job.run())
"""
    user_done = tmp_path / "user_done.flag"
    user_code = f"""
import time
from pathlib import Path
from voyager import workslot
with workslot.heavy_slot(Path({str(root)!r}), kind="report", priority="user", inv="case-b",
                         inv_name="Case Beta", poll_s=0.02):
    time.sleep(0.35)
Path({str(user_done)!r}).write_text("done", encoding="utf-8")
"""
    p_compact = _spawn_helper(runner_code, {"VOYAGER_MIN_FREE_RAM_MB": "0"})
    p_user = None
    try:
        # Wait until compact finishes run-1 and yields
        deadline = time.monotonic() + 10
        while not yielded_flag.is_file() and time.monotonic() < deadline:
            time.sleep(0.02)
        assert yielded_flag.is_file()
        # Immediately start user job so compact sees the slot busy while re-waiting
        p_user = _spawn_helper(user_code, {"VOYAGER_MIN_FREE_RAM_MB": "0"})
        _, err_u = p_user.communicate(timeout=15)
        assert p_user.returncode == 0, err_u
        _, err_c = p_compact.communicate(timeout=15)
        assert p_compact.returncode == 0, err_c
    finally:
        for p in (p_compact, p_user):
            if p is not None and p.poll() is None:
                p.kill()
                p.wait()

    assert user_done.is_file()
    assert runs_log.read_text(encoding="utf-8").splitlines() == ["run-1", "run-2"]
    assert wb.job_status(inv_a, "compact-owner", tail=0)["status"] == "done"
    assert not wb.compaction._user_stopped(inv_a)


def test_search_slot_wait_stage_is_restored_after_slot_acquired(tmp_path):
    """progress.stage('Waiting for a Splunk search slot') is restored once a search slot is acquired."""
    import argparse
    from voyager import progress, splunk_export as se, voyager_settings, workslot

    root = tmp_path / "investigations"
    inv = _make_inv(root, "case-a", "Case Alpha")
    out_dir = inv / "pull"
    out_dir.mkdir(parents=True)
    stage_file = tmp_path / "stage.json"
    stages_seen = []

    with mock.patch.dict(os.environ, {progress.ENV: str(stage_file)}), \
            mock.patch.object(voyager_settings, "load", return_value={"max_jobs": 1}):
        progress.stage("Searching group g1")
        s0 = workslot.try_acquire_search_slot(root, limit=1)
        assert s0 is not None
        try:
            man = se.Manifest(out_dir)
            man.data = {
                "version": 1, "query": "index=main", "query_sha256": se.query_hash("index=main"),
                "earliest": 100, "latest": 200, "chunk": "100s", "format": "jsonl", "app": "search",
                "search_level": "fast",
                "windows": [
                    {"n": 1, "earliest": 100, "latest": 200, "state": "pending", "sid": None,
                     "attempts": 0, "notes": []},
                ],
            }
            man.save()
            sleeps = [0]

            def fake_sleep(_s):
                sleeps[0] += 1
                if stage_file.is_file():
                    stages_seen.append(json.loads(stage_file.read_text(encoding="utf-8")).get("stage"))
                if sleeps[0] == 1:
                    s0.release()

            class FakeSp:
                def create(self, *a, **kw):
                    if stage_file.is_file():
                        stages_seen.append(json.loads(stage_file.read_text(encoding="utf-8")).get("stage"))
                    return "sid-1"

                def job(self, sid):
                    return {"isDone": True, "resultCount": 0, "diskUsage": 0}

                def control(self, sid, action, **kw):
                    pass

            args = argparse.Namespace(
                query="index=main", out_dir=str(out_dir), earliest="100", latest="200", chunk="100s",
                format="jsonl", app="search", max_jobs=1, poll=0.01, job_ttl=600, max_attempts=2,
                accept_incomplete=False, keep_jobs=False, page_size=100, merge=False, no_pack=True,
                retry_failed=False, search_level="fast", quota_mb=0,
            )
            with mock.patch.object(se.time, "sleep", side_effect=fake_sleep), \
                    mock.patch.object(se, "download_job", return_value=0), \
                    mock.patch.object(se, "summarize"):
                se.run(args, FakeSp())
        finally:
            s0.release()

    assert "Waiting for a Splunk search slot" in stages_seen
    final_stage = json.loads(stage_file.read_text(encoding="utf-8")).get("stage")
    assert final_stage == "Searching group g1", f"stage was not restored: {final_stage!r} (seen={stages_seen})"


def test_a1_stop_ends_waiting_compaction_immediately(tmp_path):
    """A1: Stop on a compaction job waiting for the heavy slot ends it promptly as stopped with no queue entry."""
    from app.services import workbench as wb
    from voyager import workslot

    root = tmp_path / "investigations"
    _make_inv(root, "case-a", "Case Alpha")
    inv_b = _make_inv(root, "case-b", "Case Beta")
    jd = inv_b / "jobs" / "compact-wait"
    jd.mkdir(parents=True)
    job = {
        "id": "compact-wait",
        "kind": "compact",
        "title": "Compact storage",
        "status": "queued",
        "step": 0,
        "meta": {"compact": True, "by": "Compact"},
        "steps": [{"name": "Compact storage", "argv": ["{python}", "-m", "voyager.storage_compact", "compact", str(inv_b)]}],
    }
    (jd / "job.json").write_text(json.dumps(job), encoding="utf-8")

    env = dict(os.environ, PYTHONPATH=str(ROOT), VOYAGER_MIN_FREE_RAM_MB="0")
    env.pop(workslot.HELD_ENV, None)
    with mock.patch.dict(os.environ, {"VOYAGER_MIN_FREE_RAM_MB": "0"}):
        with workslot.heavy_slot(root, kind="report", inv="case-a", inv_name="Case Alpha"):
            p = subprocess.Popen(
                [sys.executable, "-B", "-m", "voyager.jobrun", str(jd)],
                cwd=str(ROOT), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    st = wb.job_status(inv_b, "compact-wait", tail=0)
                    if st.get("status") == "waiting":
                        break
                    time.sleep(0.05)
                assert wb.job_status(inv_b, "compact-wait", tail=0)["status"] == "waiting"
                with mock.patch.object(wb.core, "inv_dir", return_value=inv_b):
                    wb.stop_job("case-b", "compact-wait")
                p.wait(timeout=5)
                assert wb.job_status(inv_b, "compact-wait", tail=0)["status"] == "stopped"
                assert workslot.status_snapshot(root)["waiting"] == 0
            finally:
                if p.poll() is None:
                    p.kill()
                    p.wait()


def test_a2_child_exits_and_cleans_temp_when_holder_killed(tmp_path):
    """A2: A child holding an inherited slot token exits promptly when its holder dies and cleans temp dir."""
    root = tmp_path / "investigations"
    _make_inv(root, "case-a", "Case Alpha")
    temp_dir = tmp_path / "sv-digest-orphan"
    temp_dir.mkdir()
    child_pid_file = tmp_path / "child.pid"
    holder_ready = tmp_path / "holder.ready"

    child_code = f"""
import os, shutil, time
from pathlib import Path
from voyager import workslot
Path({str(child_pid_file)!r}).write_text(str(os.getpid()), encoding="utf-8")
stop = workslot.watch_holder(Path({str(root)!r}), on_gone=lambda: shutil.rmtree({str(temp_dir)!r}, ignore_errors=True), poll_s=0.1)
try:
    time.sleep(30)
finally:
    stop.set()
"""
    holder_code = f"""
import os, subprocess, sys, time
from pathlib import Path
from voyager import workslot
with workslot.heavy_slot(Path({str(root)!r}), kind="digest", inv="case-a") as tok:
    env = dict(os.environ, PYTHONPATH={str(ROOT)!r}, VOYAGER_WORKSLOT_HELD=tok)
    subprocess.Popen([sys.executable, "-B", "-c", {child_code!r}], cwd={str(ROOT)!r}, env=env)
    Path({str(holder_ready)!r}).write_text("ready", encoding="utf-8")
    time.sleep(30)
"""
    p = _spawn_helper(holder_code, {"VOYAGER_MIN_FREE_RAM_MB": "0"})
    child_pid = None
    try:
        deadline = time.monotonic() + 10
        while not (holder_ready.is_file() and child_pid_file.is_file()) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert child_pid_file.is_file()
        child_pid = int(child_pid_file.read_text(encoding="utf-8").strip())
        # Kill only the holder; child must detect dead holder, remove temp_dir, and exit on its own
        p.kill()
        p.wait(timeout=5)
        import psutil
        deadline = time.monotonic() + 5
        while psutil.pid_exists(child_pid) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert not psutil.pid_exists(child_pid), "orphan child stayed alive after holder died"
        assert not temp_dir.exists(), "orphan temp dir was not cleaned up"
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()
        if child_pid:
            import psutil
            try:
                psutil.Process(child_pid).kill()
            except Exception:
                pass


def test_a3_adapted_ceiling_wait_and_lowered_memory_failure_budget(tmp_path):
    """A3: Wait (bounded) when adapted ceiling is far below fixed; lowered-ceiling MemoryLimit does not spend normal budget."""
    from voyager import memguard, workslot
    from voyager.sources import digest_fallback

    root = tmp_path / "investigations"
    inv = _make_inv(root, "case-a", "Case Alpha")
    ed = inv / "entities"
    waits = []

    # 32 GB total -> fixed 6144 MB; 1800 MB free -> adapted 1024 MB (< 70% of 6144) -> retry waits up to bounded max then starts
    with mock.patch.dict(os.environ, {"VOYAGER_MIN_FREE_RAM_MB": "512", "VOYAGER_ADAPTED_WAIT_MAX_S": "0.15"}), \
            mock.patch.object(memguard, "total_physical_mb", return_value=32768), \
            mock.patch.object(memguard, "available_physical_mb", return_value=1800):
        os.environ.pop(memguard.LIMIT_ENV, None)
        t0 = time.monotonic()
        with workslot.heavy_slot(root, kind="report", inv="case-a", wait_for_full_ceiling=True,
                                 on_wait=lambda r, k: waits.append((r, k)), poll_s=0.03):
            pass
        assert time.monotonic() - t0 >= 0.12
    assert any(k == "low_memory" and "ceiling" in r.lower() for r, k in waits), waits

    # Digest fallback: first lowered-ceiling MemoryLimit does NOT block report_failure; second (bounded) DOES
    digest_fallback.record_failure(ed, 100.0, "MemoryLimit", {"limit_phase": "analyze", "limit_lowered": True})
    assert digest_fallback.report_failure(ed, 100.0) is None
    digest_fallback.record_failure(ed, 100.0, "MemoryLimit", {"limit_phase": "analyze", "limit_lowered": True})
    assert digest_fallback.report_failure(ed, 100.0) == "MemoryLimit"


def test_a6_topup_releases_global_lock_before_heavy_slot_wait(tmp_path):
    """A6: A top-up releases .topup.lock before waiting for heavy_slot so other cases' downloads proceed."""
    from voyager import topup, topup_replay as tr

    root = tmp_path / "investigations"
    inv_a = _make_inv(root, "case-a", "Case Alpha")
    inv_b = _make_inv(root, "case-b", "Case Beta")
    locks_a = topup.acquire(inv_a, "entities-a", lambda: None, pause=0.02)
    try:
        att = tr.Attempt(inv_a / "entities", "entities-a", ["actions"], {}, mock.MagicMock(),
                         lambda _: None, lambda: None,
                         release_global=lambda: topup.release(locks_a, 0))
        att.release_global()
        # Another case's top-up can now acquire .topup.lock immediately
        locks_b = topup.acquire(inv_b, "entities-b", lambda: None, pause=0.02)
        topup.release(locks_b)
    finally:
        topup.release(locks_a)


def test_nit_status_snapshot_does_not_take_slot_lock(tmp_path):
    """Nit: status_snapshot reads holder liveness without taking the OS slot lock."""
    from voyager import workslot

    root = tmp_path / "investigations"
    _make_inv(root, "case-a", "Case Alpha")
    with mock.patch.dict(os.environ, {"VOYAGER_MIN_FREE_RAM_MB": "0"}):
        with workslot.heavy_slot(root, kind="report", inv="case-a"):
            with mock.patch.object(workslot, "_try_lock_file", side_effect=AssertionError("must not lock")):
                snap = workslot.status_snapshot(root)
            assert snap["busy"] is True and snap["kind"] == "report"


def test_a2_unreadable_or_empty_holder_file_does_not_kill_live_child(tmp_path):
    """An empty or unreadable holder file while the holder process lives never kills the child; killing holder does."""
    import psutil

    root = tmp_path / "investigations"
    _make_inv(root, "case-a", "Case Alpha")
    child_pid_file = tmp_path / "child.pid"
    holder_ready = tmp_path / "holder.ready"

    child_code = f"""
import os, time
from pathlib import Path
from voyager import workslot
Path({str(child_pid_file)!r}).write_text(str(os.getpid()), encoding="utf-8")
stop = workslot.watch_holder(Path({str(root)!r}), poll_s=0.05)
try:
    time.sleep(30)
finally:
    stop.set()
"""
    holder_code = f"""
import os, subprocess, sys, time
from pathlib import Path
from voyager import workslot
with workslot.heavy_slot(Path({str(root)!r}), kind="digest", inv="case-a") as tok:
    env = dict(os.environ, PYTHONPATH={str(ROOT)!r}, VOYAGER_WORKSLOT_HELD=tok)
    subprocess.Popen([sys.executable, "-B", "-c", {child_code!r}], cwd={str(ROOT)!r}, env=env)
    Path({str(holder_ready)!r}).write_text("ready", encoding="utf-8")
    time.sleep(30)
"""
    p = _spawn_helper(holder_code, {"VOYAGER_MIN_FREE_RAM_MB": "0"})
    child_pid = None
    try:
        deadline = time.monotonic() + 10
        while not (holder_ready.is_file() and child_pid_file.is_file()) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert child_pid_file.is_file()
        child_pid = int(child_pid_file.read_text(encoding="utf-8").strip())
        # Corrupt / empty the holder file while holder is still alive: child must NOT exit
        (root / ".heavy-slot.lock").write_text("{half-written", encoding="utf-8")
        time.sleep(0.45)
        assert psutil.pid_exists(child_pid), "child died on half-written holder file while holder was alive"
        (root / ".heavy-slot.lock").write_text("", encoding="utf-8")
        time.sleep(0.45)
        assert psutil.pid_exists(child_pid), "child died on empty holder file while holder was alive"
        # Now kill the holder process: child must exit within ~1s
        p.kill()
        p.wait(timeout=5)
        t0 = time.monotonic()
        while psutil.pid_exists(child_pid) and (time.monotonic() - t0) < 3.0:
            time.sleep(0.05)
        assert not psutil.pid_exists(child_pid), "child stayed alive after holder died"
        assert (time.monotonic() - t0) < 1.5
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()
        if child_pid:
            try:
                psutil.Process(child_pid).kill()
            except Exception:
                pass


def test_a12_ordinary_memory_starts_immediately_and_queued_job_shows_queue_reason(tmp_path):
    """A12: Ordinary memory (4500 MB on 16 GB) starts at once; queued waiter shows queue reason and doesn't spend bound."""
    import threading
    from voyager import memguard, workslot

    root = tmp_path / "investigations"
    _make_inv(root, "case-a", "Case Alpha")
    _make_inv(root, "case-b", "Case Beta")

    # 1) Ordinary job on 16 GB with 4500 MB free starts immediately with no wait
    waits = []
    with mock.patch.dict(os.environ, {"VOYAGER_MIN_FREE_RAM_MB": "512", "VOYAGER_ADAPTED_WAIT_MAX_S": "5.0"}), \
            mock.patch.object(memguard, "total_physical_mb", return_value=16384), \
            mock.patch.object(memguard, "available_physical_mb", return_value=4500):
        os.environ.pop(memguard.LIMIT_ENV, None)
        t0 = time.monotonic()
        with workslot.heavy_slot(root, kind="report", inv="case-a",
                                 on_wait=lambda r, k: waits.append((r, k)), poll_s=0.03):
            pass
        assert (time.monotonic() - t0) < 0.5
        assert waits == []

    # 2) Retry job queued behind another shows queue reason first, and only spends its 0.2s bound after slot frees
    retry_waits = []
    holder_entered = threading.Event()
    holder_release = threading.Event()
    acquired_at = []

    def holder():
        with workslot.heavy_slot(root, kind="report", inv="case-a", inv_name="Case Alpha", poll_s=0.02):
            holder_entered.set()
            holder_release.wait(timeout=5)

    def waiter():
        holder_entered.wait(timeout=5)
        with workslot.heavy_slot(root, kind="report", inv="case-b", inv_name="Case Beta",
                                 wait_for_full_ceiling=True,
                                 on_wait=lambda r, k: retry_waits.append((r, k)), poll_s=0.02):
            acquired_at.append(time.monotonic())

    with mock.patch.dict(os.environ, {"VOYAGER_MIN_FREE_RAM_MB": "512", "VOYAGER_ADAPTED_WAIT_MAX_S": "0.20"}), \
            mock.patch.object(memguard, "total_physical_mb", return_value=16384), \
            mock.patch.object(memguard, "available_physical_mb", return_value=4500):
        os.environ.pop(memguard.LIMIT_ENV, None)
        t1 = threading.Thread(target=holder)
        t2 = threading.Thread(target=waiter)
        t1.start()
        t2.start()
        holder_entered.wait(timeout=5)
        time.sleep(0.25)  # longer than the 0.20s bound while slot is still held
        released_at = time.monotonic()
        holder_release.set()
        t1.join(timeout=10)
        t2.join(timeout=10)

    assert len(retry_waits) >= 2, retry_waits
    assert retry_waits[0][1] == "heavy_slot" and "Case Alpha" in retry_waits[0][0]
    assert any(k == "low_memory" and "ceiling" in r.lower() for r, k in retry_waits[1:]), retry_waits
    assert acquired_at and (acquired_at[0] - released_at) >= 0.15


def test_stale_holder_record_of_live_process_does_not_stall_waiter(tmp_path):
    """A stale holder record pointing to a live PID with a FREE OS lock must NOT stall the next waiter."""
    from voyager import jobrun

    root = tmp_path / "investigations"
    _make_inv(root, "case-a", "Case Alpha")
    _make_inv(root, "case-b", "Case Beta")
    # Write a stale record for our own live PID, without holding the OS lock
    (root / ".heavy-slot.lock").write_text(json.dumps({
        "token": "stale-token",
        "pid": os.getpid(),
        "pid_ctime": jobrun.ctime(os.getpid()),
        "kind": "digest",
        "inv": "case-a",
        "inv_name": "Case Alpha",
        "since": time.time(),
    }), encoding="utf-8")

    # Separate process must acquire the free OS lock immediately despite the stale live-PID record
    done_flag = tmp_path / "acquired.flag"
    code = f"""
from pathlib import Path
from voyager import workslot
with workslot.heavy_slot(Path({str(root)!r}), kind="report", inv="case-b", inv_name="Case Beta", poll_s=0.05):
    Path({str(done_flag)!r}).write_text("ok", encoding="utf-8")
"""
    p = _spawn_helper(code, {"VOYAGER_MIN_FREE_RAM_MB": "0"})
    try:
        _, err = p.communicate(timeout=3)
        assert p.returncode == 0, err
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()
    assert done_flag.read_text(encoding="utf-8") == "ok"
