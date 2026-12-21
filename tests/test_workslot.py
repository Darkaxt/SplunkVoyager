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
    samples = iter([100, 100, 2048])
    reasons = []

    def fake_avail():
        try:
            return next(samples)
        except StopIteration:
            return 2048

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
