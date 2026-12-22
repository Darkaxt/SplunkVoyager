"""Tests for process memory safety net (voyager/memguard.py), top-up/report MemoryLimit handling,
and status page reporting of phase, analyzer, and peak RSS."""
import sqlite3
import time
from unittest import mock

import pytest


def test_default_limit_scales_from_ram_with_floor_and_cap():
    from voyager import memguard
    assert memguard.default_limit_mb(total_phys_mb=2048) == 1024        # floor
    assert memguard.default_limit_mb(total_phys_mb=8192) == int(8192 * 0.35)
    assert memguard.default_limit_mb(total_phys_mb=16384) == int(16384 * 0.35)
    assert memguard.default_limit_mb(total_phys_mb=65536) == 6144       # cap


def test_guard_tracks_phase_analyzer_and_peak_rss():
    from voyager import memguard
    samples = iter([100 * 1048576, 150 * 1048576, 220 * 1048576, 180 * 1048576])
    with mock.patch.object(memguard, "_measure_bytes", side_effect=lambda: next(samples, 180 * 1048576)):
        g = memguard.MemoryGuard(limit_mb=4096, poll_s=60.0)
        with g:
            with g.scope("unit", "directory"):
                g.sample()
            with g.scope("local report", ""):
                g.sample()
    assert g.peak_mb >= 220
    assert g.peaks.get("unit:directory", 0) >= 150
    assert g.peaks.get("local report", 0) >= 180


def test_guard_raises_memory_limit_with_phase_and_analyzer():
    from voyager import memguard
    with mock.patch.object(memguard, "_measure_bytes", return_value=512 * 1048576):
        g = memguard.MemoryGuard(limit_mb=256, poll_s=60.0)
        with g:
            with pytest.raises(memguard.MemoryLimit) as exc_info:
                with g.scope("modules", "dns"):
                    g.check()
    exc = exc_info.value
    assert exc.phase == "modules"
    assert exc.analyzer == "dns"
    assert exc.limit_mb == 256
    assert "MemoryLimit" in str(exc)
    assert "dns" in str(exc)


def test_guard_watchdog_trips_and_calls_on_limit():
    from voyager import memguard
    seen = []
    high = [False]
    with mock.patch.object(memguard, "_measure_bytes", side_effect=lambda: (600 if high[0] else 64) * 1048576):
        g = memguard.MemoryGuard(
            limit_mb=256,
            poll_s=0.02,
            inject_async=False,
            on_limit=lambda p, a, used, lim: seen.append((p, a, used, lim)),
        )
        with g:
            with g.scope("unit", "app_audit"):
                high[0] = True
                deadline = time.monotonic() + 2.0
                while not seen and time.monotonic() < deadline:
                    time.sleep(0.02)
            with pytest.raises(memguard.MemoryLimit) as exc_info:
                g.check()
    assert seen and seen[0][:2] == ("unit", "app_audit")
    assert exc_info.value.phase == "unit"
    assert exc_info.value.analyzer == "app_audit"


def test_status_page_prints_memory_limit_phase_analyzer_and_peak_rss(tmp_path):
    from app.services.workbench import status
    from voyager import topup
    case = tmp_path / "case1"
    ed = case / "entities"
    ed.mkdir(parents=True)
    # Create minimal mapper.db with topup_rev
    con = sqlite3.connect(str(ed / "mapper.db"))
    topup.bump(con)
    con.commit()
    con.close()
    jid = "entities-20261221-120000"
    rec = topup.Record(topup.home(case, jid) / topup.RECORD)
    rec.save(
        job=jid,
        queued=1700000000.0,
        started=1700000001.0,
        admitted=True,
        rev0=0,
        names=["directory"],
        sel={"directory": 1},
        plan={"groups/g01/raw/p0": 1},
        modules={"groups/g01/raw/p0": ["directory"]},
        pulls={"groups/g01/raw/p0": {"exported": True, "missing_node": False, "legacy": False, "units": {}}},
        outcome="failed",
        reason="MemoryLimit: phase unit; analyzer directory",
        limit_phase="unit",
        limit_analyzer="directory",
        peak_rss_mb=3456,
        phase_rss_mb={"export": 512, "unit:directory": 3456},
    )
    lines = status._topup_lines(case)
    dir_line = next(ln for ln in lines if ln.startswith("- Top-up directory:"))
    assert "reason MemoryLimit" in dir_line
    assert "phase unit" in dir_line
    assert "analyzer directory" in dir_line
    assert "peak_rss_mb 3456" in dir_line
    # Ensure arbitrary path-like values in limit_phase/limit_analyzer are never leaked
    rec.save(limit_phase="C:/secret/path", limit_analyzer="../bad")
    lines2 = status._topup_lines(case)
    dir_line2 = next(ln for ln in lines2 if ln.startswith("- Top-up directory:"))
    assert "secret" not in dir_line2
    assert "bad" not in dir_line2


def test_guard_tracks_cpu_seconds_per_phase_and_analyzer():
    from voyager import memguard
    clocks = iter([10.0, 10.0, 11.5, 11.5, 14.0, 14.5])
    with mock.patch.object(memguard, "_measure_bytes", return_value=200 * 1048576), \
            mock.patch.object(memguard.time, "process_time", side_effect=lambda: next(clocks, 14.5)):
        g = memguard.MemoryGuard(limit_mb=4096, poll_s=60.0)
        with g:
            with g.scope("modules", "dns"):
                pass
            with g.scope("episodes", ""):
                pass
    summary = g.summary()
    assert summary["cpu_s"] >= 4.0
    assert summary["phase_cpu_s"]["modules:dns"] == pytest.approx(1.5, abs=0.1)
    assert summary["phase_cpu_s"]["episodes"] == pytest.approx(2.5, abs=0.1)


def test_status_page_prints_resources_line_with_cpu_and_top_analyzer():
    from app.services.workbench import status
    rec = {
        "peak_rss_mb": 812,
        "cpu_s": 340.2,
        "phase_rss_mb": {"modules:dns": 610, "modules:directory": 320, "C:/secret/path:bad": 9999},
        "phase_cpu_s": {"modules:dns": 120.4, "modules:directory": 45.0, "C:/secret/path:bad": 9999.0},
    }
    line = status._resources_line(rec)
    assert line == "- Resources: peak 812 MB; cpu 340 s; top analyzer dns 610 MB / 120 s"
    assert "secret" not in line
    assert "bad" not in line


def test_snapshot_is_allowed_phase():
    from voyager import memguard
    assert "snapshot" in memguard.ALLOWED_PHASES
    assert memguard.safe_phase("snapshot") == "snapshot"


def test_status_page_shows_digest_fallback_memory_limit(tmp_path, monkeypatch):
    import json
    from app.services.workbench import core, status
    case = tmp_path / "case1"
    ed = case / "entities"
    ed.mkdir(parents=True)
    (case / "investigation.json").write_text(json.dumps({"name": "case1"}), encoding="utf-8")
    (ed / "digest_report_failure.json").write_text(json.dumps({
        "base": 1700000000.0,
        "rev": None,
        "ended": "2026-12-21T20:30:00Z",
        "error_class": "MemoryLimit",
        "limit_phase": "snapshot",
        "limit_analyzer": "incident",
        "peak_rss_mb": 6168,
    }), encoding="utf-8")
    monkeypatch.setattr(core, "INV_ROOT", tmp_path)
    bridge = status.StatusBridge()
    cases = bridge._cases()
    _, _, _, failure, _, _ = cases["case1"]
    assert failure is not None
    assert failure[1] == "MemoryLimit"
    assert "phase snapshot" in failure[2]
    assert "analyzer incident" in failure[2]
    assert "peak_rss_mb 6168" in failure[2]


def test_guard_reports_active_scope_cpu_when_tripped():
    """A scope that trips the ceiling (e.g. watchdog calling on_limit -> summary() before scope exit)
    must still report its elapsed CPU seconds, and must not double-count if the scope later unwinds."""
    from voyager import memguard
    captured = []
    # Clocks: start=10.0, outer enter=10.0, inner enter=12.0, on_limit summary=17.5,
    # inner exit=18.0, outer exit=18.5, stop=19.0
    clocks = iter([10.0, 10.0, 12.0, 17.5, 18.0, 18.5, 19.0])
    high = [False]
    with mock.patch.object(memguard, "_measure_bytes", side_effect=lambda: (600 if high[0] else 64) * 1048576), \
            mock.patch.object(memguard.time, "process_time", side_effect=lambda: next(clocks, 19.0)):
        g = memguard.MemoryGuard(
            limit_mb=256,
            poll_s=60.0,
            inject_async=False,
            on_limit=lambda *_: captured.append(g.summary()),
        )
        with g:
            with pytest.raises(memguard.MemoryLimit):
                with g.scope("analyze", "incident"):
                    with g.scope("model", ""):
                        high[0] = True
                        g.check()
    assert len(captured) == 1
    assert captured[0]["phase_cpu_s"]["analyze:incident"] == pytest.approx(7.5, abs=0.1)
    assert captured[0]["phase_cpu_s"]["model"] == pytest.approx(5.5, abs=0.1)
    final = g.summary()
    assert final["phase_cpu_s"]["analyze:incident"] == pytest.approx(8.5, abs=0.1)
    assert final["phase_cpu_s"]["model"] == pytest.approx(6.0, abs=0.1)


def test_memguard_captures_own_frames_and_rejects_unshipped_symbols():
    """Point 3 (Audit A7): capture up to 5 innermost frames from shipped repo code as
    module:function:line, and at publication accept ONLY modules shipped in the repo whose
    function is actually defined in that file."""
    import time
    from app.services.workbench import status as wb_status
    from voyager import memguard

    # Real shipped symbol accepted
    assert memguard.safe_frame("voyager.analyzers.incident.temporal.model:build_temporal_model:170") == (
        "voyager.analyzers.incident.temporal.model:build_temporal_model:170"
    )
    # Paths, stdlib, invented module, and invented function in a real module are ALL rejected (A7)
    assert memguard.safe_frame("C:/temp/secret/file.py:fn:10") == ""
    assert memguard.safe_frame("os.path:join:42") == ""
    assert memguard.safe_frame("voyager.invented_mod:fake_fn:10") == ""
    assert memguard.safe_frame("voyager.analyzers.incident.temporal.model:not_a_real_function:10") == ""

    # Watcher thread captures real shipped frames when memguard trips
    high = [False]
    tripped = []
    with mock.patch.object(memguard, "_measure_bytes", side_effect=lambda: (600 if high[0] else 64) * 1048576):
        g = memguard.MemoryGuard(
            limit_mb=256,
            poll_s=0.02,
            inject_async=False,
            on_limit=lambda *_: tripped.append(g.summary()),
        )
        with g:
            with g.scope("snapshot", "chains"):
                from voyager.analyzers.incident.temporal import model as _tm
                orig_bhc = _tm.build_hop_context

                def _slow_bhc(*a, **kw):
                    high[0] = True
                    deadline = time.monotonic() + 1.0
                    while not tripped and time.monotonic() < deadline:
                        time.sleep(0.01)
                    return orig_bhc(*a, **kw)

                with mock.patch.object(_tm, "build_hop_context", side_effect=_slow_bhc):
                    _tm.build_temporal_model("ANC", [{"obs_id": "ANC", "t0": 1.0, "time_kind": "point"}], links=[])

    assert tripped, "Expected watcher thread to trip MemoryGuard"
    lf = tripped[0].get("limit_frames") or []
    assert lf and len(lf) <= 5
    assert any(f.startswith("voyager.analyzers.incident.temporal.model:build_temporal_model:") for f in lf)

    # Status publication drops both paths AND invented identifier-shaped module/function pairs
    rec = {
        "limit_phase": "snapshot",
        "limit_analyzer": "chains",
        "peak_rss_mb": 6226,
        "cpu_s": 318.2,
        "limit_frames": [
            "voyager.analyzers.incident.temporal.model:build_temporal_model:170",
            "voyager.fake_module:fake_func:99",
            "voyager.memguard:invented_symbol:12",
            "C:/temp/leak/secret.py:oops:99",
            "voyager.analyzers.incident.workspace.chains:_compute_compromise_chains:63",
        ],
    }
    sf = wb_status._status_fields(dict(rec, kind="entities", status="failed", error_class="MemoryLimit"))
    suffix = wb_status._mem_suffix(sf)
    assert "voyager.analyzers.incident.temporal.model:build_temporal_model:170" in suffix
    assert "voyager.analyzers.incident.workspace.chains:_compute_compromise_chains:63" in suffix
    assert "fake_module" not in suffix
    assert "invented_symbol" not in suffix
    assert "secret.py" not in suffix


def test_a_failing_frame_capture_never_weakens_the_limit(monkeypatch):
    """#303: the limit is in force first; nothing is parsed while tripping; both trip paths survive a MemoryError."""
    from types import SimpleNamespace

    from voyager import memguard

    def boom(*_a, **_k):
        raise MemoryError
    monkeypatch.setattr(memguard, "ast", SimpleNamespace(parse=boom))
    for capture in (memguard.capture_own_frames, boom):
        monkeypatch.setattr(memguard, "capture_own_frames", capture)
        told, injected = [], []
        monkeypatch.setattr(memguard, "_inject_exception", lambda tid, exc: injected.append(exc) or True)
        g = memguard.MemoryGuard(limit_mb=1, on_limit=lambda *_: told.append(g.summary()))
        g._trip(5)
        assert g.tripped and g._tripped_at is not None and told and injected == [memguard.MemoryLimit]
        g = memguard.MemoryGuard(limit_mb=1, on_limit=lambda *_: told.append(1))
        try:
            g.check()
        except memguard.MemoryLimit:
            pass
        else:
            raise AssertionError("the limit did not stop the work")
        assert g.tripped and g._tripped_at is not None and len(told) == 2
