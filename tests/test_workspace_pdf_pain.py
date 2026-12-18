"""Tests for workspace and PDF failure recovery and status-bridge visibility."""
import json
import sqlite3
from types import SimpleNamespace

from app import create_app
from app.services.workbench import core, jobs
from voyager import updater, voyager_settings
from voyager.analyzers.incident import pdf_binary, pdf_report, workspace


def _minimal_snap():
    return {
        "written": 1766000000.0,
        "period": [1765990000.0, 1766000000.0],
        "keys": ["192.0.2.10"],
        "episodes": [],
        "relations": [],
        "entities": [],
        "kpis": {},
        "answers": [],
    }


def test_generate_pdf_report_falls_back_when_html_render_raises(monkeypatch):
    def boom(*_a, **_kw):
        raise RuntimeError("render boom")

    monkeypatch.setattr(pdf_report, "render_pdf_report", boom)
    data, engine = pdf_binary.generate_pdf_report("Case Alpha", _minimal_snap(), allow_browser=True)
    assert engine == "pure-python"
    assert data.startswith(b"%PDF-") and b"%%EOF" in data[-128:]


def _make_app(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    monkeypatch.setattr(core, "INV_ROOT", tmp_path / "investigations")
    app = create_app(data_dir=data_dir)
    app.config["TESTING"] = True
    case = core.INV_ROOT / "case-alpha"
    (case / "entities").mkdir(parents=True, exist_ok=True)
    (case / "investigation.json").write_text(json.dumps({"slug": "case-alpha", "name": "Case Alpha"}))
    client = app.test_client()
    client.environ_base["HTTP_X_VOYAGER_TOKEN"] = app.config["VOYAGER_TOKEN"]
    return client, case


def test_api_workspace_locked_and_corrupt_return_json_and_record_problem(tmp_path, monkeypatch):
    from app.services.workbench import problems

    client, case = _make_app(tmp_path, monkeypatch)

    def locked(_ed, timeout=5.0):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(workspace, "read", locked)
    r = client.get("/api/inv/case-alpha/workspace")
    assert r.status_code == 503
    assert r.is_json
    line = problems.status_line(case)
    assert "workspace failed locked" in line

    def corrupt(_ed, timeout=5.0):
        raise sqlite3.DatabaseError("Missing workspace part for snapshot")

    monkeypatch.setattr(workspace, "read", corrupt)
    r2 = client.get("/api/inv/case-alpha/workspace")
    assert r2.status_code == 500
    assert r2.is_json
    line2 = problems.status_line(case)
    assert "workspace failed corrupt" in line2


def test_api_workspace_export_pdf_records_missing_error_and_ok(tmp_path, monkeypatch):
    from app.services.workbench import problems

    client, case = _make_app(tmp_path, monkeypatch)

    monkeypatch.setattr(workspace, "read_bundle", lambda _ed, timeout=5.0: None)
    r_miss = client.post("/api/inv/case-alpha/workspace/export?what=pdf-file", json={})
    assert r_miss.status_code == 404
    assert "pdf missing" in problems.status_line(case)

    bundle = {"generation": "g1", "snap": _minimal_snap(), "report": "<html></html>",
              "creds": [], "proof": True, "workbook": True}
    monkeypatch.setattr(workspace, "read_bundle", lambda _ed, timeout=5.0: bundle)

    def fail_pdf(*_a, **_kw):
        raise RuntimeError("secret path C:/Users/alice/host.example.com")

    monkeypatch.setattr(pdf_binary, "generate_pdf_report", fail_pdf)
    r_err = client.post("/api/inv/case-alpha/workspace/export?what=pdf-file", json={})
    assert r_err.status_code == 500
    assert r_err.is_json
    line_err = problems.status_line(case)
    assert "pdf failed error" in line_err
    assert "alice" not in line_err and "example.com" not in line_err

    monkeypatch.setattr(pdf_binary, "generate_pdf_report", lambda *_a, **_kw: (b"%PDF-1.4\n%%EOF\n", "pure-python"))
    r_ok = client.post("/api/inv/case-alpha/workspace/export?what=pdf-file", json={})
    assert r_ok.status_code == 200
    assert "pdf ok" in problems.status_line(case)


def test_problem_endpoint_sanitises_and_status_bridge_renders_line(tmp_path, monkeypatch):
    from app.services.workbench import problems
    from app.services.workbench.status import StatusBridge, shutil

    client, case = _make_app(tmp_path, monkeypatch)

    r = client.post("/api/inv/case-alpha/workspace/problem", json={
        "kind": "workspace",
        "state": "failed",
        "reason": "timeout",
        "step": "fetch",
        "detail": "192.0.2.55 alice@example.com C:/secret",
    })
    assert r.status_code == 200
    line = problems.status_line(case)
    assert line.startswith("- Problems: workspace failed timeout; pdf unknown; last ")
    assert "192.0.2.55" not in line and "alice" not in line and "secret" not in line

    # Unknown reason word is mapped to fixed "error", never echoed
    r2 = client.post("/api/inv/case-alpha/workspace/problem", json={
        "kind": "pdf",
        "state": "failed",
        "reason": "host.example.com-crashed",
        "step": "export",
    })
    assert r2.status_code == 200
    line2 = problems.status_line(case)
    assert "pdf failed error" in line2
    assert "example.com" not in line2

    # Verify StatusBridge includes the Problems line for active cases
    monkeypatch.setattr(shutil, "disk_usage", lambda _: SimpleNamespace(free=512 * 1048576))
    monkeypatch.setattr(jobs, "_shown_alive", lambda *_: False)
    monkeypatch.setattr(updater, "running_version", lambda: {"sha": "abcdef123456"})
    monkeypatch.setattr(updater, "status", {"checked": "2026-12-18T10:00:00+00:00"})
    monkeypatch.setattr(voyager_settings, "SETTINGS_PATH", tmp_path / "settings.json")
    voyager_settings.save({"source_repo": "owner/shapes", "posting_enabled": True, "update_interval": 15})

    class FakeGH:
        base = "https://example.com"
        body = ""
        def repo_info(self, *, strict=False):
            return {"id": 71, "full_name": "owner/shapes", "private": True}
        def issues(self, *, strict=False):
            return []
        def create_issue_info(self, title, body, *, strict=False):
            self.body = body
            return {"number": 1, "title": title, "body": body, "repository_url": f"{self.base}/repos/owner/shapes"}

    gh = FakeGH()
    StatusBridge().tick(gh=gh, now=1766050000.0)
    assert "- Problems: workspace failed timeout; pdf failed error; last " in gh.body
    assert "example.com" not in gh.body


def test_problems_start_and_finish_duration(tmp_path):
    from app.services.workbench import problems

    case = tmp_path / "case-beta"
    case.mkdir()
    assert problems.start(case, "workspace", "read", now=1766000000.0)
    line_running = problems.status_line(case)
    assert "workspace running since 2025-12-17T19:33:20Z" in line_running
    assert "last 2025-12-17T19:33:20Z" in line_running

    assert problems.record(case, "workspace", "ok", step="read", now=1766000004.0)
    line_done = problems.status_line(case)
    assert "workspace ok 4s" in line_done

    assert problems.start(case, "pdf", "pdf", now=1766000010.0)
    assert "pdf running since 2025-12-17T19:33:30Z" in problems.status_line(case)
    assert problems.record(case, "pdf", "failed", "timeout", "pdf", now=1766000193.0)
    assert "pdf failed timeout 183s" in problems.status_line(case)


def test_html_to_pdf_bytes_bails_promptly_on_nonzero_exit(tmp_path, monkeypatch):
    import subprocess
    import time

    fake_exe = tmp_path / "fake-browser.exe"
    fake_exe.write_bytes(b"")

    class FakeProc:
        returncode = 1
        def wait(self, timeout=None):
            return 1
        def kill(self):
            pass

    monkeypatch.setattr(subprocess, "Popen", lambda *a, **kw: FakeProc())
    t0 = time.monotonic()
    data, engine = pdf_binary.html_to_pdf_bytes("<html></html>", timeout_s=30.0, browser=str(fake_exe))
    elapsed = time.monotonic() - t0
    assert data == b"" and engine == ""
    assert elapsed < 3.0
