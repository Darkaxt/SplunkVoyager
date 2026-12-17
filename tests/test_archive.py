"""Archive: one action freezes a case for review. Synthetic cases only; no real runner, Splunk or GitHub."""
import json
import subprocess
import sys
from contextlib import closing
from unittest import mock

import pytest

from app.services import workbench as wb
from voyager import jobrun


def make_case(root, slug):
    d = root / slug
    (d / "jobs").mkdir(parents=True)
    jobrun.write(d / "investigation.json", {"slug": slug, "name": slug, "earliest": "-7d", "latest": "now",
                                            "created": "2026-01-01T00:00:00", "version": 1})
    return d


def add_job(d, jid, status="stopped", steps=None, **extra):
    jd = d / "jobs" / jid
    jd.mkdir(parents=True)
    jobrun.write(jd / "job.json", {"id": jid, "kind": "entities", "title": jid, "created": "2026-01-01T00:00:00",
                                   "status": status, "step": 0, "steps": steps or [{"name": "Step", "argv": ["x"]}],
                                   "lock": None, "meta": {}, "version": 1, **extra})
    return jd


def client():
    from flask import Flask
    from app.routes.workbench import workbench_bp
    app = Flask(__name__)
    app.register_blueprint(workbench_bp)
    return app.test_client()


@pytest.fixture
def root(tmp_path, monkeypatch):
    r = tmp_path / "investigations"
    r.mkdir()
    monkeypatch.setattr(wb.core, "INV_ROOT", r)
    return r


def flag(d):
    return json.loads((d / "investigation.json").read_text(encoding="utf-8")).get("archived")


def test_archiving_a_busy_case_freezes_it_first_then_stops_every_job(root):
    from voyager import archive
    a, b = make_case(root, "case-a"), make_case(root, "case-b")
    jid = "entities-20260101-000000"
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)", "jobrun", jid])
    try:
        add_job(a, jid, "running", pid=proc.pid)
        add_job(a, "entities-20260101-000001", "queued", runner=None, queued_at="2999-01-01T00:00:00")
        add_job(b, "entities-20260101-000002", "queued", runner=None, queued_at="2999-01-01T00:00:00")
        assert wb.job_status(a, jid, tail=0)["status"] == "running"
        stop = wb.jobs.stop_job
        frozen_at_stop = []

        def spy(slug, j, **kw):
            frozen_at_stop.append(archive.frozen(a) is not None)
            return stop(slug, j, **kw)
        with mock.patch.object(wb.jobs, "stop_job", side_effect=spy):
            wb.archive_investigation("case-a", wait=True)
        assert flag(a) and flag(a)["at"]
        assert frozen_at_stop == [True, True]               # the flag was durable before the first Stop
        assert proc.wait(timeout=30) is not None
        assert {wb.job_status(a, j.name, tail=0)["status"] for j in (a / "jobs").iterdir()} == {"stopped"}
        assert jobrun.read(b / "jobs" / "entities-20260101-000002" / "job.json")["status"] == "queued"
        assert flag(b) is None
    finally:
        proc.kill()


def test_every_admission_point_refuses_while_archived(root):
    from voyager import rebuild
    a = make_case(root, "case-a")
    add_job(a, "entities-20260101-000000", "stopped")
    wb.archive_investigation("case-a", wait=True)
    with pytest.raises(RuntimeError, match="archived"):
        wb._new_job(a, "entities", "Another search", [])
    with pytest.raises(RuntimeError, match="archived"):
        rebuild.require_available(a, "entities-20260101-000000")
    with mock.patch.object(wb.jobs, "_spawn") as spawn:
        with pytest.raises(RuntimeError, match="archived"):
            wb.start_job("case-a", "entities-20260101-000000")
        with pytest.raises(RuntimeError, match="archived"):
            wb.start_rebuild("case-a")
    spawn.assert_not_called()
    with pytest.raises(RuntimeError, match="archived"):
        wb._spawn(a / "jobs" / "entities-20260101-000000")
    with pytest.raises(RuntimeError, match="archived"):
        wb.delete_job("case-a", "entities-20260101-000000")
    c = client()
    for method, url, body in [
            ("post", "/api/inv/case-a/network", {"base": "index=example"}),
            ("post", "/api/inv/case-a/entities", {"values": ["192.0.2.10"]}),
            ("post", "/api/inv/case-a/entities/extend", {"earliest": "-30d"}),
            ("post", "/api/inv/case-a/network/network-20260101-000000/extend", {"earliest": "-30d"}),
            ("post", "/api/inv/case-a/report/retry", {}),
            ("post", "/api/inv/case-a/rebuild", {"confirm": "discard-and-replay"}),
            ("post", "/api/inv/case-a/compact", {}),
            ("post", "/api/inv/case-a/workspace/baseline", {"key": "k", "on": True}),
            ("post", "/api/inv/case-a/jobs/entities-20260101-000000/resume", {}),
            ("post", "/api/inv/case-a/analyzers/example", {}),
            ("patch", "/api/inv/case-a", {"earliest": "-30d"})]:
        r = getattr(c, method)(url, json=body)
        assert r.status_code == 409 and "archived" in r.json["message"], (url, r.status_code, r.get_data(True)[:200])
    assert not (a / "entities").exists()                  # refused before anything was written
    assert jobrun.read(a / "jobs" / "entities-20260101-000000" / "job.json")["status"] == "stopped"


def test_a_job_that_ignores_stop_starts_no_follow_up_work(root):
    a = make_case(root, "case-a")
    queued = add_job(a, "entities-20260101-000000", "queued")
    two = add_job(a, "entities-20260101-000001", "queued",
                  steps=[{"name": "One", "argv": ["x"]}, {"name": "Two", "argv": ["y"]}])
    child = mock.Mock()

    def archive_meanwhile():
        with mock.patch.object(wb.jobs, "stop_job"):        # Stop does not reach the runner
            wb.archive_investigation("case-a", wait=True)
        return 0
    child.wait.side_effect = archive_meanwhile
    runner = jobrun.Job(two)
    with closing(runner.log), mock.patch.object(jobrun.signal, "signal"), \
            mock.patch.object(jobrun.subprocess, "Popen", return_value=child) as launch:
        runner.run()
    assert launch.call_count == 1                          # step Two never started
    assert jobrun.read(two / "job.json")["status"] == "stopped"
    runner = jobrun.Job(queued)                            # queued before the archive: refused at dequeue
    with closing(runner.log), mock.patch.object(jobrun.signal, "signal"), \
            mock.patch.object(jobrun.subprocess, "Popen") as launch:
        runner.run()
    launch.assert_not_called()
    assert jobrun.read(queued / "job.json")["status"] == "stopped"
    with pytest.raises(RuntimeError, match="archived"):    # its follow-up job is refused too
        wb._new_job(a, "entities", "Report", [])


def test_background_schedulers_skip_an_archived_case(root):
    from voyager import storage_compact
    from voyager.sources import digest
    a, b = make_case(root, "case-a"), make_case(root, "case-b")
    for d in (a, b):
        (d / "entities").mkdir()
        (d / "entities" / "mapper.db").touch()
    wb.archive_investigation("case-a", wait=True)
    with mock.patch.object(wb.reports._entities, "_has_report_input", return_value=False) as has_input:
        assert wb.refresh_report("case-a") is None
        has_input.assert_not_called()
    with mock.patch.object(wb.reports, "refresh_report", return_value=None) as refresh:
        wb.refresh_stale_reports(wait=False)
    assert [c.args[0] for c in refresh.call_args_list] == ["case-b"]
    with mock.patch.object(storage_compact, "inspect_investigation", return_value={}) as inspect:
        wb.compaction._compact_pass(None, None)
    assert [c.args[0].name for c in inspect.call_args_list] == ["case-b"]
    with mock.patch.object(digest, "build", return_value="") as build, \
            mock.patch.object(wb.sources, "post_args", return_value=None):
        wb.digest_tick()
    assert [c.args[0].parent.name for c in build.call_args_list] == ["case-b"]


def test_github_posting_holds_an_archived_case(tmp_path):
    from voyager.sources import github
    from voyager.sources.store import open_sources
    st = open_sources(tmp_path)
    try:
        ps = st.pseudonym("investigation", "case-a")
        st.queue(ps, "investigation", "body", "h1", "pending", "", {}, "investigation")
        gh = mock.Mock()
        gh.issue_numbers.return_value = {}
        gh.create_issue.return_value = 7
        with mock.patch.object(github, "publish_investigation", return_value=("short", "note")), \
                mock.patch.object(github, "set_investigation_label"):
            assert github.post_pending(st, gh, 0, frozen=lambda slug: slug == "case-a")["posted"] == 0
            assert gh.method_calls == []
            assert github.post_pending(st, gh, 0, frozen=lambda slug: False)["posted"] == 1
    finally:
        st.close()


def test_review_stays_open_and_the_flag_survives_a_restart(root):
    import importlib
    a = make_case(root, "case-a")
    ed = a / "entities"
    ed.mkdir()
    (ed / "incident_report.html").write_text("<html><!-- report --></html>", encoding="utf-8")
    wb.archive_investigation("case-a", wait=True)
    c = client()
    r = c.get("/inv/case-a/files/entities/incident_report.html")
    assert r.status_code == 200 and b"report" in r.data
    r.close()
    r = c.get("/api/inv/case-a")
    assert r.status_code == 200 and r.json["archived"]["at"]
    assert [i["archived"]["at"] for i in wb.list_investigations() if i["slug"] == "case-a"]
    from voyager import archive
    importlib.reload(archive)                              # nothing held in memory: the flag is on disk
    assert archive.frozen(a) is not None
    with pytest.raises(RuntimeError, match="archived"):
        wb._new_job(a, "entities", "Another search", [])


def test_unarchive_restores_the_actions_and_starts_nothing(root):
    a, b = make_case(root, "case-a"), make_case(root, "case-b")
    add_job(a, "entities-20260101-000000", "stopped")
    c = client()
    r = c.post("/api/inv/case-a/archive", json={})
    assert r.status_code == 409 and r.json["status"] == "confirm"      # the existing confirm dialog first
    assert flag(a) is None
    with mock.patch.object(wb.jobs, "_spawn") as spawn, mock.patch.object(wb.jobs, "_queue_job") as queue:
        r = c.post("/api/inv/case-a/archive", json={"confirm": r.json["confirm"]["token"]})
        assert r.status_code == 200 and flag(a)
        assert c.post("/api/inv/case-a/unarchive", json={}).status_code == 200
        spawn.assert_not_called()
        queue.assert_not_called()
    assert flag(a) is None and flag(b) is None
    jid = wb._new_job(a, "entities", "Another search", [])
    assert (a / "jobs" / jid / "job.json").is_file()


def test_an_unreadable_flag_never_stops_a_running_job_on_a_live_case(root):
    from pathlib import Path
    a = make_case(root, "case-a")
    two = add_job(a, "entities-20260101-000000", "queued",
                  steps=[{"name": "One", "argv": ["x"]}, {"name": "Two", "argv": ["y"]}])
    real = Path.read_text
    fail = []

    def read_text(self, *args, **kw):
        if self.name == "investigation.json" and fail:
            fail.pop()
            raise PermissionError(32, "example sharing violation")
        return real(self, *args, **kw)
    child = mock.Mock()

    def wait():
        fail.append(1)                                     # a writer replaces investigation.json just now
        return 0
    child.wait.side_effect = wait
    runner = jobrun.Job(two)
    with closing(runner.log), mock.patch.object(jobrun.signal, "signal"), \
            mock.patch.object(jobrun.subprocess, "Popen", return_value=child) as launch, \
            mock.patch.object(Path, "read_text", read_text):
        runner.run()
    assert launch.call_count == 2                          # step Two ran
    assert jobrun.read(two / "job.json")["status"] == "done"
