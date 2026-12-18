"""Archive: one action freezes a case for review. Synthetic cases only; no real runner, Splunk or GitHub."""
import json
import subprocess
import sys
import threading
import time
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
    monkeypatch.setattr(wb.jobs, "_spawn", mock.Mock())    # no runner is ever launched (the archive's compaction)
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
        assert {wb.job_status(a, j.name, tail=0)["status"] for j in (a / "jobs").iterdir()
                if not j.name.startswith("compact-")} == {"stopped"}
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
    # the idle pass measures each case it may compact with _idle_estimate (3ca4589; inspect_investigation before)
    with mock.patch.object(wb.compaction, "_idle_estimate", return_value={}) as inspect,             mock.patch.object(storage_compact, "inspect_investigation", return_value={}) as full:
        wb.compaction._compact_pass(None, None)
    assert [c.args[0].name for c in inspect.call_args_list] == ["case-b"]
    full.assert_not_called()                             # never the full inspection on an idle pass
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
    with mock.patch.object(wb.investigations, "_after_archive"):
        r = c.post("/api/inv/case-a/archive", json={"confirm": r.json["confirm"]["token"]})
    assert r.status_code == 200 and flag(a)
    with mock.patch.object(wb.jobs, "_spawn") as spawn, mock.patch.object(wb.jobs, "_queue_job") as queue:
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


def test_the_archive_compacts_only_after_its_stopped_jobs_have_exited(root):
    from voyager import rebuild
    a = make_case(root, "case-a")
    jid = "entities-20260101-000000"
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)", "jobrun", jid])
    try:
        add_job(a, jid, "running", pid=proc.pid)

        def stop_without_exit(slug, j, **kw):                 # the job is marked stopped, its process lingers
            wb._modify_job(a / "jobs" / j, lambda job: job.update(status="stopped", pid=None))
        with mock.patch.object(wb.jobs, "stop_job", side_effect=stop_without_exit):
            with mock.patch.object(wb.investigations, "_after_archive") as later:
                wb.archive_investigation("case-a")
            t = threading.Thread(target=wb.investigations._after_archive, args=later.call_args.args,
                                 kwargs={"poll": 0.05, "grace": 0.2})
            t.start()
            time.sleep(1.0)
            assert t.is_alive() and not wb.jobs._spawn.called            # still exiting: no compaction yet
            assert not list((a / "jobs").glob("compact-*"))
            assert wb.get_investigation("case-a")["archived"]["waiting"]  # the survivor is shown
            proc.kill()
            proc.wait(timeout=30)
            t.join(timeout=30)
        assert not t.is_alive()
        (cj,) = (a / "jobs").glob("compact-*")
        wb.jobs._spawn.assert_called_once_with(cj)
        assert "voyager.storage_compact" in jobrun.read(cj / "job.json")["steps"][0]["argv"]
        assert flag(a)["job"] == cj.name and not flag(a).get("waiting")
        rebuild.require_available(a, cj.name)                # the archive's own compaction alone may run
        with pytest.raises(RuntimeError, match="archived"):
            rebuild.require_available(a)
    finally:
        proc.kill()


def test_a_compaction_failure_keeps_the_case_frozen_and_is_shown(root):
    a = make_case(root, "case-a")
    wb.jobs._spawn.side_effect = OSError("example launch failure")
    wb.archive_investigation("case-a", wait=True)
    assert flag(a) and flag(a)["compaction"] == "failed"
    with pytest.raises(RuntimeError, match="archived"):
        wb._new_job(a, "entities", "Another search", [])
    c = client()
    r = c.get("/api/inv/case-a")
    assert r.json["archived"]["compaction"] == "failed"
    b = make_case(root, "case-b")                             # a compaction job that failed later is shown too
    wb.jobs._spawn.side_effect = None
    wb.archive_investigation("case-b", wait=True)
    cj = b / "jobs" / flag(b)["job"]
    wb._modify_job(cj, lambda job: job.update(status="failed", error="example failure"))
    (inv,) = [i for i in wb.list_investigations() if i["slug"] == "case-b"]
    assert inv["archived"]["compaction"] == "failed"
    assert wb.get_investigation("case-b")["archived"]["compaction"] == "failed"
    with pytest.raises(RuntimeError, match="archived"):
        wb._new_job(b, "entities", "Another search", [])


def test_unarchiving_while_jobs_still_exit_starts_no_compaction(root):
    a = make_case(root, "case-a")
    jid = "entities-20260101-000000"
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)", "jobrun", jid])
    try:
        add_job(a, jid, "running", pid=proc.pid)
        with mock.patch.object(wb.jobs, "stop_job"), mock.patch.object(wb.investigations, "_after_archive") as later:
            wb.archive_investigation("case-a")
        t = threading.Thread(target=wb.investigations._after_archive, args=later.call_args.args,
                             kwargs={"poll": 0.05})
        with mock.patch.object(wb.jobs, "stop_job"):
            t.start()
            time.sleep(0.5)
            wb.unarchive_investigation("case-a")
            t.join(timeout=30)
        assert not t.is_alive()
        assert not list((a / "jobs").glob("compact-*")) and not wb.jobs._spawn.called
    finally:
        proc.kill()


def test_the_freeze_does_not_wait_for_the_case_admission(root):
    from voyager import rebuild
    a = make_case(root, "case-a")
    held, release = threading.Event(), threading.Event()

    def hold():                                            # a rebuild inventory or a discard holding admission
        with rebuild.admission(a):
            held.set()
            release.wait(30)
    h = threading.Thread(target=hold)
    h.start()
    try:
        assert held.wait(10)
        with mock.patch.object(wb.investigations, "_after_archive"):
            t = threading.Thread(target=wb.archive_investigation, args=("case-a",))
            t.start()
            t.join(5)
            assert not t.is_alive() and flag(a)            # on disk at once, admission still held
    finally:
        release.set()
        h.join(30)


def test_a_reloading_step_of_an_archived_case_is_not_restarted(root):
    a = make_case(root, "case-a")
    jd = add_job(a, "entities-20260101-000000", "queued")
    child = mock.Mock()

    def archive_meanwhile():
        with mock.patch.object(wb.investigations, "_after_archive"):
            wb.archive_investigation("case-a")
        return jobrun.RELOAD_CODE                          # the step asks to be respawned on updated code
    child.wait.side_effect = archive_meanwhile
    runner = jobrun.Job(jd)
    with closing(runner.log), mock.patch.object(jobrun.signal, "signal"), \
            mock.patch.object(jobrun.subprocess, "Popen", return_value=child) as launch:
        runner.run()
    assert launch.call_count == 1
    assert jobrun.read(jd / "job.json")["status"] == "stopped"


def test_a_step_refused_by_an_archive_written_meanwhile_ends_stopped(root):
    """The flag is written before the Stops: a report step reaching its publish in between is refused
    (published.begin/commit) and exits non-zero. The archive caused it: the job ends stopped, never failed."""
    a = make_case(root, "case-a")
    jd = add_job(a, "entities-20260101-000000", "queued",
                 steps=[{"name": "Incident report", "argv": ["x"]}, {"name": "Next", "argv": ["y"]}])
    child = mock.Mock()

    def archive_meanwhile():
        with mock.patch.object(wb.investigations, "_after_archive"):
            wb.archive_investigation("case-a")
        return 1                                           # the publish refused (archive.REFUSED)
    child.wait.side_effect = archive_meanwhile
    runner = jobrun.Job(jd)
    with closing(runner.log), mock.patch.object(jobrun.signal, "signal"), \
            mock.patch.object(jobrun.subprocess, "Popen", return_value=child) as launch:
        runner.run()
    assert launch.call_count == 1
    job = jobrun.read(jd / "job.json")
    assert (job["status"], job.get("error")) == ("stopped", None)
    other = make_case(root, "case-b")                       # without an archive a failing step still fails
    jd = add_job(other, "entities-20260101-000001", "queued")
    child = mock.Mock()
    child.wait.return_value = 1
    runner = jobrun.Job(jd)
    with closing(runner.log), mock.patch.object(jobrun.signal, "signal"), \
            mock.patch.object(jobrun.subprocess, "Popen", return_value=child):
        runner.run()
    assert jobrun.read(jd / "job.json")["status"] == "failed"


def test_the_direct_conversion_discard_refuses_an_archived_case(root):
    a = make_case(root, "case-a")
    (a / "network" / "network-20260101-000000").mkdir(parents=True)
    with mock.patch.object(wb.investigations, "_after_archive"):
        wb.archive_investigation("case-a")
    with pytest.raises(RuntimeError, match="archived"):
        wb.compaction.discard_convert_stage("case-a", "network-20260101-000000")


def test_a_restart_stops_the_jobs_an_interrupted_archive_left_running(root):
    from voyager import archive
    a, b = make_case(root, "case-a"), make_case(root, "case-b")
    jid = "entities-20260101-000000"
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)", "jobrun", jid])
    try:
        add_job(a, jid, "running", pid=proc.pid)
        add_job(b, "entities-20260101-000001", "queued", runner=None, queued_at="2999-01-01T00:00:00")
        archive.mark(a, {"at": "2026-01-01T00:00:00", "report_version": None})   # the app stopped right here
        wb.resume_archives(wait=True)                      # the next start
        assert proc.wait(timeout=30) is not None
        assert wb.job_status(a, jid, tail=0)["status"] == "stopped"
        assert jobrun.read(b / "jobs" / "entities-20260101-000001" / "job.json")["status"] == "queued"
    finally:
        proc.kill()


def test_a_delayed_stop_leaves_jobs_alone_once_unarchived(root):
    a = make_case(root, "case-a")
    old = add_job(a, "entities-20260101-000000", "queued", runner=None, queued_at="2999-01-01T00:00:00")
    pending = []
    with mock.patch.object(wb.investigations, "_after_archive", side_effect=lambda *x, **k: pending.append((x, k))):
        wb.archive_investigation("case-a")
    (args, kw), = pending
    wb.unarchive_investigation("case-a")
    new = add_job(a, "entities-20260101-000001", "queued", runner=None, queued_at="2999-01-01T00:00:00")
    wb.investigations._stop_archived(*args, **kw)          # the background stop runs late
    assert jobrun.read(old / "job.json")["status"] == "queued"
    assert jobrun.read(new / "job.json")["status"] == "queued"
    first = (args, kw)
    with mock.patch.object(wb.investigations, "_after_archive", side_effect=lambda *x, **k: pending.append((x, k))):
        wb.archive_investigation("case-a")                 # archived again: only the jobs it found are its targets
    (args, kw) = pending[-1]
    later = add_job(a, "entities-20260101-000002", "queued", runner=None, queued_at="2999-01-01T00:00:00")
    wb.investigations._stop_archived(*first[0], **first[1])   # the first archive's late stop: not this archive's
    assert [jobrun.read(j / "job.json")["status"] for j in (old, new, later)] == ["queued"] * 3
    job = jobrun.read(new / "job.json")
    jobrun.write(new / "job.json", {**job, "queued_at": "2999-01-02T00:00:00"})   # launched again since
    wb.investigations._stop_archived(*args, **kw)
    assert jobrun.read(old / "job.json")["status"] == "stopped"
    assert jobrun.read(new / "job.json")["status"] == "queued"
    assert jobrun.read(later / "job.json")["status"] == "queued"


def test_a_stop_whose_processes_survive_keeps_the_job_running(root):
    import psutil
    a = make_case(root, "case-a")
    jid = "entities-20260101-000000"
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)", "jobrun", jid])
    try:
        jd = add_job(a, jid, "running", pid=proc.pid)
        with mock.patch("psutil.wait_procs", return_value=([], [psutil.Process(proc.pid)])):
            with pytest.raises(RuntimeError, match="not exited"):
                wb.stop_job("case-a", jid)
        job = jobrun.read(jd / "job.json")
        assert job["status"] == "running" and job["pid"] == proc.pid     # no proof of exit: not "stopped"
    finally:
        proc.kill()


def _export(case):
    x = case / "network" / "network-20260101-000000" / "export"
    x.mkdir(parents=True)
    (x / "part-0001.jsonl").write_text('{"_raw": "x"}\n', encoding="utf-8")
    (x / "manifest.json").write_text(json.dumps({"windows": [{"state": "done", "file": "part-0001.jsonl"}]}),
                                     encoding="utf-8")
    return x


def test_the_export_packer_leaves_an_archived_case_alone(root):
    a, b = make_case(root, "case-a"), make_case(root, "case-b")
    xa, xb = _export(a), _export(b)
    with mock.patch.object(wb.investigations, "_after_archive"):
        wb.archive_investigation("case-a")
    wb.pack_finished_windows(lambda m: None)
    assert (xa / "part-0001.jsonl").is_file() and not (xa / "part-0001.jsonl.zip").exists()
    assert (xb / "part-0001.jsonl.zip").is_file() and not (xb / "part-0001.jsonl").exists()


def test_metadata_writes_refuse_an_archived_case(root):
    a = make_case(root, "case-a")
    with mock.patch.object(wb.investigations, "_after_archive"):
        wb.archive_investigation("case-a")
    with pytest.raises(RuntimeError, match="archived"):
        wb.update_investigation("case-a", name="renamed")
    meta = jobrun.read(a / "investigation.json")
    assert meta["name"] == "case-a" and flag(a)


def test_no_report_refresh_thread_starts_for_an_archived_case(root):
    make_case(root, "case-a")
    with mock.patch.object(wb.investigations, "_after_archive"):
        wb.archive_investigation("case-a")
    with mock.patch.object(wb.reports.threading, "Thread") as thread:
        assert wb.reports.refresh_report_async("case-a") is False
    thread.assert_not_called()


def test_the_published_report_stays_readable_past_a_stopped_rebuild_checkpoint(root):
    from voyager import rebuild
    a = make_case(root, "case-a")
    (a / "entities").mkdir()
    (a / "entities" / "incident_report.html").write_text("<!doctype html><html><body>r</body></html>",
                                                         encoding="utf-8")
    (a / "entities" / "incident_events.xlsx").write_bytes(b"PK")
    jobrun.write(a / rebuild.MARK, {"phase": "search", "job": "rebuild-20260101-000000"})
    with mock.patch.object(wb.investigations, "_after_archive"):
        wb.archive_investigation("case-a")
    c = client()
    r = c.get("/inv/case-a/files/entities/incident_report.html")
    assert r.status_code == 200 and b"<body>r</body>" in r.data
    r.close()
    assert c.get("/inv/case-a/files/entities/incident_events.xlsx").status_code == 409   # stores stay protected
    assert wb.get_investigation("case-a")["report"] == "entities/incident_report.html"


def _archived(root, slug):
    from voyager import archive
    d = make_case(root, slug)
    (d / "entities").mkdir()
    archive.mark(d, {"at": "2026-01-01T00:00:00", "report_version": None, "token": "t-" + slug})
    return d


def test_an_archived_case_records_no_rebuild_need_nor_check_mark(root):
    """Scoped refresh on Archive: the store-driven rebuild flag and the scope's marks write nothing while archived."""
    from voyager import report_scope
    table = {9001: {"families": {"windows"}, "rebuild": True, "module": "the example module"}}
    none = {"families": set(), "unread": False, "network": False}
    span = dict(none, families={"windows"})         # a change the case's records are not of (not display-only)
    with mock.patch.object(report_scope, "mapped_by", return_value=1), \
            mock.patch.object(report_scope, "_due_all", return_value=[9001]), \
            mock.patch.object(report_scope, "state", return_value="fp"), \
            mock.patch.object(report_scope, "span", return_value=span), \
            mock.patch.object(report_scope, "facts", return_value=none):
        live = make_case(root, "case-live")
        (live / "entities").mkdir()
        report_scope.flag_rebuild(live, 9001, table)                 # the same calls write on a live case
        assert report_scope.skips(live, 9000, 9001, table) is True
        assert {f.name for f in (live / "entities").iterdir()} == {
            report_scope.REBUILDS, report_scope.REBUILD_MARK, report_scope.MARKER}
        a = _archived(root, "case-a")
        report_scope.flag_rebuild(a, 9001, table)
        assert report_scope.skips(a, 9000, 9001, table) is True      # read as usual, never marked
        report_scope.save_rebuilds(a, {"9001": {"version": 9001, "job": None, "state": "needed"}})
    assert list((a / "entities").iterdir()) == []


def test_an_archive_during_the_rebuild_check_leaves_no_mark_for_a_skipped_need(root):
    """#111 (A1): the need and its mark are decided together under the flag: an archive landing while the scans run
    writes neither, so after Unarchive the next check records the need."""
    from voyager import archive, report_scope
    table = {9001: {"families": {"windows"}, "rebuild": True, "module": "the example module"}}
    d = make_case(root, "case-a")
    (d / "entities").mkdir()

    def due_while_archived(*args):
        archive.mark(d, {"at": "2026-01-01T00:00:00", "report_version": None, "token": "t-a"})
        return [9001]
    with mock.patch.object(report_scope, "mapped_by", return_value=1), \
            mock.patch.object(report_scope, "state", return_value="fp"):
        with mock.patch.object(report_scope, "_due_all", side_effect=due_while_archived):
            report_scope.flag_rebuild(d, 9001, table)
        assert list((d / "entities").iterdir()) == []
        archive.clear(d)
        with mock.patch.object(report_scope, "_due_all", return_value=[9001]):
            report_scope.flag_rebuild(d, 9001, table)
    assert report_scope.rebuilds(d)["9001"]["state"] == "needed"
    assert (d / "entities" / report_scope.REBUILD_MARK).is_file()


def test_an_archived_case_publishes_no_report_generation(root):
    """Scoped refresh on Archive: a report run that reaches the publish of an archived case changes nothing."""
    from voyager import published
    a = _archived(root, "case-a")
    ed = a / "entities"
    with pytest.raises(RuntimeError):
        published.begin(ed)
    assert list(ed.iterdir()) == []
    g = ed / published.DIR / "g20260101000000-0000abcd"
    g.mkdir(parents=True)                       # a run that began before the archive
    (g / "incident_report.html").write_text("<html></html>", encoding="utf-8")
    with pytest.raises(RuntimeError):
        published.commit(ed, g)
    assert not (ed / published.DIR / published.POINTER).exists()


def _stamped(version):
    head = f'<!doctype html><html><head><meta name="voyager-report" content="{version}"></head><body>'
    return head + "<p>example report</p>" * 40 + "</body></html>"


def test_a_publish_retried_past_an_archive_never_moves_the_pointer(root):
    """#141 (A2): the pointer's replace is refused by a reader holding it (Windows); the case is archived while it
    waits. No later attempt publishes: the archived version stays published and its generation is never swept."""
    import os
    from voyager import published
    a = make_case(root, "case-a")
    ed = a / "entities"
    old_g, new_g = ed / "report" / "g20260101000000-0000aaaa", ed / "report" / "g20260101000001-0000bbbb"
    for g, v in ((old_g, 90), (new_g, 91)):
        g.mkdir(parents=True)
        (g / "incident_report.html").write_text(_stamped(v), encoding="utf-8")
    (ed / "report" / "current.json").write_text(json.dumps({"gen": old_g.name}), encoding="utf-8")
    real = os.replace
    held = []

    def replace(src, dst):
        if str(dst).endswith("current.json") and not held:
            held.append(1)                                 # a reader holds the pointer
            raise PermissionError(13, "in use")
        return real(src, dst)

    def wait(seconds):                                     # the owner archives while the publish waits
        if held == [1]:
            held.append(2)
            with mock.patch.object(wb.investigations, "_after_archive"):
                wb.archive_investigation("case-a")
    with mock.patch.object(os, "replace", side_effect=replace), mock.patch("time.sleep", side_effect=wait):
        with pytest.raises(RuntimeError, match="archived"):
            published.commit(ed, new_g)
    assert held == [1, 2]
    assert published.current(ed) == old_g
    assert (old_g / "incident_report.html").is_file()
    assert flag(a)["report_version"] == 90


def test_the_rebuild_badge_offers_no_rebuild_on_an_archived_case():
    """#142: a stopped rebuild's summary still feeds the badge of an archived case. Its action follows the page's
    archived flag, as the toolbar's Rebuild does (the server refuses it anyway), and an already rendered notice
    follows Archive and Unarchive at once: the investigation render that applies the flag sets it too, with no
    storage read of its own."""
    from pathlib import Path
    js_dir = Path(__file__).parent.parent / "app" / "static" / "js"
    js = "\n".join((js_dir / f).read_text(encoding="utf-8")
                   for f in ("workbench.js", "workbench_inv_storage.js", "workbench_inv.js"))
    block = js[js.index("const rbd = rs.rebuild;"):js.index("} else if (rs.needs_manual_retry)")]
    assert "const archived = last ? !!last.archived : !!(start && start.hidden);" in block
    assert "if (!running && start) {" in block                        # rendered whatever the flag ...
    assert "b.dataset.rebuildAction = '1';" in block
    assert "b.hidden = archived;" in block                             # ... and shown by it
    render = js[js.index("const arch = inv.archived;"):js.index("const runBadge = $('#inv-running');")]
    assert "document.querySelectorAll('#inv-report-recovery [data-rebuild-action]')" in render
    assert "loadStorage" not in render


def test_a_confirmed_delete_removes_an_archived_case(root):
    a = make_case(root, "case-a")
    with mock.patch.object(wb.investigations, "_after_archive"):
        wb.archive_investigation("case-a")
    wb.delete_investigation("case-a")
    assert not a.exists()


def test_a_restart_compacts_an_archive_whose_compaction_never_started(root):
    from voyager import archive
    a, b = make_case(root, "case-a"), make_case(root, "case-b")
    archive.mark(a, {"at": "2026-01-01T00:00:00", "report_version": None, "token": "t-a"})   # stopped right here
    archive.mark(b, {"at": "2026-01-01T00:00:00", "report_version": None, "token": "t-b",
                     "job": "compact-20260101-000000"})                                      # already compacting
    wb.resume_archives(wait=True)
    (cj,) = (a / "jobs").glob("compact-*")
    assert flag(a)["job"] == cj.name
    wb.jobs._spawn.assert_called_once_with(cj)
    assert not list((b / "jobs").glob("compact-*"))


def test_a_late_compaction_step_of_a_superseded_archive_does_nothing(root):
    a = make_case(root, "case-a")
    with mock.patch.object(wb.investigations, "_after_archive") as later:
        wb.archive_investigation("case-a")
    stale = later.call_args.args
    wb.unarchive_investigation("case-a")
    with mock.patch.object(wb.investigations, "_after_archive"):
        wb.archive_investigation("case-a")                 # archived anew: its own step compacts it
    assert wb.investigations._after_archive(*stale, poll=0.05) is None
    assert not list((a / "jobs").glob("compact-*")) and not flag(a).get("job")


def test_a_stop_refused_by_the_system_keeps_the_job_and_no_compaction_starts(root):
    """A1 (#126): terminate denied is no proof of exit: the job keeps its pid and status, and the archive's
    compaction waits for the process to really exit, across a restart too."""
    import functools
    import psutil
    from voyager import archive
    a = make_case(root, "case-a")
    jid = "entities-20260101-000000"
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)", "jobrun", jid])
    try:
        jd = add_job(a, jid, "running", pid=proc.pid)
        with mock.patch.object(psutil.Process, "terminate", side_effect=psutil.AccessDenied(proc.pid)):
            with pytest.raises(RuntimeError, match="not exited"):
                wb.stop_job("case-a", jid)
            job = jobrun.read(jd / "job.json")
            assert job["status"] == "running" and job["pid"] == proc.pid
            archive.mark(a, {"at": "2026-01-01T00:00:00", "report_version": None, "token": "t-a"})
            real = wb.investigations._after_archive
            with mock.patch.object(wb.investigations, "_after_archive",
                                   functools.partial(real, poll=0.05, grace=0.2)):
                wb.resume_archives()                       # the next start, its stop denied again
                time.sleep(1.5)
                assert not wb.jobs._spawn.called           # the process lives: no compaction
                assert jobrun.read(jd / "job.json")["pid"] == proc.pid
        proc.kill()
        proc.wait(timeout=30)
        end = time.monotonic() + 30
        while not wb.jobs._spawn.called and time.monotonic() < end:
            time.sleep(0.05)
        assert wb.jobs._spawn.called                       # exited for real: compacted
    finally:
        proc.kill()


def _archived_with_targets(root, launch_id="first"):
    a = make_case(root, "case-a")
    jd = add_job(a, "entities-20260101-000000", "queued", runner=None, queued_at="2999-01-01T00:00:00",
                 launch_id=launch_id)
    with mock.patch.object(wb.investigations, "_after_archive") as later:
        wb.archive_investigation("case-a")
    return a, jd, later.call_args.args


def test_a_stop_is_bound_to_its_archive_and_launch_at_the_moment_of_stop(root):
    """A1 (#126): an unarchive and a new launch of the same job (same second, new launch id) between the archive's
    checks and its Stop: the new launch is not stopped."""
    a, jd, args = _archived_with_targets(root)

    def relaunch(d, jid):                                  # interleaves inside the archive's stop
        wb.unarchive_investigation("case-a")
        jobrun.write(jd / "job.json", {**jobrun.read(jd / "job.json"), "launch_id": "second"})
        return []
    with mock.patch.object(wb.investigations, "_job_processes", side_effect=relaunch):
        wb.investigations._stop_archived(*args)
    assert jobrun.read(jd / "job.json")["status"] == "queued"


def test_a_stop_never_takes_a_later_launch_of_the_same_second(root):
    a, jd, args = _archived_with_targets(root)

    def relaunch(d, jid):
        jobrun.write(jd / "job.json", {**jobrun.read(jd / "job.json"), "launch_id": "second"})
        return []
    with mock.patch.object(wb.investigations, "_job_processes", side_effect=relaunch):
        wb.investigations._stop_archived(*args)
    assert jobrun.read(jd / "job.json")["status"] == "queued"


def test_a_restart_or_a_repeated_archive_keeps_the_archives_own_compaction(root):
    """A2 (#131): the archive's own queued Compact is not stopped by a restart or a second Archive; a restart
    launches it again when no runner has it."""
    a = make_case(root, "case-a")
    wb.archive_investigation("case-a", wait=True)
    cj = a / "jobs" / flag(a)["job"]
    assert wb.jobs._spawn.call_count == 1
    wb.archive_investigation("case-a", wait=True)          # Archive again
    assert jobrun.read(cj / "job.json")["status"] == "queued"
    wb.resume_archives(wait=True)                          # the next start
    assert jobrun.read(cj / "job.json")["status"] == "queued"
    assert not (cj / "yield.json").exists()
    assert wb.jobs._spawn.call_count == 2 and wb.jobs._spawn.call_args.args == (cj,)


def test_a_restart_resumes_an_interrupted_archive_compaction(root):
    a = make_case(root, "case-a")
    wb.archive_investigation("case-a", wait=True)
    cj = a / "jobs" / flag(a)["job"]
    jobrun.write(cj / "job.json", {**jobrun.read(cj / "job.json"), "status": "running", "pid": None})  # its runner died
    wb.resume_archives(wait=True)
    assert jobrun.read(cj / "job.json")["status"] == "queued"
    assert wb.jobs._spawn.call_count == 2


def test_no_phantom_compaction_behind_a_stopped_rebuild_checkpoint(root):
    """A3 (#132): refused before any job is allocated; a launch that fails leaves no queued job either."""
    from voyager import rebuild
    a = make_case(root, "case-a")
    jobrun.write(a / rebuild.MARK, {"phase": "search", "job": "rebuild-20260101-000000"})
    wb.archive_investigation("case-a", wait=True)
    assert flag(a)["compaction"] == "failed" and not flag(a).get("job")
    assert not list((a / "jobs").glob("compact-*"))
    b = make_case(root, "case-b")
    wb.jobs._spawn.side_effect = OSError("example launch failure")
    wb.archive_investigation("case-b", wait=True)
    assert flag(b)["compaction"] == "failed"
    for j in (b / "jobs").glob("compact-*"):
        assert wb.job_status(b, j.name, tail=0)["status"] not in ("queued", "running", "waiting")


def _denied_cmdline(pid):
    """psutil refuses the command line of this one process (AccessDenied), as for another user's process."""
    import psutil
    real = psutil.Process.cmdline

    def cmdline(self):
        if self.pid == pid:
            raise psutil.AccessDenied(pid)
        return real(self)
    return mock.patch.object(psutil.Process, "cmdline", cmdline)


def _wait_for(cond, timeout=30):
    end = time.monotonic() + timeout
    while not cond() and time.monotonic() < end:
        time.sleep(0.05)
    return cond()


def test_a_live_runner_that_cannot_be_identified_is_never_taken_for_gone(root):
    """#126 (Auditor d92d6b64): its command line refused, the live runner's job is still a stop target and the
    archive's compaction waits for that process to exit."""
    import functools
    a = make_case(root, "case-a")
    jid = "entities-20260101-000000"
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)", "jobrun", jid])
    try:
        jd = add_job(a, jid, "running", pid=proc.pid)
        with _denied_cmdline(proc.pid):
            assert wb.investigations._stop_targets(a) == [[jid, wb.investigations._launch(a, jid)]]
            real = wb.investigations._after_archive
            with mock.patch.object(wb.investigations, "_after_archive",
                                   functools.partial(real, poll=0.05, grace=0.2)):
                wb.archive_investigation("case-a")
                time.sleep(1.5)
                assert not wb.jobs._spawn.called           # alive, identity unknown: never compacted
                assert flag(a).get("waiting")
                assert jobrun.read(jd / "job.json")["pid"] == proc.pid
            proc.kill()
            proc.wait(timeout=30)
            assert _wait_for(lambda: wb.jobs._spawn.called)  # exited for real: compacted
    finally:
        proc.kill()


def test_a_runner_identified_by_its_recorded_start_is_stopped_though_its_command_line_is_refused(root):
    import psutil
    a = make_case(root, "case-a")
    jid = "entities-20260101-000000"
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)", "jobrun", jid])
    try:
        jd = add_job(a, jid, "running", pid=proc.pid, pid_ctime=psutil.Process(proc.pid).create_time())
        with _denied_cmdline(proc.pid):
            wb.stop_job("case-a", jid)
        assert proc.wait(timeout=30) is not None
        assert jobrun.read(jd / "job.json")["status"] == "stopped"
    finally:
        proc.kill()


def test_a_child_that_survived_its_stop_is_waited_for_after_a_restart(root):
    """#126 (comment 7803623824): the child of a stopped runner lives on; the app restarts; the archive's compaction
    waits for that child, known from the archive record on disk (process id and start time)."""
    import functools
    import psutil
    a = make_case(root, "case-a")
    jid = "entities-20260101-000000"
    code = ("import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)']);"
            " time.sleep(120)")
    base = getattr(sys, "_base_executable", sys.executable)    # no venv redirector: its job object ends the child
    proc = subprocess.Popen([base, "-c", code, "jobrun", jid])
    child = None
    try:
        assert _wait_for(lambda: psutil.Process(proc.pid).children())
        child = psutil.Process(proc.pid).children()[0]
        add_job(a, jid, "running", pid=proc.pid)
        real_terminate = psutil.Process.terminate

        def terminate(self):
            if self.pid == child.pid:
                raise psutil.AccessDenied(self.pid)
            return real_terminate(self)
        with mock.patch.object(wb.investigations, "_after_archive") as later:
            wb.archive_investigation("case-a")
        with mock.patch.object(psutil.Process, "terminate", terminate):
            wb.investigations._stop_archived(*later.call_args.args)    # the Stop; then the app stops
        assert proc.wait(timeout=30) is not None and child.is_running()
        real = wb.investigations._after_archive
        with mock.patch.object(wb.investigations, "_after_archive", functools.partial(real, poll=0.05, grace=0.2)):
            wb.resume_archives()                           # the next start: nothing of the Stop in memory
            time.sleep(1.5)
            assert not wb.jobs._spawn.called               # the child lives: no compaction
            child.kill()
            child.wait(timeout=30)
            assert _wait_for(lambda: wb.jobs._spawn.called)
    finally:
        proc.kill()
        if child is not None:
            try:
                child.kill()
            except psutil.Error:
                pass


def test_a_user_stop_of_the_archives_compaction_survives_a_restart(root):
    """#131 (comment 7803624304): Stop on the running archive compaction, its runner gone before it recorded an
    outcome: the next start leaves it stopped and says so."""
    from app.services.workbench import compaction
    a = make_case(root, "case-a")
    wb.archive_investigation("case-a", wait=True)
    cj = a / "jobs" / flag(a)["job"]
    jobrun.write(cj / "job.json", {**jobrun.read(cj / "job.json"), "status": "running", "pid": None,
                                   "launch_id": "first"})
    wb.stop_job("case-a", cj.name)
    assert jobrun.read(cj / "yield.json")["reason"] == compaction.USER_STOP_REASON
    wb.resume_archives(wait=True)                          # the runner vanished; the next start
    assert wb.jobs._spawn.call_count == 1                  # not launched again
    assert jobrun.read(cj / "yield.json")["reason"] == compaction.USER_STOP_REASON
    assert flag(a)["compaction"] == "stopped"


def test_a_runner_of_another_case_with_the_same_job_id_and_another_start_is_never_ended(root):
    """#126 (2d): job ids are per case and per second; the stale record's start time decides first."""
    import psutil
    a = make_case(root, "case-a")
    jid = "entities-20260101-000000"
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)", "jobrun", jid])   # case-b's
    try:
        stale = psutil.Process(proc.pid).create_time() - 10
        assert jobrun.launch_state(proc.pid, jid, stale) == "gone"
        add_job(a, jid, "running", pid=proc.pid, pid_ctime=stale)
        wb.stop_job("case-a", jid)
        time.sleep(0.5)
        assert proc.poll() is None                         # never terminated
    finally:
        proc.kill()


def test_a_refused_read_then_a_readable_match_is_ours_never_gone(root):
    """#126 (2d): one inspection: a command line refused once is not read again as someone else's."""
    import psutil
    jid = "entities-20260101-000000"
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)", "jobrun", jid])
    try:
        started = psutil.Process(proc.pid).create_time()
        real = psutil.Process.cmdline
        for recorded, want in ((started, "ours"), (None, "unknown")):
            calls = []

            def once(self):
                calls.append(1)
                if len(calls) == 1:
                    raise psutil.AccessDenied(self.pid)
                return real(self)
            with mock.patch.object(psutil.Process, "cmdline", once):
                assert jobrun.launch_state(proc.pid, jid, recorded) == want
    finally:
        proc.kill()


def test_a_stop_just_before_the_resumes_dispatch_is_seen(root):
    """#131 (2d): a Stop landing between the resume's checks and its launch: no launch, the job stays stopped."""
    from app.services.workbench import compaction
    a = make_case(root, "case-a")
    wb.archive_investigation("case-a", wait=True)
    cj = a / "jobs" / flag(a)["job"]
    jobrun.write(cj / "job.json", {**jobrun.read(cj / "job.json"), "status": "running", "pid": None})
    real = wb.jobs.job_status
    injected = []

    def status(d, jid, *args, **kw):
        if jid == cj.name and not injected:
            injected.append(1)
            wb.stop_job("case-a", cj.name)                 # the owner's Stop arrives right here
        return real(d, jid, *args, **kw)
    with mock.patch.object(wb.jobs, "job_status", status):
        wb.resume_archives(wait=True)
    assert injected
    assert wb.jobs._spawn.call_count == 1
    assert jobrun.read(cj / "yield.json")["reason"] == compaction.USER_STOP_REASON
    assert flag(a)["compaction"] == "stopped"


def test_jobs_show_a_live_runner_that_cannot_be_identified_as_running(root):
    """#126 (c): the shown status follows the same rule: a refused inspection is not an interrupted job."""
    a = make_case(root, "case-a")
    jid = "entities-20260101-000000"
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)", "jobrun", jid])
    try:
        add_job(a, jid, "running", pid=proc.pid)
        with _denied_cmdline(proc.pid):
            assert wb.job_status(a, jid, tail=0)["status"] == "running"
        proc.kill()
        proc.wait(timeout=30)
        assert wb.job_status(a, jid, tail=0)["status"] == "interrupted"
    finally:
        proc.kill()


def test_a_runner_with_a_stale_start_time_reads_the_same_in_every_view(root):
    """#137: a readable process with the job's id but another start time is not this launch: Jobs, the busy check
    and the archive's live set all say so."""
    import psutil
    a = make_case(root, "case-a")
    jid = "entities-20260101-000000"
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)", "jobrun", jid])
    try:
        stale = psutil.Process(proc.pid).create_time() - 10
        add_job(a, jid, "running", pid=proc.pid, pid_ctime=stale)
        assert wb.jobs._live_jobs(a) == []
        assert wb.job_status(a, jid, tail=0)["status"] == "interrupted"
        assert wb.jobs._busy_reason(a) == ""
    finally:
        proc.kill()


def test_a_confirmed_stop_whose_runner_ended_first_shows_stopped(root):
    """#137: the user's Stop marker is there and the runner exited before recording an outcome: stopped, as the
    archive flag says, never interrupted (and nothing is launched again)."""
    from app.services.workbench import compaction
    a = make_case(root, "case-a")
    jd = add_job(a, "compact-20260101-000000", "running", pid=None)
    jobrun.write(jd / "yield.json", {"reason": compaction.USER_STOP_REASON})
    assert wb.job_status(a, jd.name, tail=0)["status"] == "stopped"
    other = add_job(a, "entities-20260101-000001", "running", pid=None)
    assert wb.job_status(a, other.name, tail=0)["status"] == "interrupted"
    assert not wb.jobs._spawn.called


def test_the_archive_confirmation_names_the_compaction(root):
    make_case(root, "case-a")
    text = " ".join(wb.investigations.impact("case-a", "archive")["lines"]).lower()
    assert "compact" in text
