"""Synthetic rebuild coverage: no real exporter, credentials or investigation."""
import json
import sqlite3
from contextlib import closing
from unittest import mock

import pytest

from app.services import workbench as wb
from voyager import jobrun


def make_run(inv, *, transport=True, layout="export", legacy=False):
    jid = "network-example"
    nd = inv / "network" / jid
    (nd / layout).mkdir(parents=True)
    jobrun.write(inv / "investigation.json", {"name": "Example"})
    spl = "index=example"
    (nd / "query.spl").write_text(spl, encoding="utf-8")
    manifest = {"query": spl, "app": "example", "earliest": 1730000000, "latest": 1730003600, "windows": [
        {"n": 0, "earliest": 1730000000, "latest": 1730003600, "state": "done"}]}
    jobrun.write(nd / layout / "manifest.json", manifest)
    argv = ["python", "-m", "voyager.network_feed", "stream", str(nd),
            "--query", "@" + str(nd / "query.spl"), "--chunk", "1d"]
    if legacy:
        argv = ["python", "splunk_export.py", "--base", "https://splunk.example.com", "--locale", "en-US",
                "run", "@" + str(nd / "query.spl"), "--out-dir", str(nd / "export"), "-f", "jsonl",
                "--chunk", "1d", "--max-jobs", "2"]
    elif transport:
        argv += ["--base", "https://splunk.example.com", "--locale", "en-US", "--max-jobs", "2"]
    jobrun.write(inv / "jobs" / jid / "job.json", {
        "kind": "network", "title": "Example network", "status": "done", "steps": [{"name": "Pull", "argv": argv}],
        "meta": {"base": spl, "extract": "", "fields": {}, "chunk": "1d", "spl": spl, "low_memory": legacy}})
    (nd / "stream.db").write_bytes(b"old")
    return nd


def start(inv):
    with mock.patch.object(wb.jobs, "_spawn"):
        jid = wb.start_rebuild(inv.name)
    jd = inv / "jobs" / jid
    try:
        wb.prepare_rebuild_job(inv, jid, lambda: pytest.fail("unexpected result-access contention"))
    except (RuntimeError, ValueError, OSError):
        wb._modify_job(jd, lambda job: job.update(status="failed"))
        raise
    return jid


def test_missing_definition_leaves_every_result(tmp_path, monkeypatch):
    monkeypatch.setattr(wb.core, "inv_dir", lambda _: tmp_path)
    good = make_run(tmp_path)
    unknown = good.parent / "missing-example"
    unknown.mkdir()
    (unknown / "stream.db").write_bytes(b"old")
    with pytest.raises(RuntimeError, match="missing-example"):
        start(tmp_path)
    assert (good / "stream.db").read_bytes() == (unknown / "stream.db").read_bytes() == b"old"


def test_missing_transport_names_search_and_refuses(tmp_path, monkeypatch):
    monkeypatch.setattr(wb.core, "inv_dir", lambda _: tmp_path)
    nd = make_run(tmp_path, transport=False)
    with pytest.raises(RuntimeError, match="Example network.*transport"):
        start(tmp_path)
    assert (nd / "stream.db").exists()


def test_discard_resumes_with_baselines_and_leaves_unknown(tmp_path, monkeypatch):
    from voyager import rebuild

    monkeypatch.setattr(wb.core, "inv_dir", lambda _: tmp_path)
    nd = make_run(tmp_path)
    extra = nd / "notes.txt"
    extra.write_text("keep", encoding="utf-8")
    mapper = tmp_path / "entities" / "mapper.db"
    mapper.parent.mkdir()
    with closing(sqlite3.connect(mapper)) as con:
        con.execute("CREATE TABLE ws_baseline(key TEXT PRIMARY KEY, at REAL)")
        con.executemany("INSERT INTO ws_baseline VALUES (?,?)", [("rule|source|1", 10), ("gone|source|2", 20)])
        con.commit()
    jid = start(tmp_path)
    with pytest.raises(RuntimeError, match="rebuild in progress"):
        wb._new_job(tmp_path, "entities", "Another search", [])
    with pytest.raises(RuntimeError, match="rebuild in progress"):
        wb.start_network(tmp_path.name, "index=another_example")
    from flask import Flask
    from app.routes.workbench import workbench_bp

    app = Flask(__name__)
    app.register_blueprint(workbench_bp)
    resp = app.test_client().post(f"/api/inv/{tmp_path.name}/workspace/baseline", json={"key": "rule|source|1", "on": False})
    assert resp.status_code == 409 and "rebuild in progress" in resp.json["message"]
    unlink = rebuild.discard_file

    def blocked(path):
        if path == nd / "stream.db":
            raise PermissionError("example sharing violation")
        unlink(path)
    with monkeypatch.context() as m:
        m.setattr(rebuild, "discard_file", blocked)
        with pytest.raises(PermissionError):
            rebuild.run(tmp_path, jid)
    assert jobrun.read(tmp_path / rebuild.MARK)["phase"] == "discard"
    assert (nd / "stream.db").exists()
    with mock.patch.object(rebuild, "replay_network") as replay, \
            mock.patch.object(rebuild, "refresh", return_value={"rule|source|1"}):
        rebuild.run(tmp_path, jid)
    assert replay.call_count == 1
    assert replay.call_args.args[1]["windows"] == [[0, 1730000000, 1730003600]]
    assert not (nd / "stream.db").exists()
    assert extra.read_text(encoding="utf-8") == "keep"
    with closing(sqlite3.connect(mapper)) as con:
        assert dict(con.execute("SELECT key, at FROM ws_baseline")) == {"rule|source|1": 10, "gone|source|2": 20}
    result = jobrun.read(tmp_path / "jobs" / jid / "rebuild-result.json")
    assert result["unmatched"] == ["gone|source|2"]
    assert "network/network-example/notes.txt" in result["unknown"]


def test_export_only_replays_original_options_and_resumes_after_export(tmp_path, monkeypatch):
    from voyager import rebuild

    monkeypatch.setattr(wb.core, "inv_dir", lambda _: tmp_path)
    nd = make_run(tmp_path, legacy=True)
    part = nd / "export" / "part-0000.jsonl"
    part.write_text("old", encoding="utf-8")
    jid = start(tmp_path)
    attempts = []

    def runner(argv, **kwargs):
        attempts.append(argv)
        if len(attempts) == 2:
            raise InterruptedError("after the new export")

    with mock.patch.object(rebuild.subprocess, "run", side_effect=runner), \
            mock.patch.object(rebuild, "refresh", return_value=set()):
        with pytest.raises(InterruptedError):
            rebuild.run(tmp_path, jid)
        manifest_path = nd / "export" / "manifest.json"
        saved = jobrun.read(manifest_path)
        saved["windows"][0].update(state="done", records=7)
        jobrun.write(manifest_path.with_suffix(".json.tmp"), saved)
        manifest_path.unlink()
        rebuild.run(tmp_path, jid)
    assert sum("voyager.splunk_export" in cmd for cmd in attempts) == 1
    assert "https://splunk.example.com" in attempts[0]
    assert any("analyse" in cmd and "--low-memory" in cmd for cmd in attempts)
    assert attempts[1] == attempts[2]  # resume on the interrupted merge, not a second export
    assert not part.exists() and not (nd / "stream.db").exists()
    m = jobrun.read(nd / "export" / "manifest.json")
    assert [(w["n"], w["earliest"], w["latest"]) for w in m["windows"]] == [(0, 1730000000, 1730003600)]
    assert m["windows"][0]["records"] == 7
    assert jobrun.read(tmp_path / "jobs" / jid / "rebuild-result.json")["legacy_parts"] == 1


def test_entity_slices_use_their_own_saved_transport_under_the_same_fence(tmp_path, monkeypatch):
    from tests.test_extend_range import T_DEC01, T_DEC15, T_NOV01, _FakeSplunk
    from tests.test_recreate_extended import IP, _events, _extended, _state
    from voyager import pivot_graph as pg, rebuild

    monkeypatch.setattr(wb.core, "inv_dir", lambda _: tmp_path)
    ed = tmp_path / "entities"
    fake = _FakeSplunk(_events())
    before = _extended(ed, fake)
    pg.case_save(ed, pg.case_load(ed))
    make_run(tmp_path, layout="pull")
    dirs = [("original", "seeds", [f"--earliest={T_DEC01}", f"--latest={T_DEC15}", "--max-events", "10", "--no-variants"]),
            ("extension", "extend", [f"--earliest={T_NOV01}"])]
    for key, command, options in dirs:
        argv = ["python", "-m", "voyager.pivot_graph", command, str(ed), *options, "--base",
                f"https://{key}.example.com", "--locale", "en-US", "--app", "example", "--max-jobs", "2", "--", IP]
        jobrun.write(tmp_path / "jobs" / f"entities-{key}" / "job.json",
                     {"kind": "entities", "status": "done", "steps": [{"name": key, "argv": argv}]})
    jid = start(tmp_path)
    fake.calls.clear()
    seen = []

    def entity(args, *rest, **kwargs):
        seen.append((args.base, args.app))
        return fake(args, *rest, **kwargs)

    with mock.patch.object(pg, "run_export", side_effect=entity), \
            mock.patch.object(rebuild, "replay_network"), mock.patch.object(rebuild, "refresh", return_value=set()):
        rebuild.run(tmp_path, jid)
    assert set(seen) == {("https://original.example.com", "example"), ("https://extension.example.com", "example")}
    assert {(c["lo"], c["hi"]) for c in fake.calls} == {(T_NOV01, T_DEC01), (T_DEC01, T_DEC15)}
    after = _state(ed)
    assert (after["slices"], after["ent"]) == (before["slices"], before["ent"])


def test_pending_compaction_undo_preserves_all_results(tmp_path, monkeypatch):
    from voyager import storage_compact

    monkeypatch.setattr(wb.core, "inv_dir", lambda _: tmp_path)
    nd = make_run(tmp_path)
    undo = tmp_path / "entities" / storage_compact.UNDO_NAME
    undo.parent.mkdir()
    undo.write_bytes(b"pending")
    with pytest.raises(RuntimeError, match="Resolve compaction recovery first"):
        start(tmp_path)
    assert undo.read_bytes() == b"pending" and (nd / "stream.db").read_bytes() == b"old"
    undo.unlink()  # stand-in for the existing recovery path completing
    assert start(tmp_path)


@pytest.mark.parametrize("layout", ["export", "pull"])
def test_rebuild_uses_the_authoritative_manifest_with_exact_windows(tmp_path, monkeypatch, layout):
    import os

    from voyager import rebuild

    monkeypatch.setattr(wb.core, "inv_dir", lambda _: tmp_path)
    nd = make_run(tmp_path, layout=layout, legacy=layout == "export")
    mp = nd / layout / "manifest.json"
    man = jobrun.read(mp)
    man["latest"] += 3600
    jobrun.write(mp, man)
    with pytest.raises(RuntimeError, match="Example network.*windows"):
        rebuild.prepare(tmp_path)
    man["windows"].append({"n": 1, "earliest": man["latest"] - 3600, "latest": man["latest"], "state": "done"})
    newer = mp.with_suffix(".json.tmp")
    newer.write_text(json.dumps(man), encoding="utf-8")
    now = mp.stat().st_mtime + 2
    os.utime(newer, (now, now))
    assert len(rebuild.prepare(tmp_path)["network"][0]["windows"]) == 2
    next_end = man["latest"] + 3600
    man["pending_backfill"] = {"earliest": man["latest"], "latest": next_end, "window_ns": [2], "direction": "later"}
    newer.write_text(json.dumps(man), encoding="utf-8")
    os.utime(newer, (now, now))
    with pytest.raises(RuntimeError, match="Example network.*windows"):
        rebuild.prepare(tmp_path)
    man["windows"].append({"n": 2, "earliest": man["latest"] - 1, "latest": next_end, "state": "pending"})
    newer.write_text(json.dumps(man), encoding="utf-8")
    os.utime(newer, (now, now))
    with pytest.raises(RuntimeError, match="Example network.*windows"):
        rebuild.prepare(tmp_path)
    man["windows"][-1]["earliest"] += 1
    newer.write_text(json.dumps(man), encoding="utf-8")
    os.utime(newer, (now, now))
    assert len(rebuild.prepare(tmp_path)["network"][0]["windows"]) == 3
    assert (nd / "stream.db").read_bytes() == b"old"


def test_unbound_compact_mapper_search_refuses_network_only_rebuild(tmp_path, monkeypatch):
    monkeypatch.setattr(wb.core, "inv_dir", lambda _: tmp_path)
    nd = make_run(tmp_path)
    db = tmp_path / "entities" / "mapper.db"
    db.parent.mkdir()
    with closing(sqlite3.connect(db)) as con, con:
        con.execute("CREATE TABLE run_parsers(run TEXT PRIMARY KEY, versions TEXT)")
        con.execute("INSERT INTO run_parsers VALUES (?,?)", ("groups/missing-search/stage1", "{}"))
    with pytest.raises(RuntimeError, match="groups/missing-search"):
        start(tmp_path)
    assert db.is_file() and (nd / "stream.db").is_file()


def test_legacy_replay_rejects_unowned_pack_paths_before_discard_and_on_resume(tmp_path, monkeypatch):
    import zipfile

    from voyager import rebuild

    monkeypatch.setattr(wb.core, "inv_dir", lambda _: tmp_path)
    nd = make_run(tmp_path, legacy=True)
    path = nd / "export" / "part-0000.jsonl.zip"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("notes.txt", "keep")
    with pytest.raises(RuntimeError, match="part-0000.jsonl.zip"):
        start(tmp_path)
    assert (nd / "stream.db").is_file()
    path.unlink()
    path = path.with_suffix(".zip.tmp")
    path.write_text("keep", encoding="utf-8")
    with pytest.raises(RuntimeError, match="part-0000.jsonl.zip.tmp"):
        start(tmp_path)
    path.unlink()
    jid = start(tmp_path)
    path.write_text("keep", encoding="utf-8")
    with mock.patch.object(rebuild.subprocess, "run") as launch, pytest.raises(RuntimeError, match=path.name):
        rebuild.run(tmp_path, jid)
    launch.assert_not_called()
    assert path.read_text(encoding="utf-8") == "keep"
    assert (nd / "stream.db").is_file()

    from voyager import exportfiles
    token = jobrun.read(tmp_path / rebuild.MARK)["network"][0]["replay"]
    monkeypatch.setenv("VOYAGER_REBUILD_RUN_OWNER", token)
    part = path.with_suffix("").with_suffix("")
    archive = part.with_suffix(".jsonl.zip")
    part.write_text("invented rows", encoding="utf-8")
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("notes.txt", "keep")
    original = archive.read_bytes()
    assert exportfiles.pack_part(part) is None
    assert archive.read_bytes() == original and part.is_file()


@pytest.mark.parametrize("legacy", [False, True])
def test_replay_refuses_unowned_manifest_temp_after_discard(tmp_path, monkeypatch, legacy):
    from voyager import rebuild

    monkeypatch.setattr(wb.core, "inv_dir", lambda _: tmp_path)
    layout = "export" if legacy else "pull"
    nd = make_run(tmp_path, layout=layout, legacy=legacy)
    jid = start(tmp_path)
    with mock.patch.object(rebuild, "replay_network", side_effect=InterruptedError):
        with pytest.raises(InterruptedError):
            rebuild.run(tmp_path, jid)
    assert jobrun.read(tmp_path / rebuild.MARK)["phase"] == "search"
    path = nd / layout / "manifest.json.tmp"
    path.write_text("keep", encoding="utf-8")
    with mock.patch.object(rebuild.subprocess, "run") as launch, \
            mock.patch.object(rebuild.network_stream, "stream", return_value=0) as stream, \
            mock.patch.object(rebuild, "refresh", return_value=set()), \
            pytest.raises(RuntimeError, match="manifest.json.tmp"):
        rebuild.run(tmp_path, jid)
    launch.assert_not_called()
    stream.assert_not_called()
    assert path.read_text(encoding="utf-8") == "keep"


def test_adjacent_partial_hour_slices_have_exact_raw_export_plans(tmp_path, monkeypatch):
    from argparse import Namespace

    from tests.test_extend_range import T_DEC01, _FakeSplunk, _seed_args
    from voyager import pivot_graph as pg, splunk_export

    lo = T_DEC01
    value = "192.0.2.27"
    fake = _FakeSplunk([{"t": lo + s, "index": "activity", "sourcetype": "example",
                         "raw": value, "vals": [value]} for s in (150, 750)])
    plans = []

    def plan(args, query, out, earliest, latest, chunk, fmt, masks=None, windows=None, sink=None):
        if out.name != "stage1":
            plan_args = Namespace(query=query, earliest=earliest, latest=latest, chunk=chunk, windows=windows,
                                  format=fmt, app="example", search_level="fast")
            man = splunk_export.plan(plan_args, None)
            plans.extend((w["earliest"], w["latest"]) for w in man["windows"])
        return fake(args, query, out, earliest, latest, chunk, fmt, masks, windows, sink)

    monkeypatch.setattr(pg, "run_export", plan)
    for i, (start_at, end_at) in enumerate(((lo, lo + 600), (lo + 600, lo + 1200))):
        pg.cmd_seeds(_seed_args(tmp_path / f"slice-{i}", [value], start_at, end_at, max_events=10))
    assert plans == [(lo, lo + 600), (lo + 600, lo + 1200)]


def test_stopped_runner_cannot_start_after_rebuild_admission(tmp_path, monkeypatch):
    import os

    monkeypatch.setattr(wb.core, "inv_dir", lambda _: tmp_path)
    make_run(tmp_path)
    jid = wb._new_job(tmp_path, "entities", "Queued", [{"name": "Step", "argv": ["not-launched"]}])
    jd = tmp_path / "jobs" / jid
    wb._modify_job(jd, lambda job: job.update(runner=os.getpid()))
    wb.stop_job(tmp_path.name, jid)
    assert start(tmp_path)
    runner = jobrun.Job(jd)
    with closing(runner.log), mock.patch.object(jobrun.signal, "signal"), mock.patch.object(jobrun.subprocess, "Popen") as launch:
        runner.run()
    launch.assert_not_called()
    assert jobrun.read(jd / "job.json")["status"] == "stopped"


def test_digest_does_not_read_an_interrupted_rebuild(tmp_path, monkeypatch):
    from voyager import rebuild
    from voyager.sources import digest

    inv = tmp_path / "investigations" / "example"
    ed = inv / "entities"
    ed.mkdir(parents=True)
    (ed / "mapper.db").touch()
    jobrun.write(inv / rebuild.MARK, {"job": "rebuild-example", "phase": "search"})
    monkeypatch.setattr(wb.core, "INV_ROOT", inv.parent)
    monkeypatch.setattr(wb.sources, "sources_data_dir", lambda: tmp_path)
    with mock.patch.object(digest, "build", return_value="synthetic digest") as build, \
            mock.patch.object(wb.sources, "post_args", return_value=None):
        assert wb.digest_tick() == 0
    build.assert_not_called()


def test_rebuild_queues_once_before_waiting_for_a_reader(tmp_path, monkeypatch):
    from flask import Flask
    from app.routes.workbench import workbench_bp
    from voyager import rebuild

    nd = make_run(tmp_path)
    monkeypatch.setattr(wb.core, "inv_dir", lambda _: tmp_path)
    spawn = mock.Mock()
    monkeypatch.setattr(wb.jobs, "_spawn", spawn)
    app = Flask(__name__)
    app.register_blueprint(workbench_bp)
    client = app.test_client()
    url = f"/api/inv/{tmp_path.name}/rebuild"

    def submit():
        return client.post(url, json={"confirm": "discard-and-replay"})

    real_lock = jobrun.locked

    def no_http_wait(path, *args, **kwargs):
        if path == rebuild._result_lock(tmp_path):
            kwargs["timeout"] = 0  # observe the old timeout without waiting 30 seconds
        return real_lock(path, *args, **kwargs)

    monkeypatch.setattr(jobrun, "locked", no_http_wait)
    base = f"/api/inv/{tmp_path.name}"
    with rebuild.result_access(tmp_path, "reading the example report"):
        response = submit()
        assert response.status_code == 200
        jid = response.json["job"]
        assert submit().json["job"] == jid
        spawn.assert_called_once()
        jobs = client.get(base).json["jobs"]
        job = next(j for j in jobs if j["id"] == jid)
        assert job["status"] == "queued"
        assert job["waiting_reason"] == "Waiting for reading the example report"
        assert not (tmp_path / rebuild.MARK).exists()
        with pytest.raises(rebuild.ResultsBusy), rebuild.result_access(tmp_path):
            pytest.fail("a new reader entered after rebuild was queued")
        response = client.post(f"{base}/jobs/{jid}/stop", json={"confirm": f"stop:{jid}"})
        assert response.status_code == 200
        assert wb.job_status(tmp_path, jid)["status"] == "stopped"
        with rebuild.result_access(tmp_path):
            assert (nd / "stream.db").read_bytes() == b"old"
    with rebuild.admission(tmp_path):
        rebuild.require_available(tmp_path)
        fresh = nd / "attack.db"
        fresh.write_bytes(b"new result after Stop")
    resume = client.post(f"{base}/jobs/{jid}/resume", json={})
    assert resume.status_code == 400
    assert "confirm" in resume.json["message"] and "Rebuild" in resume.json["message"]
    assert wb.job_status(tmp_path, jid)["status"] == "stopped"
    spawn.assert_called_once()
    assert not (tmp_path / rebuild.MARK).exists()
    assert fresh.read_bytes() == b"new result after Stop"
    assert submit().json["job"] == jid
    assert wb.job_status(tmp_path, jid)["status"] == "queued"

    def fail_queue(*_):
        raise PermissionError(13, "cannot open", str(tmp_path / "internal.lock"))

    monkeypatch.setattr(wb, "start_rebuild", fail_queue)
    response = submit()
    assert response.status_code == 409
    assert response.json["message"] == "Could not queue the investigation rebuild."


def test_rebuild_drains_digest_without_holding_admission_for_readers(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    from voyager import rebuild
    from voyager.sources import digest

    inv = tmp_path / "investigations" / "example"
    ed = inv / "entities"
    ed.mkdir(parents=True)
    (ed / "mapper.db").touch()
    make_run(inv)
    monkeypatch.setattr(wb.core, "INV_ROOT", inv.parent)
    monkeypatch.setattr(wb.core, "inv_dir", lambda _: inv)
    monkeypatch.setattr(wb.sources, "sources_data_dir", lambda: tmp_path)
    monkeypatch.setattr(wb.sources, "post_args", lambda _: None)
    monkeypatch.setattr(wb.jobs, "_spawn", mock.Mock())
    read, release, draining = Event(), Event(), Event()

    def build(*_):
        read.set()
        assert release.wait(5)
        return "synthetic digest"

    monkeypatch.setattr(digest, "build", build)
    with ThreadPoolExecutor(2) as pool:
        try:
            # The digest reads even when an unrelated job admission is held.
            with rebuild.admission(inv):
                reading = pool.submit(wb.digest_tick)
                assert read.wait(2)
            jid = wb.start_rebuild(inv.name)
            preparing = pool.submit(wb.prepare_rebuild_job, inv, jid, draining.set)
            assert draining.wait(2)
            assert wb.start_rebuild(inv.name) == jid
            assert not (inv / rebuild.MARK).exists()
            with pytest.raises(rebuild.ResultsBusy), rebuild.result_access(inv):
                pytest.fail("a read started while rebuild was draining")
        finally:
            release.set()
        assert reading.result(timeout=5) == 1
        preparing.result(timeout=5)
        plan = jobrun.read(inv / rebuild.MARK)
        assert plan["job"] == jid

    jd = inv / "jobs" / jid
    wb._modify_job(jd, lambda job: job.update(status="waiting", pid=None, waiting_for_results=True))
    assert wb.job_status(inv, jid)["status"] == "interrupted"
    assert wb.start_rebuild(inv.name) == jid
    wb.prepare_rebuild_job(inv, jid, lambda: pytest.fail("unexpected result-access contention"))
    assert jobrun.read(inv / rebuild.MARK) == plan


@pytest.mark.parametrize("compaction", [False, True], ids=["result-reader", "storage-compaction"])
def test_rebuild_runner_waits_visibly_and_proceeds_on_release(tmp_path, monkeypatch, compaction):
    import os
    from concurrent.futures import ThreadPoolExecutor
    from contextlib import contextmanager
    from threading import Event

    from voyager import keep_awake, rebuild, storage_compact

    make_run(tmp_path)
    monkeypatch.setattr(wb.core, "inv_dir", lambda _: tmp_path)
    monkeypatch.setattr(wb.jobs, "_spawn", mock.Mock())
    monkeypatch.setattr(keep_awake, "is_enabled", lambda: False)
    monkeypatch.setattr(jobrun.signal, "signal", mock.Mock())
    monkeypatch.setattr(jobrun, "job_process", lambda pid, _: pid == os.getpid())
    launch = mock.Mock()
    launch.return_value.wait.return_value = 0
    monkeypatch.setattr(jobrun.subprocess, "Popen", launch)

    waiting = Event()
    reason = ("Waiting for storage compaction" if compaction else
              "Waiting for result access: held by another process (unknown)")

    @contextmanager
    def hold():
        if compaction:
            with storage_compact._InvCompactLock(storage_compact._lock_path_for(tmp_path)) as lock:
                assert lock.acquire()
                yield
        else:
            with jobrun.locked(rebuild._result_lock(tmp_path)):
                yield

    with ThreadPoolExecutor(1) as pool, hold():
        jid = wb.start_rebuild(tmp_path.name)
        jd = tmp_path / "jobs" / jid
        wb._modify_job(jd, lambda job: job.update(runner=os.getpid(), launch_id="rebuild-test-attempt"))
        runner = jobrun.Job(jd)
        say = runner.say

        def observed(msg):
            say(msg)
            if msg == ("Waiting for storage compaction." if compaction else "Waiting for investigation result access."):
                waiting.set()

        monkeypatch.setattr(runner, "say", observed)
        task = pool.submit(runner.run, "rebuild-test-attempt")
        try:
            assert waiting.wait(5)
            status = wb.job_status(tmp_path, jid)
            assert status["status"] == "waiting"
            assert status["waiting_reason"] == reason
            assert not (tmp_path / rebuild.MARK).exists()
            launch.assert_not_called()
        finally:
            task.add_done_callback(lambda _: runner.log.close())
    assert task.result(timeout=5) == 0
    launch.assert_called_once()
    assert wb.job_status(tmp_path, jid)["status"] == "done"
    assert jobrun.read(tmp_path / rebuild.MARK)["job"] == jid


def test_stop_while_rebuild_drains_does_not_snapshot(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    from tests.test_job_state import hold_lock
    from voyager import rebuild

    nd = make_run(tmp_path)
    monkeypatch.setattr(wb.core, "inv_dir", lambda _: tmp_path)
    monkeypatch.setattr(wb.jobs, "_spawn", mock.Mock())
    waiting = Event()
    with ThreadPoolExecutor(1) as pool:
        with rebuild.result_access(tmp_path, "reading the example report"):
            jid = wb.start_rebuild(tmp_path.name)
            jd = tmp_path / "jobs" / jid
            # A disposable stand-in for the runner process, holding its investigation writer lock.
            process = hold_lock(str(tmp_path / ".entities.lock"), "jobrun.py", jid)

            def report_wait():
                wb._modify_job(jd, lambda job: job.update(status="waiting", pid=process.pid, waiting_for_results=True))
                waiting.set()

            try:
                preparing = pool.submit(wb.prepare_rebuild_job, tmp_path, jid, report_wait)
                assert waiting.wait(5)
                assert wb.job_status(tmp_path, jid)["status"] == "waiting"
                wb.stop_job(tmp_path.name, jid)
                process.wait(timeout=5)
                assert wb.job_status(tmp_path, jid)["status"] == "stopped"
            finally:
                if process.poll() is None:
                    process.kill()
                process.wait(timeout=5)
                process.stdout.close()
        with pytest.raises(RuntimeError, match="no longer active"):
            preparing.result(timeout=5)
    assert not (tmp_path / rebuild.MARK).exists()
    assert (nd / "stream.db").read_bytes() == b"old"


def test_result_lock_os_failure_is_not_reported_as_contention(tmp_path, monkeypatch):
    import errno

    from voyager import rebuild

    error = OSError(errno.EBADF, "invalid handle", str(tmp_path))
    attempted = mock.Mock(side_effect=error)
    if jobrun.os.name == "nt":
        # Seeking to the lock byte is not a lock acquisition and must not be retried.
        monkeypatch.setattr(jobrun.os, "lseek", attempted)
    else:
        import fcntl
        monkeypatch.setattr(fcntl, "flock", attempted)
    waiting = mock.Mock()
    with pytest.raises(rebuild.ResultAccessError, match="Could not acquire investigation result access") as exc:
        with rebuild.drain_results(tmp_path, waiting):
            pytest.fail("entered without acquiring result access")
    assert str(tmp_path) not in str(exc.value)
    waiting.assert_not_called()
    attempted.assert_called_once()


@pytest.mark.parametrize("legacy", [False, True])
def test_rebuild_uses_the_python_executable_for_nested_steps_on_resume(tmp_path, monkeypatch, legacy):
    import sys
    from pathlib import Path

    from voyager import rebuild

    monkeypatch.setattr(wb.core, "inv_dir", lambda _: tmp_path)
    make_run(tmp_path, layout="export" if legacy else "pull", legacy=legacy)
    jid = start(tmp_path)
    attempted = []
    repeats = []

    def launch(argv, **kwargs):
        assert argv[0] == sys.executable and Path(argv[0]).is_file()
        attempted.append(argv)
        target = "analyse" if legacy else "voyager.analyzers.run"
        if target in argv:
            repeats.append(argv)
            if len(repeats) == 1:
                raise InterruptedError

    with mock.patch.object(rebuild.subprocess, "run", side_effect=launch), \
            mock.patch.object(rebuild.network_stream, "stream", return_value=0):
        with pytest.raises(InterruptedError):
            rebuild.run(tmp_path, jid)
        rebuild.run(tmp_path, jid)
    assert len(repeats) == 2 and repeats[0] == repeats[1]
    assert "voyager.analyzers.run" in attempted[-1]
    assert not (tmp_path / rebuild.MARK).exists()


@pytest.mark.parametrize("legacy", [False, True])
def test_rebuild_refuses_unknown_attack_store_scratch(tmp_path, monkeypatch, legacy):
    monkeypatch.setattr(wb.core, "inv_dir", lambda _: tmp_path)
    nd = make_run(tmp_path, layout="export" if legacy else "pull", legacy=legacy)
    scratch = nd / "attack.db.tmp"
    scratch.write_text("keep", encoding="utf-8")
    with pytest.raises(RuntimeError, match=r"attack\.db\.tmp"):
        start(tmp_path)
    assert scratch.read_text(encoding="utf-8") == "keep"
    assert (nd / "stream.db").exists()


def test_rebuild_resumes_its_interrupted_slice_merge(tmp_path, monkeypatch):
    from voyager import rebuild
    from voyager.network import runner

    monkeypatch.setattr(wb.core, "inv_dir", lambda _: tmp_path)
    nd = make_run(tmp_path, legacy=True)
    jid = start(tmp_path)
    dest = nd / "analysis.json"
    interrupted = False
    monkeypatch.setattr(runner, "_attack_cats", lambda _: set())

    def launch(argv, *, env, **kwargs):
        nonlocal interrupted
        if "analyse" not in argv:
            return
        with mock.patch.dict("os.environ", {"VOYAGER_REBUILD_RUN_OWNER": env["VOYAGER_REBUILD_RUN_OWNER"]}):
            if not interrupted:
                interrupted = True
                runner._merge_slices(None, [(None, nd / "absent.map")], dest, nd / "requests.jsonl.gz", "", 1, set())
            runner._merge_slices(None, [], dest, nd / "requests.jsonl.gz", "", 1, set())

    with mock.patch.object(rebuild.subprocess, "run", side_effect=launch), \
            mock.patch.object(rebuild, "refresh", return_value=set()):
        with pytest.raises(FileNotFoundError, match="absent.map"):
            rebuild.run(tmp_path, jid)
        assert list(nd.glob("analysis.json*units*.tmp"))
        rebuild.run(tmp_path, jid)
    assert json.loads(dest.read_text(encoding="utf-8"))["units"] == []
    assert not list(nd.glob("analysis.json*units*.tmp"))
    assert not (tmp_path / rebuild.MARK).exists()


def test_pending_conversion_must_resolve_before_rebuild(tmp_path, monkeypatch):
    from voyager import network_stream

    monkeypatch.setattr(wb.core, "inv_dir", lambda _: tmp_path)
    nd = make_run(tmp_path)
    jobrun.write(nd / network_stream.JOURNAL, {})
    with pytest.raises(RuntimeError, match="conversion"):
        start(tmp_path)
    assert (nd / "stream.db").exists()
    (nd / network_stream.JOURNAL).unlink()
    assert start(tmp_path)
