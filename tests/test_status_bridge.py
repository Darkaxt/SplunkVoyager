import json
from types import SimpleNamespace

from app.services.workbench import core, jobs
from voyager import updater, voyager_settings
from voyager.sources.store import open_sources


class Issues:
    def __init__(self):
        self.repo = "owner/shapes"
        self.body = ""
        self.writes = []
        self.private = True
        self.fail = False

    def repo_info(self):
        return {"id": 71, "private": self.private}

    def issue_numbers(self):
        return {self.body.split("<!-- splunktego:")[1].split()[0]: 12} if self.body else {}

    def issue_info(self, number):
        assert number == 12
        return {"number": number, "body": self.body}

    def create_issue(self, title, body):
        if self.fail:
            raise ConnectionError("https://example.com/private")
        self.body = body
        self.writes.append(("create", 12))
        return 12

    def edit_issue(self, number, body):
        assert number == 12
        self.body = body
        self.writes.append(("edit", number))


def test_status_is_sanitised_and_one_issue_is_edited_in_place(tmp_path, monkeypatch):
    from app.services.workbench.status import StatusBridge, shutil

    monkeypatch.setattr(shutil, "disk_usage", lambda _: SimpleNamespace(free=512 * 1048576))
    root = tmp_path / "investigations"
    case = root / "private-alice"
    job = case / "jobs" / "entities-1" / "job.json"
    job.parent.mkdir(parents=True)
    (case / "investigation.json").write_text(json.dumps({"title": "192.0.2.9 private-alice"}))
    payload = {"kind": "entities", "status": "failed", "ended": "2026-12-17T10:00:00+00:00",
               "error": "search private-alice at example.com", "error_class": "OSError",
               "steps": [{"argv": ["search index=private_index"]}]}
    job.write_text(json.dumps(payload))
    monkeypatch.setattr(core, "INV_ROOT", root)
    monkeypatch.setattr(jobs, "_alive", lambda *_: True)
    running = case / "jobs" / "network-1"
    running.mkdir()
    (running / "job.json").write_text(json.dumps({
        "kind": "network", "status": "running", "pid": 1, "started": "2026-12-17T10:01:00+00:00",
        "step": 0, "steps": [{"name": "Private step", "argv": ["example.com"]}],
    }))
    (running / "stage.json").write_text(json.dumps({"stage": "private stage", "done": 2, "total": 8}))
    queued = case / "jobs" / "rebuild-1"
    queued.mkdir()
    (queued / "job.json").write_text(json.dumps({"kind": "rebuild", "status": "queued", "runner": 1}))
    monkeypatch.setattr(updater, "running_version", lambda: {"sha": "abcdef123456"})
    monkeypatch.setattr(updater, "status", {"checked": "2026-12-17T09:00:00+00:00", "error": "example.com"})
    monkeypatch.setattr(voyager_settings, "SETTINGS_PATH", tmp_path / "settings.json")
    voyager_settings.save({"source_repo": "owner/shapes", "posting_enabled": True, "update_interval": 15})
    gh = Issues()
    bridge = StatusBridge()
    bridge.tick(gh=gh, now=1797501600)
    sample = gh.body
    assert gh.writes == [("create", 12)]
    assert all(value not in sample for value in ("private-alice", "192.0.2.9", "example.com", "private_index", str(tmp_path)))
    store = open_sources(tmp_path)
    try:
        assert store.pseudonym("investigation", case.name) in sample
    finally:
        store.close()
    assert all(value in sample for value in ("abcdef12", "15 min", "failed", "OSError", "MB", "As of"))
    assert "network: running; start 2026-12-17T10:01:00Z; progress 2/8" in sample
    assert "rebuild: queued" in sample
    assert "private stage" not in sample and "Private step" not in sample
    reads = []

    def spy(read):
        def tracked(path, *args):
            if path.name == "job.json":
                reads.append(path)
            return read(path, *args)
        return tracked

    with monkeypatch.context() as m:
        m.setattr(core, "_read", spy(core._read))
        m.setattr(jobs, "_read", spy(jobs._read))
        bridge.tick(gh=gh, now=1797501605)
    assert reads == []
    StatusBridge().tick(gh=gh, now=1797501610)
    assert gh.writes == [("create", 12)]
    (case / "investigation.json").write_text(json.dumps({"archived": {"at": "2026-12-17", "token": "test"}}))
    bridge.tick(gh=gh, now=1797501615)
    assert gh.writes == [("create", 12), ("edit", 12)]
    assert "archiving" in gh.body
    print(sample)


def test_status_fails_closed_and_logs_only_the_exception_class(tmp_path, monkeypatch):
    from app.services.workbench.status import StatusBridge

    monkeypatch.setattr(core, "INV_ROOT", tmp_path / "investigations")
    monkeypatch.setattr(voyager_settings, "SETTINGS_PATH", tmp_path / "settings.json")
    voyager_settings.save({"source_repo": "owner/shapes", "posting_enabled": True, "publish_status": False})
    gh = Issues()
    gh.fail = True
    messages = []
    bridge = StatusBridge()
    bridge.tick(gh=gh, now=100, log=messages.append)
    assert gh.writes == [] and messages == []
    voyager_settings.save({"publish_status": True})
    gh.private = False
    bridge.tick(gh=gh, now=101, log=messages.append)
    assert gh.writes == [] and all("ConnectionError" not in msg for msg in messages)
    gh.private = True
    bridge.tick(gh=gh, now=3702, log=messages.append)
    assert gh.writes == [] and any("ConnectionError" in msg for msg in messages)
    assert all("example.com" not in msg for msg in messages)
