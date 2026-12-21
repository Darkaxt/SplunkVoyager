import json
from types import SimpleNamespace

import pytest
import requests

from app.services.workbench import core, jobs
from voyager import updater, voyager_settings
from voyager.sources.store import open_sources


def test_update_wait_and_check_only_are_distinct_fixed_words(monkeypatch):
    from app.services.workbench.status import _update_line
    monkeypatch.setattr(updater, "running_version", lambda: {"sha": "abcdef1"})
    monkeypatch.setattr(voyager_settings, "env", lambda _: "1")
    pending = {"checked": "2026-01-01T10:00:00Z", "behind": 1, "hold_reason": "private.example.com"}
    line = _update_line({"auto_update": "apply"}, pending)
    assert "waiting for compaction" in line and "example.com" not in line
    assert "check only" in _update_line({"auto_update": "check"}, pending)
    assert "waiting for compaction" not in _update_line({"auto_update": "check"}, pending)
    assert "installing" in _update_line({"auto_update": "apply"}, dict(pending, applying=True))


class Issues:
    def __init__(self):
        self.repo = "owner/shapes"
        self.base = "https://example.com"
        self.title = ""
        self.body = ""
        self.writes = []
        self.private = True
        self.fail = False

    def repo_info(self, *, strict=False):
        return {"id": 71, "full_name": self.repo, "private": self.private}

    def issues(self, *, strict=False):
        return [self.issue_info(12, strict=strict)] if self.body else []

    def issue_info(self, number, *, strict=False):
        assert number == 12
        return {"number": number, "title": self.title, "body": self.body,
                "repository_url": f"{self.base}/repos/{self.repo}"}

    def create_issue_info(self, title, body, *, strict=False):
        if self.fail:
            raise ConnectionError("https://example.com/private")
        self.title = title
        self.body = body
        self.writes.append(("create", 12))
        return self.issue_info(12, strict=strict)

    def edit_issue(self, number, body, *, strict=False):
        assert number == 12
        self.body = body
        self.writes.append(("edit", number))
        return self.issue_info(number, strict=strict)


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
    monkeypatch.setattr(jobs, "_shown_alive", lambda *_: True)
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


class OfflineIssues(requests.adapters.BaseAdapter):
    repo_url = "https://example.com/repos/owner/shapes"

    def __init__(self):
        self.rows = {}
        self.requests = []
        self.private = True
        self.flip_on_list = False
        self.redirect = False

    def issue(self, number, title, body):
        return {"number": number, "title": title, "body": body, "repository_url": self.repo_url}

    def send(self, request, **kwargs):
        url, method = request.url.split("?", 1)[0], request.method
        self.requests.append((method, url))
        response = requests.Response()
        response.request = request
        response.url = request.url
        response.status_code = 200
        if url == self.repo_url:
            data = {"id": 71, "full_name": "owner/shapes", "private": self.private}
        elif url == self.repo_url + "/issues" and method == "GET":
            data = list(self.rows.values())
            if self.flip_on_list:
                self.private = False
        elif url == self.repo_url + "/issues" and method == "POST":
            data = self.issue(12, **json.loads(request.body))
            self.rows[12] = data
        elif self.redirect and url == self.repo_url + "/issues/12":
            response.status_code = 307
            response.headers["Location"] = "https://example.com/repos/owner/other/issues/12"
            data = {}
        elif url.endswith("/issues/12") or url.endswith("/issues/7"):
            data = self.rows[int(url.rsplit("/", 1)[1])]
            if method == "PATCH":
                data.update(json.loads(request.body))
        else:
            raise AssertionError((method, url))
        response._content = json.dumps(data).encode()
        return response

    def close(self):
        pass


@pytest.fixture
def offline(tmp_path, monkeypatch):
    from app.services.workbench.status import StatusBridge
    from voyager.sources.github import GitHub

    root = tmp_path / "investigations"
    monkeypatch.setattr(core, "INV_ROOT", root)
    monkeypatch.setattr(updater, "running_version", lambda: {"sha": "abcdef123456"})
    monkeypatch.setattr(updater, "status", {})
    monkeypatch.setattr(voyager_settings, "SETTINGS_PATH", tmp_path / "settings.json")
    voyager_settings.save({"source_repo": "owner/shapes", "posting_enabled": True})
    store = open_sources(tmp_path)
    try:
        marker = f'<!-- splunktego:{store.pseudonym("status", "installation")} -->'
    finally:
        store.close()
    gh = GitHub("owner/shapes", "fixture", base="https://example.com")
    transport = OfflineIssues()
    gh.s.mount("https://", transport)
    return StatusBridge(), gh, transport, marker, root


@pytest.mark.parametrize("title,prefix", [("Feedback", ""), ("Splunktego status", "Feedback\n")])
def test_discovery_ignores_copied_marker(offline, title, prefix):
    bridge, gh, transport, marker, _ = offline
    body = f"{prefix}{marker}\nUnrelated text"
    transport.rows[7] = transport.issue(7, title, body)
    bridge.tick(gh=gh, now=100)
    assert transport.rows[7]["body"] == body
    assert transport.rows[12]["body"].splitlines()[0] == marker


@pytest.mark.parametrize("mismatch", ["redirect", "repository", "number"])
def test_cached_issue_cannot_redirect_or_change_identity(offline, mismatch):
    bridge, gh, transport, _, _ = offline
    bridge.tick(gh=gh, now=100)
    transport.requests.clear()
    if mismatch == "redirect":
        transport.redirect = True
    elif mismatch == "repository":
        transport.rows[12]["repository_url"] = "https://example.com/repos/owner/other"
    else:
        transport.rows[12]["number"] = 7
    updater.status.update(checked="2026-12-17T10:00:00Z")
    bridge.tick(gh=gh, now=130)
    assert all("/other/" not in url and method not in {"PATCH", "POST"} for method, url in transport.requests)


def test_creation_rechecks_privacy_after_discovery(offline):
    bridge, gh, transport, _, _ = offline
    transport.flip_on_list = True
    bridge.tick(gh=gh, now=100)
    assert "/issues" in transport.requests[1][1]
    assert all(method != "POST" for method, _ in transport.requests)


def _record_job(root, name, **record):
    case = root / "case"
    path = case / "jobs" / name / "job.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    (case / "investigation.json").write_text("{}")
    path.write_text(json.dumps(record))
    return path.parent


def test_compaction_uses_jobs_outcome_and_never_guesses_error_class(offline):
    bridge, gh, transport, _, root = offline
    compact = _record_job(root, "compact-2", kind="compact", status="failed", rc=1, ended="2026-12-17T10:00:00Z")
    bridge.tick(gh=gh, now=100)
    assert "Last job: failed" in transport.rows[12]["body"]
    assert "Last failure class" not in transport.rows[12]["body"]
    (compact / "outcome.json").write_text('{"status":"stopped"}')
    bridge.tick(gh=gh, now=3701)
    body = transport.rows[12]["body"]
    assert "Last job: stopped" in body
    assert "Last failure class" not in body


def test_fresh_bridge_keeps_latest_dated_success_and_separates_undated_outcomes(offline, monkeypatch):
    from app.services.workbench.status import StatusBridge

    bridge, gh, transport, _, root = offline
    _record_job(root, "network-1", kind="network", status="failed", ended="2026-12-17T09:00:00Z",
                error_class="OSError")
    _record_job(root, "network-2", kind="network", status="failed", ended="2026-12-17T09:30:00Z")
    _record_job(root, "network-3", kind="network", status="done", ended="2026-12-17T10:00:00Z")
    _record_job(root, "network-4", kind="network", status="running", started="2026-12-17T10:01:00Z", pid=1)
    monkeypatch.setattr(jobs, "_shown_alive", lambda *_: False)
    for publisher in (bridge, StatusBridge()):
        publisher.tick(gh=gh, now=1797501690)
        body = transport.rows[12]["body"]
        assert "Last job: ok; end 2026-12-17T10:00:00Z" in body
        assert "Ended at unknown time: 1 (interrupted 1, stopped 0)" in body
        assert "Last failure class" not in body


def test_undated_manual_stop_and_interruption_do_not_inherit_dates_or_classes(offline, monkeypatch):
    bridge, gh, transport, _, root = offline
    legacy = {"kind": "compact", "status": "running", "pid": 1,
              "ended": "2026-12-17T09:00:00Z", "error_class": "OSError"}
    stopped = _record_job(root, "compact-1", **legacy)
    (stopped / "yield.json").write_text(json.dumps({"reason": jobs._compaction.USER_STOP_REASON}))
    _record_job(root, "compact-2", **legacy)
    monkeypatch.setattr(jobs, "_shown_alive", lambda *_: False)
    bridge.tick(gh=gh, now=1797501690)
    body = transport.rows[12]["body"]
    assert "Ended at unknown time: 2 (interrupted 1, stopped 1)" in body
    assert "Last job:" not in body and "Last failure class" not in body


def test_running_compaction_names_its_phase_in_fixed_words(offline, monkeypatch):
    from app.services.workbench.status import _utc
    bridge, gh, transport, _, root = offline
    monkeypatch.setattr(jobs, "_shown_alive", lambda *_: True)
    jd = _record_job(root, "compact-1", kind="compact", status="running", pid=1, started="2026-12-17T14:00:00Z",
                     steps=[{}])
    cases = [
        ({"stage": "network run 5/9", "done": 4, "total": 9}, "phase network runs; progress 4/9"),
        ({"stage": "report check before pruning: Incident report: window event kinds", "done": 2571,
          "total": 2571}, "phase report check; report step kinds; progress 2571/2571"),
        ({"stage": "report check after round 3: Incident report: episodes"}, "phase report check; report step episodes"),
        ({"stage": "report check after round 3: Incident report: rendering HTML/MD"},
         "phase report check; report step render"),
        ({"stage": "checking protected examples", "done": 3}, "phase protected examples"),
        ({"stage": "pruning round 4", "done": 3}, "phase pruning"),
        ({"stage": "returning freed space"}, "phase returning freed space"),
        ({"stage": "private-alice step", "done": 1, "total": 2}, "phase other; progress 1/2"),
    ]
    for now, (stage, words) in enumerate(cases, 1):
        (jd / "stage.json").write_text(json.dumps({**stage, "t": 1797501600 + now}))
        bridge.tick(gh=gh, now=now * 4000)
        body = transport.rows[12]["body"]
        line = next(x for x in body.splitlines() if x.startswith("- compact: running"))
        assert line.endswith(words + f"; stage time {_utc(1797501600 + now)}"), line
        assert "private-" not in body and "round" not in line


def test_early_death_after_rebuild_requeue_has_no_previous_attempt_fields(offline, monkeypatch):
    bridge, gh, transport, _, root = offline
    jd = _record_job(root, "rebuild-1", kind="rebuild", status="failed", error_class="OSError", rc=1,
                     started="2026-12-17T08:00:00Z", ended="2026-12-17T09:00:00Z", steps=[])

    def no_live_runner(path):
        core._modify_job(path, lambda job: job.update(runner=1))

    monkeypatch.setattr(jobs, "_spawn", no_live_runner)
    monkeypatch.setattr(jobs, "_shown_alive", lambda *_: False)
    jobs._queue_rebuild(jd.parent.parent, jd.name)
    record = json.loads((jd / "job.json").read_text())
    assert all(record.get(key) is None for key in ("started", "ended", "error_class", "rc"))
    bridge.tick(gh=gh, now=1797501690)
    body = transport.rows[12]["body"]
    assert "Ended at unknown time: 1 (interrupted 1, stopped 0)" in body
    assert "Last failure class" not in body


@pytest.mark.parametrize("kind,rc,expected_class", [("rebuild", 1, "PermissionError"), ("entities", 2, None)])
def test_runner_publishes_actual_caught_classes_not_exit_codes(offline, monkeypatch, kind, rc, expected_class):
    from app.services import workbench
    from voyager import common, jobrun, keep_awake

    bridge, gh, transport, _, root = offline
    jd = _record_job(root, f"{kind}-1", kind=kind, status="queued", version=common.FORMAT_VERSION,
                     steps=[{"name": "fixture", "argv": ["test"]}])

    def denied(*_args):
        raise PermissionError("fixture access denied")

    monkeypatch.setattr(workbench, "prepare_rebuild_job", denied)
    monkeypatch.setattr(keep_awake, "is_enabled", lambda: False)
    monkeypatch.setattr(jobrun.signal, "signal", lambda *_: None)
    monkeypatch.setattr(jobrun.subprocess, "Popen", lambda *_a, **_kw: SimpleNamespace(wait=lambda: rc))
    worker = jobrun.Job(jd)
    try:
        assert worker.run() == rc
    finally:
        worker.log.close()
    record = json.loads((jd / "job.json").read_text())
    assert record.get("error_class") == expected_class
    bridge.tick(gh=gh, now=1797501690)
    body = transport.rows[12]["body"]
    assert "Last job: failed" in body
    if expected_class is None:
        assert "Last failure class" not in body
    else:
        assert "Last failure class: PermissionError" in body


def test_cache_does_not_retain_completed_job_arguments(offline):
    bridge, gh, _, _, root = offline
    _record_job(root, "entities-1", kind="entities", status="done", ended="2026-12-17T09:00:00Z",
                steps=[{"argv": ["private-large-argument" * 512]}])
    bridge.tick(gh=gh, now=100)
    assert "private-large-argument" not in repr(bridge._records)


def test_bridge_samples_live_stages_without_leaking_or_replaying_them(offline):
    import re
    from contextlib import closing
    from voyager.sources import delivery
    bridge, gh, transport, _, root = offline
    case = root / 'case-a'
    case.mkdir(parents=True)
    (case / 'investigation.json').write_text('{}')
    with closing(open_sources(root.parent)) as store:
        ps = store.pseudonym('investigation', case.name)
        delivery.note(store, ps, 'building')
        with delivery.tracking('beacon'):
            delivery.stage('coverage')
            with delivery.tracking(ps):
                delivery.stage('samples')
                bridge.tick(gh=gh, now=100)
                body = transport.rows[12]['body']
                assert re.search(r'Beacon: stage coverage; start [0-9T:-]+Z', body)
                assert re.search(r'Digest: building; .*stage samples; start [0-9T:-]+Z', body)
                delivery.stage('private-value')
                assert 'private-value' not in delivery.line(store, ps)
        assert 'stage samples' not in delivery.line(store, ps)
        assert delivery.progress('beacon') == 'idle'


def test_previous_digest_build_is_stale_until_this_run_starts(offline, monkeypatch):
    from contextlib import closing
    from voyager.sources import delivery
    bridge, gh, transport, _, root = offline
    case = root / 'case-a'
    case.mkdir(parents=True)
    (case / 'investigation.json').write_text('{}')
    with closing(open_sources(root.parent)) as store:
        ps = store.pseudonym('investigation', case.name)
        store.set_meta('delivery:' + ps, 'building')
        bridge.tick(gh=gh, now=100)
        assert '- Digest: stale (previous run);' in transport.rows[12]['body']
        delivery.note(store, ps, 'building')
        assert '- Digest: building;' in delivery.line(store, ps)
        monkeypatch.setattr(delivery, '_RUN', 'private-next-run')
        assert '- Digest: stale (previous run);' in delivery.line(store, ps)
        delivery.note(store, ps, 'building')
        line = delivery.line(store, ps)
        assert '- Digest: building;' in line and 'private-' not in line


def test_bridge_separates_digest_build_and_this_cases_outbox_without_text(offline):
    from contextlib import closing
    bridge, gh, transport, _, root = offline
    case = root / 'case-a'
    case.mkdir(parents=True)
    (case / 'investigation.json').write_text('{}')
    with closing(open_sources(root.parent)) as store:
        ps = store.pseudonym('investigation', case.name)
        store.queue(ps, 'investigation', 'private-body', 'hash', 'pending',
                    'GitHub refused the request: private-message', {'versions': {'report': 7}}, 'investigation')
        store.set_meta('delivery:' + ps, 'build-error')
        store.queue('st-other', 'other', 'private-other', 'hash', 'pending', 'network: timed out', {}, 'other')
    bridge.tick(gh=gh, now=100)
    body = transport.rows[12]['body']
    assert '- Digest: build-error; outbox pending; reason rejected' in body
    assert 'private-' not in body and 'timed-out' not in body
    assert 'Outbox: investigations 1; other 1 pending' in body and 'builder version 7' in body


def test_bridge_reports_current_actions_unread_without_an_attempt_or_extra_posts(offline):
    import sqlite3
    from contextlib import closing
    from voyager.analyzers.base import OBS_TABLES
    bridge, gh, transport, _, root = offline
    ed = root / 'case' / 'entities'
    ed.mkdir(parents=True)
    (ed.parent / 'investigation.json').write_text('{}')
    (root / 'empty').mkdir()
    (root / 'empty' / 'investigation.json').write_text('{}')
    with closing(sqlite3.connect(ed / 'mapper.db')) as con:
        for sql in OBS_TABLES:
            con.execute(sql)
        with con:
            con.executemany("INSERT INTO an_cov VALUES (?, ?, '', '', ?, ?)", [
                ('actions', 'private-a', 'oversized', 3), ('actions', 'private-b', 'oversized', 4),
                ('actions', 'private-a', 'invalid_encoding', 2), ('actions', 'private-a', 'error', 1),
                ('actions', 'private-b', 'private-view', 97), ('other', 'private-b', 'oversized', 89)])
        bridge.tick(gh=gh, now=100)
        body = transport.rows[12]['body']
        assert '- Unread: actions 10; old-limit 7; invalid-encoding 2; error 1; not-read 0; lacking 0' in body
        assert '- Unread: actions unknown' in body and 'private-' not in body
        with con:
            con.execute("DELETE FROM an_cov WHERE analyzer='actions'")
            con.execute("INSERT INTO an_win VALUES ('actions', 'private-a', 1, 2)")
        bridge.tick(gh=gh, now=101)
        assert transport.rows[12]['body'] == body
        bridge.tick(gh=gh, now=3700)
        assert '- Unread: actions 0; old-limit 0; invalid-encoding 0; error 0; not-read 0; lacking 0' in transport.rows[12]['body']
        with con:
            con.execute("INSERT INTO an_cov VALUES ('actions','private-a','','','error','private-value')")
        bridge.tick(gh=gh, now=7300)
        assert transport.rows[12]['body'].count('- Unread: actions unknown') == 2
        assert 'private-' not in transport.rows[12]['body']


def test_bridge_topup_attempt_counts_are_module_specific_and_fixed_words(offline):
    from voyager import topup
    bridge, _, _, _, root = offline
    case = root / "example"
    rec = topup.Record(case / "entities/topup/attempt/topup.json")
    rec.save(names=["actions", "private-alice"], queued=10, outcome="partial", reason="example.com",
             modules={"private-a": ["actions"], "private-b": ["actions"], "private-c": ["private-alice"]},
             plan={"private-a": 2, "private-b": 1, "private-c": 1},
             pulls={"private-a": {"missing_node": True, "legacy": True, "exported": True, "units": {"actions": "committed"}},
                    "private-b": {"missing_node": False, "legacy": True, "units": {"actions": "not updated: the pull's windows changed example.com"}},
                    "private-c": {"exported": True}})
    (case / "investigation.json").write_text("{}")
    gh = Issues()
    bridge.tick(gh=gh, now=1797501600)
    assert "Top-up actions: partial; planned 2; fetched 1; gapped 1; reason windows; topup_rev 0" in gh.body
    assert "missing-node 1; legacy 2" in gh.body
    assert "private-" not in gh.body and "example.com" not in gh.body
    rec.save(outcome="refused", reason="its searches used another Splunk app", modules=None, plan=None, pulls={})
    bridge.tick(gh=gh, now=1797505200)
    assert "Top-up actions: refused; planned unknown; fetched unknown; gapped unknown; reason app" in gh.body


def test_entity_job_subtype_never_relays_metadata(offline, monkeypatch):
    bridge, gh, transport, _, root = offline
    monkeypatch.setattr(jobs, '_shown_alive', lambda *_: True)
    for key in ('topup', 'account_scope', 'report'):
        _record_job(root, key, kind='entities', status='running', pid=1, steps=[{}], meta={key: 'private-alice'})
    bridge.tick(gh=gh, now=1797501600)
    body = transport.rows[12]['body']
    assert all('subtype ' + s in body for s in ('top-up', 'account expansion', 'report'))
    assert 'private-alice' not in body


def test_bridge_uses_matching_attempt_not_outer_step_or_latest_job(offline, monkeypatch):
    from voyager import topup, jobrun
    bridge, gh, transport, _, root = offline
    jid = 'entities-20260101-000001'
    jd = _record_job(root, jid, kind='entities', status='running', pid=1, started=100,
                     steps=[{'argv': ['private-alice']}], meta={'topup': 1})
    home = topup.home(root / 'case', jid)
    rec = topup.Record(home / topup.RECORD)
    rec.save(job=jid, names=['actions'], started=101, queued=99, admitted=True, phase='export', phase_started=110,
             plan={'private-run': 3}, pulls={'private-run': {'done': 2}})
    topup.Record(home.parent / 'other' / topup.RECORD).save(queued=120, names=['actions'], outcome='ok')
    monkeypatch.setattr(jobrun, 'launch_state', lambda *_: 'ours')
    with topup.attempt_lock(home):
        bridge.tick(gh=gh, now=200)
        body = transport.rows[12]['body']
        assert 'phase export; phase start 1970-01-01T00:01:50Z' in body and 'progress 2/4' in body
        assert 'runner live; attempt held' in body and 'private-' not in body
        rec.save(outcome='ok', phase='local report', phase_started=201)
        (jd / 'stage.json').write_text(json.dumps({'stage': 'Incident report: workbook · private-alice', 't': 202}))
        bridge.tick(gh=gh, now=205)
        body = transport.rows[12]['body']
        assert 'phase local report; phase start 1970-01-01T00:03:21Z' in body
        assert 'report step workbook' in body and 'progress 0/1' not in body and 'private-' not in body
        rec.save(phase=None, phase_started=None)  # worker from before the bridge upgrade
        (jd / 'stage.json').write_text(json.dumps({'stage': 'Incident report: workbook · Logon events (50,000 rows)',
                                                   't': 210}))
        bridge.tick(gh=gh, now=4000)
        assert 'phase local report; phase start unknown' in transport.rows[12]['body']
        assert 'sheet logons; rows 50000; stage time 1970-01-01T00:03:30Z' in transport.rows[12]['body']
    monkeypatch.setattr(jobrun, 'launch_state', lambda *_: 'unknown')
    bridge.tick(gh=gh, now=4010)
    body = transport.rows[12]['body']
    assert 'runner unknown; attempt free' in body and 'entities: running' in body
    assert 'phase local report' not in body and 'private-' not in repr(bridge._records)


def test_historical_gap_labels():
    from app.services.workbench.status import _reason
    assert [_reason('not updated: not read: ' + why) for why in (
        'original group membership cannot be proved', 'legacy import is incomplete or changed')] == ['members', 'import']


def test_standalone_report_job_shows_stage_and_time_not_zero_of_one(tmp_path, monkeypatch):
    from app.services.workbench.status import StatusBridge, shutil

    monkeypatch.setattr(shutil, "disk_usage", lambda _: SimpleNamespace(free=512 * 1048576))
    root = tmp_path / "investigations"
    case = root / "case-a"
    jd = case / "jobs" / "entities-1"
    jd.mkdir(parents=True)
    (case / "investigation.json").write_text(json.dumps({"title": "Case A"}))
    (jd / "job.json").write_text(json.dumps({
        "kind": "entities", "status": "running", "pid": 1, "started": "2026-12-17T10:00:00+00:00",
        "step": 0, "steps": [{"name": "Incident report", "argv": ["python", "-m", "voyager.analyzers.run"]}],
        "meta": {"report": 103},
    }))
    (jd / "stage.json").write_text(json.dumps({"stage": "Incident report: writing workbook", "t": 210}))
    monkeypatch.setattr(core, "INV_ROOT", root)
    monkeypatch.setattr(jobs, "_shown_alive", lambda *_: True)

    bridge = StatusBridge()
    cases = bridge._cases()
    active = cases["case-a"][1]
    assert len(active) == 1
    kind, status, _start, detail, step = active[0]
    assert (kind, status) == ("entities", "running")
    assert "; subtype report" in detail
    assert "; report step workbook" in detail
    assert "; stage time 1970-01-01T00:03:30Z" in step
    assert "0/1" not in step

    (jd / "stage.json").write_text(json.dumps({"stage": "Incident report: workbook · Logon events (50,000 rows)", "t": 220}))
    active = bridge._cases()["case-a"][1]
    _kind, _status, _start, detail, step = active[0]
    assert "; report step workbook; sheet logons" in detail
    assert "; rows 50000; stage time 1970-01-01T00:03:40Z" in step
    assert "0/1" not in step


def test_topup_failed_reason_and_report_error_name_exception_class(offline, monkeypatch):
    from voyager import topup
    bridge, gh, _, _, root = offline
    monkeypatch.setattr(topup, "revision", lambda _: 133)
    monkeypatch.setattr(topup, "published_rev", lambda _: 51)
    case = root / "example"
    rec = topup.Record(case / "entities/topup/attempt/topup.json")
    rec.save(names=["actions"], queued=10, outcome="failed",
             reason="OperationalError: database is locked on C:/corp/example.com",
             report_result="failed", report_error="OperationalError",
             modules={"run-1": ["actions"], "run-2": ["actions"]},
             plan={"run-1": 1, "run-2": 1},
             pulls={"run-1": {"missing_node": False, "legacy": False, "exported": True, "units": {"actions": "committed"}}})
    (case / "investigation.json").write_text("{}")
    gh = Issues()
    bridge.tick(gh=gh, now=1797501600)
    assert ("Top-up actions: failed; planned 2; fetched 1; gapped 0; reason OperationalError; topup_rev 133"
            "; missing-node unknown; legacy unknown; attempt local report failed (OperationalError); report_rev 51") in gh.body
    assert "corp" not in gh.body and "example.com" not in gh.body
    rec.save(reason="StoreFailed: the store could not record a gap (disk full)", report_error="TypeError")
    bridge.tick(gh=gh, now=1797505200)
    assert "reason StoreFailed;" in gh.body
    assert "attempt local report failed (TypeError)" in gh.body
    assert "disk full" not in gh.body
    rec.save(report_error="OperationalError: database is locked")
    bridge.tick(gh=gh, now=1797508800)
    assert "attempt local report failed (OperationalError)" in gh.body
    assert "database is locked" not in gh.body


def test_status_watchdog_line_fixed_words_only(tmp_path, monkeypatch):
    from app.services.workbench.status import StatusBridge, shutil

    monkeypatch.setattr(shutil, "disk_usage", lambda _: SimpleNamespace(free=512 * 1048576))
    monkeypatch.setattr(core, "INV_ROOT", tmp_path / "investigations")
    monkeypatch.setattr(voyager_settings, "SETTINGS_PATH", tmp_path / "settings.json")
    voyager_settings.save({"source_repo": "owner/shapes", "posting_enabled": True, "update_interval": 15})
    monkeypatch.setattr(updater, "running_version", lambda: {"sha": "abcdef123456"})
    monkeypatch.setattr(updater, "status", {"checked": "2026-12-21T20:00:00+00:00"})

    gh = Issues()
    bridge = StatusBridge()
    bridge.tick(gh=gh, now=1797883200)
    assert "Watchdog:" not in gh.body

    state_file = tmp_path / "watchdog_state.json"
    state_file.write_text(json.dumps({
        "reason": "memory",
        "at": "2026-12-21T20:05:00+00:00",
        "count": 2,
        "message": "secret path C:/private/example.com",
    }), encoding="utf-8")
    bridge.tick(gh=gh, now=1797883210)
    assert "Watchdog: last restart memory; at 2026-12-21T20:05:00Z; count 2" in gh.body
    assert "secret path" not in gh.body and "example.com" not in gh.body

    state_file.write_text(json.dumps({
        "reason": "unresponsive",
        "at": "2026-12-21T20:15:00Z",
        "count": 3,
    }), encoding="utf-8")
    bridge.tick(gh=gh, now=1797883220)
    assert "Watchdog: last restart unresponsive; at 2026-12-21T20:15:00Z; count 3" in gh.body

    state_file.write_text(json.dumps({
        "reason": "custom secret error",
        "at": "2026-12-21T20:20:00Z",
        "count": 4,
    }), encoding="utf-8")
    bridge.tick(gh=gh, now=1797883230)
    assert "Watchdog:" not in gh.body
    assert "custom secret error" not in gh.body

