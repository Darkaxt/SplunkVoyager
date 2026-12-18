"""Stage C2 selective historical process linkage recovery tests (offline fake transport)."""
from contextlib import closing
import json
import sqlite3
from types import SimpleNamespace
from unittest import mock

import pytest
from test_explicit_accounts import _ready
import test_kerberos as fixtures
from test_topup import win
from test_topup_r4 import _run_topup

from app.services.workbench import reports
from voyager import archive, cred_seeds, jobrun, origin_process as op, published, topup


def _setup_historical_origin(tmp_path, monkeypatch):
    """Create a case with completed normal origin pull whose proc_link_win was stripped (historical)."""
    d, ed, sp = _ready(tmp_path, monkeypatch)
    cred_seeds.dismiss(ed, ['bob'])
    jid = reports.refresh_report(d.name, include_creds=False)
    assert jid
    E = fixtures.ExplicitTargetCommandTest
    launch = win(E.launch(10, 'example.exe'), encoded=True)
    sp.events = [launch]
    assert _run_topup(d, jid) == 0
    jobrun.modify(d / 'jobs' / jid / 'job.json', lambda j: j.update(status='done'))
    with closing(sqlite3.connect(ed / 'mapper.db')) as con, con:
        origin_run, lo, hi = con.execute(
            "SELECT run, min(earliest), max(latest) FROM pull_window WHERE run LIKE '%/origins/%' GROUP BY run"
        ).fetchone()
        # Simulate historical case: Actions exist, pull_window exists, but proc_link/proc_link_win do not.
        con.execute("DELETE FROM proc_link")
        con.execute("DELETE FROM proc_link_win")
        obs_before = con.execute("SELECT count(*) FROM an_obs WHERE run LIKE '%/origins/%'").fetchone()[0]
    assert obs_before >= 1
    return d, ed, sp, E, origin_run, float(lo), float(hi), launch


def _write_c2_sidecar(ed, requests):
    from voyager import lineage_recovery
    p = published.path(ed, lineage_recovery.FOUND)
    p.write_text(json.dumps(requests), encoding='utf-8')
    return p


def test_c2_scope_binding_clipping_merging_and_no_recursion(tmp_path, monkeypatch):
    from voyager import lineage_recovery
    d, ed, sp, E, origin_run, lo, hi, launch = _setup_historical_origin(tmp_path, monkeypatch)
    t = float(launch['_time'])
    host = E.HOST.lower()

    origin_h = lineage_recovery.run_hash(origin_run)
    # Mix of valid overlapping requests and invalid/out-of-scope requests
    _write_c2_sidecar(ed, [
        # Valid historical unmeasured request 1 (extends before case lo -> must be clipped to lo)
        {
            'request_id': 'C2R-1', 'origin': host, 'pid': '6700', 'source': 'corp:win',
            'reason': 'historical_window_without_linkage_receipt',
            'window_status': 'historical_unmeasured', 'linked': True,
            'bounds': {'earliest': lo - 3600, 'latest': t + 120},
            '_run': origin_h,
        },
        # Valid overlapping request 2 (fractional upper bound -> must round outward to ceil)
        {
            'request_id': 'C2R-2', 'origin': host, 'pid': '6700', 'source': 'corp:win',
            'reason': 'historical_window_without_linkage_receipt',
            'window_status': 'historical_unmeasured', 'linked': True,
            'bounds': {'earliest': t - 60, 'latest': t + 300.25},
            '_run': origin_h,
        },
        # Invalid: unlinked group (linked=False) -> must be rejected
        {
            'request_id': 'C2R-unlinked', 'origin': host, 'pid': '6700', 'source': 'corp:win',
            'reason': 'historical_window_without_linkage_receipt',
            'window_status': 'historical_unmeasured', 'linked': False,
            'bounds': {'earliest': t + 1000, 'latest': t + 2000},
            '_run': origin_h,
        },
        # Invalid: invalid PID and missing source -> must be rejected
        {
            'request_id': 'C2R-badpid', 'origin': host, 'pid': 'not-a-pid', 'source': 'corp:win',
            'reason': 'historical_window_without_linkage_receipt',
            'window_status': 'historical_unmeasured', 'linked': True,
            'bounds': {'earliest': t + 1000, 'latest': t + 2000},
            '_run': origin_h,
        },
        {
            'request_id': 'C2R-nosrc', 'origin': host, 'pid': '6700', 'source': '',
            'reason': 'historical_window_without_linkage_receipt',
            'window_status': 'historical_unmeasured', 'linked': True,
            'bounds': {'earliest': t + 1000, 'latest': t + 2000},
            '_run': origin_h,
        },
        # Invalid: raw run path instead of sha256 hash -> must be rejected
        {
            'request_id': 'C2R-rawrun', 'origin': host, 'pid': '6700', 'source': 'corp:win',
            'reason': 'historical_window_without_linkage_receipt',
            'window_status': 'historical_unmeasured', 'linked': True,
            'bounds': {'earliest': t + 1000, 'latest': t + 2000},
            '_run': origin_run,
        },
        # Invalid: missing _run (must never infer from display source)
        {
            'request_id': 'C2R-norun', 'origin': host, 'pid': '6700', 'source': 'corp:win',
            'reason': 'historical_window_without_linkage_receipt',
            'window_status': 'historical_unmeasured',
            'bounds': {'earliest': t + 1000, 'latest': t + 2000},
        },
        # Invalid: unrelated _run hash
        {
            'request_id': 'C2R-badrun', 'origin': host, 'pid': '6700', 'source': 'corp:win',
            'reason': 'historical_window_without_linkage_receipt',
            'window_status': 'historical_unmeasured',
            'bounds': {'earliest': t + 1000, 'latest': t + 2000},
            '_run': lineage_recovery.run_hash('groups/other/raw/main__corp_win/origins/000000000000000000000000'),
        },
        # Invalid: already measured (empty or partial) -> no repeat
        {
            'request_id': 'C2R-empty', 'origin': host, 'pid': '6700', 'source': 'corp:win',
            'reason': 'measured_empty_window',
            'window_status': 'measured_empty',
            'bounds': {'earliest': t + 1000, 'latest': t + 2000},
            '_run': origin_h,
        },
        {
            'request_id': 'C2R-partial', 'origin': host, 'pid': '6700', 'source': 'corp:win',
            'reason': 'partial_or_incomplete',
            'window_status': 'partial_or_incomplete',
            'bounds': {'earliest': t + 1000, 'latest': t + 2000},
            '_run': origin_h,
        },
        # Invalid: Linux source
        {
            'request_id': 'C2R-linux', 'origin': host, 'pid': '6700', 'source': 'linux:audit',
            'reason': 'historical_window_without_linkage_receipt',
            'window_status': 'historical_unmeasured',
            'bounds': {'earliest': t + 1000, 'latest': t + 2000},
            '_run': origin_h,
        },
        # Invalid: recovery route recursion (hashed)
        {
            'request_id': 'C2R-recurse', 'origin': host, 'pid': '6700', 'source': 'corp:win',
            'reason': 'historical_window_without_linkage_receipt',
            'window_status': 'historical_unmeasured',
            'bounds': {'earliest': t + 1000, 'latest': t + 2000},
            '_run': lineage_recovery.run_hash(lineage_recovery.recovery_route(origin_run)),
        },
    ])

    todo = op.plan(ed)
    expected_route = lineage_recovery.recovery_route(origin_run)
    assert list(todo.keys()) == [expected_route]
    identity, windows = todo[expected_route]
    assert identity[3] == host
    # Merged and clipped to [lo, min(hi, ceil(t + 300.25))], sliced into <= 86400s chunks
    end = min(int(hi), int(t + 301))
    assert windows[0][0] == int(lo) and windows[-1][1] == end
    assert all(0 < b - a <= 86400 for a, b in windows)
    assert all(windows[i][1] == windows[i + 1][0] for i in range(len(windows) - 1))


def test_c2_recovery_runs_without_duplicate_actions_and_no_repeat(tmp_path, monkeypatch):
    from voyager import lineage_recovery
    d, ed, sp, E, origin_run, lo, hi, launch = _setup_historical_origin(tmp_path, monkeypatch)
    t = float(launch['_time'])
    host = E.HOST.lower()

    _write_c2_sidecar(ed, [{
        'request_id': 'C2R-1', 'origin': host, 'pid': '6700', 'source': 'corp:win',
        'reason': 'historical_window_without_linkage_receipt',
        'window_status': 'historical_unmeasured', 'linked': True,
        'bounds': {'earliest': t - 60, 'latest': t + 60},
        '_run': lineage_recovery.run_hash(origin_run),
    }])

    jid = reports.refresh_report(d.name, include_creds=False)
    assert jid
    # Provide a 4688 with parent ProcessId + NewProcessId for linkage recovery
    sp.events = [{
        **launch,
        '_raw': (
            f'EventCode=4688 Computer="{E.HOST}" ProcessId=0x100 NewProcessId=0x1a2c '
            f'NewProcessName="C:\\Tools\\example.exe" ParentProcessName="C:\\Windows\\System32\\cmd.exe" '
            f'CommandLine="example.exe --flag"'
        ),
    }]
    with closing(sqlite3.connect(ed / 'mapper.db')) as con:
        obs_before = con.execute("SELECT count(*) FROM an_obs").fetchone()[0]

    with mock.patch.object(sp, 'create', wraps=sp.create) as create:
        assert _run_topup(d, jid) == 0
    assert create.call_count == 1

    rec_route = lineage_recovery.recovery_route(origin_run)
    with closing(sqlite3.connect(ed / 'mapper.db')) as con:
        # Zero duplicate Actions written
        obs_after = con.execute("SELECT count(*) FROM an_obs").fetchone()[0]
        assert obs_after == obs_before
        assert not con.execute("SELECT 1 FROM an_obs WHERE run=?", (rec_route,)).fetchone()
        # Linkage projection and receipt committed
        links = con.execute("SELECT host, pid, ppid FROM proc_link WHERE run=?", (rec_route,)).fetchall()
        assert len(links) == 1
        assert links[0][0] == host and links[0][1] == '6700' and links[0][2] == '256'
        win_row = con.execute(
            "SELECT seen, linked FROM proc_link_win WHERE run=?", (rec_route,)
        ).fetchone()
        assert win_row == (1, 1)

    # No-repeat after completion
    assert op.plan(ed) == {}


def test_c2_no_repeat_on_empty_or_partial_window(tmp_path, monkeypatch):
    from voyager import lineage_recovery
    d, ed, sp, E, origin_run, lo, hi, launch = _setup_historical_origin(tmp_path, monkeypatch)
    t = float(launch['_time'])
    host = E.HOST.lower()

    _write_c2_sidecar(ed, [{
        'request_id': 'C2R-empty-run', 'origin': host, 'pid': '6700', 'source': 'corp:win',
        'reason': 'historical_window_without_linkage_receipt',
        'window_status': 'historical_unmeasured', 'linked': True,
        'bounds': {'earliest': t - 3600, 'latest': t + 600},
        '_run': lineage_recovery.run_hash(origin_run),
    }])

    jid = reports.refresh_report(d.name, include_creds=False)
    assert jid
    sp.events = []  # empty result
    assert _run_topup(d, jid) == 0
    assert op.plan(ed) == {}

    rec_route = lineage_recovery.recovery_route(origin_run)
    with closing(sqlite3.connect(ed / 'mapper.db')) as con:
        win_row = con.execute(
            "SELECT seen, linked FROM proc_link_win WHERE run=?", (rec_route,)
        ).fetchone()
        assert win_row == (0, 0)
    from voyager.analyzers.incident import workspace
    assert not lineage_recovery.extract_requests(workspace.read(ed))


def test_c2_stop_and_archive_guards(tmp_path, monkeypatch):
    from voyager import lineage_recovery
    d, ed, sp, E, origin_run, lo, hi, launch = _setup_historical_origin(tmp_path, monkeypatch)
    t = float(launch['_time'])
    host = E.HOST.lower()

    _write_c2_sidecar(ed, [{
        'request_id': 'C2R-stop', 'origin': host, 'pid': '6700', 'source': 'corp:win',
        'reason': 'historical_window_without_linkage_receipt',
        'window_status': 'historical_unmeasured', 'linked': True,
        'bounds': {'earliest': t - 60, 'latest': t + 60},
        '_run': lineage_recovery.run_hash(origin_run),
    }])

    # 1. Stop via halt callable
    jid = reports.refresh_report(d.name, include_creds=False)
    assert jid
    rec = topup.Record(topup.home(d, jid) / topup.RECORD)
    args = SimpleNamespace(job=jid, base='https://example.invalid', locale='', app='')
    with pytest.raises(topup.Stopped):
        op.run(args, ed, rec, lambda: 'stopped')

    # 2. Archive guard refuses execution
    archive.mark(d, {'token': 't1', 'state': 'archived'})
    with pytest.raises((topup.Refused, RuntimeError)):
        op.run(args, ed, rec, lambda: None)


def test_c2_sidecar_published_in_same_generation(tmp_path, monkeypatch):
    from voyager import lineage_recovery
    from voyager.analyzers import incident
    d, ed, sp, E, origin_run, lo, hi, launch = _setup_historical_origin(tmp_path, monkeypatch)
    incident.ANALYZER.analyze(iter(()), ed, {'entities_dir': str(ed)})
    p_orig = published.path(ed, op.FOUND)
    p_rec = published.path(ed, lineage_recovery.FOUND)
    assert lineage_recovery.FOUND in published.NAMES
    assert p_rec.is_file()
    assert p_rec.parent == p_orig.parent
    assert isinstance(json.loads(p_rec.read_text(encoding='utf-8')), list)


def test_c2_real_historical_workflow_end_to_end_recovers_parent_tree(tmp_path, monkeypatch):
    """Real historical workflow: strip linkage, regenerate report, require NONEMPTY generated sidecar,
    run recovery with parent PID 0x99 (153), and assert workspace tree has parent, no duplicate Actions, no repeat."""
    from voyager import lineage_recovery
    from voyager.analyzers import incident
    from voyager.analyzers.incident import workspace

    d, ed, sp, E, origin_run, lo, hi, launch = _setup_historical_origin(tmp_path, monkeypatch)
    # Regenerate report on historical store (NO manually invented sidecar!)
    incident.ANALYZER.analyze(iter(()), ed, {'entities_dir': str(ed)})
    p_rec = published.path(ed, lineage_recovery.FOUND)
    generated = json.loads(p_rec.read_text(encoding='utf-8'))
    assert generated, 'Expected NONEMPTY real generated C2 sidecar after stripping linkage'
    assert all(req.get('_run') == lineage_recovery.run_hash(origin_run) for req in generated)

    todo = op.plan(ed)
    rec_route = lineage_recovery.recovery_route(origin_run)
    assert list(todo.keys()) == [rec_route]

    jid = reports.refresh_report(d.name, include_creds=False)
    assert jid
    # Provide parent launch (PID 0x99 = 153) + child launch (PID 0x1a2c = 6700, PPID 0x99 = 153)
    parent_launch = {
        **launch,
        '_time': float(launch['_time']) - 5,
        '_raw': (
            f'EventCode=4688 Computer="{E.HOST}" ProcessId=0x44 NewProcessId=0x99 '
            f'NewProcessName="C:\\Windows\\System32\\cmd.exe" ParentProcessName="C:\\Windows\\explorer.exe" '
            f'CommandLine="cmd.exe /c run"'
        ),
    }
    child_launch = {
        **launch,
        '_raw': (
            f'EventCode=4688 Computer="{E.HOST}" ProcessId=0x99 NewProcessId=0x1a2c '
            f'NewProcessName="C:\\Windows\\System32\\runas.exe" ParentProcessName="C:\\Windows\\System32\\cmd.exe" '
            f'CommandLine="example.exe --flag"'
        ),
    }
    sp.events = [parent_launch, child_launch]
    with closing(sqlite3.connect(ed / 'mapper.db')) as con:
        obs_before = con.execute("SELECT count(*) FROM an_obs").fetchone()[0]

    assert _run_topup(d, jid) == 0

    with closing(sqlite3.connect(ed / 'mapper.db')) as con:
        obs_after = con.execute("SELECT count(*) FROM an_obs").fetchone()[0]
        assert obs_after == obs_before
        assert not con.execute("SELECT 1 FROM an_obs WHERE run=?", (rec_route,)).fetchone()

    snap = workspace.read(ed)
    groups = (snap.get('command_evidence') or {}).get('groups') or []
    parents = [
        p.get('pid')
        for g in groups
        for p in ((g.get('process_lineage') or {}).get('qualified_parents') or [])
    ]
    assert '153' in parents
    assert all('instances' not in v for g in groups for v in g['variants'])
    assert op.plan(ed) == {}


def test_c2_partial_committed_interval_does_not_resubmit_on_resume(tmp_path, monkeypatch):
    """Multi-window recovery interrupted after window 1 commits must not resubmit window 1 on resume."""
    from voyager import lineage_recovery
    d, ed, sp, E, origin_run, lo, hi, launch = _setup_historical_origin(tmp_path, monkeypatch)
    host = E.HOST.lower()

    _write_c2_sidecar(ed, [{
        'request_id': 'C2R-multi', 'origin': host, 'pid': '6700', 'source': 'corp:win',
        'reason': 'historical_window_without_linkage_receipt',
        'window_status': 'historical_unmeasured', 'linked': True,
        'bounds': {'earliest': lo, 'latest': hi},
        '_run': lineage_recovery.run_hash(origin_run),
    }])
    rec_route = lineage_recovery.recovery_route(origin_run)
    initial_todo = op.plan(ed)
    assert len(initial_todo[rec_route][1]) == 2

    jid = reports.refresh_report(d.name, include_creds=False)
    assert jid
    sp.events = []
    original = topup.Record.window
    seen_commits = []

    def interrupt_after_first(record, run):
        original(record, run)
        seen_commits.append(run)
        raise OSError('synthetic mid-recovery interruption')

    monkeypatch.setattr(topup.Record, 'window', interrupt_after_first)
    assert _run_topup(d, jid) == 1
    assert len(seen_commits) == 1

    resumed_todo = op.plan(ed)
    assert list(resumed_todo.keys()) == [rec_route]
    assert len(resumed_todo[rec_route][1]) == 1
    with closing(sqlite3.connect(ed / 'mapper.db')) as con:
        committed = con.execute('SELECT earliest, latest FROM pull_window WHERE run=?', (rec_route,)).fetchall()
    assert len(committed) == 1
    c_lo, c_hi = committed[0]
    for r_lo, r_hi in resumed_todo[rec_route][1]:
        assert r_hi <= c_lo or r_lo >= c_hi


def test_recovery_parse_error_is_partial_not_empty(tmp_path, monkeypatch):
    from voyager import lineage_recovery, process_linkage
    from voyager.analyzers import incident, base
    d, ed, sp, E, origin_run, lo, hi, launch = _setup_historical_origin(tmp_path, monkeypatch)
    incident.ANALYZER.analyze(iter(()), ed, {'entities_dir': str(ed)})
    jid = reports.refresh_report(d.name, include_creds=False)
    sp.events = [launch]
    monkeypatch.setattr(base, 'reading_status', lambda *a, **k: (None, 'error'))
    assert _run_topup(d, jid) == 0
    receipts = [w for w in process_linkage.linkage_coverage(ed)['windows'] if w['run'] == lineage_recovery.recovery_route(origin_run)]
    assert receipts and all(w['status'] == 'partial_or_incomplete' for w in receipts)
    assert not op.plan(ed)


def test_missing_index_node_keeps_proven_origin_route(tmp_path, monkeypatch):
    from voyager import lineage_recovery
    from voyager.analyzers.incident import kerberos, process_lineage, command_evidence
    d, ed, sp, E, origin_run, lo, hi, launch = _setup_historical_origin(tmp_path, monkeypatch)
    ka = kerberos.analyze_kerberos(ed)
    assert origin_run not in json.dumps(ka)
    ce = command_evidence.build_command_evidence(ed, ka)
    process_lineage.reconstruct_process_lineage(None, ce)
    requests = lineage_recovery.extract_requests({'command_evidence': ce})
    assert requests and requests[0]['_run'] == lineage_recovery.run_hash(origin_run)
    assert origin_run not in json.dumps(ka)
