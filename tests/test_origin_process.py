"""Origin enrichment uses the real top-up runner and exporter with an in-memory service."""
from contextlib import closing
import sqlite3
from unittest import mock

import pytest
from test_explicit_accounts import _ready
import test_kerberos as fixtures
from test_topup import win
from test_topup_r4 import _run_topup

from app.services.workbench import reports, topups
from voyager import cred_seeds, jobrun, topup
from voyager.analyzers.incident import workspace


def _queue(tmp_path, monkeypatch):
    d, ed, sp = _ready(tmp_path, monkeypatch)
    cred_seeds.dismiss(ed, ['bob'])  # account expansion is independent
    jid = reports.refresh_report(d.name, include_creds=False)
    assert jid and jobrun.read(d / 'jobs' / jid / 'job.json')['meta']['topup']
    return d, ed, sp, jid


@pytest.mark.parametrize('ended', [False, True])
def test_origin_stream_links_without_raw_storage_or_repeated_pull(tmp_path, monkeypatch, ended):
    d, ed, sp, jid = _queue(tmp_path, monkeypatch)
    E = fixtures.ExplicitTargetCommandTest
    launch = win(E.launch(10, 'example.exe'), encoded=True)
    sp.events = [launch, win(E.explicit(12)), win(E.launch(15, 'other.exe', host='other.example'))]
    if ended:
        sp.events.append({**launch, '_time': launch['_time'] + 1,
                          '_raw': f'EventCode=4689 Computer="{E.HOST}" ProcessId=6700'})
    with mock.patch.object(sp, 'create', wraps=sp.create) as create:
        assert _run_topup(d, jid) == 0
    from app.services.workbench import status
    assert create.call_count == 2
    line, = [s for s in status._topup_lines(d) if s.startswith('- Origin storage:')]
    assert f'admitted yes; windows 2/2; starts 1; ends {int(ended)}' in line
    assert E.HOST not in line and 'example.exe' not in line
    for label in ('db-delta', 'wal-max', 'window-db-max', 'window-wal-max'):
        assert int(line.split(label + ' ')[1].split(';')[0]) >= 0
    rec = topup.Record(topup.home(d, jid) / topup.RECORD)
    rec.save(storage={'starts': E.HOST})
    degraded, = [s for s in status._topup_lines(d) if s.startswith('- Origin storage:')]
    assert 'starts unknown' in degraded and E.HOST not in degraded
    for call in create.call_args_list:
        q = call.args[1]
        assert 'index="main"' in q and 'sourcetype="corp:win"' in q
        assert f'("{E.HOST.lower()}" OR "{E.HOST.split(".")[0].lower()}")' in q
        assert '4688 OR 4689' in q and 'Sysmon' in q
        assert q.split('|')[0].count('=') == 2 and ' IN ' not in q
        assert 'app02.example' not in q and 'alice' not in q and 'bob' not in q
    with closing(sqlite3.connect(ed / 'mapper.db')) as con:
        kept = con.execute("SELECT body FROM an_obs WHERE run LIKE '%/origins/%'").fetchall()
        assert len(kept) == 1 + ended and launch['_raw'] not in str(kept)
        for table in ('auth_sample', 'kind_ex', 'anom_hit'):
            assert not con.execute(f"SELECT 1 FROM {table} WHERE run LIKE '%/origins/%'").fetchone()
    assert not list((ed / 'groups').rglob('*.jsonl'))
    row, = workspace.read(ed)['kerberos_analysis']['explicit_targets']
    assert [c['command'] for c in row['commands']] == ([] if ended else ['example.exe'])
    jobrun.modify(d / 'jobs' / jid / 'job.json', lambda j: j.update(status='done'))
    assert reports.refresh_report(d.name, include_creds=False) is None
    assert len(jobrun.read(ed / 'case.json')['seeds']) == 1


def test_matching_origin_covers_launch_to_event_despite_undated_account_chunks(tmp_path, monkeypatch):
    from voyager.analyzers.incident import kerberos
    d, ed, sp, jid = _queue(tmp_path, monkeypatch)
    E = fixtures.ExplicitTargetCommandTest
    launch = win(E.launch(10, 'example.exe'))
    sp.events = [launch]
    with closing(sqlite3.connect(ed / 'mapper.db')) as con, con:
        con.execute("UPDATE pull_window SET earliest=NULL,latest=NULL WHERE run LIKE '%/raw/%'")
    assert _run_topup(d, jid) == 0
    row, = workspace.read(ed)['kerberos_analysis']['explicit_targets']
    command, = row['commands']
    assert command['command'] == 'example.exe' and command['how'] == 'process launch'
    with closing(sqlite3.connect(ed / 'mapper.db')) as con, con:
        con.execute("UPDATE pull_window SET latest=? WHERE run LIKE '%/origins/%' AND earliest<=? AND latest>?",
                    (launch['_time'] + 1, launch['_time'], launch['_time']))
    row, = kerberos.analyze_kerberos(ed)['explicit_targets']
    assert 'not confirmed' in row['commands'][0]['how']


def test_busy_process_progress_does_not_open_the_mapper(tmp_path, monkeypatch):
    d, ed, sp, jid = _queue(tmp_path, monkeypatch)
    sp.events = [win(fixtures.ExplicitTargetCommandTest.launch(10, 'example.exe'))]
    original = topup.Record.window
    progress = []

    def check():
        with mock.patch.object(sqlite3, 'connect', side_effect=AssertionError('busy store')) as connect:
            status = reports.report_status(d.name, busy=True)
            connect.assert_not_called()
        row, = status['origins']['hosts']
        progress.append((row['state'], row['done'], row['total']))

    def observe(record, run):
        original(record, run)
        check()

    check()
    monkeypatch.setattr(topup.Record, 'window', observe)
    assert _run_topup(d, jid) == 0
    assert progress[:2] == [('queued', 0, 2), ('searching', 1, 2)]


@pytest.mark.parametrize('outcome', ['found', 'empty', 'failure'])
def test_process_only_entity_follows_the_real_search(tmp_path, monkeypatch, outcome):
    from test_topup_r4 import _node
    d, ed, sp, jid = _queue(tmp_path, monkeypatch)
    E = fixtures.ExplicitTargetCommandTest

    def row():
        view = reports.report_status(d.name)['origins']
        item, = view['hosts']
        assert item['host'] == E.HOST.lower() and item['total'] == 2
        text, = _node(view, 'origins')
        assert item['host'] in text and 'process-only' in text
        return item, text

    assert 'queued' in row()[1]
    sp.events = [win(E.launch(10, 'example.exe'))] if outcome == 'found' else []
    original = topup.Record.window
    during = []

    def observe(record, run):
        original(record, run)
        during.append(row()[1])
        if outcome == 'failure':
            raise OSError('synthetic interruption')

    monkeypatch.setattr(topup.Record, 'window', observe)
    assert _run_topup(d, jid) == int(outcome == 'failure')
    assert 'searching 1/2' in during[0]
    item, text = row()
    if outcome == 'failure':
        assert 'failed' in text and 'synthetic interruption' in text
    else:
        assert item['done'] == 2 and item['starts'] == int(outcome == 'found')
        assert ('found 1 start' if outcome == 'found' else 'nothing found') in text
    assert len(jobrun.read(ed / 'case.json')['seeds']) == 1


def test_unread_records_are_not_host_searches(tmp_path, monkeypatch):
    from test_topup_r4 import _node, _stored
    from voyager import published, origin_process as op
    from voyager.analyzers import incident
    d, ed, sp = _stored(tmp_path, monkeypatch)
    with closing(sqlite3.connect(ed / 'mapper.db')) as con, con:
        con.execute("UPDATE an_win SET ver=2 WHERE analyzer='actions'")
        con.execute("INSERT INTO an_cov VALUES ('actions','sample','','','oversized',3)")
    incident.ANALYZER.analyze(iter(()), ed, {'entities_dir': str(ed)})
    jobrun.write(published.path(ed, op.FOUND), [])
    from app.services.workbench import compaction
    empty = '<meta name="voyager-command-proof" content="0,0,0,0,0">'
    published.path(ed, 'incident_report.html').write_text(empty, encoding='utf-8')
    rs = compaction.storage_info(d.name, summary=True)['report_status']
    badge, = _node(rs['topup'], 'badge')
    assert '3 skipped by an older size limit' in badge and 'cannot' in badge and 'rebuild' not in badge.lower()
    text, = _node(rs['origins'], 'origins')
    assert 'no explicit-credential targets' in text and not sp.created


def test_progress_reader_does_not_abort_or_repeat_an_export(tmp_path, monkeypatch):
    import os
    d, ed, sp, jid = _queue(tmp_path, monkeypatch)
    path = topup.home(d, jid) / topup.RECORD
    replace = os.replace
    denied = []

    def contend(src, dst):
        if dst == path and not denied and any(p['done'] for p in jobrun.read(src)['pulls'].values()):
            denied.append(src)
            if os.name == 'nt':
                with path.open('rb'):
                    return replace(src, dst)
            raise PermissionError('open reader')
        return replace(src, dst)

    monkeypatch.setattr(os, 'replace', contend)
    with mock.patch.object(sp, 'create', wraps=sp.create) as create:
        assert _run_topup(d, jid) == 0
    assert denied and not denied[0].exists() and create.call_count == 2
    assert jobrun.read(path)['outcome'] == 'ok'


@pytest.mark.parametrize('code', [5, 32, 87])
def test_old_progress_failure_recovers_only_uncommitted_windows_once(tmp_path, monkeypatch, code):
    d, ed, sp, jid = _queue(tmp_path, monkeypatch)
    path = topup.home(d, jid) / topup.RECORD
    sp.events = []
    reason = f'[WinError {code}] denied: {str(path) + ".tmp"!r} -> {str(path)!r}'
    with mock.patch.object(topup.Record, 'window', side_effect=PermissionError(reason)):
        assert _run_topup(d, jid) == 1
    jobrun.modify(d / 'jobs' / jid / 'job.json', lambda j: j.update(status='failed'))
    with closing(sqlite3.connect(ed / 'mapper.db')) as con:
        saved, = con.execute("SELECT earliest,latest FROM pull_window WHERE run LIKE '%/origins/%'").fetchall()
    retry = reports.refresh_report(d.name, include_creds=False)
    if code == 87:
        assert retry is None
        return
    assert retry and jobrun.read(d / 'jobs' / retry / 'job.json')['meta']['resume_of'] == jid
    with mock.patch.object(sp, 'create', wraps=sp.create) as create:
        assert _run_topup(d, retry) == 0
    call, = create.call_args_list
    assert (int(call.args[2]), int(call.args[3])) != saved
    assert jobrun.read(path)['outcome'] == 'failed'
    jobrun.modify(d / 'jobs' / retry / 'job.json', lambda j: j.update(status='done'))
    assert reports.refresh_report(d.name, include_creds=False) is None


@pytest.mark.parametrize('block', ['stop', 'wrong-file', 'already-tried'])
def test_progress_recovery_respects_latches(tmp_path, monkeypatch, block):
    d, ed, sp, jid = _queue(tmp_path, monkeypatch)
    home = topup.home(d, jid)
    path = home / topup.RECORD
    target = home / 'other.json' if block == 'wrong-file' else path
    reason = f'PermissionError: [WinError 5] denied: {str(target) + ".tmp"!r} -> {str(target)!r}'
    topup.Record(path).save(admitted=True, outcome='failed', reason=reason,
                            supersedes='prior' if block == 'already-tried' else None)
    jobrun.modify(d / 'jobs' / jid / 'job.json', lambda j: j.update(status='failed'))
    if block == 'stop':
        topup.mark_stop(home)
    assert reports.refresh_report(d.name, include_creds=False) is None
    assert not sp.created


def test_extension_adds_only_missing_interval_even_when_export_numbers_restart(tmp_path, monkeypatch):
    d, ed, sp, jid = _queue(tmp_path, monkeypatch)
    sp.events = []
    assert _run_topup(d, jid) == 0
    jobrun.modify(d / 'jobs' / jid / 'job.json', lambda j: j.update(status='done'))
    case = jobrun.read(ed / 'case.json')
    opts = case['groups']['g1']['search']
    before = opts['earliest']
    opts['earliest'] -= 1800
    jobrun.write(ed / 'case.json', case)
    jid = reports.refresh_report(d.name, include_creds=False)
    with mock.patch.object(sp, 'create', wraps=sp.create) as create:
        assert _run_topup(d, jid) == 0
    assert [(int(c.args[2]), int(c.args[3])) for c in create.call_args_list] == [(before - 1800, before)]


def test_only_direct_account_roots_and_exact_computers_are_eligible():
    from voyager.origin_process import requests
    case = {'seeds': [{'value': 'alice'}, {'value': 'bob', 'kind': 'explicit_account'}]}
    events = [('alice', '', 'bob', '', 'Ws01.Example.', 'corp'), ('bob', '', 'eve', '', 'other.example', 'corp'),
              ('alice', '', 'bob', '', '*', 'corp'), ('alice', '', 'bob', '', '192.0.2.1', 'corp')]
    assert [r[1] for r in requests(case, events)] == ['ws01.example']


@pytest.mark.parametrize('block', ['archive', 'instance', 'dismiss', 'source'])
def test_origin_rechecks_scope_after_queue(tmp_path, monkeypatch, block):
    from voyager import archive, voyager_settings
    d, ed, sp, jid = _queue(tmp_path, monkeypatch)
    if block == 'archive':
        monkeypatch.setattr(archive, 'frozen', lambda _: {'job': 'frozen'})
    elif block == 'instance':
        monkeypatch.setattr(voyager_settings, 'load', lambda: {'instances': []})
    elif block == 'dismiss':
        cred_seeds.dismiss(ed, [fixtures.ExplicitTargetCommandTest.HOST])
    else:
        node, = (ed / 'groups').glob('*/raw/*/node.json')
        jobrun.write(node, {**jobrun.read(node), 'index': 'changed'})
    assert _run_topup(d, jid) == (0 if block == 'archive' else 2)
    assert not sp.created


@pytest.mark.parametrize('modified', [False, True])
def test_reading_the_source_does_not_invalidate_admission(tmp_path, monkeypatch, modified):
    import os
    from voyager import pivot_graph as pg
    d, ed, sp, jid = _queue(tmp_path, monkeypatch)
    node, = (ed / 'groups').glob('*/raw/*/node.json')
    original = pg.exporter

    def opening(args):
        st = node.stat()
        os.utime(node, ns=(st.st_atime_ns - 60000000000, st.st_mtime_ns + (60000000000 if modified else 0)))
        return original(args)

    monkeypatch.setattr(pg, 'exporter', opening)
    assert _run_topup(d, jid) == (2 if modified else 0)
    assert bool(sp.created) != modified


def test_origin_stop_before_commit_latches_the_topup(tmp_path, monkeypatch):
    d, ed, sp, jid = _queue(tmp_path, monkeypatch)
    sp.events = [win(fixtures.ExplicitTargetCommandTest.launch(10, 'example.exe'))]
    page = sp.results_page

    def stop(*args, **kwargs):
        topup.mark_stop(topup.home(d, jid))
        return page(*args, **kwargs)

    monkeypatch.setattr(sp, 'results_page', stop)
    assert _run_topup(d, jid) == 0
    assert topup.Record(topup.home(d, jid) / topup.RECORD).data['outcome'] == 'stopped'
    assert any(s['state'] == 'paused' and s['job'] == jid for s in topups.topup_state(d))
    with closing(sqlite3.connect(ed / 'mapper.db')) as con:
        assert not con.execute("SELECT 1 FROM an_obs WHERE run LIKE '%/origins/%'").fetchone()


def test_same_origin_coverage_survives_parent_change(tmp_path, monkeypatch):
    from voyager import origin_process as op
    d, ed, sp, jid = _queue(tmp_path, monkeypatch)
    sp.events = []
    assert _run_topup(d, jid) == 0
    # The current root still selects the same host/source. The previous pull was
    # stored under a different, no-longer-requesting account.
    with closing(sqlite3.connect(ed / 'mapper.db')) as con, con:
        run, = con.execute("SELECT DISTINCT run FROM pull_window WHERE run LIKE '%/origins/%'").fetchone()
        other = run.replace('/g1/', '/g2/')
        assert run != other
        con.execute('UPDATE pull_window SET run=? WHERE run=?', (other, run))
    display = {}, set()
    assert not op.plan(ed, display=display)
    assert len(display[0][other][1]) == 2 and not display[0].get(run, ('', [], []))[1]
    case = jobrun.read(ed / 'case.json')
    opts = case['groups']['g1']['search']
    before = opts['earliest']
    opts['earliest'] -= 1800
    jobrun.write(ed / 'case.json', case)
    assert op.plan(ed)[run][1] == [(before - 1800, before)]
