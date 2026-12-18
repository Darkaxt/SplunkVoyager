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
        assert f'Computer="{E.HOST.lower()}"' in q and '4688' in q and '4689' in q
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
