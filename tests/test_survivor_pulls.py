from contextlib import closing
import sqlite3
from unittest import mock

from app.services.workbench import reports, status
import test_kerberos as fixtures
from test_topup_legacy import historical
from test_topup_r4 import _run_topup, win
from voyager import cred_seeds, topup
from voyager import jobrun, pivot_graph as pg, splunk_export as se, topup_unit
from voyager.analyzers.incident import workspace


def shared(tmp_path, monkeypatch):
    d, ed, sp, run = historical(tmp_path, monkeypatch, 'pruned')
    out = ed / run
    node = jobrun.read(out / 'node.json')
    node['seeds'] = ['0', '1']
    jobrun.write(out / 'node.json', node)
    m = jobrun.read(out / 'manifest.json')
    m['query'] = pg.group_query(node['index'], node['sourcetype'],
                                {0: pg.spl_quote('retired'), 1: pg.spl_quote('alice')}, [0, 1])
    m['query_sha256'] = se.query_hash(m['query'])
    jobrun.write(out / 'manifest.json', m)
    assert _run_topup(d, reports.queue_topup(d)) == 0 and not sp.created
    return d, ed, sp, run


def test_shared_pull_recovers_only_the_surviving_slot_once(tmp_path, monkeypatch):
    d, ed, sp, run = shared(tmp_path, monkeypatch)
    before = topup_unit.pull_windows(ed, run)
    sp.events.append({**win(fixtures.ExplicitTargetCommandTest.launch(20, 'example.exe')), 'voyager_seeds': '1'})
    jid = reports.queue_topup(d)
    assert jid
    with mock.patch.object(sp, 'create', wraps=sp.create) as create:
        assert _run_topup(d, jid) == 0
    assert create.call_count == 1 and 'alice' in str(create.call_args) and 'retired' not in str(create.call_args)
    assert topup_unit.pull_windows(ed, run) == before
    record = topup.Record(topup.home(d, jid) / topup.RECORD).data
    route, = record['pulls']
    assert route.startswith(run + '/survivors/') and record['pulls'][route]['query_sha256']
    assert [(a, b, n) for a, b, n in topup_unit.pull_windows(ed, route).values()] == [
        (a, b, len(sp.events)) for a, b, _ in before.values()]
    assert not list((ed / route).rglob('*.jsonl'))
    assert workspace.read(ed)['kerberos_analysis']['explicit_targets'][0]['commands'][0]['command'] == 'example.exe'
    assert not reports.queue_topup(d)
    lines = '\n'.join(status._topup_lines(d))
    assert 'gapped 0; removed 1' in lines and 'survivor windows covered 1; uncovered 0' in lines
    assert 'alice' not in lines and 'retired' not in lines and 'removed-slot' not in lines


def test_other_complete_group_covers_same_value_without_export(tmp_path, monkeypatch):
    d, ed, sp, run = shared(tmp_path, monkeypatch)
    case = jobrun.read(ed / 'case.json')
    case['groups']['g2'] = case['groups']['g1']
    case['seeds'][0]['extra_groups'] = [{'group': 'g2', 'gi': 2}]
    jobrun.write(ed / 'case.json', case)
    other = run.replace('/g1/', '/g2/')
    (ed / other).mkdir(parents=True)
    node = jobrun.read(ed / run / 'node.json')
    node['seeds'] = ['2']
    jobrun.write(ed / other / 'node.json', node)
    m = jobrun.read(ed / run / 'manifest.json')
    m['query'] = pg.group_query(node['index'], node['sourcetype'], {2: pg.spl_quote('alice')}, [2])
    m['query_sha256'] = se.query_hash(m['query'])
    jobrun.write(ed / other / 'manifest.json', m)
    with closing(sqlite3.connect(ed / 'mapper.db')) as con, con:
        con.execute('INSERT INTO pull_window SELECT ?,n,earliest,latest,records,finished FROM pull_window WHERE run=?',
                    (other, run))
        con.execute("INSERT INTO an_win SELECT 'actions',?,n,2 FROM pull_window WHERE run=?", (other, run))
    assert not reports.queue_topup(d) and not sp.created
    assert 'survivor windows covered 1; uncovered 0' in '\n'.join(status._topup_lines(d))


def test_imported_chunks_use_the_finished_request_without_redating_the_old_pull(tmp_path, monkeypatch):
    d, ed, sp, run = shared(tmp_path, monkeypatch)
    with closing(sqlite3.connect(ed / 'mapper.db')) as con, con:
        con.execute('UPDATE pull_window SET n=-1, earliest=NULL, latest=NULL WHERE run=?', (run,))
        con.execute('INSERT INTO pull_window VALUES (?,0,NULL,NULL,0,NULL)', (run,))
    before = topup_unit.pull_windows(ed, run)
    sp.events.clear()
    assert _run_topup(d, reports.queue_topup(d)) == 0
    assert topup_unit.pull_windows(ed, run) == before
    assert not reports.queue_topup(d) and len(sp.created) == 1
    assert 'survivor windows covered 1; uncovered 0' in '\n'.join(status._topup_lines(d))


def test_stop_and_unmap_prevent_survivor_dispatch(tmp_path, monkeypatch):
    d, ed, sp, run = shared(tmp_path, monkeypatch)
    jid = reports.queue_topup(d)
    topup.mark_stop(topup.home(d, jid))
    assert not reports.queue_topup(d)
    resumed = reports.resume_topup(d, jid)
    cred_seeds.dismiss(ed, ['alice'])
    assert _run_topup(d, resumed) == 2 and not sp.created


def test_survivor_planning_sql_error_does_not_break_refresh(tmp_path, monkeypatch):
    from app.services.workbench import topups
    d, ed, sp, run = shared(tmp_path, monkeypatch)
    with mock.patch.object(topup, 'reasons', side_effect=sqlite3.OperationalError('busy')):
        assert topups._survivors(d) is None
