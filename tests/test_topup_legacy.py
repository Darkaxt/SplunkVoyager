"""Offline replay of original pulls, including the pre-window store layout."""
import json
from unittest import mock

import pytest
from test_topup_r4 import ActionsV1, _stored, _run_topup, rec_of, reports, win
from voyager import analyzers, jobrun, mapper_store as ms, topup, topup_unit
from voyager.analyzers.incident import workspace

UNFINISHED = "not read: the pull is unfinished or holds an earlier version's files"
UNREACHED = "not read: the group search did not reach this pull"


def earlier(tmp_path, monkeypatch, layout):
    d, ed, sp = _stored(tmp_path, monkeypatch)
    run, = topup.plan(ed, ['actions'])
    out = ed / run
    if layout == 'unreached':
        (ed / 'groups/g1/stage1/manifest.json').unlink()
    else:
        (out / 'node.json').unlink()
    if layout == 'ledger':
        manifest = jobrun.read(out / 'manifest.json')
        del manifest['query']  # original hash, source counts and stored group tags remain
        jobrun.write(out / 'manifest.json', manifest)
    if layout in ('parts', 'import'):
        (out / 'part-0001.jsonl').write_text(''.join(json.dumps(r) + '\n' for r in sp.events))
    if layout == 'import':
        manifest = jobrun.read(out / 'manifest.json')
        manifest['windows'][0]['file'] = 'part-0001.jsonl'
        jobrun.write(out / 'manifest.json', manifest)
        ms.path(ed).rename(ed / 'before-import.db')
        with mock.patch.object(analyzers, 'installed', return_value={**analyzers.installed(), 'actions': ActionsV1()}):
            assert ms.ingest_legacy(ed) == 1
        assert set(topup_unit.pull_windows(ed, run)) == {-1, 0}
    topup_unit.topup_gap(ed, out, ['actions'], UNREACHED if layout == 'unreached' else UNFINISHED)
    return d, ed, sp, run


@pytest.mark.parametrize('layout', ['node', 'parts', 'import', 'unreached', 'ledger'])
def test_original_pull_recovers_link_once_without_changing_store_windows(tmp_path, monkeypatch, layout):
    d, ed, sp, run = earlier(tmp_path, monkeypatch, layout)
    from test_kerberos import ExplicitTargetCommandTest as E
    before = topup_unit.pull_windows(ed, run)
    sp.events.append({**win(E.launch(20, 'runas /user:bob cmd.exe')), 'voyager_seeds': '0'})
    jid = reports.queue_topup(d)
    assert jid
    assert _run_topup(d, jid) == 0
    assert sp.created == [('raw', 'search')]
    assert topup_unit.pull_windows(ed, run) == before
    assert not topup.plan(ed, ['actions']) and not topup.reasons(ed, ['actions'])
    assert not reports.queue_topup(d)
    target = workspace.read(ed)['kerberos_analysis']['explicit_targets'][0]
    assert target['commands'][0]['command'] == 'runas /user:bob cmd.exe'
    pull = rec_of(d, jid).data['pulls'][run]
    assert pull['missing_node'] == (layout != 'unreached')
    assert pull['legacy'] == (layout in ('import', 'parts'))


def test_lost_query_proof_is_a_specific_terminal_gap(tmp_path, monkeypatch):
    d, ed, sp, run = earlier(tmp_path, monkeypatch, 'node')
    path = ed / run / 'manifest.json'
    m = jobrun.read(path)
    del m['query_sha256']
    jobrun.write(path, m)
    jid = reports.queue_topup(d)
    assert jid and _run_topup(d, jid) == 0
    assert not sp.created and not reports.queue_topup(d)
    assert 'query hash' in next(iter(topup.reasons(ed, ['actions'])))


@pytest.mark.parametrize('change,word', [('membership', 'membership'), ('discovery', 'stage1'), ('removed', 'no-group'),
                                         ('counts', 'counts'), ('signature', 'part-changed'), ('selection', 'none')])
def test_original_proof_not_current_discovery_filter_controls_replay(tmp_path, monkeypatch, change, word):
    from app.services.workbench.status import _reason
    d, ed, sp, run = earlier(tmp_path, monkeypatch, 'import' if change in ('counts', 'signature') else 'unreached')
    case = jobrun.read(ed / 'case.json')
    group = case['groups']['g1']
    if change == 'membership':
        case['seeds'][0]['value'] = 'carol'
    elif change == 'discovery':
        group['search']['stage1_only'] = True
    elif change == 'removed':
        case['groups']['g2'] = case['groups'].pop('g1')
    elif change == 'counts':
        path = ed / run / 'manifest.json'
        manifest = jobrun.read(path)
        manifest['windows'][0]['records'] += 1
        jobrun.write(path, manifest)
    elif change == 'signature':
        (ed / run / 'part-0001.jsonl').write_text('{}')
    else:
        group['search']['max_events'] = 0
    jobrun.write(ed / 'case.json', case)
    jid = reports.queue_topup(d)
    assert jid and _run_topup(d, jid) == 0
    assert _reason(next(iter(topup.reasons(ed, ['actions'])), None)) == word
    assert len(sp.created) == int(change == 'selection')
    assert reports.queue_topup(d) is None
    if word != 'none':
        assert reports.topup_state(d)[0]['research']


@pytest.mark.parametrize('outcome', [None, 'failed', 'stopped'])
def test_retry_claim_survives_job_removal_without_releasing_stop_or_failure(tmp_path, monkeypatch, outcome):
    from test_topup_r4 import _ended
    d, ed, sp, run = earlier(tmp_path, monkeypatch, 'node')
    jid = reports.queue_topup(d)

    def interrupted(*args, **kwargs):
        assert topup.reasons(ed, ['actions']) == {UNFINISHED: 1}
        raise SystemExit('interrupted')
    # SystemExit from create is a remote rejection. A crash before export escapes the runner instead.
    from voyager import topup_replay
    monkeypatch.setattr(topup_replay, '_export', interrupted)
    assert _run_topup(d, jid) == 'interrupted'
    _ended(d, jid, outcome)
    (d / 'jobs' / jid).rename(d / 'removed-job')
    assert reports.topup_state(d)[0]['state'] == 'paused' and not reports.queue_topup(d)
    monkeypatch.setitem(topup.RECOVERY, UNFINISHED, 2)
    assert bool(reports.queue_topup(d)) == (outcome is None)


OLD_MEMBERS = 'not read: original group membership cannot be proved'
OLD_IMPORT = 'not read: legacy import is incomplete or changed'


def historical(tmp_path, monkeypatch, layout):
    from voyager import pivot_graph as pg, splunk_export as se
    d, ed, sp = _stored(tmp_path, monkeypatch)
    run, = topup.plan(ed, ['actions'])
    out = ed / run
    m = jobrun.read(out / 'manifest.json')
    node = jobrun.read(out / 'node.json')
    if layout == 'pruned':
        # Removing the first value shortens values but leaves the surviving seed's original tag intact.
        case = jobrun.read(ed / 'case.json')
        case['seeds'][0]['gi'] = 1
        jobrun.write(ed / 'case.json', case)
        node['seeds'] = ['1']
        jobrun.write(out / 'node.json', node)
        m['query'] = pg.group_query(node['index'], node['sourcetype'], {1: pg.spl_quote('alice')}, [1])
        m['query_sha256'] = se.query_hash(m['query'])
        for row in sp.events:
            row['voyager_seeds'] = '1'
    else:
        # Pre-3fe18e7 ingest_legacy: part order into negative chunks, then a zero marker, no receipt.
        ms.path(ed).rename(ed / 'before-import.db')
        m['windows'][0]['file'] = 'part-0001.jsonl'
        part = out / 'part-0001.jsonl'
        part.write_text(''.join(json.dumps(r) + '\n' for r in sp.events))
        with mock.patch.object(analyzers, 'installed', return_value={**analyzers.installed(), 'actions': ActionsV1()}):
            sink = ms.RawSink(ed, out, node)
            try:
                for n, rows in [(-1, list(ms._part_rows(out))), (0, [])]:
                    w = {'n': n, 'earliest': None, 'latest': None}
                    sink.begin(w)
                    sink.rows(rows)
                    sink.commit(w, len(rows))
                assert not sink.con.execute('SELECT 1 FROM legacy_import').fetchone()
            finally:
                sink.close()
    jobrun.write(out / 'manifest.json', m)
    topup_unit.topup_gap(ed, out, ['actions'], OLD_MEMBERS if layout == 'pruned' else OLD_IMPORT)
    return d, ed, sp, run


@pytest.mark.parametrize('layout', ['pruned', 'old-import'])
def test_second_recovery_links_the_command_once(tmp_path, monkeypatch, layout):
    from test_kerberos import ExplicitTargetCommandTest as E
    d, ed, sp, run = historical(tmp_path, monkeypatch, layout)
    before = topup_unit.pull_windows(ed, run)
    sp.events.append({**win(E.launch(20, 'runas /user:bob cmd.exe')), 'voyager_seeds': sp.events[0]['voyager_seeds']})
    jid = reports.queue_topup(d)
    assert jid and _run_topup(d, jid) == 0
    assert sp.created == [('raw', 'search')]
    assert topup_unit.pull_windows(ed, run) == before
    assert workspace.read(ed)['kerberos_analysis']['explicit_targets'][0]['commands'][0]['command'] == 'runas /user:bob cmd.exe'
    assert rec_of(d, jid).data['pulls'][run]['recovery']['actions'][1] == 2
    assert not topup.reasons(ed, ['actions']) and not reports.queue_topup(d)


@pytest.mark.parametrize('change,word', [('removed', 'removed-slot'), ('bad', 'part-invalid'), ('short', 'part-count'),
                                         ('name', 'part-name'), ('receipt', 'bad-receipt'), ('marker', 'chunks')])
def test_second_recovery_never_guesses_or_loops(tmp_path, monkeypatch, change, word):
    from app.services.workbench.status import _reason
    from contextlib import closing
    import sqlite3
    d, ed, sp, run = historical(tmp_path, monkeypatch, 'pruned' if change == 'removed' else 'old-import')
    part = ed / run / 'part-0001.jsonl'
    if change == 'removed':
        case = jobrun.read(ed / 'case.json')
        case['seeds'][0]['gi'] = 0
        jobrun.write(ed / 'case.json', case)
    elif change == 'bad':
        part.write_text(part.read_text() + 'broken')
    elif change == 'short':
        part.write_text(part.read_text().splitlines()[0])
    elif change == 'name':
        part.rename(part.with_name('part-0002.jsonl'))
    else:
        with closing(sqlite3.connect(ms.path(ed))) as con, con:
            if change == 'receipt':
                con.execute('INSERT INTO legacy_import VALUES (?,?,?,?,?)', (run, 2, 1, '[]', 1))
            else:
                con.execute('DELETE FROM pull_window WHERE n=0')
    jid = reports.queue_topup(d)
    assert jid and _run_topup(d, jid) == 0
    assert _reason(next(iter(topup.reasons(ed, ['actions'])))) == word
    assert not sp.created and not reports.queue_topup(d) and not topup.plan(ed, ['actions'])


def test_eligible_retry_supersedes_only_unpublished_workbook(tmp_path, monkeypatch):
    from argparse import Namespace
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    from app.services.workbench import compaction
    from voyager import published, topup_replay as tr, xlsx
    from voyager.analyzers.incident import Incident
    d, ed, sp = _stored(tmp_path, monkeypatch)
    Incident().analyze(None, ed, {'entities_dir': str(ed)})
    old = published.current(ed)
    jid = reports.queue_topup(d)
    run, = topup.plan(ed, ['actions'])
    original = tr._attempt
    write = xlsx._Book._write
    waiting = Event()
    queued = []
    save = topup.Record.save

    def record(self, **kw):
        save(self, **kw)
        if kw.get('waiting'):
            waiting.set()

    def initial(args, case, folder, rec, halt, **_):
        rec.save(admitted=True)
        topup_unit.topup_gap(ed, ed / run, ['actions'], OLD_MEMBERS)
        return 'partial', None, 0

    def during(book, *a):
        if not queued:
            monkeypatch.setattr(tr, '_attempt', original)
            nxt = compaction.priority_topup(d)
            assert nxt and nxt != jid
            assert not compaction.priority_topup(d)
            queued.append(pool.submit(_run_topup, d, nxt))
            assert waiting.wait(5)
        return write(book, *a)

    monkeypatch.setattr(topup.Record, 'save', record)
    monkeypatch.setattr(tr, '_attempt', initial)
    monkeypatch.setattr(xlsx._Book, '_write', during)
    commits = []
    commit = published.commit

    def publish(folder, generation):
        commits.append(published.current(folder))
        commit(folder, generation)

    monkeypatch.setattr(published, 'commit', publish)
    with ThreadPoolExecutor(1) as pool:
        assert tr.run(Namespace(case=str(ed), job=jid)) == 0
        assert rec_of(d, jid).data.get('deferred')
        assert queued and queued[0].result(timeout=10) == 0
    assert commits == [old] and published.current(ed) != old
    assert sp.created == [('raw', 'search')] and not topup.plan(ed, ['actions'])
    assert not list((ed / 'report').glob('*/*.tmp*'))
