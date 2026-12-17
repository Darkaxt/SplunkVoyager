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


@pytest.mark.parametrize('change,word', [('membership', 'members'), ('discovery', 'stage1'), ('removed', 'no-group'),
                                         ('counts', 'counts'), ('signature', 'import'), ('selection', 'none')])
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
