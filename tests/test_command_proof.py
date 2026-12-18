"""Offline status of the report the analyst can open, not the newest mapper transaction."""
import sqlite3
from contextlib import closing
from pathlib import Path

from test_topup_r4 import _stored

from app.services.workbench.status import StatusBridge
from voyager import published, topup_legacy, topup_unit
from voyager.analyzers import incident
from voyager.analyzers.incident import workspace
from voyager.analyzers.incident.workspace import store


def bridge():
    service = StatusBridge()
    from voyager.sources.store import SourcesStore
    with closing(SourcesStore(Path(":memory:"))) as store:
        return service._render(store, '', service._cases())[1]


def test_published_gap_proof_without_reanalysis(tmp_path, monkeypatch):
    d, ed, sp = _stored(tmp_path, monkeypatch)
    with closing(sqlite3.connect(ed / 'mapper.db')) as con:
        run, = con.execute("SELECT run FROM pull_window WHERE run NOT LIKE '%/stage1'").fetchone()
        topup_unit.write_gap(con, ['actions'], run, topup_legacy.REMOVED)
    incident.ANALYZER.analyze(iter(()), ed, {'entities_dir': str(ed)})
    monkeypatch.setattr(incident, 'prepare', lambda *a, **k: 1 / 0)
    monkeypatch.setattr(workspace, 'read', lambda *a, **k: 1 / 0)
    line = '- Commands: report_rev 1; targets 1; linked 0; unresolved 1; removed-window 1; unknown 0; notice incomplete; dominant pull-not-updated'
    assert line in bridge()
    assert not sp.created
    # The historical reader has no pull ids, but can still prove an unambiguous original interval.
    html = published.path(ed, 'incident_report.html')
    page = html.read_bytes()
    html.write_bytes(b'\n'.join(x for x in page.splitlines() if b'voyager-command-proof' not in x))
    assert line in bridge()
    html.write_bytes(page)
    # The published proof survives a newer, unpublished workspace.
    with closing(sqlite3.connect(ed / 'mapper.db')) as con, con:
        con.execute("UPDATE ws_snapshot SET v='pending' WHERE k='generation'")
    assert line in bridge()


def test_existing_chunked_report_counts_events_not_candidates(tmp_path, monkeypatch):
    d, ed, _ = _stored(tmp_path, monkeypatch)
    incident.ANALYZER.analyze(iter(()), ed, {'entities_dir': str(ed)})
    html = published.path(ed, 'incident_report.html')
    html.write_bytes(b'\n'.join(x for x in html.read_bytes().splitlines() if b'voyager-command-proof' not in x))
    row = {'count': 5, 'commands': [{'command': 'private-text', 'count': 3}],
           'command_gaps': [{'count': 2, 'reason': 'no process id'}], 'unmatched': [{'count': 8}]}
    with closing(sqlite3.connect(ed / 'mapper.db')) as con, con:
        store._put_value(con, 'snapshot', {'padding': 'x' * 1100000, 'kerberos_analysis': {
            'stats': {'distinct_explicit_targets': 1}, 'findings': ['x' * 1100000], 'coverage': {'status': 'complete'},
            'explicit_targets': [row], 'kerb_failures': []}})
    body = bridge()
    assert 'targets 1; linked 3; unresolved 2; removed-window 0; unknown 2; notice incomplete' in body
    assert 'dominant no-pid' in body and 'no-pid 2' in body
    assert 'private-text' not in body
    with closing(sqlite3.connect(ed / 'mapper.db')) as con, con:
        con.execute("UPDATE ws_snapshot SET v='pending' WHERE k='generation'")
    assert 'linked 3' not in bridge()


def test_saved_reasons_are_exclusive_and_notice_uses_events_not_groups(tmp_path, monkeypatch):
    from app.services.workbench import summaries
    from voyager.analyzers.incident.launch_coverage import NO_MATCH
    d, ed, _ = _stored(tmp_path, monkeypatch)
    incident.ANALYZER.analyze(iter(()), ed, {'entities_dir': str(ed)})
    html = published.path(ed, 'incident_report.html')
    html.write_bytes(b'\n'.join(x for x in html.read_bytes().splitlines() if b'voyager-command-' not in x))
    rows = [{'process': 'example.exe', 'hosts': ['a.example.com'], 'count': 9, 'commands': [], 'command_gaps': [
        {'reason': 'no process id', 'count': 5}, {'reason': 'launch of another program', 'count': 2},
        {'reason': NO_MATCH, 'count': 2, 't0': 10, 't1': 40, 'host': 'a.example.com'}]},
        {'process': 'EXAMPLE.EXE', 'hosts': ['b.example.com'], 'count': 1, 'commands': [],
         'command_gaps': [{'reason': 'private-text', 'count': 1, 't0': 11, 't1': 11}]}]
    snap = {'kerberos_analysis': {'stats': {'distinct_explicit_targets': 1}, 'coverage': {'status': 'complete'},
                                  'explicit_targets': rows, 'kerb_failures': []}}
    with closing(sqlite3.connect(ed / 'mapper.db')) as con, con:
        store._put_value(con, 'snapshot', snap)
    body = bridge()
    assert 'unresolved 10' in body and 'notice incomplete; dominant no-pid' in body
    assert 'time-lost 2; no-pid 5; no-host-launch 0; pre-window 0; rejected 2; mixed 0; other 1' in body
    assert 'processes 1; hosts 2' in body and 'no-match 2' in body
    assert all(value not in body for value in ('private-text', 'example.exe', 'example.com'))
    assert summaries.command_history(snap) == 2
    assert snap['kerberos_analysis']['command_reason'] == 'no-pid'
