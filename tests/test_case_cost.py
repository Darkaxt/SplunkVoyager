"""An investigation should not skip long records or reload unchanged published evidence."""
import base64
import sqlite3
from contextlib import closing
from urllib.parse import quote

from test_topup_r4 import _stored, _run_topup, win
from voyager import topup
from voyager.analyzers import incident
from voyager.analyzers.base import reading_status
from app.services.workbench import reports


def wrap(text):
    return 'base64:' + base64.b64encode(text.encode()).decode()


def test_wrapped_launch_across_chunks():
    from test_kerberos import ExplicitTargetCommandTest as E
    raw = E.launch(10, 'example.exe')[3].replace(' Computer=', ' Detail="' + 'é' * 90000 + '" Computer=')
    for wire in (wrap(raw), quote(raw, safe='')):
        reading, status = reading_status({'_raw': wire})
        assert status == 'read'
        assert reading['fields']['command_line'] == 'example.exe'
        assert reading['event_type'] == '4688'
    assert reading_status({'_raw': 'date=' + 'a' * 90000 + '%20'})[1] == 'not_read'
    assert reading_status({'_raw': wrap(raw) + '!'})[1] == 'invalid_encoding'
    row = E().row([E.explicit(30), (*E.launch(10, 'example.exe')[:3], wrap(raw), '')])
    assert [cmd['command'] for cmd in row['commands']] == ['example.exe']


def test_streamed_structures_do_not_promote_keys_in_detail():
    import json
    detail = 'x' * 90000 + ' EventCode=4689'
    for raw in (json.dumps({'EventCode': 4688, 'Detail': detail, 'Computer': 'pc.example.net',
                            'CommandLine': 'example.exe'}),
                '<Event><System><EventID>4688</EventID><Computer>pc.example.net</Computer></System>'
                '<EventData><Data Name="Detail">' + detail + '</Data>'
                '<Data Name="CommandLine">example.exe</Data></EventData></Event>'):
        reading, status = reading_status({'_raw': wrap(raw)})
        assert status == 'read' and reading['event_type'] == '4688'
        assert reading['fields']['command_line'] == 'example.exe'


def test_only_the_skipped_pull_is_recovered_once(tmp_path, monkeypatch):
    from test_kerberos import ExplicitTargetCommandTest as E
    from voyager.analyzers.incident import workspace
    d, ed, sp = _stored(tmp_path, monkeypatch)
    with closing(sqlite3.connect(ed / 'mapper.db')) as con, con:
        con.execute("UPDATE an_win SET ver=2 WHERE analyzer='actions'")
        run = con.execute('SELECT run FROM pull_window').fetchone()[0]
        con.execute("INSERT INTO an_cov VALUES ('actions',?,'','','oversized',1)", (run,))
    incident.ANALYZER.analyze(iter(()), ed, {'entities_dir': str(ed)})
    with closing(sqlite3.connect(ed / 'mapper.db')) as con, con:
        con.execute("INSERT INTO pull_window(run,n) VALUES ('groups/g1/raw/other',1)")
        assert con.execute('SELECT count(*) FROM pull_window').fetchone()[0] > 1
    assert topup.plan(ed, ['actions']) == {run: ['actions']}
    with closing(sqlite3.connect(ed / 'mapper.db')) as con, con:
        con.execute("DELETE FROM pull_window WHERE run='groups/g1/raw/other'")
    event = win(E.launch(20, 'example.exe --password=PrivateMarker'))
    raw = event['_raw']
    # Put the secret option across the transport block boundary.
    raw = 'Detail=' + 'x' * (6 * 12288 - raw.index('password') - 12) + ' ' + raw
    sp.events.append({**event, '_raw': wrap(raw), 'voyager_seeds': '0'})
    jid = reports.queue_topup(d)
    assert jid and _run_topup(d, jid) == 0
    assert topup.left(ed, ['actions'])['unread'] == 0
    assert not topup.plan(ed, ['actions']) and len(sp.created) == 1
    target = workspace.read(ed)['kerberos_analysis']['explicit_targets'][0]
    command, = target['commands']
    assert 'example.exe' in command['command'] and 'PrivateMarker' not in command['command']
    with closing(sqlite3.connect(ed / 'mapper.db')) as con:
        assert not con.execute("SELECT 1 FROM an_obs WHERE body LIKE '%PrivateMarker%'").fetchone()
