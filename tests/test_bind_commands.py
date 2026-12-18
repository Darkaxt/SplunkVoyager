"""Key comparisons must not turn lookalikes or future starts into command links."""
import base64
import sqlite3
from contextlib import closing

import pytest
from test_command_proof import bridge
import test_kerberos as fixtures
from test_topup_legacy import historical
from test_topup_r4 import _run_topup, reports

from voyager.analyzers import incident
from voyager.analyzers.incident import command_binding, command_proof, kerberos as kb


@pytest.mark.parametrize('form', ['subject', 'classic', 'encoded', 'target-only', 'iso'])
def test_caller_pid_and_event_time(form):
    E = fixtures.ExplicitTargetCommandTest
    launch = E.launch(10, 'example.exe', host='WS01.EXAMPLE.')
    src, t, host, text, ep = E.explicit(30)
    if form == 'iso':
        t = '1970-01-01T01:00:30+01:00'
    elif form == 'classic':
        text = text.replace('ProcessId="6700"', '') + '\nProcess Information:\n\tProcess ID:\t0x1a2c'
    else:
        role = 'Target' if form == 'target-only' else 'Subject'
        text = text.replace('ProcessId=', role + 'ProcessId=')
        if form == 'encoded':
            text = 'base64:' + base64.b64encode(text.encode()).decode()
    result = kb.analyze_kerberos(raw_events=[launch, (src, t, host, text, ep)])
    row, = result['explicit_targets']
    assert [c['command'] for c in row['commands']] == ([] if form == 'target-only' else ['example.exe'])
    if form != 'target-only':
        cause = {'iso': 'linked-time', 'encoded': 'linked-encoded-field'}.get(form, 'linked-field')
        assert result['command_binding'][cause] == 1
        head = command_proof.header(result).encode()
        assert cause + ' 1' in command_binding.line(head, 3, 0, 1)


@pytest.mark.parametrize('field', ['[ProcessId=6700]', 'Extra=\nProcessId=6700', 'ProcessId=6700 ClientProcessId=-',
                                   '<Data Name="ProcessId" Type="UInt32">6700</Data>',
                                   '<Data Name="ProcessId">"6700"</Data>', '<Data Name="ProcessId">67&#48;0</Data>'])
def test_family_caller_survives_rendering(field):
    E = fixtures.ExplicitTargetCommandTest
    src, t, host, text, ep = E.explicit(30)
    if field.startswith('<'):
        text = (f'<Event><System><EventID>4648</EventID><Computer>{host}</Computer><Execution ProcessID="99"/>'
                f'</System><EventData><Data Name="TargetServerName">app.example</Data>{field}</EventData></Event>')
    else:
        text = text.replace('ProcessId="6700"', field)
    result = kb.analyze_kerberos(raw_events=[E.launch(10, 'example.exe'), (src, t, host, text, ep)])
    assert [c['command'] for c in result['explicit_targets'][0]['commands']] == ['example.exe']
    counts = result['command_binding']
    assert counts['pid-restored'] == 1 and counts['pid-xml' if field.startswith('<') else 'pid-flat'] == 1


@pytest.mark.parametrize('field', ['ProcessId=6700 CallerProcessId=77', 'Execution.ProcessId=6700'])
def test_conflicting_or_metadata_ids_are_not_callers(field):
    E = fixtures.ExplicitTargetCommandTest
    src, t, host, text, ep = E.explicit(30)
    text = text.replace('ProcessId="6700"', field)
    result = kb.analyze_kerberos(raw_events=[E.launch(10, 'example.exe'), (src, t, host, text, ep)])
    assert not result['explicit_targets'][0]['commands']


@pytest.mark.parametrize('field', ['ProcessId=77 SubjectProcessId=6700', 'CallerProcessId=6700 ProcessId=77',
                                   'ClientProcessId=77 ProcessId=6700', 'ProcessId=6700 ClientProcessId=77'])
def test_4648_caller_role_beats_other_positive_ids(field):
    E = fixtures.ExplicitTargetCommandTest
    src, t, host, text, ep = E.explicit(30)
    text = text.replace('ProcessId="6700"', field)
    events = [E.launch(10, 'caller.exe'), E.launch(10, 'other.exe', pid='77'), (src, t, host, text, ep)]
    result = kb.analyze_kerberos(raw_events=events)
    assert [c['command'] for c in result['explicit_targets'][0]['commands']] == ['caller.exe']
    assert result['command_binding']['pid-role-resolved'] == 1


@pytest.mark.parametrize('prefix', ['', 'EventCode={eid} Computer=relay.example '])
def test_native_pid_roles_survive_a_flat_event_header(prefix):
    def event(eid, data):
        return (prefix.format(eid=eid) + f'<Event><System><EventID>{eid}</EventID>'
                '<Execution ProcessID="99" ThreadID="12"/><Computer>ws.example</Computer></System>'
                f'<EventData>{data}</EventData></Event>')

    explicit = event(4648, '<Data Name="ProcessId">0x2a</Data><Data Name="TargetServerName">app.example</Data>')
    launch = event(4688, '<Data Name="ProcessId">0x11</Data><Data Name="NewProcessId">0x2a</Data>'
                   '<Data Name="CommandLine">example.exe</Data>')
    result = kb.analyze_kerberos(raw_events=[('corp', 10, '', launch, ''), ('corp', 20, '', explicit, '')])
    row, = result['explicit_targets']
    assert result['command_binding']['pid-repeat'] == 0
    assert [c['command'] for c in row['commands']] == ['example.exe']
    got = kb._windows(launch)
    assert (got['computer'], got['process_id'], got['new_process_id']) == ('ws.example', '0x11', '0x2a')
    assert kb._windows(explicit)['process_id'] == '0x2a'


@pytest.mark.parametrize('form', ['flat', 'encoded', 'missing', 'disagree', 'no-thread'])
def test_flat_execution_header_is_not_the_4648_caller(form):
    E = fixtures.ExplicitTargetCommandTest
    src, t, host, text, ep = E.explicit(30, pid='0x1a2c')
    text = text.replace('Computer=', 'ProcessID=91 ThreadID=17 Channel=Security Computer=')
    if form == 'encoded':
        text = 'base64:' + base64.b64encode(text.encode()).decode()
    elif form == 'missing':
        text = text.replace('ProcessId="0x1a2c"', '')
    elif form == 'disagree':
        text += ' ProcessId=91'
    elif form == 'no-thread':
        text = text.replace('ThreadID=17 ', '')
    events = [E.launch(10, 'caller.exe'), E.launch(15, 'writer.exe', pid='91'), (src, t, host, text, ep)]
    ka = kb.analyze_kerberos(raw_events=events)
    expected = ['caller.exe'] if form in ('flat', 'encoded') else []
    assert [c['command'] for c in ka['explicit_targets'][0]['commands']] == expected
    if expected:
        assert ka['command_binding']['pid-role-resolved'] == 1
    elif form != 'missing':
        assert ka['command_binding']['pid-conflict'] == 1


def test_repeated_role_and_host_form_are_not_a_join():
    E = fixtures.ExplicitTargetCommandTest
    event = E.explicit(30, ProcessId='77')
    result = kb.analyze_kerberos(raw_events=[E.launch(10, 'other.exe', host='WS01'), event])
    row, = result['explicit_targets']
    assert not row['commands'] and 'conflicting' in row['command_gaps'][0]['reason']
    counts = result['command_binding']
    assert counts['host-alternate'] == 1 and counts['host-overlap'] == 0
    assert counts['pid-conflict'] == 1
    head = command_proof.header(result).encode()
    assert command_proof.reasons.read_header(head)[1][0] == 'pid-conflict'


def test_repeat_provenance_counts_events_not_numeric_spellings_or_aliases():
    prefix = 'EventCode=4648 Computer=ws.example TargetServerName=app.example '
    xml = ('<Event><System><EventID>4648</EventID><Computer>ws.example</Computer></System>'
           '<EventData><Data Name="TargetServerName">app.example</Data>'
           '<Data Name="ProcessId">500</Data><Data Name="ProcessId">501</Data></EventData></Event>')
    events = [prefix + 'ProcessId=0x1F4 ProcessId=500 ProcessId=0x1f4',
              prefix + 'ProcessId=500 ProcessId=501 ProcessId=502\nProcess Information:\n\tProcess ID: 0x1f4',
              prefix + 'winlog.event_data.ProcessId=501 ProcessId=500', xml]
    result = kb.analyze_kerberos(raw_events=[('corp', t, '', raw, '') for t, raw in enumerate(events, 1)])
    head = command_proof.header(result).encode()
    line = command_binding.line(head, 4, 4, 0)
    assert 'pid-repeat 3;' in line
    for pair in ('kv-kv', 'kv-canonical', 'xml-xml', 'kv-message'):
        assert f'pid-{pair} 1' in line
    assert 'ws.example' not in line and '501' not in line
    old = command_binding.WORDS + command_binding.SOURCES + command_binding.JOIN
    legacy = '<meta name="voyager-binding-v3" content="' + ','.join('0' for _ in old) + '">'
    assert set(command_binding.read(legacy.encode(), 0, 0)) == set(old)


def test_conflicting_kv_positions_and_event_clocks_survive_publication():
    prefix = 'EventCode=4648 Computer=ws.example '
    raw = prefix + 'ProcessID=921 ThreadID=11 TargetServerName=app.example ProcessId=0x29 ProcessName=example.exe'
    encoded = 'base64:' + base64.b64encode(raw.encode()).decode()
    same = prefix + 'TargetServerName=app.example ProcessId=881 ProcessId=881 ProcessId=882'
    ka = kb.analyze_kerberos(raw_events=[('corp', 30, '', encoded, ''), ('corp', None, '', same, '')])
    assert not ka['explicit_targets'][0]['commands']
    line = command_binding.line(command_proof.header(ka).encode(), 5, 2, 0)
    for word in ('kv-ProcessID-ProcessId', 'kv-ProcessId-ProcessId', 'kv-thread-first', 'kv-image-second',
                 'kv-across-target', 'kv-dec-hex', 'miss-timed', 'miss-no-time'):
        assert word + ' 1;' in line + ';'
    assert '921' not in line and 'example.exe' not in line and 'ws.example' not in line
    old = command_binding.WORDS + command_binding.SOURCES + command_binding.JOIN + command_binding.PAIRS
    legacy = '<meta name="voyager-binding-v4" content="' + ','.join('0' for _ in old) + '">'
    assert set(command_binding.read(legacy.encode(), 0, 0)) == set(old)


def test_disjoint_launch_hosts_are_reported_without_claiming_unselected_sources():
    from app.services.workbench import summaries
    E = fixtures.ExplicitTargetCommandTest
    events = [E.launch(10, 'other.exe', host='other.example'), E.explicit(20), E.explicit(30, host='WS01.EXAMPLE.')]
    result = kb.analyze_kerberos(raw_events=events)
    counts = result['command_binding']
    assert counts['explicit-hosts'] == 1 and counts['kept-hosts'] == 0 and counts['launch-hosts'] == 1
    assert counts['host-overlap'] == counts['kept-overlap'] == 0 and counts['no-pulled-launch'] == 1
    summaries.command_history({'kerberos_analysis': result})
    assert result['command_reason'] == 'no-launch-records'
    head = command_proof.header(result).encode()
    assert command_proof.reasons.read_header(head)[1][0] == 'no-launch-records'
    assert 'other.example' not in command_binding.line(head, 3, 2, 0)


def test_no_launch_notice_survives_actual_publication(tmp_path, monkeypatch):
    from test_topup_r4 import _stored
    from voyager.analyzers.incident.pdf_report.analyses import _sec_kerberos_auth
    _, ed, sp = _stored(tmp_path, monkeypatch, launch=False)
    with closing(sqlite3.connect(ed / 'mapper.db')) as con, con:
        con.execute("UPDATE an_win SET ver=2 WHERE analyzer='actions'")
    incident.ANALYZER.analyze(iter(()), ed, {'entities_dir': str(ed)})
    line = bridge()
    assert 'notice no-launch-records' in line and 'pid-xml-canonical 0' in line and not sp.created
    snap = {'kerberos_analysis': kb.analyze_kerberos(ed)}
    assert 'No process launch records for these hosts in the case.' in _sec_kerberos_auth(snap, str)[0]


def test_naive_windows_auth_and_actions_agree_off_utc(monkeypatch):
    from datetime import datetime, timedelta, timezone
    from voyager import common
    from voyager.analyzers import base
    from voyager.analyzers.auth import store
    from voyager.analyzers.auth.parsers.windows import p_windows

    class East(datetime):
        def astimezone(self, tz=None):
            return self.replace(tzinfo=timezone(timedelta(hours=2)))

    monkeypatch.setattr(common, 'datetime', East)
    monkeypatch.setattr(store, 'parser_for', lambda st: p_windows)
    E = fixtures.ExplicitTargetCommandTest
    text = E.explicit(30)[3].replace('EventCode=', 'EventID=')
    event = {'_time': '2025-01-02T03:04:05', '_raw': text, 'sourcetype': 'corp'}
    typed = base.reading(event)['t']
    with closing(sqlite3.connect(':memory:')) as con:
        store.create(con)
        pull = store.Pull(con, 'run')
        assert pull.ingest(event)
        assert pull.ablock[0][0] == typed
        assert pull.ingest(dict(event, _time=typed + 1))
        assert pull.ablock[1][0] == typed + 1
    old = typed - 7200
    launch = E.launch(typed - 1, 'example.exe')
    sample = ('corp', event['_time'], '', text, '', 1, 'run')
    graph = ('corp', old, '', text, '', 1, 'run')
    auth = ('corp', typed, '', text, '', 0, 'run', old)
    result = kb.analyze_kerberos(raw_events=[auth, graph, sample, launch])
    assert result['explicit_targets'][0]['count'] == 1
    assert result['command_binding']['linked-time'] == 1
    legacy = kb.analyze_kerberos(raw_events=[(*graph[:5], 0, 'run', old), sample, launch])
    assert legacy['explicit_targets'][0]['count'] == 1
    assert not legacy['explicit_targets'][0]['commands']


def test_probe_counts_alternate_host_and_future_start_without_linking():
    E = fixtures.ExplicitTargetCommandTest
    events = [E.launch(10, 'example.exe', host='ws01'), E.launch(80, 'later.exe'),
              E.explicit(20), E.explicit(30), E.explicit(45, pid='999')]
    ka = kb.analyze_kerberos(raw_events=events)
    assert not ka['explicit_targets'][0]['commands']
    probe = ka['command_binding']
    assert probe['host-any'] == 3 and probe['host-form'] == 2 and probe['numeric-pid'] == 2
    assert probe['later'] == 2 and probe['within-minute'] == 2 and probe['no-prior'] == 3


def test_legacy_replay_keeps_undated_distinct_from_verified_or_absent(tmp_path, monkeypatch):
    d, ed, sp, run = historical(tmp_path, monkeypatch, 'old-import')
    jid = reports.queue_topup(d)
    assert jid and _run_topup(d, jid) == 0
    body = bridge()
    assert 'miss-timed 1' in body and 'miss-no-time 0' in body
    assert 'undated-current 1' in body and 'no-prior 1' in body and 'host-any 1' in body
    assert 'numeric-pid 0' in body and run not in body and 'example.exe' not in body
    with closing(sqlite3.connect(ed / 'mapper.db')) as con:
        assert con.execute('SELECT count(*) FROM pull_window WHERE earliest IS NOT NULL').fetchone() == (0,)
    assert len(sp.created) == 1
    assert incident.REPORT_SCOPE[100] == {'launch_proof': True}
    assert 'pid-flat 1' in body and 'kept-starts 1' in body and 'usable-starts 1' in body
    assert 'with-command 1' in body and 'time-lost 0' in body
    assert 'explicit-hosts 1' in body and 'kept-hosts 1' in body and 'kept-overlap 1' in body
    assert 'no-pulled-launch 0' in body and 'host-overlap 1' in body
