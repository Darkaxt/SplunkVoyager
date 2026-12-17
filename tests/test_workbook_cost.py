"""Exercise the incident writer with real compressed blocks and varied raw records."""
import json
import sqlite3
import zipfile

from voyager.analyzers.auth import report, store
from voyager.analyzers.incident import exports


def workbook(ed, n):
    with sqlite3.connect(ed / 'mapper.db') as con:
        store.create(con)
        for start in range(0, n, store.AUTH_BLOCK):
            lines = []
            for i in range(start, min(start + store.AUTH_BLOCK, n)):
                raw = (f'EventCode=4624 RecordNumber={i} Account=alice@example.com Host=node{i % 50}.example.com '
                       'Source=192.0.2.1 LogonType=3 AuthenticationPackageName=Kerberos '
                       'Message=An account was successfully logged on. Subject: Security ID: example '
                       'Account Name: alice Account Domain: example.com Logon ID: 0x1234 '
                       'Network Information: Workstation Name: node Source Network Address: 192.0.2.1 '
                       'Detailed Authentication Information: Logon Process: Kerberos Key Length: 0 password=hidden')
                if i % 100:
                    raw = raw.split(" password=")[0]
                event = dict.fromkeys(report.EVENT_COLS, '')
                event.update(raw=raw, t=i + 1700000000, host=f'node{i}.example.com', kind='logon', account='alice',
                             result='success', target_host='node.example.com', sourcetype='corp')
                lines.append((event['t'], json.dumps([event['t'], str(i), event])))
            store._auth_blocks(con, 'run', lines)
    con.close()
    return ed / 'events.xlsx', {'hits': [], 'findings': []}, [], ed


def test_streamed_logons_do_not_retain_every_unique_host(tmp_path, monkeypatch):
    original = store.events
    modes = []

    def read(*args, **kwargs):
        modes.append(kwargs.get('intern', True))
        yield from original(*args, **kwargs)

    monkeypatch.setattr(store, 'events', read)
    args = workbook(tmp_path, 20)
    exports.write_workbook(*args)
    with zipfile.ZipFile(args[0]) as z:
        sheet = z.read('xl/worksheets/sheet4.xml')
        assert sheet.count(b'<row') == 21 and b'hidden' not in sheet and b'password=****' in sheet
    assert modes == [False]


def test_unchanged_logon_parts_reused_after_analysis_not_after_block_change(tmp_path, monkeypatch):
    import zlib
    from test_topup_r4 import _stored
    from voyager import published, xlsx
    from voyager.analyzers.incident import Incident
    d, ed, _ = _stored(tmp_path, monkeypatch)
    args = workbook(ed, 8)
    monkeypatch.setattr(xlsx, 'MAX_ROWS', 5)
    from unittest.mock import Mock
    formatted = Mock(wraps=report.event_row)
    monkeypatch.setattr(report, 'event_row', formatted)

    def build():
        Incident().analyze(None, ed, {'entities_dir': str(ed)})
        with zipfile.ZipFile(published.path(ed, 'incident_events.xlsx')) as z:
            assert b'Logon events (2)' in z.read('xl/workbook.xml')
            return [z.read(p) for p in z.namelist() if '/sheet' in p and b'RecordNumber=' in z.read(p)]

    first = build()
    calls = formatted.call_count
    assert calls >= 8 and first and first == build()
    assert formatted.call_count == calls
    with sqlite3.connect(args[3] / 'mapper.db') as con:
        key, blob = con.execute('select id,data from auth_block where run=?', ('run',)).fetchone()
        con.execute('update auth_block set data=? where id=?',
                    (zlib.compress(zlib.decompress(blob).replace(b'node0.', b'node9.')), key))
    con.close()
    changed = build()
    assert changed != first and formatted.call_count == 2 * calls
    from voyager.analyzers.incident import workbook_cache
    monkeypatch.setattr(workbook_cache, 'LOGON_FORMAT', 999)
    assert build() == changed and formatted.call_count == 3 * calls
    with sqlite3.connect(ed / 'mapper.db') as con:
        entry = json.loads(con.execute("select v from ws_snapshot where k='logon_parts'").fetchone()[0])
        entry['parts'][0] = 'invalid'
        con.execute("update ws_snapshot set v=? where k='logon_parts'", (json.dumps(entry),))
    con.close()
    assert build() == changed and formatted.call_count == 4 * calls


def test_plain_records_skip_irrelevant_secret_passes(monkeypatch):
    from voyager import pivot_graph
    from unittest.mock import Mock
    redact = Mock(wraps=pivot_graph.redact)
    monkeypatch.setattr(pivot_graph, 'redact', redact)
    raw = 'EventCode=4624 Account=alice@example.com LogonType=3 Source=192.0.2.1'
    assert exports._event_text(raw) == raw
    assert not redact.called
    for secret in ('password=hidden', 'password%3Dhidden', 'user=alice:hidden', 'https://alice:hidden@example.com'):
        assert 'hidden' not in exports._event_text(secret)
