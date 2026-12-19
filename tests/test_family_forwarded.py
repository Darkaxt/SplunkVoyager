"""Forwarded family records, with invented values and whole-record encoding."""
from base64 import b64encode
from urllib.parse import quote

import pytest

from voyager.families import Sampler, choose, read
from voyager.sources.shape import detect_format, fields

_WIN = (
    'Relay 17 corp.example 192.0.2.15 1 2026-04-03T08:12:34Z audit.example corp - - '
    '[audit site="west" seq="73"] <?xml version="1.0"?> '
    '<Audit><MachineInfo><MachineName>desk.example</MachineName><IPAddress>192.0.2.41</IPAddress>'
    '<OSName>Windows Workstation</OSName><UserName>corp-reader</UserName></MachineInfo>'
    '<Agent release="2.3"><Event><EventID>4720</EventID><Severity>3</Severity>'
    '<Detail><TargetUserName>corp-reader</TargetUserName></Detail></Event></Agent></Audit>'
)
_DNS = (
    ('Apr  3 08:12:34 ns.example corp[40]: error: ',
     'client 198.51.100.32#2040 (desk.example): view corp: query blocked', 'ERROR', 'corp'),
    ('Apr  3 08:14:54 ns.example corp[40]: zone-refresh: info: ',
     'zone desk.example/IN: serial 17 loaded', 'INFO', 'zone-refresh'),
    ('2026-04-03T08:17:12Z ns.example relay-xfr: info: ',
     "transfer of 'desk.example/IN' from 203.0.113.18#53: 7 records received", 'INFO', 'relay-xfr'),
)


def _base64(raw):
    return 'base64:' + b64encode(raw.encode()).decode()


def _percent(raw):
    return quote(raw, safe='')


def _selection(records, name):
    sampler = Sampler()
    formats = []
    for raw in records:
        fmt = detect_format(raw)
        formats.append(fmt)
        sampler.add(raw, fmt, fields(raw, fmt))
    selection = choose(sampler.to_dict())
    score = dict(selection['scores'])[name]
    print(f'{name} {formats}: {score:.0%}, selected={selection["name"]}')
    assert (score, selection['name'], selection['bound']) == (1, name, False)


@pytest.mark.parametrize('encode', [str, _base64, _percent], ids=['plain', 'base64', 'percent'])
@pytest.mark.parametrize('wrapper', ['Agent', 'SensorProduct'])
def test_forwarded_endpoint_xml_scoped_to_machine_and_product(encode, wrapper):
    raw = encode(_WIN.replace('<Agent release="2.3">', f'<{wrapper} release="2.3"><Build>14</Build>')
                 .replace('</Agent>', f'</{wrapper}>'))
    _selection([raw], 'windows')
    fam, got = read({'_raw': raw}, 'windows')
    assert got == {'computer': 'desk.example', 'endpoint_event_id': '4720'}
    assert fam.event_type(got) == 'endpoint 4720'
    assert not fam.facts(got)


@pytest.mark.parametrize('encode', [str, _base64, _percent], ids=['plain', 'base64', 'percent'])
def test_forwarded_endpoint_xml_product_named_event_tag(encode):
    raw = encode(
        _WIN.replace('<Agent release="2.3"><Event>',
                     '<Agent ProductName="Endpoint Suite" ProductVersion="2.3" ProductFamily="SEC"><StatusEvent>')
        .replace('</Event></Agent>', '</StatusEvent></Agent>')
    )
    _selection([raw], 'windows')
    fam, got = read({'_raw': raw}, 'windows')
    assert got == {'computer': 'desk.example', 'endpoint_event_id': '4720'}
    assert fam.event_type(got) == 'endpoint 4720'
    assert not fam.facts(got)


@pytest.mark.parametrize('encode', [str, _base64, _percent], ids=['plain', 'base64', 'percent'])
@pytest.mark.parametrize('raw', [
    _WIN.replace('</MachineInfo>', '</MachineInfo><MachineInfo><MachineName>other.example</MachineName>'
                 '<OSName>Unix workstation</OSName></MachineInfo>'),
    _WIN.replace('<Agent release="2.3"><Event>', '<Settings><Rule>')
        .replace('</Event></Agent>', '</Rule></Settings>'),
], ids=['ambiguous-machine', 'non-event'])
def test_forwarded_endpoint_rejects_unscoped_context(encode, raw):
    assert read({'_raw': encode(raw)}) == (None, None)


@pytest.mark.parametrize('encode', [str, _base64, _percent], ids=['plain', 'base64', 'percent'])
def test_forwarded_nameserver_severity_slot(encode):
    _selection([encode(header + message) for header, message, *_ in _DNS], 'app')
    for header, message, level, component in _DNS:
        _, got = read({'_raw': encode(header + message)}, 'app')
        assert got['level'] == level
        assert got['component'] == component
        assert got['message'] == message
        assert 'action' not in got
    # The same shape can be classified as free text by the shared format reader.
    header, message, _, _ = _DNS[-1]
    plain = header.replace('T08:', ' 08:', 1) + message
    assert detect_format(plain) == 'text'
    _, got = read({'_raw': encode(plain)}, 'app')
    assert got['message'] == message


@pytest.mark.parametrize('raw, name', [(_WIN, 'windows'), (_DNS[0][0] + _DNS[0][1], 'app')])
def test_forwarded_whole_record_percent_encoding(raw, name):
    family, _ = read({'_raw': _percent(raw)})
    assert family is not None and family.name == name
    assert read({'_raw': 'relay notes: ' + _percent(raw)}) == (None, None)


@pytest.mark.parametrize('encode', [str, _base64, _percent], ids=['plain', 'base64', 'percent'])
def test_forwarded_header_severity_outranks_message_fields(encode):
    header, _, severity, _ = _DNS[0]
    message = 'resolver refused request level=trace user=corp-observer'
    family, got = read({'_raw': encode(header + message)})
    assert family is not None and family.name == 'app'
    assert (got['level'], got['message'], got['user']) == (severity, message, 'corp-observer')


def test_forwarded_header_near_misses_stay_unclassified():
    for raw in (_WIN.replace('Windows Workstation', 'Unix workstation'),
                _WIN.replace('<Severity>3</Severity>', ''),
                _WIN.replace('<MachineName>desk.example</MachineName>', '')):
        assert read({'_raw': raw}, 'windows') == (None, None)
    for raw in ('error: client lookup failed',
                '2026-04-03 08:12:34 error: client lookup failed',
                'Apr  3 08:12:34 ns.example corp[40]: a sentence mentioning error: client lookup'):
        assert read({'_raw': raw}, 'app') == (None, None)
