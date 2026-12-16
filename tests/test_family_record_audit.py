"""App audit envelopes are events; exported ticket snapshots are not."""
import json
from base64 import b64encode
from urllib.parse import quote

import pytest

from voyager.families import Sampler, choose, read
from voyager.sources.shape import detect_format, fields

_CHANGE = {
    '_time': 1780000123.25,
    'object_id': '539de2bd-ec2e-4024-821d-054997c1e650',
    'request_id': 'e62aa687-94df-4852-9c19-20e528f23705',
    'user': 'corp-editor',
    'message': 'Schedule amended',
    'record': {'plan': {'slots': [1, 2]}, 'user': 'corp-owner'},
    'change': {'plan': {'slots': [2, 4]}, 'status': 'queued'},
}
_SNAPSHOT = (
    'ticket_id="CASE-612",state="queued",priority="2 - Elevated",severity="2",'
    'created_on="2026-03-08T03:04:05Z",updated_on="2026-03-09T06:07:08Z",'
    'assigned_to="corp-handler",description="worker reported error while checking inventory"'
)


def _base64(raw):
    return 'base64:' + b64encode(raw.encode()).decode()


def _percent(raw):
    return quote(raw, safe='')


def _selection(raw):
    sampler = Sampler()
    fmt = detect_format(raw)
    sampler.add(raw, fmt, fields(raw, fmt))
    selection = choose(sampler.to_dict())
    score = dict(selection['scores'])['app']
    print(f'app/{fmt}: {score:.0%}, selected={selection["name"]}')
    return score, selection['name'], selection['bound']


@pytest.mark.parametrize('encode', [str, _base64, _percent], ids=['plain', 'base64', 'percent'])
def test_audit_record_change_is_not_a_log_level(encode):
    raw = encode(json.dumps(_CHANGE))
    assert _selection(raw) == (1, 'app', False)
    family, got = read({'_raw': raw})
    assert family.name == 'app'
    assert got == {'action': 'record change', 'time': '1780000123.25', 'message': 'Schedule amended',
                   'object': _CHANGE['object_id'], 'user': 'corp-editor'}
    assert not family.facts(got)
    noisy = {**_CHANGE, 'change': {**_CHANGE['change'], 'severity': 'error', 'client_ip': '192.0.2.65'}}
    assert read({'_raw': encode(json.dumps(noisy))}, 'app')[1] == got


@pytest.mark.parametrize('encode', [str, _base64, _percent], ids=['plain', 'base64', 'percent'])
def test_snapshots_and_nested_audit_fragments_stay_unclassified(encode):
    audit = {**_CHANGE, 'record': {'level': 'WARN', 'message': 'Quota warning',
                                   'user': 'corp-operator', 'client_ip': '198.51.100.87'}}
    snapshot = {k: v for k, v in audit.items() if k != 'change'}
    for event in (snapshot, {'body': audit}, {**audit, 'change': 'summary only'}):
        raw = encode(json.dumps(event))
        assert _selection(raw)[0] == 0
        assert read({'_raw': raw}, 'app') == (None, None)


@pytest.mark.parametrize('encode', [str, _base64, _percent], ids=['plain', 'base64', 'percent'])
def test_flat_dotted_level_is_not_a_nested_json_level(encode):
    kv = encode('worker.level=notice msg="queue reopened"')
    nested = encode(json.dumps({'worker': {'level': 'notice'}, 'msg': 'queue reopened'}))
    for _ in range(2):  # The same flattened key layout must not share an incompatible plan.
        assert read({'_raw': nested}, 'app') == (None, None)
        assert _selection(kv) == (1, 'app', False)
        _, got = read({'_raw': kv}, 'app')
        assert got == {'level': 'NOTICE', 'message': 'queue reopened'}


@pytest.mark.parametrize('encode', [str, _base64, _percent], ids=['plain', 'base64', 'percent'])
def test_ticket_reporter_does_not_make_numeric_severity_a_log_level(encode):
    raw = encode(_SNAPSHOT + ',caller_id="corp-dispatcher"')
    assert _selection(raw)[0] == 0
    assert read({'_raw': raw}, 'app') == (None, None)
