"""Synthetic audit fixtures for the Secrets & Privileged Access integration contract."""
import base64
import json
from pathlib import Path
from urllib.parse import quote

import pytest

from voyager.analyzers.anomalies.encoded import MAX_TEXT
from voyager.families import get, read
from voyager.families.base import decoded_records
from voyager.sources.shape import detect_format, fields

FIXTURE = Path(__file__).parent / "fixtures" / "secrets"
EVENTS = json.loads((FIXTURE / "events.json").read_text(encoding="utf-8"))
ENCODED = json.loads((FIXTURE / "encoded.json").read_text(encoding="utf-8"))
BOUNDS = json.loads((FIXTURE / "bounds.json").read_text(encoding="utf-8"))


def _raw(name):
    row = EVENTS[name]
    return row if isinstance(row, str) else json.dumps(row, separators=(",", ":"))


def _base64(raw):
    return "base64:" + base64.b64encode(raw.encode()).decode("ascii")


def _expected_audit(action, actor, path, ip, **extra):
    return "app", dict(action=action, user=actor + "@example.net", url=path, client_ip=ip, **extra)


EXPECTED = {
    "read-request": _expected_audit("read", "svc-reader", "example/entry-01", "192.0.2.10", time="2026-10-20T08:00:00Z"),
    "read-response": _expected_audit("read", "svc-reader", "example/entry-01", "192.0.2.10", time="2026-10-20T08:00:01Z"),
    "list": _expected_audit("list", "alice", "example/", "192.0.2.11"),
    "create-syslog": _expected_audit("create", "alice", "example/entry-02", "192.0.2.11", time="2026-10-20T08:02:00Z"),
    "rotate-denied": _expected_audit("rotate", "svc-rotation", "example/entry-02", "198.51.100.10", error="access denied"),
    "delete": _expected_audit("delete", "alice", "example/entry-02", "192.0.2.11"),
    "lease": _expected_audit("lease", "svc-reader", "example/entry-01", "192.0.2.10"),
    "renew": _expected_audit("renew", "svc-reader", "example/leases", "192.0.2.10"),
    "auth-method": _expected_audit("update", "alice", "auth/member/login", "192.0.2.11"),
    "sudo": ("unix", {"program": "sudo", "user": "alice", "host": "admin.example.net", "action": "command",
                       "command": "/usr/bin/id"}),
    "su": ("unix", {"program": "su", "user": "root", "uid": "0", "action": "opened", "host": "admin.example.net"}),
    "4672": ("windows", {"event_id": "4672", "computer": "dc.example.net", "subject_account": "alice",
                         "subject_logon_id": "0x1234"}),
    "4728": ("windows", {"event_id": "4728", "target_account": "example-operators", "subject_account": "alice"}),
    "4732": ("windows", {"event_id": "4732", "target_account": "example-admins", "subject_account": "alice"}),
    "elevated-logon": ("windows", {"event_id": "4624", "target_account": "alice", "elevated_token": "Yes",
                                   "src_ip": "203.0.113.10", "target_logon_id": "0x2345"}),
    "explicit-runas": ("windows", {"event_id": "4648", "subject_account": "alice", "target_account": "svc-ops",
                                   "target_server": "admin.example.net", "src_ip": "203.0.113.11"}),
    "role-grant": ("app", {"action": "role.grant", "user": "alice@example.net", "client_ip": "198.51.100.11"}),
}


def _parse(family, raw):
    parser = get(family)
    fmt = detect_format(raw)
    parsed, provenance, _ = parser.parse(raw, fmt, tuple(fields(raw, fmt)))
    return parsed, provenance, parser.recognised(parsed)


@pytest.mark.parametrize("name", EVENTS)
@pytest.mark.parametrize("encoding", ("plain", "base64", "url"))
def test_shared_decoder_and_family_parity(name, encoding):
    raw = _raw(name)
    assert ENCODED[name] == {"base64": _base64(raw), "url": quote(raw, safe="")}
    # Alternative views retain the same source event; no second event is yielded for this wrapper.
    candidates = [raw] if encoding == "plain" else list(decoded_records(ENCODED[name][encoding]))
    assert candidates == [raw]
    if name not in EXPECTED:   # nested revoke has only wrapper equivalence today
        return
    family, expected = EXPECTED[name]
    parsed, provenance, recognised = _parse(family, candidates[0])
    assert recognised
    assert {key: parsed.get(key) for key in expected} == expected
    assert all(provenance.get(key) for key in expected)
    assert not {"fixture-body-marker", "fixture-response-marker", "fixture-accessor-01"} & set(parsed.values())


@pytest.mark.parametrize(("name", "family", "expected"), [
    pytest.param("revoke-wrapped", "app", {"action": "revoke", "user": "svc-rotation@example.net",
                                         "url": "example/leases", "client_ip": "198.51.100.10"},
                 marks=pytest.mark.xfail(strict=True, reason="App does not unwrap the JSON event.original payload")),
    pytest.param("read-request", "app", {"audit_phase": "request", "request_id": "fixture-request-01"},
                 marks=pytest.mark.xfail(strict=True, reason="App does not project the request phase or correlation key")),
    pytest.param("read-response", "app", {"audit_phase": "response", "request_id": "fixture-request-01"},
                 marks=pytest.mark.xfail(strict=True, reason="App cannot pair the response or assert completion from its phase")),
    pytest.param("rotate-denied", "app", {"outcome": "failure"},
                 marks=pytest.mark.xfail(strict=True, reason="App retains error text but has no typed audit outcome")),
    pytest.param("auth-method", "app", {"auth_method": "oidc"},
                 marks=pytest.mark.xfail(strict=True, reason="App does not project the native auth login mount method")),
    pytest.param("lease", "app", {"lease_id": "fixture-lease-01"},
                 marks=pytest.mark.xfail(strict=True, reason="App has no source field for a lease correlation ID")),
    pytest.param("auth-method", "app", {"accessor": "fixture-accessor-02"},
                 marks=pytest.mark.xfail(strict=True, reason="App has no non-bearer accessor field to derive a masked reference")),
    pytest.param("sudo", "unix", {"target_account": "root", "session": "42"},
                 marks=pytest.mark.xfail(strict=True, reason="Unix sudo parser keeps the invoking user but not USER or TSID")),
    pytest.param("su", "unix", {"actor": "alice"},
                 marks=pytest.mark.xfail(strict=True, reason="PAM su parser retains the target user, not the by-clause actor")),
    pytest.param("4672", "windows", {"privileges": "SeBackupPrivilege SeRestorePrivilege"},
                 marks=pytest.mark.xfail(strict=True, reason="Windows does not project native 4672 PrivilegeList")),
    pytest.param("4728", "windows", {"member_sid": "S-1-5-21-1-2-3-1001"},
                 marks=pytest.mark.xfail(strict=True, reason="Windows retains the group but not the affected member")),
    pytest.param("role-grant", "app", {"role": "example-operator", "target_account": "svc-ops@example.net"},
                 marks=pytest.mark.xfail(strict=True, reason="App has no role-grant role/grantee projection")),
])
def test_identity_of_unimplemented_evidence(name, family, expected):
    actual, _, _ = _parse(family, _raw(name))
    assert {key: actual.get(key) for key in expected} == expected


@pytest.mark.parametrize(("name", "family"), (("read-request", "app"), ("sudo", "unix"), ("4672", "windows")))
@pytest.mark.xfail(strict=True, reason="Shared reader does not dispatch whole-record decoded views yet (#29)")
def test_public_reader_encoding_parity(name, family):
    parser, plain = read({"_raw": _raw(name)}, family)
    assert parser is not None
    outcomes = [read({"_raw": ENCODED[name][encoding]}, family) for encoding in ("base64", "url")]
    assert outcomes == [(parser, plain)] * 2


def test_malformed_and_oversize_wrappers_are_not_read():
    raw = _raw(BOUNDS["oversize_from"]) + BOUNDS["pad"] * (MAX_TEXT + BOUNDS["over_limit"])
    oversize = (_base64(raw), quote(raw, safe=""))
    assert all(len(wire) > MAX_TEXT for wire in oversize)
    for wire in (*BOUNDS["malformed"], *oversize):
        assert list(decoded_records(wire)) == []
        assert read({"_raw": wire}) == (None, None)
