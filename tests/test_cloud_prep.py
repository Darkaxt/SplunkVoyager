"""Cloud and SaaS prep: exercise the public reader on invented audit records."""
import base64
import json
from pathlib import Path
from urllib.parse import quote

import pytest

from voyager.analyzers.anomalies.encoded import MAX_TEXT
from voyager.families import Sampler, read
from voyager.sources.shape import detect_format, fields

FIXTURE = Path(__file__).parent / "fixtures" / "cloud"
EVENTS = json.loads((FIXTURE / "events.json").read_text(encoding="utf-8"))
ENCODED = json.loads((FIXTURE / "encoded.json").read_text(encoding="utf-8"))
BOUNDS = json.loads((FIXTURE / "bounds.json").read_text(encoding="utf-8"))


def _json(value):
    return json.dumps(value, separators=(",", ":"))


def _base64(raw):
    return "base64:" + base64.b64encode(raw.encode()).decode("ascii")


def _wire(name, encoding):
    row = EVENTS[name]
    return (row if isinstance(row, str) else _json(row)) if encoding == "plain" else ENCODED[name][encoding]


def _read(wire):
    return read({"_raw": wire}, "app")[1]


def _sample(wire):
    sampler = Sampler()
    fmt = detect_format(wire)
    sampler.add(wire, fmt, fields(wire, fmt))
    return sampler.to_dict()["app"]


EXPECTED = {
    "normalized-role": {"action": "AssumeRole", "user": "alice@example.net", "component": "control.example.net",
                        "client_ip": "192.0.2.10", "error": "RequestDenied", "time": "2026-10-20T08:00:00Z"},
    "normalized-console-syslog": {"action": "ConsoleSignIn", "user": "bob@example.net", "client_ip": "198.51.100.11",
                                  "component": "console.example.net", "time": "2026-10-20T08:01:00Z"},
    "mailbox": {"action": "SetMailboxRule", "user": "alice@example.net", "client_ip": "198.51.100.12"},
    "file-share": {"action": "CreateSharingLink", "user": "bob@example.net", "client_ip": "198.51.100.13"},
    "permission-change": {"action": "ChangePermission", "user": "alice@example.net", "client_ip": "198.51.100.14"},
    "consent-grant": {"action": "GrantConsent", "user": "alice@example.net", "client_ip": "198.51.100.15"},
    "control-kv": {"level": "INFO", "component": "control.audit", "user": "svc-runner@example.net",
                   "client_ip": "203.0.113.10", "session": "fixture-session-kv", "time": "2026-10-20T08:11:00Z"},
    "unrelated-sign-in": {"action": "user.authentication.sso", "user": "alice@example.net",
                          "client_ip": "203.0.113.11"},
}
ENCODINGS = ("plain", "base64", "url")


@pytest.mark.parametrize("name", EVENTS)
def test_checked_in_encoded_variants_are_the_same_record(name):
    raw = _wire(name, "plain")
    assert ENCODED[name] == {"base64": _base64(raw), "url": quote(raw, safe="")}


@pytest.mark.parametrize("name", EXPECTED)
@pytest.mark.parametrize("encoding", ENCODINGS)
def test_public_reader_and_sampler_parity(name, encoding):
    wire = _wire(name, encoding)
    fields_read = _read(wire)
    assert fields_read is not None
    assert fields_read == _read(_wire(name, "plain"))
    assert {key: fields_read.get(key) for key in EXPECTED[name]} == EXPECTED[name]
    assert "fixture-payload-marker" not in fields_read.values()
    sample = _sample(wire)
    assert (sample["events"], sample["recognised"]) == (1, 1)


@pytest.mark.parametrize("encoding", ENCODINGS)
def test_batch_does_not_cross_bind_records_or_wrapper_fields(encoding):
    parsed = _read(_wire("normalized-batch", encoding))
    if parsed is not None:
        children = EVENTS["normalized-batch"]["Records"]
        assert parsed in [_read(_json(child)) for child in children]
    native = _read(_wire("native-batch", encoding))
    if native is not None:
        children = EVENTS["native-batch"]["Records"]
        assert native in [_read(_json(child)) for child in children]


@pytest.mark.parametrize("name", ("native-batch", "normalized-batch"))
@pytest.mark.parametrize("encoding", ENCODINGS)
@pytest.mark.xfail(strict=True, reason="One-event family sampling does not split Records; split upstream of sampling")
def test_batch_independent_observations(name, encoding):
    sample = _sample(_wire(name, encoding))
    assert (sample["events"], sample["recognised"]) == (2, 2)


@pytest.mark.parametrize(("name", "expected"), [
    pytest.param("native-assumed-role", {"action": "UpdateResource", "component": "control.example.net",
                                        "client_ip": "192.0.2.12", "time": "2026-10-20T08:02:00Z"},
                 marks=pytest.mark.xfail(strict=True, reason="App does not project the raw native control-plane layout")),
    pytest.param("normalized-role", {"actor_kind": "RoleSession", "invoking_service": "automation.example.net",
                                    "mfa": True, "session": "fixture-session-blue"},
                 marks=pytest.mark.xfail(strict=True, reason="App does not project actor kind, delegation, session or MFA")),
    pytest.param("normalized-role", {"request_id": "fixture-request-blue", "resource_type": "role",
                                    "resource_id": "resource-example-blue", "region": "example-west",
                                    "account": "account-example-blue", "user_agent": "FixtureClient/1", "outcome": "failure"},
                 marks=pytest.mark.xfail(strict=True, reason="App keeps error text but has no typed resource or API context")),
    pytest.param("normalized-console-syslog", {"mfa": True, "outcome": "success"},
                 marks=pytest.mark.xfail(strict=True, reason="Console result and MFA are not projected from the payload")),
    pytest.param("mailbox", {"component": "mail", "time": "2026-10-20T08:07:00Z", "tenant": "tenant-example-blue",
                            "resource_id": "mailbox-example-one", "outcome": "success"},
                 marks=pytest.mark.xfail(strict=True, reason="Flat App fallback lacks SaaS workload, time, target and status")),
    pytest.param("file-share", {"resource_id": "https://files.example.net/doc/example-one", "grantee": "guest@example.net"},
                 marks=pytest.mark.xfail(strict=True, reason="App does not project the file and share recipient")),
    pytest.param("permission-change", {"old_role": "reader", "new_role": "writer", "outcome": "failure"},
                 marks=pytest.mark.xfail(strict=True, reason="App does not project changed permission properties or result")),
    pytest.param("consent-grant", {"grantee": "service-example-reports", "granted_permission": "reports.read"},
                 marks=pytest.mark.xfail(strict=True, reason="App does not project consent target and granted scope")),
])
def test_unimplemented_evidence(name, expected):
    parsed = _read(_wire(name, "plain")) or {}
    assert {key: parsed.get(key) for key in expected} == expected


def test_malformed_and_oversized_wrappers_yield_no_observation():
    raw = _wire(BOUNDS["oversize_from"], "plain") + BOUNDS["pad"] * (MAX_TEXT + BOUNDS["over_limit"])
    oversized = (_base64(raw), quote(raw, safe=""))
    assert all(len(wire) > MAX_TEXT for wire in oversized)
    for wire in (*BOUNDS["malformed"], *oversized):
        assert _read(wire) is None
        assert _sample(wire)["recognised"] == 0
