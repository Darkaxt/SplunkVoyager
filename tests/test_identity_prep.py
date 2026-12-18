"""Preparation only: exercise the existing family readers with the shared record decoder."""
import base64
import json
from pathlib import Path
from urllib.parse import quote

import pytest

from voyager.analyzers.anomalies.encoded import MAX_TEXT
from voyager.families.app import App
from voyager.families.base import decoded_records
from voyager.families.windows import Windows
from voyager.sources.shape import detect_format, fields

FIXTURE = Path(__file__).parent / "fixtures" / "identity"
EVENTS = json.loads((FIXTURE / "events.json").read_text(encoding="utf-8"))
ENCODED = json.loads((FIXTURE / "encoded.json").read_text(encoding="utf-8"))


def _wire(raw, encoding):
    if encoding == "base64":
        return "base64:" + base64.b64encode(raw.encode()).decode("ascii")
    if encoding == "url":
        return quote(raw, safe="")
    return raw


def _read(name, raw):
    # This is the intended existing-pass seam, not a second production reader or decoder.
    family = Windows() if name.isdecimal() or name == "authorize" else App()
    fmt = detect_format(raw)
    parsed, provenance, _ = family.parse(raw, fmt, tuple(fields(raw, fmt)))
    return parsed, provenance, family.recognised(parsed)


EXPECTED = {
    "4624": {"event_id": "4624", "target_account": "alice", "target_domain": "EXAMPLE",
             "subject_account": "svc-logon", "target_logon_id": "0x1234", "logon_type": "3",
             "src_ip": "192.0.2.10", "auth_package": "Kerberos"},
    "4625": {"event_id": "4625", "target_account": "alice", "status_code": "0xc000006d",
             "sub_status": "0xc000006a", "src_ip": "192.0.2.10"},
    "4648": {"event_id": "4648", "subject_account": "svc-build", "target_account": "alice",
             "target_server": "build.example.net", "src_ip": "192.0.2.11"},
    "4768": {"event_id": "4768", "target_account": "alice", "service": "krbtgt", "preauth_type": "2",
             "status_code": "0x0", "src_ip": "192.0.2.10"},
    "4769": {"event_id": "4769", "target_account": "alice@example.net", "service": "files.example.net",
             "transmitted_services": "gateway.example.net", "status_code": "0x0"},
    "4776": {"event_id": "4776", "target_account": "alice", "workstation": "client-01",
             "status_code": "0xc000006a", "auth_package": "Example_Credential_Validation"},
    "oidc": {"action": "user.authentication.sso", "user": "alice@example.net", "client_ip": "198.51.100.10",
             "session": "fixture-session-01", "time": "2026-10-20T08:00:00Z"},
    "push": {"action": "user.authentication.auth_via_mfa", "user": "alice@example.net", "error": "Push denied"},
    "otp": {"action": "user.authentication.verify", "user": "alice@example.net", "message": "OTP verified"},
    "refresh": {"action": "token.refresh", "session": "fixture-session-01", "client_ip": "203.0.113.10",
                "time": "2026-10-20T08:04:00Z"},
    "reuse": {"action": "session.reuse", "session": "fixture-session-01", "client_ip": "203.0.113.11"},
    "authorize": {"event_id": "4627", "target_account": "alice", "target_logon_id": "0x1234"},
}


@pytest.mark.parametrize("name", EVENTS)
@pytest.mark.parametrize("encoding", ("plain", "base64", "url"))
def test_shared_record_and_family_parity(name, encoding):
    raw = EVENTS[name]
    wire = raw if encoding == "plain" else ENCODED[name][encoding]
    assert wire == _wire(raw, encoding)
    # Encodings are fixture variants of one record, not independent observations.
    variants = [wire] if encoding == "plain" else list(decoded_records(wire))
    assert variants == [raw]
    actual, sources, recognised = _read(name, variants[0])
    if name not in EXPECTED:   # nested provider mappings are tracked separately below
        return
    assert recognised
    for key, value in EXPECTED[name].items():
        assert actual.get(key) == value, key
        assert sources.get(key), key


@pytest.mark.parametrize("metadata_first", (True, False))
def test_4776_auth_package_uses_native_event_data(metadata_first):
    winlog = {"event_id": 4776, "event_data": {"TargetUserName": "alice", "PackageName": "event-package"}}
    metadata = {"PackageName": "metadata-package"}
    event = {"metadata": metadata, "winlog": winlog} if metadata_first else {"winlog": winlog, "metadata": metadata}
    actual, sources, recognised = _read("4776", json.dumps(event))
    assert recognised
    assert actual.get("auth_package") == "event-package"
    assert sources.get("auth_package") == "winlog.event_data.PackageName"


def test_4776_does_not_use_package_metadata_when_native_value_is_missing():
    event = {"metadata": {"PackageName": "metadata-package"},
             "winlog": {"event_id": 4776, "event_data": {"TargetUserName": "alice"}}}
    actual, sources, recognised = _read("4776", json.dumps(event))
    assert recognised
    assert "auth_package" not in actual
    assert "auth_package" not in sources


@pytest.mark.parametrize(("raw", "expected", "source"), [
    ("EventCode=4776 TargetUserName=alice PackageName=flat-package", "flat-package", "PackageName"),
    ("EventCode=4776 TargetUserName=alice PackageName=flat-package AuthenticationPackageName=existing",
     "existing", "AuthenticationPackageName"),
    ("EventCode=4624 TargetUserName=alice PackageName=flat-package", None, None),
    (json.dumps({"event_id": 4776, "PackageName": "flat-package", "event_data": {
        "TargetUserName": "alice", "PackageName": "native-package"}}), "native-package", "event_data.PackageName"),
])
def test_native_package_mapping_controls(raw, expected, source):
    actual, sources, recognised = _read("4776", raw)
    assert recognised
    assert actual.get("auth_package") == expected
    assert sources.get("auth_package") == source


@pytest.mark.parametrize(("name", "expected"), [
    pytest.param("saml", {"user": "alice@example.net", "client_ip": "198.51.100.10",
                         "action": "user.authentication.sso", "time": "2026-10-20T08:01:00Z",
                         "target_account": "app-alice@example.net", "device": "browser",
                         "session": "fixture-session-02", "outcome": "FAILURE", "failure_reason": "account not assigned"},
                 marks=pytest.mark.xfail(strict=True, reason="App sign-in only projects flat audit records")),
    pytest.param("oidc", {"auth_protocol": "OIDC", "application": "portal.example.net"},
                 marks=pytest.mark.xfail(strict=True, reason="App has no identity protocol or relying-party columns")),
    pytest.param("push", {"auth_factor": "push", "mfa_result": "deny"},
                 marks=pytest.mark.xfail(strict=True, reason="App retains message but no typed MFA factor or result")),
    pytest.param("refresh", {"token_id": "fixture-token-01", "mfa_result": "not_required"},
                 marks=pytest.mark.xfail(strict=True, reason="App lacks token identity and MFA policy outcome")),
    pytest.param("reuse", {"on_behalf_of": "bob@example.net", "service_principal": "svc-api@example.net"},
                 marks=pytest.mark.xfail(strict=True, reason="App has no delegation or service-principal fields")),
    pytest.param("authorize", {"groups": "example-auditors"},
                 marks=pytest.mark.xfail(strict=True, reason="Windows does not extract assigned session groups")),
])
def test_unimplemented_identity_fields(name, expected):
    actual, _, _ = _read(name, EVENTS[name])
    assert {key: actual.get(key) for key in expected} == expected


@pytest.mark.parametrize("name", [
    pytest.param("4624", marks=pytest.mark.xfail(strict=True, reason="Windows only decodes endpoint XML directly")),
    pytest.param("oidc", marks=pytest.mark.xfail(strict=True, reason="App does not decode general sign-in JSON directly")),
])
def test_direct_family_entry_point_encoding_gap(name):
    raw = EVENTS[name]
    assert [_read(name, _wire(raw, form)) for form in ("base64", "url")] == [_read(name, raw)] * 2


def test_malformed_records_are_rejected_but_long_records_decode():
    malformed = (FIXTURE / "malformed.txt").read_text(encoding="utf-8").splitlines()
    for wire in malformed:
        assert list(decoded_records(wire)) == []
        assert not _read("oidc", wire)[2]
    large = json.loads((FIXTURE / "large.json").read_text(encoding="utf-8"))
    for encoding in ("base64", "url"):
        wire = _wire(EVENTS[large["event"]] + large["pad"] * (MAX_TEXT + large["over_limit"]), encoding)
        assert len(wire) > MAX_TEXT
        assert list(decoded_records(wire)) == [EVENTS[large["event"]].strip()]
