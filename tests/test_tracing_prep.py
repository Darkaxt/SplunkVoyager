"""Synthetic transaction input coverage; no join engine or live sources."""
import base64
import json
from pathlib import Path
from urllib.parse import quote

import pytest

from voyager.families import read

FIXTURE = Path(__file__).parent / "fixtures" / "tracing"
RECORDS = json.loads((FIXTURE / "records.json").read_text(encoding="utf-8"))
ENCODED = json.loads((FIXTURE / "encoded.json").read_text(encoding="utf-8"))
TRACE = "00000000000000004bf92f3577b34da6"
PARENT = "00f067aa0ba902b7"
APP = "00f067aa0ba902b8"
BACKEND = "00f067aa0ba902b9"
EXPECTED = {
    "proxy": dict(trace_id=TRACE, remote_span_id=PARENT, trace_flags=1, tracestate_keys=("example", "other"),
                  request_id="req-A471", correlation_id="case-12"),
    "app": dict(trace_id=TRACE, span_id=APP, parent_span_id=PARENT, remote_span_id=PARENT, trace_flags=1,
                request_id="req-A471", correlation_id="case-12", session_ref="masked-session"),
    "backend": dict(trace_id=TRACE, span_id=BACKEND, transaction_id=APP, request_id="req-A471"),
    "b3-single": dict(trace_id=TRACE, remote_span_id=APP, remote_parent_span_id=PARENT, trace_flags=1,
                      request_id="req-A471"),
    "b3-multi": dict(trace_id=TRACE, remote_span_id=APP, remote_parent_span_id=PARENT, trace_flags=1),
    "access-column": dict(request_id="req-A471"),
}


def wire(case, encoding):
    return RECORDS[case] if encoding == "plain" else ENCODED[case][encoding]


@pytest.mark.parametrize("encoding", ("plain", "base64", "url"))
@pytest.mark.parametrize("case", EXPECTED)
def test_source_identifier_roles_and_encoding_parity(case, encoding):
    from voyager.families.trace_ids import read_trace_ids

    raw = wire(case, encoding)
    actual = read_trace_ids(raw, access_request_id_column=case == "access-column",
                            mask_session=lambda value: "masked-session" if value == "session-fixture-7" else "unexpected")
    assert actual == EXPECTED[case]
    assert "session-fixture-7" not in repr(actual)


def test_invalid_or_conflicting_context_cannot_create_join_keys():
    from voyager.families.trace_ids import read_trace_ids

    for header in (f"00-{'0' * 32}-{PARENT}-01", f"00-{TRACE}-{'0' * 16}-01", f"ff-{TRACE}-{PARENT}-01",
                   f"00-{TRACE}-{PARENT}-01-extra", f"00-{TRACE.upper()}-{PARENT}-01", "broken"):
        assert read_trace_ids(f"traceparent={header}") == {}
    assert read_trace_ids(f"traceparent=02-{TRACE}-{PARENT}-03-future") == {
        "trace_id": TRACE, "remote_span_id": PARENT, "trace_flags": 3,
    }
    assert read_trace_ids(f"traceparent=00-{TRACE}-{PARENT}-01 tracestate=example=one,example=two") == {
        "trace_id": TRACE, "remote_span_id": PARENT, "trace_flags": 1,
    }
    assert read_trace_ids(f"b3=1 X-B3-TraceId={TRACE} X-B3-SpanId={PARENT}") == {}
    assert read_trace_ids(f"b3={'0' * 16}-{PARENT}") == {}
    assert read_trace_ids(f"b3={TRACE}-{PARENT}-1-{'0' * 16}") == {}
    assert read_trace_ids(f"traceparent=00-{TRACE}-{PARENT}-01 trace_id={'a' * 32} request_id=req-A471") == {
        "request_id": "req-A471",
    }
    assert read_trace_ids(f"trace_id={TRACE} traceparent=00-{TRACE}-{PARENT}-01 span_id={APP} parent_span_id={BACKEND}") == {
        "trace_id": TRACE, "span_id": APP,
    }
    assert read_trace_ids("request_id=req-A471 X-Request-ID=req-a471") == {}


def test_wrapper_metadata_untrusted_columns_and_bad_wrappers_are_ignored():
    from voyager.analyzers.anomalies.encoded import MAX_TEXT
    from voyager.families.trace_ids import read_trace_ids

    assert read_trace_ids('{"metadata":{"trace_id":"' + TRACE + '","request_id":"req-A471"}}') == {}
    assert read_trace_ids('{"request_id":"a","request_id":"b"}') == {}
    assert read_trace_ids(RECORDS["app"])["trace_id"] == TRACE
    assert "session_ref" not in read_trace_ids(RECORDS["app"])
    assert read_trace_ids(RECORDS["access-column"]) == {}
    for value in (RECORDS["malformed"], "base64:" + "YWJj" * (MAX_TEXT // 4 + 1)):
        assert read_trace_ids(value) == {}


@pytest.mark.parametrize("encoding", ("plain", "base64", "url"))
def test_b3_context_must_come_from_one_carrier(encoding):
    from voyager.families.trace_ids import read_trace_ids

    def parse(record):
        text = json.dumps(record)
        if encoding == "base64":
            text = "base64:" + base64.b64encode(text.encode()).decode()
        elif encoding == "url":
            text = quote(text, safe="")
        return read_trace_ids(text)

    trace = {"x-b3-traceid": TRACE}
    span = {"x-b3-spanid": PARENT}
    assert parse({"headers": trace, "request": {"headers": span}}) == {}
    complete = trace | span
    good = parse({"headers": complete})
    assert good["remote_span_id"] == PARENT
    assert parse({"headers": complete, "request": {"headers": complete}}) == good
    assert parse({"headers": complete, "request": {"headers": trace | {"x-b3-spanid": APP}}}) == {}


def test_prose_and_batch_wrappers_do_not_supply_request_ids():
    from voyager.families.trace_ids import read_trace_ids

    for text in ('finished the request request_id=example', 'message="unfinished request_id=example',
                 '{"request_id":"wrapper","Records":[{"request_id":"child"}]}'):
        assert read_trace_ids(text) == {}
    assert read_trace_ids('message="request finished" request_id=example') == {"request_id": "example"}


def test_zero_placeholders_are_not_join_keys_or_masked():
    from voyager.families.trace_ids import read_trace_ids

    observed = []
    raw = "request_id=0000000000000000 correlation_id=00000000-0000-0000-0000-000000000000 session_id=0"
    assert read_trace_ids(raw, mask_session=observed.append) == {}
    assert observed == []


@pytest.mark.parametrize("encoding", ("plain", "base64", "url"))
@pytest.mark.parametrize(("case", "family", "expect"), (
    ("proxy", "http", {"uri": "/items", "method": "GET", "status": "200"}),
    ("access-column", "http", {"uri": "/items", "method": "GET", "status": "200"}),
    ("app", "app", {"level": "INFO", "message": "request finished"}),
    ("backend", "app", {"level": "INFO", "message": "operation finished"}),
))
def test_unchanged_family_context(case, family, expect, encoding):
    parser, event = read({"_raw": wire(case, encoding)}, family)
    assert parser.name == family
    assert {key: event.get(key) for key in expect} == expect


@pytest.mark.parametrize("encoding", ("plain", "base64", "url"))
@pytest.mark.parametrize(("case", "family", "key", "value"), (
    pytest.param("app", "app", "trace_id", TRACE, marks=pytest.mark.xfail(strict=True, reason="App does not project trace IDs")),
    pytest.param("proxy", "http", "duration_ms", "18", marks=pytest.mark.xfail(strict=True, reason="HTTP does not project latency")),
    pytest.param("access-column", "http", "request_id", "req-A471",
                 marks=pytest.mark.xfail(strict=True, reason="HTTP reader has no trusted request-id column layout")),
    pytest.param("backend", "app", "operation", "select",
                 marks=pytest.mark.xfail(strict=True, reason="App does not project backend operation kind")),
))
def test_family_wiring_gaps(case, family, key, value, encoding):
    _, event = read({"_raw": wire(case, encoding)}, family)
    assert event and event.get(key) == value
