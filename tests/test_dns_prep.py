"""Module 2 probes: real family parsers and the existing shared record decoder."""
import json
from pathlib import Path

import pytest

from voyager.analyzers.anomalies import encoded
from voyager.families import Sampler, get, read, recognises
from voyager.families.base import decoded_records
from voyager.sources.shape import detect_format, fields

FIXTURES = Path(__file__).parent / "fixtures" / "dns"
RECORDS = json.loads((FIXTURES / "records.json").read_text(encoding="utf-8"))
ENCODED = json.loads((FIXTURES / "encoded.json").read_text(encoding="utf-8"))
ENCODINGS = ("plain", "base64", "url")


def raw_record(case, encoding):
    return RECORDS[case] if encoding == "plain" else ENCODED[case][encoding]


def parse_view(case, encoding, family="network"):
    raw = raw_record(case, encoding)
    views = list(decoded_records(raw))
    assert views == ([] if encoding == "plain" else [RECORDS[case]])
    view = views[0] if views else raw
    parser = get(family)
    fmt = detect_format(view)
    values, provenance, _ = parser.parse(view, fmt, fields(view, fmt))
    return parser, values, provenance


CASES = {
    "resolver-kv": dict(domain="xn--bcher-kva.example.com", dns_type="AAAA", src_ip="192.0.2.17",
                        dest_ip="192.0.2.53", dest_port="53", protocol="udp", time="2026-03-05T07:01:02Z"),
    "resolver-json": dict(domain="bücher.example.com", dns_type="AAAA", dns_rcode="NOERROR", protocol="udp",
                          src_ip="192.0.2.17", dest_ip="192.0.2.53", time="1772694063.125"),
    "resolver-typed": dict(domain="files.example.com", dns_type="A", dns_rcode="NOERROR", protocol="udp",
                           src_ip="192.0.2.17", dest_ip="192.0.2.53", time="2026-03-05T07:01:04Z"),
    "resolver-quoted-name": dict(domain="b%C3%BCcher.example.com", dns_type="AAAA", protocol="udp"),
    "firewall-deny": dict(src_ip="192.0.2.17", dest_ip="198.51.100.27", src_port="51020", dest_port="443",
                          protocol="tcp", action="deny", bytes="0", time="2026-03-05T07:01:06Z"),
    "flow-allow": dict(src_ip="192.0.2.17", dest_ip="198.51.100.27", src_port="51021", dest_port="443",
                       protocol="tcp", action="allow", bytes="923", src_bytes="192", dest_bytes="731",
                       src_packets="4", dest_packets="3", duration_ns="250000000", direction="outbound",
                       service="tls", time="2026-03-05T07:01:07Z"),
    "flow-state": dict(src_ip="192.0.2.17", dest_ip="198.51.100.27", src_port="51022", dest_port="443",
                       protocol="tcp", src_bytes="192", dest_bytes="731", src_payload_bytes="70",
                       dest_payload_bytes="302", src_packets="4", dest_packets="3", duration_seconds="0.25",
                       service="tls", conn_state="SF", conn_history="ShADadFf", time="1772694068.25"),
    "proxy-connect": dict(time="1772694069.500", client_ip="192.0.2.17", method="CONNECT",
                          uri="files.example.com:443", action="TCP_TUNNEL", status="200", bytes_out="1337"),
}


@pytest.mark.parametrize("encoding", ENCODINGS)
@pytest.mark.parametrize("case", CASES)
def test_family_fields_preserve_record_encoding_parity(case, encoding):
    family = "http" if case == "proxy-connect" else "network"
    parser, values, provenance = parse_view(case, encoding, family)
    assert parser.recognised(values)
    assert {key: values.get(key) for key in CASES[case]} == CASES[case]
    if encoding != "plain":
        _, plain, plain_provenance = parse_view(case, "plain", family)
        assert (values, provenance) == (plain, plain_provenance)
    if case == "flow-state":
        assert "action" not in values  # observed state is not a firewall policy decision
    if case == "firewall-deny":
        assert provenance["time"] == "text: envelope"


@pytest.mark.parametrize("encoding", ENCODINGS)
@pytest.mark.parametrize(("case", "family", "field", "expected"), [
    pytest.param("resolver-typed", "network", "dns_answers", (
        ("files.example.com", "CNAME", "edge.example.net", 45),
        ("edge.example.net", "A", "198.51.100.27", 30),
    ), marks=pytest.mark.xfail(strict=True, reason="Family scalar mapping cannot group DNS answer arrays")),
    pytest.param("resolver-json", "network", "dns_answer_values", ("edge.example.net", "2001:db8::23"),
                 marks=pytest.mark.xfail(strict=True, reason="Raw answer vectors have no grouped value/TTL reading")),
    pytest.param("resolver-quoted-name", "network", "domain", "bücher.example.com",
                 marks=pytest.mark.xfail(strict=True, reason="Record decoder does not normalize inline DNS names")),
    pytest.param("zeek-dns-tsv", "network", "domain", "xn--bcher-kva.example.com",
                 marks=pytest.mark.xfail(strict=True, reason="No DNS TSV reader bound to the producer column schema")),
    pytest.param("zeek-conn-tsv", "network", "conn_state", "SF",
                 marks=pytest.mark.xfail(strict=True, reason="No flow TSV reader bound to the producer column schema")),
    pytest.param("proxy-connect", "http", "dest_ip", "198.51.100.27",
                 marks=pytest.mark.xfail(strict=True, reason="HTTP native reader ignores upstream peer field")),
])
def test_known_extraction_gaps(case, family, field, expected, encoding):
    _, values, _ = parse_view(case, encoding, family)
    assert values.get(field) == expected


@pytest.mark.parametrize("encoding", ENCODINGS)
@pytest.mark.parametrize("case", ("resolver-kv", "resolver-json", "flow-state", "flow-allow", "firewall-deny",
                                  "proxy-connect"))
def test_shared_dispatch_recognises_and_counts_one_record(case, encoding):
    family = "http" if case == "proxy-connect" else "network"
    raw = raw_record(case, encoding)
    event = {"_raw": raw}
    parser, values = read(event, family)
    expected = read({"_raw": RECORDS[case]}, family)[1]
    assert recognises(event, family) == family
    assert parser.name == family and values == expected
    assert event["_raw"] == raw
    sampler = Sampler()
    fmt = detect_format(raw)
    sampler.add(raw, fmt, fields(raw, fmt))
    metrics = sampler.to_dict()[family]
    assert metrics["events"] == metrics["recognised"] == 1
    assert set(metrics["fill"].values()) == {1}


@pytest.mark.parametrize("keys", ("query=unrelated domain=real.example.com", "domain=real.example.com query=unrelated"))
def test_generic_flow_fields_do_not_override_explicit_domain(keys):
    raw = f"src=192.0.2.1 dst=192.0.2.2 proto=tcp {keys} duration=300 history=archived"
    _, values = read({"_raw": raw}, "network")
    assert values["domain"] == "real.example.com"
    assert not {"duration_seconds", "conn_history"} & values.keys()


def test_nested_metadata_cannot_invent_dns_recognition():
    raw = '{"src":"192.0.2.1","dst":"192.0.2.2","metadata":{"qtype_name":"other","rcode_name":"bogus"}}'
    assert read({"_raw": raw}, "network") == (None, None)


def test_service_only_flow_is_recognised_without_inventing_transport():
    raw = '{"source":{"ip":"192.0.2.1"},"destination":{"ip":"192.0.2.2"},"network":{"protocol":"tls"}}'
    parser, values = read({"_raw": raw}, "network")
    assert parser is get("network")
    assert values["service"] == "tls" and "protocol" not in values


def test_normalized_native_qtype_requires_native_endpoints():
    raw = "src=192.0.2.1 dst=192.0.2.2 qtype-name=other"
    assert read({"_raw": raw}, "network") == (None, None)


@pytest.mark.parametrize("keys", ("service=unrelated network.protocol=tls", "network.protocol=tls service=unrelated"))
def test_generic_service_cannot_shadow_explicit_application_protocol(keys):
    raw = f"src=192.0.2.1 dst=192.0.2.2 {keys}"
    parser, values = read({"_raw": raw}, "network")
    assert parser is get("network")
    assert values["service"] == "tls" and "protocol" not in values


@pytest.mark.parametrize("endpoints", ("src=192.0.2.1 dst=192.0.2.2", "id.orig_h=192.0.2.1 id.resp_h=192.0.2.2"))
@pytest.mark.parametrize("keys", ("ts=unknown timestamp=2026-01-01T00:00:00Z", "timestamp=2026-01-01T00:00:00Z ts=unknown"))
def test_invalid_native_timestamp_cannot_shadow_explicit_timestamp(endpoints, keys):
    _, values = read({"_raw": f"{endpoints} proto=tcp {keys}"}, "network")
    assert values["time"] == "2026-01-01T00:00:00Z"


@pytest.mark.parametrize("native_first", (False, True))
@pytest.mark.parametrize("same_pair", (False, True))
def test_native_fields_require_agreement_with_selected_endpoint_pair(native_first, same_pair):
    src, dst = ("192.0.2.1", "192.0.2.2") if same_pair else ("192.0.2.3", "192.0.2.4")
    generic = f"src={src} dst={dst}"
    native = "id.orig_h=192.0.2.1 id.resp_h=192.0.2.2"
    endpoints = f"{native} {generic}" if native_first else f"{generic} {native}"
    raw = (f"{endpoints} proto=udp ts=1772694063.125 event.duration=450000 duration=0.25 "
           "query=files.example.com qtype_name=A rcode_name=NOERROR conn_state=SF history=Dd")
    _, values = read({"_raw": raw}, "network")
    expected_pair = ("192.0.2.1", "192.0.2.2") if native_first else (src, dst)
    assert (values["src_ip"], values["dest_ip"]) == expected_pair
    assert values["duration_ns"] == "450000"
    native_fields = {"domain": "files.example.com", "dns_type": "A", "dns_rcode": "NOERROR",
                     "duration_seconds": "0.25", "conn_state": "SF", "conn_history": "Dd", "time": "1772694063.125"}
    assert {key: values[key] for key in native_fields if key in values} == (native_fields if same_pair else {})


def test_sampler_runs_one_decoder_walk_for_all_families(monkeypatch):
    calls = []
    original = encoded.views

    def counted(raw, **kwargs):
        calls.append(raw)
        return original(raw, **kwargs)

    monkeypatch.setattr(encoded, "views", counted)
    raw = ENCODED["flow-state"]["base64"].replace("base64:", "BASE64:", 1)
    fmt = detect_format(raw)
    sampler = Sampler()
    sampler.add(raw, fmt, fields(raw, fmt))
    assert sampler.to_dict()["network"]["recognised"] == 1
    assert calls == [raw]


def test_malformed_and_oversized_wrappers_do_not_yield_records():
    oversized = RECORDS["oversized-base64-prefix"] + RECORDS["oversized-base64-repeat"] * RECORDS[
        "oversized-base64-count"
    ]
    for raw in (RECORDS["malformed-base64"], RECORDS["malformed-url"], oversized):
        assert list(decoded_records(raw)) == []
        assert read({"_raw": raw}, "network") == (None, None)
        sampler = Sampler()
        fmt = detect_format(raw)
        sampler.add(raw, fmt, fields(raw, fmt))
        metrics = sampler.to_dict()["network"]
        assert (metrics["events"], metrics["recognised"]) == (1, 0)
