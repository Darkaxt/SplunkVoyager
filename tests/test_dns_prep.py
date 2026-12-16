"""Module 2 probes: real family parsers and the existing shared record decoder."""
import json
from pathlib import Path

import pytest

from voyager.families import get, read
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


@pytest.mark.xfail(strict=True, reason="Family read() only parses the original record; module wiring is pending")
def test_public_family_reader_dispatches_shared_decoded_view():
    _, values = read({"_raw": ENCODED["resolver-kv"]["base64"]}, "network")
    assert values and values.get("domain") == "xn--bcher-kva.example.com"


def test_malformed_and_oversized_wrappers_do_not_yield_records():
    oversized = RECORDS["oversized-base64-prefix"] + RECORDS["oversized-base64-repeat"] * RECORDS[
        "oversized-base64-count"
    ]
    for raw in (RECORDS["malformed-base64"], RECORDS["malformed-url"], oversized):
        assert list(decoded_records(raw)) == []
        assert read({"_raw": raw}, "network") == (None, None)
