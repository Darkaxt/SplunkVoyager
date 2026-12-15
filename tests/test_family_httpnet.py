"""Access and flow variants lose fields when their layout or aliases are not read."""
import unittest

from test_families import events, profile

from voyager import families
from voyager.sources.shape import detect_format, fields


def read(family, event):
    raw = event["_raw"]
    fmt = detect_format(raw)
    return family.parse(raw, fmt, fields(raw, fmt))[0]


class HttpNetworkTest(unittest.TestCase):
    def check_variants(self, name, filename, expected):
        fixture = events(filename)
        self.assertEqual(len(fixture), len(expected))
        family = families.get(name)
        for i, (event, want) in enumerate(zip(fixture, expected)):
            with self.subTest(fixture=filename, row=i + 1):
                got = read(family, event)
                self.assertEqual({key: got.get(key) for key in want}, want)
                self.assertTrue(family.recognised(got))
        self.assertEqual(profile(filename)[0]["family"]["name"], name)

    def test_an_application_request_record_reads_as_access(self):
        # shapes report 2026-12-11: an application's per-request JSON (method, path, status, params as key/value
        # pairs) read 59% as app audit records and 0% as access: "path" was no uri, and its params no query
        import json
        raw = json.dumps({"method": "GET", "path": "/api/v4/projects", "format": "json", "controller": "ProjectsAPI",
                          "action": "index", "status": 200, "time": "2026-12-01T10:00:00.000Z",
                          "params": [{"key": "search", "value": "a b"}, {"key": "id", "value": "7"}],
                          "remote_ip": "192.0.2.10", "username": "jdoe", "ua": "ExampleClient/1.0",
                          "correlation_id": "01ABCDEF", "db_count": 3})
        fam, got = families.read({"_raw": raw})
        self.assertEqual(fam.name if fam else None, "http")
        self.assertEqual({k: got.get(k) for k in ("method", "uri", "query", "status", "client_ip", "user",
                                                  "user_agent")},
                         {"method": "GET", "uri": "/api/v4/projects", "query": "search=a+b&id=7", "status": "200",
                          "client_ip": "192.0.2.10", "user": "jdoe", "user_agent": "ExampleClient/1.0"})

    def test_access_layouts(self):
        expected = [
            ("192.0.2.1", "GET", "/store", "200", "512", {"query": "q=1", "user": "jdoe"}),
            ("198.51.100.2", "POST", "/store", "201", "213", {"user_agent": "ExampleClient/1.0"}),
            ("192.0.2.3", "HEAD", "/store", "204", "0", {}),
            ("192.0.2.4", "GET", "/store", "200", "42", {"host": "web.example.org"}),
            ("192.0.2.5", "GET", "https://example.org/store", "200", "151", {"query": "q=2", "action": "TCP_MISS"}),
            ("192.0.2.6", "GET", "/store", "200", "512", {"query": "q=3", "bytes_in": "128"}),
            ("192.0.2.7", "GET", "/store", "200", "714", {}),
            ("192.0.2.8", "GET", "/store", "200", "618", {}),
            ("192.0.2.9", "POST", "/store", "201", "777", {"host": "web.example.org", "time": "1765255200"}),
            ("192.0.2.10", "GET", "/store", "200", "81", {"query": "q=4"}),
        ]
        keys = ("client_ip", "method", "uri", "status", "bytes_out")
        self.check_variants("http", "httpnet_access.log", [dict(zip(keys, row[:5]), **row[5]) for row in expected])

    def test_pipe_columns(self):
        # Pipe-separated access rows: the first address column is the client, the method column is followed by
        # the path, and the status is the column before the method (else the first status-like one after the path).
        self.check_variants("http", "http_pipe.log", [
            dict(client_ip="192.0.2.40", method="GET", uri="/portal/home", status="200"),
            dict(client_ip="198.51.100.41", method="POST", uri="/portal/api/items", query="id=7", status="404"),
        ])
        family = families.get("http")
        for raw in ("a|b|c|d|e|f|g", "t|192.0.2.1|GET|nopath|200|x|y", "t|x|200|GET|/p|1|2|3"):
            with self.subTest(raw=raw):
                self.assertFalse(family.recognised(read(family, {"_raw": raw})))

    def test_flow_layouts(self):
        expected = [
            {"dest_port": "443", "action": "accept", "rule": "42"},
            {"dest_port": "53", "protocol": "17", "rule": "allow-dns"},
            {"protocol": "dns", "src_port": "41003"},
            {"dest_port": "443", "src_port": "41004", "protocol": "6", "user": "jdoe"},
            {"action": "allowed", "user": "jdoe"},
            {"src_port": "41006", "dest_port": "443", "action": "accept"},
            {"src_port": "41007", "dest_port": "443", "bytes": "320"},
            {"src_port": "41008", "dest_port": "443", "action": "deny"},
            {"src_port": "41009", "dest_port": "443", "action": "allow"},
            {"action": "allow"},
            {"src_port": "41011", "dest_port": "443", "bytes": "17"},
            {"action": "connect", "dest_ip": "2001:db8::1"},
            {"domain": "example.org", "request_count": "15"},
        ]
        for i, want in enumerate(expected, 1):
            want["src_ip"] = f"2001:db8::{i}" if i in (6, 12) else f"192.0.2.{i}"
            if i not in (10, 12, 13):
                want["dest_ip"] = "198.51.100.1"
        self.check_variants("network", "httpnet_flow.log", expected)

    def test_session_flow_text(self):
        # Firewall session records: session created | closed <reason>: | denied, src/port->dst/port, then NAT and
        # policy columns; the first pair is the original flow.
        self.check_variants("network", "network_session.log", [
            dict(src_ip="192.0.2.10", src_port="51000", dest_ip="203.0.113.80", dest_port="443", action="allow"),
            dict(src_ip="192.0.2.10", dest_ip="203.0.113.80", dest_port="443", action="allow"),
            dict(src_ip="192.0.2.11", src_port="52000", dest_ip="203.0.113.81", dest_port="23", action="deny"),
        ])

    def test_existing_fixtures_keep_their_family_without_cross_recognition(self):
        for filename, owner in {
            "http_kv.log": "http", "http_combined.log": "http", "http_iis.log": "http",
            "win_kv.log": "windows", "win_xml.log": "windows", "win_classic.log": "windows",
            "firewall.log": "network", "unrelated.log": None,
        }.items():
            with self.subTest(fixture=filename):
                self.assertEqual(profile(filename)[0]["family"]["name"], owner)
                for name in ("http", "network"):
                    if name != owner:
                        family = families.get(name)
                        self.assertFalse(any(family.recognised(read(family, e)) for e in events(filename)))

    def test_non_access_status_and_non_network_endpoints(self):
        for name, raw in (
            ("http", '{"uri":"urn:example:object","status":"healthy"}'),
            ("network", 'connection from jdoe to asmith'),
            ("network", 'src=192.0.2.1 action=allow'),
        ):
            with self.subTest(family=name, raw=raw):
                family = families.get(name)
                self.assertFalse(family.recognised(read(family, {"_raw": raw})))

    def test_http_ignores_log_file_path_and_maps_response_status_and_time_dt(self):
        import json
        http = families.get("http")
        # Filebeat-wrapped JSON: log.file.path precedes uri and must NEVER hijack uri; numeric response fills status
        raw_fb = json.dumps({
            "log": {"file": {"path": "/var/log/proxy/access.log"}},
            "method": "GET",
            "uri": "/api/v2/items",
            "c_ip": "198.51.100.15",
            "response": 200,
            "bytes": "512",
            "time_dt": "2026-12-14T18:00:00Z",
        })
        got = read(http, {"_raw": raw_fb})
        self.assertTrue(http.recognised(got), got)
        self.assertEqual(got["uri"], "/api/v2/items")
        self.assertEqual(got["status"], "200")
        self.assertEqual(got["time"], "2026-12-14T18:00:00Z")

        # response_status alias fills status; non-numeric response text does NOT become status
        raw_rs = json.dumps({
            "method": "POST", "uri": "/login", "c_ip": "203.0.113.9",
            "response_status": "401", "response": "unauthorized",
        })
        got2 = read(http, {"_raw": raw_rs})
        self.assertEqual(got2["status"], "401")
        raw_txt = json.dumps({"method": "GET", "uri": "/health", "c_ip": "203.0.113.9", "response": "ok"})
        self.assertNotIn("status", read(http, {"_raw": raw_txt}))
