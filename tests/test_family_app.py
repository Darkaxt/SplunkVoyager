"""V6: application log fields, selection, and false-positive regressions."""
import unittest

from test_families import FIX, events, families, profile
from voyager.sources.shape import detect_format, fields


class AppTest(unittest.TestCase):
    def parse(self, raw):
        fmt = detect_format(raw)
        return families.get("app").parse(raw, fmt, fields(raw, fmt))[0]

    def check_fixture(self, name, expected):
        rows = events(name)
        self.assertEqual(len(rows), len(expected))
        for i, (row, want) in enumerate(zip(rows, expected)):
            with self.subTest(fixture=name, event=i):
                got = self.parse(row["_raw"])
                self.assertTrue(families.get("app").recognised(got), got)
                self.assertEqual({key: got.get(key) for key in want}, want)
        result, _ = profile(name)
        self.assertEqual(families.choose(result["families"])["name"], "app")

    def test_text_headers_and_embedded_context(self):
        self.check_fixture("app_text.log", [
            dict(time="2026-12-09 10:00:00,123", level="INFO", thread="worker-7", component="com.example.Cache",
                 message="Ready user=jdoe IP=192.0.2.9 session=s42", user="jdoe", client_ip="192.0.2.9", session="s42"),
            dict(time="2026-12-09 10:00:01,234", level="WARNING", component="example.jobs", message="Waiting for work"),
            dict(time="2026-12-09 10:00:02.345 +00:00", level="ERROR", message="Could not update https://example.org/items",
                 url="https://example.org/items"),
            dict(time="2026-12-09 10:00:03,456", level="INFO", thread="worker-8", component="com.example.Queue",
                 user="svc_web@example.org", message='received <item status="ok"/>'),
            dict(time="2026-12-09 10:00:04", level="INFO", component="Queue", thread="main", message="Processing batch"),
            dict(time="2026-12-09 10:00:05", level="INFO", thread="http-worker", message="Remote call"),
            dict(time="2026-12-09 10:00:06,123", level="INFO", thread="queue worker 9", component="com.example.Remote",
                 message="fetch completed"),
            dict(time="2026-12-09 10:00:07,123", level="INFO", user="jdoe", client_ip="192.0.2.11",
                 message='action "Signed in", user uid "jdoe", IP=192.0.2.11'),
            dict(time="2026-12-09 10:00:08,123", level="INFO", thread="129", client_ip="192.0.2.30",
                 url="https://example.org/signin", message="Service request\t192.0.2.30\thttps://example.org/signin"),
        ])

    def test_structured_json_xml_and_serilog(self):
        self.check_fixture("app_structured.log", [
            dict(time="2026-12-09T10:00:00Z", level="INFO", component="example.jobs", thread="worker-1",
                 message="Started User: asmith", user="asmith", client_ip="198.51.100.8"),
            dict(time="2026-12-09T10:00:01Z", level="ERROR", component="Example.Server", message="Could not save",
                 error="System.InvalidOperationException"),
            dict(time="2026-12-09T10:00:02Z", level="WARNING", thread="41", message="Storage low"),
        ])

    def test_stack_trace_keeps_message_and_class(self):
        self.check_fixture("app_stack.log", [
            dict(time="2026-12-09 10:00:00,123", level="ERROR", thread="worker-7", component="com.example.Cache",
                 message="Refresh failed", error="java.lang.IllegalStateException"),
            dict(level="ERROR", component="example.jobs", message="Job failed", error="ValueError"),
        ])

    def test_level_must_be_valid_and_in_header(self):
        for raw in ('{"level":2,"message":"Some record"}', 'level=INFO',
                    '2026-12-09 10:00:00 words about ERROR here', '2026-12-09 10:00:00 note: INFO is a word'):
            with self.subTest(raw=raw):
                self.assertFalse(families.get("app").recognised(self.parse(raw)))

    def test_other_fixture_family_is_unchanged(self):
        for pattern, expected in (("http_*.log", "http"), ("win_*.log", "windows"),
                                  ("firewall.log", "network"), ("unrelated.log", None)):
            for path in FIX.glob(pattern):
                with self.subTest(fixture=path.name):
                    for row in events(path.name):
                        self.assertFalse(families.get("app").recognised(self.parse(row["_raw"])))
                    result, _ = profile(path.name)
                    self.assertEqual(result["family"]["name"], expected)
