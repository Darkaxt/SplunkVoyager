"""Tests for declarative family definitions loader, schema validation, and Http pilot."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from voyager.families.base import Family  # noqa: E402
from voyager.families.definitions import (  # noqa: E402
    DEFAULT_DEFS_DIR,
    MAX_REGEX_LEN,
    DefinitionError,
    build_family,
    load_definition,
    load_definitions,
)
from voyager.sources.shape import detect_format, fields as shape_fields  # noqa: E402


def _minimal_def(**overrides) -> dict:
    base = {
        "id": "demo",
        "version": 1,
        "family": "demo",
        "layer": "baseline",
        "priority": 0,
        "signatures": [{"pattern": r"\bDEMO\b"}],
        "fields": ["time", "uri", "method"],
        "identity_fields": [],
        "aliases": {"uri": ["uri"], "method": ["method"]},
        "recognised": {"all_of": ["uri", "method"]},
    }
    base.update(overrides)
    return base


class DefinitionValidationTest(unittest.TestCase):
    def test_valid_minimal_definition_builds_family(self):
        fam = build_family(_minimal_def())
        self.assertIsInstance(fam, Family)
        self.assertEqual(fam.name, "demo")
        self.assertEqual(fam.version, 1)
        raw = "method=GET uri=/health"
        fmt = detect_format(raw)
        f, src, unmapped = fam.parse(raw, fmt, tuple(shape_fields(raw, fmt)))
        self.assertEqual(f, {"method": "GET", "uri": "/health"})
        self.assertTrue(fam.recognised(f))
        self.assertEqual(unmapped, ())

    def test_unknown_top_level_field_rejected(self):
        data = _minimal_def(unexpected_key="nope")
        with self.assertRaises(DefinitionError):
            build_family(data)

    def test_unknown_nested_fields_rejected(self):
        with self.assertRaises(DefinitionError):
            build_family(_minimal_def(signatures=[{"pattern": "x", "extra": 1}]))
        with self.assertRaises(DefinitionError):
            build_family(_minimal_def(recognised={"all_of": ["uri"], "bogus": True}))
        with self.assertRaises(DefinitionError):
            build_family(_minimal_def(text_readers=[{"label": "r", "pattern": "(?P<uri>/\\S+)", "bogus": 1}]))
        with self.assertRaises(DefinitionError):
            build_family(_minimal_def(facts=[{
                "subject_kind": "ip",
                "subject_field": "uri",
                "relation": "r",
                "object_kind": "domain",
                "object_field": "method",
                "bogus": 1,
            }]))

    def test_missing_required_fields_rejected(self):
        for key in ("id", "version", "family", "layer", "fields", "recognised"):
            data = _minimal_def()
            del data[key]
            with self.subTest(missing=key):
                with self.assertRaises(DefinitionError):
                    build_family(data)

    def test_invalid_layer_rejected(self):
        with self.assertRaises(DefinitionError):
            build_family(_minimal_def(layer="custom"))

    def test_regex_size_guard_and_syntax_check(self):
        too_long = "a" * (MAX_REGEX_LEN + 1)
        with self.assertRaises(DefinitionError):
            build_family(_minimal_def(signatures=[{"pattern": too_long}]))
        with self.assertRaises(DefinitionError):
            build_family(_minimal_def(signatures=[{"pattern": "[unclosed"}]))
        with self.assertRaises(DefinitionError):
            build_family(_minimal_def(recognised={"all_of": ["uri"], "matches": {"uri": too_long}}))

    def test_unknown_helper_rejected(self):
        with self.assertRaises(DefinitionError):
            build_family(_minimal_def(text_readers=[{"label": "x", "helper": "nonexistent_helper"}]))
        with self.assertRaises(DefinitionError):
            build_family(_minimal_def(post_parse_helpers=["nonexistent_post_helper"]))

    def test_invalid_json_file_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "bad.json"
            p.write_text("{not json", encoding="utf-8")
            with self.assertRaises(DefinitionError):
                load_definition(p)

    def test_extra_dir_adds_and_overrides_baseline(self):
        with tempfile.TemporaryDirectory() as base_dir, tempfile.TemporaryDirectory() as extra_dir:
            (Path(base_dir) / "alpha.json").write_text(
                json.dumps(_minimal_def(id="alpha", family="alpha", version=1)),
                encoding="utf-8",
            )
            (Path(extra_dir) / "alpha_override.json").write_text(
                json.dumps(_minimal_def(id="alpha-env", family="alpha", layer="environment", version=2)),
                encoding="utf-8",
            )
            (Path(extra_dir) / "beta.json").write_text(
                json.dumps(_minimal_def(id="beta-env", family="beta", layer="environment", version=1)),
                encoding="utf-8",
            )
            loaded = load_definitions(base_dir=Path(base_dir), extra_dir=Path(extra_dir))
            self.assertEqual(set(loaded), {"alpha", "beta"})
            self.assertEqual(loaded["alpha"].version, 2)
            self.assertEqual(loaded["beta"].version, 1)

    def test_baseline_http_definition_loads(self):
        loaded = load_definitions(base_dir=DEFAULT_DEFS_DIR)
        self.assertIn("http", loaded)
        self.assertEqual(loaded["http"].version, 5)

    def test_undeclared_fields_in_aliases_captures_helpers_recognised_and_facts_rejected(self):
        # Undeclared alias target
        with self.assertRaises(DefinitionError):
            build_family(_minimal_def(aliases={"uri": ["uri"], "undeclared": ["x"]}))
        # Undeclared identity field
        with self.assertRaises(DefinitionError):
            build_family(_minimal_def(identity_fields=["undeclared"]))
        # Undeclared named regex capture
        with self.assertRaises(DefinitionError):
            build_family(_minimal_def(text_readers=[{"label": "r", "pattern": r"(?P<undeclared>\S+)"}]))
        # split_query requires both the target capture and 'query' to be declared
        with self.assertRaises(DefinitionError):
            build_family(_minimal_def(text_readers=[{
                "label": "r",
                "pattern": r"(?P<uri>\S+)",
                "split_query": "uri",
            }]))
        # require_ip must reference a declared capture field
        with self.assertRaises(DefinitionError):
            build_family(_minimal_def(text_readers=[{
                "label": "r",
                "pattern": r"(?P<uri>\S+)",
                "require_ip": ["client_ip"],
            }]))
        # Text helper emitting undeclared fields
        with self.assertRaises(DefinitionError):
            build_family(_minimal_def(text_readers=[{"label": "r", "helper": "http_pipe_access"}]))
        # Post-parse helper emitting undeclared fields
        with self.assertRaises(DefinitionError):
            build_family(_minimal_def(post_parse_helpers=["http_response_status"]))
        # Undeclared field in recognised
        with self.assertRaises(DefinitionError):
            build_family(_minimal_def(recognised={"all_of": ["undeclared"]}))
        with self.assertRaises(DefinitionError):
            build_family(_minimal_def(recognised={"matches": {"undeclared": "^x$"}}))
        # Undeclared field in facts
        with self.assertRaises(DefinitionError):
            build_family(_minimal_def(facts=[{
                "subject_kind": "ip",
                "subject_field": "undeclared",
                "relation": "r",
                "object_kind": "domain",
                "object_field": "uri",
            }]))

    def test_vacuous_recognised_rules_rejected(self):
        with self.assertRaises(DefinitionError):
            build_family(_minimal_def(recognised={"all_of": []}))
        with self.assertRaises(DefinitionError):
            build_family(_minimal_def(recognised={"any_of": []}))

    def test_invalid_override_in_extra_dir_rejected(self):
        with tempfile.TemporaryDirectory() as base_dir, tempfile.TemporaryDirectory() as extra_dir:
            (Path(base_dir) / "alpha.json").write_text(
                json.dumps(_minimal_def(id="alpha", family="alpha", version=1)),
                encoding="utf-8",
            )
            (Path(extra_dir) / "alpha_bad.json").write_text(
                json.dumps(_minimal_def(id="alpha-env", family="alpha", layer="environment",
                                        aliases={"uri": ["uri"], "extra_key": ["x"]})),
                encoding="utf-8",
            )
            with self.assertRaises(DefinitionError):
                load_definitions(base_dir=Path(base_dir), extra_dir=Path(extra_dir))


class HttpDefinitionBehaviorTest(unittest.TestCase):
    def test_definition_built_http_parses_all_renderings_and_facts(self):
        from voyager import families

        http = families.get("http")
        self.assertIsNotNone(http)
        self.assertEqual(http.version, 5)

        cases = [
            (
                'method=POST uri=/api/login status=200 client_ip=198.51.100.10 host=app.example.com user=jdoe',
                {"method": "POST", "uri": "/api/login", "status": "200", "client_ip": "198.51.100.10",
                 "host": "app.example.com", "user": "jdoe"},
                True,
                [("ip", "198.51.100.10", "requested", "domain", "app.example.com"),
                 ("account", "jdoe", "used-from", "ip", "198.51.100.10")],
            ),
            (
                '{"request":"GET /items?a=1 HTTP/1.1","response":"200","client_ip":"192.0.2.5"}',
                {"method": "GET", "uri": "/items", "query": "a=1", "status": "200", "client_ip": "192.0.2.5"},
                True,
                [],
            ),
            (
                '{"uri":"/search","method":"GET","params":[{"key":"q","value":"test"},{"key":"p","value":"2"}]}',
                {"uri": "/search", "method": "GET", "query": "q=test&p=2"},
                True,
                [],
            ),
            (
                '{"log.file.path":"/var/log/app.log","file.path":"/tmp/x","status":"200"}',
                {"status": "200"},
                False,
                [],
            ),
            (
                '2026-04-01 10:00:00 192.0.2.1 GET /index.html q=1 443 jdoe 198.51.100.2 Mozilla/5.0 - 200 0 0 0 512 128',
                {"time": "2026-04-01 10:00:00", "method": "GET", "uri": "/index.html", "query": "q=1",
                 "user": "jdoe", "client_ip": "198.51.100.2", "user_agent": "Mozilla/5.0",
                 "status": "200", "bytes_out": "512", "bytes_in": "128"},
                True,
                [("account", "jdoe", "used-from", "ip", "198.51.100.2")],
            ),
            (
                '1700000000.123 50 198.51.100.3 TCP_MISS/200 1024 GET http://app.example.com/a?b=1 jdoe',
                {"time": "1700000000.123", "client_ip": "198.51.100.3", "action": "TCP_MISS", "status": "200",
                 "bytes_out": "1024", "method": "GET", "uri": "http://app.example.com/a", "query": "b=1",
                 "user": "jdoe"},
                True,
                [("account", "jdoe", "used-from", "ip", "198.51.100.3")],
            ),
            (
                '2026-04-01\t10:00:00\tsrv\t198.51.100.4\t-\t200\t512\t-\tGET\t/tab?k=v\tMozilla',
                {"time": "2026-04-01 10:00:00", "client_ip": "198.51.100.4", "status": "200",
                 "bytes_out": "512", "method": "GET", "uri": "/tab", "query": "k=v"},
                True,
                [],
            ),
            (
                '2026-04-01|198.51.100.5|200|GET|/pipe/path?x=1|agent,with,commas',
                {"client_ip": "198.51.100.5", "status": "200", "method": "GET", "uri": "/pipe/path", "query": "x=1"},
                True,
                [],
            ),
            (
                '198.51.100.6 - alice [01/Apr/2026:10:00:00 +0000] "GET /clf?z=9 HTTP/1.1" 200 123 "https://ref.example" "UA/1"',
                {"method": "GET", "uri": "/clf", "query": "z=9", "time": "01/Apr/2026:10:00:00 +0000",
                 "status": "200", "bytes_out": "123", "client_ip": "198.51.100.6", "user": "alice",
                 "referrer": "https://ref.example", "user_agent": "UA/1"},
                True,
                [("account", "alice", "used-from", "ip", "198.51.100.6")],
            ),
        ]
        for idx, (raw, expected_fields, expected_ok, expected_facts) in enumerate(cases):
            fmt = detect_format(raw)
            pairs = tuple(shape_fields(raw, fmt))
            f, _, _ = http.parse(raw, fmt, pairs)
            with self.subTest(case=idx):
                self.assertEqual(f, expected_fields)
                self.assertEqual(http.recognised(f), expected_ok)
                self.assertEqual(http.facts(f), expected_facts)


if __name__ == "__main__":
    unittest.main()
