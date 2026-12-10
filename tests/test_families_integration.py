"""Stage 10.2 (V1, V6 choice, V8): syslog envelopes read like the bare payload, the app family ranks last, and the
facts of family-recognised events go into graph.db. Every fixture is invented (documentation addresses)."""
import collections
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from test_families import events, parsed  # noqa: E402
from voyager import families  # noqa: E402
from voyager.families.envelope import envelope  # noqa: E402
from voyager.sources.shape import Profile, detect_format, fields  # noqa: E402

RELAY_5424 = ('Dec  9 10:00:00 192.0.2.10 1 2026-12-09T10:00:00.000Z relay01.example.org web 4242 - '
              '[meta sequenceId="7" note="a]b"] ')
BSD_3164 = "<134>Dec  9 10:00:00 web01 nginx[311]: "
ISO_3164 = "2026-12-09T10:00:00+01:00 web01 sshd[99]: "


def wrapped(prefix, name, i=0):
    return prefix + events(name)[i]["_raw"]


class EnvelopeTest(unittest.TestCase):
    """V1: a family reads the payload of a syslog envelope as it reads the bare payload."""

    def test_header_and_payload(self):
        payload, head = envelope(RELAY_5424 + "hello world")
        self.assertEqual(payload, "hello world")
        self.assertEqual(head["host"], "relay01.example.org")
        self.assertEqual(head["program"], "web")
        self.assertEqual(head["pid"], "4242")
        self.assertEqual(head["time"], "2026-12-09T10:00:00.000Z")
        payload, head = envelope(BSD_3164 + "GET / done")
        self.assertEqual((payload, head["host"], head["program"], head["pid"]), ("GET / done", "web01", "nginx", "311"))
        payload, head = envelope(ISO_3164 + "Accepted password")
        self.assertEqual((payload, head["program"]), ("Accepted password", "sshd"))

    def test_relay_date_host_and_address_before_5424(self):
        payload, head = envelope("Dec  9 relay01.example.org 192.0.2.20 1 2026-12-09T10:00:00.123Z app01 web - - - "
                                 "hello world")
        self.assertEqual((payload, head["host"], head["program"]), ("hello world", "app01", "web"))

    def test_relay_address_only_before_5424(self):
        payload, head = envelope("192.0.2.20 1 2026-12-09T10:00:00.123Z app01 auditd - - - type=USER_LOGIN msg=x")
        self.assertEqual((payload, head["host"], head["program"]), ("type=USER_LOGIN msg=x", "app01", "auditd"))

    def test_5424_without_version_when_the_message_has_its_own_time(self):
        payload, head = envelope("2026-12-09T10:00:00.123Z hv01 Hostd 2099 - 2026-12-09T10:00:00.120Z info x")
        self.assertEqual((payload, head["host"], head["program"]), ("2026-12-09T10:00:00.120Z info x", "hv01",
                                                                    "Hostd"))
        self.assertIsNone(envelope("2026-12-09T10:00:00Z a b c d e f g 2026-12-09T10:00:00Z x")[1])

    def test_3164_time_and_host_before_a_level_and_program(self):
        payload, head = envelope("Dec  9 10:00:03 hv01.example.org info hostd[2099]: [x sub=y] Task done")
        self.assertEqual((payload, head["host"], head["time"]),
                         ("info hostd[2099]: [x sub=y] Task done", "hv01.example.org", "Dec  9 10:00:03"))

    def test_no_envelope(self):
        for raw in ("plain text line", events("http_combined.log")[0]["_raw"], events("win_kv.log")[0]["_raw"],
                    '{"a": 1}'):
            self.assertIsNone(envelope(raw)[1], raw)

    def test_relay_twice(self):
        payload, head = envelope(RELAY_5424 + BSD_3164 + "inner text")
        self.assertEqual(payload, "inner text")
        self.assertEqual(head["program"], "nginx")          # the innermost header names the writer

    def test_families_read_wrapped_like_bare(self):
        for name in ("http_combined.log", "win_kv.log", "firewall.log"):
            bare_fam, bare = parsed(name)
            for prefix in (RELAY_5424, BSD_3164, ISO_3164):
                with self.subTest(fixture=name, prefix=prefix[:12]):
                    raw = wrapped(prefix, name)
                    with mock.patch("test_families.events", lambda n, raw=raw: [{"_raw": raw}]):
                        fam, f = parsed(name)
                    self.assertEqual(fam, bare_fam)
                    for k, v in bare.items():
                        self.assertEqual(f.get(k), v, k)

    def test_envelope_named_in_readings(self):
        p = Profile()
        for ev in events("http_combined.log"):
            p.add({"_raw": BSD_3164 + ev["_raw"], "_time": "2026-12-09T10:00:00Z"})
        readings = p.to_dict()["families"]["http"]["readings"]
        self.assertTrue(readings and all(k.startswith("envelope + ") for k in readings), readings)


def contained(raw, **meta):
    """A container runtime's JSON record around one event, as a log shipper writes it."""
    return json.dumps({"time": "2026-12-09T10:00:00.123456Z", "stream": "stdout", "_p": "F", "log": raw + "\n",
                       "kubernetes": {"pod_name": "web-7d9f", "namespace_name": "shop", "host": "node01.example.org",
                                      "container_name": "web", **meta}})


class ContainerEnvelopeTest(unittest.TestCase):
    """A container runtime record (`log`, `stream`, `time` and the orchestrator's metadata): its `log` is the event."""

    def test_header_and_payload(self):
        payload, head = envelope(contained("hello world"))
        self.assertEqual(payload, "hello world")
        self.assertEqual((head["time"], head["host"], head["program"]),
                         ("2026-12-09T10:00:00.123456Z", "node01.example.org", "web"))
        payload, head = envelope(json.dumps({"log": "plain line\n", "stream": "stderr",
                                             "time": "2026-12-09T10:00:01Z"}))
        self.assertEqual((payload, head["time"], head["host"]), ("plain line", "2026-12-09T10:00:01Z", None))

    def test_not_a_container_record(self):
        for raw in ('{"log": "x"}', '{"log": {"level": "info"}, "stream": "stdout"}',
                    '{"log": "", "stream": "stdout"}', '{"stream": "stdout", "message": "x"}', '{"log": "x", "stream'):
            self.assertIsNone(envelope(raw)[1], raw)

    def test_families_read_contained_like_bare(self):
        for name in ("http_combined.log", "app_text.log", "app_structured.log"):
            bare_fam, bare = parsed(name)
            raw = contained(events(name)[0]["_raw"])
            with self.subTest(fixture=name):
                with mock.patch("test_families.events", lambda n, raw=raw: [{"_raw": raw}]):
                    fam, f = parsed(name)
                self.assertEqual(fam, bare_fam)
                for k, v in bare.items():
                    if k != "time" or v:
                        self.assertEqual(f.get(k), v, k)

    def test_unread_contained_lines_show_their_own_template(self):
        p = Profile()
        for i in range(3):
            p.add({"_raw": contained(f"odd words {i} here"), "_time": "2026-12-09T10:00:00Z"})
        templates = p.to_dict()["families"]["app"]["templates"]
        self.assertTrue(templates)
        self.assertNotIn("stream", json.dumps(templates))
        self.assertEqual(templates[0][0], [["t", "<words>"], ["p", " "], ["t", "<int>"], ["p", " "], ["t", "<words>"]])


class RobustnessTest(unittest.TestCase):
    """Review fixes: envelopes reach every reading; no input stops a profile or takes seconds."""

    def test_wrapped_bracket_keys_and_json_request_read_like_bare(self):
        for name, i, fam_name, keys in (("directory_1644.log", 0, "directory", ("base", "filter", "client_ip")),):
            raw = wrapped(BSD_3164, name, i)
            fmt = detect_format(raw)
            f = families.get(fam_name).parse(raw, fmt, fields(raw, fmt))[0]
            self.assertEqual({k: f.get(k) for k in keys}, {k: parsed(name, i)[1].get(k) for k in keys})
        raw = BSD_3164 + '{"request": "GET /a?q=1 HTTP/1.1", "status": 200}'
        fmt = detect_format(raw)
        f = families.get("http").parse(raw, fmt, fields(raw, fmt))[0]
        self.assertEqual((f.get("method"), f.get("uri")), ("GET", "/a"))

    def test_odd_json_shapes_do_not_raise(self):
        for raw in ('[{"type":"request","request":{"operation":"read"}}]',
                    '{"ID":"1.0:1","SYSCALL":{"uid":"0"},"PROCTITLE":["a"],"EXECVE":"x"}', '[{"SYSCALL":{}}]',
                    '{"type":"request","request":{"operation":"read"},"auth":[1]}'):
            fmt = detect_format(raw)
            for fam in families.FAMILIES:
                with self.subTest(raw=raw, family=fam.name):
                    fam.recognised(fam.parse(raw, fmt, fields(raw, fmt))[0])

    def test_a_failing_family_does_not_lose_the_profile(self):
        s = families.Sampler()
        raw = events("http_combined.log")[0]["_raw"]
        with mock.patch.object(families.get("app"), "parse", side_effect=ValueError("bad")):
            s.add(raw, detect_format(raw), fields(raw, detect_format(raw)))
        out = s.to_dict()
        self.assertEqual((out["http"]["recognised"], out["app"]["events"], out["app"]["recognised"]), (1, 1, 0))

    def test_long_compact_lines_are_read_quickly(self):
        import time
        raw = '{"t":[' + ",".join('"2026-12-09T10:00:00Z"' for _ in range(7000)) + "]}"
        raw2 = "objectCategory=x\nk=" + " " * 50000 + "x"
        raw3 = "An account was logged on.\n\tAccount Name: a" + " " * 50000 + "b"
        for r in (raw, raw.replace('"', ""), raw2, raw3):
            fmt = detect_format(r)
            t = time.perf_counter()
            families.Sampler().add(r, fmt, fields(r, fmt))
            self.assertLess(time.perf_counter() - t, 1.0, r[:30])


class ChoiceTest(unittest.TestCase):
    """V6: app is the last family tried for the choice; a tie goes to the other family."""

    def test_app_ranks_last_on_a_tie(self):
        fams = {"app": {"events": 10, "recognised": 8}, "http": {"events": 10, "recognised": 8},
                "windows": {"events": 10, "recognised": 0}}
        self.assertEqual(families.choose(fams)["name"], "http")

    def test_new_families_registered(self):
        self.assertEqual([f.name for f in families.FAMILIES][-1], "app")
        for name in ("unix", "directory", "app"):
            self.assertIsNotNone(families.get(name), name)


class GraphFactsTest(unittest.TestCase):
    """V8: a transform window writes the facts of family-recognised events, the family as their parser."""

    def test_family_facts_in_graph(self):
        from voyager import analyzers, voyager_settings
        from voyager import transform_job as tj
        from voyager.graph import store as gstore
        with tempfile.TemporaryDirectory() as tmp:
            sp = Path(tmp, "settings.json")
            sp.write_text("{}", encoding="utf-8")
            with mock.patch.object(voyager_settings, "SETTINGS_PATH", sp):
                analyzers._cache.clear()
                inv = Path(tmp, "investigations", "case")
                inv.mkdir(parents=True)
                st = gstore.open_store(inv / "graph.db")
                st.set_run_meta("r1.s0.ip.0", {"run": "r1", "step": 0, "transform": "anywhere", "kind": "ip",
                                               "values": ["198.51.100.7"], "spl": 'index=* "198.51.100.7"'})
                sink = tj.GraphSink(st, "r1.s0.ip.0", ["198.51.100.7"], "h")
                sink.begin({"n": 1, "earliest": 0, "latest": 2e9})
                sink.rows([{"_time": "2026-12-08T10:00:02+00:00", "_raw": events("win_kv.log")[0]["_raw"],
                            "sourcetype": "acme:win", "host": "dc1", "index": "win"},
                           {"_time": "2026-12-08T10:00:03+00:00", "_raw": "widget 198.51.100.7 spun",
                            "sourcetype": "acme:widget", "host": "w1", "index": "app"}])
                sink.commit({"n": 1, "earliest": 0, "latest": 2e9}, 2)
                st.close()
                analyzers._cache.clear()
            con = sqlite3.connect(inv / "graph.db")
            try:
                rows = con.execute(
                    "SELECT s.kind, s.key, r.rel, d.kind, d.key, p.parser, p.parser_version, p.sourcetype, p.excerpt "
                    "FROM provenance p JOIN relations r ON r.id = p.relation JOIN entities s ON s.id = r.src "
                    "JOIN entities d ON d.id = r.dst WHERE p.parser = 'windows'").fetchall()
            finally:
                con.close()
        rels = {(r[0], r[1], r[2], r[3], r[4]) for r in rows}
        self.assertIn(("account", "jdoe", "logged-on-to", "host", "ws-jdoe.corp.example"), rels)
        self.assertTrue(all(r[6] == str(families.get("windows").version) and r[7] == "acme:win" and r[8]
                            for r in rows))

    def test_kinds_outside_the_graph_are_mapped_or_dropped(self):
        from voyager import transform_job as tj
        sink = tj.GraphSink.__new__(tj.GraphSink)
        sink.agg = {}
        fam = families.get("windows")
        sink._add_facts(fam, [("account", "jdoe", "requested-ticket-for", "service", "HTTP/web01"),
                              ("account", "jdoe", "accessed", "object", r"C:\Share\a.txt"),
                              ("ip", "not-an-ip", "logged-on-as", "account", "jdoe")],
                        {"index": "win", "sourcetype": "acme:win", "_raw": "x"}, 1.0)
        kinds = {(k[0][0], k[1][0], k[2]) for k in sink.agg}
        self.assertEqual(kinds, {("account", "account", "requested-ticket-for"), ("account", "file", "accessed")})

    def test_window_counts_family_rows_with_read(self):
        from voyager import transform_job as tj
        sink = tj.GraphSink.__new__(tj.GraphSink)
        sink.analyzers, sink.fields, sink.seeds = [], set(), []
        sink.window, sink.agg, sink.per_st = {"earliest": 0}, {}, collections.Counter()
        sink.parsed, sink.fam_memo = collections.Counter(), {}
        sink.rows([{"_raw": events("http_combined.log")[0]["_raw"], "sourcetype": "acme:web",
                    "_time": "2026-12-08T10:00:02+00:00"}])
        self.assertEqual(sink.parsed, {"acme:web": 1})
        self.assertTrue(any(k[5] == "http" for k in sink.agg), list(sink.agg))


if __name__ == "__main__":
    unittest.main()
