"""Module 6, Cross-Application Transaction Tracing (docs/modules/tracing.md): typed analyzer (4i)
consuming `http` and `app` records with a strict inline prefilter over normalized trace, B3,
request and correlation keys (`voyager/families/trace_ids.read_trace_ids`).

Covers:
- Typed contract (`consumes == {"http": None, "app": None}`, `keeps == ("trace_span",)`, `selection_version >= 1`,
  `REPORT_VERSION >= 92`, strict prefilter & unread_hint).
- Strict prefilter dropping non-traced records before storage and never re-storing records kept by auth or unix stores.
- Real `mapper_store.RawSink` pull of the checked-in `proxy -> app -> backend` fixtures (`records.json`) across
  plain, Base64, and URL forms: small `trace_span` observations (no raw body, no raw session ID), 3-form proof
  merging, causal span ordering, per-tier duration/slowest tier, failure tier, missing parent span (gap names what
  is missing in collected data, never "rebuild"), and directed `called` facts only on positive parent->child links.
- Boundaries: session/time-only never joins; cross-tenant never joins; separate case-sensitive opaque namespaces;
  reused `request_id` across two traces emits `tracing.ambiguous_id` without merging.
- `an_win` selection versioning: bumping `selection_version` marks old windows uncovered (`incomplete`), never covered.
- Shared masking via `incident.evidence.mask` / `pivot_graph` across observations, findings, Markdown outside K rows,
  and every XLSX XML file in plain/URL/Base64; no top-N caps (30 distinct multi-tier traces).
"""
import base64
import json
import re
import shutil
import sqlite3
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock
from urllib.parse import quote

from voyager import analyzers, common, mapper_store
from voyager.analyzers import incident
from voyager.analyzers.anomalies.encoded import MAX_TEXT

T0 = common.to_epoch("2026-03-05T07:04:00Z")
FIXTURE = Path(__file__).parent / "fixtures" / "tracing"
RECORDS = json.loads((FIXTURE / "records.json").read_text(encoding="utf-8"))
FORMS = ("plain", "base64", "url")
TRACE_A = "00000000000000004bf92f3577b34da6"
TRACE_B = "00000000000000009999888877776666"


def _as_raw(val):
    return val if isinstance(val, str) else json.dumps(val, separators=(",", ":"))


def wire(raw, form):
    raw = _as_raw(raw)
    if form == "base64":
        return "base64:" + base64.b64encode(raw.encode("utf-8")).decode("ascii")
    return quote(raw, safe="") if form == "url" else raw


def ev(raw, dt=0, *, form="plain", st="corp:app", host="app01.example.net", idx="main"):
    return {"_time": T0 + dt, "host": host, "sourcetype": st, "index": idx, "_raw": wire(raw, form)}


class _TracingCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        self.ed = Path(tmp) / "entities"
        self.ed.mkdir(parents=True)
        self.mod = analyzers.installed().get("tracing")

    def pull(self, events, folder="a", st="corp:app"):
        d = self.ed / "seeds" / "01_k" / "raw" / folder
        d.mkdir(parents=True, exist_ok=True)
        sink = mapper_store.RawSink(self.ed, d, {"index": "main", "sourcetype": st})
        w = {"n": 1, "earliest": int(min(e["_time"] for e in events) - 60),
             "latest": int(max(e["_time"] for e in events) + 60)}
        try:
            sink.begin(w)
            sink.rows(events)
            sink.commit(w, len(events))
        finally:
            sink.close()

    def report_out(self):
        out = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, out, True)
        an = analyzers.discover(None)["incident"]
        an.analyze(an.events(self.ed), out, {"entities_dir": str(self.ed)})
        return out, (out / "incident_report.md").read_text(encoding="utf-8")

    @staticmethod
    def cov_line(md):
        return next(x for x in md.splitlines() if x.startswith("- **Coverage: tracing**"))


class TracingModuleTests(_TracingCase):

    def test_discovery_typed_contract_and_report_version(self):
        self.assertIsNotNone(self.mod, "tracing module not discovered")
        self.assertFalse(self.mod.broken)
        self.assertTrue(self.mod.module)
        self.assertEqual(self.mod.name, "tracing")
        self.assertEqual(self.mod.consumes, {"http": None, "app": None})
        self.assertEqual(tuple(self.mod.keeps), ("trace_span",))
        self.assertEqual(tuple(self.mod.joins), ())
        self.assertGreaterEqual(getattr(self.mod, "selection_version", 0), 1)
        self.assertIsNotNone(self.mod.prefilter)
        self.assertIsNotNone(self.mod.unread_hint)
        self.assertGreaterEqual(incident.REPORT_VERSION, 92)

    def test_strict_prefilter_drops_untraced_and_never_restores_auth_or_unix_records(self):
        plain_http = '192.0.2.17 - - [05/Mar/2026:07:04:00 +0000] "GET /health HTTP/1.1" 200 12 "-" "Probe/1"'
        plain_app = {"time": "2026-03-05T07:04:00Z", "level": "INFO", "logger": "health", "message": "ok"}
        unix_ssh = "Mar  5 07:04:00 host01 sshd[101]: Accepted publickey for alice from 192.0.2.17 port 50000 ssh2 request_id=req-1"
        auth_log = {
            "time": "2026-03-05T07:04:01Z", "level": "INFO", "logger": "auth.pam", "message": "logon ok",
            "trace_id": TRACE_A, "span_id": "00f067aa0ba902b7",
        }
        self.pull([
            ev(plain_http, dt=0, st="web:access"),
            ev(plain_app, dt=1, st="app:health"),
            ev(unix_ssh, dt=2, st="syslog"),
            ev(auth_log, dt=3, st="linux_secure"),
        ])
        self.assertEqual(list(self.mod.observations(self.ed)), [])
        self.assertEqual(self.mod.findings(self.ed), [])
        md = self.report_out()[1]
        self.assertIn("unobserved", self.cov_line(md))

    def test_three_tier_proxy_app_backend_all_three_forms_latency_failure_and_missing_parent(self):
        # 1) Pull all 3 encodings of checked-in proxy, app, backend -> ONE merged chain with 9 proof refs!
        rows = []
        for form in FORMS:
            rows.append(ev(RECORDS["proxy"], dt=0, form=form, st="web:access", host="edge.example.net"))
            rows.append(ev(RECORDS["app"], dt=0, form=form, st="app:items", host="app.example.net"))
            rows.append(ev(RECORDS["backend"], dt=0, form=form, st="db:backend", host="store.example.net"))
        self.pull(rows)
        obs = list(self.mod.observations(self.ed))
        self.assertEqual(len(obs), 9)
        # Small observations: no raw body and no raw session ID!
        obs_dump = json.dumps([o["body"] for o in obs])
        self.assertNotIn("session-fixture-7", obs_dump)
        self.assertNotIn("raw", obs[0]["body"])

        fs = self.mod.findings(self.ed)
        self.assertEqual(len(fs), 1)
        f = fs[0]
        self.assertEqual(f["rule"], "tracing.chain")
        self.assertEqual(f["outcome"], "success")
        self.assertIn("edge -> items -> backend", f["title"])
        self.assertIn("18.0 ms", f["detail"])
        self.assertIn("12.0 ms", f["detail"])
        self.assertIn("5.0 ms", f["detail"])
        self.assertIn("slowest edge", f["detail"])
        self.assertEqual(sum(len(p["records"]) for p in f["proof"]), 9)
        self.assertNotIn("session-fixture-7", json.dumps(fs))
        out, md = self.report_out()
        self.assertNotIn("session-fixture-7", md)
        with zipfile.ZipFile(out / "incident_events.xlsx") as zf:
            xml_all = "\n".join(zf.read(n).decode("utf-8", "replace") for n in zf.namelist() if n.endswith(".xml"))
        self.assertNotIn("session-fixture-7", xml_all)

        _, rels = self.mod.facts(self.ed)
        called = {(r["source"], r["kind"], r["target"]) for r in rels}
        self.assertIn(("edge", "called", "items"), called)
        self.assertIn(("items", "called", "backend"), called)

        # 2) Failing backend tier -> tracing.failure, outcome == "failure", names first failing tier
        self.setUp()
        bad_backend = json.loads(RECORDS["backend"])
        bad_backend["event"]["outcome"] = "failure"
        self.pull([
            ev(RECORDS["proxy"], dt=0, st="web:access", host="edge.example.net"),
            ev(RECORDS["app"], dt=0, st="app:items", host="app.example.net"),
            ev(bad_backend, dt=0, st="db:backend", host="store.example.net"),
        ])
        fs_err = self.mod.findings(self.ed)
        self.assertEqual(len(fs_err), 1)
        self.assertEqual(fs_err[0]["rule"], "tracing.failure")
        self.assertEqual(fs_err[0]["outcome"], "failure")
        self.assertIn("failed at backend", fs_err[0]["detail"])

        # 3) Missing middle tier (proxy + backend only): names missing parent span, never says "rebuild", no false edge
        self.setUp()
        self.pull([
            ev(RECORDS["proxy"], dt=0, st="web:access", host="edge.example.net"),
            ev(RECORDS["backend"], dt=0, st="db:backend", host="store.example.net"),
        ])
        fs_gap = self.mod.findings(self.ed)
        self.assertEqual(len(fs_gap), 1)
        self.assertIn("missing parent", fs_gap[0]["detail"].lower())
        self.assertIn("00f067aa0ba902b8", fs_gap[0]["detail"])
        self.assertNotIn("rebuild", fs_gap[0]["detail"].lower())
        self.assertEqual(self.mod.facts(self.ed), ([], []))

    def test_boundaries_session_only_cross_tenant_namespaces_and_ambiguous_request_id(self):
        # 1) Same session + time + path without trace/request ID -> NO join!
        a1 = {"time": "2026-03-05T07:04:00Z", "level": "INFO", "service": {"name": "a"}, "message": "ok",
              "session_id": "sess-only-1"}
        a2 = {"time": "2026-03-05T07:04:01Z", "level": "INFO", "service": {"name": "b"}, "message": "ok",
              "session_id": "sess-only-1"}
        self.pull([ev(a1, dt=0, st="app:a"), ev(a2, dt=1, st="app:b")])
        self.assertEqual(self.mod.findings(self.ed), [])

        # 2) Cross-tenant records sharing the same request_id -> MUST NOT join!
        self.setUp()
        t1 = {"time": "2026-03-05T07:04:00Z", "level": "INFO", "service": {"name": "edge-a"}, "message": "ok",
              "tenant": "tenant-a", "request_id": "req-cross-1"}
        t2 = {"time": "2026-03-05T07:04:01Z", "level": "INFO", "service": {"name": "app-b"}, "message": "ok",
              "tenant": "tenant-b", "request_id": "req-cross-1"}
        self.pull([ev(t1, dt=0, st="app:a"), ev(t2, dt=1, st="app:b")])
        self.assertEqual(self.mod.findings(self.ed), [])

        # 3) Separate opaque namespaces (request_id vs correlation_id) and case sensitivity -> MUST NOT join!
        self.setUp()
        n1 = {"time": "2026-03-05T07:04:00Z", "level": "INFO", "service": {"name": "s1"}, "message": "ok",
              "request_id": "ID-100"}
        n2 = {"time": "2026-03-05T07:04:01Z", "level": "INFO", "service": {"name": "s2"}, "message": "ok",
              "correlation_id": "ID-100"}
        n3 = {"time": "2026-03-05T07:04:02Z", "level": "INFO", "service": {"name": "s3"}, "message": "ok",
              "request_id": "id-100"}
        self.pull([ev(n1, dt=0, st="app:1"), ev(n2, dt=1, st="app:2"), ev(n3, dt=2, st="app:3")])
        self.assertEqual(self.mod.findings(self.ed), [])

        # 4) Reused request_id across TWO distinct trace_ids -> keep traces separate AND emit tracing.ambiguous_id!
        self.setUp()
        r1 = {"time": "2026-03-05T07:04:00Z", "level": "INFO", "service": {"name": "edge"}, "message": "ok",
              "trace_id": TRACE_A, "span_id": "0000000000000001", "request_id": "req-reused-1"}
        r2 = {"time": "2026-03-05T07:04:01Z", "level": "INFO", "service": {"name": "app-a"}, "message": "ok",
              "trace_id": TRACE_A, "span_id": "0000000000000002", "parent_span_id": "0000000000000001",
              "request_id": "req-reused-1"}
        r3 = {"time": "2026-03-05T07:04:10Z", "level": "INFO", "service": {"name": "edge"}, "message": "ok",
              "trace_id": TRACE_B, "span_id": "0000000000000011", "request_id": "req-reused-1"}
        r4 = {"time": "2026-03-05T07:04:11Z", "level": "INFO", "service": {"name": "app-b"}, "message": "ok",
              "trace_id": TRACE_B, "span_id": "0000000000000012", "parent_span_id": "0000000000000011",
              "request_id": "req-reused-1"}
        self.pull([ev(r1, dt=0, st="app:a1"), ev(r2, dt=1, st="app:a2"),
                   ev(r3, dt=10, st="app:b1"), ev(r4, dt=11, st="app:b2")])
        fs = self.mod.findings(self.ed)
        rules = [f["rule"] for f in fs]
        self.assertEqual(rules.count("tracing.chain"), 2)
        self.assertEqual(rules.count("tracing.ambiguous_id"), 1)
        amb = next(f for f in fs if f["rule"] == "tracing.ambiguous_id")
        self.assertIn("req-reused-1", amb["detail"])

        # 5) Two tiers sharing both request_id and correlation_id (no trace_id) emit ONE chain, not two
        self.setUp()
        d1 = {"time": "2026-03-05T07:04:00Z", "level": "INFO", "service": {"name": "s1"}, "message": "ok",
              "request_id": "req-dup-1", "correlation_id": "corr-dup-1"}
        d2 = {"time": "2026-03-05T07:04:01Z", "level": "INFO", "service": {"name": "s2"}, "message": "ok",
              "request_id": "req-dup-1", "correlation_id": "corr-dup-1"}
        self.pull([ev(d1, dt=0, st="app:1"), ev(d2, dt=1, st="app:2")])
        self.assertEqual(len([f for f in self.mod.findings(self.ed) if f["rule"] == "tracing.chain"]), 1)

    def test_an_win_selection_versioning_and_honest_incomplete_coverage(self):
        # 1) Pull under current selection_version -> an_win records ver == selection_version, skipped == 0
        self.pull([
            ev(RECORDS["proxy"], dt=0, st="web:access", host="edge.example.net"),
            ev(RECORDS["app"], dt=0, st="app:items", host="app.example.net"),
        ])
        cov1 = self.mod.coverage(self.ed, found=1)
        self.assertEqual(cov1["skipped"], 0)
        self.assertEqual(cov1["status"], "complete")
        con = sqlite3.connect(str(self.ed / "mapper.db"))
        try:
            vers = con.execute("SELECT ver FROM an_win WHERE analyzer = 'tracing'").fetchall()
        finally:
            con.close()
        self.assertEqual(vers, [(self.mod.selection_version,)])

        # 2) Simulate a later selection/field version bump -> old v1 windows MUST NOT count as covered!
        with mock.patch.object(type(self.mod), "selection_version", self.mod.selection_version + 1):
            cov2 = self.mod.coverage(self.ed, found=1)
        self.assertGreaterEqual(cov2["skipped"], 1)
        self.assertEqual(cov2["status"], "incomplete")
        self.assertNotIn("rebuild", cov2["reason"].lower())

        # 3) Malformed / oversized trace-bearing records -> incomplete coverage, never verified_zero or "rebuild"
        self.setUp()
        bad = '{"trace_id":"' + TRACE_A + '", broken'
        oversized = RECORDS["proxy"] + " " * (MAX_TEXT + 64)
        self.pull([ev(bad, dt=0), ev(oversized, dt=1, form="base64")])
        md = self.report_out()[1]
        cov_line = self.cov_line(md)
        self.assertIn("incomplete", cov_line)
        self.assertNotIn("rebuild", cov_line.lower())

    def test_shared_masking_across_all_surfaces_and_forms_plus_no_top_n_caps(self):
        # 1) Secrets in URL query / command operation masked across obs, findings, Markdown outside K, and XLSX XML
        http_sec = (
            '192.0.2.17 - - [05/Mar/2026:07:04:00 +0000] "GET /export?token=TraceMarkerA HTTP/1.1" 200 100 '
            f'traceparent=00-{TRACE_A}-00f067aa0ba902b7-01 duration_ms=10'
        )
        app_sec = {
            "time": "2026-03-05T07:04:01Z", "level": "INFO", "service": {"name": "worker"}, "message": "done",
            "trace_id": TRACE_A, "span_id": "00f067aa0ba902b8", "parent_span_id": "00f067aa0ba902b7",
            "operation": "example -u alice:TraceMarkerB", "session_id": "raw-sess-secret-9",
        }
        for form in FORMS:
            with self.subTest(form=form):
                self.setUp()
                self.pull([ev(http_sec, dt=0, form=form, st="web:access"),
                           ev(app_sec, dt=1, form=form, st="app:worker")])
                out, md = self.report_out()
                obs_dump = json.dumps([o["body"] for o in list(self.mod.observations(self.ed))])
                fs_dump = json.dumps(self.mod.findings(self.ed))
                non_k = "\n".join(ln for ln in md.splitlines() if not re.match(r"^\|\s*K\d+\b", ln))
                with zipfile.ZipFile(out / "incident_events.xlsx") as zf:
                    xml_all = "\n".join(zf.read(n).decode("utf-8", "replace") for n in zf.namelist() if n.endswith(".xml"))
                for marker in ("TraceMarkerA", "TraceMarkerB"):
                    self.assertNotIn(marker, obs_dump, f"{marker} leaked in obs ({form})")
                    self.assertNotIn(marker, fs_dump, f"{marker} leaked in findings ({form})")
                    self.assertNotIn(marker, non_k, f"{marker} leaked in md ({form})")
                    self.assertNotIn(marker, xml_all, f"{marker} leaked in XLSX XML ({form})")
                self.assertNotIn("raw-sess-secret-9", obs_dump, f"raw session leaked in obs ({form})")
                self.assertNotIn("raw-sess-secret-9", fs_dump, f"raw session leaked in findings ({form})")

        # 2) No top-N caps: 30 distinct multi-tier traces ALL appear as findings
        self.setUp()
        rows = []
        for i in range(30):
            tid = f"{i + 1:032x}"
            rows.append(ev({"time": f"2026-03-05T07:{i // 60:02d}:{i % 60:02d}Z", "level": "INFO",
                            "service": {"name": "edge"}, "message": "ok", "trace_id": tid,
                            "span_id": "0000000000000001"}, dt=i * 2, st="app:edge"))
            rows.append(ev({"time": f"2026-03-05T07:{i // 60:02d}:{i % 60:02d}.050Z", "level": "INFO",
                            "service": {"name": "svc"}, "message": "ok", "trace_id": tid,
                            "span_id": "0000000000000002", "parent_span_id": "0000000000000001"},
                           dt=i * 2 + 1, st="app:svc"))
        self.pull(rows)
        self.assertEqual(len([f for f in self.mod.findings(self.ed) if f["rule"] == "tracing.chain"]), 30)


if __name__ == "__main__":
    unittest.main()
