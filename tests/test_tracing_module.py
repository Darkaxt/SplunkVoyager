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
        # 1) Pull all 3 encodings of explicit-causality proxy -> app -> backend (local span_id + explicit parent_span_id)
        proxy_causal = RECORDS["proxy"] + f" trace_id={TRACE_A} span_id=00f067aa0ba902b7"
        app_causal = json.loads(RECORDS["app"])
        backend_causal = json.loads(RECORDS["backend"])
        backend_causal["parent_span_id"] = "00f067aa0ba902b8"

        rows = []
        for form in FORMS:
            rows.append(ev(proxy_causal, dt=0, form=form, st="web:access", host="edge.example.net"))
            rows.append(ev(app_causal, dt=0, form=form, st="app:items", host="app.example.net"))
            rows.append(ev(backend_causal, dt=0, form=form, st="db:backend", host="store.example.net"))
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

        # 2) Failing backend tier -> tracing.failure, outcome == "failure", names failing tier
        self.setUp()
        bad_backend = dict(backend_causal, event={"duration": 5000000, "outcome": "failure"})
        self.pull([
            ev(proxy_causal, dt=0, st="web:access", host="edge.example.net"),
            ev(app_causal, dt=0, st="app:items", host="app.example.net"),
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
            ev(proxy_causal, dt=0, st="web:access", host="edge.example.net"),
            ev(backend_causal, dt=0, st="db:backend", host="store.example.net"),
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

    def test_r2_a1_explicit_local_span_owner_explicit_parent_and_cycle_rejection(self):
        # A1 (#114): remote_span_id is NOT a local owner, transaction_id is NOT a parent -> zero called edges
        self.pull([
            ev(RECORDS["proxy"], dt=0, st="web:access", host="edge.example.net"),
            ev(RECORDS["app"], dt=0, st="app:items", host="app.example.net"),
            ev(RECORDS["backend"], dt=0, st="db:backend", host="store.example.net"),
        ])
        self.assertEqual(self.mod.facts(self.ed), ([], []))

        # Two-span cycle across two tiers must NEVER emit called edges
        self.setUp()
        c1 = {"time": "2026-03-05T07:04:00Z", "level": "INFO", "service": {"name": "svc-a"}, "message": "ok",
              "trace_id": TRACE_A, "span_id": "0000000000000001", "parent_span_id": "0000000000000002"}
        c2 = {"time": "2026-03-05T07:04:01Z", "level": "INFO", "service": {"name": "svc-b"}, "message": "ok",
              "trace_id": TRACE_A, "span_id": "0000000000000002", "parent_span_id": "0000000000000001"}
        self.pull([ev(c1, dt=0, st="app:a"), ev(c2, dt=1, st="app:b")])
        self.assertEqual(self.mod.facts(self.ed), ([], []))

    def test_r2_a2_shared_context_vs_causal_edges_and_sibling_branches(self):
        # A2 (#115): zero causal edges (opaque request_id only) -> shared context wording, NEVER "->"
        u1 = {"time": "2026-03-05T07:04:00Z", "level": "INFO", "service": {"name": "edge"}, "message": "ok",
              "request_id": "req-shared-1", "status": 200}
        u2 = {"time": "2026-03-05T07:04:01Z", "level": "ERROR", "service": {"name": "worker"}, "message": "err",
              "request_id": "req-shared-1", "status": 500}
        self.pull([ev(u1, dt=0, st="app:edge"), ev(u2, dt=1, st="app:worker")])
        fs = self.mod.findings(self.ed)
        self.assertEqual(len(fs), 1)
        self.assertNotIn("->", fs[0]["title"])
        self.assertIn("shared", fs[0]["title"].lower())
        self.assertEqual(self.mod.facts(self.ed), ([], []))

        # Sibling branches: edge -> billing and edge -> items must render as branches, NEVER billing -> items
        self.setUp()
        root = {"time": "2026-03-05T07:04:00.000Z", "level": "INFO", "service": {"name": "edge"}, "message": "ok",
                "trace_id": TRACE_A, "span_id": "0000000000000001", "status": 200}
        b_bill = {"time": "2026-03-05T07:04:00.010Z", "level": "INFO", "service": {"name": "billing"}, "message": "ok",
                  "trace_id": TRACE_A, "span_id": "0000000000000002", "parent_span_id": "0000000000000001", "status": 200}
        b_items = {"time": "2026-03-05T07:04:00.020Z", "level": "INFO", "service": {"name": "items"}, "message": "ok",
                   "trace_id": TRACE_A, "span_id": "0000000000000003", "parent_span_id": "0000000000000001", "status": 200}
        self.pull([ev(root, dt=0, st="app:edge"), ev(b_bill, dt=0, st="app:billing"), ev(b_items, dt=0, st="app:items")])
        fs_b = self.mod.findings(self.ed)
        self.assertEqual(len(fs_b), 1)
        self.assertNotIn("billing -> items", fs_b[0]["title"])
        self.assertNotIn("items -> billing", fs_b[0]["title"])
        self.assertIn("edge -> [billing, items]", fs_b[0]["title"])
        _, rels = self.mod.facts(self.ed)
        called = {(r["source"], r["kind"], r["target"]) for r in rels}
        self.assertEqual(called, {("edge", "called", "billing"), ("edge", "called", "items")})

    def test_r2_a3_prefilter_accepts_dotted_and_nested_trace_and_http_request_ids(self):
        # A3 (#116): trace.id, http.request.id, and nested http/request/id must pass prefilter in plain/URL/Base64
        r_trace_dot = {"time": "2026-03-05T07:04:00Z", "level": "INFO", "service": {"name": "s1"}, "message": "ok",
                       "trace.id": TRACE_A, "span.id": "0000000000000001"}
        r_http_dot = {"time": "2026-03-05T07:04:01Z", "level": "INFO", "service": {"name": "s2"}, "message": "ok",
                      "http.request.id": "req-dot-9"}
        r_http_nested = {"time": "2026-03-05T07:04:02Z", "level": "INFO", "service": {"name": "s3"}, "message": "ok",
                         "http": {"request": {"id": "req-dot-9"}}}
        for form in FORMS:
            with self.subTest(form=form):
                self.setUp()
                self.pull([
                    ev(r_trace_dot, dt=0, form=form, st="app:1"),
                    ev(r_http_dot, dt=1, form=form, st="app:2"),
                    ev(r_http_nested, dt=2, form=form, st="app:3"),
                ])
                obs = list(self.mod.observations(self.ed))
                self.assertEqual(len(obs), 3, f"expected 3 observations in {form}, got {len(obs)}")

    def test_r2_a4_conservative_conflict_resolution_and_timestamp_failure_order(self):
        # A4 (#117): 1) 503 with success=true -> failure (5xx is ALWAYS failure, never success)
        s503 = {"time": "2026-03-05T07:04:00.050Z", "level": "INFO", "service": {"name": "edge"}, "message": "done",
                "trace_id": TRACE_A, "span_id": "0000000000000001", "status": 503, "success": True}
        s200 = {"time": "2026-03-05T07:04:00.010Z", "level": "INFO", "service": {"name": "backend"}, "message": "done",
                "trace_id": TRACE_A, "span_id": "0000000000000002", "parent_span_id": "0000000000000001", "status": 200}
        self.pull([ev(s503, dt=0, st="app:edge"), ev(s200, dt=0, st="app:backend")])
        fs_503 = self.mod.findings(self.ed)
        self.assertEqual(len(fs_503), 1)
        self.assertEqual(fs_503[0]["rule"], "tracing.failure")
        self.assertEqual(fs_503[0]["outcome"], "failure")

        # 2) Non-5xx conflict (status=200 + outcome=failure) -> unclear, NEVER success
        self.setUp()
        c_edge = {"time": "2026-03-05T07:04:00.000Z", "level": "INFO", "service": {"name": "edge"}, "message": "done",
                  "trace_id": TRACE_A, "span_id": "0000000000000001", "status": 200, "outcome": "failure"}
        c_back = {"time": "2026-03-05T07:04:00.010Z", "level": "INFO", "service": {"name": "backend"}, "message": "done",
                  "trace_id": TRACE_A, "span_id": "0000000000000002", "parent_span_id": "0000000000000001", "status": 200}
        self.pull([ev(c_edge, dt=0, st="app:edge"), ev(c_back, dt=0, st="app:backend")])
        fs_conf = self.mod.findings(self.ed)
        self.assertEqual(len(fs_conf), 1)
        self.assertEqual(fs_conf[0]["outcome"], "unclear")

        # 3) Two failing tiers: child fails EARLIER (0.010Z) than upstream parent (0.050Z) -> pick child by timestamp!
        self.setUp()
        up_late = {"time": "2026-03-05T07:04:00.050Z", "level": "ERROR", "service": {"name": "edge"}, "message": "502",
                   "trace_id": TRACE_A, "span_id": "0000000000000001", "status": 502}
        ch_early = {"time": "2026-03-05T07:04:00.010Z", "level": "ERROR", "service": {"name": "backend"}, "message": "500",
                    "trace_id": TRACE_A, "span_id": "0000000000000002", "parent_span_id": "0000000000000001", "status": 500}
        self.pull([ev(up_late, dt=0, st="app:edge"), ev(ch_early, dt=0, st="app:backend")])
        fs_ts = self.mod.findings(self.ed)
        self.assertEqual(len(fs_ts), 1)
        self.assertIn("failed at backend", fs_ts[0]["title"].lower())

        # 4) Tied earliest failure timestamps -> first failing tier is unknown (never inferred from call order!)
        self.setUp()
        up_tie = dict(up_late, time="2026-03-05T07:04:00.010Z")
        self.pull([ev(up_tie, dt=0, st="app:edge"), ev(ch_early, dt=0, st="app:backend")])
        fs_tie = self.mod.findings(self.ed)
        self.assertEqual(len(fs_tie), 1)
        self.assertIn("unknown", fs_tie[0]["title"].lower())
        self.assertNotIn("failed at edge", fs_tie[0]["title"].lower())

    def test_r2_a5_fanout_topological_sort_uses_heap_not_quadratic(self):
        # A5 (#118): 2000-node fan-out must scale near-linearly (heapq, not O(N^2) sort inside loop)
        import time
        from voyager.analyzers.tracing import _order_and_link

        def make_fanout(k):
            hops = [{"t": float(k), "tier": "root", "span_id": "0000000000000001",
                     "parent_span_id": None, "rec": "r0", "occ": 0}]
            for i in range(1, k):
                hops.append({"t": float(k - i), "tier": f"c{i}", "span_id": f"{i + 1:016x}",
                             "parent_span_id": "0000000000000001", "rec": f"r{i}", "occ": 0})
            return hops

        hops2000 = make_fanout(2000)
        t0 = time.perf_counter()
        ordered, edges, missing = _order_and_link(hops2000)
        dt = time.perf_counter() - t0
        self.assertEqual(len(ordered), 2000)
        self.assertEqual(len(edges), 1999)
        self.assertEqual(missing, [])
        self.assertLess(dt, 0.05, f"2000-node fan-out took {dt:.3f}s (expected < 0.05s with heapq)")

    def test_r3_a1_isolate_contextual_failure_and_fix_same_tier_wording(self):
        # A1 (#115): alpha->beta (both 200, traced) + request-only "other" (503, NO trace_id)
        # -> alpha->beta stays tracing.chain success (never "Transaction failed at other" or "also seen in same trace")
        alpha = {"time": "2026-03-05T07:04:00.000Z", "level": "INFO", "service": {"name": "alpha"}, "message": "ok",
                 "trace_id": TRACE_A, "span_id": "0000000000000001", "request_id": "req-iso-1", "status": 200}
        beta = {"time": "2026-03-05T07:04:00.010Z", "level": "INFO", "service": {"name": "beta"}, "message": "ok",
                "trace_id": TRACE_A, "span_id": "0000000000000002", "parent_span_id": "0000000000000001",
                "request_id": "req-iso-1", "status": 200}
        other = {"time": "2026-03-05T07:04:00.020Z", "level": "ERROR", "service": {"name": "other"}, "message": "err",
                 "request_id": "req-iso-1", "status": 503}
        self.pull([ev(alpha, dt=0, st="app:alpha"), ev(beta, dt=0, st="app:beta"), ev(other, dt=0, st="app:other")])
        fs = self.mod.findings(self.ed)
        trace_fs = [f for f in fs if TRACE_A in f["detail"]]
        self.assertEqual(len(trace_fs), 1)
        self.assertEqual(trace_fs[0]["rule"], "tracing.chain")
        self.assertEqual(trace_fs[0]["outcome"], "success")
        self.assertNotIn("other", trace_fs[0]["title"])
        self.assertNotIn("also seen in same trace", trace_fs[0]["title"].lower())

        # Unlinked same-trace hop with 503 must ALSO never turn causal alpha->beta (both 200) into a transaction failure
        self.setUp()
        unlinked = {"time": "2026-03-05T07:04:00.020Z", "level": "ERROR", "service": {"name": "sidecar"}, "message": "err",
                    "trace_id": TRACE_A, "span_id": "0000000000000099", "status": 503}
        self.pull([ev(alpha, dt=0, st="app:alpha"), ev(beta, dt=0, st="app:beta"), ev(unlinked, dt=0, st="app:sidecar")])
        fs2 = self.mod.findings(self.ed)
        chain_fs = [f for f in fs2 if f["rule"] == "tracing.chain"]
        self.assertEqual(len(chain_fs), 1)
        self.assertEqual(chain_fs[0]["outcome"], "success")
        self.assertNotIn("sidecar", chain_fs[0]["title"])

        # Same-tier spans on two hosts must NEVER produce awkward "across items" wording
        self.setUp()
        i1 = {"time": "2026-03-05T07:04:00.000Z", "level": "INFO", "service": {"name": "items"}, "message": "ok",
              "trace_id": TRACE_A, "span_id": "0000000000000001", "status": 200}
        i2 = {"time": "2026-03-05T07:04:00.010Z", "level": "INFO", "service": {"name": "items"}, "message": "ok",
              "trace_id": TRACE_A, "span_id": "0000000000000002", "parent_span_id": "0000000000000001", "status": 200}
        self.pull([ev(i1, dt=0, st="app:items", host="items01.example.net"),
                   ev(i2, dt=0, st="app:items", host="items02.example.net")])
        fs3 = self.mod.findings(self.ed)
        self.assertEqual(len(fs3), 1)
        self.assertNotIn("across items", fs3[0]["title"].lower())
        self.assertIn("within items", fs3[0]["title"].lower())

    def test_r3_a2_collect_all_top_level_and_nested_status_signals(self):
        # A2 (#117): top-level status=200 alongside nested http.response.status_code=503 -> failure (never success)
        edge = {"time": "2026-03-05T07:04:00.000Z", "level": "INFO", "service": {"name": "edge"}, "message": "done",
                "trace_id": TRACE_A, "span_id": "0000000000000001",
                "status": 200, "http": {"response": {"status_code": 503}}}
        back = {"time": "2026-03-05T07:04:00.010Z", "level": "INFO", "service": {"name": "backend"}, "message": "done",
                "trace_id": TRACE_A, "span_id": "0000000000000002", "parent_span_id": "0000000000000001", "status": 200}
        self.pull([ev(edge, dt=0, st="app:edge"), ev(back, dt=0, st="app:backend")])
        fs = self.mod.findings(self.ed)
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0]["rule"], "tracing.failure")
        self.assertEqual(fs[0]["outcome"], "failure")

        # Top-level status=200 alongside nested http.response.status_code=404 -> unclear (conflict, never success)
        self.setUp()
        edge404 = dict(edge, http={"response": {"status_code": 404}})
        self.pull([ev(edge404, dt=0, st="app:edge"), ev(back, dt=0, st="app:backend")])
        fs2 = self.mod.findings(self.ed)
        self.assertEqual(len(fs2), 1)
        self.assertEqual(fs2[0]["outcome"], "unclear")

    def test_r3_a3_ambiguous_id_proof_preserves_all_records_without_cursor_reset(self):
        # A3 (#123): 3 distinct records sharing a reused request_id across 2 traces -> ambiguous proof has all 3 records
        r1 = {"time": "2026-03-05T07:04:00Z", "level": "INFO", "service": {"name": "s1"}, "message": "ok",
              "trace_id": TRACE_A, "span_id": "0000000000000001", "request_id": "req-ambig-3"}
        r2 = {"time": "2026-03-05T07:04:01Z", "level": "INFO", "service": {"name": "s2"}, "message": "ok",
              "trace_id": TRACE_B, "span_id": "0000000000000002", "request_id": "req-ambig-3"}
        r3 = {"time": "2026-03-05T07:04:02Z", "level": "INFO", "service": {"name": "s3"}, "message": "ok",
              "trace_id": TRACE_B, "span_id": "0000000000000003", "parent_span_id": "0000000000000002",
              "request_id": "req-ambig-3"}
        self.pull([ev(r1, dt=0, st="app:1"), ev(r2, dt=1, st="app:2"), ev(r3, dt=2, st="app:3")])
        amb = next(f for f in self.mod.findings(self.ed) if f["rule"] == "tracing.ambiguous_id")
        self.assertEqual(amb["count"], 3)
        self.assertEqual(sum(len(p["records"]) for p in amb["proof"]), 3)

    def test_r3_a4_iterative_topology_handles_500_hop_linear_chain_without_recursion_error(self):
        # A4 (#124): 500-hop linear chain must render cleanly without RecursionError
        from voyager.analyzers.tracing import _format_topology, _order_and_link

        hops = []
        for i in range(500):
            hops.append({
                "t": float(i), "tier": f"t{i}", "span_id": f"{i + 1:016x}",
                "parent_span_id": f"{i:016x}" if i > 0 else None,
                "rec": f"r{i}", "occ": 0,
            })
        ordered, edges, missing = _order_and_link(hops)
        self.assertEqual(len(ordered), 500)
        self.assertEqual(len(edges), 499)
        self.assertEqual(missing, [])
        topo = _format_topology(hops, edges)
        self.assertTrue(topo.startswith("t0 -> t1 -> "))
        self.assertTrue(topo.endswith(" -> t498 -> t499"))

    def test_r4_a1_dotted_and_nested_same_path_status_conflict_all_forms(self):
        # A1 (#117): literal dotted "http.response.status_code": 200 BEFORE nested http.response.status_code: 503
        # must collect BOTH signals and resolve to failure across plain, URL, and Base64 forms.
        edge_503 = {
            "time": "2026-03-05T07:04:00.000Z", "level": "INFO", "service": {"name": "edge"}, "message": "done",
            "trace_id": TRACE_A, "span_id": "0000000000000001",
            "http.response.status_code": 200,
            "http": {"response": {"status_code": 503}},
        }
        back_ok = {
            "time": "2026-03-05T07:04:00.010Z", "level": "INFO", "service": {"name": "backend"}, "message": "done",
            "trace_id": TRACE_A, "span_id": "0000000000000002", "parent_span_id": "0000000000000001", "status": 200,
        }
        for form in FORMS:
            with self.subTest(conflict="503", form=form):
                self.setUp()
                self.pull([ev(edge_503, dt=0, form=form, st="app:edge"),
                           ev(back_ok, dt=0, form=form, st="app:backend")])
                fs = self.mod.findings(self.ed)
                self.assertEqual(len(fs), 1)
                self.assertEqual(fs[0]["rule"], "tracing.failure")
                self.assertEqual(fs[0]["outcome"], "failure")

        # Literal dotted 200 before nested 404 -> unclear (conflict, never success)
        edge_404 = dict(edge_503, http={"response": {"status_code": 404}})
        for form in FORMS:
            with self.subTest(conflict="404", form=form):
                self.setUp()
                self.pull([ev(edge_404, dt=0, form=form, st="app:edge"),
                           ev(back_ok, dt=0, form=form, st="app:backend")])
                fs = self.mod.findings(self.ed)
                self.assertEqual(len(fs), 1)
                self.assertEqual(fs[0]["outcome"], "unclear")

    def test_r4_a2_2k_alternating_chain_topology_memory_stays_proportional(self):
        # A2 (#118): 2000-hop alternating-tier chain must stay well below 2 MB tracemalloc peak (was ~17 MB)
        import tracemalloc
        from voyager.analyzers.tracing import _format_topology, _order_and_link

        hops = [
            {
                "t": float(i), "tier": f"tier{i % 2}", "span_id": f"{i + 1:016x}",
                "parent_span_id": f"{i:016x}" if i > 0 else None,
                "rec": f"r{i}", "occ": 0,
            }
            for i in range(2000)
        ]
        _, edges, _ = _order_and_link(hops)
        tracemalloc.start()
        try:
            topo = _format_topology(hops, edges)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertTrue(topo.startswith("tier0 -> tier1 -> "))
        self.assertTrue(topo.endswith(" -> tier0 -> tier1"))
        self.assertLess(peak, 2 * 1024 * 1024, f"2k chain topology peak {peak / (1024 * 1024):.2f} MB (expected < 2 MB)")

    def test_r4_nit_disconnected_missing_parent_labeled_separately(self):
        # Nit: when alpha->beta is causally linked and an unlinked span in the same trace has a missing parent,
        # label the disconnected missing-parent note separately from the causal chain's missing parents.
        alpha = {"time": "2026-03-05T07:04:00.000Z", "level": "INFO", "service": {"name": "alpha"}, "message": "ok",
                 "trace_id": TRACE_A, "span_id": "0000000000000001", "status": 200}
        beta = {"time": "2026-03-05T07:04:00.010Z", "level": "INFO", "service": {"name": "beta"}, "message": "ok",
                "trace_id": TRACE_A, "span_id": "0000000000000002", "parent_span_id": "0000000000000001", "status": 200}
        orphan = {"time": "2026-03-05T07:04:00.020Z", "level": "INFO", "service": {"name": "orphan"}, "message": "ok",
                  "trace_id": TRACE_A, "span_id": "0000000000000099", "parent_span_id": "000000000000dead", "status": 200}
        self.pull([ev(alpha, dt=0, st="app:alpha"), ev(beta, dt=0, st="app:beta"), ev(orphan, dt=0, st="app:orphan")])
        fs = self.mod.findings(self.ed)
        self.assertEqual(len(fs), 1)
        self.assertNotIn("missing parent spans in collected logs:", fs[0]["detail"])
        self.assertIn("unlinked spans in same trace missing parent:", fs[0]["detail"])
        self.assertIn("000000000000dead before orphan", fs[0]["detail"])

    def test_r5_error_true_with_status_200_fails_in_all_forms(self):
        # #125: JSON boolean error:true (and string "true") alongside status=200 must mark the span failed
        # across plain, dotted, and nested shapes and all transport forms (plain, URL, Base64), matching 503.
        base = {
            "time": "2026-03-05T07:04:00.000Z", "level": "INFO", "service": {"name": "edge"}, "message": "done",
            "trace_id": TRACE_A, "span_id": "0000000000000001",
        }
        back_ok = {
            "time": "2026-03-05T07:04:00.010Z", "level": "INFO", "service": {"name": "backend"}, "message": "done",
            "trace_id": TRACE_A, "span_id": "0000000000000002", "parent_span_id": "0000000000000001", "status": 200,
        }
        cases = (
            ("plain_bool", {**base, "status": 200, "error": True}),
            ("plain_str", {**base, "status": 200, "error": "true"}),
            ("dotted", {**base, "http.response.status_code": 200, "event.error": True}),
            ("nested", {**base, "http": {"response": {"status_code": 200}}, "event": {"error": True}}),
        )
        for shape, edge in cases:
            for form in FORMS:
                with self.subTest(shape=shape, form=form):
                    self.setUp()
                    self.pull([ev(edge, dt=0, form=form, st="app:edge"),
                               ev(back_ok, dt=0, form=form, st="app:backend")])
                    fs = self.mod.findings(self.ed)
                    self.assertEqual(len(fs), 1)
                    self.assertEqual(fs[0]["rule"], "tracing.failure")
                    self.assertEqual(fs[0]["outcome"], "failure")

        # Control: error:false (bool or string) alongside status=200 must stay success, never failure/unclear.
        for val in (False, "false"):
            with self.subTest(control_error=val):
                self.setUp()
                edge_ok = {**base, "status": 200, "error": val}
                self.pull([ev(edge_ok, dt=0, st="app:edge"), ev(back_ok, dt=0, st="app:backend")])
                fs = self.mod.findings(self.ed)
                self.assertEqual(len(fs), 1)
                self.assertEqual(fs[0]["rule"], "tracing.chain")
                self.assertEqual(fs[0]["outcome"], "success")

    def test_r5_non_event_error_keys_do_not_fail_successful_span(self):
        # #125 follow-up: only event-owned `error` and `event.error` count; foreign paths ending in `.error`
        # (request.body.error, previous_attempt.error, dotted collector.error) must NOT turn a 200/success span
        # into tracing.failure in any transport form (plain, URL, Base64).
        edge_ok = {
            "time": "2026-03-05T07:04:00.000Z", "level": "INFO", "service": {"name": "edge"}, "message": "done",
            "trace_id": TRACE_A, "span_id": "0000000000000001", "status": 200, "outcome": "success",
        }
        back_base = {
            "time": "2026-03-05T07:04:00.010Z", "level": "INFO", "service": {"name": "backend"}, "message": "done",
            "trace_id": TRACE_A, "span_id": "0000000000000002", "parent_span_id": "0000000000000001",
            "status": 200, "outcome": "success",
        }
        fp_cases = (
            ("request.body.error", {**back_base, "request": {"body": {"error": True}}}),
            ("previous_attempt.error", {**back_base, "previous_attempt": {"error": True}}),
            ("collector.error", {**back_base, "collector.error": True}),
        )
        for label, child in fp_cases:
            for form in FORMS:
                with self.subTest(foreign_key=label, form=form):
                    self.setUp()
                    self.pull([ev(edge_ok, dt=0, form=form, st="app:edge"),
                               ev(child, dt=0, form=form, st="app:backend")])
                    fs = self.mod.findings(self.ed)
                    self.assertEqual(len(fs), 1)
                    self.assertEqual(fs[0]["rule"], "tracing.chain")
                    self.assertEqual(fs[0]["outcome"], "success")

    def test_157_incident_collect_preserves_unclear_outcome_all_forms(self):
        # #157: collect.module_step must keep structured outcome="unclear" across plain, Base64, and URL forms
        # so answers._is_unconfirmed_attempt sees it as unconfirmed.
        from voyager.analyzers.incident import collect

        edge = {
            "time": "2026-03-05T07:04:00.000Z", "level": "INFO", "service": {"name": "edge"}, "message": "done",
            "trace_id": TRACE_A, "span_id": "0000000000000001", "status": 200, "outcome": "failure",
        }
        back = {
            "time": "2026-03-05T07:04:00.010Z", "level": "INFO", "service": {"name": "backend"}, "message": "done",
            "trace_id": TRACE_A, "span_id": "0000000000000002", "parent_span_id": "0000000000000001",
            "status": 200, "outcome": "success",
        }
        for form in FORMS:
            with self.subTest(form=form):
                self.setUp()
                self.pull([ev(edge, dt=0, form=form, st="app:edge"),
                           ev(back, dt=0, form=form, st="app:backend")])
                res, *_ = collect.prepare(self.ed)       # daily work is no step: every row is in all_findings
                steps = [{"f": f} for f in res["all_findings"] if f["rule"] == "tracing.chain"]
                self.assertEqual(len(steps), 1)
                self.assertEqual(steps[0]["f"].get("outcome"), "unclear")
                self.assertTrue(incident._is_unconfirmed_attempt(steps[0]))


if __name__ == "__main__":
    unittest.main()
