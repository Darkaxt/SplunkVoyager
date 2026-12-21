"""Module 10, Firewall, IPS & Non-DNS Flows (`firewall`) tests: discovery, IPS/threat alerts,
rolling 3600s vertical port scans and horizontal host sweeps, denied-egress bursts, direct-IP
non-DNS flows (with zero Module 2 `dns` overlap and DNS-presence guard), plain/base64/url dedup,
publication typed-slot masking, single-pass streaming, and function-size hygiene. Invented data only."""
from __future__ import annotations

import ast
import base64
import inspect
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import quote

from voyager import analyzers, mapper_store, report_scope
from voyager.analyzers import incident
from voyager.analyzers.incident import answers, phases
from voyager.families import ledger

T0 = 1_773_600_000.0


def ev(raw: str, dt: float = 0.0, *, host: str = "fw01.corp.example",
       st: str = "corp:fw", idx: str = "main") -> dict:
    return {"_time": T0 + dt, "host": host, "sourcetype": st, "index": idx, "_raw": raw}


def dns_answer_row(client: str, domain: str, answer_ip: str, dt: float = 0.0, ttl: int = 300) -> dict:
    payload = json.dumps({
        "src_ip": client, "dest_ip": "10.0.0.53",
        "dns": {
            "question": {"name": domain, "type": "A"},
            "response_code": "NOERROR",
            "answers": [{"name": domain, "type": "A", "data": answer_ip, "ttl": ttl}],
        },
    })
    return ev(payload, dt=dt, host="dns01.corp.example", st="corp:dns")


class FirewallModuleTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.inv = self.root / "case-fw"
        self.ed = self.inv / "entities"
        self.ed.mkdir(parents=True)
        (self.inv / "investigation.json").write_text(
            json.dumps({"slug": "case-fw", "name": "Firewall Test"}), encoding="utf-8",
        )
        self.mod = analyzers.installed().get("firewall")

    def pull(self, rows: list[dict], *, name: str = "p1", st: str = "corp:fw", idx: str = "main"):
        folder = self.ed / "seeds" / "01_k" / "raw" / name
        folder.mkdir(parents=True, exist_ok=True)
        sink = mapper_store.RawSink(self.ed, folder, {"index": idx, "sourcetype": st})
        w = {"n": 1, "earliest": T0 - 60, "latest": T0 + 86400}
        try:
            sink.begin(w)
            sink.rows(rows)
            sink.commit(w, len(rows))
        finally:
            sink.close()

    def report_md(self, seed: str = "10.0.0.25") -> str:
        (self.ed / "case.json").write_text(
            json.dumps({"seeds": [{"value": seed, "slug": "k"}]}), encoding="utf-8",
        )
        res, model, _, _ = incident.prepare(self.ed)
        return incident.markdown("Firewall Test", res, model)

    # --- 1. Discovery, ledger, version & scope ---

    def test_discovery_ledger_and_report_scope(self):
        self.assertIsNotNone(self.mod, "firewall analyzer not discovered")
        self.assertEqual(self.mod.name, "firewall")
        self.assertEqual(self.mod.consumes, {"network": None})
        self.assertEqual(self.mod.keeps, ("fw_alert", "fw_deny_burst", "direct_ip_flow"))
        self.assertEqual(self.mod.selection_version, 1)

        self.assertEqual(ledger.validate_ledger(), [])
        self.assertTrue(ledger.is_analyzed("network"))

        self.assertGreaterEqual(incident.REPORT_VERSION, 118)
        s = incident.REPORT_SCOPE[118]
        self.assertTrue(report_scope.valid(s), s)
        self.assertEqual(s["families"], {"network"})
        self.assertEqual((s.get("rebuild"), s.get("analyzer"), s.get("stored_inputs")), (True, "firewall", True))

        for rule in ("firewall.threat_alert", "firewall.port_scan", "firewall.deny_burst", "firewall.direct_ip_flow"):
            self.assertIn(rule, answers._NON_COMMAND_RULES)
        self.assertEqual(phases.phase_of({"rule": "firewall.threat_alert"}), "network")
        self.assertEqual(phases.phase_of({"rule": "firewall.port_scan"}), "probing")
        self.assertEqual(phases.phase_of({"rule": "firewall.deny_burst"}), "follow")
        self.assertEqual(phases.phase_of({"rule": "firewall.direct_ip_flow"}), "follow")

    # --- 2. Threat / IPS alerts, martian drops & domain threat-object alerts ---

    def test_threat_alerts_cover_ips_domain_risk_and_martian_with_honest_outcomes(self):
        rows = [
            # 1) IPS alert allowed (detect-only) -> outcome="success", high, emits connected-to fact
            ev("src=10.0.0.25 dst=198.51.100.40 dpt=443 proto=tcp action=allow rule=ips-exploit-detect risk_score=85", 0),
            # 2) IPS reset/block -> outcome="failure", medium, NO fact
            ev("src=10.0.0.25 dst=198.51.100.41 dpt=4444 proto=tcp action=reset rule=ips-c2-block risk_score=90", 5),
            # 3) Domain threat-object record (no dest_ip) -> outcome="unknown", high (risk >= 80), NO fact
            ev("src_ip=10.0.0.25 threat_object_type=domain domain=beacon.example.net request_count=15 risk_score=85", 10),
            # 4) Low-risk domain threat record (risk < 50) -> ignored
            ev("src_ip=10.0.0.25 threat_object_type=domain domain=benign.example.org request_count=2 risk_score=10", 12),
            # 5) Kernel martian drop -> outcome="failure", medium, NO fact
            ev("martian source 10.0.0.1 from 203.0.113.88, on dev eth0", 15),
        ]
        self.pull(rows)
        fs, (_, rels) = self.mod.findings_and_facts(self.ed)
        al = [f for f in fs if f["rule"] == "firewall.threat_alert"]
        self.assertEqual(len(al), 4, al)
        self.assertEqual([(f["t0"] - T0, f["outcome"], f["severity"]) for f in al], [
            (0.0, "success", "high"),
            (5.0, "failure", "medium"),
            (10.0, "unknown", "high"),
            (15.0, "failure", "medium"),
        ])
        self.assertEqual(
            [(r["source"], r["kind"], r["target"]) for r in rels],
            [("ip:10.0.0.25", "connected-to", "ip:198.51.100.40")],
        )

    # --- 3. Vertical port scan & horizontal host sweep (rolling 3600s) ---

    def test_port_scan_vertical_and_horizontal_sweep_with_rolling_spread_control(self):
        rows = []
        # 1) Vertical port scan: 12 distinct ports via Zeek REJ within 60s -> fires vertical port_scan
        for p in range(20, 32):
            rows.append(ev(json.dumps({
                "id.orig_h": "10.0.0.25", "id.orig_p": 50000 + p,
                "id.resp_h": "10.0.0.90", "id.resp_p": p,
                "proto": "tcp", "conn_state": "REJ",
            }), dt=p * 2))
        # 2) Horizontal sweep: 11 distinct hosts on port 445 via firewall deny within 60s -> fires horizontal scan
        for h in range(1, 12):
            rows.append(ev(
                f"src=10.0.0.30 dst=10.0.0.{100 + h} dpt=445 proto=tcp action=deny rule=deny-smb",
                dt=100 + h * 3,
            ))
        # 3) Control: 12 distinct ports spread >3600s apart (one every 500s => max 8 in any 3600s window) -> ZERO scan!
        for i in range(12):
            rows.append(ev(
                f"src=10.0.0.40 dst=10.0.0.99 dpt={8000 + i} proto=tcp action=deny rule=default-deny",
                dt=i * 500,
            ))
        self.pull(rows)
        fs, (_, rels) = self.mod.findings_and_facts(self.ed)
        scans = [f for f in fs if f["rule"] == "firewall.port_scan"]
        self.assertEqual(len(scans), 2, scans)
        self.assertTrue(all(f["outcome"] == "failure" and f["severity"] == "medium" for f in scans), scans)
        # Vertical scan must NOT also emit a duplicate deny_burst for the same host pair
        denies = [f for f in fs if f["rule"] == "firewall.deny_burst"]
        self.assertEqual(denies, [], denies)
        self.assertEqual(rels, [])

    # --- 4. Denied-egress burst (rolling 3600s) ---

    def test_deny_burst_rolling_3600s_and_spread_control(self):
        rows = []
        # 1) 12 blocked egress attempts to external IP on port 443 within 600s -> ONE deny_burst
        for i in range(12):
            rows.append(ev(
                "session denied 10.0.0.25/51000->198.51.100.77/443",
                dt=i * 40,
            ))
        # 2) Control: 12 blocked attempts spaced 500s apart (max 8 in 3600s) -> ZERO deny_burst!
        for i in range(12):
            rows.append(ev(
                "session denied 10.0.0.26/52000->198.51.100.78/443",
                dt=i * 500,
            ))
        self.pull(rows)
        fs, (_, rels) = self.mod.findings_and_facts(self.ed)
        db = [f for f in fs if f["rule"] == "firewall.deny_burst"]
        self.assertEqual(len(db), 1, db)
        self.assertEqual((db[0]["count"], db[0]["outcome"], db[0]["severity"]), (12, "failure", "medium"))
        self.assertIn("10.0.0.25", db[0]["addresses"])
        self.assertIn("198.51.100.77", db[0]["addresses"])
        self.assertEqual(rels, [])

    # --- 5. Direct-IP (non-DNS) flows & zero overlap with Module 2 `dns` ---

    def test_direct_ip_flow_suppressed_when_dns_unobserved_and_skips_dns_answered_ips(self):
        # Step A: NO DNS telemetry in case -> direct_ip_flow MUST NOT fire (honest absence!)
        flow_raw = json.dumps({
            "id.orig_h": "10.0.0.25", "id.orig_p": 54321,
            "id.resp_h": "203.0.113.50", "id.resp_p": 8443,
            "proto": "tcp", "conn_state": "SF", "orig_ip_bytes": 12000, "resp_ip_bytes": 4000,
        })
        self.pull([ev(flow_raw, dt=10)], name="p_fw_only", st="corp:fw")
        self.assertEqual([f for f in self.mod.findings(self.ed) if f["rule"] == "firewall.direct_ip_flow"], [])

        # Step B: Add DNS telemetry resolving 203.0.113.60 (NOT .50), plus:
        # - established flow to .60 (DNS-answered -> MUST be skipped by firewall, owned by dns!)
        # - policy-allow-only flow to .51 (no reply bytes/conn_state -> outcome="unknown", low, NO fact)
        # - internal-to-internal flow 10.0.0.25 -> 10.0.0.80 -> MUST be ignored (internal!)
        self.pull([
            dns_answer_row("10.0.0.25", "api.example.org", "203.0.113.60", dt=0),
        ], name="p_dns", st="corp:dns")
        self.pull([
            ev(json.dumps({
                "id.orig_h": "10.0.0.25", "id.orig_p": 54322,
                "id.resp_h": "203.0.113.60", "id.resp_p": 443,
                "proto": "tcp", "conn_state": "SF", "orig_ip_bytes": 500, "resp_ip_bytes": 800,
            }), dt=15),
            ev("src=10.0.0.25 dst=203.0.113.51 dpt=8080 proto=tcp action=allow rule=allow-egress", dt=20),
            ev(json.dumps({
                "id.orig_h": "10.0.0.25", "id.orig_p": 54323,
                "id.resp_h": "10.0.0.80", "id.resp_p": 443,
                "proto": "tcp", "conn_state": "SF", "orig_ip_bytes": 500, "resp_ip_bytes": 800,
            }), dt=25),
        ], name="p_fw2", st="corp:fw")

        fs, (_, rels) = self.mod.findings_and_facts(self.ed)
        dip = [f for f in fs if f["rule"] == "firewall.direct_ip_flow"]
        self.assertEqual(len(dip), 2, dip)
        by_dst = {next(a for a in f["addresses"] if a != "10.0.0.25"): f for f in dip}
        self.assertIn("203.0.113.50", by_dst)
        self.assertIn("203.0.113.51", by_dst)
        self.assertNotIn("203.0.113.60", by_dst)  # Owned by Module 2 `dns`!
        self.assertEqual((by_dst["203.0.113.50"]["outcome"], by_dst["203.0.113.50"]["severity"]), ("success", "medium"))
        self.assertEqual((by_dst["203.0.113.51"]["outcome"], by_dst["203.0.113.51"]["severity"]), ("unknown", "low"))
        # Only confirmed reached flow (.50) emits a connected-to fact (never policy-allow-only .51!)
        self.assertEqual(
            [(r["source"], r["kind"], r["target"]) for r in rels],
            [("ip:10.0.0.25", "connected-to", "ip:203.0.113.50")],
        )

    # --- 6. Plain / Base64 / URL dedup ---

    def test_encoded_views_dedup_into_one_finding_preserving_all_three_refs(self):
        raw = "src=10.0.0.25 dst=198.51.100.40 dpt=443 proto=tcp action=alert rule=ips-exploit-detect risk_score=85"
        b64 = "data:text/plain;base64," + base64.b64encode(raw.encode()).decode("ascii")
        url = quote(raw, safe="")
        self.pull([ev(raw, 0), ev(b64, 0), ev(url, 0)])
        fs = [f for f in self.mod.findings(self.ed) if f["rule"] == "firewall.threat_alert"]
        self.assertEqual(len(fs), 1, fs)
        self.assertEqual(len(fs[0]["proof"][0]["records"]), 3)

    # --- 7. End-to-end publication masking across linked multi-source pair ---

    def test_publication_typed_slots_mask_all_dynamic_values_across_linked_sources(self):
        from voyager.analyzers.incident import workspace as ws_mod
        from voyager.sources import digest, digest_inputs, github, publish_files

        seed = "10.0.0.25"
        rule_8 = "88123456"
        rule_tok = "SecretCorpIpsRule"
        svc_2 = "QX"
        threat_dom = "99887766.bad-beacon.example.net"
        custom_proto = "ProtoZ9"

        # Two separate sources sharing seed 10.0.0.25 AND non-seed account svc_net so episodes link honestly
        # without ever listing the logging firewall appliance (fw01.corp.example) in finding hosts (#225)!
        self.pull([
            ev(
                f"src={seed} dst=198.51.100.90 dpt=4444 proto={custom_proto} network.protocol={svc_2} "
                f"user=svc_net action=alert rule={rule_tok}_{rule_8} risk_score=90",
                dt=0, st="corp:fw1",
            ),
        ], name="p_src1", st="corp:fw1")
        self.pull([
            ev(
                f"src_ip={seed} user=svc_net threat_object_type=domain domain={threat_dom} request_count=20 risk_score=88",
                dt=60, st="corp:fw2",
            ),
        ], name="p_src2", st="corp:fw2")

        local_md = self.report_md(seed=seed)
        for v in (rule_8, rule_tok, svc_2, threat_dom, custom_proto):
            self.assertIn(v, local_md, f"local report should keep {v}")

        res, model, _, _ = incident.prepare(self.ed)
        snap = ws_mod.snapshot(res, model, ed=self.ed)
        parts = digest_inputs.parts_of(self.ed, res, model, snap)
        self.assertIsNotNone(parts)
        parts["generation"] = "gen-fw-pub"
        pseudo = lambda k, n: f"{'ix' if k == 'index' else 'st'}-fw{abs(hash(n)) % 999:03d}"
        with mock.patch.object(digest_inputs, "published_parts", return_value=(parts, "none")):
            body = digest.build(
                self.ed, pseudo, "inv-0123456789",
                report={"file": (incident.REPORT_VERSION, True, None), "commit": "abcdef1"},
            )
        pub_md = digest.report_markdown(body, "inv-0123456789")
        pub_html = digest.report_html(pub_md)

        class _OkGH:
            repo = "owner/shapes"

            def put_file(self, path, text, msg):
                return "abcdef1234567890"

        class _FailGH:
            repo = "owner/shapes"

            def put_file(self, path, text, msg):
                raise github.PostError("unavailable")

        plan_files = publish_files.plan_investigation(_OkGH(), "inv-0123456789", body)
        plan_fallback = publish_files.plan_investigation(_FailGH(), "inv-0123456789", body)
        self.assertTrue(plan_files["files_ok"])
        self.assertFalse(plan_fallback["files_ok"])
        self.assertIn("### What happened", plan_files["text"])
        self.assertIn("### What happened", plan_fallback["text"])

        planted = (rule_8, rule_tok, threat_dom, custom_proto, f"service {svc_2}")
        for label, text in (
            ("digest", body),
            ("pub_md", pub_md),
            ("pub_html", pub_html),
            ("files_issue_body", plan_files["text"]),
            ("fallback_issue_body", plan_fallback["text"]),
        ):
            for val in planted:
                self.assertNotIn(val, text, f"planted value {val!r} leaked in {label}")

    # --- 8. Single-pass, streaming (no fetchall), function size & compatible_in_store ---

    def test_single_pass_streaming_no_fetchall_and_function_sizes(self):
        from voyager.analyzers import firewall as fw_mod

        self.pull([
            ev("src=10.0.0.25 dst=198.51.100.40 dpt=443 proto=tcp action=alert rule=ips-detect risk_score=80", 0),
        ])
        (self.ed / "case.json").write_text(
            json.dumps({"seeds": [{"value": "10.0.0.25", "slug": "k"}]}), encoding="utf-8",
        )
        with mock.patch.object(self.mod, "_build_db", wraps=self.mod._build_db) as spy:
            incident.prepare(self.ed)
        self.assertEqual(spy.call_count, 1, f"_build_db called {spy.call_count} times in one report")

        src_path = Path(inspect.getsourcefile(fw_mod))
        src = src_path.read_text(encoding="utf-8")
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                span = node.end_lineno - node.lineno + 1
                self.assertLessEqual(span, 150, f"{node.name} is {span} lines (>150)")
                if node.name.startswith(("_pass_", "_flush_", "_emit_")):
                    fn_src = ast.get_source_segment(src, node) or ""
                    self.assertNotIn("fetchall", fn_src, f"{node.name} must stream cursor without fetchall()")

    def test_compatible_in_store_positive_evidence(self):
        con = sqlite3.connect(":memory:")
        self.addCleanup(con.close)
        self.assertFalse(self.mod.compatible_in_store(con))
        con.execute("CREATE TABLE kind_fam (run TEXT, tag TEXT, sig TEXT, fam TEXT, role TEXT, action TEXT, fields TEXT)")
        con.execute("INSERT INTO kind_fam VALUES ('r1','t','s1','http','','GET','{}')")
        self.assertFalse(self.mod.compatible_in_store(con))
        # Pure DNS query row -> NOT firewall compatible
        con.execute(
            "INSERT INTO kind_fam VALUES ('r1','t','s2','network','','',?)",
            (json.dumps({"src_ip": "10.0.0.1", "dest_ip": "10.0.0.53", "dns_type": "A", "domain": "example.org"}),),
        )
        self.assertFalse(self.mod.compatible_in_store(con))
        # Firewall deny row -> compatible!
        con.execute(
            "INSERT INTO kind_fam VALUES ('r1','t','s3','network','','',?)",
            (json.dumps({"src_ip": "10.0.0.1", "dest_ip": "198.51.100.10", "action": "deny", "dest_port": "443"}),),
        )
        self.assertTrue(self.mod.compatible_in_store(con))

    def test_shared_scaffolding_count_once_running_aggregates_and_no_sensor_hosts(self):
        from voyager.analyzers import firewall as fw_mod

        # #223: identical duplicate deny row repeated 12 times at same timestamp -> counts ONCE (ZERO deny_burst!)
        dup = "session denied 10.0.0.50/51000->198.51.100.88/443"
        # #225: alert logged by appliance fw-appliance.corp.example must NOT list fw-appliance in hosts!
        alert = "src=10.0.0.51 dst=198.51.100.89 dpt=4444 proto=tcp action=alert rule=ips-detect risk_score=85"
        self.pull(
            [ev(dup, dt=0, host="fw-appliance.corp.example") for _ in range(12)]
            + [ev(alert, dt=5, host="fw-appliance.corp.example")]
        )
        fs = self.mod.findings(self.ed)
        self.assertEqual([f for f in fs if f["rule"] == "firewall.deny_burst"], [], fs)
        al = [f for f in fs if f["rule"] == "firewall.threat_alert"]
        self.assertEqual(len(al), 1, al)
        self.assertEqual(al[0]["hosts"], [])

        # #224 & #226: uses typed_common.ProofAgg in open episodes, zero resident row bodies
        src = (
            inspect.getsource(fw_mod.FirewallAnalyzer._pass_scans) + "\n"
            + inspect.getsource(fw_mod.FirewallAnalyzer._pass_deny_bursts) + "\n"
            + inspect.getsource(fw_mod.FirewallAnalyzer._pass_direct_ip)
        )
        self.assertNotIn("json.loads", src)
        self.assertIn("ProofAgg", inspect.getsource(fw_mod))


if __name__ == "__main__":
    unittest.main()
