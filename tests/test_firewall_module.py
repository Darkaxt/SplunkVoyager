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
            # 1) IPS alert allowed WITH established SF state -> outcome="success", high, emits connected-to fact (#228)
            ev(json.dumps({
                "id.orig_h": "10.0.0.25", "id.orig_p": 50010,
                "id.resp_h": "198.51.100.40", "id.resp_p": 443,
                "proto": "tcp", "action": "allow", "rule": "ips-exploit-detect", "risk_score": 85, "conn_state": "SF",
            }), 0),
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

        pkg_dir = Path(inspect.getsourcefile(fw_mod)).parent
        for src_path in sorted(pkg_dir.glob("*.py")):
            raw_bytes = src_path.read_bytes()
            src = raw_bytes.decode("utf-8")
            self.assertLessEqual(len(src.splitlines()), 1000, f"{src_path.name} >1000 lines")
            self.assertLessEqual(len(raw_bytes), 48 * 1024, f"{src_path.name} >48 KiB")
            tree = ast.parse(src)
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    span = node.end_lineno - node.lineno + 1
                    self.assertLessEqual(span, 150, f"{src_path.name}:{node.name} is {span} lines (>150)")
                    if node.name.startswith(("_pass_", "_flush_", "_emit_")):
                        fn_src = ast.get_source_segment(src, node) or ""
                        self.assertNotIn("fetchall", fn_src, f"{src_path.name}:{node.name} must stream without fetchall()")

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
        from voyager.analyzers.firewall import emit as fw_emit

        src = (
            inspect.getsource(fw_mod.FirewallAnalyzer._pass_scans) + "\n"
            + inspect.getsource(fw_mod.FirewallAnalyzer._pass_deny_bursts) + "\n"
            + inspect.getsource(fw_mod.FirewallAnalyzer._pass_direct_ip)
        )
        self.assertNotIn("json.loads", src)
        self.assertIn("ProofAgg", inspect.getsource(fw_emit))

    # --- 9. Audit Round 1 regressions: #228 and #230-#241 ---

    def test_issue_228_reachability_unified_across_alerts_and_flows(self):
        rows = [
            # 1) Policy allow with threat rule & risk score, NO reply/established state -> unknown/low, NO fact
            ev("src=10.0.0.25 dst=198.51.100.40 dpt=443 proto=tcp action=allow rule=ips-exploit-detect risk_score=85", 0),
            # 2) Policy allow with threat rule AND failed handshake REJ/S0 -> failure/medium, NO fact
            ev(json.dumps({
                "id.orig_h": "10.0.0.25", "id.orig_p": 51001,
                "id.resp_h": "198.51.100.41", "id.resp_p": 443,
                "proto": "tcp", "action": "allow", "rule": "ips-exploit-detect", "risk_score": 85, "conn_state": "REJ",
            }), 5),
            # 3) Alert with positive response bytes (no conn_state) -> success/high, emits connected-to fact!
            ev("src=10.0.0.25 dst=198.51.100.42 dpt=443 proto=tcp action=alert rule=ips-c2-hit destination.bytes=512", 10),
            # 4) Policy allow with established SF state -> success/high, emits connected-to fact!
            ev(json.dumps({
                "id.orig_h": "10.0.0.25", "id.orig_p": 51002,
                "id.resp_h": "198.51.100.43", "id.resp_p": 443,
                "proto": "tcp", "action": "allow", "rule": "ips-exploit-detect", "risk_score": 85, "conn_state": "SF",
            }), 15),
        ]
        self.pull(rows)
        fs, (_, rels) = self.mod.findings_and_facts(self.ed)
        al = sorted((f["t0"] - T0, f["outcome"], f["severity"]) for f in fs if f["rule"] == "firewall.threat_alert")
        self.assertEqual(al, [
            (0.0, "unknown", "low"),
            (5.0, "failure", "medium"),
            (10.0, "success", "high"),
            (15.0, "success", "high"),
        ])
        targets = sorted(r["target"] for r in rels if r["kind"] == "connected-to")
        self.assertEqual(targets, ["ip:198.51.100.42", "ip:198.51.100.43"])

    def test_issue_230_threat_metadata_never_drops_scans_or_deny_bursts_or_ips_rule(self):
        rows = []
        # 1) 10 denials on 10 distinct ports WITH blocklist rule + risk_score=50 -> BOTH alerts AND vertical port_scan!
        for p in range(100, 110):
            rows.append(ev(
                f"src=10.0.0.25 dst=198.51.100.50 dpt={p} proto=tcp action=deny rule=blocklist-deny risk_score=50",
                dt=p - 100,
            ))
        # 2) 10 same-port denials WITH risk_score=55 -> BOTH alerts AND deny_burst!
        for i in range(10):
            rows.append(ev(
                "src=10.0.0.26 dst=198.51.100.51 dpt=443 proto=tcp action=deny rule=blocklist-c2 risk_score=55",
                dt=100 + i * 5,
            ))
        # 3) 10 failed handshakes (REJ) on 10 distinct ports WITH risk_score=50 -> ALSO fires port_scan!
        for p in range(200, 210):
            rows.append(ev(json.dumps({
                "id.orig_h": "10.0.0.28", "id.orig_p": 52000 + p,
                "id.resp_h": "198.51.100.53", "id.resp_p": p,
                "proto": "tcp", "conn_state": "REJ", "risk_score": 50,
            }), dt=150 + (p - 200)))
        # 4) Low-risk threat_object_type must NOT short-circuit an explicit IPS policy rule!
        rows.append(ev(
            "src_ip=10.0.0.27 dst=198.51.100.52 dpt=443 proto=tcp action=allow rule=ips-explicit threat_object_type=domain risk_score=10",
            dt=200,
        ))
        self.pull(rows)
        fs = self.mod.findings(self.ed)
        self.assertEqual(len([f for f in fs if f["rule"] == "firewall.port_scan"]), 2, fs)
        self.assertEqual(len([f for f in fs if f["rule"] == "firewall.deny_burst"]), 1, fs)
        self.assertTrue(
            any(f["rule"] == "firewall.threat_alert" and "10.0.0.27" in f["addresses"] for f in fs),
            fs,
        )

    def test_issue_231_shared_flow_clock_and_client_specific_strict_dns_ownership(self):
        from voyager.analyzers.dns import ANALYZER as dns_mod

        # DNS answer at T0 with TTL=300 (valid (T0, T0+300), same-client expired (T0, T0+3900) strictly!)
        self.pull([
            dns_answer_row("10.0.0.25", "app.example.org", "203.0.113.70", dt=0, ttl=300),
        ], name="p_dns", st="corp:dns")
        # 1) Same client, native ts = T0 + 20, envelope _time = T0 + 5000 -> DNS owns it; firewall MUST NOT report!
        # 2) Different client 10.0.0.26 at T0 + 400 (after TTL=300 expiry!) -> DNS does NOT own; firewall MUST report!
        # 3) Same client 10.0.0.25 at exact T0 + 300 + 3600 = T0 + 3900 -> DNS does NOT own; firewall MUST report!
        # 4) Different client 10.0.0.27 at T0 + 100 (within TTL=300!) -> DNS owns ("other"); firewall MUST NOT report!
        self.pull([
            ev(json.dumps({
                "ts": T0 + 20, "id.orig_h": "10.0.0.25", "id.orig_p": 50001,
                "id.resp_h": "203.0.113.70", "id.resp_p": 443,
                "proto": "tcp", "conn_state": "SF", "orig_ip_bytes": 500, "resp_ip_bytes": 500,
            }), dt=5000),
            ev(json.dumps({
                "ts": T0 + 400, "id.orig_h": "10.0.0.26", "id.orig_p": 50002,
                "id.resp_h": "203.0.113.70", "id.resp_p": 443,
                "proto": "tcp", "conn_state": "SF", "orig_ip_bytes": 500, "resp_ip_bytes": 500,
            }), dt=400),
            ev(json.dumps({
                "ts": T0 + 3900, "id.orig_h": "10.0.0.25", "id.orig_p": 50003,
                "id.resp_h": "203.0.113.70", "id.resp_p": 443,
                "proto": "tcp", "conn_state": "SF", "orig_ip_bytes": 500, "resp_ip_bytes": 500,
            }), dt=3900),
            ev(json.dumps({
                "ts": T0 + 100, "id.orig_h": "10.0.0.27", "id.orig_p": 50004,
                "id.resp_h": "203.0.113.70", "id.resp_p": 443,
                "proto": "tcp", "conn_state": "SF", "orig_ip_bytes": 500, "resp_ip_bytes": 500,
            }), dt=100),
        ], name="p_flows", st="corp:fw")

        dns_fs = dns_mod.findings(self.ed)
        fw_fs = [f for f in self.mod.findings(self.ed) if f["rule"] == "firewall.direct_ip_flow"]
        # DNS should report 10.0.0.25 (at T0+20) and 10.0.0.27 (other, at T0+100)
        dns_clients = {f["addresses"][0] for f in dns_fs}
        self.assertEqual(dns_clients, {"10.0.0.25", "10.0.0.27"}, dns_fs)
        # Firewall must report ONLY (10.0.0.26 @ T0+400) and (10.0.0.25 @ T0+3900) — zero overlap, zero gap!
        fw_pairs = sorted((f["addresses"][0], f["t0"] - T0) for f in fw_fs)
        self.assertEqual(fw_pairs, [("10.0.0.25", 3900.0), ("10.0.0.26", 400.0)], fw_fs)

    def test_issue_232_explicit_internal_or_ingress_direction_never_outbound(self):
        self.pull([dns_answer_row("10.0.0.99", "x.example.org", "203.0.113.1", dt=0)], name="p_dns", st="corp:dns")
        self.pull([
            ev("src=10.0.0.25 dst=203.0.113.80 dpt=443 proto=tcp action=allow destination.bytes=500 network.direction=internal", 10),
            ev("src=10.0.0.25 dst=203.0.113.81 dpt=443 proto=tcp action=allow destination.bytes=500 network.direction=ingress", 15),
            ev("src=10.0.0.25 dst=203.0.113.82 dpt=443 proto=tcp action=allow destination.bytes=500 network.direction=outbound", 20),
            ev("src=198.51.100.9 dst=203.0.113.83 dpt=443 proto=tcp action=allow destination.bytes=500", 25),
        ], name="p_fw", st="corp:fw")
        fs, (_, rels) = self.mod.findings_and_facts(self.ed)
        dip = [f for f in fs if f["rule"] == "firewall.direct_ip_flow"]
        self.assertEqual(len(dip), 1, dip)
        self.assertIn("203.0.113.82", dip[0]["addresses"])
        self.assertEqual([(r["source"], r["target"]) for r in rels], [("ip:10.0.0.25", "ip:203.0.113.82")])

    def test_issue_233_canonical_decimal_ports_no_service_names_or_float_truncation(self):
        rows = []
        # 1) 10 denials with non-numeric service names under svc= -> MUST NOT fire port_scan, MUST fire deny_burst!
        for i in range(10):
            rows.append(ev(
                f"src=10.0.0.25 dst=198.51.100.60 svc=svc_label_{i} proto=tcp action=deny rule=deny-svc",
                dt=i * 5,
            ))
        # 2) Horizontal sweep mixing "443" and "00443" across 10 hosts -> MUST combine into ONE port-443 sweep!
        for h in range(1, 11):
            pstr = "00443" if h % 2 == 0 else "443"
            rows.append(ev(
                f"src=10.0.0.30 dst=10.0.0.{120 + h} dpt={pstr} proto=tcp action=deny rule=deny-https",
                dt=100 + h * 5,
            ))
        # 3) Float-formatted ports "80.1".."89.1" must NOT truncate to integer ports for a scan!
        for i in range(10):
            rows.append(ev(
                f"src=10.0.0.31 dst=198.51.100.61 dpt={80 + i}.5 proto=tcp action=deny rule=deny-flt",
                dt=200 + i * 5,
            ))
        self.pull(rows)
        fs = self.mod.findings(self.ed)
        scans = [f for f in fs if f["rule"] == "firewall.port_scan"]
        self.assertEqual(len(scans), 1, scans)
        self.assertIn("10.0.0.30", scans[0]["addresses"])
        self.assertIn("port 443", scans[0]["title"])
        bursts = sorted(f["addresses"][0] for f in fs if f["rule"] == "firewall.deny_burst")
        self.assertEqual(bursts, ["10.0.0.25", "10.0.0.31"], fs)

    def test_issue_234_later_disjoint_denial_burst_survives_earlier_vertical_scan(self):
        rows = []
        # 10 distinct ports at t=0..9 -> vertical scan [0, 9]
        for p in range(1000, 1010):
            rows.append(ev(
                f"src=10.0.0.25 dst=198.51.100.70 dpt={p} proto=tcp action=deny rule=deny-all",
                dt=p - 1000,
            ))
        # Then single port 443 denied every 300s from t=300 through t=9000 -> residual denial burst MUST fire!
        for t in range(300, 9001, 300):
            rows.append(ev(
                "src=10.0.0.25 dst=198.51.100.70 dpt=443 proto=tcp action=deny rule=deny-all",
                dt=t,
            ))
        self.pull(rows)
        fs = self.mod.findings(self.ed)
        self.assertEqual(len([f for f in fs if f["rule"] == "firewall.port_scan"]), 1, fs)
        bursts = [f for f in fs if f["rule"] == "firewall.deny_burst"]
        self.assertEqual(len(bursts), 1, fs)
        self.assertGreaterEqual(bursts[0]["t0"], T0 + 3600)
        self.assertGreaterEqual(bursts[0]["count"], 10)
        self.assertEqual(bursts[0]["count"], 18)

    def test_issue_235_policy_only_bytes_and_user_not_merged_into_confirmed_direct_ip(self):
        self.pull([dns_answer_row("10.0.0.99", "x.example.org", "203.0.113.1", dt=0)], name="p_dns", st="corp:dns")
        self.pull([
            ev("src=10.0.0.25 dst=203.0.113.90 dpt=443 proto=tcp action=allow bytes=2000000 user=alice rule=allow-pol", 10),
            ev("src=10.0.0.25 dst=203.0.113.90 dpt=443 proto=tcp action=allow destination.bytes=20 user=bob rule=allow-est", 11),
        ], name="p_fw", st="corp:fw")
        fs, (_, rels) = self.mod.findings_and_facts(self.ed)
        dip = sorted((f["outcome"], f["severity"], f["accounts"], f["detail"]) for f in fs if f["rule"] == "firewall.direct_ip_flow")
        self.assertEqual(len(dip), 2, dip)
        ok = [d for d in dip if d[0] == "success"][0]
        unk = [d for d in dip if d[0] == "unknown"][0]
        self.assertEqual(ok[1], "medium")  # confirmed is only 20 B (< 1 MB), NOT high!
        self.assertEqual(ok[2], ["bob"])
        self.assertNotIn("alice", ok[3])
        self.assertEqual(unk[1], "low")
        self.assertEqual(unk[2], ["alice"])
        self.assertEqual(len(rels), 1)

    def test_issue_236_237_prefilter_accepts_saddr_alias_and_scales_linearly(self):
        import time

        # #236: real RawSink pull path with saddr/daddr KV, XML endpoints, and normalized id_orig_h JSON
        self.pull([
            ev("saddr=192.0.2.25 daddr=198.51.100.40 dpt=443 proto=tcp action=alert", 0),
            ev("<event><saddr>192.0.2.26</saddr><daddr>198.51.100.41</daddr><dpt>443</dpt><action>alert</action></event>", 5),
            ev(json.dumps({"id_orig_h": "192.0.2.27", "id_resp_h": "198.51.100.42", "dpt": 443, "action": "alert"}), 10),
        ])
        al = [f for f in self.mod.findings(self.ed) if f["rule"] == "firewall.threat_alert"]
        self.assertEqual(len(al), 3, al)

        # #237: long unbroken unrelated token must reject in linear time (not quadratic!)
        huge = "A" * 25_000
        t0 = time.perf_counter()
        self.assertFalse(self.mod.may_keep(huge))
        elapsed = time.perf_counter() - t0
        self.assertLess(elapsed, 0.05, f"may_keep took {elapsed:.3f}s on 25 KB unbroken token (quadratic!)")

    def test_issue_238_239_240_241_dns_index_lazy_scan_overflow_and_ledger(self):
        from voyager.analyzers import typed_common

        # #240: non-finite numeric text never raises in typed_common.int_or_none; uint64 sentinel never aborts pull/scan
        self.assertIsNone(typed_common.int_or_none("inf"))
        self.assertIsNone(typed_common.int_or_none("nan"))
        self.assertIsNone(typed_common.int_or_none("1e400"))
        self.pull([
            ev("src=10.0.0.25 dst=198.51.100.91 dpt=443 proto=tcp action=alert rule=ips-big bytes=18446744073709551615", 0),
            ev("src=10.0.0.25 dst=198.51.100.92 dpt=443 proto=tcp action=alert rule=ips-inf bytes=inf", 5),
        ])
        al = [f for f in self.mod.findings(self.ed) if f["rule"] == "firewall.threat_alert"]
        self.assertEqual(len(al), 2, al)

        # #241: reads_fields includes dns_type and dns_rcode, excludes unused duration_ns/duration_seconds/src_packets
        rf = set(self.mod.reads_fields["network"])
        self.assertIn("dns_type", rf)
        self.assertIn("dns_rcode", rf)
        self.assertIn("time", rf)
        for unused in ("duration_ns", "duration_seconds", "src_packets"):
            self.assertNotIn(unused, rf)

        # #238: _pass_direct_ip must not run a per-flow SQL scan over dns_ans
        from voyager.analyzers import firewall as fw_mod

        self.assertNotIn("SELECT 1 FROM dns_ans", inspect.getsource(fw_mod.FirewallAnalyzer._pass_direct_ip))

        # #239: non-qualifying repeated refused port must not call refs_and_n for non-qualifying rows
        with mock.patch("voyager.analyzers.firewall.refs_and_n", wraps=typed_common.refs_and_n) as spy:
            self.pull([
                ev(f"src=10.0.0.44 dst=198.51.100.95 dpt=443 proto=tcp action=deny rule=deny-one", dt=i * 10)
                for i in range(9)
            ], name="p_nonqual")
            self.mod.findings(self.ed)
        # Only the 2 alert rows from earlier in this test should call refs_and_n (never the 9 non-qualifying denies!)
        self.assertEqual(spy.call_count, 2, f"refs_and_n called {spy.call_count} times (expected 2 for alerts only)")

    # --- 10. Audit Round 2 regressions: #242-#245 and #247 ---

    def test_issue_242_out_of_order_native_vs_envelope_time_preserves_scan_and_deny_proof(self):
        # Exact probe: native ts 0..9 while envelope _time is 100..91 (reverse order!)
        rows = []
        for i in range(10):
            rows.append(ev(json.dumps({
                "ts": T0 + i, "id.orig_h": "10.0.0.25", "id.orig_p": 50000 + i,
                "id.resp_h": "198.51.100.80", "id.resp_p": 1000 + i,
                "proto": "tcp", "action": "deny",
            }), dt=100 - i))
        # Same-port control with reverse envelope order -> 10-attempt burst (NOT 1!)
        for i in range(10):
            rows.append(ev(json.dumps({
                "ts": T0 + i, "id.orig_h": "10.0.0.26", "id.orig_p": 51000 + i,
                "id.resp_h": "198.51.100.81", "id.resp_p": 443,
                "proto": "tcp", "action": "deny",
            }), dt=100 - i))
        self.pull(rows)
        fs = self.mod.findings(self.ed)
        scans = [f for f in fs if f["rule"] == "firewall.port_scan"]
        self.assertEqual(len(scans), 1, scans)
        self.assertEqual((scans[0]["count"], scans[0]["t0"], scans[0]["t1"]), (10, T0, T0 + 9))
        self.assertIn("scanned 10 ports", scans[0]["title"])
        self.assertEqual(len(scans[0]["proof"][0]["records"]), 10)
        bursts = [f for f in fs if f["rule"] == "firewall.deny_burst"]
        self.assertEqual(len(bursts), 1, bursts)
        self.assertEqual((bursts[0]["count"], bursts[0]["t0"], bursts[0]["t1"]), (10, T0, T0 + 9))
        self.assertEqual(len(bursts[0]["proof"][0]["records"]), 10)

    def test_issue_243_sparse_tail_does_not_extend_deny_burst_and_disjoint_bursts_split(self):
        # Exact probe: 10 denials at 0..9, then 1 every 3500s through 35000 (10 later rows)
        rows = [
            ev("src=10.0.0.25 dst=198.51.100.82 dpt=443 proto=tcp action=deny rule=deny-tail", dt=i)
            for i in range(10)
        ]
        for k in range(1, 11):
            rows.append(ev("src=10.0.0.25 dst=198.51.100.82 dpt=443 proto=tcp action=deny rule=deny-tail", dt=k * 3500))
        # Plus a second disjoint burst on the same pair at t=45000..45009 -> must split into 2 findings!
        for i in range(10):
            rows.append(ev("src=10.0.0.25 dst=198.51.100.82 dpt=443 proto=tcp action=deny rule=deny-tail", dt=45000 + i))
        self.pull(rows)
        bursts = [f for f in self.mod.findings(self.ed) if f["rule"] == "firewall.deny_burst"]
        self.assertEqual(len(bursts), 2, bursts)
        # First burst covers ONLY [0, 3500] (10 initial + 1 within 3600s = 11, NOT 20 over 10 hours!)
        self.assertEqual((bursts[0]["count"], bursts[0]["t0"], bursts[0]["t1"]), (11, T0, T0 + 3500))
        self.assertEqual((bursts[1]["count"], bursts[1]["t0"], bursts[1]["t1"]), (10, T0 + 45000, T0 + 45009))

    def test_issue_244_dense_same_second_scan_scales_linearly_and_handles_ties(self):
        def _measure(n_ports: int) -> tuple[int, list[dict]]:
            with tempfile.TemporaryDirectory() as td:
                ed = Path(td) / "entities"
                ed.mkdir(parents=True)
                folder = ed / "seeds" / "01_k" / "raw" / "p1"
                folder.mkdir(parents=True)
                sink = mapper_store.RawSink(ed, folder, {"index": "main", "sourcetype": "corp:fw"})
                w = {"n": 1, "earliest": T0 - 60, "latest": T0 + 86400}
                rows = [
                    ev(f"src=10.0.0.25 dst=198.51.100.83 dpt={1000 + p} proto=tcp action=deny", dt=0)
                    for p in range(n_ports)
                ]
                try:
                    sink.begin(w)
                    sink.rows(rows)
                    sink.commit(w, len(rows))
                finally:
                    sink.close()
                from voyager.analyzers.typed_common import GraphSink

                ticks = [0]
                with tempfile.TemporaryDirectory() as dbd:
                    db = sqlite3.connect(str(Path(dbd) / "w.db"))
                    try:
                        self.mod._build_db(db, ed)
                        db.set_progress_handler(lambda: (ticks.__setitem__(0, ticks[0] + 1) or 0), 1000)
                        gs = GraphSink(want_findings=True, want_facts=False)
                        self.mod._pass_scans(db, gs, horizontal=False)
                        return ticks[0], gs.findings
                    finally:
                        db.close()

        vm500, s500 = _measure(500)
        vm2000, s2000 = _measure(2000)
        self.assertEqual((len(s500), s500[0]["count"]), (1, 500))
        self.assertEqual((len(s2000), s2000[0]["count"]), (1, 2000))
        # 4x ports must scale roughly linearly in SQLite VM instructions (quadratic was ~15.3x; linear is ~4x)
        ratio = vm2000 / max(vm500, 1)
        self.assertLess(ratio, 6.0, f"500->2000 scan VM steps {vm500}k -> {vm2000}k (ratio {ratio:.1f}x, quadratic!)")

    def test_issue_245_4500_digit_port_does_not_abort_and_stays_in_deny_burst(self):
        huge_port = "9" * 4500
        rows = [
            ev(f'src=10.0.0.25 dst=198.51.100.84 dpt="{huge_port}" proto=tcp action=deny rule=deny-bigp', dt=i * 5)
            for i in range(10)
        ]
        self.pull(rows)
        fs = self.mod.findings(self.ed)
        self.assertEqual([f for f in fs if f["rule"] == "firewall.port_scan"], [], fs)
        bursts = [f for f in fs if f["rule"] == "firewall.deny_burst"]
        self.assertEqual(len(bursts), 1, bursts)
        self.assertEqual(bursts[0]["count"], 10)

    def test_issue_247_refused_and_unestablished_alerts_separate_from_blocks_with_typed_state(self):
        rows = [
            ev(json.dumps({
                "id.orig_h": "10.0.0.25", "id.orig_p": 52001,
                "id.resp_h": "198.51.100.85", "id.resp_p": 443,
                "proto": "tcp", "action": "allow", "rule": "ips-detect", "conn_state": "REJ",
            }), 0),
            ev(json.dumps({
                "id.orig_h": "10.0.0.25", "id.orig_p": 52002,
                "id.resp_h": "198.51.100.86", "id.resp_p": 443,
                "proto": "tcp", "action": "allow", "rule": "ips-detect", "conn_state": "S0",
            }), 5),
            ev(json.dumps({
                "id.orig_h": "10.0.0.25", "id.orig_p": 52003,
                "id.resp_h": "198.51.100.87", "id.resp_p": 443,
                "proto": "tcp", "action": "deny", "rule": "ips-block", "conn_state": "REJ",
            }), 10),
        ]
        self.pull(rows)
        al = sorted((f["t0"] - T0, f) for f in self.mod.findings(self.ed) if f["rule"] == "firewall.threat_alert")
        self.assertEqual(len(al), 3, al)
        # REJ with action=allow: NOT called "blocked", includes conn_state REJ
        self.assertNotIn("blocked", al[0][1]["title"].lower())
        self.assertIn("refused", al[0][1]["title"].lower())
        self.assertIn("conn_state REJ", al[0][1]["detail"])
        # S0 with action=allow: NOT called "blocked", includes conn_state S0
        self.assertNotIn("blocked", al[1][1]["title"].lower())
        self.assertIn("unestablished", al[1][1]["title"].lower())
        self.assertIn("conn_state S0", al[1][1]["detail"])
        # action=deny: IS called "blocked", includes conn_state REJ
        self.assertIn("blocked", al[2][1]["title"].lower())
        self.assertIn("conn_state REJ", al[2][1]["detail"])


if __name__ == "__main__":
    unittest.main()
