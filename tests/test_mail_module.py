"""Module 9, Mail Transport & Messaging (`mail`) tests: discovery, lifecycle correlation,
exfiltration, spoofing, fan-out, relay-failure rolling bursts, plain/base64/url dedup,
publication slot masking, single-pass streaming, and function-size hygiene. Invented data only."""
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

from voyager import analyzers, families, mapper_store, report_scope
from voyager.analyzers import incident
from voyager.analyzers.incident import answers, phases
from voyager.families import ledger

T0 = 1_773_500_000.0


def ev(raw: str, dt: float = 0.0, *, host: str = "mail01.corp.example",
       st: str = "corp:mail", idx: str = "main") -> dict:
    return {"_time": T0 + dt, "host": host, "sourcetype": st, "index": idx, "_raw": raw}


def csv_row(
    *,
    ts: str = "2026-12-21T10:00:00.000Z",
    client_ip: str = "192.0.2.10",
    client_host: str = "ws01.corp.example",
    server_ip: str = "198.51.100.20",
    server_host: str = "mail01.corp.example",
    source_context: str = "ctx",
    connector: str = "DefaultOutbound",
    source: str = "SMTP",
    event: str = "SEND",
    internal_id: str = "1001",
    message_id: str = "<m1@corp.example>",
    network_message_id: str = "11111111-2222-3333-4444-555555555555",
    recipient: str = "bob@example.net",
    recipient_status: str = "250 2.0.0 OK",
    total_bytes: str = "2048",
    recipient_count: str = "1",
    related_recipient: str = "",
    reference: str = "",
    subject: str = "Status update",
    sender: str = "alice@corp.example",
    return_path: str = "alice@corp.example",
    message_info: str = "",
    direction: str = "Originating",
    tenant: str = "tenant-01",
    original_client_ip: str = "192.0.2.10",
    original_server_ip: str = "198.51.100.20",
    custom_data: str = "",
    traffic_type: str = "Email",
    log_id: str = "aaaa1111-bbbb-4ccc-8ddd-eeeeeeeeeeee",
    schema_version: str = "9.99.9999.999",
) -> str:
    cols = [
        ts, client_ip, client_host, server_ip, server_host, source_context, connector, source,
        event, internal_id, message_id, network_message_id, recipient, recipient_status,
        total_bytes, recipient_count, related_recipient, reference, subject, sender, return_path,
        message_info, direction, tenant, original_client_ip, original_server_ip, custom_data,
        traffic_type, log_id, schema_version,
    ]
    return ",".join(f'"{c}"' if ("," in c or '"' in c) else c for c in cols)


class MailModuleTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.inv = self.root / "case-mail"
        self.ed = self.inv / "entities"
        self.ed.mkdir(parents=True)
        (self.inv / "investigation.json").write_text(
            json.dumps({"slug": "case-mail", "name": "Mail Test"}), encoding="utf-8",
        )
        self.mod = analyzers.installed().get("mail")

    def pull(self, rows: list[dict], *, name: str = "p1", st: str = "corp:mail", idx: str = "main"):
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

    def report_md(self, seed: str = "alice@corp.example") -> str:
        (self.ed / "case.json").write_text(
            json.dumps({"seeds": [{"value": seed, "slug": "k"}]}), encoding="utf-8",
        )
        res, model, _, _ = incident.prepare(self.ed)
        return incident.markdown("Mail Test", res, model)

    # --- 1. Discovery, ledger, version & scope ---

    def test_discovery_ledger_and_report_scope(self):
        self.assertIsNotNone(self.mod, "mail analyzer not discovered")
        self.assertEqual(self.mod.name, "mail")
        self.assertEqual(self.mod.consumes, {"mail": None})
        self.assertEqual(self.mod.keeps, ("mail_delivery", "mail_anomaly"))
        self.assertEqual(self.mod.selection_version, 1)

        mail_fam = families.get("mail")
        self.assertEqual(mail_fam.analyzer_status, "required")
        self.assertEqual(ledger.validate_ledger(), [])
        self.assertTrue(ledger.is_analyzed("mail"))

        self.assertGreaterEqual(incident.REPORT_VERSION, 117)
        s = incident.REPORT_SCOPE[117]
        self.assertTrue(report_scope.valid(s), s)
        self.assertEqual(s["families"], {"mail"})
        self.assertEqual((s.get("rebuild"), s.get("analyzer"), s.get("stored_inputs")), (True, "mail", True))

        for rule in ("mail.exfil", "mail.spoofing", "mail.fanout", "mail.relay_failure"):
            self.assertIn(rule, answers._NON_COMMAND_RULES)
        self.assertEqual(phases.phase_of({"rule": "mail.exfil", "outcome": "success"}), "exfil")
        self.assertEqual(phases.phase_of({"rule": "mail.exfil", "outcome": "unknown"}), "follow")
        self.assertEqual(phases.phase_of({"rule": "mail.exfil", "outcome": "failure"}), "follow")
        self.assertEqual(phases.phase_of({"rule": "mail.exfil", "outcome": "partial"}), "follow")
        self.assertEqual(phases.phase_of({"rule": "mail.spoofing", "outcome": "success"}), "probing")
        self.assertEqual(phases.phase_of({"rule": "mail.fanout", "outcome": "success"}), "probing")
        self.assertEqual(phases.phase_of({"rule": "mail.relay_failure", "outcome": "failure"}), "follow")

    # --- 2. Lifecycle correlation, exfiltration & honest outcomes ---

    def test_exfil_confirmed_receive_and_send_emits_exfil_and_facts(self):
        mid = "<exfil1@corp.example>"
        nid = "11111111-aaaa-4bbb-8ccc-000000000001"
        rows = [
            ev(csv_row(event="RECEIVE", message_id=mid, network_message_id=nid,
                       total_bytes="6291456", recipient="drop@external.example.net",
                       direction="Originating", sender="alice@corp.example",
                       return_path="alice@corp.example"), 0),
            ev(csv_row(event="SEND", message_id=mid, network_message_id=nid,
                       total_bytes="6291456", recipient="drop@external.example.net",
                       recipient_status="250 2.0.0 OK", direction="Originating",
                       sender="alice@corp.example", return_path="alice@corp.example"), 3),
        ]
        self.pull(rows)
        fs, (ents, rels) = self.mod.findings_and_facts(self.ed)
        ex = [f for f in fs if f["rule"] == "mail.exfil"]
        self.assertEqual(len(ex), 1, fs)
        self.assertEqual(ex[0]["outcome"], "success")
        self.assertEqual(ex[0]["severity"], "medium")
        self.assertEqual(ex[0]["count"], 1)
        self.assertEqual(len(ex[0]["proof"][0]["records"]), 2)
        self.assertTrue(any(r["kind"] == "sent-mail-to" and r["source"] == "email:alice@corp.example"
                            and r["target"] == "email:drop@external.example.net" for r in rels), rels)
        self.assertTrue(any(r["kind"] == "sent-mail-as" and r["source"] == "ip:192.0.2.10"
                            and r["target"] == "email:alice@corp.example" for r in rels), rels)

    def test_exfil_receive_only_is_unknown_low_with_no_facts(self):
        rows = [
            ev(csv_row(event="RECEIVE", message_id="<recvonly@corp.example>",
                       network_message_id="11111111-aaaa-4bbb-8ccc-000000000002",
                       total_bytes="7000000", recipient="drop@external.example.net",
                       direction="Originating"), 0),
        ]
        self.pull(rows)
        fs, (_, rels) = self.mod.findings_and_facts(self.ed)
        ex = [f for f in fs if f["rule"] == "mail.exfil"]
        self.assertEqual(len(ex), 1, fs)
        self.assertEqual(ex[0]["outcome"], "unknown")
        self.assertEqual(ex[0]["severity"], "low")
        self.assertEqual(rels, [])

    def test_exfil_failed_or_5xx_or_partial_never_claims_confirmed_or_emits_facts(self):
        # 1) RECEIVE + FAIL -> failure
        nid1 = "11111111-aaaa-4bbb-8ccc-000000000003"
        # 2) SEND with 550 5.7.1 rejection status -> failure (not success!)
        nid2 = "11111111-aaaa-4bbb-8ccc-000000000004"
        # 3) RECEIVE + SEND (250) + FAIL (550) on same message -> partial
        nid3 = "11111111-aaaa-4bbb-8ccc-000000000005"
        rows = [
            ev(csv_row(event="RECEIVE", message_id="<fail1@corp.example>", network_message_id=nid1,
                       total_bytes="6000000", recipient="a@ext.example.net", direction="Originating"), 0),
            ev(csv_row(event="FAIL", message_id="<fail1@corp.example>", network_message_id=nid1,
                       total_bytes="6000000", recipient="a@ext.example.net",
                       recipient_status="550 5.7.1 Rejected", direction="Originating"), 2),
            ev(csv_row(event="SEND", message_id="<fail2@corp.example>", network_message_id=nid2,
                       total_bytes="6000000", recipient="b@ext.example.net",
                       recipient_status="550 5.7.1 Blocked by policy", direction="Originating"), 10),
            ev(csv_row(event="RECEIVE", message_id="<part1@corp.example>", network_message_id=nid3,
                       total_bytes="6000000", recipient="c@ext.example.net;d@ext.example.net",
                       direction="Originating"), 20),
            ev(csv_row(event="SEND", message_id="<part1@corp.example>", network_message_id=nid3,
                       total_bytes="6000000", recipient="c@ext.example.net",
                       recipient_status="250 2.0.0 OK", direction="Originating"), 21),
            ev(csv_row(event="FAIL", message_id="<part1@corp.example>", network_message_id=nid3,
                       total_bytes="6000000", recipient="d@ext.example.net",
                       recipient_status="550 5.1.1 User unknown", direction="Originating"), 22),
        ]
        self.pull(rows)
        fs, (_, rels) = self.mod.findings_and_facts(self.ed)
        ex = sorted((f["t0"], f["outcome"], f["severity"]) for f in fs if f["rule"] == "mail.exfil")
        self.assertEqual(ex, [
            (T0, "failure", "low"),
            (T0 + 10, "failure", "low"),
            (T0 + 20, "partial", "low"),
        ])
        # #220: facts emitted ONLY for positively delivered recipient c@ext (never failed a@ext, b@ext, d@ext)
        self.assertEqual(
            sorted(r["target"] for r in rels if r["kind"] == "sent-mail-to"),
            ["email:c@ext.example.net"],
        )

    def test_exfil_excludes_internal_small_and_incoming_mail(self):
        rows = [
            # Small external email (2 KB)
            ev(csv_row(event="SEND", message_id="<small@corp.example>",
                       network_message_id="11111111-aaaa-4bbb-8ccc-000000000010",
                       total_bytes="2048", recipient="ext@example.net", direction="Originating"), 0),
            # Large internal email (10 MB, same base domain corp.example)
            ev(csv_row(event="SEND", message_id="<int@corp.example>",
                       network_message_id="11111111-aaaa-4bbb-8ccc-000000000011",
                       total_bytes="10485760", recipient="bob@sub.corp.example", direction="Originating"), 5),
            # Large incoming email (10 MB, direction=Incoming)
            ev(csv_row(event="DELIVER", message_id="<in@external.example.net>",
                       network_message_id="11111111-aaaa-4bbb-8ccc-000000000012",
                       total_bytes="10485760", sender="partner@external.example.net",
                       return_path="partner@external.example.net",
                       recipient="alice@corp.example", direction="Incoming"), 10),
        ]
        self.pull(rows)
        fs = self.mod.findings(self.ed)
        self.assertEqual([f for f in fs if f["rule"] == "mail.exfil"], [], fs)

    def test_exfil_rolling_multi_message_burst_and_spread_control(self):
        # 3 x 4 MB = 12 MB within 3600s -> triggers rolling exfil burst
        rows = []
        for i in range(3):
            rows.append(ev(csv_row(
                event="SEND", message_id=f"<burst{i}@corp.example>",
                network_message_id=f"11111111-aaaa-4bbb-8ccc-00000000002{i}",
                total_bytes="4000000", recipient=f"r{i}@external.example.net",
                sender="alice@corp.example", return_path="alice@corp.example",
                direction="Originating",
            ), dt=i * 600))
        # Different sender: 3 x 4 MB spread >3600s apart (0, 4000, 8000) -> NO burst!
        for i in range(3):
            rows.append(ev(csv_row(
                event="SEND", message_id=f"<spread{i}@corp.example>",
                network_message_id=f"11111111-aaaa-4bbb-8ccc-00000000003{i}",
                total_bytes="4000000", recipient=f"s{i}@external.example.net",
                sender="bob@corp.example", return_path="bob@corp.example",
                direction="Originating",
            ), dt=i * 4000))
        self.pull(rows)
        ex = [f for f in self.mod.findings(self.ed) if f["rule"] == "mail.exfil"]
        self.assertEqual(len(ex), 1, ex)
        self.assertEqual(ex[0]["accounts"], ["alice@corp.example"])
        self.assertEqual(ex[0]["severity"], "high")
        self.assertEqual(ex[0]["outcome"], "success")
        self.assertEqual(ex[0]["count"], 3)

    def test_sendmail_sm_json_correlates_qid_and_msgid_in_either_order(self):
        # Routine local delivery proves corp.example is an organisation domain from mail addresses (A21)
        # Pair 1: RECEIVE then DELIVER via sm.qid; Pair 2: DELIVER then RECEIVE (out-of-order!)
        rows = [
            ev(json.dumps({"sm": {
                "qid": "4bLoc0", "to": ["bob@corp.example"], "dsn": "2.0.0",
                "stat": "Sent", "mailer": "local",
            }}), -10),
            ev(json.dumps({"sm": {
                "qid": "4bQ101", "msgid": "<sm1@corp.example>",
                "from": "alice@corp.example", "sizeBytes": 6291456, "nrcpts": 1,
            }}), 0),
            ev(json.dumps({"sm": {
                "qid": "4bQ101", "to": ["ext1@example.net"], "dsn": "2.0.0",
                "stat": "Sent", "mailer": "esmtp",
            }}), 2),
            # Reverse order (DELIVER logged before RECEIVE within 3600s)
            ev(json.dumps({"sm": {
                "qid": "4bQ202", "to": ["ext2@example.net"], "dsn": "2.0.0",
                "stat": "Sent", "mailer": "esmtp",
            }}), 100),
            ev(json.dumps({"sm": {
                "qid": "4bQ202", "msgid": "<sm2@corp.example>",
                "from": "alice@corp.example", "sizeBytes": 6291456, "nrcpts": 1,
            }}), 101),
        ]
        self.pull(rows)
        fs, (_, rels) = self.mod.findings_and_facts(self.ed)
        ex = [f for f in fs if f["rule"] == "mail.exfil"]
        self.assertEqual(len(ex), 2, fs)
        self.assertTrue(all(f["outcome"] == "success" for f in ex), ex)
        targets = sorted(r["target"] for r in rels if r["kind"] == "sent-mail-to")
        self.assertEqual(targets, ["email:ext1@example.net", "email:ext2@example.net"])

    # --- 3. Spoofing, fan-out & relay-failure bursts ---

    def test_spoofing_detects_mismatch_and_ignores_ndr_subdomain_and_srs(self):
        rows = [
            # Confirmed incoming spoofed delivery -> high
            ev(csv_row(event="DELIVER", message_id="<sp1@corp.example>",
                       network_message_id="22222222-aaaa-4bbb-8ccc-000000000001",
                       sender="ceo@corp.example", return_path="bounce@evil.example.net",
                       recipient="finance@corp.example", direction="Incoming"), 0),
            # Split CSV tail row with mismatch (no event) -> unknown / low / no facts
            ev('continued subject",ceo@corp.example,bad@other.example.net,,Incoming,t1,203.0.113.9,198.51.100.20,,Email,'
               '6f708192-aaaa-4bbb-8ccc-ddddeeee0001,9.99.9999.999', 5),
            # Controls: empty return_path, null <> return_path, same-org subdomain, SRS forward -> NO spoofing
            ev(csv_row(event="DELIVER", message_id="<ok1@corp.example>",
                       network_message_id="22222222-aaaa-4bbb-8ccc-000000000002",
                       sender="mailer@corp.example", return_path="", recipient="a@corp.example", direction="Incoming"), 10),
            ev(csv_row(event="DELIVER", message_id="<ok2@corp.example>",
                       network_message_id="22222222-aaaa-4bbb-8ccc-000000000003",
                       sender="mailer@corp.example", return_path="<>", recipient="a@corp.example", direction="Incoming"), 11),
            ev(csv_row(event="DELIVER", message_id="<ok3@corp.example>",
                       network_message_id="22222222-aaaa-4bbb-8ccc-000000000004",
                       sender="news@corp.example", return_path="bounces@mail.corp.example",
                       recipient="a@corp.example", direction="Incoming"), 12),
            ev(csv_row(event="DELIVER", message_id="<ok4@corp.example>",
                       network_message_id="22222222-aaaa-4bbb-8ccc-000000000005",
                       sender="alice@example.org", return_path="SRS0=1234=ab=example.org=alice@relay.example.net",
                       recipient="a@corp.example", direction="Incoming"), 13),
        ]
        self.pull(rows)
        fs, (_, rels) = self.mod.findings_and_facts(self.ed)
        sp = [f for f in fs if f["rule"] == "mail.spoofing"]
        self.assertEqual(len(sp), 2, sp)
        self.assertEqual((sp[0]["outcome"], sp[0]["severity"]), ("success", "high"))
        self.assertEqual((sp[1]["outcome"], sp[1]["severity"]), ("unknown", "low"))
        self.assertEqual(len([r for r in rels if r["kind"] == "sent-mail-to"]), 1)

    def test_fanout_detects_high_recipient_count_with_honest_outcome(self):
        rows = [
            # Confirmed 55-recipient blast -> high
            ev(csv_row(event="SEND", message_id="<fan1@corp.example>",
                       network_message_id="33333333-aaaa-4bbb-8ccc-000000000001",
                       recipient="u1@corp.example;u2@corp.example", recipient_count="55",
                       sender="compromised@corp.example", return_path="compromised@corp.example",
                       direction="Originating"), 0),
            # RECEIVE-only 25-recipient blast -> unknown / low
            ev(csv_row(event="RECEIVE", message_id="<fan2@corp.example>",
                       network_message_id="33333333-aaaa-4bbb-8ccc-000000000002",
                       recipient="u3@corp.example", recipient_count="25",
                       sender="compromised@corp.example", return_path="compromised@corp.example",
                       direction="Originating"), 10),
            # Control: 5 recipients -> ignored
            ev(csv_row(event="SEND", message_id="<smallfan@corp.example>",
                       network_message_id="33333333-aaaa-4bbb-8ccc-000000000003",
                       recipient="u4@corp.example", recipient_count="5",
                       sender="alice@corp.example", return_path="alice@corp.example",
                       direction="Originating"), 20),
        ]
        self.pull(rows)
        fs = [f for f in self.mod.findings(self.ed) if f["rule"] == "mail.fanout"]
        self.assertEqual([(f["outcome"], f["severity"]) for f in fs], [
            ("success", "high"),
            ("unknown", "low"),
        ])

    def test_relay_failure_rolling_3600s_burst_and_no_unknown_merge(self):
        rows = []
        # 1) 5 failures within 600s -> ONE burst
        for i in range(5):
            rows.append(ev(csv_row(
                event="FAIL", message_id=f"<rf{i}@corp.example>",
                network_message_id=f"44444444-aaaa-4bbb-8ccc-00000000000{i}",
                sender="sprayer@corp.example", return_path="sprayer@corp.example",
                client_ip="198.51.100.77", original_client_ip="198.51.100.77",
                recipient=f"t{i}@example.net", recipient_status="550 5.7.1 Relay denied",
            ), dt=i * 120))
        # 2) 6 failures spaced 3500s apart (max 2 in any 3600s window) -> ZERO bursts!
        for i in range(6):
            rows.append(ev(csv_row(
                event="DEFER", message_id=f"<sp{i}@corp.example>",
                network_message_id=f"44444444-aaaa-4bbb-8ccc-00000000001{i}",
                sender="slow@corp.example", return_path="slow@corp.example",
                client_ip="198.51.100.88", original_client_ip="198.51.100.88",
                recipient=f"s{i}@example.net", recipient_status="451 4.7.1 Try again later",
            ), dt=i * 3500))
        # 3) 6 failures with BOTH empty sender AND empty client_ip -> MUST NOT merge!
        for i in range(6):
            rows.append(ev(csv_row(
                event="FAIL", message_id=f"<unk{i}@corp.example>",
                network_message_id=f"44444444-aaaa-4bbb-8ccc-00000000002{i}",
                sender="", return_path="", client_ip="", original_client_ip="",
                recipient=f"u{i}@example.net", recipient_status="550 5.1.1 Rejected",
            ), dt=i * 30))
        # 4) 6 successful 250 OK deliveries mentioning "400 bytes" in status -> MUST NOT trigger relay_failure!
        for i in range(6):
            rows.append(ev(csv_row(
                event="SEND", message_id=f"<okb{i}@corp.example>",
                network_message_id=f"44444444-aaaa-4bbb-8ccc-00000000003{i}",
                sender="normal@corp.example", return_path="normal@corp.example",
                client_ip="198.51.100.99", original_client_ip="198.51.100.99",
                recipient=f"n{i}@example.net", recipient_status="250 2.0.0 OK 400 bytes queued",
            ), dt=i * 30))
        self.pull(rows)
        fs, (_, rels) = self.mod.findings_and_facts(self.ed)
        rf = [f for f in fs if f["rule"] == "mail.relay_failure"]
        self.assertEqual(len(rf), 1, rf)
        self.assertEqual(rf[0]["count"], 5)
        self.assertEqual(rf[0]["outcome"], "failure")
        self.assertEqual(rf[0]["severity"], "medium")
        self.assertEqual(rf[0]["accounts"], ["sprayer@corp.example"])
        self.assertEqual(rels, [])

    # --- 4. Plain / Base64 / URL dedup & multi-record preservation ---

    def test_encoded_views_dedup_into_one_finding_preserving_all_three_refs(self):
        raw = csv_row(
            event="SEND", message_id="<enc1@corp.example>",
            network_message_id="55555555-aaaa-4bbb-8ccc-000000000001",
            total_bytes="6000000", recipient="drop@external.example.net",
            sender="alice@corp.example", return_path="alice@corp.example",
            direction="Originating",
        )
        b64 = "data:text/plain;base64," + base64.b64encode(raw.encode()).decode("ascii")
        url = quote(raw, safe="")
        self.pull([ev(raw, 0), ev(b64, 0), ev(url, 0)])
        fs = [f for f in self.mod.findings(self.ed) if f["rule"] == "mail.exfil"]
        self.assertEqual(len(fs), 1, fs)
        self.assertEqual(len(fs[0]["proof"][0]["records"]), 3)

    # --- 5. End-to-end publication masking across linked multi-source pair ---

    def test_publication_typed_slots_mask_all_dynamic_values_across_linked_sources(self):
        from voyager.analyzers.incident import workspace as ws_mod
        from voyager.sources import digest, digest_inputs, github, publish_files

        seed = "alice@corp.example"
        mid_8 = "88123456"
        subj_tok = "99887766"
        subj_word = "PayrollSecretDoc"
        conn_2 = "ZX"
        tenant_2 = "TQ"
        status_tok = "CustomRelayPolicyCode99"
        ext_rcpt = "91234567@ext-drop.example.net"
        spoof_rp = "77665544@spoof-relay.example.org"

        # Two separate sources sharing seed `alice@corp.example` so episodes link and enter What happened!
        self.pull([
            ev(csv_row(
                event="SEND", message_id=f"<{mid_8}@corp.example>",
                network_message_id="66666666-aaaa-4bbb-8ccc-000000000001",
                total_bytes="6291456", recipient=ext_rcpt,
                sender=seed, return_path=seed, subject=f"{subj_word} {subj_tok}",
                connector=conn_2, tenant=tenant_2, recipient_status=f"250 2.0.0 OK {status_tok}",
                direction="Originating",
            ), dt=0, st="corp:mail1"),
        ], name="p_src1", st="corp:mail1")
        self.pull([
            ev(csv_row(
                event="DELIVER", message_id="<66554433@corp.example>",
                network_message_id="66666666-aaaa-4bbb-8ccc-000000000002",
                total_bytes="4096", recipient="finance@corp.example",
                sender=seed, return_path=spoof_rp, subject="UrgentWireToken",
                connector="QY", tenant="WV", recipient_status="250 2.0.0 OK",
                direction="Incoming",
            ), dt=120, st="corp:mail2"),
        ], name="p_src2", st="corp:mail2")

        local_md = self.report_md(seed=seed)
        for v in (mid_8, subj_tok, subj_word, conn_2, tenant_2, status_tok, ext_rcpt, spoof_rp):
            self.assertIn(v, local_md, f"local report should keep {v}")

        res, model, _, _ = incident.prepare(self.ed)
        snap = ws_mod.snapshot(res, model, ed=self.ed)
        parts = digest_inputs.parts_of(self.ed, res, model, snap)
        self.assertIsNotNone(parts)
        parts["generation"] = "gen-mail-pub"
        pseudo = lambda k, n: f"{'ix' if k == 'index' else 'st'}-mail{abs(hash(n)) % 999:03d}"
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

        planted = (mid_8, subj_tok, subj_word, status_tok, ext_rcpt, spoof_rp, "UrgentWireToken",
                   "connector ZX", "tenant TQ", "connector QY", "tenant WV")
        for label, text in (
            ("digest", body),
            ("pub_md", pub_md),
            ("pub_html", pub_html),
            ("files_issue_body", plan_files["text"]),
            ("fallback_issue_body", plan_fallback["text"]),
        ):
            for val in planted:
                self.assertNotIn(val, text, f"planted value {val!r} leaked in {label}")

    # --- 6. Single-pass, streaming (no fetchall) & function size hygiene ---

    def test_single_pass_streaming_no_fetchall_and_function_sizes(self):
        from voyager.analyzers import mail as mail_mod

        self.pull([
            ev(csv_row(event="SEND", total_bytes="6000000", recipient="ext@example.net", direction="Originating"), 0),
        ])
        (self.ed / "case.json").write_text(
            json.dumps({"seeds": [{"value": "alice@corp.example", "slug": "k"}]}), encoding="utf-8",
        )
        with mock.patch.object(self.mod, "_build_db", wraps=self.mod._build_db) as spy:
            incident.prepare(self.ed)
        self.assertEqual(spy.call_count, 1, f"_build_db called {spy.call_count} times in one report")

        pkg_dir = Path(inspect.getsourcefile(mail_mod)).parent
        for src_path in sorted(pkg_dir.glob("*.py")):
            raw_bytes = src_path.read_bytes()
            src = raw_bytes.decode("utf-8")
            lines = src.splitlines()
            self.assertLessEqual(len(lines), 1000, f"{src_path.name} is {len(lines)} lines (>1000)")
            self.assertLessEqual(len(raw_bytes), 48 * 1024, f"{src_path.name} is {len(raw_bytes)} B (>48 KiB)")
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
        con.execute("INSERT INTO kind_fam VALUES ('r1','t','s2','mail','','AGENTINFO','{}')")
        self.assertFalse(self.mod.compatible_in_store(con))
        con.execute("INSERT INTO kind_fam VALUES ('r1','t','s3','mail','','SEND','{}')")
        self.assertTrue(self.mod.compatible_in_store(con))

    # --- 7. Audit Round 2 regressions: #220-#226 and A8-A10 ---

    def test_a1_issue_220_per_recipient_outcome_neutral_routing_defer_superseded_and_mta_stat(self):
        # 1) RECEIVE + EXPAND only (6 MB) -> NOT success, NOT exfil phase, ZERO facts
        nid_exp = "77777777-aaaa-4bbb-8ccc-000000000001"
        # 2) RECEIVE + TRANSFER only (6 MB) -> NOT success, NOT exfil phase, ZERO facts
        nid_tr = "77777777-aaaa-4bbb-8ccc-000000000002"
        # 3) RECEIVE (internal + external) + DELIVER to internal ONLY -> external NOT delivered -> NOT success/exfil, NO ext fact
        nid_int = "77777777-aaaa-4bbb-8ccc-000000000003"
        # 4) RECEIVE + DEFER + later SEND 250 -> delivery supersedes deferral -> success, exfil, fact!
        nid_def = "77777777-aaaa-4bbb-8ccc-000000000004"
        # 5) MTA JSON to-line with stat "Deferred: Connection timed out" and no dsn -> NOT DELIVER, NOT success, NO fact
        rows = [
            ev(csv_row(event="RECEIVE", message_id="<exp1@corp.example>", network_message_id=nid_exp,
                       total_bytes="6291456", recipient="z1@ext.example.net;z2@ext.example.net",
                       direction="Originating"), 0),
            ev(csv_row(event="EXPAND", message_id="<exp1@corp.example>", network_message_id=nid_exp,
                       total_bytes="6291456", recipient="z1@ext.example.net;z2@ext.example.net",
                       recipient_status="", direction="Originating"), 1),
            ev(csv_row(event="RECEIVE", message_id="<tr1@corp.example>", network_message_id=nid_tr,
                       total_bytes="6291456", recipient="z3@ext.example.net", direction="Originating"), 10),
            ev(csv_row(event="TRANSFER", message_id="<tr1@corp.example>", network_message_id=nid_tr,
                       total_bytes="6291456", recipient="z3@ext.example.net",
                       recipient_status="", direction="Originating"), 11),
            ev(csv_row(event="RECEIVE", message_id="<int1@corp.example>", network_message_id=nid_int,
                       total_bytes="6291456", recipient="bob@corp.example;z4@ext.example.net",
                       direction="Originating"), 20),
            ev(csv_row(event="DELIVER", message_id="<int1@corp.example>", network_message_id=nid_int,
                       total_bytes="6291456", recipient="bob@corp.example",
                       recipient_status="250 2.0.0 OK", direction="Originating"), 21),
            ev(csv_row(event="RECEIVE", message_id="<def1@corp.example>", network_message_id=nid_def,
                       total_bytes="6291456", recipient="z5@ext.example.net", direction="Originating"), 30),
            ev(csv_row(event="DEFER", message_id="<def1@corp.example>", network_message_id=nid_def,
                       total_bytes="6291456", recipient="z5@ext.example.net",
                       recipient_status="451 4.4.1 Try again", direction="Originating"), 31),
            ev(csv_row(event="SEND", message_id="<def1@corp.example>", network_message_id=nid_def,
                       total_bytes="6291456", recipient="z5@ext.example.net",
                       recipient_status="250 2.0.0 OK", direction="Originating"), 40),
            ev(json.dumps({"sm": {
                "qid": "4bDef1", "msgid": "<mta_def@corp.example>",
                "from": "alice@corp.example", "sizeBytes": 6291456, "nrcpts": 1,
            }}), 50),
            ev(json.dumps({"sm": {
                "qid": "4bDef1", "to": ["z6@ext.example.net"],
                "stat": "Deferred: Connection timed out", "mailer": "esmtp",
            }}), 52),
        ]
        self.pull(rows)
        fs, (_, rels) = self.mod.findings_and_facts(self.ed)
        by_t0 = {f["t0"] - T0: f for f in fs if f["rule"] == "mail.exfil"}
        self.assertEqual(by_t0[0.0]["outcome"], "unknown")
        self.assertEqual(phases.phase_of(by_t0[0.0]), "follow")
        self.assertEqual(by_t0[10.0]["outcome"], "unknown")
        self.assertEqual(phases.phase_of(by_t0[10.0]), "follow")
        self.assertEqual(by_t0[20.0]["outcome"], "unknown")
        self.assertEqual(phases.phase_of(by_t0[20.0]), "follow")
        self.assertEqual(by_t0[30.0]["outcome"], "success")
        self.assertEqual(phases.phase_of(by_t0[30.0]), "exfil")
        self.assertEqual(by_t0[50.0]["outcome"], "failure")
        self.assertEqual(phases.phase_of(by_t0[50.0]), "follow")
        ext_targets = sorted(r["target"] for r in rels if r["kind"] == "sent-mail-to")
        self.assertEqual(ext_targets, ["email:z5@ext.example.net"])

    def test_a2_issue_221_outbound_direction_evidence_and_cctld_sld_rule(self):
        # 1) Inbound MTA sm.* JSON (partner@external -> alice@corp.example on mail01.corp.example) -> NOT exfil!
        # 2) DELIVER with direction=Undefined and NO org domain evidence -> direction unknown, NO exfil phase!
        # 3) .co.za (outside old 14-suffix list): 9 MB Originating org1.co.za -> org2.co.za + spoofing mismatch!
        rows = [
            ev(json.dumps({"sm": {
                "qid": "4bIn1", "msgid": "<in1@external.example.net>",
                "from": "partner@external.example.net", "sizeBytes": 6300000, "nrcpts": 1,
            }}), 0, host="mail01.corp.example"),
            ev(json.dumps({"sm": {
                "qid": "4bIn1", "to": ["alice@corp.example"], "dsn": "2.0.0",
                "stat": "Sent", "mailer": "esmtp",
            }}), 1, host="mail01.corp.example"),
            ev(csv_row(event="DELIVER", message_id="<undef1@alpha.example.org>",
                       network_message_id="88888888-aaaa-4bbb-8ccc-000000000001",
                       total_bytes="6500000", sender="a@alpha.example.org", return_path="a@alpha.example.org",
                       recipient="b@beta.example.net", direction="Undefined",
                       server_host="relay01", client_host="client01"), 10, host="relay01"),
            ev(csv_row(event="SEND", message_id="<za1@org1.co.za>",
                       network_message_id="88888888-aaaa-4bbb-8ccc-000000000002",
                       total_bytes="9000000", sender="u@org1.co.za", return_path="u@org2.co.za",
                       recipient="r@org2.co.za", direction="Originating"), 20, host="mail01.corp.example"),
        ]
        self.pull(rows)
        fs = self.mod.findings(self.ed)
        ex = [f for f in fs if f["rule"] == "mail.exfil"]
        # Inbound MTA message (t=0) must NOT produce mail.exfil
        self.assertFalse(any(f["t0"] == T0 for f in ex), ex)
        # Undefined-direction cross-domain mail (t=10) must NEVER enter exfil phase
        for f in ex:
            if f["t0"] == T0 + 10:
                self.assertEqual(phases.phase_of(f), "follow")
                self.assertEqual(f["severity"], "low")
        # .co.za org1 -> org2 (t=20) MUST produce confirmed exfil AND spoofing!
        za_ex = [f for f in ex if f["t0"] == T0 + 20]
        self.assertEqual(len(za_ex), 1, ex)
        self.assertEqual(phases.phase_of(za_ex[0]), "exfil")
        za_sp = [f for f in fs if f["rule"] == "mail.spoofing" and f["t0"] == T0 + 20]
        self.assertEqual(len(za_sp), 1, fs)

    def test_a3_issue_222_bulk_mail_spoofing_aggregated_low_and_impersonation_high(self):
        rows = [
            # 1) Direct impersonation: sender base (corp.example) == recipient base (corp.example), return-path foreign -> HIGH
            ev(csv_row(event="DELIVER", message_id="<imp1@corp.example>",
                       network_message_id="99999999-aaaa-4bbb-8ccc-000000000001",
                       sender="ceo@corp.example", return_path="bounce@evil.example.net",
                       recipient="finance@corp.example", direction="Incoming"), 0),
        ]
        # 2) 40 ordinary bulk-mail messages: sender vendor.example.org != recipient corp.example, return-path esp.example.net
        for i in range(40):
            rows.append(ev(csv_row(
                event="DELIVER", message_id=f"<bulk{i}@vendor.example.org>",
                network_message_id=f"99999999-aaaa-4bbb-8ccc-000000001{i:03d}",
                sender="news@vendor.example.org", return_path="bounces@esp.example.net",
                recipient="alice@corp.example", direction="Incoming",
            ), dt=10 + i))
        self.pull(rows)
        sp = [f for f in self.mod.findings(self.ed) if f["rule"] == "mail.spoofing"]
        high = [f for f in sp if f["severity"] == "high"]
        low = [f for f in sp if f["severity"] == "low"]
        self.assertEqual(len(high), 1, sp)
        self.assertEqual(len(low), 1, sp)
        self.assertEqual(low[0]["count"], 40)

    def test_a4_issue_223_duplicate_send_and_failure_counted_once(self):
        # 1) One 4 MB message whose identical SEND line appears 3 times -> counts ONCE (no 12 MB burst, fact count 1)
        dup_send = csv_row(
            event="SEND", message_id="<dup4mb@corp.example>",
            network_message_id="aaaaaaaa-aaaa-4bbb-8ccc-000000000001",
            total_bytes="4000000", recipient="ext@example.net",
            sender="alice@corp.example", return_path="alice@corp.example",
            direction="Originating",
        )
        # 2) Same failure line repeated 6 times for the same (message_id, recipient) -> counts ONCE (no 5x relay_failure!)
        dup_fail = csv_row(
            event="FAIL", message_id="<dupfail@corp.example>",
            network_message_id="aaaaaaaa-aaaa-4bbb-8ccc-000000000002",
            sender="bob@corp.example", return_path="bob@corp.example",
            client_ip="198.51.100.71", original_client_ip="198.51.100.71",
            recipient="bad@example.net", recipient_status="550 5.7.1 Rejected",
        )
        self.pull([ev(dup_send, 0), ev(dup_send, 0), ev(dup_send, 0)] + [ev(dup_fail, 10 + i) for i in range(6)])
        fs, (_, rels) = self.mod.findings_and_facts(self.ed)
        self.assertEqual([f for f in fs if f["rule"] == "mail.exfil"], [], fs)
        self.assertEqual([f for f in fs if f["rule"] == "mail.relay_failure"], [], fs)
        self.assertEqual(rels, [])

    def test_a5_a6_a8_a9_a10_streaming_hosts_status_burst_and_prefilter(self):
        from voyager.analyzers import mail as mail_mod

        # A6 (#225): transport/logging server hosts must NEVER appear in finding["hosts"]; only client_host may
        # A8: "250 2.0.0 OK accepted by 10.4.1.2000" must NOT trigger relay_failure
        # A9: 6 MB + 2.5 MB + 2.5 MB = 11 MB in 10 min -> BOTH single 6 MB finding AND 11 MB rolling burst!
        rows = [
            ev(csv_row(event="RECEIVE", message_id="<a9_1@corp.example>",
                       network_message_id="bbbbbbbb-aaaa-4bbb-8ccc-000000000001",
                       total_bytes="6000000", recipient="e1@ext.example.net",
                       client_host="ws01.corp.example", server_host="hub01.corp.example",
                       direction="Originating"), 0, host="logmail01.corp.example"),
            ev(csv_row(event="SEND", message_id="<a9_1@corp.example>",
                       network_message_id="bbbbbbbb-aaaa-4bbb-8ccc-000000000001",
                       total_bytes="6000000", recipient="e1@ext.example.net",
                       client_host="hub01.corp.example", server_host="mx.ext.example.net",
                       recipient_status="250 2.0.0 OK accepted by 10.4.1.2000",
                       direction="Originating"), 1, host="logmail01.corp.example"),
            ev(csv_row(event="RECEIVE", message_id="<a9_2@corp.example>",
                       network_message_id="bbbbbbbb-aaaa-4bbb-8ccc-000000000002",
                       total_bytes="2500000", recipient="e2@ext.example.net",
                       client_host="ws01.corp.example", server_host="hub01.corp.example",
                       direction="Originating"), 120, host="logmail01.corp.example"),
            ev(csv_row(event="SEND", message_id="<a9_2@corp.example>",
                       network_message_id="bbbbbbbb-aaaa-4bbb-8ccc-000000000002",
                       total_bytes="2500000", recipient="e2@ext.example.net",
                       client_host="hub01.corp.example", server_host="mx.ext.example.net",
                       recipient_status="250 2.0.0 OK accepted by 10.4.1.2000",
                       direction="Originating"), 121, host="logmail01.corp.example"),
            ev(csv_row(event="RECEIVE", message_id="<a9_3@corp.example>",
                       network_message_id="bbbbbbbb-aaaa-4bbb-8ccc-000000000003",
                       total_bytes="2500000", recipient="e3@ext.example.net",
                       client_host="ws01.corp.example", server_host="hub01.corp.example",
                       direction="Originating"), 240, host="logmail01.corp.example"),
            ev(csv_row(event="SEND", message_id="<a9_3@corp.example>",
                       network_message_id="bbbbbbbb-aaaa-4bbb-8ccc-000000000003",
                       total_bytes="2500000", recipient="e3@ext.example.net",
                       client_host="hub01.corp.example", server_host="mx.ext.example.net",
                       recipient_status="250 2.0.0 OK accepted by 10.4.1.2000",
                       direction="Originating"), 241, host="logmail01.corp.example"),
        ]
        # 6 more 250 OK with dotted IP 10.4.1.2000 -> must NOT trigger relay_failure (A8)
        for i in range(6):
            rows.append(ev(csv_row(
                event="SEND", message_id=f"<a8_{i}@corp.example>",
                network_message_id=f"bbbbbbbb-aaaa-4bbb-8ccc-0000000001{i:02d}",
                total_bytes="1024", recipient=f"n{i}@ext.example.net",
                recipient_status="250 2.0.0 OK accepted by 10.4.1.2000",
                direction="Originating",
            ), 300 + i, host="logmail01.corp.example"))
        self.pull(rows)
        fs = self.mod.findings(self.ed)
        self.assertEqual([f for f in fs if f["rule"] == "mail.relay_failure"], [], fs)
        ex = [f for f in fs if f["rule"] == "mail.exfil"]
        self.assertEqual(len(ex), 2, ex)  # 1 single (6 MB) + 1 rolling burst (3 msgs, 11 MB)
        for f in ex:
            self.assertNotIn("logmail01.corp.example", f["hosts"])
            self.assertNotIn("hub01.corp.example", f["hosts"])
            self.assertIn("ws01.corp.example", f["hosts"])

        # A10: unquoted sm.qid= and dotted sender.address= must pass prefilter
        self.assertTrue(self.mod.may_keep("sm.qid=4b99 sm.from=alice@corp.example"))
        self.assertTrue(self.mod.may_keep("sender.address=alice@corp.example event.id=SEND"))

        # A5 (#224): open episodes in burst passes must use ProofAgg, not store raw row dicts in active/unpromoted
        src = inspect.getsource(mail_mod.MailAnalyzer._pass_exfil_bursts) + "\n" + inspect.getsource(
            mail_mod.MailAnalyzer._pass_relay_failures
        )
        self.assertIn("ProofAgg", src)
        self.assertNotIn('"body": json.loads', src)

    # --- 8. Audit Round 3 regressions: #227, #221/#225 remainders, A16-A20 ---

    def test_r2_issue_221_server_host_on_send_never_poisons_org_domains(self):
        # Exact probe: 1 KB SEND with server_host mx1.external.example.net, then directionless 6.3 MB gateway row
        rows = [
            ev(csv_row(
                event="SEND", message_id="<small1@corp.example>",
                network_message_id="cccccccc-aaaa-4bbb-8ccc-000000000001",
                total_bytes="1024", sender="alice@corp.example", return_path="alice@corp.example",
                recipient="partner@external.example.net", server_host="mx1.external.example.net",
                direction="Originating",
            ), 0, host="relay01"),
            ev(csv_row(
                event="SEND", message_id="<gw1@external.example.net>",
                network_message_id="cccccccc-aaaa-4bbb-8ccc-000000000002",
                total_bytes="6300000", sender="partner@external.example.net",
                return_path="partner@external.example.net",
                recipient="bob@sister.example.com", server_host="gw01",
                direction="",
            ), 10, host="relay01"),
        ]
        self.pull(rows)
        fs, (_, rels) = self.mod.findings_and_facts(self.ed)
        ex = [f for f in fs if f["rule"] == "mail.exfil"]
        self.assertEqual(len(ex), 1, ex)
        self.assertEqual(ex[0]["outcome"], "unknown")
        self.assertEqual(ex[0]["severity"], "low")
        self.assertEqual(phases.phase_of(ex[0]), "follow")
        self.assertNotIn("sent large external email", ex[0]["title"])
        self.assertEqual(rels, [])

    def test_r2_issue_225_client_host_only_from_submission_never_send_or_deliver(self):
        # Exact probe: two unrelated senders, each RECEIVE (own workstation) + SEND (mail01.corp.example), host "mail01"
        rows = [
            ev(csv_row(
                event="RECEIVE", message_id="<u1@corp.example>",
                network_message_id="dddddddd-aaaa-4bbb-8ccc-000000000001",
                total_bytes="6200000", sender="alice@corp.example", return_path="alice@corp.example",
                recipient="drop1@ext.example.net", client_host="ws01.corp.example",
                server_host="mail01.corp.example", direction="Originating",
            ), 0, host="mail01"),
            ev(csv_row(
                event="SEND", message_id="<u1@corp.example>",
                network_message_id="dddddddd-aaaa-4bbb-8ccc-000000000001",
                total_bytes="6200000", sender="alice@corp.example", return_path="alice@corp.example",
                recipient="drop1@ext.example.net", client_host="mail01.corp.example",
                server_host="mx.ext.example.net", direction="Originating",
            ), 1, host="mail01"),
            ev(csv_row(
                event="RECEIVE", message_id="<u2@corp.example>",
                network_message_id="dddddddd-aaaa-4bbb-8ccc-000000000002",
                total_bytes="6200000", sender="bob@corp.example", return_path="bob@corp.example",
                recipient="drop2@ext.example.net", client_host="ws02.corp.example",
                server_host="mail01.corp.example", direction="Originating",
            ), 10, host="mail01"),
            ev(csv_row(
                event="SEND", message_id="<u2@corp.example>",
                network_message_id="dddddddd-aaaa-4bbb-8ccc-000000000002",
                total_bytes="6200000", sender="bob@corp.example", return_path="bob@corp.example",
                recipient="drop2@ext.example.net", client_host="mail01.corp.example",
                server_host="mx.ext.example.net", direction="Originating",
            ), 11, host="mail01"),
        ]
        self.pull(rows)
        ex = sorted((f["accounts"][0], f["hosts"]) for f in self.mod.findings(self.ed) if f["rule"] == "mail.exfil")
        self.assertEqual(ex, [
            ("alice@corp.example", ["ws01.corp.example"]),
            ("bob@corp.example", ["ws02.corp.example"]),
        ])

    def test_r2_a16_a17_a18_a19_a20_same_second_burst_dedup_fanout_criteria_and_sets(self):
        # A16: SEND 250 and FAIL 550 for the same recipient in the same second -> unconfirmed (unknown, low, no fact)
        nid_tie = "eeeeeeee-aaaa-4bbb-8ccc-000000000001"
        rows = [
            ev(csv_row(event="SEND", message_id="<tie@corp.example>", network_message_id=nid_tie,
                       total_bytes="6100000", sender="tie@corp.example", return_path="tie@corp.example",
                       recipient="rcpt@ext.example.net", recipient_status="250 2.0.0 OK",
                       direction="Originating"), 0),
            ev(csv_row(event="FAIL", message_id="<tie@corp.example>", network_message_id=nid_tie,
                       total_bytes="6100000", sender="tie@corp.example", return_path="tie@corp.example",
                       recipient="rcpt@ext.example.net", recipient_status="550 5.7.1 Rejected",
                       direction="Originating"), 0),
        ]
        # A17: 6+6+6 MB all already single findings -> 3 singles ONLY, NO 4th burst repeating them!
        for i in range(3):
            rows.append(ev(csv_row(
                event="SEND", message_id=f"<big{i}@corp.example>",
                network_message_id=f"eeeeeeee-aaaa-4bbb-8ccc-00000000001{i}",
                total_bytes="6000000", sender="big@corp.example", return_path="big@corp.example",
                recipient=f"b{i}@ext.example.net", direction="Originating",
            ), 100 + i * 60))
        # A18: Fan-out with 55 reported recipients and 1 named delivered recipient -> states confirmed count
        rows.append(ev(csv_row(
            event="SEND", message_id="<fan55@corp.example>",
            network_message_id="eeeeeeee-aaaa-4bbb-8ccc-000000000020",
            sender="fan@corp.example", return_path="fan@corp.example",
            recipient="one@corp.example", recipient_count="55", direction="Originating",
        ), 300))
        # A19a: direction-unknown exfil criterion; A19b: recipientless spoofing mismatch criterion
        rows.append(ev(csv_row(
            event="SEND", message_id="<unkdir@alpha.example.org>",
            network_message_id="eeeeeeee-aaaa-4bbb-8ccc-000000000021",
            total_bytes="6500000", sender="u@alpha.example.org", return_path="u@alpha.example.org",
            recipient="v@beta.example.net", direction="Undefined", server_host="relay01",
        ), 400, host="relay01"))
        rows.append(ev(
            'tail subject",ceo@corp.example,bad@other.example.net,,Incoming,t1,203.0.113.9,198.51.100.20,,Email,'
            'eeeeeeee-aaaa-4bbb-8ccc-000000000022,9.99.9999.999',
            410,
        ))
        self.pull(rows)
        fs, (_, rels) = self.mod.findings_and_facts(self.ed)

        # A16 check
        tie = [f for f in fs if f["rule"] == "mail.exfil" and f["accounts"] == ["tie@corp.example"]]
        self.assertEqual(len(tie), 1, tie)
        self.assertEqual((tie[0]["outcome"], tie[0]["severity"]), ("unknown", "low"))
        self.assertFalse(any(r["source"] == "email:tie@corp.example" for r in rels), rels)

        # A17 check: exactly 3 single findings, zero burst repeating them
        big = [f for f in fs if f["rule"] == "mail.exfil" and f["accounts"] == ["big@corp.example"]]
        self.assertEqual(len(big), 3, big)
        self.assertTrue(all(f["count"] == 1 for f in big), big)

        # A18 check
        fan = [f for f in fs if f["rule"] == "mail.fanout" and f["accounts"] == ["fan@corp.example"]]
        self.assertEqual(len(fan), 1, fan)
        self.assertIn("1 confirmed", fan[0]["title"])
        self.assertIn("confirmed recipients 1", fan[0]["detail"])

        # A19 check
        unk = [f for f in fs if f["rule"] == "mail.exfil" and f["accounts"] == ["u@alpha.example.org"]]
        self.assertEqual(len(unk), 1, unk)
        self.assertNotIn("outbound external", unk[0]["criterion"])
        self.assertIn("unknown direction", unk[0]["criterion"])
        tail_sp = [f for f in fs if f["rule"] == "mail.spoofing" and f["t0"] == T0 + 410]
        self.assertEqual(len(tail_sp), 1, tail_sp)
        self.assertNotIn("impersonates a recipient", tail_sp[0]["criterion"])

        # A20 check: _ExfilBurstAgg and _FailBurstAgg use O(1) sets alongside lists
        from voyager.analyzers.mail import emit as mail_emit

        agg = mail_emit._ExfilBurstAgg("main", "corp:mail", "s@corp.example")
        self.assertTrue(hasattr(agg, "_rcpts_seen") and isinstance(agg._rcpts_seen, set))
        self.assertTrue(hasattr(agg, "_hosts_seen") and isinstance(agg._hosts_seen, set))
        fagg = mail_emit._FailBurstAgg("main", "corp:mail")
        self.assertTrue(hasattr(fagg, "_hosts_seen") and isinstance(fagg._hosts_seen, set))

    # --- 9. Audit Round 3 follow-up regressions: #225 remainder, A21, A22 ---

    def test_r3_issue_225_mail_server_set_unlinks_hubs_and_keeps_fail_client_host(self):
        # Probe 1: mbx01 receives mail, then relays to two hub sources (hub01, hub02) for two unrelated senders
        # 5 minutes apart -> mbx01.corp.example must be dropped from hosts so episodes are NOT linked!
        self.pull([
            ev(csv_row(
                event="RECEIVE", message_id="<m_alice@corp.example>",
                network_message_id="f1111111-aaaa-4bbb-8ccc-000000000001",
                total_bytes="6200000", sender="alice@corp.example", return_path="alice@corp.example",
                recipient="drop1@ext1.example.net", client_host="ws01.corp.example",
                server_host="mbx01.corp.example", client_ip="192.0.2.11", original_client_ip="192.0.2.11",
                direction="Originating",
            ), 0, host="mbx01.corp.example", st="corp:mbx"),
        ], name="p_mbx", st="corp:mbx")
        self.pull([
            ev(csv_row(
                event="RECEIVE", message_id="<m_alice@corp.example>",
                network_message_id="f1111111-aaaa-4bbb-8ccc-000000000001",
                total_bytes="6200000", sender="alice@corp.example", return_path="alice@corp.example",
                recipient="drop1@ext1.example.net", client_host="mbx01.corp.example",
                server_host="hub01.corp.example", client_ip="192.0.2.11", original_client_ip="192.0.2.11",
                direction="Originating",
            ), 1, host="hub01", st="corp:hub1"),
            ev(csv_row(
                event="SEND", message_id="<m_alice@corp.example>",
                network_message_id="f1111111-aaaa-4bbb-8ccc-000000000001",
                total_bytes="6200000", sender="alice@corp.example", return_path="alice@corp.example",
                recipient="drop1@ext1.example.net", client_host="hub01.corp.example",
                server_host="mx.ext1.example.net", client_ip="192.0.2.11", original_client_ip="192.0.2.11",
                direction="Originating",
            ), 2, host="hub01", st="corp:hub1"),
        ], name="p_hub1", st="corp:hub1")
        self.pull([
            ev(csv_row(
                event="RECEIVE", message_id="<m_bob@corp.example>",
                network_message_id="f1111111-aaaa-4bbb-8ccc-000000000002",
                total_bytes="6200000", sender="bob@corp.example", return_path="bob@corp.example",
                recipient="drop2@ext2.example.org", client_host="mbx01.corp.example",
                server_host="hub02.corp.example", client_ip="192.0.2.22", original_client_ip="192.0.2.22",
                direction="Originating",
            ), 300, host="hub02", st="corp:hub2"),
            ev(csv_row(
                event="SEND", message_id="<m_bob@corp.example>",
                network_message_id="f1111111-aaaa-4bbb-8ccc-000000000002",
                total_bytes="6200000", sender="bob@corp.example", return_path="bob@corp.example",
                recipient="drop2@ext2.example.org", client_host="hub02.corp.example",
                server_host="mx.ext2.example.org", client_ip="192.0.2.22", original_client_ip="192.0.2.22",
                direction="Originating",
            ), 301, host="hub02", st="corp:hub2"),
        ], name="p_hub2", st="corp:hub2")
        # Probe 2: six FAIL rows with client wsapp.corp.example -> hosts ['wsapp.corp.example']
        fail_rows = [
            ev(csv_row(
                event="FAIL", message_id=f"<failapp{i}@corp.example>",
                network_message_id=f"f1111111-aaaa-4bbb-8ccc-00000000010{i}",
                sender="mailerapp@corp.example", return_path="mailerapp@corp.example",
                client_host="wsapp.corp.example", server_host="hub01.corp.example",
                client_ip="198.51.100.55", original_client_ip="198.51.100.55",
                recipient=f"t{i}@ext3.example.net", recipient_status="550 5.7.1 Relay denied",
            ), 600 + i * 30, host="hub01", st="corp:hub1")
            for i in range(6)
        ]
        self.pull(fail_rows, name="p_fail", st="corp:hub1")

        fs = self.mod.findings(self.ed)
        for f in fs:
            self.assertNotIn("mbx01.corp.example", f["hosts"], f)
            self.assertNotIn("hub01.corp.example", f["hosts"], f)
            self.assertNotIn("hub02.corp.example", f["hosts"], f)
        rf = [f for f in fs if f["rule"] == "mail.relay_failure"]
        self.assertEqual(len(rf), 1, rf)
        self.assertEqual(rf[0]["hosts"], ["wsapp.corp.example"])

        # Confirm hub1 (alice) and hub2 (bob) do NOT link via mbx01 in incident report
        (self.ed / "case.json").write_text(
            json.dumps({"seeds": [{"value": "alice@corp.example", "slug": "k"}, {"value": "bob@corp.example", "slug": "b"}]}),
            encoding="utf-8",
        )
        _, model, _, _ = incident.prepare(self.ed)
        hub2_eps = [e for e in model["episodes"]["all"] if "corp:hub2" in (e.get("source") or "")]
        self.assertTrue(hub2_eps, model["episodes"]["all"])
        for ep in hub2_eps:
            self.assertFalse(ep.get("link") or ep.get("led") or ep.get("also"),
                             f"unrelated hub2 episode must not link to hub1: {ep}")
            self.assertNotEqual(ep.get("state"), "chain")

    def test_r3_a21_logging_host_domain_never_makes_message_outbound(self):
        # Probe: directionless source logged by mx3.hosting.example.org:
        # digest@hosting.example.org -> alice@corp.example 6.3 MB delivered must NOT read as outbound exfiltration!
        rows = [
            ev(csv_row(
                event="DELIVER", message_id="<hosted1@hosting.example.org>",
                network_message_id="f2222222-aaaa-4bbb-8ccc-000000000001",
                total_bytes="6300000", sender="digest@hosting.example.org",
                return_path="digest@hosting.example.org",
                recipient="alice@corp.example", recipient_status="250 2.0.0 OK",
                direction="", server_host="mx3.hosting.example.org",
            ), 0, host="mx3.hosting.example.org"),
        ]
        self.pull(rows)
        fs, (_, rels) = self.mod.findings_and_facts(self.ed)
        ex = [f for f in fs if f["rule"] == "mail.exfil"]
        self.assertEqual(len(ex), 1, ex)
        self.assertEqual((ex[0]["outcome"], ex[0]["severity"]), ("unknown", "low"))
        self.assertEqual(phases.phase_of(ex[0]), "follow")
        self.assertNotIn("sent large external email", ex[0]["title"])
        self.assertEqual(rels, [])

    def test_r3_a22_same_second_defer_and_send_250_is_delivered(self):
        # Probe: DEFER + SEND 250 in the same second -> delivered (success, exfil, fact);
        # while FAIL 550 + SEND 250 in the same second remains unknown (A16).
        nid_def = "f3333333-aaaa-4bbb-8ccc-000000000001"
        nid_fail = "f3333333-aaaa-4bbb-8ccc-000000000002"
        rows = [
            ev(csv_row(
                event="DEFER", message_id="<samesec_def@corp.example>", network_message_id=nid_def,
                total_bytes="6200000", sender="alice@corp.example", return_path="alice@corp.example",
                recipient="ok@ext.example.net", recipient_status="451 4.4.1 Try again",
                direction="Originating",
            ), 0),
            ev(csv_row(
                event="SEND", message_id="<samesec_def@corp.example>", network_message_id=nid_def,
                total_bytes="6200000", sender="alice@corp.example", return_path="alice@corp.example",
                recipient="ok@ext.example.net", recipient_status="250 2.0.0 OK",
                direction="Originating",
            ), 0),
            ev(csv_row(
                event="FAIL", message_id="<samesec_fail@corp.example>", network_message_id=nid_fail,
                total_bytes="6200000", sender="bob@corp.example", return_path="bob@corp.example",
                recipient="nope@ext.example.net", recipient_status="550 5.7.1 Rejected",
                direction="Originating",
            ), 20),
            ev(csv_row(
                event="SEND", message_id="<samesec_fail@corp.example>", network_message_id=nid_fail,
                total_bytes="6200000", sender="bob@corp.example", return_path="bob@corp.example",
                recipient="nope@ext.example.net", recipient_status="250 2.0.0 OK",
                direction="Originating",
            ), 20),
        ]
        self.pull(rows)
        fs, (_, rels) = self.mod.findings_and_facts(self.ed)
        by_acc = {f["accounts"][0]: f for f in fs if f["rule"] == "mail.exfil"}
        self.assertEqual(by_acc["alice@corp.example"]["outcome"], "success")
        self.assertEqual(phases.phase_of(by_acc["alice@corp.example"]), "exfil")
        self.assertEqual(by_acc["bob@corp.example"]["outcome"], "unknown")
        self.assertEqual(phases.phase_of(by_acc["bob@corp.example"]), "follow")
        self.assertEqual(
            [r["target"] for r in rels if r["kind"] == "sent-mail-to"],
            ["email:ok@ext.example.net"],
        )


    def test_prefilter_ignores_windows_event_id_and_generic_bytes(self):
        # Mail prefilter must NOT wake on Winlogbeat Windows logon events ("event_id": 4624/4768/4769/4776)
        # or generic total_bytes / scalar "sm" keys, while still admitting every real mail transport shape.
        non_mail = (
            '{"winlog":{"event_id":4624,"computer_name":"dc.example.net","event_data":{"TargetUserName":"alice"}}}',
            '{"winlog":{"event_id":4768,"event_data":{"TargetUserName":"alice","ServiceName":"krbtgt"}}}',
            '{"winlog":{"event_id":4769,"event_data":{"TargetUserName":"alice@example.net","ServiceName":"files.example.net"}}}',
            '{"winlog":{"event_id":4776,"event_data":{"TargetUserName":"alice","Status":"0xc000006a"}}}',
            'event_id=4624 total_bytes=12345 sm="small"',
        )
        for raw in non_mail:
            with self.subTest(raw=raw[:50]):
                self.assertFalse(self.mod.may_keep(raw), f"mail.may_keep wrongly matched non-mail event: {raw}")
        valid_mail = (
            csv_row(event="SEND"),
            '{"event-id":"SEND","sender-address":"alice@corp.example","recipient-address":"bob@example.net"}',
            '{"sm":{"qid":"q1","from":"alice@corp.example","to":["bob@example.net"],"dsn":"2.0.0"}}',
            'sm.qid=q1 sm.from=alice@corp.example sm.to=bob@example.net sm.dsn=2.0.0',
        )
        for raw in valid_mail:
            with self.subTest(raw=raw[:50]):
                self.assertTrue(self.mod.may_keep(raw), f"mail.may_keep dropped valid mail event: {raw}")


if __name__ == "__main__":
    unittest.main()
