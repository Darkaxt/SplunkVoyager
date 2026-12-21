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

        self.assertEqual(incident.REPORT_VERSION, 117)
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
        self.assertEqual(rels, [])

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
        # Pair 1: RECEIVE then DELIVER via sm.qid; Pair 2: DELIVER then RECEIVE (out-of-order!)
        rows = [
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
                connector=conn_2, tenant=tenant_2, recipient_status=status_tok,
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

        src_path = Path(inspect.getsourcefile(mail_mod))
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
        con.execute("INSERT INTO kind_fam VALUES ('r1','t','s2','mail','','AGENTINFO','{}')")
        self.assertFalse(self.mod.compatible_in_store(con))
        con.execute("INSERT INTO kind_fam VALUES ('r1','t','s3','mail','','SEND','{}')")
        self.assertTrue(self.mod.compatible_in_store(con))


if __name__ == "__main__":
    unittest.main()
