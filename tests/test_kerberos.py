"""Synthetic Windows authentication evidence for the Kerberos analyzer."""
import sqlite3
import tempfile
import time
import unittest
import zlib
import json
from pathlib import Path

from voyager.analyzers.incident.kerberos import (
    analyze_kerberos, decode_enc_type, decode_kerb_status, extract_fields,
)


def event(eid, t=0, **fields):
    raw = "EventCode=" + str(eid) + " " + " ".join(f'{k}="{v}"' for k, v in fields.items())
    return ("windows", t, "dc01.example", raw, "E1")


def rules(result, name):
    return [f for f in result["findings"] if f["rule"] == "kerb." + name]


class KerberosTests(unittest.TestCase):
    def test_decoders_and_formats(self):
        self.assertEqual(decode_kerb_status("0X00000018"), ("KDC_ERR_PREAUTH_FAILED", "Bad password / pre-authentication failed"))
        self.assertEqual(decode_kerb_status("24")[0], "KDC_ERR_PREAUTH_FAILED")
        self.assertEqual(decode_enc_type("23"), ("RC4-HMAC", "weak"))
        self.assertEqual(decode_enc_type("18")[0], "AES256-CTS-HMAC-SHA1")
        xml = '<Event><EventID>4769</EventID><Computer>dc01.example</Computer><Data Name="ServiceName">svc_app</Data><Data Name=\'IpAddress\'>::ffff:198.51.100.20</Data></Event>'
        got = extract_fields(xml)
        self.assertEqual((got["event_id"], got["computer"], got["service_name"], got["src_ip"]),
                         ("4769", "dc01.example", "svc_app", "198.51.100.20"))
        got = extract_fields('EventID=4624 TargetUserName="alice" LmPackageName="NTLM V2" IpAddress=192.0.2.3')
        self.assertEqual((got["target_account"], got["lm_package"], got["src_ip"]),
                         ("alice", "NTLM V2", "192.0.2.3"))
        got = extract_fields('Event ID: 4648\nAccount Name:\talice\nTarget Server Name:\tapp02.example\nProcess Name:\tC:\\Windows\\powershell.exe\nTransmitted Services:\t-')
        self.assertEqual((got["event_id"], got["target_server"], got["process"], got["transmitted_services"]),
                         ("4648", "app02.example", "C:\\Windows\\powershell.exe", ""))

    def test_roasting_and_spn_exclusions(self):
        records = [event(4769, 10, TargetUserName="alice", ServiceName="svc_sql", TicketEncryptionType="0x17", IpAddress="192.0.2.4"),
                   event(4769, 11, TargetUserName="alice", ServiceName="dc01$", TicketEncryptionType="0x17"),
                   event(4769, 12, TargetUserName="alice", ServiceName="krbtgt", TicketEncryptionType="0x17")]
        records.extend(event(4769, 20 + i, TargetUserName="bob", ServiceName=f"svc_{i}",
                             TicketEncryptionType="0x12", IpAddress="192.0.2.5") for i in range(5))
        result = analyze_kerberos(raw_events=records)
        self.assertTrue(rules(result, "kerberoast"))
        self.assertTrue(any("bob" in f["accounts"] for f in rules(result, "kerberoast")))
        self.assertFalse(rules(analyze_kerberos(raw_events=records[1:3]), "kerberoast"))
        self.assertTrue(any(x["is_machine_spn"] for x in result["spn_targets"]))

    def test_asrep_rc4_and_delegation(self):
        records = [event(4768, 1, TargetUserName="alice", PreAuthType="0", TicketEncryptionType="0x17", Status="0x0"),
                   event(4768, 2, TargetUserName="alice", PreAuthType="2", TicketEncryptionType="0x12"),
                   event(4768, 3, TargetUserName="bob", PreAuthType="2", TicketEncryptionType="0x17"),
                   event(4769, 4, TargetUserName="alice", ServiceName="svc_app", TransmittedServices="svc_sql")]
        result = analyze_kerberos(raw_events=records)
        self.assertEqual(rules(result, "asrep_roast")[0]["severity"], "high")
        self.assertEqual({f["severity"] for f in rules(result, "rc4_downgrade")}, {"high", "medium"})
        self.assertTrue(rules(result, "delegation"))

    def test_ticketless_requires_coverage_and_elapsed_lifetime(self):
        tgt = event(4768, 100, TargetUserName="bob", IpAddress="192.0.2.2")
        tgs = event(4769, 36101, TargetUserName="alice", ServiceName="svc_app", IpAddress="192.0.2.3")
        self.assertTrue(rules(analyze_kerberos(raw_events=[tgt, tgs]), "ticketless"))
        self.assertFalse(rules(analyze_kerberos(raw_events=[tgt, event(4769, 36099, TargetUserName="alice", ServiceName="svc_app", IpAddress="192.0.2.3")]), "ticketless"))
        self.assertFalse(rules(analyze_kerberos(raw_events=[tgs]), "ticketless"))

    def test_preauth_spray_success_and_repeated_failure(self):
        records = [event(4771, i, TargetUserName=f"user{i}", IpAddress="192.0.2.9", FailureCode="0x18") for i in range(5)]
        records += [event(4771, 20+i, TargetUserName="alice", IpAddress="198.51.100.4", FailureCode="0x18", RecordId=str(i)) for i in range(3)]
        records += [event(4768, 30, TargetUserName="alice", IpAddress="198.51.100.4", Status="0x0")]
        self.assertTrue(any(f["severity"] == "high" for f in rules(analyze_kerberos(raw_events=records), "preauth_burst")))
        self.assertTrue(any(f["severity"] == "medium" for f in rules(analyze_kerberos(raw_events=records[-4:-1]), "preauth_burst")))

    def test_ntlm_and_explicit_target_without_false_positives(self):
        records = [event(4624, 1, TargetUserName="alice", LmPackageName="NTLM V1", AuthenticationPackageName="NTLM"),
                   event(4624, 2, TargetUserName="bob", LmPackageName="NTLM V2", AuthenticationPackageName="NTLM"),
                   event(4624, 3, TargetUserName="bob", AuthenticationPackageName="Kerberos", KeyLength="0"),
                   event(4648, 4, SubjectUserName="alice", TargetUserName="bob", TargetServerName="app02.example", ProcessName="C:\\Windows\\powershell.exe"),
                   event(4648, 5, SubjectUserName="alice", TargetServerName="dc01.example", ProcessName="cmd.exe")]
        result = analyze_kerberos(raw_events=records)
        self.assertEqual(len(rules(result, "ntlmv1_downgrade")), 1)
        self.assertEqual(len(rules(result, "explicit_remote")), 1)
        self.assertEqual(result["explicit_targets"][0]["target_server"], "app02.example")
        self.assertTrue(result["blind_spots"])
        self.assertFalse(result["stats"]["has_ticket_telemetry"])

    def test_real_auth_block_and_deduplication(self):
        with tempfile.TemporaryDirectory() as td:
            con = sqlite3.connect(Path(td) / "mapper.db")
            con.execute("CREATE TABLE auth_block (id INTEGER PRIMARY KEY, run TEXT, tmin REAL, tmax REAL, n INTEGER, data BLOB)")
            raw = event(4768, 1, TargetUserName="alice", PreAuthType="0")[3]
            payload = json.dumps([1, "key", {"t": 1, "host": "dc01.example", "sourcetype": "windows", "raw": raw}])
            con.execute("INSERT INTO auth_block VALUES (1,'run',1,1,1,?)", (zlib.compress(payload.encode()),))
            con.commit()
            con.close()
            result = analyze_kerberos(ed=td)
            self.assertEqual(result["stats"]["tgt_requests"], 1)
            self.assertEqual(len(rules(result, "asrep_roast")), 1)

    def test_xml_attributes_and_account_spn_separation(self):
        raw = "<EventID Qualifiers='0'>4769</EventID><Data Name='TargetUserName'>alice</Data>"
        self.assertEqual(extract_fields(raw)["event_id"], "4769")
        rows = [event(4769, 1, TargetUserName="alice", ServiceName="svc_app", TicketEncryptionType="0x12"),
                event(4769, 2, TargetUserName="bob", ServiceName="svc_app", TicketEncryptionType="0x12")]
        result = analyze_kerberos(raw_events=rows)
        self.assertEqual(result["stats"]["distinct_spns"], 1)
        self.assertEqual({r["account"] for r in result["spn_targets"]}, {"alice", "bob"})

    def test_package_shares_ntlm_label_and_kerberos_failures_only(self):
        rows = [event(4624, 1, TargetUserName="alice", AuthenticationPackageName="Kerberos"),
                event(4624, 2, TargetUserName="bob", AuthenticationPackageName="MICROSOFT_AUTHENTICATION_PACKAGE_V1_0"),
                event(4625, 3, TargetUserName="alice", AuthenticationPackageName="Kerberos", Status="0xc000006d")]
        result = analyze_kerberos(raw_events=rows)
        self.assertEqual(result["stats"]["ntlm_logons"], 1)
        self.assertEqual(sorted(r["pct"] for r in result["auth_packages"]), [33.3, 66.7])
        self.assertEqual(result["kerb_failures"], [])

    def test_renewal_without_encryption_has_no_unknown_row(self):
        result = analyze_kerberos(raw_events=[event(4770, 1, TargetUserName="alice")])
        self.assertEqual(result["encryption_breakdown"], [])
        self.assertEqual(result["stats"]["ticket_renewals"], 1)

    def test_unrelated_events_do_not_exhaust_scan_limit(self):
        rows = [("windows", 0, "dc01.example", f"Record={i} EventCode=4688", "E1") for i in range(5)]
        rows.append(event(4768, 1, TargetUserName="alice", PreAuthType="0"))
        result = analyze_kerberos(raw_events=rows, max_events=1)
        self.assertEqual(result["stats"]["tgt_requests"], 1)

    def test_fast_extraction(self):
        raw = '<EventID>4769</EventID><Data Name="TargetUserName">alice</Data><Data Name="TicketEncryptionType">0x17</Data>'
        started = time.perf_counter()
        for _ in range(1000):
            extract_fields(raw)
        self.assertLess(time.perf_counter() - started, 0.1)


class KerberosIntegrationTests(unittest.TestCase):
    """Verify auth parser, semantic rules, and PDF report wiring for Release 18.35."""

    def test_auth_parser_kerberos_events_and_4648_target_server(self):
        from voyager.analyzers.auth.parsers.windows import p_windows
        from voyager.analyzers.auth import report as auth_report
        base = {"t": 1700000000, "sourcetype": "XmlWinEventLog", "host": "dc01.example"}
        ev_tgt = p_windows(
            "<Event><EventID>4768</EventID><Computer>dc01.example</Computer>"
            "<Data Name='TargetUserName'>alice</Data><Data Name='ServiceName'>krbtgt</Data>"
            "<Data Name='TicketEncryptionType'>0x12</Data><Data Name='Status'>0x0</Data>"
            "<Data Name='IpAddress'>::ffff:198.51.100.12</Data></Event>", base,
        )
        self.assertEqual(len(ev_tgt), 1)
        self.assertEqual(ev_tgt[0]["kind"], "kerberos")
        self.assertEqual(ev_tgt[0]["auth"], "Kerberos")
        self.assertEqual(ev_tgt[0]["src_ip"], "198.51.100.12")

        ev_fail = p_windows(
            "<Event><EventID>4771</EventID><Computer>dc01.example</Computer>"
            "<Data Name='TargetUserName'>alice</Data><Data Name='Status'>0x18</Data>"
            "<Data Name='IpAddress'>::ffff:198.51.100.12</Data></Event>", base,
        )
        self.assertEqual(ev_fail[0]["kind"], "logon")
        self.assertEqual(ev_fail[0]["result"], "invalid credentials")
        self.assertIn("pre-auth failed", ev_fail[0]["meaning"])

        ev_4648 = p_windows(
            "<Event><EventID>4648</EventID><Computer>ws01.example</Computer>"
            "<Data Name='SubjectUserName'>alice</Data><Data Name='TargetUserName'>svc_sql</Data>"
            "<Data Name='TargetServerName'>sql01.example</Data>"
            "<Data Name='ProcessName'>C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data></Event>", base,
        )
        self.assertEqual(ev_4648[0]["via"], "explicit -> sql01.example")
        # kind="kerberos" does NOT inflate logon counts in auth_report.analyse()
        an = auth_report.analyse(ev_tgt + ev_fail + ev_4648)
        self.assertEqual(an["logons"], 2)

    def test_semantic_rules_for_asrep_delegation_and_ntlmv1(self):
        from voyager.analyzers.anomalies import semantic
        asrep_raw = (
            "<Event><EventID>4768</EventID><Computer>dc01.example</Computer>"
            "<Data Name='TargetUserName'>alice</Data><Data Name='PreAuthType'>0</Data>"
            "<Data Name='Status'>0x0</Data></Event>"
        )
        self.assertIn("win.kerb.asrep", semantic.read(asrep_raw)["rules"])
        deleg_raw = (
            "<Event><EventID>4769</EventID><Computer>dc01.example</Computer>"
            "<Data Name='TargetUserName'>alice</Data><Data Name='ServiceName'>cifs/srv01.example</Data>"
            "<Data Name='TransmittedServices'>HTTP/web01.example</Data></Event>"
        )
        self.assertIn("win.kerb.delegation", semantic.read(deleg_raw)["rules"])
        ntlm1_raw = (
            "<Event><EventID>4624</EventID><Computer>srv01.example</Computer>"
            "<Data Name='TargetUserName'>alice</Data><Data Name='LogonType'>3</Data>"
            "<Data Name='AuthenticationPackageName'>NTLM</Data><Data Name='LmPackageName'>NTLM V1</Data></Event>"
        )
        self.assertIn("win.kerb.ntlmv1", semantic.read(ntlm1_raw)["rules"])

    def test_pdf_kerberos_section_renders(self):
        from voyager.analyzers.incident import pdf_report
        ka = analyze_kerberos(raw_events=[
            event(4769, 10, TargetUserName="alice", ServiceName="MSSQLSvc/sql01.example",
                  TicketEncryptionType="0x17", IpAddress="192.0.2.4"),
            event(4648, 12, SubjectUserName="alice", TargetUserName="svc_sql",
                  TargetServerName="sql01.example", ProcessName="powershell.exe"),
            event(4771, 14, TargetUserName="alice", FailureCode="0x18", IpAddress="192.0.2.4"),
            event(4624, 15, TargetUserName="alice", AuthenticationPackageName="Kerberos", LogonType="3"),
        ])
        html, n = pdf_report._sec_kerberos_auth({"kerberos_analysis": ka}, lambda s: str(s or ""))
        self.assertGreater(n, 0)
        self.assertIn('id="sec-kerberos"', html)
        self.assertIn("MSSQLSvc/sql01.example", html)
        self.assertIn("sql01.example", html)
        self.assertIn("KDC_ERR_PREAUTH_FAILED", html)
        self.assertIn("T1558.003", html)
        self.assertEqual(ka["stats"]["t0"], 10.0)
        self.assertEqual(ka["stats"]["t1"], 15.0)
        self.assertIn("<th>Window (UTC)</th>", html)
        self.assertIn("Window: 1970-01-01 00:00 UTC", html)
        self.assertIn("1970-01-01 00:00:10 UTC", html)

    def test_privileged_sid_decoding_attack_tags_and_krb5_hash_detection_and_masking(self):
        from voyager.analyzers import incident
        from voyager.analyzers.anomalies import rules as anom_rules
        from voyager.analyzers.incident.kerberos import decode_privileged_sid, extract_krb5_hashes

        # 1. Privileged SID/RID decoding
        self.assertIn("RID 500", decode_privileged_sid("S-1-5-21-100-200-300-500"))
        self.assertIn("RID 502", decode_privileged_sid("S-1-5-21-100-200-300-502"))
        self.assertIn("RID 512", decode_privileged_sid("S-1-5-21-100-200-300-512"))
        self.assertIn("S-1-5-32-544", decode_privileged_sid("S-1-5-32-544"))
        self.assertEqual(decode_privileged_sid("S-1-5-21-100-200-300-1105"), "")

        # 2. Synthetic $krb5tgs$ & $krb5asrep$ hash detection + masking (never keeps raw hash bytes)
        tgs_blob = "$krb5tgs$23$*svc_sql$CORP.EXAMPLE$MSSQLSvc/sql01.example*$0123456789abcdef0123456789abcdef$deadbeefcafebabe0011223344556677"
        asrep_blob = "$krb5asrep$23$alice@CORP.EXAMPLE:0123456789abcdef0123456789abcdef$aabbccddeeff00112233445566778899"
        found_h = extract_krb5_hashes(f"stdout: {tgs_blob} and {asrep_blob}")
        self.assertEqual(len(found_h), 2)
        self.assertEqual(found_h[0]["kind"], "tgs")
        self.assertEqual(found_h[0]["enc_label"], "RC4-HMAC")
        self.assertIn("svc_sql", found_h[0]["hint"])
        self.assertIn("leak.kerb_hash", anom_rules.match(f"output {tgs_blob}"))
        masked = incident.mask(f"dumped {tgs_blob} and {asrep_blob}")
        self.assertNotIn("deadbeefcafebabe", masked)
        self.assertNotIn("aabbccddeeff", masked)
        self.assertIn("$krb5tgs$23$[ticket hash removed]", masked)
        self.assertIn("$krb5asrep$23$[ticket hash removed]", masked)

        # 3. End-to-end analyze_kerberos emits kerb.privileged_sid + kerb.hash_dump with ATT&CK IDs
        res = analyze_kerberos(raw_events=[
            event(4625, 10, TargetUserName="admin_builtin", TargetUserSid="S-1-5-21-100-200-300-500",
                  IpAddress="198.51.100.55", Status="0xc000006a"),
            ("os · ps", 20, "ws01.example", f"powershell output: {tgs_blob}", "E2"),
        ])
        priv_f = rules(res, "privileged_sid")
        self.assertEqual(len(priv_f), 1)
        self.assertEqual(priv_f[0]["severity"], "high")
        self.assertEqual(priv_f[0]["attack_id"], "T1078.002")
        self.assertTrue(any("RID 500" in x for x in priv_f[0]["priv_rids"]))
        hash_f = rules(res, "hash_dump")
        self.assertEqual(len(hash_f), 1)
        self.assertEqual(hash_f[0]["severity"], "high")
        self.assertIn("T1558.003", hash_f[0]["attack_id"])
        self.assertNotIn("deadbeefcafebabe", str(hash_f[0]))

    def test_findings_as_steps_merges_medium_ticketless_across_ips(self):
        from voyager.analyzers.incident.kerberos import findings_as_steps
        ka = {
            "findings": [
                {"rule": "kerb.kerberoast", "severity": "high", "title": "Distinct service tickets requested in a burst",
                 "summary": "Burst", "accounts": ["alice"], "hosts": ["dc01.example"], "src_ips": ["198.51.100.1"],
                 "count": 8, "t0": 100.0, "t1": 160.0, "evidence": [{"source": "sec · win"}]},
                {"rule": "kerb.ticketless", "severity": "medium", "title": "Ticket use without observed TGT",
                 "summary": "No TGT", "accounts": ["alice"], "hosts": ["dc01.example"], "src_ips": ["198.51.100.2"],
                 "count": 10, "t0": 500.0, "t1": 600.0, "evidence": [{"source": "sec · win"}]},
                {"rule": "kerb.ticketless", "severity": "medium", "title": "Ticket use without observed TGT",
                 "summary": "No TGT", "accounts": ["alice"], "hosts": ["dc02.example"], "src_ips": ["198.51.100.3"],
                 "count": 15, "t0": 700.0, "t1": 900.0, "evidence": [{"source": "sec · win"}]},
            ],
        }
        steps = findings_as_steps(ka)
        self.assertEqual(len(steps), 2)
        tl = next(s for s in steps if s["rule"] == "kerb.ticketless")
        self.assertEqual(tl["count"], 25)
        self.assertEqual((tl["t0"], tl["t1"]), (500.0, 900.0))
        self.assertEqual(sorted(tl["addresses"]), ["198.51.100.2", "198.51.100.3"])
        self.assertEqual(sorted(tl["hosts"]), ["dc01.example", "dc02.example"])

    def test_preauth_correlation_bounded_by_time_source_and_spray_window(self):
        # 1. Single failure followed 10 days later by success from a DIFFERENT IP must NOT raise HIGH
        far = [
            event(4771, 100, TargetUserName="alice", IpAddress="198.51.100.10", FailureCode="0x18"),
            event(4768, 100 + 10 * 86400, TargetUserName="alice", IpAddress="192.0.2.50", Status="0x0"),
        ]
        res_far = analyze_kerberos(raw_events=far)
        self.assertEqual([f for f in rules(res_far, "preauth_burst") if f["severity"] == "high"], [])

        # 2. Failure followed quickly by success from SAME IP raises HIGH and includes success in evidence
        near = [
            event(4771, 100, TargetUserName="alice", IpAddress="198.51.100.10", FailureCode="0x18"),
            event(4768, 220, TargetUserName="alice", IpAddress="198.51.100.10", Status="0x0"),
        ]
        res_near = analyze_kerberos(raw_events=near)
        hi = [f for f in rules(res_near, "preauth_burst") if f["severity"] == "high"]
        self.assertEqual(len(hi), 1)
        self.assertEqual(hi[0]["t0"], 100.0)
        self.assertEqual(hi[0]["t1"], 220.0)
        self.assertTrue(any(e["event_id"] == "4768" for e in hi[0]["evidence"]))

        # 3. 5 distinct accounts failing 2 hours apart from same IP must NOT trigger HIGH spray
        spread = [
            event(4771, i * 7200, TargetUserName=f"acct{i}", IpAddress="192.0.2.9", FailureCode="0x18")
            for i in range(5)
        ]
        res_spread = analyze_kerberos(raw_events=spread)
        self.assertEqual([f for f in rules(res_spread, "preauth_burst") if f["severity"] == "high"], [])

    def test_stable_identity_disjoint_bursts_and_episode_boundaries(self):
        from voyager.analyzers.incident.kerberos import findings_as_steps
        # 1. Identical raw text at same (host, time) counts once; distinct times or hosts count separately
        raw_same = event(4769, 100, TargetUserName="alice", ServiceName="HTTP/web01.example",
                         TicketEncryptionType="0x12", IpAddress="192.0.2.1")[3]
        dup_and_distinct = [
            ("sec", 100.0, "dc01.example", raw_same, "E1"),
            ("sec", 100.0, "dc01.example", raw_same, "E1"),       # exact duplicate -> 1
            ("sec", 200.0, "dc01.example", raw_same, "E2"),       # distinct time -> 2
            ("sec", 100.0, "dc02.example", raw_same, "E3"),       # distinct host -> 3
        ]
        self.assertEqual(analyze_kerberos(raw_events=dup_and_distinct)["stats"]["tgs_requests"], 3)

        # 2. Two disjoint qualifying SPN bursts 2 hours apart must BOTH be reported
        b1 = [event(4769, 100 + i * 10, TargetUserName="alice", ServiceName=f"HTTP/app{i}.example",
                    TicketEncryptionType="0x12", IpAddress="198.51.100.5") for i in range(5)]
        b2 = [event(4769, 7300 + i * 10, TargetUserName="alice", ServiceName=f"MSSQLSvc/db{i}.example",
                    TicketEncryptionType="0x12", IpAddress="198.51.100.5") for i in range(5)]
        bursts = rules(analyze_kerberos(raw_events=b1 + b2), "kerberoast")
        self.assertEqual(len(bursts), 2, f"expected 2 disjoint bursts, got {len(bursts)}")

        # 3. Medium findings across different sources or large time gaps must stay separate steps
        ka = {"findings": [
            {"rule": "kerb.ticketless", "severity": "medium", "title": "Ticket use without observed TGT",
             "summary": "No TGT", "accounts": ["alice"], "hosts": ["dc01.example"], "src_ips": ["198.51.100.2"],
             "count": 5, "t0": 100.0, "t1": 200.0, "evidence": [{"source": "sec · win-a"}]},
            {"rule": "kerb.ticketless", "severity": "medium", "title": "Ticket use without observed TGT",
             "summary": "No TGT", "accounts": ["alice"], "hosts": ["dc02.example"], "src_ips": ["198.51.100.3"],
             "count": 5, "t0": 150.0, "t1": 250.0, "evidence": [{"source": "sec · win-b"}]},
            {"rule": "kerb.ticketless", "severity": "medium", "title": "Ticket use without observed TGT",
             "summary": "No TGT", "accounts": ["alice"], "hosts": ["dc01.example"], "src_ips": ["198.51.100.4"],
             "count": 5, "t0": 10000.0, "t1": 10100.0, "evidence": [{"source": "sec · win-a"}]},
        ]}
        self.assertEqual(len(findings_as_steps(ka)), 3)

    def test_dense_single_service_ticket_scan_scales_linearly(self):
        # Repeat dense single-service scaling check (1k vs 4k events within 10 min)
        def run_n(n):
            rows = [event(4769, 1000.0 + (i % 500) * 0.5, TargetUserName="svc_busy",
                          ServiceName="HTTP/only-one.example", TicketEncryptionType="0x12",
                          IpAddress="192.0.2.8", RecordId=str(i)) for i in range(n)]
            t0 = time.perf_counter()
            res = analyze_kerberos(raw_events=rows)
            dt = time.perf_counter() - t0
            self.assertEqual(rules(res, "kerberoast"), [])
            return dt

        t1 = run_n(1000)
        t4 = run_n(4000)
        self.assertLess(t4, 2.0, f"4k dense single-service scan too slow: {t4:.3f}s")
        self.assertLess(t4 / max(t1, 0.01), 9.0, f"superlinear scaling: 1k={t1:.3f}s, 4k={t4:.3f}s")

    def test_reversed_order_multi_account_and_benign_churn(self):
        # Multiple accounts interleaved + benign single-service churn + disjoint bursts:
        # reversing input order must produce identical findings and windows.
        ev = []
        # alice: 2 disjoint SPN bursts (5 services each) + near pre-auth failure->success
        for i in range(5):
            ev.append(event(4769, 100 + i * 10, TargetUserName="alice", ServiceName=f"HTTP/a{i}.example",
                            TicketEncryptionType="0x12", IpAddress="198.51.100.20"))
            ev.append(event(4769, 7300 + i * 10, TargetUserName="alice", ServiceName=f"MSSQLSvc/b{i}.example",
                            TicketEncryptionType="0x12", IpAddress="198.51.100.20"))
        ev.append(event(4771, 200, TargetUserName="alice", IpAddress="198.51.100.20", FailureCode="0x18"))
        ev.append(event(4768, 260, TargetUserName="alice", IpAddress="198.51.100.20", Status="0x0"))
        # bob: benign churn (30 requests to 2 normal services + 1 unrelated failure, no success from same IP)
        for i in range(30):
            ev.append(event(4769, 105 + i * 5, TargetUserName="bob",
                            ServiceName=f"HTTP/normal{i % 2}.example", TicketEncryptionType="0x12",
                            IpAddress="192.0.2.30", RecordId=f"b{i}"))
        ev.append(event(4771, 210, TargetUserName="bob", IpAddress="192.0.2.30", FailureCode="0x18"))

        fwd = analyze_kerberos(raw_events=ev)
        rev = analyze_kerberos(raw_events=list(reversed(ev)))
        sig = lambda r: sorted((f["rule"], f["severity"], tuple(f["accounts"]), f["count"], f["t0"], f["t1"])
                               for f in r["findings"])
        self.assertEqual(sig(fwd), sig(rev))
        # bob's benign churn and isolated failure must not produce high findings
        bob_hi = [f for f in fwd["findings"] if "bob" in f["accounts"] and f["severity"] == "high"]
        self.assertEqual(bob_hi, [])
        self.assertEqual(len(rules(fwd, "kerberoast")), 2)


if __name__ == "__main__":
    unittest.main()
