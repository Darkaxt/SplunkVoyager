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

    def test_a_burst_that_takes_in_a_selected_account_is_seen_whole(self):
        """Its own events alone never reach the number of accounts, or of services, that makes the burst."""
        from voyager.analyzers.incident.relevance import Selected
        spray = [event(4771, i, TargetUserName=u, IpAddress="192.0.2.5", Status="0x18")
                 for i, u in enumerate(("alice", "bob", "carol", "dave", "erin", "frank"))]
        tickets = [event(4769, i, TargetUserName="mallory", ServiceName=f"svc_{i}", IpAddress="192.0.2.6", Status="0x0")
                   for i in range(6)]
        for rows, rule, mine, other in ((spray, "preauth_burst", "erin", "zoe"), (tickets, "kerberoast", "svc_3", "svc_9")):
            got = analyze_kerberos(raw_events=rows, own=Selected([mine]))
            self.assertEqual([f["count"] for f in rules(got, rule)], [6], rule)
            got = analyze_kerberos(raw_events=rows, own=Selected([other]))
            self.assertEqual((rules(got, rule), len(got["other_findings"]), got["account_summary"]), ([], 1, []), rule)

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


class ExplicitTargetCommandTest(unittest.TestCase):
    """The command behind an explicit-credential (4648) target: on the event itself, else the one launch of its
    process (same host, PID and session, the latest launch before it); never a guess from a time or a name."""

    HOST = "ws01.example"

    @classmethod
    def launch(cls, t, cmd, pid="0x1a2c", lid="0x3e7a", host=None, image="C:\\Windows\\System32\\runas.exe"):
        raw = (f'EventCode=4688 Computer="{host or cls.HOST}" SubjectUserName="alice" SubjectLogonId="{lid}" '
               f'NewProcessId="{pid}" ProcessId="0x99" NewProcessName="{image}" '
               f'CommandLine="{cmd}"')
        return "corp · win", t, host or cls.HOST, raw, ""

    @classmethod
    def explicit(cls, t, pid="6700", lid="0x3E7A", host=None, proc="C:\\Windows\\System32\\runas.exe", **extra):
        raw = (f'EventCode=4648 Computer="{host or cls.HOST}" SubjectUserName="alice" SubjectLogonId="{lid}" '
               f'TargetUserName="bob" TargetServerName="app02.example" ProcessId="{pid}" '
               f'ProcessName="{proc}"'
               + "".join(f' {k}="{v}"' for k, v in extra.items()))
        return "corp · win", t, host or cls.HOST, raw, ""

    def row(self, events):
        ka = analyze_kerberos(raw_events=events)
        rows = ka["explicit_targets"]
        self.assertEqual(len(rows), 1)
        return rows[0]

    def test_the_launch_of_its_process_gives_the_command_with_its_source_time_and_reference(self):
        r = self.row([self.explicit(30), self.launch(10, "runas /user:bob cmd.exe")])
        self.assertEqual([c["command"] for c in r["commands"]], ["runas /user:bob cmd.exe"])
        c = r["commands"][0]
        self.assertEqual((c["source"], c["t"], c["how"]), ("corp · win", 10.0, "process launch"))
        self.assertRegex(c["ref"], r"^[0-9a-f]{24}$")
        self.assertEqual(r["command_gaps"], [])

    def test_a_target_without_a_finding_gets_its_command_too(self):
        ka = analyze_kerberos(raw_events=[
            self.launch(10, "sync.exe --target app02.example", image="C:\\Program Files\\Corp\\sync.exe"),
            self.explicit(30, proc="C:\\Program Files\\Corp\\sync.exe")])
        self.assertEqual(ka["findings"], [])
        self.assertEqual([c["command"] for c in ka["explicit_targets"][0]["commands"]],
                         ["sync.exe --target app02.example"])

    def test_a_command_on_the_event_itself_comes_first(self):
        r = self.row([self.explicit(30, CommandLine="runas /user:bob notepad.exe"),
                      self.launch(10, "runas /user:bob cmd.exe")])
        self.assertEqual([(c["command"], c["how"]) for c in r["commands"]],
                         [("runas /user:bob notepad.exe", "same event")])

    def test_no_matching_launch_is_told_for_its_host_and_time_not_guessed(self):
        for events in ([self.explicit(30)],
                       [self.explicit(30), self.launch(40, "runas /user:bob cmd.exe")],              # after it
                       [self.explicit(30), self.launch(10, "runas /user:bob cmd.exe", host="ws02.example")],
                       [self.explicit(30), self.launch(10, "runas /user:bob cmd.exe", pid="0x1a2d")]):
            with self.subTest(events=events[1:]):
                r = self.row(events)
                self.assertEqual(r["commands"], [])
                self.assertEqual(r["command_gaps"], [{"reason": NO_MATCH, "host": self.HOST, "t0": 30.0,
                                                      "t1": 30.0, "count": 1}])
        r = self.row([self.explicit(30), self.explicit(50)])
        self.assertEqual(r["command_gaps"], [{"reason": NO_MATCH, "host": self.HOST, "t0": 30.0, "t1": 50.0,
                                              "count": 2}])

    @classmethod
    def sysmon(cls, t, cmd, pid="6700", lid="0x3e7a", host=None, image="C:\\Windows\\System32\\runas.exe"):
        raw = (f'EventCode=1 Channel="Microsoft-Windows-Sysmon/Operational" Computer="{host or cls.HOST}" '
               f'ProcessId="{pid}" Image="{image}" LogonId="{lid}" CommandLine="{cmd}"')
        return "corp · win", t, host or cls.HOST, raw, ""

    @classmethod
    def ended(cls, t, pid="0x1a2c", sysmon=False, host=None):
        """A process end: a 4689 (its ProcessId), or Sysmon's process terminated (5, its ProcessId)."""
        h = host or cls.HOST
        raw = (f'EventCode=5 Channel="Microsoft-Windows-Sysmon/Operational" Computer="{h}" ProcessId="{int(pid, 16)}" '
               'Image="C:\\Windows\\System32\\runas.exe"' if sysmon else
               f'EventCode=4689 Computer="{h}" SubjectUserName="alice" SubjectLogonId="0x3e7a" ProcessId="{pid}" '
               'ProcessName="C:\\Windows\\System32\\runas.exe"')
        return "corp · win", t, h, raw, ""

    def test_each_record_keeps_its_exact_time_however_close_another_is(self):
        """#107 (A2): two events or two launches a few hundredths of a second apart, across an end, are distinct
        records; copies of one record still count once."""
        r = self.row([self.launch(10, "runas.exe example"), self.explicit(30.01), self.ended(30.015),
                      self.explicit(30.02), self.explicit(30.02)])
        self.assertEqual([(c["command"], c["how"], c["count"]) for c in r["commands"]],
                         [("runas.exe example", "process launch", 1)])
        self.assertEqual(r["command_gaps"], [{"reason": ENDED, "host": self.HOST, "t0": 30.02, "t1": 30.02,
                                              "count": 1}])
        r = self.row([self.launch(10.01, "runas.exe example"), self.ended(10.02), self.launch(10.03, "runas.exe example"),
                      self.explicit(30)])
        self.assertEqual([(c["command"], c["how"], c["t"]) for c in r["commands"]],
                         [("runas.exe example", "process launch", 10.03)])
        self.assertEqual(r["command_gaps"], [])

    def test_a_process_that_ended_before_the_event_is_not_its_process(self):
        """#105 (A1): an end of the PID between its launch and the event closes that process; a later launch of the
        PID is the one running; an end at the event's own time does not close it (a process writes before it
        exits)."""
        old = self.launch(10, "runas /user:bob old.exe")
        for sysmon in (False, True):
            with self.subTest(sysmon=sysmon):
                r = self.row([old, self.ended(20, sysmon=sysmon), self.explicit(30)])
                self.assertEqual(r["commands"], [])
                self.assertEqual(r["command_gaps"], [{"reason": ENDED, "host": self.HOST, "t0": 30.0, "t1": 30.0,
                                                      "count": 1}])
        r = self.row([old, self.ended(20), self.launch(25, "runas /user:bob new.exe"), self.explicit(30)])
        self.assertEqual([c["command"] for c in r["commands"]], ["runas /user:bob new.exe"])
        r = self.row([old, self.ended(30), self.explicit(30)])
        self.assertEqual([c["command"] for c in r["commands"]], ["runas /user:bob old.exe"])

    def test_launches_differing_only_in_a_masked_value_are_two_launches(self):
        """#107 (A3): two launches of one PID at one time whose commands differ only in a secret are two launches:
        ambiguous, never one arbitrary proof."""
        r = self.row([self.launch(10, "tool.exe --password MarkerA1 run"),
                      self.launch(10, "tool.exe --password MarkerB2 run"), self.explicit(30)])
        self.assertEqual(r["commands"], [])
        self.assertEqual(r["command_gaps"], [{"reason": "ambiguous: 2 launches at the same time", "count": 1}])

    def test_each_launch_keeps_its_own_proof_and_counts_its_events(self):
        """#107 (A3): the same command launched in two sessions, or again in one, is a proof per launch; repeated
        events of one process count against its launch."""
        cmd = "runas /user:bob cmd.exe"
        r = self.row([self.launch(10, cmd), self.explicit(30), self.explicit(35),
                      self.launch(12, cmd, pid="0x1a2d", lid="0x3e7b"), self.explicit(32, pid="6701", lid="0x3e7b"),
                      self.launch(40, cmd), self.explicit(50)])
        self.assertEqual(sorted((c["t"], c["count"]) for c in r["commands"]), [(10.0, 2), (12.0, 1), (40.0, 1)])

    def test_the_caller_session_decides_not_the_target_logon(self):
        """#105: a 4648's own process runs in its subject's session; its target logon is another one."""
        r = self.row([self.launch(10, "runas /user:bob cmd.exe", lid="0x3e7a"),
                      self.explicit(30, lid="0xdead", TargetLogonId="0x3e7a")])
        self.assertEqual(r["commands"], [])
        self.assertEqual(r["command_gaps"], [{"reason": "launch in another logon session", "count": 1}])

    def test_a_sysmon_launch_in_another_session_is_not_linked(self):
        """#105: Sysmon's LogonId is the process's session."""
        r = self.row([self.sysmon(10, "runas /user:bob cmd.exe", lid="0xdead"), self.explicit(30)])
        self.assertEqual(r["commands"], [])
        self.assertEqual(r["command_gaps"], [{"reason": "launch in another logon session", "count": 1}])
        r = self.row([self.sysmon(10, "runas /user:bob cmd.exe"), self.explicit(30)])
        self.assertEqual([(c["command"], c["how"]) for c in r["commands"]],
                         [("runas /user:bob cmd.exe", "process launch")])

    def test_a_launch_of_another_program_is_not_linked(self):
        r = self.row([self.launch(10, "runas /user:bob cmd.exe"),
                      self.explicit(30, proc="C:\\Windows\\System32\\other.exe")])
        self.assertEqual(r["commands"], [])
        self.assertEqual(r["command_gaps"], [{"reason": "launch of another program", "count": 1}])

    def test_an_unknown_session_is_said_not_confirmed(self):
        launch = self.launch(10, "runas /user:bob cmd.exe")
        launch = launch[:3] + (launch[3].replace(' SubjectLogonId="0x3e7a"', ""),) + launch[4:]
        r = self.row([launch, self.explicit(30)])
        self.assertEqual([(c["command"], c["how"]) for c in r["commands"]],
                         [("runas /user:bob cmd.exe", "process launch, logon session not confirmed")])

    def test_an_episode_host_is_never_the_record_host(self):
        """#105: a record naming no computer, in an episode of several hosts, has no host to link on."""
        strip = lambda rec: rec[3].replace(f' Computer="{self.HOST}"', "")  # noqa: E731
        ka = analyze_kerberos(out_eps=[{"id": "E1", "source": "corp · win", "hosts": [self.HOST, "ws02.example"],
                                        "events": [[10, "", strip(self.launch(10, "runas /user:bob cmd.exe"))],
                                                   [30, "", strip(self.explicit(30))]]}])
        r = ka["explicit_targets"][0]
        self.assertEqual(r["commands"], [])
        self.assertEqual(r["command_gaps"], [{"reason": "no host or time on the record", "count": 1}])

    def test_each_host_and_way_keeps_its_own_proof(self):
        """#107: the same command on two hosts, once on the event and once from a launch, is two proofs."""
        r = self.row([self.explicit(30, CommandLine="runas /user:bob cmd.exe"),
                      self.launch(10, "runas /user:bob cmd.exe", host="ws02.example"),
                      self.explicit(40, host="ws02.example")])
        self.assertEqual(sorted((c["host"], c["how"], c["count"]) for c in r["commands"]),
                         [("ws01.example", "same event", 1), ("ws02.example", "process launch", 1)])

    def test_the_join_is_not_quadratic_in_the_launches_of_one_process(self):
        """#108: many launches of one host and PID, each followed by an event: the join grows about linearly."""
        import time as _time

        from voyager.analyzers.incident import kerberos as kb

        class Multi(dict):
            def get_list(self, k):
                return self.get(k, [])

            def iter_items(self):
                return iter(self.items())

        def join(n):
            launches = Multi({"h|1": [[float(2 * i), "0x1", f"c{i}", "s", f"r{i}", ""] for i in range(n)]})
            pending = Multi({"h|1": [[float(2 * i + 1), "0x1", 0, ""] for i in range(n)]})
            rows = [{"commands": {}, "command_gaps": {}}]
            t = _time.perf_counter()
            kb._link_launches(launches, pending, rows)
            return _time.perf_counter() - t
        join(500)
        small, big = min(join(1000) for _ in range(3)), min(join(4000) for _ in range(3))
        self.assertLess(big / small, 10, (small, big))

    def test_a_reused_pid_links_only_the_launch_still_running(self):
        r = self.row([self.launch(10, "runas /user:bob old.exe"), self.launch(20, "runas /user:bob new.exe"),
                      self.explicit(30)])
        self.assertEqual([c["command"] for c in r["commands"]], ["runas /user:bob new.exe"])
        r = self.row([self.launch(20, "runas /user:bob one.exe"), self.launch(20, "runas /user:bob two.exe"),
                      self.explicit(30)])
        self.assertEqual(r["commands"], [])
        self.assertEqual(r["command_gaps"], [{"reason": "ambiguous: 2 launches at the same time", "count": 1}])

    def test_a_launch_in_another_session_is_not_its_process(self):
        r = self.row([self.launch(10, "runas /user:bob cmd.exe", lid="0x3e7b"), self.explicit(30)])
        self.assertEqual(r["commands"], [])
        self.assertEqual(r["command_gaps"], [{"reason": "launch in another logon session", "count": 1}])

    def test_a_secret_in_the_command_stays_masked_in_every_form_and_counts_once(self):
        import base64
        from urllib.parse import quote

        from voyager.analyzers.incident import pdf_report
        cmd = "tool.exe -u alice --password MarkerK9 --token=MarkerT9 run"
        forms = (lambda s: s, lambda s: quote(s, safe=""),
                 lambda s: "base64:" + base64.b64encode(s.encode()).decode("ascii"))
        events = []
        for wrap in forms:
            for src, t, host, raw, ep in (self.launch(10, cmd), self.explicit(30)):
                events.append((src, t, host, wrap(raw), ep))
        ka = analyze_kerberos(raw_events=events)
        self.assertEqual(ka["stats"]["explicit_4648"], 1)
        r = ka["explicit_targets"][0]
        self.assertEqual(r["count"], 1)
        self.assertEqual(len(r["commands"]), 1)
        self.assertIn("tool.exe -u alice --password ", r["commands"][0]["command"])
        data = json.dumps(ka)                                   # what the workspace's Kerberos dock reads
        self.assertNotIn("Marker", data)
        html, _ = pdf_report._sec_kerberos_auth({"kerberos_analysis": ka}, lambda s: str(s or ""))
        self.assertIn("<th>Command</th>", html)
        self.assertIn("tool.exe -u alice --password ", html)
        self.assertNotIn("Marker", html)

    def test_legacy_targets_explain_missing_command_analysis_instead_of_hiding_the_column(self):
        from voyager.analyzers.incident import pdf_report
        ka = analyze_kerberos(raw_events=[self.explicit(30)])
        ka["explicit_targets"][0].pop("commands")
        ka["explicit_targets"][0].pop("command_gaps")
        html, _ = pdf_report._sec_kerberos_auth({"kerberos_analysis": ka}, lambda s: str(s or ""))
        self.assertIn("app02.example", html)
        self.assertIn("<th>Command</th>", html)
        self.assertIn("Not evaluated", html)
        self.assertNotIn(NO_MATCH, html)
        ka = analyze_kerberos(raw_events=[self.explicit(30)])
        html, _ = pdf_report._sec_kerberos_auth({"kerberos_analysis": ka}, lambda s: str(s or ""))
        self.assertIn("<th>Command</th>", html)
        self.assertIn(f"{NO_MATCH} for {self.HOST} in ", html)

    def test_the_kerberos_dock_includes_command_evidence(self):
        from voyager.analyzers.incident.pages import workspace_js
        js = workspace_js()
        self.assertIn('el("th", { text: "Command" })', js)
        self.assertIn("r.commands", js)
        self.assertIn("r.command_gaps", js)

    def test_no_secret_reaches_the_markdown_or_the_workbook(self):
        import base64
        import zipfile
        from urllib.parse import quote

        from voyager import analyzers, common, mapper_store
        cmd = "tool.exe -u alice --password MarkerK9 run"
        t0 = common.to_epoch("2026-10-20T08:00:00Z")
        for name, wrap in (("plain", lambda s: s), ("url", lambda s: quote(s, safe="")),
                           ("base64", lambda s: "base64:" + base64.b64encode(s.encode()).decode("ascii"))):
            with self.subTest(form=name):
                tmp = Path(tempfile.mkdtemp())
                self.addCleanup(__import__("shutil").rmtree, tmp, True)
                ed, out = tmp / "entities", tmp / "out"
                d = ed / "seeds" / "01_k" / "raw" / "a"
                d.mkdir(parents=True)
                out.mkdir()
                events = [{"_time": t0 + t, "host": self.HOST, "sourcetype": "corp:win", "index": "main",
                           "_raw": wrap(raw)} for _, t, _, raw, _ in (self.launch(10, cmd), self.explicit(30))]
                sink = mapper_store.RawSink(ed, d, {"index": "main", "sourcetype": "corp:win"})
                w = {"n": 1, "earliest": int(t0 - 60), "latest": int(t0 + 600)}
                try:
                    sink.begin(w)
                    sink.rows(events)
                    sink.commit(w, len(events))
                finally:
                    sink.close()
                an = analyzers.discover(None)["incident"]
                an.analyze(an.events(ed), out, {"entities_dir": str(ed)})
                md = (out / "incident_report.md").read_text(encoding="utf-8")
                book = ""
                for x in out.rglob("*.xlsx"):
                    with zipfile.ZipFile(x) as z:
                        book += "".join(z.read(n).decode("utf-8", "replace") for n in z.namelist()
                                        if n.endswith(".xml"))
                head, _, rest = md.partition("\n## Credentials found")
                nxt = rest.find("\n## ")
                self.assertNotIn("MarkerK9", head + (rest[nxt:] if nxt >= 0 else "") + book)


NO_MATCH = "no matching launch in the pulled data"
REBUILD = "incomplete process launch history"
NO_COVERAGE = "no process-launch coverage for this host and time in the collected data"
INCOMPLETE = "launch coverage unavailable; the local records could not be verified"
ENDED = "the process with this ID had ended before this event and no later launch is in the pulled data"
QUALIFIED = "process launch; not confirmed: "


class LaunchProjectionTest(unittest.TestCase):
    """v91: the process launches an explicit-credential target's command comes from are kept at pull time (host,
    process ID, logon session, time, masked command, source, record), before the graph keeps only examples; a pull
    made before that says its command evidence was pulled before launches were kept."""

    def pull(self, records, wrap=lambda s: s, windows=((-60, 600),)):
        """One pull of the records, in the given windows (offsets from t0); each record goes in the first window
        that holds its time, else in the last one."""
        from voyager import common, mapper_store
        t0 = common.to_epoch("2026-10-20T08:00:00Z")
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(__import__("shutil").rmtree, tmp, True)
        ed = tmp / "entities"
        d = ed / "seeds" / "01_k" / "raw" / "a"
        d.mkdir(parents=True)
        sink = mapper_store.RawSink(ed, d, {"index": "main", "sourcetype": "corp:win"})
        try:
            for n, (a, b) in enumerate(windows, 1):
                mine = [r for r in records if a <= r[1] <= b and not any(x <= r[1] <= y for x, y in windows[:n - 1])]
                if n == len(windows):
                    mine += [r for r in records if not any(x <= r[1] <= y for x, y in windows)]
                events = [{"_time": t0 + t, "host": ExplicitTargetCommandTest.HOST, "sourcetype": "corp:win",
                           "index": "main", "_raw": wrap(raw)} for _, t, _, raw, _ in mine]
                w = {"n": n, "earliest": int(t0 + a), "latest": int(t0 + b)}
                sink.begin(w)
                sink.rows(events)
                sink.commit(w, len(events))
        finally:
            sink.close()
        return ed, t0

    @staticmethod
    def sql(ed, *queries):
        con = sqlite3.connect(ed / "mapper.db")
        try:
            out = [con.execute(q).fetchall() for q in queries]
            con.commit()
            return out
        finally:
            con.close()

    def forget_examples(self, ed):
        """What compaction and the graph may drop: every stored copy of the launch (as written or wrapped)."""
        from voyager.families import base as fbase
        con = sqlite3.connect(ed / "mapper.db")
        try:
            tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            for t in ("sample_ev", "anom_hit", "auth_sample", "an_evidence"):
                if t in tables:
                    gone = [rid for rid, raw in con.execute(f"SELECT rowid, raw FROM {t}")
                            if any("EventCode=4688" in v or "EventCode=4689" in v
                                   for v in (raw, *fbase.shared_views(raw or "")))]
                    con.executemany(f"DELETE FROM {t} WHERE rowid = ?", [(rid,) for rid in gone])
            con.commit()
        finally:
            con.close()

    def test_the_launch_kept_at_pull_time_gives_the_command_without_any_example(self):
        import base64
        from urllib.parse import quote

        from voyager.analyzers.incident import evidence
        cmd = "tool.exe -u alice --password MarkerK9 run"
        for name, wrap in (("plain", lambda s: s), ("url", lambda s: quote(s, safe="")),
                           ("base64", lambda s: "base64:" + base64.b64encode(s.encode()).decode("ascii"))):
            with self.subTest(form=name):
                ed, t0 = self.pull([ExplicitTargetCommandTest.launch(10, cmd), ExplicitTargetCommandTest.explicit(30)],
                                   wrap)
                self.forget_examples(ed)
                kept = self.sql(ed, "SELECT body FROM an_obs WHERE analyzer = 'actions'")[0]
                self.assertEqual(len(kept), 1)
                self.assertNotIn("MarkerK9", kept[0][0])
                r = analyze_kerberos(ed)["explicit_targets"][0]
                self.assertEqual([(c["command"], c["how"], c["t"]) for c in r["commands"]],
                                 [(evidence.mask(cmd), "process launch", t0 + 10)])
                self.assertEqual(r["command_gaps"], [])

    def test_a_pulled_window_without_a_launch_says_so_for_its_host(self):
        ed, t0 = self.pull([ExplicitTargetCommandTest.explicit(30)])
        r = analyze_kerberos(ed)["explicit_targets"][0]
        self.assertEqual(r["command_gaps"], [{"reason": NO_MATCH, "host": ExplicitTargetCommandTest.HOST,
                                              "t0": t0 + 30, "t1": t0 + 30, "count": 1}])

    def test_indexed_launch_absence_and_pre_window_rejection_are_not_inferred_from_rhythm(self):
        E = ExplicitTargetCommandTest
        ed, _ = self.pull([E.explicit(30), E.explicit(40)])
        self.assertEqual(analyze_kerberos(ed)["command_buckets"], {"no-host-launch": 2})
        ed, _ = self.pull([E.launch(10, "example.exe", lid="0x14"), E.explicit(30)], windows=((20, 50),))
        ka = analyze_kerberos(ed)
        self.assertEqual(ka["command_buckets"], {"pre-window": 1})
        self.assertFalse(ka["explicit_targets"][0]["commands"])

    def test_a_pull_made_before_launches_were_kept_needs_a_rebuild(self):
        ed, _ = self.pull([ExplicitTargetCommandTest.launch(10, "runas /user:bob cmd.exe"),
                           ExplicitTargetCommandTest.explicit(30)])
        self.forget_examples(ed)
        self.sql(ed, "DELETE FROM an_obs WHERE analyzer = 'actions'", "DELETE FROM an_win WHERE analyzer = 'actions'")
        r = analyze_kerberos(ed)["explicit_targets"][0]
        self.assertEqual(r["commands"], [])
        self.assertEqual(r["command_gaps"], [{"reason": REBUILD, "count": 1}])

    def test_case_distinguishes_waiting_for_report_from_missing_launch_history(self):
        import threading
        from unittest import mock
        from app.services.workbench import core, reports
        from voyager.analyzers import incident
        from voyager.analyzers.incident import workspace

        ed, _ = self.pull([ExplicitTargetCommandTest.explicit(30)])
        inv = ed.parent / "case-example"
        inv.mkdir()
        ed = ed.rename(inv / "entities")
        (inv / "investigation.json").write_text(json.dumps({"slug": inv.name}), encoding="utf-8")
        (ed / "case.json").write_text(json.dumps({"seeds": [{"slug": "01_k", "value": "alice"}]}), encoding="utf-8")
        with mock.patch.object(core, "INV_ROOT", inv.parent):
            with mock.patch.object(reports, "COMPACT_FIRST", threading.Event()):
                status = reports.report_status(inv.name)
                self.assertEqual(status["refresh_state"], "waiting_compaction")
                self.assertFalse(status["command_history_gap"])
            for old in (False, True):
                if old:
                    self.sql(ed, "DELETE FROM an_win WHERE analyzer = 'actions'")
                incident.ANALYZER.analyze(iter(()), ed, {"entities_dir": str(ed)})
                target = workspace.read(ed)["kerberos_analysis"]["explicit_targets"][0]
                self.assertEqual(target["command_gaps"][0]["reason"], REBUILD if old else NO_MATCH)
                with mock.patch.object(sqlite3, "connect", side_effect=AssertionError("status opened the store")):
                    status = reports.report_status(inv.name)
                self.assertTrue(status["current"])
                self.assertTrue(status["command_history_gap"])
                self.assertEqual(status["command_reason"], "history-gap" if old else "no-launch-records")

    def test_an_event_no_pulled_window_holds_needs_no_rebuild(self):
        """Pulling the same searches again cannot give a launch for a time no pull covered."""
        E = ExplicitTargetCommandTest
        for windows in (((-60, 10),), ((-60, 30),)):          # a window's latest is not in it (half-open)
            with self.subTest(windows=windows):
                ed, t0 = self.pull([E.explicit(30)], windows=windows)
                r = analyze_kerberos(ed)["explicit_targets"][0]
                self.assertEqual(r["command_gaps"], [{"reason": NO_COVERAGE, "host": E.HOST, "t0": t0 + 30,
                                                      "t1": t0 + 30, "count": 1}])

    def test_an_earlier_window_pulled_before_launches_were_kept_needs_a_rebuild(self):
        """The launch can be hours before its event: an earlier window read without the store is a rebuild reason
        even when the event's own window was read with it."""
        E = ExplicitTargetCommandTest
        ed, _ = self.pull([E.launch(10, "runas /user:bob cmd.exe"), E.explicit(30)], windows=((-60, 20), (21, 600)))
        self.forget_examples(ed)
        self.sql(ed, "DELETE FROM an_obs WHERE analyzer = 'actions'",
                 "DELETE FROM an_win WHERE analyzer = 'actions' AND n = 1")
        self.assertEqual(analyze_kerberos(ed)["explicit_targets"][0]["command_gaps"], [{"reason": REBUILD, "count": 1}])

    def test_a_window_kept_under_another_selection_needs_a_rebuild(self):
        """What the store keeps is versioned (an_win.ver, the analyzer's selection_version): a window kept under
        another selection, older or newer (after a downgrade), is not covered by this one, as in coverage()."""
        from unittest import mock

        from voyager.analyzers import actions
        E = ExplicitTargetCommandTest
        ed, _ = self.pull([E.explicit(30)])
        with mock.patch.object(actions.ANALYZER, "selection_version", actions.ANALYZER.selection_version + 1):
            gaps = analyze_kerberos(ed)["explicit_targets"][0]["command_gaps"]
        self.assertEqual(gaps, [{"reason": REBUILD, "count": 1}])
        self.sql(ed, "UPDATE an_win SET ver = ver + 1 WHERE analyzer = 'actions'")
        self.assertEqual(analyze_kerberos(ed)["explicit_targets"][0]["command_gaps"], [{"reason": REBUILD, "count": 1}])

    def test_launch_proof_is_scoped_to_its_pull_even_when_times_overlap(self):
        from voyager import mapper_store
        from voyager.analyzers import base
        from voyager.analyzers.incident import pdf_report
        E = ExplicitTargetCommandTest
        ed, t0 = self.pull([E.explicit(30), E.launch(10, "runas /user:bob cross.exe", pid="6900",
                                                    host="other.example.com")])
        self.sql(ed, base.GAP_TABLE, "INSERT INTO an_gap SELECT 'actions', run, 'changed', NULL FROM pull_window")
        folder = ed / "groups/g1/raw/other"
        folder.mkdir(parents=True)
        sink = mapper_store.RawSink(ed, folder, {"index": "main", "sourcetype": "corp:win"})
        try:
            w = {"n": 1, "earliest": int(t0 - 60), "latest": int(t0 + 600)}
            sink.begin(w)
            events = [E.launch(10, "runas /user:bob example.exe", host="other.example.com"),
                      E.explicit(30, host="other.example.com"), E.explicit(40, pid="6800", host="other.example.com"),
                      E.explicit(45, pid="6900", host="other.example.com")]
            sink.rows([{"_time": t0 + t, "host": host, "sourcetype": "corp:win", "index": "main", "_raw": raw}
                       for _, t, host, raw, _ in events])
            sink.commit(w, len(events))
        finally:
            sink.close()
        ka = analyze_kerberos(ed)
        row = ka["explicit_targets"][0]
        commands = {c["pid"]: c for c in row["commands"]}
        self.assertEqual(commands["6700"]["how"], "process launch")
        self.assertEqual(commands["6700"]["event_t"], t0 + 30)
        self.assertIn("not confirmed: the evidence update", commands["6900"]["how"])
        self.assertEqual({g["host"]: g["reason"] for g in row["command_gaps"]},
                         {E.HOST: "the evidence update could not replace this pull; previous records kept",
                          "other.example.com": NO_MATCH})
        html, _ = pdf_report._sec_kerberos_auth({"kerberos_analysis": ka}, lambda s: str(s or ""))
        self.assertIn("PID 6700", html)
        self.assertIn("Unmatched", html)
        self.assertIn("PID 6800", html)

    def test_a_pull_the_store_failed_in_is_incomplete_not_a_rebuild(self):
        E = ExplicitTargetCommandTest
        ed, t0 = self.pull([E.explicit(30)])
        self.sql(ed, "DELETE FROM an_win WHERE analyzer = 'actions'",
                 "INSERT INTO an_cov SELECT 'actions', run, '', '', 'failed', 1 FROM pull_window")
        self.assertEqual(analyze_kerberos(ed)["explicit_targets"][0]["command_gaps"],
                         [{"reason": "the process analyzer failed while reading this pull", "host": E.HOST, "t0": t0 + 30, "t1": t0 + 30, "count": 1}])

    def test_a_gap_a_top_up_left_makes_it_incomplete(self):
        """#149, R4: a pull a top-up could not update (an_gap, per pull) is incomplete, never a clean negative, read
        by run, whatever its window stamps say (current ones, or ones the top-up never replaced)."""
        from voyager.analyzers import base
        E = ExplicitTargetCommandTest
        for stale in (False, True):
            with self.subTest(stale=stale):
                ed, t0 = self.pull([E.explicit(30)])
                self.sql(ed, base.GAP_TABLE,
                         "INSERT INTO an_gap SELECT DISTINCT 'actions', run, '1 observation(s) held were not found "
                         "again', NULL FROM pull_window",
                         *(["UPDATE an_win SET ver = 1 WHERE analyzer = 'actions'"] if stale else []))
                self.assertEqual(analyze_kerberos(ed)["explicit_targets"][0]["command_gaps"],
                                 [{"reason": "the evidence update could not replace this pull; previous records kept", "host": E.HOST, "t0": t0 + 30, "t1": t0 + 30, "count": 1}])

    def test_a_launch_record_too_large_to_read_makes_it_incomplete(self):
        E = ExplicitTargetCommandTest
        ed, t0 = self.pull([E.explicit(30)])
        self.sql(ed, "INSERT INTO an_cov SELECT 'actions', run, '', '', 'oversized', 1 FROM pull_window")
        self.assertEqual(analyze_kerberos(ed)["explicit_targets"][0]["command_gaps"],
                         [{"reason": "an older size limit skipped records in this pull", "host": E.HOST, "t0": t0 + 30, "t1": t0 + 30, "count": 1}])

    def test_wire_copies_of_one_launch_are_one_launch(self):
        """#107: the same launch stored plain, URL-encoded and Base64-wrapped is one launch, not three."""
        import base64
        from urllib.parse import quote
        E = ExplicitTargetCommandTest
        lau = E.launch(10, "runas /user:bob cmd.exe")
        copies = [lau, lau[:3] + (quote(lau[3], safe=""),) + lau[4:],
                  lau[:3] + ("base64:" + base64.b64encode(lau[3].encode()).decode("ascii"),) + lau[4:]]
        ed, t0 = self.pull(copies + [E.explicit(30)])
        self.forget_examples(ed)
        r = analyze_kerberos(ed)["explicit_targets"][0]
        self.assertEqual([(c["command"], c["how"]) for c in r["commands"]],
                         [("runas /user:bob cmd.exe", "process launch")])
        self.assertEqual(r["command_gaps"], [])

    def test_a_kept_end_closes_its_process_and_kept_launches_differing_in_a_secret_stay_two(self):
        """#105, #107 (A1, A3) from what the pull kept, without any example."""
        E = ExplicitTargetCommandTest
        ed, t0 = self.pull([E.launch(10, "runas /user:bob old.exe"), E.ended(20), E.explicit(30)])
        self.forget_examples(ed)
        self.assertEqual(analyze_kerberos(ed)["explicit_targets"][0]["command_gaps"],
                         [{"reason": ENDED, "host": E.HOST, "t0": t0 + 30, "t1": t0 + 30, "count": 1}])
        ed, _ = self.pull([E.launch(10, "tool.exe --password MarkerA1 run"),
                           E.launch(10, "tool.exe --password MarkerB2 run"), E.explicit(30)])
        self.forget_examples(ed)
        self.assertNotIn("Marker", str(self.sql(ed, "SELECT body FROM an_obs WHERE analyzer = 'actions'")))
        self.assertEqual(analyze_kerberos(ed)["explicit_targets"][0]["command_gaps"],
                         [{"reason": "ambiguous: 2 launches at the same time", "count": 1}])

    def test_the_coverage_between_the_launch_and_the_event_qualifies_the_link(self):
        """#106 (A2): a window between the launch and the event read under another selection, or a time no window
        holds, could hold a later launch of the PID: the link is kept, qualified; an old window before the launch is
        no reason."""
        E = ExplicitTargetCommandTest
        ed, t0 = self.pull([E.launch(10, "runas /user:bob a.exe"), E.launch(20, "runas /user:bob b.exe"),
                            E.explicit(30)], windows=((-60, 16), (16, 25), (25, 600)))
        self.forget_examples(ed)
        self.sql(ed, f"DELETE FROM an_obs WHERE analyzer = 'actions' AND t > {t0 + 15}",
                 "DELETE FROM an_win WHERE analyzer = 'actions' AND n = 2")
        r = analyze_kerberos(ed)["explicit_targets"][0]
        self.assertEqual([(c["command"], c["how"]) for c in r["commands"]],
                         [("runas /user:bob a.exe", QUALIFIED + "incomplete launch history between the two events")])
        ed, _ = self.pull([E.launch(10, "runas /user:bob a.exe"), E.explicit(30)], windows=((-60, 16), (25, 600)))
        self.assertEqual([c["how"] for c in analyze_kerberos(ed)["explicit_targets"][0]["commands"]],
                         [QUALIFIED + "part of the time between the launch and this event has no process-launch "
                                      "coverage"])
        ed, _ = self.pull([E.launch(10, "runas /user:bob a.exe"), E.explicit(30)], windows=((-60, 5), (5, 600)))
        self.sql(ed, "DELETE FROM an_win WHERE analyzer = 'actions' AND n = 1")
        self.assertEqual([c["how"] for c in analyze_kerberos(ed)["explicit_targets"][0]["commands"]],
                         ["process launch"])

    def test_a_store_without_versions_needs_a_rebuild_and_unreadable_coverage_is_incomplete(self):
        """A legacy store (an_win without ver) was read before the selection was versioned: a rebuild, never an
        exception; coverage that cannot be read now is incomplete, never a rebuild."""
        E = ExplicitTargetCommandTest
        ed, t0 = self.pull([E.explicit(30)])
        self.sql(ed, "CREATE TABLE w2 AS SELECT analyzer, run, n FROM an_win", "DROP TABLE an_win",
                 "ALTER TABLE w2 RENAME TO an_win")
        self.assertEqual(analyze_kerberos(ed)["explicit_targets"][0]["command_gaps"], [{"reason": REBUILD, "count": 1}])
        ed, t0 = self.pull([E.explicit(30)])
        self.sql(ed, "DROP TABLE an_cov")
        self.assertEqual(analyze_kerberos(ed)["explicit_targets"][0]["command_gaps"],
                         [{"reason": INCOMPLETE, "host": E.HOST, "t0": t0 + 30, "t1": t0 + 30, "count": 1}])

    def test_a_failed_read_of_the_store_is_incomplete_never_an_exception_or_another_state(self):
        """#106 (A1): a store that cannot be opened or queried, at any step, keeps the target and says its command
        evidence could not all be read; never an exception, never no coverage or a rebuild; and launches read under
        a key that could not be read are not told apart from the same launches kept under it."""
        from unittest import mock

        from voyager.analyzers.incident import kerberos
        E = ExplicitTargetCommandTest
        ed, t0 = self.pull([E.launch(10, "runas /user:bob a.exe"), E.explicit(30)])
        real, calls = sqlite3.connect, []

        def first_fails(*a, **k):
            calls.append(a)
            if len(calls) == 1:
                raise sqlite3.OperationalError("database is locked")
            return real(*a, **k)

        with mock.patch("sqlite3.connect", first_fails):
            r = analyze_kerberos(ed)["explicit_targets"][0]
        self.assertEqual([(c["command"], c["how"]) for c in r["commands"]],
                         [("runas /user:bob a.exe", QUALIFIED + INCOMPLETE)])

        class Failing:
            def __init__(self, con, bad):
                self.con, self.bad = con, bad

            def execute(self, q, *a):
                if self.bad in q:
                    raise sqlite3.OperationalError("disk I/O error")
                return self.con.execute(q, *a)

            def close(self):
                self.con.close()

        for bad in ("sqlite_master", "PRAGMA table_info(an_win)", "pull_window", "an_cov"):
            with self.subTest(failing=bad), mock.patch("sqlite3.connect", lambda *a, **k: Failing(real(*a, **k), bad)):
                cov = kerberos._launch_coverage(ed)
                self.assertEqual((cov.gap(float("-inf"), t0 + 30, False), cov.qualify(t0 + 10, t0 + 30)),
                                 (INCOMPLETE, kerberos.Q_INCOMPLETE))
        self.sql(ed, "DROP TABLE pull_window")
        cov = kerberos._launch_coverage(ed)
        self.assertEqual((cov.gap(float("-inf"), t0 + 30, False), cov.qualify(t0 + 10, t0 + 30)),
                         (INCOMPLETE, kerberos.Q_INCOMPLETE))

    def test_kept_launches_differing_in_a_secret_stay_two_when_the_key_cannot_be_read(self):
        """#107 with #106: without the key, kept launches keep their stored fingerprints (two stay two, a conflict
        never picks a proof); a launch read here pairs with a kept one by its masked command only when that pairing
        is unique."""
        from unittest import mock
        E = ExplicitTargetCommandTest
        real = sqlite3.connect
        for forget in (True, False):
            with self.subTest(examples=not forget):
                ed, _ = self.pull([E.launch(10, "tool.exe --password MarkerA1 run"),
                                   E.launch(10, "tool.exe --password MarkerB2 run"), E.explicit(30)])
                if forget:
                    self.forget_examples(ed)
                calls = []

                def first_fails(*a, **k):
                    calls.append(a)
                    if len(calls) == 1:
                        raise sqlite3.OperationalError("database is locked")
                    return real(*a, **k)

                with mock.patch("sqlite3.connect", first_fails):
                    r = analyze_kerberos(ed)["explicit_targets"][0]
                self.assertEqual((r["commands"], r["command_gaps"]),
                                 ([], [{"reason": "ambiguous: 2 launches at the same time", "count": 1}]))

    def test_a_kept_launch_without_a_command_still_ends_the_earlier_one(self):
        """A reused PID: the later launch, kept without a command line, is the process still running."""
        E = ExplicitTargetCommandTest
        bare = E.launch(20, "x")
        bare = bare[:3] + (bare[3].replace(' CommandLine="x"', ""),) + bare[4:]
        ed, _ = self.pull([E.launch(10, "runas /user:bob old.exe"), bare, E.explicit(30)])
        self.forget_examples(ed)
        self.assertEqual(len(self.sql(ed, "SELECT 1 FROM an_obs WHERE analyzer = 'actions'")[0]), 2)
        r = analyze_kerberos(ed)["explicit_targets"][0]
        self.assertEqual(r["commands"], [])
        self.assertEqual(r["command_gaps"], [{"reason": "launch without a command line", "count": 1}])


if __name__ == "__main__":
    unittest.main()
