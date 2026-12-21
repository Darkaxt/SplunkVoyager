"""Module 8, Directory & LDAP Activity (docs/modules/directory.md): built-in typed analyzer (4i)
consuming Directory v2 records (LDAP access/connection/bind/search/mod/result, AD Event 1644
diagnostics, and directory object change records).

Drives the real public pipeline (mapper_store.RawSink -> Incident.analyze) with invented fixtures
only (RFC 5737 / RFC 3849 addresses, example.org / example.net domains, corp labels).
"""
import base64
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from urllib.parse import quote

from voyager import analyzers, common, families, mapper_store, report_scope
from voyager.analyzers import incident
from voyager.families import ledger

T0 = common.to_epoch("2026-12-21T10:00:00Z")
FORMS = ("plain", "base64", "url")


def wire(raw, form):
    if form == "base64":
        return "base64:" + base64.b64encode(raw.encode("utf-8")).decode("ascii")
    return quote(raw, safe="") if form == "url" else raw


def ev(raw, dt=0, *, form="plain", st="corp:ldap", host="ldap01.example.org", idx="main"):
    return {"_time": T0 + dt, "host": host, "sourcetype": st, "index": idx, "_raw": wire(raw, form)}


class _DirectoryCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        self.ed = Path(tmp) / "entities"
        self.ed.mkdir(parents=True)
        self.mod = analyzers.installed().get("directory")

    def pull(self, events, folder="a", st="corp:ldap"):
        d = self.ed / "seeds" / "01_k" / "raw" / folder
        d.mkdir(parents=True, exist_ok=True)
        sink = mapper_store.RawSink(self.ed, d, {"index": "main", "sourcetype": st})
        w = {
            "n": 1,
            "earliest": int(min(e["_time"] for e in events) - 60),
            "latest": int(max(e["_time"] for e in events) + 60),
        }
        try:
            sink.begin(w)
            sink.rows(events)
            sink.commit(w, len(events))
        finally:
            sink.close()

    def report_md(self, seed="uid=alice,dc=example,dc=org"):
        (self.ed / "case.json").write_text(
            json.dumps({"seeds": [{"value": seed, "slug": "k"}]}),
            encoding="utf-8",
        )
        out = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, out, True)
        an = analyzers.discover(None)["incident"]
        an.analyze(an.events(self.ed), out, {"entities_dir": str(self.ed)})
        return (out / "incident_report.md").read_text(encoding="utf-8")


class DirectoryModuleTests(_DirectoryCase):
    def test_discovery_ledger_flips_directory_to_analyzed_and_report_scope(self):
        self.assertIsNotNone(self.mod, "directory module not discovered")
        self.assertFalse(self.mod.broken)
        self.assertTrue(self.mod.module)
        self.assertEqual(self.mod.name, "directory")
        self.assertEqual(self.mod.consumes, {"directory": None})
        self.assertEqual(self.mod.keeps, ("dir_bind", "dir_search", "dir_change"))
        self.assertEqual(self.mod.selection_version, 1)
        # Directory family must no longer carry analyzer_status="not_yet"
        dir_fam = families.get("directory")
        self.assertEqual(dir_fam.analyzer_status, "required")
        self.assertEqual(ledger.validate_ledger(), [])
        self.assertTrue(ledger.is_analyzed("directory"))
        self.assertIn("directory", ledger.analyzers_for("directory"))
        self.assertGreaterEqual(incident.REPORT_VERSION, 116)
        self.assertIn(116, incident.REPORT_SCOPE)
        scope = incident.REPORT_SCOPE[116]
        self.assertTrue(report_scope.valid(scope), scope)
        self.assertEqual(scope.get("families"), {"directory"})

    def test_ldap_bind_anomalies_anonymous_and_failed_burst_with_conn_correlation(self):
        # Connection 41: 3 failed binds (err=49) from 198.51.100.11 -> 1 grouped bind_anomaly (failure)
        # Connection 42: anonymous bind (empty dn, err=0) from 198.51.100.12 -> 1 bind_anomaly (success)
        rows = [
            ev("[2026-12-21T10:00:00Z] conn=41 fd=12 ACCEPT from IP=198.51.100.11:51000 to IP=192.0.2.10:389", 0),
            ev('[2026-12-21T10:00:01Z] conn=41 op=0 BIND dn="uid=alice,dc=example,dc=org" method=128', 1),
            ev("[2026-12-21T10:00:01Z] conn=41 op=0 RESULT err=49 tag=97 nentries=0 etime=0.001", 1),
            ev('[2026-12-21T10:00:05Z] conn=41 op=1 BIND dn="uid=alice,dc=example,dc=org" method=128', 5),
            ev("[2026-12-21T10:00:05Z] conn=41 op=1 RESULT err=49 tag=97 nentries=0 etime=0.001", 5),
            ev('[2026-12-21T10:00:10Z] conn=41 op=2 BIND dn="uid=alice,dc=example,dc=org" method=128', 10),
            ev("[2026-12-21T10:00:10Z] conn=41 op=2 RESULT err=49 tag=97 nentries=0 etime=0.001", 10),
            ev("[2026-12-21T10:01:00Z] conn=42 fd=13 ACCEPT from IP=198.51.100.12:52000 to IP=192.0.2.10:389", 60),
            ev('[2026-12-21T10:01:01Z] conn=42 op=0 BIND dn="" method=128', 61),
            ev("[2026-12-21T10:01:01Z] conn=42 op=0 RESULT err=0 tag=97 nentries=0 etime=0.001", 61),
        ]
        self.pull(rows)
        fs = self.mod.findings(self.ed)
        self.assertEqual(len(fs), 2, fs)
        self.assertTrue(all(f["rule"] == "directory.bind_anomaly" for f in fs))
        burst = next(f for f in fs if f["outcome"] == "failure")
        anon = next(f for f in fs if f["outcome"] == "success")
        self.assertEqual(burst["count"], 3)
        self.assertIn("198.51.100.11", burst["addresses"])
        self.assertIn("uid=alice,dc=example,dc=org", burst["accounts"])
        self.assertIn("anonymous", anon["title"].lower())
        self.assertIn("198.51.100.12", anon["addresses"])

    def test_ldap_and_1644_recon_detects_sensitive_and_broad_sweeps_ignores_routine(self):
        # 1) Routine narrow lookup -> MUST NOT fire (LDAPS port 636)
        routine_conn = "[2026-12-21T10:00:00Z] conn=50 fd=14 ACCEPT from IP=192.0.2.20:41000 to IP=192.0.2.10:636"
        routine_bind = '[2026-12-21T10:00:01Z] conn=50 op=0 BIND dn="uid=app,dc=example,dc=org" method=128'
        routine_bres = "[2026-12-21T10:00:01Z] conn=50 op=0 RESULT err=0 tag=97 nentries=0 etime=0.001"
        routine_srch = '[2026-12-21T10:00:02Z] conn=50 op=1 SRCH base="ou=People,dc=example,dc=org" scope=2 filter="(uid=jdoe)" attrs="uid mail"'
        routine_sres = "[2026-12-21T10:00:02Z] conn=50 op=1 RESULT err=0 tag=101 nentries=1 etime=0.001"

        # 2) AD Event 1644 Kerberoast/LAPS recon (duplicated across all 3 forms -> ONE high finding with 3 proof refs!)
        ev_1644 = (
            'EventCode=1644 Computer=dc01.example.org Data[Client]=203.0.113.15:51523 '
            'Data[StartingNode]="DC=example,DC=org" Data[SearchScope]=2 '
            'Data[Filter]="(&(objectCategory=person)(servicePrincipalName=*))" '
            'Data[AttributeSelection]="servicePrincipalName ms-Mcs-AdmPwd" '
            'Data[EntriesReturned]=42 Data[SearchTimeInMilliseconds]=18'
        )
        # 3) Broad LDAP subtree sweep returning 250 entries
        sweep_srch = '[2026-12-21T10:02:00Z] conn=50 op=2 SRCH base="dc=example,dc=org" scope=2 filter="(objectClass=*)" attrs="uid mail"'
        sweep_sres = "[2026-12-21T10:02:01Z] conn=50 op=2 RESULT err=0 tag=101 nentries=250 etime=0.450"

        rows = [
            ev(routine_conn, 0), ev(routine_bind, 1), ev(routine_bres, 1),
            ev(routine_srch, 2), ev(routine_sres, 2),
            *[ev(ev_1644, 60, form=f) for f in FORMS],
            ev(sweep_srch, 120), ev(sweep_sres, 121),
        ]
        self.pull(rows)
        fs = self.mod.findings(self.ed)
        self.assertEqual(len(fs), 2, fs)
        self.assertTrue(all(f["rule"] == "directory.recon" for f in fs))
        sens = next(f for f in fs if f["severity"] == "high")
        sweep = next(f for f in fs if f["severity"] == "medium")
        self.assertEqual(sens["outcome"], "success")
        self.assertEqual(len(sens["proof"][0]["records"]), 3)
        self.assertIn("203.0.113.15", sens["addresses"])
        self.assertIn("servicePrincipalName", sens["detail"])
        self.assertEqual(sweep["outcome"], "success")
        self.assertIn("uid=app,dc=example,dc=org", sweep["accounts"])
        self.assertIn("250", sweep["detail"])
        _, rels = self.mod.facts(self.ed)
        self.assertTrue(any(r["kind"] == "searched" and r["target"] == "object:DC=example,DC=org" for r in rels), rels)

    def test_directory_object_changes_ldap_and_monitor_respect_outcomes_and_ignore_snapshots(self):
        # 1) Confirmed LDAP MOD (err=0) on privileged group (LDAPS port 636)
        c_open = "[2026-12-21T10:00:00Z] conn=60 fd=15 ACCEPT from IP=198.51.100.25:42000 to IP=192.0.2.10:636"
        c_bind = '[2026-12-21T10:00:01Z] conn=60 op=0 BIND dn="uid=alice,dc=example,dc=org" method=128'
        c_bres = "[2026-12-21T10:00:01Z] conn=60 op=0 RESULT err=0 tag=97 nentries=0 etime=0.001"
        c_mod = '[2026-12-21T10:00:05Z] conn=60 op=1 MOD dn="cn=Domain Admins,ou=Groups,dc=example,dc=org"'
        c_mres = "[2026-12-21T10:00:05Z] conn=60 op=1 RESULT err=0 tag=103 nentries=0 etime=0.002"
        # 2) Failed LDAP DEL (err=50 insufficientAccessRights) -> failure, low severity, no fact
        c_del = '[2026-12-21T10:00:10Z] conn=60 op=2 DEL dn="uid=bob,ou=People,dc=example,dc=org"'
        c_dres = "[2026-12-21T10:00:10Z] conn=60 op=2 RESULT err=50 tag=107 nentries=0 etime=0.001"
        # 3) LDAP ADD with NO RESULT -> outcome == "unknown", never claimed confirmed
        c_add = '[2026-12-21T10:00:15Z] conn=60 op=3 ADD dn="uid=temp,ou=People,dc=example,dc=org"'
        # 4) AD object change monitor mutation (Update) -> confirmed object_change
        ad_upd = (
            "admonEventType=Update\n"
            "distinguishedName=CN=John Doe,OU=Staff,DC=example,DC=org\n"
            "sAMAccountName=jdoe\n"
            "objectSid=S-1-5-21-1000000000-2000000000-3000000000-1105\n"
            "objectCategory=CN=Person,CN=Schema,CN=Configuration,DC=example,DC=org\n"
            "dcName=dc01.example.org"
        )
        # 5) Passive object sync snapshot -> MUST NOT emit directory.object_change
        ad_sync = (
            "admonEventType=Sync\n"
            "distinguishedName=CN=Web Admins,OU=Groups,DC=example,DC=org\n"
            "sAMAccountName=web-admins\n"
            "objectCategory=CN=Group,CN=Schema,CN=Configuration,DC=example,DC=org\n"
            "dcName=dc01.example.org"
        )
        self.pull([
            ev(c_open, 0), ev(c_bind, 1), ev(c_bres, 1),
            ev(c_mod, 5), ev(c_mres, 5),
            ev(c_del, 10), ev(c_dres, 10),
            ev(c_add, 15),
            ev(ad_upd, 20),
            ev(ad_sync, 25),
        ])
        fs = self.mod.findings(self.ed)
        self.assertEqual(len(fs), 4, [f["title"] for f in fs])
        self.assertTrue(all(f["rule"] == "directory.object_change" for f in fs))
        by_out = {}
        for f in fs:
            by_out.setdefault(f["outcome"], []).append(f)
        self.assertEqual(len(by_out.get("success", [])), 2)
        self.assertEqual(len(by_out.get("failure", [])), 1)
        self.assertEqual(len(by_out.get("unknown", [])), 1)
        self.assertTrue(incident._is_unconfirmed_attempt({"f": by_out["failure"][0]}))
        self.assertTrue(incident._is_unconfirmed_attempt({"f": by_out["unknown"][0]}))
        # Facts: only confirmed MOD emits modified fact (never failed DEL or unknown ADD)
        _, rels = self.mod.facts(self.ed)
        mod_targets = [r["target"] for r in rels if r["kind"] == "modified"]
        self.assertIn("object:cn=Domain Admins,ou=Groups,dc=example,dc=org", mod_targets)
        self.assertNotIn("object:uid=bob,ou=People,dc=example,dc=org", mod_targets)
        self.assertNotIn("object:uid=temp,ou=People,dc=example,dc=org", mod_targets)

    def test_incident_report_integration_shows_coverage_and_never_false_entry(self):
        rows = [
            ev("[2026-12-21T10:00:00Z] conn=70 fd=16 ACCEPT from IP=198.51.100.55:43000 to IP=192.0.2.10:389", 0),
            ev('[2026-12-21T10:00:01Z] conn=70 op=0 BIND dn="uid=alice,dc=example,dc=org" method=128', 1),
            ev("[2026-12-21T10:00:01Z] conn=70 op=0 RESULT err=49 tag=97 nentries=0 etime=0.001", 1),
            ev('[2026-12-21T10:00:02Z] conn=70 op=1 BIND dn="uid=alice,dc=example,dc=org" method=128', 2),
            ev("[2026-12-21T10:00:02Z] conn=70 op=1 RESULT err=49 tag=97 nentries=0 etime=0.001", 2),
            ev('[2026-12-21T10:00:03Z] conn=70 op=2 BIND dn="uid=alice,dc=example,dc=org" method=128', 3),
            ev("[2026-12-21T10:00:03Z] conn=70 op=2 RESULT err=49 tag=97 nentries=0 etime=0.001", 3),
            ev('[2026-12-21T10:05:00Z] conn=70 op=3 MOD dn="cn=Domain Admins,ou=Groups,dc=example,dc=org"', 300),
            ev("[2026-12-21T10:05:00Z] conn=70 op=3 RESULT err=0 tag=103 nentries=0 etime=0.002", 300),
        ]
        self.pull(rows)
        md = self.report_md(seed="uid=alice,dc=example,dc=org")
        self.assertIn("- **Coverage: directory**: complete", md)
        self.assertNotIn("probable entry point", md.lower())

    def test_issue_199_connection_lifetimes_invalidate_identity_and_unique_results(self):
        # 1) Successful bind as A, then failed rebind as B, then confirmed MOD -> MUST NOT attribute MOD to A!
        rows = [
            ev("[2026-12-21T10:00:00Z] conn=80 fd=12 ACCEPT from IP=198.51.100.80:40000 to IP=192.0.2.10:636", 0),
            ev('[2026-12-21T10:00:01Z] conn=80 op=0 BIND dn="uid=alice,dc=example,dc=org" method=128', 1),
            ev("[2026-12-21T10:00:01Z] conn=80 op=0 RESULT err=0 tag=97 nentries=0 etime=0.001", 1),
            ev('[2026-12-21T10:00:05Z] conn=80 op=1 BIND dn="uid=bob,dc=example,dc=org" method=128', 5),
            ev("[2026-12-21T10:00:05Z] conn=80 op=1 RESULT err=49 tag=97 nentries=0 etime=0.001", 5),
            ev('[2026-12-21T10:00:10Z] conn=80 op=2 MOD dn="cn=Domain Admins,ou=Groups,dc=example,dc=org"', 10),
            ev("[2026-12-21T10:00:10Z] conn=80 op=2 RESULT err=0 tag=103 nentries=0 etime=0.002", 10),
            # 2) Same conn=80 closed and reused by a second client IP -> lifetime 2 gets IP2, not IP1 or alice
            ev("[2026-12-21T10:00:20Z] conn=80 fd=12 closed - B1", 20),
            ev("[2026-12-21T10:01:00Z] conn=80 fd=18 ACCEPT from IP=198.51.100.81:40001 to IP=192.0.2.10:636", 60),
            ev('[2026-12-21T10:01:05Z] conn=80 op=2 ADD dn="uid=carol,ou=People,dc=example,dc=org"', 65),
            # No RESULT for lifetime 2 op=2 -> must stay unknown and NOT borrow lifetime 1's op=2 RESULT!
        ]
        self.pull(rows)
        fs = [f for f in self.mod.findings(self.ed) if f["rule"] == "directory.object_change"]
        self.assertEqual(len(fs), 2, fs)
        mod_f = next(f for f in fs if "Domain Admins" in f["title"])
        add_f = next(f for f in fs if "carol" in f["title"])
        self.assertEqual(mod_f["outcome"], "success")
        self.assertNotIn("uid=alice,dc=example,dc=org", mod_f["accounts"])
        self.assertIn("198.51.100.80", mod_f["addresses"])
        self.assertEqual(add_f["outcome"], "unknown")
        self.assertEqual(add_f["addresses"], ["198.51.100.81"])
        self.assertNotIn("uid=alice,dc=example,dc=org", add_f["accounts"])
        _, rels = self.mod.facts(self.ed)
        self.assertEqual([r for r in rels if r["kind"] == "modified"], [], rels)

    def test_issue_200_timed_base_search_without_result_not_recon_or_success(self):
        # 1) Base-scope single-user lookup requesting userAccountControl with etime and NO RESULT -> ignored!
        base_srch = (
            '[2026-12-21T10:00:02Z] conn=81 op=1 SRCH base="uid=jdoe,ou=People,dc=example,dc=org" '
            'scope=0 filter="(objectClass=*)" attrs="userAccountControl" etime=0.002'
        )
        # 2) Subtree sensitive SPN filter with etime and NO RESULT -> unknown outcome, low sev, honest title, NO fact!
        sub_srch = (
            '[2026-12-21T10:00:10Z] conn=81 op=2 SRCH base="dc=example,dc=org" '
            'scope=2 filter="(servicePrincipalName=*)" attrs="servicePrincipalName" etime=0.015'
        )
        # 3) Completed AD Event 1644 diagnostic -> confirmed high recon + searched fact
        ev_1644 = (
            'EventCode=1644 Computer=dc01.example.org Data[Client]=203.0.113.20:51523 '
            'Data[StartingNode]="DC=example,DC=org" Data[SearchScope]=2 '
            'Data[Filter]="(&(objectCategory=person)(servicePrincipalName=*))" '
            'Data[AttributeSelection]="servicePrincipalName" '
            'Data[EntriesReturned]=12 Data[SearchTimeInMilliseconds]=9'
        )
        self.pull([
            ev("[2026-12-21T10:00:00Z] conn=81 fd=12 ACCEPT from IP=198.51.100.82:41000 to IP=192.0.2.10:636", 0),
            ev(base_srch, 2),
            ev(sub_srch, 10),
            ev(ev_1644, 20),
        ])
        fs = [f for f in self.mod.findings(self.ed) if f["rule"] == "directory.recon"]
        self.assertEqual(len(fs), 2, fs)
        unk = next(f for f in fs if f["outcome"] == "unknown")
        ok = next(f for f in fs if f["outcome"] == "success")
        self.assertEqual(unk["severity"], "low")
        self.assertNotIn("ran directory reconnaissance", unk["title"].lower())
        self.assertEqual(ok["severity"], "high")
        _, rels = self.mod.facts(self.ed)
        searched_targets = [r["target"] for r in rels if r["kind"] == "searched"]
        self.assertEqual(searched_targets, ["object:DC=example,DC=org"])

    def test_issue_205_bind_method_transport_missing_dn_and_sasl_in_progress(self):
        rows = [
            # 1) BIND missing dn altogether -> MUST NOT be labelled anonymous!
            ev("[2026-12-21T10:00:00Z] conn=82 fd=12 ACCEPT from IP=198.51.100.83:41000 to IP=192.0.2.10:389", 0),
            ev("[2026-12-21T10:00:01Z] conn=82 op=0 BIND method=sasl mech=GSSAPI", 1),
            # 2) SASL bind-in-progress (err=14) -> NOT a failure!
            ev("[2026-12-21T10:00:01Z] conn=82 op=0 RESULT err=14 tag=97 nentries=0 etime=0.001", 1),
            # 3) Named simple bind (method=128) succeeding WITHOUT observed TLS -> reported without claiming cleartext
            ev("[2026-12-21T10:01:00Z] conn=83 fd=13 ACCEPT from IP=198.51.100.84:41001 to IP=192.0.2.10:389", 60),
            ev('[2026-12-21T10:01:01Z] conn=83 op=0 BIND dn="uid=alice,dc=example,dc=org" method=128', 61),
            ev("[2026-12-21T10:01:01Z] conn=83 op=0 RESULT err=0 tag=97 nentries=0 etime=0.001", 61),
            # 4) Named simple bind WITH TLS on port 636 -> TLS-protected, not flagged
            ev("[2026-12-21T10:02:00Z] conn=84 fd=14 ACCEPT from IP=198.51.100.85:41002 to IP=192.0.2.10:636", 120),
            ev('[2026-12-21T10:02:01Z] conn=84 op=0 BIND dn="uid=bob,dc=example,dc=org" method=128', 121),
            ev("[2026-12-21T10:02:01Z] conn=84 op=0 RESULT err=0 tag=97 nentries=0 etime=0.001", 121),
        ]
        self.pull(rows)
        fs = self.mod.findings(self.ed)
        self.assertEqual(len(fs), 1, fs)
        f = fs[0]
        self.assertEqual(f["rule"], "directory.bind_anomaly")
        self.assertEqual(f["outcome"], "success")
        self.assertIn("simple", f["title"].lower())
        self.assertNotIn("cleartext", (f["title"] + " " + f["detail"]).lower())
        self.assertNotIn("anonymous", f["title"].lower())

    def test_issue_206_rolling_window_and_strict_client_dn_grouping(self):
        # 1) 3 failures at offsets 0, 3500, 7000 -> no 3600s window holds 3 -> 0 findings!
        spread = [
            ev("[2026-12-21T10:00:00Z] conn=85 fd=12 ACCEPT from IP=198.51.100.86:42000 to IP=192.0.2.10:636", 0),
            ev('[2026-12-21T10:00:01Z] conn=85 op=0 BIND dn="uid=alice,dc=example,dc=org" method=128', 1),
            ev("[2026-12-21T10:00:01Z] conn=85 op=0 RESULT err=49 tag=97 nentries=0 etime=0.001", 1),
            ev('[2026-12-21T10:58:21Z] conn=85 op=1 BIND dn="uid=alice,dc=example,dc=org" method=128', 3501),
            ev("[2026-12-21T10:58:21Z] conn=85 op=1 RESULT err=49 tag=97 nentries=0 etime=0.001", 3501),
            ev('[2026-12-21T11:56:41Z] conn=85 op=2 BIND dn="uid=alice,dc=example,dc=org" method=128', 7001),
            ev("[2026-12-21T11:56:41Z] conn=85 op=2 RESULT err=49 tag=97 nentries=0 etime=0.001", 7001),
        ]
        # 2) 3 unmatched RESULT err=49 with no client_ip and no dn -> must NOT merge unknown clients!
        unknowns = [
            ev(f"[2026-12-21T10:00:0{i}Z] conn=90{i} op=0 RESULT err=49 tag=97 nentries=0 etime=0.001", i)
            for i in range(1, 4)
        ]
        # 3) Same IP failing 2x for alice and 2x for bob -> distinct (client_ip, dn) groups -> 0 bursts!
        split_dn = [
            ev("[2026-12-21T10:05:00Z] conn=86 fd=12 ACCEPT from IP=198.51.100.87:42001 to IP=192.0.2.10:636", 300),
            ev('[2026-12-21T10:05:01Z] conn=86 op=0 BIND dn="uid=alice,dc=example,dc=org" method=128', 301),
            ev("[2026-12-21T10:05:01Z] conn=86 op=0 RESULT err=49 tag=97 nentries=0 etime=0.001", 301),
            ev('[2026-12-21T10:05:02Z] conn=86 op=1 BIND dn="uid=alice,dc=example,dc=org" method=128', 302),
            ev("[2026-12-21T10:05:02Z] conn=86 op=1 RESULT err=49 tag=97 nentries=0 etime=0.001", 302),
            ev('[2026-12-21T10:05:03Z] conn=86 op=2 BIND dn="uid=bob,dc=example,dc=org" method=128', 303),
            ev("[2026-12-21T10:05:03Z] conn=86 op=2 RESULT err=49 tag=97 nentries=0 etime=0.001", 303),
            ev('[2026-12-21T10:05:04Z] conn=86 op=3 BIND dn="uid=bob,dc=example,dc=org" method=128', 304),
            ev("[2026-12-21T10:05:04Z] conn=86 op=3 RESULT err=49 tag=97 nentries=0 etime=0.001", 304),
        ]
        self.pull(spread + unknowns + split_dn)
        self.assertEqual(self.mod.findings(self.ed), [])

    def test_issue_207_and_211_single_pass_report_large_negative_and_size_limit(self):
        import ast
        from unittest import mock
        from voyager.analyzers.incident import collect as inc_collect

        # #211: every function/method in directory/__init__.py must be <= 150 lines
        src = (Path(__file__).resolve().parents[1] / "voyager" / "analyzers" / "directory" / "__init__.py").read_text(
            encoding="utf-8"
        )
        tree = ast.parse(src)
        too_long = [
            (n.name, n.end_lineno - n.lineno + 1)
            for n in ast.walk(tree)
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and (n.end_lineno - n.lineno + 1) > 150
        ]
        self.assertEqual(too_long, [], f"functions over 150 lines: {too_long}")

        # #207: 150 isolated failed binds + 1 real 3-failure burst -> single _build_db call in _module_result!
        rows = []
        for i in range(150):
            ip = f"198.51.100.{(i % 200) + 1}"
            rows.append(ev(f"[2026-12-21T10:00:00Z] conn={1000+i} fd=12 ACCEPT from IP={ip}:40000 to IP=192.0.2.10:636", i))
            rows.append(ev(f'[2026-12-21T10:00:01Z] conn={1000+i} op=0 BIND dn="uid=u{i},dc=example,dc=org" method=128', i + 1))
            rows.append(ev(f"[2026-12-21T10:00:01Z] conn={1000+i} op=0 RESULT err=49 tag=97 nentries=0 etime=0.001", i + 1))
        rows.append(ev("[2026-12-21T10:10:00Z] conn=5000 fd=12 ACCEPT from IP=203.0.113.50:40000 to IP=192.0.2.10:636", 600))
        for j in range(3):
            rows.append(ev(f'[2026-12-21T10:10:0{j+1}Z] conn=5000 op={j} BIND dn="uid=target,dc=example,dc=org" method=128', 601 + j))
            rows.append(ev(f"[2026-12-21T10:10:0{j+1}Z] conn=5000 op={j} RESULT err=49 tag=97 nentries=0 etime=0.001", 601 + j))
        self.pull(rows)
        with mock.patch.object(self.mod, "_build_db", wraps=self.mod._build_db) as spy:
            steps, _, _ = inc_collect._module_result(self.mod, self.ed)
        self.assertEqual(spy.call_count, 1, f"expected 1 DB build per report, got {spy.call_count}")
        self.assertEqual(len(steps), 1, steps)
        self.assertEqual(steps[0]["count"], 3)

    def test_r2_issue_199_same_timestamp_rebind_invalidates_prior_identity(self):
        # Exact auditor evidence: bind A (t=1), RESULT 0 for A (t=1), rebind B missing result (t=1),
        # later confirmed MOD (t=5) -> MUST NOT attribute MOD to A!
        rows = [
            ev("[2026-12-21T10:00:00Z] conn=200 fd=12 ACCEPT from IP=198.51.100.90:40000 to IP=192.0.2.10:636", 0),
            ev('[2026-12-21T10:00:01Z] conn=200 op=0 BIND dn="uid=alice,dc=example,dc=org" method=128', 1),
            ev("[2026-12-21T10:00:01Z] conn=200 op=0 RESULT err=0 tag=97 nentries=0 etime=0.001", 1),
            ev('[2026-12-21T10:00:01Z] conn=200 op=1 BIND dn="uid=bob,dc=example,dc=org" method=128', 1),
            ev('[2026-12-21T10:00:05Z] conn=200 op=2 MOD dn="cn=Domain Admins,ou=Groups,dc=example,dc=org"', 5),
            ev("[2026-12-21T10:00:05Z] conn=200 op=2 RESULT err=0 tag=103 nentries=0 etime=0.002", 5),
        ]
        self.pull(rows)
        fs = [f for f in self.mod.findings(self.ed) if f["rule"] == "directory.object_change"]
        self.assertEqual(len(fs), 1, fs)
        self.assertNotIn("uid=alice,dc=example,dc=org", fs[0]["accounts"])
        _, rels = self.mod.facts(self.ed)
        self.assertEqual([r for r in rels if r["kind"] == "modified"], [], rels)

    def test_r2_issue_200_1644_without_completion_evidence_stays_unknown(self):
        # Synthetic 1644 with client/base/filter but NO result, duration, or entry count -> unknown, no searched edge!
        bare_1644 = (
            'EventCode=1644 Computer=dc01.example.org Data[Client]=203.0.113.40:51523 '
            'Data[StartingNode]="DC=example,DC=org" Data[SearchScope]=2 '
            'Data[Filter]="(&(objectCategory=person)(servicePrincipalName=*))"'
        )
        self.pull([ev(bare_1644, 0)])
        fs = self.mod.findings(self.ed)
        self.assertEqual(len(fs), 1, fs)
        self.assertEqual(fs[0]["outcome"], "unknown")
        self.assertEqual(fs[0]["severity"], "low")
        self.assertNotIn("ran directory reconnaissance", fs[0]["title"].lower())
        _, rels = self.mod.facts(self.ed)
        self.assertEqual([r for r in rels if r["kind"] == "searched"], [], rels)

    def test_r2_issue_214_split_srch_fragments_merge_in_either_order(self):
        # Order A: base/filter then attr continuation then RESULT 150 entries
        # Order B: attr continuation then base/filter then RESULT 150 entries
        rows = [
            ev("[2026-12-21T10:00:00Z] conn=210 fd=12 ACCEPT from IP=198.51.100.91:40000 to IP=192.0.2.10:636", 0),
            ev('[2026-12-21T10:00:01Z] conn=210 op=0 BIND dn="uid=alice,dc=example,dc=org" method=128', 1),
            ev("[2026-12-21T10:00:01Z] conn=210 op=0 RESULT err=0 tag=97 nentries=0 etime=0.001", 1),
            # Order A (op=1)
            ev('[2026-12-21T10:00:05Z] conn=210 op=1 SRCH base="dc=example,dc=org" scope=2 filter="(objectClass=*)"', 5),
            ev("[2026-12-21T10:00:05Z] conn=210 op=1 SRCH attr=uid mail displayName", 5),
            ev("[2026-12-21T10:00:05Z] conn=210 op=1 RESULT err=0 tag=101 nentries=150 etime=0.100", 5),
            # Order B (op=2, reversed fragment order)
            ev("[2026-12-21T10:00:10Z] conn=210 op=2 SRCH attr=servicePrincipalName", 10),
            ev('[2026-12-21T10:00:10Z] conn=210 op=2 SRCH base="ou=People,dc=example,dc=org" scope=2 filter="(objectClass=*)"', 10),
            ev("[2026-12-21T10:00:10Z] conn=210 op=2 RESULT err=0 tag=101 nentries=150 etime=0.120", 10),
        ]
        self.pull(rows)
        fs = [f for f in self.mod.findings(self.ed) if f["rule"] == "directory.recon"]
        self.assertEqual(len(fs), 2, fs)
        for f in fs:
            self.assertEqual(f["outcome"], "success")
            self.assertIn("base ", f["detail"])
            self.assertIn("attrs ", f["detail"])
            # Both SRCH fragments + RESULT + conn/bind witnesses preserved
            self.assertGreaterEqual(len(f["proof"][0]["records"]), 3)
        _, rels = self.mod.facts(self.ed)
        targets = sorted(r["target"] for r in rels if r["kind"] == "searched")
        self.assertEqual(targets, ["object:dc=example,dc=org", "object:ou=People,dc=example,dc=org"])

    def test_r2_issue_207_disk_pending_expiry_and_no_memory_pending_dict(self):
        # Single long-lived connection with 5 missing-result ops >3600s before a final op -> expired on disk per request!
        rows = [
            ev("[2026-12-21T10:00:00Z] conn=220 fd=12 ACCEPT from IP=198.51.100.92:40000 to IP=192.0.2.10:636", 0),
        ]
        for i in range(5):
            rows.append(ev(
                f'[2026-12-21T10:00:0{i+1}Z] conn=220 op={i} MOD dn="uid=u{i},ou=People,dc=example,dc=org"', i + 1
            ))
        # Later event on the same connection after >3600s (kept alive by intermediate heartbeat/ops every 1000s)
        for step in (1000, 2000, 3000, 4000):
            rows.append(ev(
                f'[2026-12-21T11:00:00Z] conn=220 op={step} SRCH base="ou=People,dc=example,dc=org" scope=2 filter="(uid=x)"',
                step,
            ))
        # A late RESULT for op=0 at t=4000 (3999s after op=0 > 3600s) must NOT match expired op=0!
        rows.append(ev("[2026-12-21T11:06:40Z] conn=220 op=0 RESULT err=0 tag=103 nentries=0 etime=0.001", 4000))
        self.pull(rows)
        fs = [f for f in self.mod.findings(self.ed) if f["rule"] == "directory.object_change"]
        self.assertEqual(len(fs), 5)
        self.assertTrue(all(f["outcome"] == "unknown" for f in fs), fs)
        # Confirm _ConnState does not keep an in-memory pending dict
        from voyager.analyzers import directory as dir_mod
        self.assertFalse(hasattr(dir_mod._ConnState(), "pending"))

    def test_r3_issue_217_directory_typed_slots_mask_class_conn_scope_elapsed(self):
        from unittest import mock
        from voyager.analyzers.incident import workspace as ws_mod
        from voyager.sources import digest, digest_inputs

        conn_id = "91827364"
        obj_cls = "CustomOrgSecretAssetClass"
        opaque_scope = "opaqueCustomScopeToken"
        opaque_elapsed = "opaqueElapsedMarker"
        rows = [
            # 1) Anonymous bind with 8-digit conn ID
            ev(f"[2026-12-21T10:00:00Z] conn={conn_id} fd=12 ACCEPT from IP=198.51.100.95:40000 to IP=192.0.2.10:389", 0),
            ev(f'[2026-12-21T10:00:01Z] conn={conn_id} op=0 BIND dn="" method=128', 1),
            ev(f"[2026-12-21T10:00:01Z] conn={conn_id} op=0 RESULT err=0 tag=97 nentries=0 etime=0.001", 1),
            # 2) AD 1644 with opaque scope and opaque elapsed strings + valid entries count
            ev(
                f'EventCode=1644 Computer=dc01.example.org Data[Client]=203.0.113.55:51523 '
                f'Data[StartingNode]="DC=example,DC=org" Data[SearchScope]={opaque_scope} '
                f'Data[Filter]="(servicePrincipalName=*)" Data[EntriesReturned]=15 '
                f'Data[SearchTimeInMilliseconds]={opaque_elapsed}',
                10,
            ),
            # 3) AD object change with custom object class
            ev(
                "admonEventType=Update\n"
                "distinguishedName=CN=Vault Item,OU=Assets,DC=example,DC=org\n"
                "sAMAccountName=alice\n"
                f"objectCategory=CN={obj_cls},CN=Schema,CN=Configuration,DC=example,DC=org\n"
                "dcName=dc01.example.org",
                20,
            ),
        ]
        self.pull(rows)
        (self.ed / "case.json").write_text(
            json.dumps({"seeds": [{"value": "alice", "slug": "k"}]}),
            encoding="utf-8",
        )
        local_md = self.report_md(seed="alice")
        for v in (conn_id, obj_cls, opaque_scope, opaque_elapsed):
            self.assertIn(v, local_md)

        res, model, _, _ = incident.prepare(self.ed)
        snap = ws_mod.snapshot(res, model, ed=self.ed)
        parts = digest_inputs.parts_of(self.ed, res, model, snap)
        self.assertIsNotNone(parts)
        parts["generation"] = "gen-r3-dir"
        with mock.patch.object(digest_inputs, "published_parts", return_value=(parts, "none")):
            body = digest.build(
                self.ed, lambda k, n: f"{'ix' if k == 'index' else 'st'}-dir001", "inv-0123456789",
                report={"file": (incident.REPORT_VERSION, True, None), "commit": "abcdef1"},
            )
        pub_md = digest.report_markdown(body, "inv-0123456789")
        pub_html = digest.report_html(pub_md)
        for label, text in (("digest", body), ("md", pub_md), ("html", pub_html)):
            self.assertNotIn(conn_id, text, f"8-digit conn ID leaked in {label}")
            self.assertNotIn(obj_cls, text, f"custom object class leaked in {label}")
            self.assertNotIn(opaque_scope, text, f"opaque scope leaked in {label}")
            self.assertNotIn(opaque_elapsed, text, f"opaque elapsed leaked in {label}")

    def test_r3_issue_207_pending_flush_streams_cursor_no_fetchall(self):
        import inspect
        from voyager.analyzers import directory as dir_mod
        src = inspect.getsource(dir_mod._expire_pending) + "\n" + inspect.getsource(dir_mod._flush_all_pending)
        self.assertNotIn("fetchall", src, "pending flush must stream cursor rather than fetchall()")
        build_src = inspect.getsource(dir_mod.DirectoryAnalyzer._build_db)
        self.assertIn("pending_op(t, op)", build_src)


if __name__ == "__main__":
    unittest.main()
