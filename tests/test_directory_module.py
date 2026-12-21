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
        # 1) Routine narrow lookup -> MUST NOT fire
        routine_conn = "[2026-12-21T10:00:00Z] conn=50 fd=14 ACCEPT from IP=192.0.2.20:41000 to IP=192.0.2.10:389"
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
        # 1) Confirmed LDAP MOD (err=0) on privileged group
        c_open = "[2026-12-21T10:00:00Z] conn=60 fd=15 ACCEPT from IP=198.51.100.25:42000 to IP=192.0.2.10:389"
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


if __name__ == "__main__":
    unittest.main()
