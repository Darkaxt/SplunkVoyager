"""Module 5, Cloud & SaaS Activity (docs/modules/cloud.md): built-in typed module (4i) reading
normalized OCSF cloud API audit JSON, native control-plane audit JSON (single and batched Records
arrays), control-plane console sign-ins, and SaaS admin/audit records (mailbox rules, file sharing,
permission changes, and consent grants).

Drives the real public pipeline (mapper_store.RawSink -> Incident.analyze), with invented fixtures
only (RFC 5737 / RFC 3849 addresses, example.net / example.com domains and accounts).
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
from urllib.parse import quote

from voyager import analyzers, common, mapper_store
from voyager.analyzers import incident
from voyager.analyzers.anomalies.encoded import MAX_TEXT
from voyager.analyzers.incident.workspace import answers as ws_answers
from voyager.families import read as fam_read

T0 = common.to_epoch("2026-10-20T08:00:00Z")
FIXTURE = Path(__file__).parent / "fixtures" / "cloud"
EVENTS = json.loads((FIXTURE / "events.json").read_text(encoding="utf-8"))
BOUNDS = json.loads((FIXTURE / "bounds.json").read_text(encoding="utf-8"))
FORMS = ("plain", "base64", "url")


def _as_raw(val):
    return val if isinstance(val, str) else json.dumps(val, separators=(",", ":"))


def wire(raw, form):
    raw = _as_raw(raw)
    if form == "base64":
        return "base64:" + base64.b64encode(raw.encode("utf-8")).decode("ascii")
    return quote(raw, safe="") if form == "url" else raw


def ev(raw, dt=0, *, form="plain", st="corp:cloud", host="collector.example.net", idx="main"):
    return {"_time": T0 + dt, "host": host, "sourcetype": st, "index": idx, "_raw": wire(raw, form)}


class _CloudCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        self.ed = Path(tmp) / "entities"
        self.ed.mkdir(parents=True)
        self.mod = analyzers.installed().get("cloud")

    def pull(self, events, folder="a", st="corp:cloud"):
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

    def report(self):
        return self.report_out()[1]

    @staticmethod
    def cov_line(md):
        return next(x for x in md.splitlines() if x.startswith("- **Coverage: cloud**"))


class CloudModuleTests(_CloudCase):

    def test_discovery_contract_and_report_version(self):
        self.assertIsNotNone(self.mod, "cloud module not discovered")
        self.assertFalse(self.mod.broken)
        self.assertTrue(self.mod.module)
        self.assertEqual(self.mod.name, "cloud")
        self.assertEqual(self.mod.consumes, {"app": None})
        self.assertGreaterEqual(incident.REPORT_VERSION, 90)

    def test_normalized_and_native_control_plane_all_three_forms_and_proof_merge(self):
        # Plain, Base64, and URL copies of the SAME record merge into ONE finding with all 3 proof refs
        rows = [ev(EVENTS["normalized-role"], dt=0, form=f) for f in FORMS]
        self.pull(rows)
        fs = self.mod.findings(self.ed)
        self.assertEqual(len(fs), 1)
        f = fs[0]
        self.assertEqual(f["rule"], "cloud.delegation")
        self.assertEqual(f["outcome"], "failure")
        self.assertEqual(f["accounts"], ["alice@example.net"])
        self.assertEqual(f["addresses"], ["192.0.2.10"])
        self.assertIn("RequestDenied", f["detail"])
        self.assertIn("example-west", f["detail"])
        self.assertIn("account-example-blue", f["detail"])
        self.assertIn("automation.example.net", f["detail"])
        # Raw wrapper/metadata values MUST NOT leak into findings or observations
        dump = json.dumps(fs) + json.dumps([o["body"] for o in list(self.mod.observations(self.ed))])
        for forbidden in ("collector@example.net", "203.0.113.99", "IgnoredOperation",
                          "fixture-payload-marker", "fixture-session-blue"):
            self.assertNotIn(forbidden, dump)
        # All 3 encoded proof refs are preserved on the single merged finding
        self.assertEqual(len(f["proof"][0]["records"]), 3)
        # Failed delegation MUST NOT be headlined under "System / directory changes"
        md = self.report()
        self.assertNotIn("System / directory changes", md)
        res, model, _, _ = incident.prepare(self.ed)
        ep = incident.episodes_of(res, model)
        ws = ws_answers._structured_answers(res, model, ep)
        self.assertFalse(any(c.get("label") == "System / directory changes" for c in ws))

    def test_native_assumed_role_masks_access_key_and_preserves_delegation_chain(self):
        for form in FORMS:
            with self.subTest(form=form):
                self.setUp()
                self.pull([ev(EVENTS["native-assumed-role"], dt=0, form=form)])
                obs = list(self.mod.observations(self.ed))
                self.assertEqual(len(obs), 1)
                b = obs[0]["body"]
                self.assertEqual(b["actor"], "alice@example.net")
                self.assertEqual(b["actor_kind"], "role_session")
                self.assertEqual(b["delegation"]["session_issuer"], "example-builder")
                self.assertEqual(b["delegation"]["source_actor"], "alice@example.net")
                self.assertIs(b["mfa"], True)
                self.assertEqual(b["outcome"], "failure")
                self.assertEqual(b["error_code"], "RequestDenied")
                self.assertEqual(b["region"], "example-west")
                self.assertEqual(b["account"], "account-example-blue")
                self.assertEqual(b["source_ip"], "192.0.2.12")
                # Raw accessKeyId must NEVER appear in clear in observations, findings, md, or XLSX
                self.assertTrue(b.get("credential_ref"))
                self.assertNotEqual(b["credential_ref"], "fixture-key-blue")
                out, md = self.report_out()
                fs = self.mod.findings(self.ed)
                self.assertEqual(len(fs), 1)
                self.assertEqual(fs[0]["rule"], "cloud.api_change")
                self.assertEqual(fs[0]["outcome"], "failure")
                self.assertNotIn("fixture-key-blue", json.dumps([o["body"] for o in obs]))
                self.assertNotIn("fixture-key-blue", json.dumps(fs))
                non_k = "\n".join(ln for ln in md.splitlines() if not re.match(r"^\|\s*K\d+\b", ln))
                self.assertNotIn("fixture-key-blue", non_k)
                xlsx = out / "incident_events.xlsx"
                self.assertTrue(xlsx.exists())
                with zipfile.ZipFile(xlsx) as zf:
                    xml_all = "\n".join(zf.read(n).decode("utf-8", "replace") for n in zf.namelist() if n.endswith(".xml"))
                self.assertNotIn("fixture-key-blue", xml_all)

    def test_batch_records_split_independently_without_wrapper_or_sibling_leakage(self):
        for name in ("native-batch", "normalized-batch"):
            for form in FORMS:
                with self.subTest(name=name, form=form):
                    self.setUp()
                    self.pull([ev(EVENTS[name], dt=0, form=form)])
                    obs = list(self.mod.observations(self.ed))
                    self.assertEqual(len(obs), 2, f"{name}/{form} did not yield 2 child observations: {obs}")
                    b0, b1 = sorted((o["body"] for o in obs), key=lambda x: x["child"])
                    self.assertEqual(b0["child"], 0)
                    self.assertEqual(b1["child"], 1)
                    self.assertEqual(b0["operation"], "ReadResource")
                    self.assertEqual(b1["operation"], "CreateResource")
                    self.assertEqual(b1["outcome"], "failure")
                    self.assertEqual(b1["error_code"], "ResourceConflict")
                    # An invoking service alone is NOT a delegation chain
                    if name == "native-batch":
                        self.assertEqual(b1["invoking_service"], "runner.example.net")
                        self.assertIsNone(b1["delegation"])
                    # Child 1 has NO source_ip in both batches -> must NEVER steal child 0's IP or wrapper IP!
                    self.assertIsNone(b1["source_ip"])
                    # Wrapper metadata must NEVER appear
                    dump = json.dumps([b0, b1])
                    for forbidden in ("IgnoredOperation", "203.0.113.99", "account-example-collector"):
                        self.assertNotIn(forbidden, dump)
                    # Only the failed/mutating child emits a finding; routine read does not noise-spam
                    fs = self.mod.findings(self.ed)
                    self.assertEqual(len(fs), 1)
                    self.assertEqual(fs[0]["rule"], "cloud.api_change")
                    self.assertEqual(fs[0]["outcome"], "failure")
                    self.assertEqual(fs[0]["addresses"], [])

    def test_saas_admin_mailbox_share_permission_and_consent_outcomes_and_facts(self):
        for form in FORMS:
            with self.subTest(form=form):
                self.setUp()
                rows = [
                    ev(EVENTS["mailbox"], dt=0, form=form),
                    ev(EVENTS["file-share"], dt=10, form=form),
                    ev(EVENTS["permission-change"], dt=20, form=form),
                    ev(EVENTS["consent-grant"], dt=30, form=form),
                ]
                self.pull(rows)
                fs = sorted(self.mod.findings(self.ed), key=lambda f: f["t0"])
                self.assertEqual(len(fs), 4)
                by_op = {f["title"]: f for f in fs}
                self.assertEqual([f["outcome"] for f in fs], ["success", "success", "failure", "success"])
                # Mailbox rule
                self.assertIn("mailbox-example-one", fs[0]["detail"])
                self.assertIn("group@example.net", fs[0]["detail"])
                # File share
                self.assertIn("guest@example.net", fs[1]["detail"])
                # Failed permission change: must NOT emit a granted-access graph fact and must state failure
                self.assertIn("reader", fs[2]["detail"])
                self.assertIn("writer", fs[2]["detail"])
                self.assertIn("failed", fs[2]["title"].lower())
                # Consent grant
                self.assertIn("service-example-reports", fs[3]["detail"])
                self.assertIn("reports.read", fs[3]["detail"])

                # Facts: ONLY confirmed successes emit edges; failed permission-change emits NONE
                _, rels = self.mod.facts(self.ed)
                granted = [(r["source"], r["kind"], r["target"]) for r in rels if r["kind"] == "granted-access-to"]
                self.assertIn(("bob@example.net", "granted-access-to", "guest@example.net"), granted)
                self.assertIn(("alice@example.net", "granted-access-to", "service-example-reports"), granted)
                # Failed App.facts must also emit NO logged-on-as edge
                self.assertEqual(fam_read({"_raw": _as_raw(EVENTS["permission-change"])}, "app")[0].facts(
                    fam_read({"_raw": _as_raw(EVENTS["permission-change"])}, "app")[1]
                ), [])
                # Report and workbook succeed cleanly
                out, md = self.report_out()
                self.assertIn("System / directory changes", md)
                self.assertNotIn("failed", md.split("System / directory changes")[1].splitlines()[0].lower())
                self.assertTrue((out / "incident_events.xlsx").exists())

    def test_console_signin_links_to_later_delegation_only_when_unambiguous(self):
        # 1) Unambiguous console sign-in strictly before AssumeRole with same session -> linked!
        console_ok = {
            "class_uid": 6003, "time_dt": "2026-10-20T08:01:00Z",
            "actor": {"user": {"name": "alice@example.net"}, "session": {"uid": "sess-1", "is_mfa": False}},
            "api": {"operation": "ConsoleSignIn", "service": {"name": "console.example.net"},
                    "response": {"data": {"result": "success"}}},
            "src_endpoint": {"ip": "198.51.100.11"},
        }
        assume_ok = {
            "class_uid": 6003, "time_dt": "2026-10-20T08:02:00Z",
            "actor": {"user": {"name": "alice@example.net", "type": "User"}, "session": {"uid": "sess-1"}},
            "api": {"operation": "AssumeRole", "service": {"name": "control.example.net"},
                    "request": {"uid": "req-1"}},
            "resources": [{"type": "role", "uid": "role-admin", "name": "example-admin"}],
            "status_id": 1,
        }
        self.pull([ev(console_ok, dt=0), ev(assume_ok, dt=60)])
        fs = {f["rule"]: f for f in self.mod.findings(self.ed)}
        self.assertEqual(fs["cloud.console_signin"]["outcome"], "success")
        self.assertIn("without MFA", fs["cloud.console_signin"]["detail"])
        self.assertEqual(fs["cloud.delegation"]["outcome"], "success")
        self.assertIn("198.51.100.11", fs["cloud.delegation"]["addresses"])
        self.assertIn("198.51.100.11", fs["cloud.delegation"]["detail"])

        # 2) Tied console sign-ins at same timestamp with two different IPs -> NO origin claimed!
        self.setUp()
        console_b = dict(console_ok, src_endpoint={"ip": "198.51.100.22"})
        self.pull([ev(console_ok, dt=0), ev(console_b, dt=0), ev(assume_ok, dt=60)])
        deleg = [f for f in self.mod.findings(self.ed) if f["rule"] == "cloud.delegation"]
        self.assertEqual(len(deleg), 1)
        self.assertEqual(deleg[0]["addresses"], [])
        self.assertNotIn("198.51.100.11", deleg[0]["detail"])
        self.assertNotIn("198.51.100.22", deleg[0]["detail"])

    def test_masking_uses_shared_pivot_graph_across_all_surfaces_and_forms(self):
        # Secrets embedded in SaaS parameters / userAgent / resource must be masked across obs, findings, md, XLSX
        saas_sec = dict(EVENTS["mailbox"])
        saas_sec["Parameters"] = [{"Name": "Command", "Value": "example -u alice:CloudMarkerA --password CloudMarkerB"}]
        for form in FORMS:
            with self.subTest(form=form):
                self.setUp()
                self.pull([ev(saas_sec, dt=0, form=form)])
                out, md = self.report_out()
                obs_dump = json.dumps([o["body"] for o in self.mod.observations(self.ed)])
                fs_dump = json.dumps(self.mod.findings(self.ed))
                non_k = "\n".join(ln for ln in md.splitlines() if not re.match(r"^\|\s*K\d+\b", ln))
                xlsx = out / "incident_events.xlsx"
                self.assertTrue(xlsx.exists())
                with zipfile.ZipFile(xlsx) as zf:
                    xml_all = "\n".join(zf.read(n).decode("utf-8", "replace") for n in zf.namelist() if n.endswith(".xml"))
                for marker in ("CloudMarkerA", "CloudMarkerB"):
                    self.assertNotIn(marker, obs_dump, f"{marker} leaked in obs ({form})")
                    self.assertNotIn(marker, fs_dump, f"{marker} leaked in findings ({form})")
                    self.assertNotIn(marker, non_k, f"{marker} leaked in md ({form})")
                    self.assertNotIn(marker, xml_all, f"{marker} leaked in XLSX XML ({form})")

    def test_non_overlap_with_identity_and_kv_and_honest_coverage_on_malformed(self):
        # 1) Unrelated SSO sign-in and generic KV log must NOT activate Cloud (coverage unobserved)
        self.pull([ev(EVENTS["unrelated-sign-in"], dt=0), ev(EVENTS["control-kv"], dt=5)])
        self.assertEqual(list(self.mod.observations(self.ed)), [])
        self.assertEqual(self.mod.findings(self.ed), [])
        md = self.report()
        self.assertIn("unobserved", self.cov_line(md))

        # 2) Malformed/oversized cloud-shaped payload -> coverage is incomplete, NEVER verified_zero
        self.setUp()
        bad_cloud = '{"class_uid":6003,"api":{"operation":"AssumeRole"}, malformed'
        oversized = _as_raw(EVENTS["normalized-role"]) + BOUNDS["pad"] * (MAX_TEXT + BOUNDS["over_limit"])
        self.pull([ev(bad_cloud, dt=0), ev(oversized, dt=5, form="base64")])
        md_bad = self.report()
        self.assertIn("incomplete", self.cov_line(md_bad))

        # 3) Mixed batch (1 valid child + 1 malformed child) keeps valid child AND reports incomplete coverage
        self.setUp()
        mixed_batch = {"Records": [EVENTS["native-batch"]["Records"][1], {"eventName": "Broken"}]}
        self.pull([ev(mixed_batch, dt=0)])
        self.assertEqual(len(list(self.mod.observations(self.ed))), 1)
        self.assertIn("incomplete", self.cov_line(self.report()))

        # 4) A4 (#103): unrelated class_uid with nested api MUST NOT activate Cloud or become an admin change
        self.setUp()
        unrelated_ocsf = {
            "class_uid": 2004, "severity_id": 4, "time_dt": "2026-10-20T08:20:00Z",
            "finding_info": {"title": "Synthetic alert"},
            "actor": {"user": {"name": "alice@example.net"}},
            "api": {"operation": "UpdateTicket", "service": {"name": "tickets.example.net"}},
            "src_endpoint": {"ip": "192.0.2.30"},
        }
        self.pull([ev(unrelated_ocsf, dt=0)])
        self.assertEqual(list(self.mod.observations(self.ed)), [])
        self.assertEqual(self.mod.findings(self.ed), [])
        self.assertIn("unobserved", self.cov_line(self.report()))

    def test_unknown_and_partial_outcomes_never_emit_confirmed_edges_or_false_headlines(self):
        # Missing error without explicit success indicator -> outcome="unknown", NO facts, NO "System / directory changes"
        unknown_mut = {
            "eventTime": "2026-10-20T08:15:00Z", "eventName": "CreateResource", "eventSource": "control.example.net",
            "userIdentity": {"type": "User", "userName": "alice@example.net"}, "sourceIPAddress": "192.0.2.20",
        }
        self.pull([ev(unknown_mut, dt=0)])
        fs = self.mod.findings(self.ed)
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0]["outcome"], "unknown")
        self.assertIn("outcome unknown", fs[0]["title"].lower())
        self.assertEqual(self.mod.facts(self.ed), ([], []))
        self.assertNotIn("System / directory changes", self.report())

        # Partial SaaS outcome -> outcome="partial", states partially completed, emits NO confirmed grant edge
        # and MUST NOT be headlined as a confirmed "System / directory changes"
        self.setUp()
        partial_saas = dict(EVENTS["file-share"], ResultStatus="PartiallySucceeded")
        self.pull([ev(partial_saas, dt=0)])
        fs_p = self.mod.findings(self.ed)
        self.assertEqual(len(fs_p), 1)
        self.assertEqual(fs_p[0]["outcome"], "partial")
        self.assertIn("partially completed", fs_p[0]["title"].lower())
        self.assertEqual(self.mod.facts(self.ed), ([], []))
        self.assertNotIn("System / directory changes", self.report())
        res_p, model_p, _, _ = incident.prepare(self.ed)
        ws_p = ws_answers._structured_answers(res_p, model_p, incident.episodes_of(res_p, model_p))
        self.assertFalse(any(c.get("label") == "System / directory changes" for c in ws_p))

    def test_cross_tenant_and_cross_account_console_signin_does_not_link_delegation(self):
        # Same idx/st/actor/session across DIFFERENT tenants or accounts must NOT link!
        console_a = {
            "class_uid": 6003, "time_dt": "2026-10-20T08:01:00Z",
            "actor": {"user": {"name": "alice@example.net"}, "session": {"uid": "sess-x", "is_mfa": True}},
            "api": {"operation": "ConsoleSignIn", "service": {"name": "console.example.net"},
                    "response": {"data": {"result": "success"}}},
            "cloud": {"org": {"uid": "tenant-a"}, "account": {"uid": "acct-a"}},
            "src_endpoint": {"ip": "198.51.100.51"},
        }
        assume_b_tenant = {
            "class_uid": 6003, "time_dt": "2026-10-20T08:02:00Z",
            "actor": {"user": {"name": "alice@example.net", "type": "User"}, "session": {"uid": "sess-x"}},
            "api": {"operation": "AssumeRole", "service": {"name": "control.example.net"},
                    "request": {"uid": "req-x1"}},
            "cloud": {"org": {"uid": "tenant-b"}, "account": {"uid": "acct-a"}},
            "resources": [{"type": "role", "uid": "role-admin", "name": "example-admin"}],
            "status_id": 1,
        }
        assume_b_acct = dict(assume_b_tenant, cloud={"org": {"uid": "tenant-a"}, "account": {"uid": "acct-b"}})
        for label, deleg_ev in (("cross-tenant", assume_b_tenant), ("cross-account", assume_b_acct)):
            with self.subTest(case=label):
                self.setUp()
                self.pull([ev(console_a, dt=0), ev(deleg_ev, dt=60)])
                deleg = [f for f in self.mod.findings(self.ed) if f["rule"] == "cloud.delegation"]
                self.assertEqual(len(deleg), 1)
                self.assertEqual(deleg[0]["addresses"], [])
                self.assertNotIn("198.51.100.51", deleg[0]["detail"])

    def test_saas_revocation_and_removal_do_not_emit_granted_access_fact(self):
        revoke_consent = dict(EVENTS["consent-grant"], Operation="RevokeConsent", Id="audit-revoke-1")
        remove_share = dict(EVENTS["file-share"], Operation="RemoveSharingLink", Id="audit-remove-1")
        self.pull([ev(revoke_consent, dt=0), ev(remove_share, dt=10)])
        fs = self.mod.findings(self.ed)
        self.assertEqual(len(fs), 2)
        _, rels = self.mod.facts(self.ed)
        self.assertEqual([r for r in rels if r["kind"] == "granted-access-to"], [])

    def test_a1_arbitrary_resource_never_becomes_session_issuer(self):
        # A1 (#100): RoleSession targeting a database resource without positive issuer evidence has delegation=None
        ocsf_target = {
            "class_uid": 6003, "time_dt": "2026-10-20T08:16:00Z",
            "actor": {"user": {"name": "alice@example.net", "type": "RoleSession"}},
            "api": {"operation": "UpdateResource", "service": {"name": "db.example.net"}},
            "resources": [{"type": "database", "uid": "prod-db-01", "name": "prod-db-01"}],
            "src_endpoint": {"ip": "192.0.2.21"}, "status_id": 1,
        }
        self.pull([ev(ocsf_target, dt=0)])
        obs = list(self.mod.observations(self.ed))
        self.assertEqual(len(obs), 1)
        self.assertIsNone(obs[0]["body"]["delegation"])
        fs = self.mod.findings(self.ed)
        self.assertEqual(len(fs), 1)
        self.assertNotIn("via role prod-db-01", fs[0]["detail"])

    def test_a2_app_facts_require_positive_completion_not_partial_or_absent(self):
        # A2 (#101): App.facts must not emit logged-on-as for partial or absent cloud/SaaS outcomes
        partial_saas = dict(EVENTS["file-share"], ResultStatus="PartiallySucceeded")
        absent_saas = {k: v for k, v in EVENTS["file-share"].items() if k != "ResultStatus"}
        absent_cloud = {
            "eventTime": "2026-10-20T08:17:00Z", "eventName": "UpdateResource", "eventSource": "control.example.net",
            "userIdentity": {"type": "User", "userName": "alice@example.net"}, "sourceIPAddress": "192.0.2.22",
        }
        for label, rec in (("partial-saas", partial_saas), ("absent-saas", absent_saas), ("absent-cloud", absent_cloud)):
            with self.subTest(case=label):
                fam, got = fam_read({"_raw": _as_raw(rec)}, "app")
                self.assertEqual(fam.facts(got), [])

    def test_a3_camel_and_pascal_sensitive_parameters_masked_across_all_surfaces(self):
        # A3 (#102): ClientSecret / AccessToken detached markers must be absent from obs, findings, md outside K, XLSX
        saas_param = dict(EVENTS["mailbox"])
        saas_param["Parameters"] = [
            {"Name": "ClientSecret", "Value": "DetachedSecretMarkerC"},
            {"Name": "AccessToken", "Value": "DetachedTokenMarkerD"},
        ]
        for form in FORMS:
            with self.subTest(form=form):
                self.setUp()
                self.pull([ev(saas_param, dt=0, form=form)])
                out, md = self.report_out()
                obs_dump = json.dumps([o["body"] for o in list(self.mod.observations(self.ed))])
                fs_dump = json.dumps(self.mod.findings(self.ed))
                non_k = "\n".join(ln for ln in md.splitlines() if not re.match(r"^\|\s*K\d+\b", ln))
                with zipfile.ZipFile(out / "incident_events.xlsx") as zf:
                    xml_all = "\n".join(zf.read(n).decode("utf-8", "replace") for n in zf.namelist() if n.endswith(".xml"))
                for marker in ("DetachedSecretMarkerC", "DetachedTokenMarkerD"):
                    self.assertNotIn(marker, obs_dump, f"{marker} leaked in obs ({form})")
                    self.assertNotIn(marker, fs_dump, f"{marker} leaked in findings ({form})")
                    self.assertNotIn(marker, non_k, f"{marker} leaked in md ({form})")
                    self.assertNotIn(marker, xml_all, f"{marker} leaked in XLSX XML ({form})")

    def test_a4_batch_proof_carries_records_child_index(self):
        # A4 (#103): batched Records proof records carry the child index discriminator through collect.module_step
        self.pull([ev(EVENTS["native-batch"], dt=0)])
        fs = self.mod.findings(self.ed)
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0]["proof"][0]["records"][0].get("child"), 1)
        res, model, _, _ = incident.prepare(self.ed)
        step = next(s for s in model["steps"] if s["f"]["rule"] == "cloud.api_change")
        self.assertEqual(step["f"]["related"][0]["records"][0].get("child"), 1)

    def test_no_top_n_caps_across_distinct_operations(self):
        # 30 distinct resources/operations must ALL appear as findings (never capped to 10/20)
        rows = []
        for i in range(30):
            rec = dict(EVENTS["mailbox"])
            rec["Id"] = f"audit-{i}"
            rec["ObjectId"] = f"mailbox-example-{i:03d}"
            rec["CreationTime"] = f"2026-10-20T08:{i // 60:02d}:{i % 60:02d}Z"
            rows.append(ev(rec, dt=i))
        self.pull(rows)
        fs = [f for f in self.mod.findings(self.ed) if f["rule"] == "cloud.saas_change"]
        self.assertEqual(len(fs), 30)

    def test_r2_a1_get_session_token_with_file_resource_never_emits_assumed_role(self):
        # Round 2 A1 (#100): GetSessionToken (and non-role targets) must NOT emit "assumed role ..." or assumed-role edge
        gst_file = {
            "class_uid": 6003, "time_dt": "2026-10-20T08:30:00Z",
            "actor": {"user": {"name": "alice@example.net", "type": "User"}},
            "api": {"operation": "GetSessionToken", "service": {"name": "sts.example.net"},
                    "request": {"uid": "req-gst-1"}},
            "cloud": {"region": "example-west", "account": {"uid": "acct-1"}},
            "src_endpoint": {"ip": "192.0.2.31"},
            "resources": [{"type": "file", "uid": "file-1", "name": "example-report.txt"}],
            "status_id": 1, "status": "Success",
        }
        assume_file = dict(gst_file, api={"operation": "AssumeRole", "service": {"name": "sts.example.net"},
                                          "request": {"uid": "req-ar-file"}})
        for label, rec in (("GetSessionToken+file", gst_file), ("AssumeRole+file", assume_file)):
            for form in FORMS:
                with self.subTest(case=label, form=form):
                    self.setUp()
                    self.pull([ev(rec, dt=0, form=form)])
                    fs = self.mod.findings(self.ed)
                    self.assertEqual(len(fs), 1)
                    self.assertNotIn("assumed role", fs[0]["title"].lower())
                    _, rels = self.mod.facts(self.ed)
                    self.assertEqual([r for r in rels if r["kind"] == "assumed-role"], [])

    def test_r2_a2_operation_and_logon_semantics_plus_conflicting_status(self):
        # Round 2 A2 (#101):
        # 1) ListSharingLinks / CheckConsent / ReadFile / RevokeSharingLink must NEVER emit granted-access-to OR logged-on-as
        list_links = dict(EVENTS["file-share"], Operation="ListSharingLinks", Id="op-list-1")
        check_cons = dict(EVENTS["consent-grant"], Operation="CheckConsent", Id="op-check-1")
        read_file = dict(EVENTS["file-share"], Operation="ReadFile", Id="op-read-1")
        revoke_link = dict(EVENTS["file-share"], Operation="RevokeSharingLink", Id="op-rev-1")
        for label, rec in (("ListSharingLinks", list_links), ("CheckConsent", check_cons),
                           ("ReadFile", read_file), ("RevokeSharingLink", revoke_link)):
            for form in FORMS:
                with self.subTest(saas=label, form=form):
                    self.setUp()
                    self.pull([ev(rec, dt=0, form=form)])
                    _, rels = self.mod.facts(self.ed)
                    self.assertEqual([r for r in rels if r["kind"] == "granted-access-to"], [])
                    fam, got = fam_read({"_raw": _as_raw(rec)}, "app")
                    self.assertEqual(fam.facts(got), [], f"{label} should not emit App.facts logged-on-as")

        # 2) Conflicting status_id=1 with status=Failure must NEVER resolve to success (neither in Cloud nor App)
        conflict = {
            "class_uid": 6003, "time_dt": "2026-10-20T08:31:00Z",
            "actor": {"user": {"name": "alice@example.net", "type": "User"}},
            "api": {"operation": "ConsoleSignIn", "service": {"name": "console.example.net"}},
            "src_endpoint": {"ip": "192.0.2.32"},
            "status_id": 1, "status": "Failure",
        }
        for form in FORMS:
            with self.subTest(conflict=form):
                self.setUp()
                self.pull([ev(conflict, dt=0, form=form)])
                obs = list(self.mod.observations(self.ed))
                self.assertEqual(len(obs), 1)
                self.assertEqual(obs[0]["body"]["outcome"], "failure")
                self.assertEqual(self.mod.facts(self.ed), ([], []))
                fam, got = fam_read({"_raw": _as_raw(conflict)}, "app")
                self.assertEqual(got.get("outcome"), "failure")
                self.assertEqual(fam.facts(got), [])

    def test_r2_a3_session_id_param_and_kind_fam_session_uid_masked_everywhere(self):
        # Round 2 A3 (#102): SessionId parameter marker AND actor.session.uid must be masked in obs, findings,
        # non-K Markdown, HTML, XLSX, and kind_fam.fields across plain/URL/Base64 forms.
        saas_sid = dict(EVENTS["mailbox"])
        saas_sid["Parameters"] = [
            {"Name": "SessionId", "Value": "SessionParamMarker9"},
            {"Name": "session_uid", "Value": "SessionUidMarker8"},
        ]
        ocsf_sid = {
            "class_uid": 6003, "time_dt": "2026-10-20T08:32:00Z",
            "actor": {"user": {"name": "alice@example.net", "type": "User"},
                      "session": {"uid": "ActorSessionUidMarker7", "is_mfa": True}},
            "api": {"operation": "ConsoleSignIn", "service": {"name": "console.example.net"},
                    "response": {"data": {"result": "success"}}},
            "src_endpoint": {"ip": "192.0.2.33"},
        }
        for form in FORMS:
            with self.subTest(form=form):
                self.setUp()
                (self.ed / "case.json").write_text(
                    json.dumps({"seeds": [{"value": "alice@example.net", "slug": "01_k"}]}), encoding="utf-8",
                )
                self.pull([ev(saas_sid, dt=0, form=form), ev(ocsf_sid, dt=1, form=form)])
                out, md = self.report_out()
                html = (out / "incident_report.html").read_text(encoding="utf-8")
                obs_dump = json.dumps([o["body"] for o in list(self.mod.observations(self.ed))])
                fs_dump = json.dumps(self.mod.findings(self.ed))
                non_k = "\n".join(ln for ln in md.splitlines() if not re.match(r"^\|\s*K\d+\b", ln))
                with zipfile.ZipFile(out / "incident_events.xlsx") as zf:
                    xml_all = "\n".join(zf.read(n).decode("utf-8", "replace") for n in zf.namelist() if n.endswith(".xml"))
                con = sqlite3.connect(str(self.ed / "mapper.db"))
                try:
                    kf_rows = con.execute("SELECT fields FROM kind_fam").fetchall()
                finally:
                    con.close()
                self.assertGreaterEqual(len(kf_rows), 1, f"kind_fam should be populated with seed ({form})")
                kf_dump = json.dumps(kf_rows)
                self.assertIn("****", kf_dump, f"masked session marker expected in kind_fam ({form})")
                for marker in ("SessionParamMarker9", "SessionUidMarker8", "ActorSessionUidMarker7"):
                    self.assertNotIn(marker, obs_dump, f"{marker} leaked in obs ({form})")
                    self.assertNotIn(marker, fs_dump, f"{marker} leaked in findings ({form})")
                    self.assertNotIn(marker, non_k, f"{marker} leaked in md ({form})")
                    self.assertNotIn(marker, html, f"{marker} leaked in html ({form})")
                    self.assertNotIn(marker, xml_all, f"{marker} leaked in XLSX XML ({form})")
                    self.assertNotIn(marker, kf_dump, f"{marker} leaked in kind_fam ({form})")

    def test_r2_a4_saas_records_batch_admitted_across_all_forms(self):
        # Round 2 A4 (#112): Records=[file-share, mailbox] must be recognised as app and emit 2 SaaS observations/findings
        batch = {"Records": [EVENTS["file-share"], EVENTS["mailbox"]]}
        for form in FORMS:
            with self.subTest(form=form):
                self.setUp()
                fam, got = fam_read({"_raw": wire(batch, form)})
                self.assertIsNotNone(fam, f"SaaS Records batch not recognised ({form})")
                self.assertEqual(fam.name, "app")
                self.pull([ev(batch, dt=0, form=form)])
                obs = list(self.mod.observations(self.ed))
                self.assertEqual(len(obs), 2)
                self.assertEqual({o["body"]["operation"] for o in obs}, {"CreateSharingLink", "SetMailboxRule"})
                self.assertEqual({o["body"]["child"] for o in obs}, {0, 1})
                fs = self.mod.findings(self.ed)
                self.assertEqual(len(fs), 2)

    def test_r4_a1_positive_grant_and_logon_semantics(self):
        # Round 4 & 5 A1 (#101):
        # 1) Every Auditor counterexample gives NO granted-access-to in plain, URL, and Base64 forms
        non_grant_ops = (
            "AddComment", "AddToBlockedUsers", "AddAccessReview", "CreateAccessPolicy",
            "CreateAccessRequest", "CreateRole", "CreateAccessKey", "ShareRevoked",
            "AttachRolePolicy", "InviteGuest",
        )
        for op in non_grant_ops:
            rec = dict(EVENTS["file-share"], Operation=op, Id=f"op-{op}")
            for form in FORMS:
                with self.subTest(non_grant=op, form=form):
                    self.setUp()
                    self.pull([ev(rec, dt=0, form=form)])
                    _, rels = self.mod.facts(self.ed)
                    self.assertEqual([r for r in rels if r["kind"] == "granted-access-to"], [])

        # 2) Positive GRANT_OPS families: each uses its OWN family payload and recipient field
        family_positives = (
            ("role-member", {
                "CreationTime": "2026-10-20T08:34:00Z", "Operation": "AddMemberToRole",
                "UserId": "alice@example.net", "SourceAddress": "198.51.100.16",
                "Workload": "directory", "ObjectId": "role-example-admin",
                "OrganizationId": "tenant-example-blue", "Id": "fam-role-1",
                "ResultStatus": "Succeeded", "MemberUserId": "carol@example.net",
            }, "alice@example.net", "carol@example.net"),
            ("app-role-assign", {
                "CreationTime": "2026-10-20T08:34:01Z", "Operation": "AddAppRoleAssignment",
                "UserId": "alice@example.net", "SourceAddress": "198.51.100.16",
                "Workload": "directory", "ObjectId": "app-example-portal",
                "OrganizationId": "tenant-example-blue", "Id": "fam-approle-1",
                "ResultStatus": "Succeeded",
                "Target": [{"ID": "svc-worker@example.net", "Type": "ServicePrincipal"}],
            }, "alice@example.net", "svc-worker@example.net"),
            ("mailbox-perm", {
                "CreationTime": "2026-10-20T08:34:02Z", "Operation": "AddMailboxPermission",
                "UserId": "alice@example.net", "SourceAddress": "198.51.100.16",
                "Workload": "mail", "ObjectId": "mailbox-exec",
                "OrganizationId": "tenant-example-blue", "Id": "fam-perm-1",
                "ResultStatus": "Succeeded",
                "Parameters": [
                    {"Name": "User", "Value": "delegate@example.net"},
                    {"Name": "AccessRights", "Value": "FullAccess"},
                ],
            }, "alice@example.net", "delegate@example.net"),
            ("folder-perm", {
                "CreationTime": "2026-10-20T08:34:02Z", "Operation": "AddFolderPermissions",
                "UserId": "alice@example.net", "SourceAddress": "198.51.100.16",
                "Workload": "mail", "ObjectId": "folder-inbox",
                "OrganizationId": "tenant-example-blue", "Id": "fam-folder-1",
                "ResultStatus": "Succeeded",
                "Parameters": [
                    {"Name": "User", "Value": "folderuser@example.net"},
                    {"Name": "AccessRights", "Value": "Editor"},
                ],
            }, "alice@example.net", "folderuser@example.net"),
            ("consent", dict(EVENTS["consent-grant"]), "alice@example.net", "service-example-reports"),
            ("sharing-link-named", dict(EVENTS["file-share"]), "bob@example.net", "guest@example.net"),
            ("invitation-accepted", {
                "CreationTime": "2026-10-20T08:34:03Z", "Operation": "SharingInvitationAccepted",
                "UserId": "bob@example.net", "SourceAddress": "198.51.100.17",
                "Workload": "files", "ObjectId": "https://files.example.net/doc/shared-2",
                "OrganizationId": "tenant-example-blue", "Id": "fam-accept-1",
                "ResultStatus": "Succeeded",
                "InvitedUser": "partner@example.net", "AcceptedBy": "partner@example.net",
            }, "bob@example.net", "partner@example.net"),
        )
        for label, rec, want_src, want_dst in family_positives:
            with self.subTest(grant_family=label):
                self.setUp()
                self.pull([ev(rec, dt=0)])
                _, rels = self.mod.facts(self.ed)
                granted = [(r["source"], r["kind"], r["target"]) for r in rels if r["kind"] == "granted-access-to"]
                self.assertEqual(granted, [(want_src, "granted-access-to", want_dst)])

        # 3) Missing recipient, anonymous/company link, generic/owner target, actor-alone, or failed outcome -> NO grant
        no_grant_controls = (
            ("CreateSharingLink-no-recipient", {k: v for k, v in EVENTS["file-share"].items() if k != "TargetUserOrGroupName"}),
            ("CreateSharingLink-anonymous", dict(EVENTS["file-share"], TargetUserOrGroupName="anonymous")),
            ("CreateSharingLink-company-scope", dict(EVENTS["file-share"], SharingLinkScope="company")),
            ("CreateSharingLink-actor-alone", dict(EVENTS["file-share"], TargetUserOrGroupName="bob@example.net")),
            ("AddMemberToRole-generic-target", {
                "CreationTime": "2026-10-20T08:35:00Z", "Operation": "AddMemberToRole",
                "UserId": "alice@example.net", "SourceAddress": "198.51.100.16",
                "Workload": "directory", "ObjectId": "role-example-admin",
                "OrganizationId": "tenant-example-blue", "Id": "neg-generic-1",
                "ResultStatus": "Succeeded", "Target": [{"ID": "doc-1", "Type": "file"}],
            }),
            ("AddMemberToRole-owner-target", {
                "CreationTime": "2026-10-20T08:35:01Z", "Operation": "AddMemberToRole",
                "UserId": "alice@example.net", "SourceAddress": "198.51.100.16",
                "Workload": "directory", "ObjectId": "role-example-admin",
                "OrganizationId": "tenant-example-blue", "Id": "neg-owner-1",
                "ResultStatus": "Succeeded", "Target": [{"ID": "owner@example.net", "Type": "owner"}],
            }),
            ("GrantConsent-failed", dict(EVENTS["consent-grant"], ResultStatus="Failed")),
        )
        for label, rec in no_grant_controls:
            with self.subTest(no_grant_control=label):
                self.setUp()
                self.pull([ev(rec, dt=0)])
                self.assertGreaterEqual(len(list(self.mod.observations(self.ed))), 1)
                _, rels = self.mod.facts(self.ed)
                self.assertEqual([r for r in rels if r["kind"] == "granted-access-to"], [])

        # 4) ListUserLoginEvents on OCSF class 6003 (success + actor + IP) must NEVER emit App.facts logged-on-as
        list_login = {
            "class_uid": 6003, "time_dt": "2026-10-20T08:33:00Z",
            "actor": {"user": {"name": "alice@example.net", "type": "User"}},
            "api": {"operation": "ListUserLoginEvents", "service": {"name": "audit.example.net"}},
            "src_endpoint": {"ip": "192.0.2.34"},
            "status_id": 1, "status": "Success",
        }
        for form in FORMS:
            with self.subTest(list_login=form):
                fam, got = fam_read({"_raw": wire(list_login, form)}, "app")
                self.assertIsNotNone(fam)
                self.assertEqual(fam.facts(got), [])

        # Positive logon control (ConsoleSignIn on OCSF class 6003) still emits App.facts logged-on-as
        console_ok = dict(list_login, api={"operation": "ConsoleSignIn", "service": {"name": "console.example.net"}})
        fam, got = fam_read({"_raw": _as_raw(console_ok)}, "app")
        self.assertEqual(fam.facts(got), [("ip", "192.0.2.34", "logged-on-as", "account", "alice@example.net")])

    def test_r6_a1_per_family_recipient_isolation_deny_veto_and_invitation_accepter(self):
        # Round 6 A1 (#101) — all 3 Auditor cases across plain, URL, and Base64 forms:
        # 1) AddMailboxPermission with Deny=True (or Deny/Remove AccessRights) vetoes grant; stays observation
        mbx_deny = {
            "CreationTime": "2026-10-20T08:36:00Z", "Operation": "AddMailboxPermission",
            "UserId": "alice@example.net", "SourceAddress": "198.51.100.16",
            "Workload": "mail", "ObjectId": "mailbox-exec",
            "OrganizationId": "tenant-example-blue", "Id": "r6-deny-1",
            "ResultStatus": "Succeeded",
            "Parameters": [
                {"Name": "User", "Value": "carol@example.net"},
                {"Name": "AccessRights", "Value": "FullAccess"},
                {"Name": "Deny", "Value": "True"},
            ],
        }
        mbx_deny_right = dict(mbx_deny, Id="r6-deny-2", Parameters=[
            {"Name": "User", "Value": "carol@example.net"},
            {"Name": "AccessRights", "Value": "Deny"},
        ])
        # 2) AcceptedBy alone (or mismatched visitor) must NEVER grant; stays observation
        accept_alone = {
            "CreationTime": "2026-10-20T08:36:01Z", "Operation": "SharingInvitationAccepted",
            "UserId": "bob@example.net", "SourceAddress": "198.51.100.17",
            "Workload": "files", "ObjectId": "https://files.example.net/doc/shared-3",
            "OrganizationId": "tenant-example-blue", "Id": "r6-acc-1",
            "ResultStatus": "Succeeded", "AcceptedBy": "visitor@example.net",
        }
        accept_mismatch = dict(accept_alone, Id="r6-acc-2", InvitedUser="intended@example.net")
        # 3) TargetUserOrGroupName must NEVER override mailbox's actual Parameters User (and no fallback when User absent)
        mbx_override = {
            "CreationTime": "2026-10-20T08:36:02Z", "Operation": "AddMailboxPermission",
            "UserId": "alice@example.net", "SourceAddress": "198.51.100.16",
            "Workload": "mail", "ObjectId": "mailbox-exec",
            "OrganizationId": "tenant-example-blue", "Id": "r6-ovr-1",
            "ResultStatus": "Succeeded",
            "TargetUserOrGroupName": "wrong@example.net",
            "Parameters": [
                {"Name": "User", "Value": "carol@example.net"},
                {"Name": "AccessRights", "Value": "FullAccess"},
            ],
        }
        mbx_no_user = dict(mbx_override, Id="r6-ovr-2", Parameters=[
            {"Name": "AccessRights", "Value": "FullAccess"},
        ])

        for form in FORMS:
            for label, rec in (
                ("deny-param", mbx_deny),
                ("deny-right", mbx_deny_right),
                ("accept-alone", accept_alone),
                ("accept-mismatch", accept_mismatch),
                ("mailbox-no-user-no-fallback", mbx_no_user),
            ):
                with self.subTest(case=label, form=form):
                    self.setUp()
                    self.pull([ev(rec, dt=0, form=form)])
                    self.assertGreaterEqual(len(list(self.mod.observations(self.ed))), 1)
                    _, rels = self.mod.facts(self.ed)
                    self.assertEqual([r for r in rels if r["kind"] == "granted-access-to"], [])

            with self.subTest(case="mailbox-user-not-overridden", form=form):
                self.setUp()
                self.pull([ev(mbx_override, dt=0, form=form)])
                _, rels = self.mod.facts(self.ed)
                granted = [(r["source"], r["kind"], r["target"]) for r in rels if r["kind"] == "granted-access-to"]
                self.assertEqual(granted, [("alice@example.net", "granted-access-to", "carol@example.net")])

    def test_r7_a1_grant_attrs_containers_deny_and_empty_rights(self):
        # Round 7 A1 (#101): unified _grant_attrs(ev) across top-level, Parameters (list/dict), ModifiedProperties
        base_mbx = {
            "CreationTime": "2026-10-20T08:37:00Z", "Operation": "AddMailboxPermission",
            "UserId": "alice@example.net", "SourceAddress": "198.51.100.16",
            "Workload": "mail", "ObjectId": "mailbox-exec",
            "OrganizationId": "tenant-example-blue", "ResultStatus": "Succeeded",
        }
        # 1) ModifiedProperties=[{Name: Deny, NewValue: True / "True"}] vetoes grant
        mp_deny_bool = dict(base_mbx, Id="r7-mp-bool",
                            Parameters=[{"Name": "User", "Value": "carol@example.net"},
                                        {"Name": "AccessRights", "Value": "FullAccess"}],
                            ModifiedProperties=[{"Name": "Deny", "NewValue": True}])
        mp_deny_str = dict(mp_deny_bool, Id="r7-mp-str",
                           ModifiedProperties=[{"Name": "Deny", "NewValue": "True"}])
        # 2) GrantConsent with only ModifiedProperties Scope=Revoked vetoes grant
        consent_revoked = dict(EVENTS["consent-grant"], Id="r7-consent-rev",
                               ModifiedProperties=[{"Name": "Scope", "NewValue": "Revoked"}])
        # 3) AccessRights=[] (list or stringified "[]" or "") -> empty -> NO grant
        empty_list = dict(base_mbx, Id="r7-empty-list",
                          Parameters=[{"Name": "User", "Value": "carol@example.net"},
                                      {"Name": "AccessRights", "Value": []}])
        empty_str_list = dict(base_mbx, Id="r7-empty-str-list",
                              Parameters=[{"Name": "User", "Value": "carol@example.net"},
                                          {"Name": "AccessRights", "Value": "[]"}])
        empty_str = dict(base_mbx, Id="r7-empty-str",
                         Parameters=[{"Name": "User", "Value": "carol@example.net"},
                                     {"Name": "AccessRights", "Value": ""}])

        for form in FORMS:
            for label, rec in (
                ("mp-deny-bool", mp_deny_bool),
                ("mp-deny-str", mp_deny_str),
                ("consent-scope-revoked", consent_revoked),
                ("access-rights-empty-list", empty_list),
                ("access-rights-empty-str-list", empty_str_list),
                ("access-rights-empty-str", empty_str),
            ):
                with self.subTest(neg=label, form=form):
                    self.setUp()
                    self.pull([ev(rec, dt=0, form=form)])
                    self.assertGreaterEqual(len(list(self.mod.observations(self.ed))), 1)
                    _, rels = self.mod.facts(self.ed)
                    self.assertEqual([r for r in rels if r["kind"] == "granted-access-to"], [])

        # Positive controls per container: Parameters (list & dict), ModifiedProperties, top-level
        pos_params_list = dict(base_mbx, Id="r7-pos-plist",
                               Parameters=[{"Name": "User", "Value": "carol@example.net"},
                                           {"Name": "AccessRights", "Value": ["FullAccess"]}])
        pos_params_dict = dict(base_mbx, Id="r7-pos-pdict",
                               Parameters={"User": "carol@example.net", "AccessRights": "FullAccess"})
        pos_modprops = dict(EVENTS["consent-grant"], Id="r7-pos-mp")
        pos_toplevel = dict(base_mbx, Id="r7-pos-top", AccessRights="FullAccess",
                            Parameters=[{"Name": "User", "Value": "carol@example.net"}])
        for label, rec, want_src, want_dst in (
            ("container-params-list", pos_params_list, "alice@example.net", "carol@example.net"),
            ("container-params-dict", pos_params_dict, "alice@example.net", "carol@example.net"),
            ("container-modified-properties", pos_modprops, "alice@example.net", "service-example-reports"),
            ("container-top-level", pos_toplevel, "alice@example.net", "carol@example.net"),
        ):
            with self.subTest(pos=label):
                self.setUp()
                self.pull([ev(rec, dt=0)])
                _, rels = self.mod.facts(self.ed)
                granted = [(r["source"], r["kind"], r["target"]) for r in rels if r["kind"] == "granted-access-to"]
                self.assertEqual(granted, [(want_src, "granted-access-to", want_dst)])


if __name__ == "__main__":
    unittest.main()
