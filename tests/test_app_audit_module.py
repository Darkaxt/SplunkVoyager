"""Module 7, Application Audit & Errors (docs/modules/app_audit.md): built-in typed analyzer (4i)
over non-IdP/non-vault/non-cloud App records covering configuration/record/table/file changes,
authorization denials, and sustained error bursts.

Drives the real public pipeline (mapper_store.RawSink -> Incident.analyze) with invented fixtures
only (RFC 5737 / RFC 3849 addresses, example.net / example.org domains, corp labels).
"""
import base64
import json
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from urllib.parse import quote

from voyager import analyzers, common, mapper_store, report_scope
from voyager.analyzers import incident
from voyager.families import ledger

T0 = common.to_epoch("2026-12-21T09:00:00Z")
FORMS = ("plain", "base64", "url")


def _as_raw(val):
    return val if isinstance(val, str) else json.dumps(val, separators=(",", ":"))


def wire(raw, form):
    raw = _as_raw(raw)
    if form == "base64":
        return "base64:" + base64.b64encode(raw.encode("utf-8")).decode("ascii")
    return quote(raw, safe="") if form == "url" else raw


def ev(raw, dt=0, *, form="plain", st="corp:app", host="app01.example.net", idx="main"):
    return {"_time": T0 + dt, "host": host, "sourcetype": st, "index": idx, "_raw": wire(raw, form)}


class _AppAuditCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        self.ed = Path(tmp) / "entities"
        self.ed.mkdir(parents=True)
        self.mod = analyzers.installed().get("app_audit")

    def pull(self, events, folder="a", st="corp:app"):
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

    def report_md(self, seed="alice@example.net"):
        (self.ed / "case.json").write_text(
            json.dumps({"seeds": [{"value": seed, "slug": "k"}]}),
            encoding="utf-8",
        )
        out = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, out, True)
        an = analyzers.discover(None)["incident"]
        an.analyze(an.events(self.ed), out, {"entities_dir": str(self.ed)})
        return (out / "incident_report.md").read_text(encoding="utf-8")


class AppAuditModuleTests(_AppAuditCase):
    def test_discovery_ledger_and_report_scope_contract(self):
        self.assertIsNotNone(self.mod, "app_audit module not discovered")
        self.assertFalse(self.mod.broken)
        self.assertTrue(self.mod.module)
        self.assertEqual(self.mod.name, "app_audit")
        self.assertEqual(self.mod.consumes, {"app": None})
        self.assertEqual(self.mod.keeps, ("app_change", "app_authz_deny", "app_error_burst"))
        self.assertEqual(self.mod.selection_version, 1)
        self.assertEqual(ledger.validate_ledger(), [])
        self.assertIn("app_audit", ledger.analyzers_for("app"))
        self.assertGreaterEqual(incident.REPORT_VERSION, 115)
        self.assertIn(115, incident.REPORT_SCOPE)
        scope = incident.REPORT_SCOPE[115]
        self.assertTrue(report_scope.valid(scope), scope)
        self.assertEqual(scope.get("families"), {"app"})

    def test_excludes_records_owned_by_identity_secrets_and_cloud(self):
        idp = {
            "eventType": "user.authentication.auth_via_mfa",
            "outcome": {"result": "FAILURE"},
            "actor": {"alternateId": "alice@example.net"},
            "client": {"ipAddress": "198.51.100.10"},
            "authenticationContext": {"externalSessionId": "ext-sess-1"},
            "published": "2026-12-21T09:00:00Z",
        }
        vault = {
            "time": "2026-12-21T09:00:05Z",
            "type": "response",
            "auth": {"display_name": "alice", "accessor": "acc-123"},
            "request": {"id": "req-v1", "operation": "update", "path": "secret/data/db",
                        "remote_address": "198.51.100.10"},
            "error": "permission denied",
        }
        ocsf_cloud = {
            "class_uid": 6003,
            "time_dt": "2026-12-21T09:00:10Z",
            "actor": {"user": {"name": "alice@example.net"}},
            "api": {"operation": "DeleteBucket", "service": {"name": "storage.example.net"},
                    "response": {"error": "AccessDenied"}},
            "src_endpoint": {"ip": "198.51.100.10"},
            "status_id": 2,
        }
        saas_cloud = {
            "CreationTime": "2026-12-21T09:00:15Z",
            "Operation": "SetMailboxRule",
            "UserId": "alice@example.net",
            "SourceAddress": "198.51.100.10",
            "Workload": "mail",
            "ObjectId": "mbx-1",
            "OrganizationId": "tenant-1",
            "ResultStatus": "Succeeded",
        }
        self.pull([ev(idp, 0), ev(vault, 5), ev(ocsf_cloud, 10), ev(saas_cloud, 15)])
        self.assertEqual(list(self.mod.observations(self.ed)), [])
        self.assertEqual(self.mod.findings(self.ed), [])

    def test_app_change_dedup_all_forms_routine_reads_excluded_and_facts(self):
        cfg = {
            "@timestamp": "2026-12-21T09:00:00Z",
            "event": {"kind": "event", "category": ["configuration"], "action": "config.update", "outcome": "success"},
            "user": {"name": "alice@example.net"},
            "source": {"ip": "198.51.100.20"},
            "service": {"name": "corp.billing"},
            "resource": {"name": "rate-limits"},
        }
        routine_read = {
            "@timestamp": "2026-12-21T09:00:10Z",
            "event": {"kind": "event", "category": ["configuration"], "action": "config.read", "outcome": "success"},
            "user": {"name": "alice@example.net"},
            "source": {"ip": "198.51.100.20"},
            "service": {"name": "corp.billing"},
            "resource": {"name": "rate-limits"},
        }
        bulk_export = {
            "@timestamp": "2026-12-21T09:01:00Z",
            "event": {"kind": "event", "category": ["database"], "action": "bulk.export", "outcome": "success"},
            "user": {"name": "alice@example.net"},
            "source": {"ip": "198.51.100.20"},
            "service": {"name": "corp.reports"},
            "resource": {"name": "customer-ledger"},
        }
        grant_ok = {
            "@timestamp": "2026-12-21T09:02:00Z",
            "event": {"kind": "event", "category": ["iam"], "action": "role.assign", "outcome": "success"},
            "user": {"name": "alice@example.net"},
            "target": {"user": {"name": "bob@example.net"}},
            "role": {"name": "billing-admin"},
            "source": {"ip": "198.51.100.20"},
            "service": {"name": "corp.admin"},
        }
        revoke_ok = {
            "@timestamp": "2026-12-21T09:03:00Z",
            "event": {"kind": "event", "category": ["iam"], "action": "role.revoke", "outcome": "success"},
            "user": {"name": "alice@example.net"},
            "target": {"user": {"name": "carol@example.net"}},
            "role": {"name": "billing-admin"},
            "source": {"ip": "198.51.100.20"},
            "service": {"name": "corp.admin"},
        }
        rec_change = 'tablename="policy",fieldname="mfa_required",user="alice@example.net",oldvalue="true",newvalue="false"'
        # Plain, Base64, and URL copies of cfg must merge into ONE finding with 3 proof refs
        rows = [ev(cfg, 0, form=f) for f in FORMS] + [
            ev(routine_read, 10),
            ev(bulk_export, 60),
            ev(grant_ok, 120),
            ev(revoke_ok, 180),
            ev(rec_change, 240),
        ]
        self.pull(rows)
        fs = self.mod.findings(self.ed)
        self.assertEqual(len(fs), 5, [f["title"] for f in fs])
        self.assertTrue(all(f["rule"] == "app_audit.change" for f in fs))
        cfg_f = next(f for f in fs if "config.update" in f["title"])
        self.assertEqual(cfg_f["outcome"], "success")
        self.assertEqual(cfg_f["severity"], "high")
        self.assertEqual(len(cfg_f["proof"][0]["records"]), 3)
        exp_f = next(f for f in fs if "bulk.export" in f["title"])
        self.assertEqual(exp_f["severity"], "high")
        rec_f = next(f for f in fs if "changed policy.mfa_required" in f["title"])
        self.assertEqual(rec_f["outcome"], "success")
        # Facts: modified for confirmed changes, granted-access-to ONLY for bob (not carol's revoke!)
        ents, rels = self.mod.facts(self.ed)
        grant_rels = [r for r in rels if r["kind"] == "granted-access-to"]
        self.assertEqual([(r["source"], r["target"]) for r in grant_rels],
                         [("account:alice@example.net", "account:bob@example.net")])
        mod_rels = [r for r in rels if r["kind"] == "modified"]
        self.assertTrue(any(r["target"] == "resource:rate-limits" for r in mod_rels), mod_rels)

    def test_unconfirmed_outcomes_never_claimed_confirmed_or_emitted_as_facts(self):
        partial_ev = {
            "@timestamp": "2026-12-21T09:00:00Z",
            "event": {"kind": "event", "category": ["configuration"], "action": "policy.update", "outcome": "partial"},
            "user": {"name": "alice@example.net"},
            "service": {"name": "corp.admin"},
            "resource": {"name": "sso-policy"},
        }
        unknown_ev = {
            "@timestamp": "2026-12-21T09:01:00Z",
            "event": {"kind": "event", "category": ["configuration"], "action": "setting.modify"},
            "user": {"name": "alice@example.net"},
            "service": {"name": "corp.admin"},
            "resource": {"name": "audit-retention"},
        }
        self.pull([ev(partial_ev, 0), ev(unknown_ev, 60)])
        fs = self.mod.findings(self.ed)
        self.assertEqual(len(fs), 2)
        by_out = {f["outcome"]: f for f in fs}
        self.assertIn("partial", by_out)
        self.assertIn("unknown", by_out)
        for out, f in by_out.items():
            self.assertIn("attempted", f["title"])
            self.assertIn(f"outcome {out}", f["title"])
            self.assertEqual(f["severity"], "low")
            self.assertTrue(incident._is_unconfirmed_attempt({"f": f}))
        _, rels = self.mod.facts(self.ed)
        self.assertEqual(rels, [])

    def test_authz_denials_grouped_by_episode_and_never_duplicated_as_change(self):
        ecs_deny = {
            "@timestamp": "2026-12-21T09:00:00Z",
            "event": {"kind": "event", "category": ["iam"], "action": "role.assign", "outcome": "failure",
                      "reason": "forbidden"},
            "user": {"name": "bob@example.net"},
            "source": {"ip": "198.51.100.30"},
            "service": {"name": "corp.admin"},
            "error": {"message": "permission denied"},
        }
        # 3 views of the same ECS denial + 2 more denials 60s and 120s later -> 1 episode with count=3 (high)
        log_deny_2 = "2026-12-21 09:01:00,000 ERROR [http-1] corp.admin: Access denied for user=bob@example.net IP=198.51.100.30"
        log_deny_3 = "2026-12-21 09:02:00,000 WARN [http-2] corp.admin: Forbidden action by user=bob@example.net IP=198.51.100.30"
        # A 4th denial > 1 hour later splits into a second episode
        log_deny_late = "2026-12-21 10:30:00,000 ERROR [http-3] corp.admin: Unauthorized request by user=bob@example.net IP=198.51.100.30"
        rows = [ev(ecs_deny, 0, form=f) for f in FORMS] + [
            ev(log_deny_2, 60),
            ev(log_deny_3, 120),
            ev(log_deny_late, 5400),
        ]
        self.pull(rows)
        fs = self.mod.findings(self.ed)
        self.assertEqual(len(fs), 2, fs)
        self.assertTrue(all(f["rule"] == "app_audit.authz_deny" for f in fs))
        self.assertEqual(fs[0]["count"], 3)
        self.assertEqual(fs[0]["severity"], "high")
        self.assertEqual(fs[0]["outcome"], "failure")
        self.assertEqual(fs[1]["count"], 1)
        self.assertEqual(fs[1]["outcome"], "failure")
        _, rels = self.mod.facts(self.ed)
        self.assertEqual(rels, [])

    def test_error_burst_threshold_dedup_and_fatal_escalation(self):
        # 4 errors (below threshold 5) in corp.quiet -> NO error burst
        quiet = [
            ev(f"2026-12-21 09:00:0{i},000 ERROR [w-{i}] corp.quiet: Transient TimeoutError #{i}", i * 10)
            for i in range(4)
        ]
        # 5 distinct errors in corp.worker (first one duplicated across all 3 forms -> must still count as 5, not 7!)
        first_err = "2026-12-21 09:00:00,000 ERROR [w-0] corp.worker: Database ConnectionError #0"
        burst = [ev(first_err, 0, form=f) for f in FORMS] + [
            ev(f"2026-12-21 09:00:{i*10:02d},000 {'FATAL' if i == 4 else 'ERROR'} [w-{i}] corp.worker: "
               f"Database ConnectionError #{i} password=SuperSecretVal99", i * 10)
            for i in range(1, 5)
        ]
        self.pull(quiet + burst)
        fs = self.mod.findings(self.ed)
        self.assertEqual(len(fs), 1, fs)
        f = fs[0]
        self.assertEqual(f["rule"], "app_audit.error_burst")
        self.assertEqual(f["count"], 5)
        self.assertEqual(f["severity"], "high")  # FATAL present
        self.assertEqual(f["outcome"], "failure")
        self.assertIn("ConnectionError", f["detail"])
        # Secret masking in stored observations and findings
        con = sqlite3.connect(str(self.ed / "mapper.db"))
        try:
            stored = " ".join(r[0] for r in con.execute("SELECT body FROM an_obs WHERE analyzer='app_audit'"))
        finally:
            con.close()
        self.assertNotIn("SuperSecretVal99", stored + json.dumps(fs))

    def test_incident_report_integration_non_command_and_never_probable_entry(self):
        deny = {
            "@timestamp": "2026-12-21T09:00:00Z",
            "event": {"kind": "event", "category": ["iam"], "action": "policy.update", "outcome": "failure"},
            "user": {"name": "alice@example.net"},
            "source": {"ip": "198.51.100.40"},
            "service": {"name": "corp.admin"},
            "error": {"message": "permission denied"},
        }
        change = {
            "@timestamp": "2026-12-21T09:05:00Z",
            "event": {"kind": "event", "category": ["configuration"], "action": "config.update", "outcome": "success"},
            "user": {"name": "alice@example.net"},
            "source": {"ip": "198.51.100.40"},
            "service": {"name": "corp.admin"},
            "resource": {"name": "retention-policy"},
        }
        self.pull([ev(deny, 0), ev(change, 300)])
        md = self.report_md(seed="alice@example.net")
        self.assertIn("- **Coverage: app_audit**: complete", md)
        self.assertIn("config.update", md)
        self.assertNotIn("probable entry point", md.lower())
        self.assertNotIn("commands ran", md.lower().split("not established")[0])

    def test_issue_196_opaque_resource_pseudonymised_in_digest_report_and_fallback(self):
        from unittest import mock
        from voyager.analyzers.incident import workspace as ws_mod
        from voyager.sources import digest, digest_inputs, github

        marker = "quorumpayrollledger"
        comp_marker = "quorumadminsvc"
        rec = {
            "@timestamp": "2026-12-21T09:05:00Z",
            "event": {"kind": "event", "category": ["configuration"], "action": "config.update", "outcome": "success"},
            "user": {"name": "alice@example.net"},
            "source": {"ip": "198.51.100.40"},
            "service": {"name": comp_marker},
            "resource": {"name": marker},
        }
        self.pull([ev(rec, 300)])
        (self.ed / "case.json").write_text(
            json.dumps({"seeds": [{"value": "alice@example.net", "slug": "k"}]}),
            encoding="utf-8",
        )
        # Local report preserves real resource name
        local_md = self.report_md(seed="alice@example.net")
        self.assertIn(marker, local_md)

        # Published pipeline: RawSink -> incident.prepare -> snapshot -> parts_of -> published_parts
        res, model, _, _ = incident.prepare(self.ed)
        snap = ws_mod.snapshot(res, model, ed=self.ed)
        parts = digest_inputs.parts_of(self.ed, res, model, snap)
        self.assertIsNotNone(parts)
        parts["generation"] = "gen-test"

        def fake_ps(kind, name):
            return f"{'ix' if kind == 'index' else 'st'}-test0001"

        with mock.patch.object(digest_inputs, "published_parts", return_value=(parts, "none")):
            body = digest.build(
                self.ed, fake_ps, "inv-0123456789",
                report={"file": (incident.REPORT_VERSION, True, None), "commit": "abcdef1"},
            )
        self.assertIsNotNone(body)
        pub_md = digest.report_markdown(body, "inv-0123456789")
        pub_html = digest.report_html(pub_md)

        class _FailFilesGH:
            repo = "owner/shapes"

            def put_file(self, *a, **kw):
                raise github.PostError("auth")

        fallback_body, _ = github.publish_investigation(_FailFilesGH(), "inv-0123456789", body)
        for label, text in (
            ("digest.build", body),
            ("report_markdown", pub_md),
            ("report_html", pub_html),
            ("fallback_issue", fallback_body),
        ):
            self.assertNotIn(marker, text.lower(), f"opaque resource leaked in {label}")
            self.assertNotIn(comp_marker, text.lower(), f"opaque component leaked in {label}")
        self.assertIn("RESOURCE_", pub_md)

    def test_issue_197_operation_without_outcome_is_unknown_and_denial_prose_overrides(self):
        # _op_audit with OPERATION_TYPE="UPDATE" supplies NO outcome -> must stay unknown with no modified edge
        op_upd = (
            'OPERATION_TYPE="UPDATE" OPERATION_USER="alice@example.net" '
            'OPERATION_TIMESTAMP="2026-12-21T09:10:00Z" TABLE_NAME="billing_rules" RECORD_KEY="42"'
        )
        # Action with explicit denial prose but no explicit outcome="failure" -> must become app_authz_deny
        semi_deny = "2026-12-21T09:11:00Z 198.51.100.41 /api/admin bob@example.net portal;policy.update;permission denied for tenant"
        self.pull([ev(op_upd, 600), ev(semi_deny, 660)])
        fs = self.mod.findings(self.ed)
        self.assertEqual(len(fs), 2, fs)
        upd = next(f for f in fs if f["rule"] == "app_audit.change")
        den = next(f for f in fs if f["rule"] == "app_audit.authz_deny")
        self.assertEqual(upd["outcome"], "unknown")
        self.assertEqual(upd["severity"], "low")
        self.assertEqual(den["outcome"], "failure")
        _, rels = self.mod.facts(self.ed)
        self.assertEqual([r for r in rels if r["kind"] == "modified"], [], rels)

    def test_issue_198_successful_download_skipped_and_export_has_no_modified_edge(self):
        dl = {
            "@timestamp": "2026-12-21T09:15:00Z",
            "event": {"kind": "event", "category": ["file"], "action": "download", "outcome": "success"},
            "user": {"name": "alice@example.net"},
            "source": {"ip": "198.51.100.42"},
            "service": {"name": "corp.files"},
            "resource": {"name": "quarterly-summary"},
        }
        exp = {
            "@timestamp": "2026-12-21T09:16:00Z",
            "event": {"kind": "event", "category": ["database"], "action": "bulk.export", "outcome": "success"},
            "user": {"name": "alice@example.net"},
            "source": {"ip": "198.51.100.42"},
            "service": {"name": "corp.reports"},
            "resource": {"name": "customer-directory"},
        }
        self.pull([ev(dl, 900), ev(exp, 960)])
        fs = self.mod.findings(self.ed)
        self.assertEqual(len(fs), 1, fs)
        self.assertEqual(fs[0]["rule"], "app_audit.change")
        self.assertEqual(fs[0]["outcome"], "success")
        self.assertEqual(fs[0]["severity"], "high")
        self.assertIn("bulk.export", fs[0]["title"])
        _, rels = self.mod.facts(self.ed)
        self.assertEqual([r for r in rels if r["kind"] == "modified"], [], rels)

    def test_issue_204_prefilter_admits_reversed_multiline_json_and_otel_error2(self):
        # 1) Multiline JSON change envelope where "change" precedes "object_id" (all 3 views!)
        multi_rev = json.dumps({
            "change": {"role": "admin"},
            "record": {"name": "policy-a"},
            "request_id": "11111111-2222-3333-4444-555555555555",
            "object_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "_time": T0 + 10,
            "user": "alice@example.net",
            "message": "updated role",
        }, indent=2)
        # 2) 5 OTel JSON records with severityText="ERROR2" (no bare ERROR word boundary)
        otel_errs = [
            ev({
                "timeUnixNano": str(int((T0 + 20 + i) * 1e9)),
                "severityText": "ERROR2",
                "body": f"upstream timeout #{i}",
                "traceId": f"0123456789abcdef0123456789abcde{i}",
                "resource": {"service.name": "corp.otel"},
            }, 20 + i)
            for i in range(5)
        ]
        self.pull([ev(multi_rev, 10, form=f) for f in FORMS] + otel_errs)
        fs = self.mod.findings(self.ed)
        rules = [f["rule"] for f in fs]
        self.assertIn("app_audit.change", rules, fs)
        self.assertIn("app_audit.error_burst", rules, fs)
        chg = next(f for f in fs if f["rule"] == "app_audit.change")
        self.assertEqual(len(chg["proof"][0]["records"]), 3)

    def test_issue_210_app_family_size_ratchet(self):
        from voyager import families
        app_path = Path(__file__).resolve().parents[1] / "voyager" / "families" / "app.py"
        self.assertLessEqual(app_path.stat().st_size, 56959, "voyager/families/app.py exceeds size ratchet")
        self.assertEqual(families.get("app").version, 26)

    def test_r2_issue_196_numeric_short_resource_and_custom_action_pseudonymised(self):
        from unittest import mock
        from voyager.analyzers.incident import workspace as ws_mod
        from voyager.sources import digest, digest_inputs, github

        num_res = "84729103"
        short_res = "qx"
        custom_act = "zephyrvendor.config.update"
        r1 = {
            "@timestamp": "2026-12-21T09:05:00Z",
            "event": {"kind": "event", "category": ["configuration"], "action": custom_act, "outcome": "success"},
            "user": {"name": "alice@example.net"},
            "source": {"ip": "198.51.100.40"},
            "service": {"name": "corp.admin"},
            "resource": {"name": num_res},
        }
        r2 = {
            "@timestamp": "2026-12-21T09:06:00Z",
            "event": {"kind": "event", "category": ["configuration"], "action": "policy.update", "outcome": "success"},
            "user": {"name": "alice@example.net"},
            "source": {"ip": "198.51.100.40"},
            "service": {"name": "corp.admin"},
            "resource": {"name": short_res},
        }
        self.pull([ev(r1, 300), ev(r2, 360)])
        (self.ed / "case.json").write_text(
            json.dumps({"seeds": [{"value": "alice@example.net", "slug": "k"}]}),
            encoding="utf-8",
        )
        local_md = self.report_md(seed="alice@example.net")
        for v in (num_res, short_res, custom_act):
            self.assertIn(v, local_md)

        res, model, _, _ = incident.prepare(self.ed)
        snap = ws_mod.snapshot(res, model, ed=self.ed)
        parts = digest_inputs.parts_of(self.ed, res, model, snap)
        self.assertIsNotNone(parts)
        parts["generation"] = "gen-r2"

        with mock.patch.object(digest_inputs, "published_parts", return_value=(parts, "none")):
            body = digest.build(
                self.ed, lambda k, n: f"{'ix' if k == 'index' else 'st'}-r20001", "inv-0123456789",
                report={"file": (incident.REPORT_VERSION, True, None), "commit": "abcdef1"},
            )
        pub_md = digest.report_markdown(body, "inv-0123456789")
        pub_html = digest.report_html(pub_md)

        class _FailFilesGH:
            repo = "owner/shapes"

            def put_file(self, *a, **kw):
                raise github.PostError("auth")

        fb = github.publish_investigation(_FailFilesGH(), "inv-0123456789", body)
        fallback_body = fb[0]
        for label, text in (("digest", body), ("md", pub_md), ("html", pub_html), ("fallback", fallback_body)):
            self.assertNotIn(num_res, text, f"8-digit resource leaked in {label}")
            self.assertNotIn(custom_act, text.lower(), f"custom action leaked in {label}")
            self.assertNotRegex(text, rf"(?<![A-Za-z0-9]){short_res}(?![A-Za-z0-9])", f"2-letter resource leaked in {label}")
        self.assertIn("{RESOURCE_", pub_md)
        self.assertIn("{ACTION_", pub_md)
        # Counts and ordinary prose must stay intact
        self.assertIn("2 episodes", pub_md)

    def test_r2_issue_204_prefilter_admits_quoted_otel_pino_and_numeric_syslog_severity(self):
        # 1) Quoted severityNumber "17" (OTel ERROR) — no word cue in body
        q_otel = [
            ev({
                "timeUnixNano": str(int((T0 + i) * 1e9)),
                "severityNumber": "17",
                "body": f"upstream timeout #{i}",
                "traceId": f"0123456789abcdef0123456789abcde{i}",
                "resource": {"service.name": "corp.qotel"},
            }, i)
            for i in range(5)
        ]
        # 2) Quoted level "50" (Pino ERROR) — no word cue in msg
        q_pino = [
            ev({
                "time": int((T0 + 20 + i) * 1000),
                "pid": 1234,
                "hostname": "app01.example.net",
                "name": "corp.qpino",
                "level": "50",
                "msg": f"upstream timeout #{i}",
            }, 20 + i)
            for i in range(5)
        ]
        # 3) Numeric severity 3 (RFC 5424 syslog ERROR) — no word cue in message
        n_sys = [
            ev({
                "timestamp": f"2026-12-21T09:01:{i:02d}Z",
                "logger": "corp.nsys",
                "severity": 3,
                "message": f"upstream timeout #{i}",
            }, 60 + i)
            for i in range(5)
        ]
        for label, batch in (("q_otel", q_otel), ("q_pino", q_pino), ("n_sys", n_sys)):
            self.assertTrue(self.mod.may_keep(batch[0]["_raw"]), f"may_keep rejected {label}")
        self.pull(q_otel + q_pino + n_sys)
        fs = [f for f in self.mod.findings(self.ed) if f["rule"] == "app_audit.error_burst"]
        self.assertEqual(len(fs), 3, fs)

    def test_r3_issue_196_linked_pair_masks_what_happened_across_all_outputs(self):
        from unittest import mock
        from voyager.analyzers.incident import workspace as ws_mod
        from voyager.sources import digest, digest_inputs, github

        num_res = "84729103"
        short_res = "qx"
        custom_act = "zephyrvendor.config.update"
        r1 = {
            "@timestamp": "2026-12-21T09:05:00Z",
            "event": {"kind": "event", "category": ["configuration"], "action": custom_act, "outcome": "success"},
            "user": {"name": "alice@example.net"},
            "source": {"ip": "198.51.100.40"},
            "service": {"name": "corp.admin"},
            "resource": {"name": num_res},
        }
        r2 = {
            "@timestamp": "2026-12-21T09:06:00Z",
            "event": {"kind": "event", "category": ["configuration"], "action": "policy.update", "outcome": "success"},
            "user": {"name": "alice@example.net"},
            "source": {"ip": "198.51.100.40"},
            "service": {"name": "corp.policy"},
            "resource": {"name": short_res},
        }
        # Two different sources sharing IP 198.51.100.40 -> forms a linked pair in What happened!
        self.pull([ev(r1, 300, st="corp:app1")], folder="a1", st="corp:app1")
        self.pull([ev(r2, 360, st="corp:app2")], folder="a2", st="corp:app2")
        (self.ed / "case.json").write_text(
            json.dumps({"seeds": [{"value": "alice@example.net", "slug": "k"}]}),
            encoding="utf-8",
        )
        local_md = self.report_md(seed="alice@example.net")
        for v in (num_res, short_res, custom_act):
            self.assertIn(v, local_md)

        res, model, _, _ = incident.prepare(self.ed)
        snap = ws_mod.snapshot(res, model, ed=self.ed)
        # Confirm local res['what_happened'] has the linked story with real names before publication
        self.assertIn(num_res, res.get("what_happened", ""))
        parts = digest_inputs.parts_of(self.ed, res, model, snap)
        self.assertIsNotNone(parts)
        # Local res['what_happened'] must remain untouched after parts_of
        self.assertIn(num_res, res.get("what_happened", ""))
        parts["generation"] = "gen-r3-linked"

        with mock.patch.object(digest_inputs, "published_parts", return_value=(parts, "none")):
            body = digest.build(
                self.ed, lambda k, n: f"{'ix' if k == 'index' else 'st'}-{abs(hash(n)) % 99999:05d}",
                "inv-0123456789",
                report={"file": (incident.REPORT_VERSION, True, None), "commit": "abcdef1"},
            )
        pub_md = digest.report_markdown(body, "inv-0123456789")
        pub_html = digest.report_html(pub_md)

        class _OkFilesGH:
            repo = "owner/shapes"

            def put_file(self, *a, **kw):
                return "0" * 40

        class _FailFilesGH:
            repo = "owner/shapes"

            def put_file(self, *a, **kw):
                raise github.PostError("auth")

        short_body = github.publish_investigation(_OkFilesGH(), "inv-0123456789", body)[0]
        fallback_body = github.publish_investigation(_FailFilesGH(), "inv-0123456789", body)[0]

        for label, text in (
            ("digest", body), ("md", pub_md), ("html", pub_html),
            ("short_issue", short_body), ("fallback_issue", fallback_body),
        ):
            self.assertNotIn(num_res, text, f"8-digit resource leaked in {label}")
            self.assertNotIn(custom_act, text.lower(), f"custom action leaked in {label}")
            self.assertNotRegex(text, rf"(?<![A-Za-z0-9]){short_res}(?![A-Za-z0-9])", f"2-letter resource leaked in {label}")

    def test_r3_issue_218_shared_hit_inside_step_no_typeerror(self):
        from voyager.analyzers.incident import episodes as ep_mod
        from voyager.sources import digest_inputs

        f1 = {
            "id": "m1", "cat": "app_audit", "module": "app_audit", "sev": "high",
            "rule": "app_audit.change", "idx": "main", "st": "corp:app1", "source": "main · corp:app1",
            "value": "", "t0": T0, "t1": T0, "count": 1, "hits": [0],
            "accounts": ["alice@example.net"], "addresses": ["198.51.100.40"], "hosts": ["app01.example.net"],
            "related": [], "detections": [], "time_kind": "point", "criterion": "audit",
            "title": "alice@example.net ran custom.op on 99887766",
            "title_parts": [("account", "alice@example.net"), ("text", " ran "), ("action", "custom.op"),
                            ("text", " on "), ("resource", "99887766")],
            "detail": "object 99887766", "detail_parts": [("text", "object "), ("resource", "99887766")],
        }
        f2 = {
            **f1, "id": "m2", "rule": "app_audit.authz_deny",
            "title": "alice@example.net denied custom.op2 on qz",
            "title_parts": [("account", "alice@example.net"), ("text", " denied "), ("action", "custom.op2"),
                            ("text", " on "), ("resource", "qz")],
            "detail": "object qz", "detail_parts": [("text", "object "), ("resource", "qz")],
        }
        res = {"findings": [f1, f2], "hits": [{"t": T0, "raw": "x", "host": "app01.example.net"}],
               "windows": {}, "series": {}, "period": (T0, T0 + 60), "logons": {"rows": []}}
        s1 = {"f": f1, "phase": "account", "hosts": ["app01.example.net"], "ents": {("account", "alice@example.net"): "alice@example.net"},
              "patterns": [], "events": [], "hits": [0]}
        s2 = {**s1, "f": f2, "phase": "probing"}
        model = {"steps": [s1, s2], "context": [], "keys": ["alice@example.net"], "creds": [], "cred_labels": {}}
        model["episodes"] = ep_mod.build(res, model)
        # Confirm episodes.build nested s2 inside e1['inside'] with no 'same' key
        self.assertTrue(any(e.get("inside") and "same" not in e for e in model["episodes"]["all"]))
        pub_res, pub_model, _ = digest_inputs._publish_view(res, model)
        self.assertNotIn("99887766", pub_res["findings"][0]["title"])
        self.assertNotIn("qz", pub_res["findings"][1]["title"])
        # Nested inside step must also be projected
        e0 = pub_model["episodes"]["all"][0]
        self.assertNotIn("qz", e0["inside"][0]["f"]["title"])
        # Original local steps remain unchanged
        self.assertIn("99887766", f1["title"])
        self.assertIn("qz", f2["title"])

    def test_r3_issue_219_320_alternating_updates_no_recursion_error(self):
        from datetime import datetime, timezone
        from unittest import mock
        from voyager.analyzers.incident import workspace as ws_mod
        from voyager.sources import digest, digest_inputs

        batch1, batch2 = [], []
        for i in range(320):
            dt = i * 65
            ts_iso = datetime.fromtimestamp(T0 + dt, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            rec = {
                "@timestamp": ts_iso,
                "event": {"kind": "event", "category": ["configuration"],
                          "action": "customact.update", "outcome": "success"},
                "user": {"name": "alice@example.net"},
                "source": {"ip": "198.51.100.40"},
                "service": {"name": f"corp.svc{i % 2}"},
                "resource": {"name": f"9000{i:04d}"},
            }
            if i % 2 == 0:
                batch1.append(ev(rec, dt, st="corp:alt1"))
            else:
                batch2.append(ev(rec, dt, st="corp:alt2"))
        self.pull(batch1, folder="alt1", st="corp:alt1")
        self.pull(batch2, folder="alt2", st="corp:alt2")
        (self.ed / "case.json").write_text(
            json.dumps({"seeds": [{"value": "alice@example.net", "slug": "k"}]}),
            encoding="utf-8",
        )
        res, model, _, _ = incident.prepare(self.ed)
        snap = ws_mod.snapshot(res, model, ed=self.ed)
        parts = digest_inputs.parts_of(self.ed, res, model, snap)
        self.assertIsNotNone(parts, "parts_of failed (likely RecursionError on 320-link chain)")
        parts["generation"] = "gen-r3-320"
        with mock.patch.object(digest_inputs, "published_parts", return_value=(parts, "none")):
            body = digest.build(
                self.ed, lambda k, n: f"{'ix' if k == 'index' else 'st'}-{abs(hash(n)) % 99999:05d}",
                "inv-0123456789",
                report={"file": (incident.REPORT_VERSION, True, None), "commit": "abcdef1"},
            )
        self.assertIsNotNone(body)
        self.assertNotIn("90000000", body)
        self.assertNotIn("90000319", body)
        self.assertNotIn("customact.update", body.lower())


if __name__ == "__main__":
    unittest.main()
