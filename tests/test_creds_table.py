"""Release 13.1 (L1-L5): credentials the reader can check. Every credential value the report masks gets a verdict
and its reason; the report's "Credentials found" section lists each value (in clear when it is in clear) with its
shape, account, field, disclosure, sources, hosts, times and the workbook rows of its raw events; values that are not
in clear make no "Credential in clear" step; the digest carries placeholders and shapes, never a value or an account.
Invented fixtures only (documentation addresses, example domains)."""
import json
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from test_anomalies import iso  # noqa: E402

CLEAR = "Zq7!mPw2xL"
ACCOUNT = "svc_backup"
HMAC = "hmac-sha256:" + "9f2c" * 16
HMAC_USER = "hmac-sha256:" + "ab12" * 16
KEYID = "AKIAIOSFODNN7EXAMPLE"
CURL = f"job runner: curl -s -u EXAMPLE\\{ACCOUNT}:{CLEAR} https://files.example/upload"
AUDIT = (f'audit {{"request":{{"data":{{"password":"{HMAC}","username":"{HMAC_USER}"}}}},'
         f'"db_password":"********"}}')
KEYLINE = f"deploy used key {KEYID} for the upload"


def section(md, head):
    a = md.find(f"## {head}")
    if a < 0:
        return ""
    b = md.find("\n## ", a + 1)
    return md[a:b if b > 0 else len(md)]


def finding(i, hits, t0=100, rule="leak.secret", title="Credential in clear"):
    return {"id": f"d{i}", "rule": rule, "cat": "leak", "title": title, "source": "os · shell", "idx": "os",
            "st": "shell", "t0": t0, "t1": t0 + 60, "count": len(hits), "sev": "medium", "criterion": "",
            "detail": "", "hits": hits}


def case():
    return {"period": [0, 10_000],
            "hits": [{"t": 100, "host": "web-01", "raw": CURL, "idx": "os", "st": "shell"},
                     {"t": 200, "host": "vault-1", "raw": AUDIT, "idx": "os", "st": "shell"},
                     {"t": 300, "host": "web-01", "raw": KEYLINE, "idx": "os", "st": "shell"}],
            "findings": [finding(1, [0], 100), finding(2, [1], 200), finding(3, [2], 300)]}


class VerdictTest(unittest.TestCase):
    def test_verdicts(self):
        from voyager.analyzers.incident import creds
        for value, want in ((CLEAR, "in clear"), (HMAC, "hashed"), ("$2b$12$" + "a" * 53, "hashed"),
                            ("{SSHA}c2VjcmV0c2FsdA==", "hashed"), ("********", "redacted"), ("REDACTED", "redacted"),
                            ("${DB_PASS}", "placeholder"), ("%DB_PASS%", "placeholder"), ("%s", "placeholder"),
                            (KEYID, "key ID"),
                            ("d41d8cd98f00b204e9800998ecf8427e", "hashed"),
                            ("1B2M2Y8AsgTpgAmY7PhCfg==", "hashed"),
                            ("2jmj7l5rSw0yVb/vlWAYkK/YBwk=", "hashed"),
                            ("00000000-0000-0000-0000-000000000000", "token")):
            with self.subTest(value):
                verdict, why = creds.verdict(value)
                self.assertEqual(verdict, want)
                self.assertTrue(why)

    def test_real_passwords_are_not_taken_for_references_or_hashes(self):
        # review of 13.1: "$Summer2024" read as a variable and "md5-Secret123" as a digest would hide a leak (L3)
        from voyager.analyzers.incident import creds
        for value in ("$Summer2024", "md5-Secret123", ":admin2024", "xX#x9"):
            with self.subTest(value):
                self.assertEqual(creds.verdict(value)[0], "in clear")
        for value, want in (("$DB_PASS", "placeholder"), ("sha256:" + "ab" * 32, "hashed"), ("xxxx", "redacted")):
            with self.subTest(value):
                self.assertEqual(creds.verdict(value)[0], want)

    def test_shape(self):
        from voyager.analyzers.incident import creds
        self.assertEqual(creds.shape(CLEAR), "10 characters: lower, upper, digits, symbols")
        self.assertEqual(creds.shape("abc"), "3 characters: lower")

    def test_collect_names_the_account_of_a_command(self):
        from voyager.analyzers.incident import creds
        got = creds.collect(CURL)
        self.assertEqual([(c["value"], c["account"]) for c in got], [(CLEAR, f"EXAMPLE\\{ACCOUNT}")])
        self.assertEqual(got[0]["field"], "-u option")

    def test_a_hashed_user_field_names_no_account(self):
        from voyager.analyzers.incident import creds
        got = creds.collect(AUDIT)
        self.assertIn(HMAC, [c["value"] for c in got])
        self.assertIn("********", [c["value"] for c in got])
        self.assertFalse([c for c in got if c["account"].lower().startswith("hmac")])
        self.assertTrue(all(creds.verdict(c["value"])[0] != "in clear" for c in got))

    def test_escaped_json_headers_backticks_and_backslashes_are_rejected(self):
        """Issue #1 regression: escaped HTTP headers (console\\r\\nx-forwarded-port), backtick keywords (pass`),
        and multi-escaped JSON backslashes (\\\\\\\\\\\\\\) must never become accounts or clear-text passwords."""
        from voyager.analyzers.incident import creds
        # 1. JSON-escaped HTTP headers: user: console\r\nx-forwarded-port: 443
        raw_hdr = r'{"headers":"user: console\r\nx-forwarded-port:443\r\npassword: MyRealPass1\r\nx-other:foo"}'
        got_hdr = creds.collect(raw_hdr)
        self.assertEqual([(c["value"], c["account"]) for c in got_hdr], [("MyRealPass1", "console")])
        # 2. Escaped JSON backslashes: "user": "\\\\\\\"..." / "password": "\\\\\\\"..."
        raw_bs = r'{"user":"\\\\\\\"x","password":"\\\\\\\"y","api_key":"RealSecret99\""}'
        got_bs = creds.collect(raw_bs)
        self.assertEqual([(c["value"], c["account"]) for c in got_bs], [("RealSecret99", "")])
        # 3. Backtick/SQL keyword as user field: user=pass`
        raw_bt = "sql query user=pass` and db_password=ValidPass77"
        got_bt = creds.collect(raw_bt)
        self.assertEqual([(c["value"], c["account"]) for c in got_bt], [("ValidPass77", "")])
        # 4. Pure punctuation/backslashes and null/bool literals are never "in clear"
        for bad in (r"\\\\\\", r"\\\"", "null", "false", "true", "none", "------", "{}"):
            with self.subTest(bad):
                self.assertEqual(creds.verdict(bad)[0], creds.PLACEHOLDER)
        # 5. Valid Windows domain accounts (single or JSON-escaped double backslash) stay intact
        self.assertEqual(creds._clean_account(r"CORP\\jdoe"), r"CORP\jdoe")
        self.assertEqual(creds._clean_account(r"console\r\nx-forwarded-port"), "console")
        self.assertEqual(creds._clean_account("pass`"), "")
        self.assertEqual(creds._clean_account(r"\\\\\\"), "")

    def test_auth_schemes_pipe_tokens_and_plain_words_are_never_auto_searched(self):
        """Issue #1 (#7657862169) regression: ApiKey, |passin, program, and |ELDAP|ERR|Exception|ENDDEC
        must never be classified as clear passwords or auto-searched as credential seeds."""
        from voyager import cred_seeds
        from voyager.analyzers.incident import creds
        for bad in ("ApiKey", "Bearer", "Basic", "|passin", "|ELDAP|ERR|Exception|ENDDEC",
                    "CLD4-HMAC-SHA256", "CLD4-ECDSA-P256-SHA256", "HMAC-SHA256", "SCRAM-SHA-256", "DPoP",
                    "Credential=AKIAIOSFODNN7EXAMPLE/20261212/eu-west-1/obj/cld4_request"):
            with self.subTest(bad):
                self.assertEqual(creds.verdict(bad)[0], creds.PLACEHOLDER)
                self.assertTrue(creds.is_noise_placeholder(bad))
                self.assertFalse(cred_seeds.is_password(bad))
        # Signed-request Authorization header must never emit auth scheme or Credential=... as clear passwords
        signed_hdr = ("Authorization: CLD4-HMAC-SHA256 "
                      "Credential=AKIAIOSFODNN7EXAMPLE/20261212/eu-west-1/obj/cld4_request, "
                      "SignedHeaders=host;x-cld-date, Signature=abcdef0123456789")
        self.assertEqual([c["value"] for c in creds.collect(signed_hdr)
                          if creds.verdict(c["value"])[0] == creds.CLEAR], [])
        # Release 18.11 / 18.12 / 18.15: NOT_LOGGING_PARAMETER, os.getenv(...), os.environ[, resource URIs, Credential=, & wildcards
        for bad_const in ("NOT_LOGGING_PARAMETER", "DO_NOT_LOG", "VALUE_REDACTED",
                          "os.getenv", "os.environ[", "process.env.DB_PASS",
                          "cld:iam::123456789012:user/svc-demo",
                          "res:cld:iam::123456789012:user/svc-demo",
                          "Credential=AKIAIOSFODNN7EXAMPLE",
                          "Credential=AKIAIOSFODNN7EXAMPLE%2F20261212%2Feu-west-1%2Fobj%2Fcld4_request",
                          "hvs.*`", "hvs.*", "hvs\\..*", "AKIA*", "pass*"):
            with self.subTest(bad_const):
                self.assertEqual(creds.verdict(bad_const)[0], creds.PLACEHOLDER)
                self.assertTrue(creds.is_noise_placeholder(bad_const))
                self.assertFalse(cred_seeds.is_password(bad_const))
        # Real mixed passwords ending in '*' or '?' must NOT be treated as wildcards
        for good_star in ("Winter2026*", "P@ssword1?"):
            with self.subTest(good_star):
                self.assertEqual(creds.verdict(good_star)[0], creds.CLEAR)
                self.assertFalse(creds.is_noise_placeholder(good_star))
                self.assertTrue(cred_seeds.is_password(good_star))
        self.assertEqual(creds._clean_account("os.getenv"), "")
        self.assertEqual(creds._clean_account("NOT_LOGGING_PARAMETER"), "")
        # Code calls/subscripts & cloud resource URI user fields yield no clear passwords
        code_log = 'connect(user=os.getenv("DB_USER"), password=os.environ["DB_PASS"])'
        self.assertEqual([c for c in creds.collect(code_log) if not creds.is_noise_placeholder(c["value"])], [])
        self.assertEqual(creds._account_near(code_log), "")
        uri_log = '{"user": "res:cld:iam::123456789012:user/svc-demo"}'
        self.assertEqual([c for c in creds.collect(uri_log) if not creds.is_noise_placeholder(c["value"])], [])
        # Structured identity fields attach to real passwords
        win_log = f'TargetUserName=svc_deploy password={CLEAR} ok'
        got_win = creds.collect(win_log)
        self.assertEqual([(c["value"], c["account"]) for c in got_win], [(CLEAR, "svc_deploy")])
        # Ephemeral session token inside JSON-escaped \u0026 presigned URL stops at \u0026 and is classified as Session Token (not clear!)
        sess_tok = "IQoJb3JpZ2luEXAMPLETOKEN0123456789abcdefghijklmnopqrstuvwxyzABCDEFGH"
        sess_log = (f'{{"url":"wss://msg.eu-west-1.cloud.example/v1/data-channel?X-Cld-Security-Token={sess_tok}'
                    r'\u0026X-Cld-Credential=ASIA123/20261116/eu-west-1/msg/cld4_request\u0026X-Cld-Expires=60'
                    r'\u0026X-Cld-Signature=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}}')
        got_sess = creds.collect(sess_log)
        self.assertTrue(any(c["value"] == sess_tok for c in got_sess))
        self.assertFalse(any(r"\u0026" in c["value"] for c in got_sess))
        self.assertEqual(creds.verdict(sess_tok)[0], creds.TOKEN)
        self.assertEqual(creds.cred_type(sess_tok, ["X-Cld-Security-Token"], creds.TOKEN), "Session Token")
        self.assertFalse(cred_seeds.is_password(sess_tok))
        self.assertEqual(creds.cred_type(CLEAR, ["password field"], creds.CLEAR), "Password")
        self.assertEqual(creds.cred_type("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig", ["Authorization header"], creds.TOKEN), "JWT")
        self.assertEqual(creds.cred_type(KEYID, ["access key ID"], creds.KEY_ID), "API Key ID")
        # Plain single-case English dictionary words like "program" must never auto-pivot or enter Credentials found
        for word in ("program", "service", "failed", "Password", "EXCEPTION"):
            with self.subTest(word):
                self.assertEqual(creds.verdict(word)[0], creds.PLACEHOLDER)
                self.assertTrue(creds.is_noise_placeholder(word))
                self.assertFalse(cred_seeds.is_password(word))
        # Plain-word account names like "jdoe" and "console" remain valid when evaluated for_account=True
        for acct in ("jdoe", "console", "administrator"):
            with self.subTest(acct):
                self.assertEqual(creds.verdict(acct, for_account=True)[0], creds.CLEAR)
                self.assertEqual(creds._clean_account(acct), acct)
        # Verifiable redactions/hashes/placeholders/key IDs are NOT noise
        for keep in ("********", "REDACTED", "${DB_PASS}", HMAC, KEYID, CLEAR):
            with self.subTest(keep):
                self.assertFalse(creds.is_noise_placeholder(keep))
        # Authorization: ApiKey <masked> skips ApiKey scheme word; pipe-delimited logs stop before '|'
        self.assertEqual([c["value"] for c in creds.collect("Authorization: ApiKey ********")
                          if creds.verdict(c["value"])[0] == creds.CLEAR], [])
        self.assertEqual([c["value"] for c in creds.collect("log pass=|ELDAP|ERR|Exception|ENDDEC|done")
                          if creds.verdict(c["value"])[0] == creds.CLEAR], [])
        # Real passwords (mixed classes / passphrases) still qualify
        for good in ("S3cretValue1", "Zq7!mPw2xL", "correct-horse-battery-staple"):
            with self.subTest(good):
                self.assertTrue(cred_seeds.is_password(good))

    def test_plain_word_program_excluded_and_unnamed_cred_rows_deduplicated(self):
        """Release 18.4: plain English words like 'program' never appear in Credentials found (not once, not twice),
        and a real clear password seen once with an account and once without merges into ONE named row."""
        from voyager.analyzers import incident
        res = {
            "period": [0, 10_000],
            "hits": [
                {"t": 100, "host": "web-01", "raw": "auth user=jdoe password=program ok", "idx": "os", "st": "app"},
                {"t": 110, "host": "web-02", "raw": "cfg password=program mode=1", "idx": "os", "st": "app"},
                {"t": 200, "host": "web-01", "raw": f"login user=jdoe password={CLEAR} ok", "idx": "os", "st": "app"},
                {"t": 210, "host": "web-02", "raw": f"retry password={CLEAR} ok", "idx": "os", "st": "app"},
            ],
            "findings": [
                finding(1, [0, 1], 100),
                finding(2, [2, 3], 200),
            ],
        }
        model = incident.build(res, set())
        self.assertEqual([c["value"] for c in model["creds"] if c["value"].lower() == "program"], [])
        clear_rows = [c for c in model["creds"] if c["value"] == CLEAR]
        self.assertEqual(len(clear_rows), 1)
        self.assertEqual(clear_rows[0]["account"], "jdoe")
        self.assertEqual(clear_rows[0]["events"], 2)
        self.assertEqual(sorted(clear_rows[0]["hosts"]), ["web-01", "web-02"])
        # Only finding d2 produced a leak.secret step; d1 ("program") was dropped completely
        self.assertEqual([s["f"]["id"] for s in model["steps"] if s["f"]["rule"] == "leak.secret"], ["d2"])

    def test_password_quality_flags_word_plus_digits_and_rates_strength(self):
        from voyager.analyzers.incident import creds
        # Lowercase English word + digits -> flagged distinctly as Word+Digits (identifier_like)
        for sample in ("server1", "node02", "test123", "worker42", "admin9"):
            pq = creds.password_quality(sample)
            self.assertEqual(pq["code"], "identifier_like", sample)
            self.assertEqual(pq["label"], "Word+Digits", sample)
        # Predictable / short / single-class -> weak
        for sample in ("Password1", "ab12!", "1234567890", "aAaAaAaA1"):
            pq = creds.password_quality(sample)
            self.assertEqual(pq["code"], "weak", sample)
            self.assertEqual(pq["label"], "Weak", sample)
        # Moderate & Strong real passwords
        self.assertEqual(creds.password_quality("MyPass99")["code"], "moderate")
        self.assertEqual(creds.password_quality("Tr0ub4dor&3")["code"], "moderate")
        self.assertEqual(creds.password_quality("S3cr3t!Pass99")["code"], "strong")
        # Non-password / non-clear rows receive empty quality
        self.assertEqual(creds.password_quality(HMAC)["code"], "")
        self.assertEqual(creds.password_quality(KEYID)["code"], "")
        self.assertEqual(creds.password_quality("********")["code"], "")


class ReportSectionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from voyager.analyzers import incident
        cls.res = case()
        cls.model = incident.build(cls.res, set())
        cls.md = incident.markdown("Case", cls.res, cls.model)
        cls.html = incident.render_html("Case", cls.res, cls.model)
        cls.sec = section(cls.md, "Credentials found")

    def test_every_value_listed_with_its_verdict(self):
        for value, verdict in ((CLEAR, "in clear"), (HMAC, "hashed"), ("********", "redacted"),
                               (KEYID, "key ID")):
            with self.subTest(value):
                row = next((ln for ln in self.sec.splitlines() if value in ln), "")
                self.assertIn(verdict, row)

    def test_clear_row_checkable(self):
        row = next(ln for ln in self.sec.splitlines() if CLEAR in ln)
        self.assertIn(f"EXAMPLE\\\\{ACCOUNT}", row)                    # Markdown cell: the backslash escaped
        self.assertIn("10 characters: lower, upper, digits, symbols", row)
        self.assertIn("-u option", row)
        self.assertIn("web-01", row)
        self.assertRegex(row, r"Events sheet row 2\b")                   # hit 0: the sheet's first data row

    def test_clear_values_only_in_the_section(self):
        rest = self.md.replace(self.sec, "")
        self.assertNotIn(CLEAR, rest)
        self.assertEqual(self.html.count(CLEAR), 1)

    def test_values_not_in_clear_make_no_step(self):
        steps = [s for s in self.model["steps"] if s["f"]["rule"] == "leak.secret"]
        self.assertEqual([s["f"]["id"] for s in steps], ["d1"])

    def test_steps_name_their_rows(self):
        st = self.md[self.md.find("## Episodes"):self.md.find("## Credentials found")]
        self.assertRegex(st, r"credentials: K\d")

    def test_summary_counts_values_in_clear_only(self):
        from voyager.analyzers import incident
        s = dict(incident.summary(self.res, self.model))
        self.assertIn("Credentials in clear", s)
        self.assertNotIn("hmac", s["Credentials in clear"].lower())
        self.assertIn("not in clear", s["Credentials in clear"])


class NetworkCredsTest(unittest.TestCase):
    def test_network_credentials_come_with_their_values(self):
        from test_single_report import make_network

        from voyager.analyzers import incident
        from voyager.analyzers.incident import network
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        make_network(tmp)
        (tmp / "network" / "network-1" / "credentials.jsonl").write_text(json.dumps(
            {"kind": "password", "site": "login.example", "path": "/auth", "param": "password", "user": "jdoe",
             "secret": "se4cretPW", "requests": 3, "first": 1_760_009_000, "last": 1_760_009_100}) + "\n")
        res = {"period": [None, None], "hits": [], "findings": network.findings(tmp)}
        model = incident.build(res, set())
        sec = section(incident.markdown("Case", res, model), "Credentials found")
        row = next((ln for ln in sec.splitlines() if "se4cretPW" in ln), "")
        self.assertIn("in clear", row)
        self.assertIn("jdoe", row)
        self.assertIn("request URL", row)
        self.assertIn("login.example", row)


class DigestTest(unittest.TestCase):
    def test_digest_has_placeholders_and_shapes(self):
        from test_incident_report import build_chain
        from test_mapper_stream import stream_copy
        from test_sources_digest import fake_pseudonym

        from voyager.sources import digest
        with tempfile.TemporaryDirectory() as t:
            src = Path(t) / "src"
            build_chain(src)
            part = src / "seeds" / "01_ip" / "raw" / "os__shell" / "part-0001.jsonl"
            with part.open("a", encoding="utf-8") as f:
                for m, raw in ((40, CURL), (41, AUDIT), (42, KEYLINE)):
                    f.write(json.dumps({"_time": iso(41, m), "host": "web-01", "index": "os", "sourcetype": "shell",
                                        "_raw": f"{raw} client=203.0.113.7"}) + "\n")
            ed = Path(t) / "case"
            stream_copy(src, ed)
            body = digest.build(ed, fake_pseudonym, "inv-0123456789")
        rep = body.split("### Incident report", 1)[1]
        self.assertIn("Credentials found", rep)
        self.assertIn("10 characters: lower, upper, digits, symbols", rep)
        self.assertRegex(rep, r"SECRET_\d+")
        for v in (CLEAR, HMAC, "S3cretValue1"):
            self.assertNotIn(v, body)
        self.assertNotRegex(body, rf"(?i)(?<![A-Za-z0-9]){ACCOUNT}(?![A-Za-z0-9])")
        self.assertNotRegex(rep, r"\d{4}-\d\d-\d\d \d\d:\d\d")          # every time an offset
        self.assertGreaterEqual(digest.VERSION, 27)

    def test_a_time_without_utc_is_an_offset_too(self):
        from voyager.sources import digest
        self.assertTrue(re.search(digest._WHEN, "63 failed logons in all from 2026-12-02 23:00:22 to x"))


class SelfUpdatingReportTest(unittest.TestCase):
    """L6: opening an investigation whose report is missing or older queues one report job; no button."""

    def setUp(self):
        from unittest import mock

        from app.services import workbench as wb
        self.wb = wb
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name) / "investigations"
        for p in (mock.patch.object(wb.core, "INV_ROOT", root), mock.patch.object(wb.jobs, "_spawn", lambda jd: None)):
            p.start()
            self.addCleanup(p.stop)
        self.d = root / "case"
        (self.d / "jobs").mkdir(parents=True)
        (self.d / "entities").mkdir()
        (self.d / "entities" / "case.json").write_text(json.dumps({"seeds": [{"value": "203.0.113.9"}]}))
        (self.d / "investigation.json").write_text(json.dumps({"slug": "case", "name": "Case"}))

    def jobs(self):
        return [p.name for p in (self.d / "jobs").iterdir()]

    def test_an_older_report_is_rewritten_once(self):
        (self.d / "entities" / "incident_report.html").write_text("<!DOCTYPE html><html><head></head></html>")
        jid = self.wb.refresh_report("case")
        self.assertIsNotNone(jid)
        steps = json.loads((self.d / "jobs" / jid / "job.json").read_text())["steps"]
        self.assertEqual(steps[-1]["name"], "Incident report")
        self.assertIsNone(self.wb.refresh_report("case"))              # its job is queued: not twice
        self.assertEqual(len(self.jobs()), 1)

    def test_a_missing_report_is_written(self):
        self.assertIsNotNone(self.wb.refresh_report("case"))

    def test_a_current_report_stays(self):
        from voyager.analyzers import incident
        res = {"period": [None, None], "hits": [], "findings": []}
        (self.d / "entities" / "incident_report.html").write_text(
            incident.render_html("Case", res, incident.build(res, set())), encoding="utf-8")
        self.assertIsNone(self.wb.refresh_report("case"))
        self.assertEqual(self.jobs(), [])

    def test_finished_jobs_are_not_checked_for_life(self):
        # review of 13.1: every page open checked every finished entities job's process
        from unittest import mock
        jd = self.d / "jobs" / "entities-old"
        jd.mkdir()
        (jd / "job.json").write_text(json.dumps({"id": "entities-old", "status": "done", "lock": "entities"}))
        with mock.patch.object(self.wb.jobs, "job_status", side_effect=AssertionError("checked a finished job")):
            self.assertIsNotNone(self.wb.refresh_report("case"))

    def test_nothing_to_tell_nothing_queued(self):
        (self.d / "entities" / "case.json").write_text(json.dumps({"seeds": []}))
        self.assertIsNone(self.wb.refresh_report("case"))

    def test_the_page_refreshes_it(self):
        src = (ROOT / "app" / "routes" / "workbench.py").read_text(encoding="utf-8")
        a = src.find("def investigation_page")
        page = src[a:src.find("\ndef ", a + 1)]
        self.assertIn("refresh_report_async(slug)", page)

    def test_background_refresh_stale_reports_updates_older_only_and_is_local_only(self):
        from voyager.analyzers import incident
        (self.d / "entities" / "incident_report.html").write_text("<!DOCTYPE html><html><head></head></html>")
        fresh = self.d.parent / "fresh"
        (fresh / "jobs").mkdir(parents=True)
        (fresh / "entities").mkdir()
        (fresh / "investigation.json").write_text(json.dumps({"slug": "fresh", "name": "Fresh"}))
        (fresh / "entities" / "case.json").write_text(json.dumps({"seeds": [{"value": "198.51.100.7"}]}))
        res = {"period": [None, None], "hits": [], "findings": []}
        (fresh / "entities" / "incident_report.html").write_text(
            incident.render_html("Fresh", res, incident.build(res, set())), encoding="utf-8")
        started = self.wb.refresh_stale_reports(wait=False)
        self.assertEqual([slug for slug, _ in started], ["case"])
        steps = json.loads((self.d / "jobs" / started[0][1] / "job.json").read_text())["steps"]
        self.assertEqual([s["name"] for s in steps], ["Incident report"])      # local disk only, no Splunk search

    def test_page_seed_reports_stage1_event_and_source_counts(self):
        import sqlite3
        from voyager import mapper_store
        ed = self.d / "entities"
        (ed / "case.json").write_text(json.dumps({"seeds": [
            {"value": "203.0.113.9", "group": "g01_a", "gi": 0, "done": True},
            {"value": "198.51.100.77", "group": "g02_b", "gi": 0, "done": True},
        ]}))
        con = sqlite3.connect(ed / "mapper.db")
        con.executescript(mapper_store.SCHEMA)
        con.executemany("INSERT INTO s1 VALUES (?,?,?,?,?,?)", [
            ("groups/g01_a/stage1", "web", "access", 1000, "s0", 120),
            ("groups/g01_a/stage1", "os", "shell", 1000, "s0", 30),
            ("groups/g02_b/stage1", "vault", "audit", 2000, "s0", 40),
        ])
        con.commit()
        con.close()
        seeds = {s["value"]: s for s in self.wb.get_investigation("case")["entities"]["seeds"]}
        self.assertEqual((seeds["203.0.113.9"]["events"], seeds["203.0.113.9"]["sources"]), (150, 2))
        self.assertEqual((seeds["198.51.100.77"]["events"], seeds["198.51.100.77"]["sources"]), (40, 1))

    def test_legacy_stage1_and_pt_fallback_and_reset_range_all_mapped(self):
        import sqlite3
        from voyager import mapper_store
        ed = self.d / "entities"
        (ed / "case.json").write_text(json.dumps({"seeds": [
            {"value": "203.0.113.10", "slug": "01_legacy", "earliest": "2026-01-01", "latest": "now", "done": True},
            {"value": "198.51.100.20", "group": "g01_pt", "gi": 0, "earliest": "2026-01-01", "latest": "now", "done": True},
        ]}))
        # Pre-4.3 legacy stage-1 JSONL part file (not in mapper.db s1 yet)
        s1_dir = ed / "seeds" / "01_legacy" / "stage1"
        s1_dir.mkdir(parents=True)
        (s1_dir / "part-0001.jsonl").write_text(
            json.dumps({"_time": "2026-02-01T10:00:00Z", "index": "web", "sourcetype": "access", "count": "25"}) + "\n" +
            json.dumps({"_time": "2026-02-01T11:00:00Z", "index": "os", "sourcetype": "auth", "count": "15"}) + "\n",
            encoding="utf-8",
        )
        # Seed 2 has only raw pulls in mapper.db pt (s1 empty)
        con = sqlite3.connect(ed / "mapper.db")
        con.executescript(mapper_store.SCHEMA)
        con.execute("INSERT INTO pt VALUES (?,?,?,?,?)", ("groups/g01_pt/raw/web__access", "0", 88, 1000.0, 2000.0))
        con.commit()
        con.close()
        seeds = {s["value"]: s for s in self.wb.get_investigation("case")["entities"]["seeds"]}
        self.assertEqual((seeds["203.0.113.10"]["events"], seeds["203.0.113.10"]["sources"]), (40, 2))
        self.assertEqual((seeds["198.51.100.20"]["events"], seeds["198.51.100.20"]["sources"]), (88, 1))
        # ingest_legacy also populates s1 idempotently without modifying the legacy file
        self.assertEqual(mapper_store.ingest_legacy(ed), 1)
        self.assertEqual(mapper_store.ingest_legacy(ed), 0)
        con = sqlite3.connect(ed / "mapper.db")
        try:
            total = con.execute("SELECT sum(n) FROM s1 WHERE run = 'seeds/01_legacy/stage1' AND col = 'count'").fetchone()[0]
        finally:
            con.close()
        self.assertEqual(total, 40)
        # reset_range with empty values targets all currently mapped seeds; unchanged range returns None
        imp = self.wb.impact("case", "reset_range", values=[], earliest="2026-10-15", latest="2026-11-20")
        self.assertIsNotNone(imp)
        self.assertEqual(len(imp["lines"]), 2)
        self.assertIsNone(self.wb.impact("case", "reset_range", values=["203.0.113.10"],
                                         earliest="2026-01-01", latest="now"))

    def test_concurrent_refresh_report_never_starts_two_incident_reports(self):
        """Issue #1 (#7658863179): concurrent page loads / startup refresher never spawn two Incident report jobs."""
        import threading
        (self.d / "entities" / "incident_report.html").write_text(
            '<meta name="voyager-report" content="1">', encoding="utf-8")
        results = []
        ts = [threading.Thread(target=lambda: results.append(self.wb.refresh_report("case"))) for _ in range(4)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        started = [x for x in results if x]
        self.assertEqual(len(started), 1)
        self.assertEqual(len(list((self.d / "jobs").glob("entities-*"))), 1)

    def test_running_version_metadata_for_header(self):
        from voyager import updater
        v = updater.running_version(refresh=True)
        self.assertTrue(v["sha"])
        self.assertTrue(v["updated"])
        self.assertIn("behind", v)


class CloudExecuteCommandCredsTest(unittest.TestCase):
    """Release 18.22: CLOUD_ACCESS_KEY_ID=ASIA..., CLOUD_SECRET_ACCESS_KEY=..., and
    CLOUD_SESSION_TOKEN=IQoJb3Jp... embedded inside double-encoded OCSF ExecuteCommand payloads
    must all be collected, classified accurately, and masked."""

    def test_cloud_session_exec_command_creds_collected_and_masked(self):
        from voyager.analyzers import incident
        from voyager.analyzers.incident import creds

        akid = "ASIA000000000EXAMPLE"
        secret = "Hyp8aBcDeFgHiJkLmNoPqRsTuVwXyZ012345+/AB"
        token = "IQoJb3JpZ2luX2VjEJ3//////////wEaCWV1LXdlc3QtMSJHMEUCIQD1234567890abcdef"
        raw = (
            '{"api":{"operation":"ExecuteCommand","request":{"data":"{\\"cluster\\":\\"res:cld:ecs:eu-west-1:123:cluster/prod\\",'
            '\\"container\\":\\"php\\",\\"command\\":\\"/bin/bash -c \'CLOUD_ACCESS_KEY_ID=' + akid +
            ' CLOUD_SECRET_ACCESS_KEY=' + secret + ' CLOUD_SESSION_TOKEN=' + token + ' /bin/bash\'\\"}"}}}'
        )
        found = creds.collect(raw)
        vals = {c["value"]: c for c in found}
        self.assertIn(akid, vals)
        self.assertIn(secret, vals)
        self.assertIn(token, vals)

        self.assertEqual(creds.cred_type(akid, [vals[akid]["field"]], creds.verdict(akid)[0]), "API Key ID")
        self.assertEqual(creds.cred_type(secret, [vals[secret]["field"]], creds.verdict(secret)[0]), "API Key")
        self.assertEqual(creds.cred_type(token, [vals[token]["field"]], creds.verdict(token)[0]), "Session Token")

        masked = incident.mask(raw)
        self.assertNotIn(akid, masked)
        self.assertNotIn(secret, masked)
        self.assertNotIn(token, masked)
        self.assertIn("ASIA****", masked)
        self.assertIn("CLOUD_SECRET_ACCESS_KEY=****", masked)
        self.assertIn("CLOUD_SESSION_TOKEN=****", masked)

    def test_junk_entities_rejected_uniformly_across_accounts_and_hosts(self):
        """Release 18.34 (Bug #3): one shared validity rule rejects stop-words and 1-char junk hosts."""
        from voyager import pivot_graph
        from voyager.analyzers.incident import creds
        for bad_acc in ("the", "and", "can", "files", "pass", "message", "a", "123"):
            with self.subTest(account=bad_acc):
                self.assertFalse(pivot_graph.valid_entity("account", bad_acc))
                self.assertEqual(creds._clean_account(bad_acc), "")
        for good_acc in ("jdoe", "svc_backup", "CORP\\jdoe", "alice@example.com", "root", "admin"):
            with self.subTest(good_account=good_acc):
                self.assertTrue(pivot_graph.valid_entity("account", good_acc))
        for bad_host in ("n", "s", "X", "ok", "10", "the"):
            with self.subTest(host=bad_host):
                self.assertFalse(pivot_graph.valid_entity("host", bad_host))
        for good_host in ("web-01", "dc01.example.com", "h1"):
            with self.subTest(good_host=good_host):
                self.assertTrue(pivot_graph.valid_entity("host", good_host))

    def test_inline_user_option_exemptions_carry_through_user_field_pass(self):
        """#96: inline --user=1000:1000 and --user=alice:REDACTED exemptions from pivot_graph carry through
        evidence._USER_SECRET and creds.collect without suppressing real adjacent user-field secrets."""
        from voyager.analyzers import incident
        from voyager.analyzers.incident import creds

        cases = (
            ("plain-uid", "example --user=1000:1000", "1000:1000"),
            ("plain-redacted", "example --user=alice:REDACTED", "alice:REDACTED"),
            ("quoted-uid", 'example --user="1000:1000"', '"1000:1000"'),
            ("quoted-redacted", "example --user='alice:REDACTED'", "'alice:REDACTED'"),
            ("json-array-uid", '["example", "--user=1000:1000"]', "--user=1000:1000"),
            ("json-array-redacted", '["example", "--user=alice:REDACTED"]', "--user=alice:REDACTED"),
            ("json-field-inline", '{"cmd": "example --user=1000:1000 --user=alice:REDACTED"}', "--user=1000:1000"),
        )
        for label, raw, preserved in cases:
            with self.subTest(case=label):
                self.assertIn(preserved, incident.mask(raw))
                self.assertNotIn("****", incident.mask(raw))
                self.assertEqual(creds.collect(raw), [])

        mixed = "example --user=1000:1000 --user=alice:REDACTED --user=bob:OptSecret9 user=carol:FieldSecret9"
        masked = incident.mask(mixed)
        self.assertIn("--user=1000:1000", masked)
        self.assertIn("--user=alice:REDACTED", masked)
        self.assertIn("--user=bob:****", masked)
        self.assertIn("user=carol:****", masked)
        self.assertNotIn("OptSecret9", masked)
        self.assertNotIn("FieldSecret9", masked)
        found = [(c["account"], c["value"], c["field"]) for c in creds.collect(mixed)]
        self.assertEqual(found, [
            ("bob", "OptSecret9", "--user option"),
            ("carol", "FieldSecret9", "user field"),
        ])

    def test_no_colon_user_option_never_blocks_adjacent_password_field(self):
        """#96 round 2 (A1): no-colon --user=alice,password=ExampleMarker must not exempt the token or block
        later detectors in plain, URL, or Base64 forms; whitespace, ';' and '&' controls stay passing;
        exemption spans stay narrowed to the numeric/placeholder value itself."""
        import base64
        from urllib.parse import quote
        from voyager import pivot_graph
        from voyager.analyzers import incident
        from voyager.analyzers.incident import creds

        def wire(raw, form):
            if form == "base64":
                return "base64:" + base64.b64encode(raw.encode("utf-8")).decode("ascii")
            return quote(raw, safe="") if form == "url" else raw

        # Exemption spans cover ONLY the exact numeric/placeholder value after ':', never no-colon options
        s_uid = "example --user=1000:1000"
        self.assertEqual([s_uid[a:b] for a, b in pivot_graph.user_option_exempt_spans(s_uid)], ["1000"])
        s_red = "example --user=alice:REDACTED"
        self.assertEqual([s_red[a:b] for a, b in pivot_graph.user_option_exempt_spans(s_red)], ["REDACTED"])
        self.assertEqual(pivot_graph.user_option_exempt_spans("example --user=alice,password=ExampleMarker"), [])

        # Comma-joined regression across plain, URL, and Base64 forms
        comma_line = "example --user=alice,password=ExampleMarker"
        self.assertEqual(incident.mask(comma_line), "example --user=alice,password=****")
        for form in ("plain", "url", "base64"):
            with self.subTest(comma=form):
                got = [(c["account"], c["value"], c["field"])
                       for c in creds.collect_event(wire(comma_line, form), decoded=True)]
                self.assertIn(("alice", "ExampleMarker", "password field"), got)

        # Whitespace, ';' and '&' controls
        for sep_name, sep in (("space", " "), ("semicolon", ";"), ("ampersand", "&")):
            line = f"example --user=alice{sep}password=ExampleMarker"
            with self.subTest(control=sep_name):
                self.assertEqual(incident.mask(line), f"example --user=alice{sep}password=****")
                got = [(c["account"], c["value"], c["field"]) for c in creds.collect(line)]
                self.assertIn(("alice", "ExampleMarker", "password field"), got)


class SudoWorkingDirectoryTest(unittest.TestCase):
    """#95: sudo's working-directory column (PWD=/home/alice) is a path, not a password; a command's own credential
    and a PWD field outside a sudo record are still found."""

    def values(self, line):
        from voyager.analyzers.incident import creds as cr
        return ([c["value"] for c in cr.collect(line)],
                [c["value"] for c in cr.collect_event(line, decoded=True)])

    @staticmethod
    def forms(line):
        """The line as stored: plain, URL-encoded and Base64-wrapped."""
        import base64
        from urllib.parse import quote
        return {"plain": line, "url": quote(line, safe=""),
                "base64": "base64:" + base64.b64encode(line.encode()).decode("ascii")}

    def test_sudo_working_directory_is_no_credential(self):
        fixture = json.loads((Path(__file__).parent / "fixtures" / "linux" / "records.json")
                             .read_text(encoding="utf-8"))["sudo"]
        for line in ("sudo[4242]: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id",
                     "Oct 20 08:00:00 web-01 sudo: alice : TTY=pts/1 ; PWD=/srv/app data ; USER=root ; "
                     "GROUP=wheel ; COMMAND=/usr/bin/id",
                     "alice : TTY=unknown ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id",
                     fixture):
            with self.subTest(line=line):
                for found in self.values(line):
                    self.assertEqual(found, [])

    def test_only_the_sudo_working_directory_before_its_command_is_left_out(self):
        """A PWD field in a record that is not sudo's, and a PWD= after COMMAND= (the command's own text), are
        still credentials, in every stored form."""
        from voyager.analyzers.incident import creds as cr
        for line in ("dbsync: PWD=ExampleMarker ; USER=bob ; COMMAND=sync",
                     "sudo[4242]: alice : TTY=pts/0 ; USER=root ; COMMAND=example ; PWD=ExampleMarker ; USER=bob"):
            for form, stored in self.forms(line).items():
                with self.subTest(line=line, form=form):
                    self.assertIn("ExampleMarker", [c["value"] for c in cr.collect_event(stored, decoded=True)])

    @staticmethod
    def fixture():
        return json.loads((Path(__file__).parent / "fixtures" / "linux" / "records.json")
                          .read_text(encoding="utf-8"))["sudo"]

    def test_a_container_wrapped_sudo_working_directory_is_no_credential(self):
        """#95 round 3 (A1): the sudo record as a container runtime's JSON log field is still sudo's; only that
        field's working directory is left out, a credential elsewhere in the wrapper is still found."""
        from voyager.analyzers.incident import creds as cr
        wrapped = json.dumps({"log": self.fixture() + "\n", "stream": "stdout", "time": "2026-03-05T07:02:02Z"})
        tail = json.dumps({"log": self.fixture(), "stream": "stdout", "note": "PWD=ExampleMarker"})
        for form, stored in self.forms(wrapped).items():
            with self.subTest(form=form):
                self.assertEqual([c["value"] for c in cr.collect_event(stored, decoded=True)], [])
        for form, stored in self.forms(tail).items():
            with self.subTest(form=form, case="other field"):
                found = [c["value"] for c in cr.collect_event(stored, decoded=True)]
                self.assertIn("ExampleMarker", found)
                self.assertNotIn("/home/alice", found)

    def test_another_named_program_never_takes_the_sudo_path(self):
        """#95 round 3 (A2): an RFC record naming another program, TTY= first, keeps its PWD value."""
        from voyager.analyzers.incident import creds as cr
        line = self.fixture().replace(" sudo 412 ", " dbsync 412 ").replace("PWD=/home/alice", "PWD=ExampleMarker")
        assert " dbsync 412 " in line and "PWD=ExampleMarker" in line
        for form, stored in self.forms(line).items():
            with self.subTest(form=form):
                self.assertIn("ExampleMarker", [c["value"] for c in cr.collect_event(stored, decoded=True)])

    def test_a_command_credential_and_a_pwd_field_elsewhere_are_kept(self):
        line = ("sudo[4242]: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; "
                "COMMAND=/usr/bin/mysql -u root --password=Hunter2x9")
        for found in self.values(line):
            self.assertEqual(found, ["Hunter2x9"])
        for found in self.values("dbsync: user=bob PWD=Hunter2x9 host=db01.example"):
            self.assertEqual(found, ["Hunter2x9"])


if __name__ == "__main__":
    unittest.main()
