"""Release 14.2 (owner, 2026-12-11, #1): "instead of focusing on what matter, like leaked passwords, it started adding
every type of network artifact" and "I don't even know what is this: password K44 · cred-... · 104 characters".
Only passwords found in clear are searched on their own; a token or encoded key is reported, never searched; a
searched password is named by whose it is and its row; opening an investigation removes what earlier releases added
on their own. Invented fixtures only."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

PASSWORD = "Zq7!mPw2xL"
TOKEN = "dGhpcyBpcyBub3QgYSBwYXNzd29yZCBidXQgYSBsb25nIGJhc2U2NCBibG9iIG9mIGJ5dGVzIGZyb20gYSBoZWFkZXI+/AbC0123=="
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJqZG9lIn0.c2lnbmF0dXJlLWJ5dGVzLWhlcmU"


def write(p, obj):
    Path(p).parent.mkdir(parents=True, exist_ok=True)
    Path(p).write_text(json.dumps(obj), encoding="utf-8")


class VerdictTest(unittest.TestCase):
    def test_an_encoded_token_is_not_a_password(self):
        from voyager.analyzers.incident import creds
        self.assertEqual(creds.verdict(TOKEN)[0], creds.TOKEN)
        self.assertEqual(creds.verdict(JWT)[0], creds.TOKEN)
        self.assertEqual(creds.verdict(PASSWORD)[0], creds.CLEAR)
        self.assertEqual(creds.verdict("correct-horse-battery-staple")[0], creds.CLEAR)

    def test_only_passwords_are_searched(self):
        from voyager import cred_seeds
        with tempfile.TemporaryDirectory() as t:
            ed = Path(t) / "entities"
            write(ed / "case.json", {"seeds": [{"value": "jdoe"}]})
            write(ed / "credentials_found.json", [
                {"ref": "K1", "value": TOKEN, "verdict": "in clear", "shape": "x", "account": ""},   # an older report
                {"ref": "K2", "value": PASSWORD, "verdict": "in clear", "shape": "x", "account": "jdoe"}])
            write(ed / "expand.json", [{"value": "198.51.100.7", "typ": "ip", "item": 1, "source": "s", "why": "w"}])
            self.assertEqual(cred_seeds.pending_all(ed), [PASSWORD])
            self.assertEqual(cred_seeds.label(PASSWORD, ed), "password of jdoe (K2)")


class AnchorTest(unittest.TestCase):
    def test_a_searched_credential_keeps_its_row_reference(self):
        from voyager.analyzers.incident import cred_rows
        row = {"n": "K1", "value": PASSWORD, "verdict": "in clear", "why": "w", "shape": "x", "account": "jdoe",
               "fields": [], "channels": [], "sources": [], "hosts": set(), "t0": None, "t1": None, "events": 1,
               "steps": [], "hits": [], "runs": []}
        self.assertEqual(cred_rows({"creds": [row], "cred_seeds": [PASSWORD]})[0][0], "K1")


class OpeningTest(unittest.TestCase):
    def setUp(self):
        from app.services import workbench as wb
        self.wb = wb
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name) / "investigations"
        inst = {"base": "https://splunk.example", "locale": "en-US"}
        for p in (mock.patch.object(wb.core, "INV_ROOT", root), mock.patch.object(wb.jobs, "_spawn", lambda jd: None),
                  mock.patch.object(wb.core, "_instance", lambda d: inst),
                  mock.patch.object(wb.core, "_common_export_args", lambda d: ["--base", inst["base"]])):
            p.start()
            self.addCleanup(p.stop)
        self.d = root / "case"
        (self.d / "jobs").mkdir(parents=True)
        write(self.d / "investigation.json", {"slug": "case", "name": "Case", "earliest": "-7d", "latest": "now"})
        self.ed = self.d / "entities"
        write(self.ed / "case.json", {"seeds": [
            {"value": "jdoe", "slug": "01_jdoe"},
            {"value": PASSWORD, "kind": "credential", "slug": "02_cred-a"},
            {"value": TOKEN, "kind": "credential", "slug": "03_cred-b"},
            {"value": "198.51.100.7", "slug": "04_ip", "expanded": "links item 2 to item 1"},
            {"value": "app.example.com", "slug": "05_host", "expanded": "drives the change of item 3"}]})
        write(self.ed / "credentials_found.json", [
            {"ref": "K1", "value": TOKEN, "verdict": "in clear", "shape": "x", "account": ""},
            {"ref": "K2", "value": PASSWORD, "verdict": "in clear", "shape": "x", "account": "jdoe"}])

    def test_opening_removes_what_was_added_on_its_own(self):
        self.assertIsNotNone(self.wb.refresh_report("case"))
        case = json.loads((self.ed / "case.json").read_text())
        self.assertEqual([s["value"] for s in case["seeds"]], ["jdoe", PASSWORD])
        from voyager import cred_seeds
        self.assertEqual(cred_seeds.pending_all(self.ed), [])

    def test_the_page_shows_the_password_string_with_context_note(self):
        self.wb.refresh_report("case")
        seeds = self.wb.get_investigation("case")["entities"]["seeds"]
        cred = next(s for s in seeds if s.get("credential"))
        self.assertEqual(cred["value"], PASSWORD)
        self.assertEqual(cred["note"], "password of jdoe (K2)")

    def test_garbage_credential_seeds_and_bad_accounts_are_cleaned_up(self):
        """Issue #1: previously auto-mapped backslash/escape garbage seeds are unmapped automatically,
        and dirty account names in old credentials_found.json are cleaned in labels."""
        from voyager import cred_seeds
        write(self.ed / "case.json", {"seeds": [
            {"value": "jdoe", "slug": "01_jdoe"},
            {"value": PASSWORD, "kind": "credential", "slug": "02_cred-ok"},
            {"value": r"\\\\\\\",", "kind": "credential", "slug": "03_cred-bs"},
            {"value": r"foo\r\nx-forwarded-port", "kind": "credential", "slug": "04_cred-crlf"},
            {"value": "bad`pass", "kind": "credential", "slug": "05_cred-bt"},
        ]})
        write(self.ed / "credentials_found.json", [
            {"ref": "K19", "value": PASSWORD, "verdict": "in clear", "shape": "x",
             "account": r"console\r\nx-forwarded-port"},
        ])
        self.assertEqual(cred_seeds.label(PASSWORD, self.ed), "password of console (K19)")
        self.wb.refresh_report("case")
        case = json.loads((self.ed / "case.json").read_text())
        self.assertEqual([s["value"] for s in case["seeds"]], ["jdoe", PASSWORD])
