"""Module 1, Identity, SSO and MFA (docs/modules/identity.md): the built-in typed module reads the identity-provider
records the pull already reads, keeps only what its findings read (session references keyed, never the raw
identifier) and reaches the real report through collect.prepare and Incident.analyze. Invented data: the prep
fixtures of tests/fixtures/identity."""
import base64
import json
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path

from voyager import analyzers, common, mapper_store

FIX = Path(__file__).parent / "fixtures" / "identity"
EVENTS = json.loads((FIX / "events.json").read_text(encoding="utf-8"))
ENCODED = json.loads((FIX / "encoded.json").read_text(encoding="utf-8"))
T = {"oidc": "2026-10-20T08:00:00Z", "push": "2026-10-20T08:02:00Z", "otp": "2026-10-20T08:03:00Z",
     "refresh": "2026-10-20T08:04:00Z", "reuse": "2026-10-20T08:05:00Z"}
STORY = ("oidc", "push", "otp", "refresh", "reuse")
WINDOWS = ("4624", "4625", "4648", "4768", "4769", "4776", "authorize")


def _wire(name, form):
    return EVENTS[name] if form == "plain" else ENCODED[name][form]


def _ev(name, form="plain", t=None):
    t = common.to_epoch(T.get(name, "2026-10-20T07:59:00Z")) if t is None else t
    return {"_time": t, "host": "idp.example.net", "sourcetype": "corp:idp", "index": "main", "_raw": _wire(name, form)}


class _Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        self.ed = Path(tmp) / "entities"
        self.ed.mkdir(parents=True)
        self.identity = analyzers.installed()["identity"]

    def pull(self, folder, events):
        d = self.ed / "seeds" / "01_k" / "raw" / folder
        d.mkdir(parents=True, exist_ok=True)
        sink = mapper_store.RawSink(self.ed, d, {"index": "main", "sourcetype": "corp:idp"})
        w = {"n": 1, "earliest": int(min(e["_time"] for e in events) - 60) if events else 0,
             "latest": int(max(e["_time"] for e in events) + 60) if events else 1}
        try:
            sink.begin(w)
            sink.rows(events)
            sink.commit(w, len(events))
        finally:
            sink.close()

    def findings(self):
        return sorted((f["rule"], f["title"], f["t0"], f.get("t1"), tuple(f.get("addresses") or ()), f.get("count"))
                      for f in self.identity.findings(self.ed))

    def report(self):
        out = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, out, True)
        an = analyzers.discover(None)["incident"]
        an.analyze(an.events(self.ed), out, {"entities_dir": str(self.ed)})
        return (out / "incident_report.md").read_text(encoding="utf-8")


class RealReportTest(_Case):
    def test_the_identity_story_reaches_the_report_named_for_a_person(self):
        self.assertFalse(self.identity.broken, getattr(self.identity, "error", ""))
        self.pull("a", [_ev(n) for n in STORY] + [_ev(n) for n in WINDOWS])
        from voyager.analyzers.incident import collect
        res = collect.prepare(self.ed)[0]
        rows = [f for f in res["findings"] if f["cat"] == "identity"]
        self.assertEqual(sorted(f["title"] for f in rows),
                         ["MFA accepted for alice@example.net after 1 denied attempt",
                          "Session of alice@example.net used from 2 new addresses"])
        self.assertEqual(res["coverage"]["identity"]["status"], "complete")
        md = self.report()
        self.assertIn("MFA accepted for alice@example.net after 1 denied attempt", md)
        self.assertIn("Session of alice@example.net used from 2 new addresses", md)
        self.assertNotIn("fixture-session-01", md)                   # the session is never shown or kept raw
        self.assertNotIn("fixture-session-01", json.dumps(self.store_rows()))

    def store_rows(self):
        con = sqlite3.connect(self.ed / "mapper.db")
        try:
            return [list(map(str, r)) for r in con.execute("SELECT kind, principal, session, body FROM an_obs")]
        finally:
            con.close()

    def test_windows_authentication_is_left_to_the_logons_and_kerberos_analysis(self):
        self.pull("a", [_ev(n) for n in WINDOWS])                    # said once: those analyses already tell it
        self.assertEqual(list(self.identity.observations(self.ed)), [])
        self.assertEqual(self.findings(), [])


class EncodingTest(_Case):
    def test_plain_base64_and_url_forms_give_the_same_findings(self):
        got = {}
        for form in ("plain", "base64", "url"):
            with self.subTest(form=form):
                self.setUp()
                self.pull("a", [_ev(n, form) for n in STORY])
                got[form] = self.findings()
                self.assertEqual(len(got[form]), 2)
        self.assertEqual(got["plain"], got["base64"])
        self.assertEqual(got["plain"], got["url"])

    def test_plain_and_decoded_copies_of_one_record_count_once(self):
        self.pull("a", [_ev(n) for n in STORY])
        once = self.findings()
        self.setUp()
        self.pull("a", [_ev(n, form) for n in STORY for form in ("plain", "base64", "url")])
        self.assertEqual(self.findings(), once)

    def test_malformed_and_oversized_records_are_never_a_clean_zero(self):
        from voyager.analyzers.anomalies.encoded import MAX_TEXT
        large = json.loads((FIX / "large.json").read_text(encoding="utf-8"))
        raw = EVENTS[large["event"]] + large["pad"] * (MAX_TEXT + large["over_limit"])
        big = {"_time": 1_792_483_200.0, "host": "idp.example.net", "sourcetype": "corp:idp", "index": "main",
               "_raw": "base64:" + base64.b64encode(raw.encode()).decode("ascii")}
        self.pull("a", [big])
        cov = self.identity.coverage(self.ed)
        self.assertEqual(cov["status"], "incomplete")
        self.assertIn("too large", cov["reason"])


class SeparationTest(_Case):
    def test_mfa_denied_without_a_later_acceptance_is_its_own_finding(self):
        self.pull("a", [_ev("push")])
        self.assertEqual([r[1] for r in self.findings()], ["MFA denied for alice@example.net"])

    def test_one_session_from_one_address_is_no_finding(self):
        self.pull("a", [_ev("oidc")])
        self.assertEqual(self.findings(), [])


if __name__ == "__main__":
    unittest.main()
