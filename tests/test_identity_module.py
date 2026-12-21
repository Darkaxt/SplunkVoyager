"""Module 1, Identity, SSO and MFA (docs/modules/identity.md): the built-in typed module reads the identity-provider
records the pull already reads, keeps only what its findings read (session references keyed, never the raw
identifier, no second raw copy) and reaches the real report through collect.prepare and Incident.analyze. Records
are invented, shaped as the pinned upstream pipeline's samples (eventType, outcome.result, a session id)."""
import base64
import json
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import quote

from voyager import analyzers, common, mapper_store
from voyager.analyzers import base as abase

FIX = Path(__file__).parent / "fixtures" / "identity"
EVENTS = json.loads((FIX / "events.json").read_text(encoding="utf-8"))
T0 = common.to_epoch("2026-10-20T08:00:00Z")
MFA = "user.authentication.auth_via_mfa"
SID, TOK = "fixture-session-01", "fixture-token-01"


def rec(dt, action, user="alice@example.net", ip="198.51.100.10", result="SUCCESS", session=None, flat=False,
        **extra):
    """An invented provider record dt seconds after T0, shaped as the pinned pipeline's samples (eventType,
    outcome.result, authenticationContext.externalSessionId, or a flat session_id when flat); no account when user is
    None, no outcome when result is None."""
    d = {"eventType": action, "client_ip": ip}
    if user is not None:
        d["username"] = user
    if result is not None:
        d["outcome"] = {"result": result}
    if session and flat:
        d["session_id"] = session
    elif session:
        d["authenticationContext"] = {"externalSessionId": session}
    d.update(extra)
    return dt, json.dumps(d, separators=(",", ":"))


FORMS = ("plain", "base64", "url")


def wire(raw, form):
    if form == "base64":
        return "base64:" + base64.b64encode(raw.encode()).decode("ascii")
    return quote(raw, safe="") if form == "url" else raw


def ev(r, form="plain", st="corp:idp"):
    dt, raw = r
    return {"_time": T0 + dt, "host": "idp.example.net", "sourcetype": st, "index": "main", "_raw": wire(raw, form)}


STORY = [rec(0, "user.session.start", session=SID),
         rec(120, MFA, result="FAILURE", description="Push denied"),
         rec(180, MFA, description="OTP verified"),
         rec(240, "token.refresh", ip="203.0.113.10", session=SID, token_id=TOK),
         rec(300, "session.reuse", ip="203.0.113.11", session=SID)]
WINDOWS = ("4624", "4625", "4648", "4768", "4769", "4776", "authorize")


def win(name, dt=0):
    return {"_time": T0 + dt, "host": "dc.example.net", "sourcetype": "corp:sec", "index": "main",
            "_raw": EVENTS[name]}


class _Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        self.ed = Path(tmp) / "entities"
        self.ed.mkdir(parents=True)
        self.identity = analyzers.installed()["identity"]

    def pull(self, folder, events, abort_first=None):
        d = self.ed / "seeds" / "01_k" / "raw" / folder
        d.mkdir(parents=True, exist_ok=True)
        sink = mapper_store.RawSink(self.ed, d, {"index": "main", "sourcetype": "corp:idp"})
        lo = int(min(e["_time"] for e in events) - 60)
        hi = int(max(e["_time"] for e in events) + 60)
        try:
            if abort_first:                                          # a window that rolls back first
                w0 = {"n": 1, "earliest": lo, "latest": hi}
                sink.begin(w0)
                sink.rows(abort_first)
                sink.abort(w0)
            w = {"n": 2 if abort_first else 1, "earliest": lo, "latest": hi}
            sink.begin(w)
            sink.rows(events)
            sink.commit(w, len(events))
        finally:
            sink.close()

    def findings(self):
        return sorted((f["rule"], f["title"], f["t0"], f.get("t1"), tuple(f.get("addresses") or ()), f.get("count"))
                      for f in self.identity.findings(self.ed))

    def titles(self):
        return sorted(f["title"] for f in self.identity.findings(self.ed))

    def q(self, sql, *args):
        con = sqlite3.connect(self.ed / "mapper.db")
        try:
            return con.execute(sql, args).fetchall()
        finally:
            con.close()

    def report(self):
        out = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, out, True)
        an = analyzers.discover(None)["incident"]
        an.analyze(an.events(self.ed), out, {"entities_dir": str(self.ed)})
        return (out / "incident_report.md").read_text(encoding="utf-8")


class RealReportTest(_Case):
    def test_the_identity_story_reaches_the_report_named_for_a_person(self):
        self.assertFalse(self.identity.broken, getattr(self.identity, "error", ""))
        self.pull("a", [ev(r) for r in STORY] + [win(n) for n in WINDOWS])
        from voyager.analyzers.incident import collect
        res = collect.prepare(self.ed)[0]
        rows = [f for f in res["findings"] if f["cat"] == "identity"]
        self.assertEqual(sorted(f["title"] for f in rows),
                         ["MFA accepted for alice@example.net after 1 denied attempt",
                          "Session of alice@example.net used from 2 new addresses"])
        self.assertEqual({f["source"] for f in rows}, {"main · corp:idp"})
        self.assertEqual(res["coverage"]["identity"]["status"], "complete")
        md = self.report()
        self.assertIn("MFA accepted for alice@example.net after 1 denied attempt", md)
        self.assertIn("Session of alice@example.net used from 2 new addresses", md)
        self.assertNotIn(SID, md)                                    # the session is never shown or kept raw
        self.assertNotIn(TOK, md)

    def test_windows_authentication_is_left_to_the_logons_and_kerberos_analysis(self):
        self.pull("a", [win(n) for n in WINDOWS])                     # said once: those analyses already tell it
        self.assertEqual(list(self.identity.observations(self.ed)), [])
        self.assertEqual(self.findings(), [])


class EncodingTest(_Case):
    def test_plain_base64_and_url_forms_give_the_same_findings(self):
        got = {}
        for form in ("plain", "base64", "url"):
            with self.subTest(form=form):
                self.setUp()
                self.pull("a", [ev(r, form) for r in STORY])
                got[form] = self.findings()
                self.assertEqual(len(got[form]), 2)
        self.assertEqual(got["plain"], got["base64"])
        self.assertEqual(got["plain"], got["url"])

    def test_plain_and_decoded_copies_of_one_record_count_once(self):
        self.pull("a", [ev(r) for r in STORY])
        once = self.findings()
        self.setUp()
        self.pull("a", [ev(r, form) for r in STORY for form in ("plain", "base64", "url")])
        self.assertEqual(self.findings(), once)

    def test_padded_encoded_identity_is_read(self):
        from voyager.analyzers.anomalies.encoded import MAX_TEXT
        large = json.loads((FIX / "large.json").read_text(encoding="utf-8"))
        raw = STORY[1][1] + large["pad"] * (MAX_TEXT + large["over_limit"])
        self.pull("a", [{"_time": T0, "host": "idp.example.net", "sourcetype": "corp:idp", "index": "main",
                         "_raw": wire(raw, "base64")}])
        cov = self.identity.coverage(self.ed)
        self.assertEqual(cov["scanned"], 1)
        self.assertEqual(len(list(self.identity.observations(self.ed))), 1)


class OutcomeTest(_Case):                                            # #52
    def test_only_the_upstream_mfa_activity_with_its_own_outcome_is_an_mfa_step(self):
        cases = {
            "an unrelated push and verify": ([rec(0, "repository.push", result=None, description="Push denied"),
                                              rec(60, "email.verify", result=None, description="Email verified")],
                                             []),
            "a policy allowing after a denial": ([rec(0, MFA, result="FAILURE"),
                                                  rec(60, "policy.mfa.evaluate", result="ALLOW",
                                                      description="Policy allowed")],
                                                 ["MFA denied for alice@example.net"]),
            "no outcome after a denial": ([rec(0, MFA, result="FAILURE"),
                                           rec(60, MFA, result=None, description="OTP not verified")],
                                          ["MFA denied for alice@example.net"]),
            "a denial word without its outcome": ([rec(0, MFA, result=None, description="Push denied")], []),
            "ALLOW is accepted, DENY denied": ([rec(0, MFA, result="DENY"), rec(60, MFA, result="ALLOW")],
                                               ["MFA accepted for alice@example.net after 1 denied attempt"]),
        }
        for name, (records, want) in cases.items():
            with self.subTest(name):
                self.setUp()
                self.pull("a", [ev(r) for r in records])
                self.assertEqual(self.titles(), want)


class SessionTest(_Case):                                            # #53
    def test_a_session_counts_only_after_its_observed_successful_open_by_the_same_account(self):
        bob = "bob@example.net"
        cases = {
            "a failed open, then a denied reuse": [rec(0, "user.session.start", result="FAILURE", session=SID),
                                                   rec(60, "session.reuse", ip="203.0.113.10", result="FAILURE",
                                                       session=SID)],
            "a refresh and a reuse with no open": [rec(0, "token.refresh", session=SID),
                                                   rec(60, "session.reuse", ip="203.0.113.10", session=SID)],
            "another account's session": [rec(0, "user.session.start", user=bob, session=SID),
                                          rec(60, "session.reuse", ip="203.0.113.10", session=SID)],
            "used before it was opened": [rec(0, "session.reuse", ip="203.0.113.10", session=SID),
                                          rec(60, "user.session.start", session=SID)],
            "used after it ended": [rec(0, "user.session.start", session=SID),
                                    rec(30, "user.session.end", session=SID),
                                    rec(60, "session.reuse", ip="203.0.113.10", session=SID)],
        }
        for name, records in cases.items():
            with self.subTest(name):
                self.setUp()
                self.pull("a", [ev(r) for r in records])
                self.assertEqual(self.titles(), [])

    def test_one_open_then_a_use_from_a_new_address_is_the_finding(self):
        self.pull("a", [ev(rec(0, "user.session.start", session=SID)),
                        ev(rec(60, "session.reuse", ip="203.0.113.10", session=SID))])
        self.assertEqual(self.titles(), ["Session of alice@example.net used from a new address"])


class EpisodeTest(_Case):                                            # #54
    def test_mfa_steps_group_per_source_account_and_episode_in_order(self):
        day = 86_400
        cases = {
            "two sources": ([ev(rec(0, MFA, result="FAILURE"), st="corp:idp-a"),
                             ev(rec(60, MFA), st="corp:idp-b")],
                            ["MFA denied for alice@example.net"]),
            "a hundred days apart": ([ev(rec(0, MFA, result="FAILURE")), ev(rec(100 * day, MFA))],
                                     ["MFA denied for alice@example.net"]),
            "a denial after the acceptance": ([ev(rec(0, MFA, result="FAILURE")), ev(rec(60, MFA)),
                                               ev(rec(120, MFA, result="FAILURE"))],
                                              ["MFA accepted for alice@example.net after 1 denied attempt",
                                               "MFA denied for alice@example.net"]),
            "two records at one time": ([ev(rec(0, MFA, result="FAILURE", uuid="e-01")),
                                         ev(rec(0, MFA, result="FAILURE", uuid="e-02")), ev(rec(60, MFA))],
                                        ["MFA accepted for alice@example.net after 2 denied attempts"]),
        }
        for name, (events, want) in cases.items():
            with self.subTest(name):
                self.setUp()
                self.pull("a", events)
                self.assertEqual(self.titles(), want)


class ProvenanceTest(_Case):                                         # #51
    def test_no_raw_session_or_token_is_copied_into_the_module_store(self):
        self.pull("a", [ev(r) for r in STORY])
        self.assertEqual(len(self.findings()), 2)
        kept = json.dumps(self.q("SELECT kind, principal, session, body FROM an_obs WHERE analyzer = 'identity'"))
        cited = self.q("SELECT count(*) FROM an_evidence WHERE eid IN (SELECT eid FROM an_obs WHERE analyzer = "
                       "'identity')")[0][0]
        self.assertEqual(cited, 0)                                   # proof is the pull's own record, by eid/ref
        for value in (SID, TOK):
            self.assertNotIn(value, kept)


class ReadPathTest(_Case):                                           # #49
    def test_events_no_module_may_keep_are_never_read(self):
        reads = mock.Mock(wraps=abase.reading_status)
        plain_app = [{"_time": T0 + i, "host": "app.example.net", "sourcetype": "corp:app", "index": "main",
                      "_raw": f"2026-10-20 08:00:{i:02d} INFO [main] web.Request - request served"}
                     for i in range(5)]
        plain_app += [dict(e, _raw=wire(e["_raw"], form)) for e in plain_app for form in ("base64", "url")]
        with mock.patch.object(abase, "reading_status", reads):
            self.pull("a", [win(n, i) for i, n in enumerate(WINDOWS)] + plain_app)
        self.assertEqual(reads.call_count, 0)
        cov = self.identity.coverage(self.ed)
        self.assertEqual((cov["status"], cov["eligible"]), ("unobserved", 0))

    def test_unread_lines_of_other_formats_never_make_it_incomplete(self):
        # they hold its prefilter's word, but not the provider's record shape: not its own, so not "not measured"
        self.pull("a", [{"_time": T0 + i, "host": "fw.example.net", "sourcetype": "corp:fw", "index": "main",
                         "_raw": raw} for i, raw in enumerate(("session 4411 closed after 30 s",
                                                                 "<14>kernel: tcp session reset 198.51.100.7"))])
        cov = self.identity.coverage(self.ed)
        self.assertEqual((cov["status"], cov["eligible"]), ("unobserved", 0))

    def test_a_format_nothing_reads_is_not_measured_never_a_clean_zero(self):
        self.pull("a", [{"_time": T0, "host": "idp.example.net", "sourcetype": "corp:idp", "index": "main",
                         "_raw": EVENTS["saml"]}])
        cov = self.identity.coverage(self.ed)
        self.assertEqual(cov["status"], "incomplete")
        self.assertIn("no family reads", cov["reason"])


class ScopedKeyTest(_Case):                                          # #50
    def test_a_key_made_in_a_rolled_back_window_is_never_used(self):
        self.pull("a", [ev(r) for r in STORY], abort_first=[ev(r) for r in STORY])
        kept = {s for (s,) in self.q("SELECT DISTINCT session FROM an_obs WHERE analyzer = 'identity' AND "
                                     "session IS NOT NULL")}
        con = sqlite3.connect(self.ed / "mapper.db")
        try:
            later = self.identity.scoped(con, "session", SID)
        finally:
            con.close()
        self.assertEqual(kept, {later})
        self.assertEqual(len(self.findings()), 2)


class AuditRoundThreeTest(_Case):
    """The Auditor's reproductions at e84fd70, each in plain, Base64 and URL copies."""

    def each_form(self, records, check):
        for form in FORMS:
            with self.subTest(form=form):
                self.setUp()
                self.pull("a", [ev(r, form) for r in records])
                check()

    def detail(self):
        return sorted(f["detail"] for f in self.identity.findings(self.ed))

    def test_49_a_line_that_only_holds_a_word_is_not_eligible_and_is_never_read(self):
        lines = [(i, f"2026-10-20 08:00:{i:02d} INFO [main] pool.Sessions - session pool ready") for i in range(3)]
        reads = mock.Mock(wraps=abase.reading_status)

        def check():
            cov = self.identity.coverage(self.ed)
            self.assertEqual((cov["status"], cov["eligible"]), ("unobserved", 0))
        with mock.patch.object(abase, "reading_status", reads):
            self.each_form(lines, check)
        self.assertEqual(reads.call_count, 0)

    def test_49_an_identity_record_without_its_account_or_outcome_is_incomplete(self):
        for name, record in (("no account", rec(0, MFA, user=None, result="FAILURE")),
                             ("no outcome", rec(0, MFA, result=None))):
            def check():
                cov = self.identity.coverage(self.ed)
                self.assertEqual(cov["status"], "incomplete", name)
                # read without the field it needs, or (no account) not read by any family at all
                self.assertRegex(cov["reason"], r"without the account, outcome|no family reads")
                self.assertEqual(self.titles(), [])
            self.each_form([record], check)

    def test_52_only_the_structured_event_type_classifies(self):
        shadow = json.dumps({"action": MFA, "eventType": "repository.push", "username": "alice@example.net",
                             "client_ip": "198.51.100.10", "outcome": {"result": "SUCCESS"}}, separators=(",", ":"))
        r = abase.reading_status(ev((60, shadow)))[0]
        self.assertEqual(r["fields"].get("action"), "repository.push")      # the App family: eventType decides
        self.each_form([rec(0, MFA, result="FAILURE"), (60, shadow)],
                       lambda: self.assertEqual(self.titles(), ["MFA denied for alice@example.net"]))

    def test_53_equivalent_ipv6_spellings_are_one_address(self):
        self.each_form([rec(0, "user.session.start", ip="2001:db8::1", session=SID),
                        rec(60, "session.reuse", ip="2001:0db8:0000:0000:0000:0000:0000:0001", session=SID)],
                       lambda: self.assertEqual(self.titles(), []))

    def test_53_each_opening_is_its_own_span(self):
        a, b = "198.51.100.10", "203.0.113.10"
        self.each_form([rec(0, "user.session.start", ip=a, session=SID), rec(60, "session.reuse", ip=b, session=SID),
                        rec(120, "user.session.start", ip=b, session=SID), rec(180, "session.reuse", ip=a, session=SID)],
                       lambda: self.assertEqual(self.detail(), [f"opened from {a}, then used from {b}",
                                                                f"opened from {b}, then used from {a}"]))

    def test_53_an_end_with_no_result_still_closes_the_session(self):
        self.each_form([rec(0, "user.session.start", session=SID), rec(30, "user.session.end", result=None, session=SID),
                        rec(60, "session.reuse", ip="203.0.113.10", session=SID)],
                       lambda: self.assertEqual(self.titles(), []))

    def test_54_denials_at_the_acceptance_instant_are_said_to_be_at_the_same_time(self):
        same = [rec(0, MFA, result="FAILURE", uuid=f"e-0{i}") for i in range(1, 6)] + [rec(0, MFA)]

        def check():
            got = self.identity.findings(self.ed)
            self.assertEqual([(f["title"], f["count"]) for f in got],
                             [("MFA accepted for alice@example.net with 5 denied attempts at the same time", 6)])
        self.each_form(same, check)
        mixed = [rec(0, MFA, result="FAILURE", uuid="e-01"), rec(0, MFA, result="FAILURE", uuid="e-02"),
                 rec(60, MFA, result="FAILURE", uuid="e-03"), rec(60, MFA)]

        def check_mixed():
            got = self.identity.findings(self.ed)
            self.assertEqual([(f["title"], f["count"]) for f in got],
                             [("MFA accepted for alice@example.net after 2 denied attempts, 1 more at the same "
                               "time", 4)])
        self.each_form(mixed, check_mixed)


class AuditRoundFourTest(_Case):
    """The Auditor's reproductions at 98450c3, each in plain, Base64 and URL copies, checked on the report's Markdown
    lines."""

    def each_form(self, records, check):
        for form in FORMS:
            with self.subTest(form=form):
                self.setUp()
                self.pull("a", [ev(r, form) for r in records])
                check(self.report())

    def cov_line(self, md):
        return next(x for x in md.splitlines() if x.startswith("- **Coverage: identity**"))

    def no_session_claim(self, records, coverage="incomplete"):
        def check(md):
            self.assertNotIn("Session of", md)
            self.assertIn(f"- **Coverage: identity**: {coverage} (", md)
        self.each_form(records, check)

    def test_49_flat_and_nested_session_keys_read_alike(self):
        for flat in (False, True):
            story = [rec(0, "user.session.start", session=SID, flat=flat),
                     rec(120, MFA, result="FAILURE", description="Push denied"),
                     rec(180, MFA, description="OTP verified"),
                     rec(240, "token.refresh", ip="203.0.113.10", session=SID, token_id=TOK, flat=flat),
                     rec(300, "session.reuse", ip="203.0.113.11", session=SID, flat=flat)]
            with self.subTest(flat=flat):
                for r in story:                      # wanted is always kept: every wanted record reaches observe
                    for form in FORMS:
                        e = ev(r, form)
                        got = abase.reading_status(e)[0]
                        if self.identity.wants(got):
                            self.assertTrue(self.identity.may_keep(e["_raw"]), (flat, form, r[1][:60]))

                def check(md):
                    self.assertIn("Session of alice@example.net used from 2 new addresses in main", md)
                    self.assertIn("MFA accepted for alice@example.net after 1 denied attempt in main", md)
                    self.assertIn("- **Coverage: identity**: complete (eligible 5, scanned 5,", md)
                self.each_form(story, check)

    def test_49_a_session_start_without_its_session_is_incomplete(self):
        def check(md):
            self.assertRegex(self.cov_line(md), r"incomplete \(eligible 1, .*without the account, outcome, session")
        self.each_form([rec(0, "user.session.start")], check)

    def test_53_a_new_address_needs_a_valid_ip_on_the_opening_and_the_use(self):
        self.no_session_claim([rec(0, "user.session.start", ip=None, session=SID, level="INFO", message="login"),
                               rec(60, "session.reuse", ip="203.0.113.10", session=SID)])
        self.no_session_claim([rec(0, "user.session.start", session=SID),
                               rec(60, "session.reuse", ip="not-an-ip", session=SID, level="INFO", message="hello")])

    def test_53_the_external_session_id_outranks_a_generic_session_key_in_any_order(self):
        base = {"username": "alice@example.net", "outcome": {"result": "SUCCESS"}}
        start = (0, json.dumps({"eventType": "user.session.start", "client_ip": "198.51.100.10", **base,
                                "authenticationContext": {"externalSessionId": SID}}))

        def use(generic, external, generic_first):
            d = {"eventType": "session.reuse", "client_ip": "203.0.113.10", **base}
            pair = [("session_id", generic), ("authenticationContext", {"externalSessionId": external})]
            d.update(pair if generic_first else pair[::-1])
            return 60, json.dumps(d)
        for generic_first in (True, False):
            with self.subTest(generic_first=generic_first):
                self.no_session_claim([start, use(SID, "fixture-session-02", generic_first)], coverage="verified_zero")

                def check(md):
                    self.assertIn("Session of alice@example.net used from a new address in main", md)
                self.each_form([start, use("fixture-session-02", SID, generic_first)], check)

    def test_53_a_use_at_the_instant_the_session_ends_is_never_a_new_address(self):
        start = rec(0, "user.session.start", session=SID)
        use, end = rec(60, "session.reuse", ip="203.0.113.10", session=SID), rec(60, "user.session.end", session=SID)
        for rows in ([start, use, end], [start, end, use]):
            self.no_session_claim(rows, coverage="verified_zero")

    def md_of(self, records, form):
        self.setUp()
        self.pull("a", [ev(r, form) for r in records])
        return self.report()

    def test_53_conflicting_marks_at_one_instant_never_decide_by_row_order(self):
        a, b = "198.51.100.10", "203.0.113.10"
        start_a, start_b = rec(0, "user.session.start", ip=a, session=SID), rec(0, "user.session.start", ip=b,
                                                                                 session=SID)
        end, use_b = rec(0, "user.session.end", ip=a, session=SID), rec(60, "session.reuse", ip=b, session=SID)
        later = [rec(120, "user.session.start", ip=a, session=SID), rec(180, "session.reuse", ip=b, session=SID)]
        for name, one, two in (("start and end", [start_a, end], [end, start_a]),
                               ("two origins", [start_a, start_b], [start_b, start_a])):
            for tail, claim in (([use_b], False), ([use_b] + later, True)):
                for form in FORMS:
                    with self.subTest(case=name, claim=claim, form=form):
                        first, second = self.md_of(one + tail, form), self.md_of(two + tail, form)
                        self.assertEqual(first, second)          # the row order of one instant decides nothing
                        if claim:                            # an unambiguous later open is followed again
                            self.assertIn("Session of alice@example.net used from a new address in main", first)
                            self.assertIn("opened from 198.51.100.10, then used from 203.0.113.10\n", first)
                        else:
                            self.assertNotIn("Session of", first)

    def test_49_layouts_key_orders_and_indented_json_read_alike(self):
        for flat in (True, False):
            for session_first in (False, True):
                for indent in (None, 2):
                    records = []
                    for r in (rec(0, "user.session.start", session=SID, flat=flat),
                              rec(60, "token.refresh", ip="203.0.113.10", session=SID, token_id=TOK, flat=flat)):
                        d = json.loads(r[1])
                        if session_first:                    # the session key before eventType
                            d = {**{k: v for k, v in d.items() if k != "eventType"}, "eventType": d["eventType"]}
                        records.append((r[0], json.dumps(d, indent=indent) if indent else json.dumps(d)))
                    for form in FORMS:
                        with self.subTest(flat=flat, session_first=session_first, indent=indent, form=form):
                            for r in records:
                                e = ev(r, form)
                                if self.identity.wants(abase.reading_status(e)[0]):
                                    self.assertTrue(self.identity.may_keep(e["_raw"]))
                            md = self.md_of(records, form)
                            self.assertIn("### E1: Session of alice@example.net used from a new address in main", md)
                            self.assertIn("- **Coverage: identity**: complete (eligible 2, scanned 2, skipped 0, "
                                          "failed 0).", md)

    def test_54_the_why_text_says_after_only_for_strictly_earlier_denials(self):
        cases = (([rec(0, MFA, result="FAILURE", uuid=f"e-0{i}") for i in range(1, 6)] + [rec(0, MFA)],
                  "an MFA challenge accepted at the same time as denied ones"),
                 ([rec(0, MFA, result="FAILURE", uuid="e-01"), rec(60, MFA, result="FAILURE", uuid="e-02"),
                   rec(60, MFA)], "an MFA challenge accepted after denied ones, with more denied at the same time"),
                 ([rec(0, MFA, result="FAILURE"), rec(60, MFA)], "an MFA challenge accepted after denied ones"))
        for records, why in cases:
            self.each_form(records, lambda md, why=why: self.assertIn(f"\n- why it stood out: {why}\n", md))

    def test_54_every_distinct_acceptance_is_kept_and_counted(self):
        two = [rec(60, MFA, uuid="s-01"), rec(60, MFA, uuid="s-02", ip="198.51.100.20")]
        for denial, title in ((rec(0, MFA, result="FAILURE", uuid="e-01"), "after 1 denied attempt"),
                              (rec(60, MFA, result="FAILURE", uuid="e-01"), "with 1 denied attempt at the same time")):
            def check(md, title=title):
                self.assertIn(f"### E1: MFA accepted 2 times for alice@example.net {title} in main", md)
                self.assertRegex(md, r"\n- when: [^\n]*; 3 events; high severity\n")
                self.assertIn("2 accepted, from 198.51.100.10 and 198.51.100.20\n", md)
            self.each_form([denial] + two, check)
        self.setUp()                                 # plain and decoded copies of the same records still count once
        self.pull("a", [ev(r, form) for r in [rec(0, MFA, result="FAILURE", uuid="e-01")] + two for form in FORMS])
        self.assertIn("### E1: MFA accepted 2 times for alice@example.net after 1 denied attempt in main",
                      self.report())


class BrokenDeclarationTest(_Case):                                  # #56
    BODY = ("from voyager.analyzers.base import Analyzer\n\n\nclass A(Analyzer):\n    name = {name!r}\n"
            "    consumes = {{'app': None}}\n    keeps = ('x',)\n    {attr} = {pattern!r}\n\n"
            "    def observe(self, con, run, r):\n        return False\n\n\nANALYZER = A()\n")

    def test_a_regex_that_does_not_compile_is_rejected_at_discovery_and_shown_unavailable(self):
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder, True)
        for name, attr in (("bad_pre", "prefilter"), ("bad_hint", "unread_hint")):
            (folder / f"{name}.py").write_text(self.BODY.format(name=name, attr=attr, pattern="(session"),
                                               encoding="utf-8")
        found = analyzers.discover(folder)
        for name, attr in (("bad_pre", "prefilter"), ("bad_hint", "unread_hint")):
            self.assertTrue(found[name].broken, name)
            self.assertIn(attr, found[name].error)
        with mock.patch.object(analyzers, "installed", return_value=found):
            self.pull("a", [ev(r) for r in STORY])
            from voyager.analyzers.incident import collect
            cov = collect.prepare(self.ed)[0]["coverage"]
        self.assertEqual(cov["identity"]["status"], "complete")
        for name in ("bad_pre", "bad_hint"):
            self.assertEqual(cov[name]["status"], "failed")
            self.assertIn("unavailable", cov[name]["reason"])

    def test_a_declaration_that_raises_is_read_once_and_the_module_skipped(self):
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder, True)
        (folder / "good.py").write_text(self.BODY.format(name="good", attr="prefilter", pattern="session"),
                                        encoding="utf-8")
        (folder / "bad_consumes.py").write_text(
            "from voyager.analyzers.base import Analyzer\n\n\nclass A(Analyzer):\n    name = 'bad_consumes'\n"
            "    keeps = ('x',)\n\n    @property\n    def consumes(self):\n        raise ValueError('a broken "
            "declaration')\n\n    def observe(self, con, run, r):\n        return False\n\n\nANALYZER = A()\n",
            encoding="utf-8")
        found = analyzers.discover(folder)
        self.assertTrue(found["bad_consumes"].broken)
        self.assertIn("a broken declaration", found["bad_consumes"].error)
        self.assertFalse(found["good"].broken)

    def test_a_module_whose_hook_raises_leaves_the_others_and_the_pull_going(self):
        class Raises(type(self.identity)):
            name = "raises"

            def may_keep(self, raw):
                raise ValueError("a module's own bug")

        bad = Raises()
        with mock.patch.object(analyzers, "installed", return_value={"identity": self.identity, "raises": bad}):
            self.pull("a", [ev(r) for r in STORY])
            self.assertEqual(len(self.findings()), 2)
            self.assertEqual(bad.coverage(self.ed)["status"], "failed")



class RecordKeyTest(_Case):
    def test_65_overlapping_identical_pulls_keep_one_acceptance_across_the_v85_key(self):
        """A stored case mixes pulls keyed the v85 way (a hash of the text read) with new ones: Identity keeps that
        key, so overlapping identical pulls are one acceptance, old then new and new then new."""
        import hashlib

        from voyager.analyzers import identity as idm

        def v85(r):
            return hashlib.sha1(abase.record_text(r).encode("utf-8", "replace")).hexdigest()[:16]
        events = [ev(r) for r in STORY]
        for case in ("old then new", "new then new"):
            with self.subTest(case=case):
                self.setUp()
                if case == "old then new":
                    with mock.patch.object(idm, "_record", v85):
                        self.pull("a", events)
                else:
                    self.pull("a", events)
                self.pull("b", events)
                self.assertEqual([t for t in self.titles() if t.startswith("MFA")],
                                 ["MFA accepted for alice@example.net after 1 denied attempt"])

    def test_streaming_spool_bounds_peak_memory(self):
        """Spooling observations to temp SQLite and streaming by group keeps peak Python memory bounded."""
        import sqlite3
        import tracemalloc

        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            con = sqlite3.connect(str(p / "mapper.db"))
            try:
                self.identity.open(con)
                rows = []
                for i in range(3000):
                    eid = (i + 1).to_bytes(12, "big")
                    ref = (i + 100001).to_bytes(12, "big")
                    rows.append((
                        "identity", "session_use", "r1", T0 + i, eid, ref, "plain", f"u{i % 10}", f"s{i % 10}",
                        None, None, 0,
                        json.dumps({"step": "use", "action": "app.user.access", "classified_by": "eventType",
                                    "outcome": "success", "client": "192.0.2.10", "user": f"u{i % 10}",
                                    "idx": "app", "st": "corp:idp", "rec": f"u{i}"}, sort_keys=True),
                    ))
                con.executemany(
                    "INSERT INTO an_obs (analyzer, kind, run, t, eid, ref, view, principal, session, request, object, cites, body) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", rows,
                )
                con.commit()
            finally:
                con.close()
            tracemalloc.start()
            out = self.identity.findings(p)
            _, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            self.assertEqual(out, [])
            self.assertLess(peak, 2 * 1024 * 1024, f"peak {peak} bytes")


if __name__ == "__main__":
    unittest.main()
