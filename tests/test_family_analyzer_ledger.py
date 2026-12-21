"""Drift tests for the code-derived parser-analyzer ledger, shapes analyzer:* labels, and beacon readout."""
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import mock_github  # noqa: E402
from mock_github import TOKEN  # noqa: E402
from voyager import families  # noqa: E402
from voyager.analyzers.base import Analyzer  # noqa: E402
from voyager.families.base import Family  # noqa: E402
from voyager.sources import beacon, github  # noqa: E402
from voyager.sources.store import open_sources  # noqa: E402


class _FakeFamily(Family):
    name = "sample"
    fields = ("time", "actor", "action")

    def recognised(self, f):
        return bool(f.get("action"))


class _FakeNotYetFamily(Family):
    name = "pending_fam"
    fields = ("time", "actor")
    analyzer_status = "not_yet"
    analyzer_note = "planned sample module"

    def recognised(self, f):
        return bool(f.get("actor"))


class _FakeAnalyzer(Analyzer):
    name = "fake_mod"
    consumes = {"sample": None}
    reads_fields = {"sample": ("actor", "action")}

    def observe(self, con, run, r):
        return False


class LedgerTest(unittest.TestCase):
    def test_real_registry_has_zero_drift(self):
        from voyager.families import ledger

        errors = ledger.validate_ledger()
        self.assertEqual(errors, [], f"ledger drift detected: {errors}")

        snap = ledger.build_ledger()
        by_name = {row["name"]: row for row in snap["families"]}
        self.assertEqual(set(by_name), {f.name for f in families.FAMILIES})

        for name in ("http", "windows", "network", "unix", "app", "directory"):
            self.assertTrue(by_name[name]["analyzed"], name)
            self.assertEqual(by_name[name]["status"], "analyzed", name)
            self.assertEqual(by_name[name]["analyzer_status"], "required", name)
            self.assertTrue(by_name[name]["analyzers"], name)

        for name in ("mail",):
            self.assertFalse(by_name[name]["analyzed"], name)
            self.assertEqual(by_name[name]["status"], "parsed, no analyzer", name)
            self.assertEqual(by_name[name]["analyzer_status"], "not_yet", name)
            self.assertTrue(by_name[name]["analyzer_note"], name)

        self.assertTrue(snap["inline_parsers"])
        self.assertTrue(snap["signature"])

    def test_drift_fails_when_family_has_no_analyzer_and_no_not_yet(self):
        from voyager.families import ledger

        errs = ledger.validate_ledger(families_list=(_FakeFamily(),), analyzers={})
        self.assertTrue(any("sample" in e and "not_yet" in e for e in errs), errs)

    def test_drift_fails_when_not_yet_lacks_note_or_becomes_stale(self):
        from voyager.families import ledger

        class _NoNote(_FakeNotYetFamily):
            analyzer_note = ""

        errs_note = ledger.validate_ledger(families_list=(_NoNote(),), analyzers={})
        self.assertTrue(any("pending_fam" in e and "note" in e for e in errs_note), errs_note)

        class _ConsumesPending(_FakeAnalyzer):
            consumes = {"pending_fam": None}
            reads_fields = {"pending_fam": ("actor",)}

        errs_stale = ledger.validate_ledger(
            families_list=(_FakeNotYetFamily(),),
            analyzers={"fake_mod": _ConsumesPending()},
        )
        self.assertTrue(any("pending_fam" in e and "stale" in e for e in errs_stale), errs_stale)

    def test_drift_fails_on_unknown_family_or_unknown_field_declaration(self):
        from voyager.families import ledger

        class _BadFam(Analyzer):
            name = "bad_fam"
            legacy_consumes = {"ghost_family": ("time",)}

        errs_fam = ledger.validate_ledger(
            families_list=(_FakeFamily(),),
            analyzers={"fake_mod": _FakeAnalyzer(), "bad_fam": _BadFam()},
        )
        self.assertTrue(any("ghost_family" in e for e in errs_fam), errs_fam)

        class _BadField(_FakeAnalyzer):
            reads_fields = {"sample": ("nonexistent_field",)}

        errs_fld = ledger.validate_ledger(
            families_list=(_FakeFamily(),),
            analyzers={"fake_mod": _BadField()},
        )
        self.assertTrue(any("nonexistent_field" in e for e in errs_fld), errs_fld)

    def test_signature_changes_only_when_analyzed_state_flips(self):
        from voyager.families import ledger

        fams = (_FakeFamily(), _FakeNotYetFamily())
        s0 = ledger.analyzer_signature(families_list=fams, analyzers={})
        s1 = ledger.analyzer_signature(families_list=fams, analyzers={"fake_mod": _FakeAnalyzer()})
        self.assertNotEqual(s0, s1)
        self.assertEqual(s1, ledger.analyzer_signature(families_list=fams, analyzers={"fake_mod": _FakeAnalyzer()}))


class ShapesLabelAndBeaconTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), mock_github.H)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        mock_github.reset()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data = Path(self.tmp.name)
        self.st = open_sources(self.data)
        self.addCleanup(self.st.close)

    def gh(self):
        return github.GitHub("owner/shapes", TOKEN, base=self.base, sleep=lambda s: None)

    def _queue(self, name, profile, kind="sourcetype"):
        ps = self.st.pseudonym(kind, name)
        body = f"<!-- splunktego:{ps} -->\n## Source {ps}\nbody\n"
        eid = self.st.queue(ps, kind, body, "h-" + name, "pending", "", profile, "saved")
        return ps, eid

    def test_analyzer_labels_set_and_synced_by_signature(self):
        # Analyzed family (http, directory) -> analyzer:yes; parsed-no-analyzer (mail) and unsupported -> analyzer:none
        ps_http, _ = self._queue("src_http", {"family": {"name": "http", "version": 5}})
        ps_dir, _ = self._queue("src_dir", {"family": {"name": "directory", "version": 2}})
        ps_mail, _ = self._queue("src_mail", {"family": {"name": "mail", "version": 2}})
        ps_unk, _ = self._queue("src_unk", {"family": {"name": None, "version": None}})
        github.post_pending(self.st, self.gh(), pause_s=0)

        self.assertEqual(sorted(mock_github.STATE["issues"][self.st.issue_of(ps_http)]["labels"]),
                         ["analyzer:yes", "family:http"])
        self.assertEqual(sorted(mock_github.STATE["issues"][self.st.issue_of(ps_dir)]["labels"]),
                         ["analyzer:yes", "family:directory"])
        self.assertEqual(sorted(mock_github.STATE["issues"][self.st.issue_of(ps_mail)]["labels"]),
                         ["analyzer:none", "family:mail"])
        self.assertEqual(sorted(mock_github.STATE["issues"][self.st.issue_of(ps_unk)]["labels"]),
                         ["analyzer:none", "unsupported"])

        # Simulate an older issue posted before analyzer:* existed, plus an investigation issue that must be skipped
        n_mail = self.st.issue_of(ps_mail)
        mock_github.STATE["issues"][n_mail]["labels"] = ["family:mail", "hand-label"]
        ps_inv = self.st.pseudonym("investigation", "case-alpha")
        n_inv = mock_github.add_issue(f"Investigation {ps_inv}", f"<!-- splunktego:{ps_inv} -->\ninv")
        mock_github.STATE["issues"][n_inv]["labels"] = ["investigation"]
        self.st._report(ps_inv, issue=n_inv, posted_at=1.0)
        self.st.db.commit()

        # First sync updates Source issues and saves signature
        self.assertTrue(github.analyzer_labels_need_sync(self.st))
        res1 = github.sync_analyzer_labels(self.st, self.gh(), pause_s=0)
        self.assertGreaterEqual(res1["synced"], 1)
        self.assertEqual(res1["failed"], 0)
        self.assertFalse(res1["skipped"])
        self.assertFalse(github.analyzer_labels_need_sync(self.st))
        self.assertEqual(sorted(mock_github.STATE["issues"][n_mail]["labels"]),
                         ["analyzer:none", "family:mail", "hand-label"])
        self.assertEqual(mock_github.STATE["issues"][n_inv]["labels"], ["investigation"])

        # Second sync with unchanged signature makes zero GitHub requests
        mock_github.STATE["requests"].clear()
        res2 = github.sync_analyzer_labels(self.st, self.gh(), pause_s=0)
        self.assertTrue(res2["skipped"])
        self.assertEqual(mock_github.STATE["requests"], [])

        # Failed label sync must keep the issue in the bounded retry queue (and stop retrying past MAX_LABEL_SYNC_ATTEMPTS)
        self.st.set_meta("analyzer_labels_state", "{}")
        mock_github.STATE["issues"][n_mail]["labels"] = ["family:mail"]
        mock_github.STATE["fail_labels_for"][n_mail] = 500
        res3 = github.sync_analyzer_labels(self.st, self.gh(), pause_s=0)
        self.assertGreater(res3["failed"], 0)
        self.assertTrue(github.analyzer_labels_need_sync(self.st))
        for _ in range(github.MAX_LABEL_SYNC_ATTEMPTS - 1):
            github.sync_analyzer_labels(self.st, self.gh(), pause_s=0)
        self.assertFalse(github.analyzer_labels_need_sync(self.st))

    def test_beacon_two_line_analyzer_readout_uses_fixed_words_and_counts_only(self):
        def mk(fname, evs, rec):
            return {"family": {"name": fname, "version": 1}, "families": {fname: {"events": evs, "recognised": rec}}}

        secret_src = "corp:private-sourcetype"
        self._queue(secret_src, mk("http", 100, 95))
        self._queue("s_win", mk("windows", 100, 90))
        self._queue("s_dir", mk("directory", 100, 92))
        self._queue("s_mail", mk("mail", 100, 88))
        self._queue("s_none", {"family": {"name": None, "scores": []}, "families": {"app": {"events": 10}}})

        body = beacon.render(beacon.snapshot(self.st, self.data))
        self.assertIn("Analyzer coverage: 3 of 4 family-matched source(s) have a compatible analyzer.", body)
        self.assertIn("Parsed, no analyzer yet: 1 source(s) (mail 1).", body)
        self.assertNotIn(secret_src, body)

    def test_a1_sync_strict_source_identity_no_redirects_owned_labels_only_and_404_preserves_bindings(self):
        # A1 (#143):
        # 1) Unrelated feedback issue (no marker / wrong title) bound in reports must NOT be relabelled or stripped.
        ps_bad = self.st.pseudonym("sourcetype", "misbound")
        n_fb = mock_github.add_issue("User feedback thread", "Plain text with no marker")
        mock_github.STATE["issues"][n_fb]["labels"] = ["family:http", "coverage:80-100", "feedback"]
        self.st.queue(ps_bad, "sourcetype", "x", "h-fb", "pending", "", {"family": {"name": "http", "version": 5}}, "saved")
        self.st.set_status(self.st.outbox()[0]["id"], "posted", issue=n_fb)

        # 2) ix-* index issue must be skipped entirely.
        ps_ix = self.st.pseudonym("index", "idx_one")
        n_ix = mock_github.add_issue(f"Source {ps_ix}", f"<!-- splunktego:{ps_ix} -->\nix")
        mock_github.STATE["issues"][n_ix]["labels"] = ["index-tag"]
        self.st.queue(ps_ix, "index", "x", "h-ix", "pending", "", {"family": {"name": "http", "version": 5}}, "saved")
        self.st.set_status(self.st.outbox()[0]["id"], "posted", issue=n_ix)

        # 3) Legitimate Source st-* issue with custom analyzer:needs-review and family/coverage labels:
        #    sync must preserve analyzer:needs-review and family/coverage labels, touching only analyzer:yes/none.
        ps_ok = self.st.pseudonym("sourcetype", "src_ok")
        n_ok = mock_github.add_issue(f"Source {ps_ok}", f"<!-- splunktego:{ps_ok} -->\nok")
        mock_github.STATE["issues"][n_ok]["labels"] = ["family:http", "coverage:50-79", "analyzer:needs-review"]
        self.st.queue(ps_ok, "sourcetype", "x", "h-ok", "pending", "",
                      {"family": {"name": "mail", "version": 2}}, "saved")
        self.st.set_status(self.st.outbox()[0]["id"], "posted", issue=n_ok)

        # 4) Redirected issue must not be followed or relabelled.
        ps_red = self.st.pseudonym("sourcetype", "src_red")
        n_red = mock_github.add_issue(f"Source {ps_red}", f"<!-- splunktego:{ps_red} -->\nred")
        n_target = mock_github.add_issue(f"Source {ps_red}", f"<!-- splunktego:{ps_red} -->\nred")
        mock_github.STATE["issues"][n_target]["labels"] = ["untouched"]
        mock_github.STATE["redirect_issues"][n_red] = f"/repos/owner/shapes/issues/{n_target}"
        self.st.queue(ps_red, "sourcetype", "x", "h-red", "pending", "", {"family": {"name": "http", "version": 5}}, "saved")
        self.st.set_status(self.st.outbox()[0]["id"], "posted", issue=n_red)

        res = github.sync_analyzer_labels(self.st, self.gh(), pause_s=0)
        self.assertEqual(mock_github.STATE["issues"][n_fb]["labels"], ["family:http", "coverage:80-100", "feedback"])
        self.assertEqual(mock_github.STATE["issues"][n_ix]["labels"], ["index-tag"])
        self.assertEqual(
            sorted(mock_github.STATE["issues"][n_ok]["labels"]),
            ["analyzer:needs-review", "analyzer:none", "coverage:50-79", "family:http"],
        )
        self.assertEqual(mock_github.STATE["issues"][n_target]["labels"], ["untouched"])
        self.assertEqual(res["failed"], 1)  # redirect counted as failure

        # 5) Global 404 across 10 bound issues must NOT forget any bindings, must report failure and stop immediately.
        self.setUp()
        bound = []
        for i in range(10):
            ps = self.st.pseudonym("sourcetype", f"s404_{i}")
            n = mock_github.add_issue(f"Source {ps}", f"<!-- splunktego:{ps} -->\nbody")
            self.st.queue(ps, "sourcetype", "x", f"h404-{i}", "pending", "",
                          {"family": {"name": "http", "version": 5}}, "saved")
            self.st.set_status(self.st.outbox()[0]["id"], "posted", issue=n)
            bound.append((ps, n))
        mock_github.STATE["fail"] = 404
        mock_github.STATE["requests"].clear()
        res404 = github.sync_analyzer_labels(self.st, self.gh(), pause_s=0)
        self.assertGreater(res404["failed"], 0)
        self.assertEqual(len(mock_github.STATE["requests"]), 1)  # stopped on first stop=True 404
        for ps, n in bound:
            self.assertEqual(self.st.issue_of(ps), n, f"binding for {ps} was wrongly forgotten on 404")

    def test_a2_partial_failure_retries_only_failed_with_pause_and_new_post_label_failure_enqueues_retry(self):
        # A2 (#144): 10 issues, issue #10 fails with 500 -> pass 1 updates 9 and persists only #10 as pending;
        # pass 2 sends only 1 GET + 1 POST (not 10 GETs), honours pause_s, and retries bounded.
        sleeps = []
        gh = github.GitHub("owner/shapes", TOKEN, base=self.base, sleep=sleeps.append)
        issues = []
        for i in range(10):
            ps = self.st.pseudonym("sourcetype", f"batch_{i}")
            n = mock_github.add_issue(f"Source {ps}", f"<!-- splunktego:{ps} -->\nbody")
            mock_github.STATE["issues"][n]["labels"] = ["family:http"]
            self.st.queue(ps, "sourcetype", "x", f"hb-{i}", "pending", "",
                          {"family": {"name": "http", "version": 5}}, "saved")
            self.st.set_status(self.st.outbox()[0]["id"], "posted", issue=n)
            issues.append((ps, n))

        fail_n = issues[-1][1]
        mock_github.STATE["fail_labels_for"][fail_n] = 500
        res1 = github.sync_analyzer_labels(self.st, gh, pause_s=2)
        self.assertEqual(res1["synced"], 9)
        self.assertEqual(res1["failed"], 1)
        self.assertEqual(len(sleeps), 9)  # paused before items 2..10

        # Pass 2: only the 1 failed issue is fetched (1 GET + 1 POST), NOT all 10!
        mock_github.STATE["fail_labels_for"].clear()
        mock_github.STATE["requests"].clear()
        res2 = github.sync_analyzer_labels(self.st, gh, pause_s=2)
        self.assertEqual(res2["synced"], 1)
        self.assertEqual(res2["failed"], 0)
        gets = [r for r in mock_github.STATE["requests"] if r["method"] == "GET"]
        self.assertEqual(len(gets), 1, f"expected 1 GET on retry pass, got {len(gets)}")
        self.assertIn("analyzer:yes", mock_github.STATE["issues"][fail_n]["labels"])

        # After a clean state, a newly posted issue whose label call fails must be persisted pending for retry!
        mock_github.STATE["fail_labels"] = 500
        ps_new, _ = self._queue("brand_new", {"family": {"name": "http", "version": 5}})
        counts = github.post_pending(self.st, gh, pause_s=0)
        self.assertEqual(counts["posted"], 1)
        n_new = self.st.issue_of(ps_new)
        self.assertTrue(github.analyzer_labels_need_sync(self.st))

        mock_github.STATE["fail_labels"] = None
        mock_github.STATE["requests"].clear()
        res3 = github.sync_analyzer_labels(self.st, gh, pause_s=0)
        self.assertEqual(res3["synced"], 1)
        self.assertEqual(res3["failed"], 0)
        self.assertIn("analyzer:yes", mock_github.STATE["issues"][n_new]["labels"])
        self.assertFalse(github.analyzer_labels_need_sync(self.st))

    def test_a2_only_changed_families_resynced(self):
        import json
        ps_http = self.st.pseudonym("sourcetype", "keep_http")
        n_http = mock_github.add_issue(f"Source {ps_http}", f"<!-- splunktego:{ps_http} -->\nh")
        mock_github.STATE["issues"][n_http]["labels"] = ["family:http", "analyzer:yes"]
        self.st.queue(ps_http, "sourcetype", "x", "hh", "pending", "",
                      {"family": {"name": "http", "version": 5}}, "saved")
        self.st.set_status(self.st.outbox()[0]["id"], "posted", issue=n_http)

        ps_mail = self.st.pseudonym("sourcetype", "flip_mail")
        n_mail = mock_github.add_issue(f"Source {ps_mail}", f"<!-- splunktego:{ps_mail} -->\nm")
        mock_github.STATE["issues"][n_mail]["labels"] = ["family:mail", "analyzer:yes"]
        self.st.queue(ps_mail, "sourcetype", "x", "hm", "pending", "",
                      {"family": {"name": "mail", "version": 2}}, "saved")
        self.st.set_status(self.st.outbox()[0]["id"], "posted", issue=n_mail)

        # Previous state had mail=True and http=True; now mail=False while http stayed True ->
        # sync must ONLY touch mail issues, zero GETs for http!
        from voyager.families import ledger
        prev = {f.name: ledger.is_analyzed(f.name) for f in families.FAMILIES}
        prev["mail"] = True
        self.st.set_meta("analyzer_labels_state", json.dumps(prev, sort_keys=True))

        mock_github.STATE["requests"].clear()
        res = github.sync_analyzer_labels(self.st, self.gh(), pause_s=0)
        self.assertEqual(res["synced"], 1)
        paths = [r["path"] for r in mock_github.STATE["requests"]]
        self.assertFalse(any(f"/issues/{n_http}" in p for p in paths), f"unchanged family http was queried: {paths}")
        self.assertEqual(sorted(mock_github.STATE["issues"][n_mail]["labels"]), ["analyzer:none", "family:mail"])

    def test_a3_unregistered_family_name_never_emitted_in_beacon_or_family_label(self):
        # A3 (#145): unregistered stored family names must never leak into beacon metrics/text or GitHub family labels.
        rogue = "private_custom_family_leak"
        ps = self.st.pseudonym("sourcetype", "rogue_src")
        self.st.queue(
            ps, "sourcetype", f"<!-- splunktego:{ps} -->\nbody", "h-rogue", "pending", "",
            {"family": {"name": rogue, "version": 1}, "families": {rogue: {"events": 100, "recognised": 60}}},
            "saved",
        )
        snap = beacon.snapshot(self.st, self.data)
        body = beacon.render(snap)
        self.assertNotIn(rogue, body)
        self.assertNotIn(rogue, snap["coverage"]["no_analyzer"])
        self.assertFalse(any(f == rogue for _, f, _ in snap["coverage"]["under"]))
        self.assertEqual(github.family_label(rogue), github.UNSUPPORTED)

    def test_a4_ledger_distinguishes_unused_from_unknown_usage(self):
        # A4 (#146): dns consumes network without declaring reads_fields, so network.domain must NOT be reported unused.
        from voyager.families import ledger

        snap = ledger.build_ledger()
        by_name = {row["name"]: row for row in snap["families"]}
        net = by_name["network"]
        self.assertFalse(net["field_usage_complete"])
        self.assertIn("dns", net["undeclared_field_analyzers"])
        self.assertNotIn("domain", net["fields_unused"])
        self.assertIn("domain", net["fields_unknown_usage"])

        # Families with zero analyzers (mail) honestly have complete usage and all fields unused.
        self.assertTrue(by_name["mail"]["field_usage_complete"])
        self.assertIn("subject", by_name["mail"]["fields_unused"])
        self.assertEqual(by_name["mail"]["fields_unknown_usage"], ())
        # Directory is now analyzed with complete field declarations covering all its fields.
        self.assertTrue(by_name["directory"]["field_usage_complete"])
        self.assertEqual(by_name["directory"]["fields_unused"], ())

    def test_a1_round3_exact_owned_labels_only_and_first_line_marker(self):
        # A1 (#143):
        # 1) Manual labels under family:/coverage:/analyzer: prefixes (family:review, coverage:manual,
        #    analyzer:needs-review) must NEVER be removed on direct set_family_label or full-retry sync.
        prof = {"family": {"name": "http", "version": 5, "scores": [["http", 0.95]]}}
        ps_full, _ = self._queue("full_retry_src", prof)
        mock_github.STATE["fail_labels"] = 500
        self.assertEqual(github.post_pending(self.st, self.gh(), pause_s=0)["posted"], 1)
        n_full = self.st.issue_of(ps_full)
        mock_github.STATE["fail_labels"] = None
        mock_github.STATE["issues"][n_full]["labels"] = [
            "family:windows", "coverage:0-49", "analyzer:none",
            "family:review", "coverage:manual", "analyzer:needs-review",
        ]
        res = github.sync_analyzer_labels(self.st, self.gh(), pause_s=0)
        self.assertEqual(res["synced"], 1)
        self.assertEqual(res["failed"], 0)
        self.assertEqual(
            sorted(mock_github.STATE["issues"][n_full]["labels"]),
            [
                "analyzer:needs-review", "analyzer:yes",
                "coverage:80-100", "coverage:manual",
                "family:http", "family:review",
            ],
        )

        # Direct set_family_label must also preserve manual prefix labels while replacing generated ones.
        mock_github.STATE["issues"][n_full]["labels"] = [
            "unsupported", "coverage:50-79", "analyzer:none",
            "family:review", "coverage:manual", "analyzer:needs-review",
        ]
        self.assertTrue(github.set_family_label(self.st, self.gh(), ps_full, n_full, lambda m: None))
        self.assertEqual(
            sorted(mock_github.STATE["issues"][n_full]["labels"]),
            [
                "analyzer:needs-review", "analyzer:yes",
                "coverage:80-100", "coverage:manual",
                "family:http", "family:review",
            ],
        )

        # 2) Feedback issue with exact Source title quoting the marker on a later line (or inline)
        #    must NOT be labelled by either sync_analyzer_labels or set_family_label.
        ps_quote = self.st.pseudonym("sourcetype", "quoted_marker")
        n_quote = mock_github.add_issue(
            f"Source {ps_quote}",
            f"User feedback quoting an earlier report:\n> <!-- splunktego:{ps_quote} -->\n",
        )
        mock_github.STATE["issues"][n_quote]["labels"] = ["feedback"]
        self.st.queue(ps_quote, "sourcetype", "x", "hq", "pending", "", prof, "saved")
        self.st.set_status(self.st.outbox()[0]["id"], "posted", issue=n_quote)

        ps_inline = self.st.pseudonym("sourcetype", "inline_marker")
        n_inline = mock_github.add_issue(
            f"Source {ps_inline}",
            f"Quoting <!-- splunktego:{ps_inline} --> on line 1\n",
        )
        mock_github.STATE["issues"][n_inline]["labels"] = ["feedback"]
        self.st.queue(ps_inline, "sourcetype", "x", "hi", "pending", "", prof, "saved")
        self.st.set_status(self.st.outbox()[0]["id"], "posted", issue=n_inline)

        self.assertFalse(github.set_family_label(self.st, self.gh(), ps_quote, n_quote, lambda m: None))
        self.assertFalse(github.set_family_label(self.st, self.gh(), ps_inline, n_inline, lambda m: None))
        self.st.set_meta("analyzer_labels_state", "{}")
        github.sync_analyzer_labels(self.st, self.gh(), pause_s=0)
        self.assertEqual(mock_github.STATE["issues"][n_quote]["labels"], ["feedback"])
        self.assertEqual(mock_github.STATE["issues"][n_inline]["labels"], ["feedback"])

    def test_a2_round3_label_stop_breaks_before_next_body_in_post_after_job_and_post_pending(self):
        # A2 (#144): when the first label POST hits 403 (stop=True), mark body 1 posted, keep its label
        # queued, and break immediately before body 2 — zero further HTTP requests.
        import types
        from voyager import secret_store

        prof = {"family": {"name": "http", "version": 5}}
        # 1) Direct post_pending caller (without _stopped) with 3 pending bodies
        ps1, e1 = self._queue("stop_one", prof)
        ps2, e2 = self._queue("stop_two", prof)
        ps3, e3 = self._queue("stop_three", prof)
        mock_github.STATE["fail_labels"] = 403
        mock_github.STATE["requests"].clear()
        counts = github.post_pending(self.st, self.gh(), pause_s=0)
        self.assertEqual(counts["posted"], 1)
        self.assertEqual(len(mock_github.STATE["issues"]), 1)
        self.assertIsNone(self.st.entry(e1))
        self.assertIsNotNone(self.st.entry(e2))
        self.assertIsNotNone(self.st.entry(e3))
        self.assertTrue(github.analyzer_labels_need_sync(self.st))
        # Requests must stop right at the first 403 label POST (no requests for issue 2 or 3).
        last_req = mock_github.STATE["requests"][-1]
        self.assertEqual(last_req["method"], "POST")
        self.assertTrue(last_req["path"].endswith("/labels"))

        # 2) Real post_after_job with 3 pending bodies and fail_labels=403
        self.setUp()
        secret_store.set_secret(self.data, "github_token", TOKEN)
        p1, id1 = self._queue("job_one", prof)
        p2, id2 = self._queue("job_two", prof)
        p3, id3 = self._queue("job_three", prof)
        mock_github.STATE["fail_labels"] = 403
        mock_github.STATE["requests"].clear()
        args = types.SimpleNamespace(
            post=True,
            repo="owner/shapes",
            data_dir=str(self.data),
            proxy_url="",
            proxy_user="",
            github_api=self.base,
            pause_s=0,
        )
        job_counts = github.post_after_job(args, lambda m: None)
        self.assertEqual(job_counts["posted"], 1)
        self.assertEqual(len(mock_github.STATE["issues"]), 1)
        self.assertIsNone(self.st.entry(id1))
        self.assertIsNotNone(self.st.entry(id2))
        self.assertIsNotNone(self.st.entry(id3))
        self.assertTrue(github.analyzer_labels_need_sync(self.st))
        # Exact stop at the first 403 label POST: 0 extra requests after it (no body 2/3, no sync pass).
        label_posts = [r for r in mock_github.STATE["requests"] if r["path"].endswith("/labels")]
        self.assertEqual(len(label_posts), 1)
        self.assertIs(mock_github.STATE["requests"][-1], label_posts[0])


if __name__ == "__main__":
    unittest.main()
