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

        for name in ("http", "windows", "network", "unix", "app"):
            self.assertTrue(by_name[name]["analyzed"], name)
            self.assertEqual(by_name[name]["status"], "analyzed", name)
            self.assertEqual(by_name[name]["analyzer_status"], "required", name)
            self.assertTrue(by_name[name]["analyzers"], name)

        for name in ("directory", "mail"):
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
        # Analyzed family -> analyzer:yes; parsed-no-analyzer (directory, mail) and unsupported -> analyzer:none
        ps_http, _ = self._queue("src_http", {"family": {"name": "http", "version": 5}})
        ps_dir, _ = self._queue("src_dir", {"family": {"name": "directory", "version": 2}})
        ps_mail, _ = self._queue("src_mail", {"family": {"name": "mail", "version": 2}})
        ps_unk, _ = self._queue("src_unk", {"family": {"name": None, "version": None}})
        github.post_pending(self.st, self.gh(), pause_s=0)

        self.assertEqual(sorted(mock_github.STATE["issues"][self.st.issue_of(ps_http)]["labels"]),
                         ["analyzer:yes", "family:http"])
        self.assertEqual(sorted(mock_github.STATE["issues"][self.st.issue_of(ps_dir)]["labels"]),
                         ["analyzer:none", "family:directory"])
        self.assertEqual(sorted(mock_github.STATE["issues"][self.st.issue_of(ps_mail)]["labels"]),
                         ["analyzer:none", "family:mail"])
        self.assertEqual(sorted(mock_github.STATE["issues"][self.st.issue_of(ps_unk)]["labels"]),
                         ["analyzer:none", "unsupported"])

        # Simulate an older issue posted before analyzer:* existed, plus an investigation issue that must be skipped
        n_dir = self.st.issue_of(ps_dir)
        mock_github.STATE["issues"][n_dir]["labels"] = ["family:directory", "hand-label"]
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
        self.assertEqual(sorted(mock_github.STATE["issues"][n_dir]["labels"]),
                         ["analyzer:none", "family:directory", "hand-label"])
        self.assertEqual(mock_github.STATE["issues"][n_inv]["labels"], ["investigation"])

        # Second sync with unchanged signature makes zero GitHub requests
        mock_github.STATE["requests"].clear()
        res2 = github.sync_analyzer_labels(self.st, self.gh(), pause_s=0)
        self.assertTrue(res2["skipped"])
        self.assertEqual(mock_github.STATE["requests"], [])

        # Failed label sync must NOT persist the new signature (so next run retries)
        self.st.set_meta("analyzer_labels_sig", "stale-sig")
        mock_github.STATE["issues"][n_dir]["labels"] = ["family:directory"]
        mock_github.STATE["fail_labels"] = 500
        res3 = github.sync_analyzer_labels(self.st, self.gh(), pause_s=0)
        self.assertGreater(res3["failed"], 0)
        self.assertEqual(self.st.get_meta("analyzer_labels_sig"), "stale-sig")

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
        self.assertIn("Analyzer coverage: 2 of 4 family-matched source(s) have a compatible analyzer.", body)
        self.assertIn("Parsed, no analyzer yet: 2 source(s) (directory 1, mail 1).", body)
        self.assertNotIn(secret_src, body)


if __name__ == "__main__":
    unittest.main()
