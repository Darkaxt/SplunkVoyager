"""Release 13.3 (Y1-Y4): passwords the report finds in clear are searched again as mapped values of the kind
credential, until no new one is found; such a value is named by its tag and shape everywhere but the report's
Credentials found table (page, job log, folder names, logged searches, graph, the report's other sections, digest).
Invented fixtures only (documentation addresses, example domains)."""
from voyager import published
import contextlib
import hashlib
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

CLEAR = "Zq7!mPw2xL"          # in clear, 10 characters: searched
SHORT = "ab1!x"               # in clear, 5 characters: not searched
NEXT = "Tr0ub4dor&3"          # found in clear by the first search: left to a later job (one round per job)
HMAC = "hmac-sha256:" + "9f2c" * 16
TAG = "cred-" + hashlib.sha256(CLEAR.encode()).hexdigest()[:8]


def found(*rows):
    return [{"ref": f"K{i}", "value": v, "verdict": verdict, "shape": "x"} for i, (v, verdict) in enumerate(rows, 1)]


def write(p, obj):
    Path(p).parent.mkdir(parents=True, exist_ok=True)
    Path(p).write_text(json.dumps(obj), encoding="utf-8")


def case_with(ed, seeds, creds):
    write(Path(ed) / "case.json", {"seeds": seeds})
    write(published.path(Path(ed), "credentials_found.json"), creds)


class PendingTest(unittest.TestCase):
    """Y1: what the step searches."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ed = Path(self.tmp.name) / "inv" / "entities"
        case_with(self.ed, [{"value": "203.0.113.9"}],
                  found((CLEAR, "in clear"), (SHORT, "in clear"), (HMAC, "hashed"), (CLEAR, "in clear")))

    def test_only_clear_values_of_six_or_more(self):
        from voyager import cred_seeds
        self.assertEqual(cred_seeds.pending(self.ed), [CLEAR])

    def test_a_mapped_value_is_not_searched_again(self):
        from voyager import cred_seeds
        write(self.ed / "case.json", {"seeds": [{"value": CLEAR, "kind": "credential"}]})
        self.assertEqual(cred_seeds.pending(self.ed), [])

    def test_an_unmapped_value_is_not_searched_again(self):
        from voyager import cred_seeds
        cred_seeds.dismiss(self.ed, [CLEAR])
        self.assertEqual(cred_seeds.pending(self.ed), [])

    def test_a_value_with_spaces_is_searched_as_the_search_maps_it(self):
        # review of 13.3: the search maps the value stripped; pending kept the spaces, so the step never converged
        from voyager import cred_seeds
        write(published.path(self.ed, "credentials_found.json"), found((f" {CLEAR} ", "in clear")))
        self.assertEqual(cred_seeds.pending(self.ed), [CLEAR])
        write(self.ed / "case.json", {"seeds": [{"value": CLEAR, "kind": "credential"}]})
        self.assertEqual(cred_seeds.pending(self.ed), [])

    def test_a_case_about_an_account_searches_only_its_own_passwords(self):
        """Owner, 2026-12-22: one selected account came back with everybody's events, as every password met in its logs
        was searched, and the events of that search brought in more passwords."""
        from voyager import cred_seeds
        rows = [{"ref": f"K{i}", "value": f"Ex4mple!Pass{i}", "verdict": "in clear", "account": a}
                for i, a in enumerate(("jdoe", "CORP\\JDoe", "OTHER\\jdoe", "asmith", "jdoe2", "", None))]
        write(published.path(self.ed, "credentials_found.json"), rows)
        every = [r["value"] for r in rows]

        def pending(*selected, **kv):
            write(self.ed / "case.json", {"seeds": [{"value": v} for v in selected] + kv.get("added", [])})
            return cred_seeds.pending(self.ed)
        self.assertEqual(pending("CORP\\jdoe"), every[:2])
        self.assertEqual(pending("jdoe@corp"), every[:2])
        self.assertEqual(pending("jdoe"), every[:3])
        self.assertEqual(pending("jdoe", "asmith"), every[:4])
        # an account the app added by itself (a 4648 target, a searched password) opens no door
        self.assertEqual(pending("CORP\\jdoe", added=[{"value": "asmith", "kind": "explicit_account"},
                                                       {"value": "Zz9!other", "kind": "credential"}]), every[:2])
        for not_an_account in ("203.0.113.9", "shop.example.com", "http://shop.example.com/x", "d" * 40):
            self.assertEqual(pending(not_an_account), every, not_an_account)
        self.assertEqual(pending("CORP\\jdoe", "203.0.113.9"), every)

    def test_a_domain_is_the_same_in_its_short_and_its_dotted_form(self):
        """#332: one log writes the short domain, another the dotted one or an address. #333: a host is no account."""
        from voyager import cred_seeds
        accounts = ("CORP\\jdoe", "jdoe@corp.example.com", "jdoe@corp.example.net", "jdoe@other.example.com")
        rows = [{"ref": f"K{i}", "value": f"Ex4mple!Pass{i}", "verdict": "in clear", "account": a}
                for i, a in enumerate(accounts)]
        write(published.path(self.ed, "credentials_found.json"), rows)
        every = [r["value"] for r in rows]

        def pending(value, **kv):
            write(self.ed / "case.json", {"seeds": [{"value": value, **kv}]})
            return cred_seeds.pending(self.ed)
        self.assertEqual(pending("CORP\\jdoe"), every[:3])
        self.assertEqual(pending("jdoe@corp.example.com"), every[:2])
        self.assertEqual(pending("srv01.corp.local"), every)
        self.assertEqual(pending("jane.doe"), [])              # an account nobody's password names: nobody else's
        self.assertEqual(pending("jdoe", slug=None), every)

    def test_no_report_yet_nothing_pending(self):
        from voyager import cred_seeds
        published.path(self.ed, "credentials_found.json").unlink()
        self.assertEqual(cred_seeds.pending(self.ed), [])

    def test_cloud_secret_access_keys_never_auto_seeded_and_previously_seeded_ones_pruned(self):
        """Release 18.34 (Bug #4): API keys / secret_access_keys share one classifier between triage and
        cred_seeds — never auto-seeded as passwords, and previously auto-seeded ones are pruned."""
        from voyager import cred_seeds
        from voyager.analyzers.incident import creds
        api_sec = "K9mP!xQ2wR7#vN4zL8"   # short enough to look password-like without field context
        self.assertEqual(creds.verdict(api_sec, fields=("secret_access_key",))[0], creds.TOKEN)
        self.assertEqual(creds.cred_type(api_sec, ("secret_access_key",), creds.TOKEN), "API Key")
        self.assertFalse(cred_seeds.is_password(api_sec, fields=("secret_access_key",)))
        self.assertFalse(cred_seeds.is_password(api_sec, fields=("api_key",)))
        self.assertFalse(cred_seeds.is_password(api_sec, fields=("client_secret",)))
        # Even if an old credentials_found.json wrote verdict="in clear" with fields/cred_type, pending() skips it
        case_with(
            self.ed,
            [
                {"value": "203.0.113.9"},
                {"value": api_sec, "kind": "credential", "slug": "02_cred-oldkey"},
            ],
            [
                {"ref": "K1", "value": CLEAR, "verdict": "in clear", "shape": "x",
                 "fields": ["password field"], "cred_type": "Password"},
                {"ref": "K2", "value": api_sec, "verdict": "token", "shape": "x",
                 "fields": ["secret_access_key field"], "cred_type": "API Key"},
            ],
        )
        self.assertEqual(cred_seeds.pending(self.ed), [CLEAR])
        pruned_vals = [s["value"] for s, _ in cred_seeds.auto_added(self.ed)]
        self.assertIn(api_sec, pruned_vals)

    def test_tag_and_label(self):
        from voyager import cred_seeds
        self.assertEqual(cred_seeds.tag(CLEAR), TAG)
        self.assertEqual(cred_seeds.label(CLEAR), "a password found in clear")   # 14.2: never the tag

    def test_overlapping_forms_keep_boundaries_and_mask_unicode_case_matches(self):
        from voyager import cred_seeds
        from voyager.analyzers.incident import _hider

        values = ["Star!123", "Star!123+", "!123", "Star!123+tail", "!star!123"]
        case_with(self.ed, [], found(*((v, "in clear") for v in values)))
        mask = cred_seeds.masker(values, self.ed)
        self.assertEqual(mask("Star!123+tail Star!123+x x!star!123 xStar!123 Star!1234"),
                         "password K4 password K2x xpassword K5 xStarpassword K3 Star!1234")
        self.assertEqual(mask("ſTAR!123"), "password K1")
        hide = _hider([{"creds": [{"value": v, "n": f"K{i}"} for i, v in enumerate(values, 1)]}])
        self.assertEqual(hide("Star!123+tail Star!123/a Star!123.example star!123"),
                         "password K4 Star!123/a Star!123.example starpassword K3")

    def test_masker_replaces_every_form(self):
        from urllib.parse import quote
        from voyager import cred_seeds
        m = cred_seeds.masker([CLEAR])
        got = m(f"a {CLEAR} b {quote(CLEAR, safe='')} c")
        self.assertNotIn(CLEAR, got)
        self.assertNotIn(quote(CLEAR, safe=""), got)
        self.assertIn("a password found in clear", got)
        self.assertEqual(cred_seeds.masker([])("same"), "same")


class LoopTest(unittest.TestCase):
    """Y1: search, graph, report: one round per job; the values never on a command line."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ed = Path(self.tmp.name) / "inv" / "entities"
        case_with(self.ed, [{"value": "203.0.113.9"}], found((CLEAR, "in clear"), (SHORT, "in clear")))
        self.calls = []

    def test_the_steps_run_with_this_interpreter(self):
        # 13.3 full suite: the job runner fills in "{python}" only on its own step, not on the commands given here
        import sys
        from voyager import cred_seeds
        cred_seeds.loop(self.ed, ["{python}", "-m", "x", "seeds"], ["{python}", "-m", "x", "report"],
                        run=self.fake(report_adds=None))
        self.assertTrue(self.calls)
        self.assertEqual({c[0] for c in self.calls}, {sys.executable})

    def fake(self, add=True, report_adds=NEXT, fail=None):
        rounds = {"n": 0}

        def run(argv):
            self.calls.append(list(argv))
            name = argv[3]
            if fail == name:
                return 2
            if name == "seeds" and add:
                from voyager import cred_seeds
                case = json.loads((self.ed / "case.json").read_text())
                case["seeds"] += [{"value": v, "kind": "credential"} for v in cred_seeds.pending(self.ed)]
                write(self.ed / "case.json", case)
            if name == "report":
                rounds["n"] += 1
                if rounds["n"] == 1 and report_adds:
                    write(published.path(self.ed, "credentials_found.json"),
                          found((CLEAR, "in clear"), (SHORT, "in clear"), (report_adds, "in clear")))
            return 0
        return run

    def loop(self, run):
        from voyager import cred_seeds
        return cred_seeds.loop(self.ed, ["py", "-m", "x", "seeds", "case"], ["py", "-m", "x", "report"], run=run)

    def test_one_credential_round_per_job(self):
        """545f837 follow-up: a password the round's report finds (NEXT) is not searched in the same job."""
        from voyager import cred_seeds
        self.assertEqual(self.loop(self.fake()), 0)
        self.assertEqual([c[3] for c in self.calls], ["seeds", "report"])           # R13: no graph build
        self.assertEqual(cred_seeds.pending(self.ed), [NEXT])                        # a later job's round
        seeds = [c for c in self.calls if c[3] == "seeds"]
        self.assertTrue(all(c[-1] == "--credentials" for c in seeds))
        for c in self.calls:
            for v in (CLEAR, NEXT, SHORT):
                self.assertNotIn(v, " ".join(c))

    def test_nothing_pending_runs_nothing(self):
        write(published.path(self.ed, "credentials_found.json"), found((SHORT, "in clear"), (HMAC, "hashed")))
        self.assertEqual(self.loop(self.fake()), 0)
        self.assertEqual(self.calls, [])

    def test_a_failed_step_stops(self):
        self.assertEqual(self.loop(self.fake(fail="report")), 2)
        self.assertEqual([c[3] for c in self.calls], ["seeds", "report"])

    def test_a_search_that_maps_nothing_does_not_loop(self):
        self.assertNotEqual(self.loop(self.fake(add=False, report_adds=None)), 0)
        self.assertEqual([c[3] for c in self.calls], ["seeds"])

    def test_stale_auto_added_seeds_are_pruned_and_report_rewritten_immediately(self):
        """Issue #1 (#7658863179): when a newly written report drops a previously auto-mapped credential seed,
        loop() prunes it from case.json and rewrites the report right away without waiting for another page open."""
        case_with(
            self.ed,
            [{"value": "203.0.113.9"}, {"value": "OldPass99!", "kind": "credential", "slug": "02_cred-deadbeef"}],
            found((CLEAR, "in clear")),
        )
        self.assertEqual(self.loop(self.fake(report_adds=None)), 0)
        stay = [s["value"] for s in json.loads((self.ed / "case.json").read_text())["seeds"]]
        self.assertNotIn("OldPass99!", stay)
        self.assertIn(CLEAR, stay)
        self.assertEqual([c[3] for c in self.calls], ["report", "seeds", "report"])

    def test_incomplete_seeds_are_auto_searched_once_inside_loop(self):
        """Release 18.4: cred_seeds.loop() automatically searches any incomplete seeds in one combined --incomplete
        Splunk search right after the report runs, without needing manual triggers or page reloads, and never loops."""
        from voyager import cred_seeds
        case_with(
            self.ed,
            [
                {"value": "203.0.113.9", "group": "g01_ip", "gi": 0, "earliest": "-7d", "latest": "now", "done": True},
                {"value": "198.51.100.7", "group": "g02_inc", "gi": 0, "earliest": "-7d", "latest": "now"},
            ],
            found((SHORT, "in clear")),
        )
        self.assertEqual(cred_seeds.incomplete(self.ed), ["198.51.100.7"])
        self.assertEqual(self.loop(self.fake(report_adds=None)), 0)
        self.assertEqual([c[3] for c in self.calls], ["seeds", "report"])
        self.assertIn("--incomplete", self.calls[0])
        self.assertNotIn("--credentials", self.calls[0])


class SeedSearchTest(unittest.TestCase):
    """Y1, Y2: pivot_graph seeds --credentials reads the values from the report's file, maps them as credentials,
    and names them by their tag in its log, its folders and its logged searches."""

    def test_search(self):
        from voyager import pivot_graph
        with tempfile.TemporaryDirectory() as t:
            ed = Path(t) / "inv" / "entities"
            case_with(ed, [], found((CLEAR, "in clear"), (SHORT, "in clear")))
            seen = []

            def export(args, query, out_dir, earliest, latest, chunk, fmt, masks=(), **kw):
                seen.append((query, list(masks), str(out_dir)))
                print(f">>> export {pivot_graph.mask_all(query, masks) if masks else query}")
                return 0
            out = io.StringIO()
            argv = ["pivot_graph.py", "seeds", str(ed), "--earliest=-7d", "--latest=now", "--dry-run", "--credentials"]
            with mock.patch.object(sys, "argv", argv), mock.patch.object(pivot_graph, "run_export", export), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                pivot_graph.main()
            case = json.loads((ed / "case.json").read_text())
            self.assertEqual([(s["value"], s.get("kind")) for s in case["seeds"]], [(CLEAR, "credential")])
            self.assertNotIn(CLEAR, case["seeds"][0]["slug"])
            self.assertTrue(seen)
            self.assertIn(CLEAR, seen[0][1])                                   # the logged search is masked
            self.assertNotIn(CLEAR, out.getvalue())
            self.assertIn("a password found in clear", out.getvalue())
            for p in ed.rglob("*"):
                self.assertNotIn(CLEAR, p.name)

    def test_run_group_handles_sparse_gi_and_resets_stale_manifest_after_member_removed(self):
        """Release 18.14 (issue #1): removing a noisy member from an already-started group leaves sparse gi
        indices (e.g. {0, 2}) and an unfinished raw manifest.json from the old query; run_group() must look up
        by gi (never IndexError on members[i]), reuse completed Stage 1, and reset the stale unfinished raw pull."""
        from voyager import pivot_graph
        with tempfile.TemporaryDirectory() as t:
            ed = Path(t) / "inv" / "entities"
            gid = "g03_sparse"
            write(ed / "case.json", {
                "seeds": [
                    {"value": "203.0.113.9", "slug": "01_ip", "group": gid, "gi": 0, "earliest": "-7d", "latest": "now"},
                    {"value": "198.51.100.7", "slug": "03_ip2", "group": gid, "gi": 2, "earliest": "-7d", "latest": "now"},
                ],
                "groups": {gid: {"values": ["203.0.113.9", "198.51.100.7"], "earliest": "-7d", "latest": "now"}},
            })
            # Stage 1 already finished with columns s0 and s2 (old query hash)
            s1 = ed / "groups" / gid / "stage1"
            s1.mkdir(parents=True)
            write(s1 / "manifest.json", {"query_sha256": "old-s1-hash", "windows": [{"state": "done"}]})
            (s1 / "part-0001.jsonl").write_text(
                json.dumps({"index": "net", "sourcetype": "proxy", "_time": "2026-11-16T10:00:00Z", "s0": "5", "s2": "8"}) + "\n",
                encoding="utf-8",
            )
            # Raw pull for net/proxy was interrupted with a different (old) query_sha256
            raw_dir = ed / "groups" / gid / "raw" / "net__proxy"
            raw_dir.mkdir(parents=True)
            write(raw_dir / "manifest.json", {"query_sha256": "old-raw-hash", "windows": [{"state": "running"}]})
            seen = []

            def fake_export(args, query, out_dir, earliest, latest, chunk, fmt, masks=(), **kw):
                seen.append((str(out_dir), (Path(out_dir) / "manifest.json").exists()))
                Path(out_dir).mkdir(parents=True, exist_ok=True)
                return 0

            ns = pivot_graph.argparse.Namespace(
                case=str(ed), base_search="", earliest="-7d", latest="now", chunk_stage1="1d",
                no_variants=True, dry_run=False, stage1_only=False, include=[], max_events=500000,
                min_window_events=1, max_window_events=50000, gap_hours=4,
            )
            out = io.StringIO()
            with mock.patch.object(pivot_graph, "run_export", fake_export), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                rc = pivot_graph.run_group(ns, gid)
            self.assertEqual(rc, 0, out.getvalue())
            # Stage 1 was reused (not re-exported); raw pull had its stale manifest.json reset before export
            self.assertEqual(len(seen), 1)
            self.assertTrue(seen[0][0].endswith("net__proxy"))
            self.assertFalse(seen[0][1])
            case = json.loads((ed / "case.json").read_text())
            self.assertTrue(all(s.get("done") for s in case["seeds"]))

    def test_a_group_made_before_searches_were_recorded_clips_to_its_stage1_bounds(self):
        """A group made before Release 19.1 keeps only its relative bounds ("-7d"); resuming it clips the raw
        windows to the bounds its stage 1 recorded, never to "-7d" read again now (which would drop them)."""
        from datetime import datetime, timezone
        from voyager import pivot_graph
        t = int(datetime(2026, 11, 16, 10, tzinfo=timezone.utc).timestamp())
        with tempfile.TemporaryDirectory() as tmp:
            ed = Path(tmp) / "inv" / "entities"
            gid = "g01_legacy"
            write(ed / "case.json", {
                "seeds": [{"value": "203.0.113.9", "slug": "01_ip", "group": gid, "gi": 0,
                           "earliest": "-7d", "latest": "now"}],
                "groups": {gid: {"values": ["203.0.113.9"], "earliest": "-7d", "latest": "now"}},
            })
            s1 = ed / "groups" / gid / "stage1"
            s1.mkdir(parents=True)
            write(s1 / "manifest.json", {"query_sha256": "old", "earliest": t + 1800, "latest": t + 7200,
                                         "windows": [{"state": "done"}]})
            (s1 / "part-0001.jsonl").write_text(json.dumps(
                {"index": "net", "sourcetype": "proxy", "_time": "2026-11-16T10:00:00Z", "s0": "5"}) + "\n",
                encoding="utf-8")
            seen = []

            def fake_export(args, query, out_dir, earliest, latest, chunk, fmt, masks=(), **kw):
                seen.append(kw.get("windows"))
                Path(out_dir).mkdir(parents=True, exist_ok=True)
                return 0

            ns = pivot_graph.argparse.Namespace(
                case=str(ed), base_search="", earliest="-7d", latest="now", chunk_stage1="1d",
                no_variants=True, dry_run=False, stage1_only=False, include=[], max_events=500000,
                min_window_events=1, max_window_events=50000, gap_hours=4,
            )
            out = io.StringIO()
            with mock.patch.object(pivot_graph, "_manifest_state", return_value="done"), \
                    mock.patch.object(pivot_graph, "run_export", fake_export), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                rc = pivot_graph.run_group(ns, gid)
            self.assertEqual(rc, 0, out.getvalue())
            self.assertEqual(seen, [[(t + 1800, t + 3600)]])

    def _legacy_group(self, tmp, stage1=None):
        """A group made before Release 19.1: relative bounds and no recorded search."""
        ed = Path(tmp) / "inv" / "entities"
        gid = "g01_legacy"
        write(ed / "case.json", {
            "seeds": [{"value": "203.0.113.9", "slug": "01_ip", "group": gid, "gi": 0,
                       "earliest": "-7d", "latest": "now"}],
            "groups": {gid: {"values": ["203.0.113.9"], "earliest": "-7d", "latest": "now"}},
        })
        if stage1 is not None:
            write(ed / "groups" / gid / "stage1" / "manifest.json", stage1)
        return ed, gid

    def _run_group(self, ed, gid, rc=0):
        from voyager import pivot_graph
        calls = []

        def fake_export(args, query, out_dir, earliest, latest, chunk, fmt, masks=(), **kw):
            calls.append((Path(out_dir).name, earliest, latest))
            return rc

        ns = pivot_graph.argparse.Namespace(
            case=str(ed), base_search="", earliest="-7d", latest="now", chunk_stage1="1d",
            no_variants=True, dry_run=False, stage1_only=False, include=[], max_events=500000,
            min_window_events=1, max_window_events=50000, gap_hours=4,
        )
        out = io.StringIO()
        with mock.patch.object(pivot_graph, "run_export", fake_export), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            pivot_graph.run_group(ns, gid)
        return calls, json.loads((ed / "case.json").read_text())["groups"][gid].get("search")

    def test_a_legacy_group_whose_stage1_is_reset_searches_its_original_span_again(self):
        """Its members changed while stage 1 was unfinished: the fresh stage 1 covers the span the group was
        first searched over (its manifest's bounds), not "-7d" read again now, and that span is kept."""
        with tempfile.TemporaryDirectory() as tmp:
            ed, gid = self._legacy_group(tmp, {"query_sha256": "old", "earliest": 1795300000,
                                               "latest": 1795900000,
                                               "windows": [{"state": "done"}, {"state": "pending"}]})
            calls, search = self._run_group(ed, gid, rc=1)
            self.assertEqual(calls, [("stage1", "1795300000", "1795900000")])
            self.assertEqual((search["earliest"], search["latest"]), (1795300000, 1795900000))
            calls, _ = self._run_group(ed, gid, rc=1)               # the manifest is gone: the kept span is used
            self.assertEqual(calls, [("stage1", "1795300000", "1795900000")])

    def test_a_legacy_group_never_searched_keeps_the_span_of_its_first_search(self):
        with tempfile.TemporaryDirectory() as tmp:
            ed, gid = self._legacy_group(tmp)
            first, search = self._run_group(ed, gid, rc=1)
            self.assertIsInstance(search["earliest"], int)
            self.assertEqual(first[0], ("stage1", str(search["earliest"]), str(search["latest"])))
            later, _ = self._run_group(ed, gid, rc=1)
            self.assertEqual(later, first)

    def _seeds(self, ed, iocs, rc=1):
        """The supported retry: `seeds` over the same values, its stage-1 search interrupted (rc) as asked."""
        from voyager import pivot_graph
        calls = []

        def fake_export(args, query, out_dir, earliest, latest, chunk, fmt, masks=(), **kw):
            calls.append((Path(out_dir).name, earliest, latest))
            return rc

        ns = pivot_graph.argparse.Namespace(
            case=str(ed), iocs=list(iocs), incomplete=False, credentials=False, reset_range=False,
            base_search="", earliest="-7d", latest="now", chunk_stage1="1d", no_variants=True, dry_run=False,
            stage1_only=False, include=[], max_events=500000, min_window_events=1, max_window_events=50000,
            gap_hours=4,
        )
        out = io.StringIO()
        with mock.patch.object(pivot_graph, "run_export", fake_export), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out), self.assertRaises(SystemExit):
            pivot_graph.cmd_seeds(ns)
        return calls, json.loads((ed / "case.json").read_text())

    def test_a_reset_then_interrupted_legacy_search_is_retried_over_its_original_span(self):
        """Reset (members changed), interrupted before any stage-1 progress, retried: the zero-progress retry keeps
        the team and the span the group was first searched over, never "-7d" read again."""
        from voyager import pivot_graph
        with tempfile.TemporaryDirectory() as tmp:
            ed, gid = self._legacy_group(tmp, {"query_sha256": "old", "earliest": 1795300000,
                                               "latest": 1795900000,
                                               "windows": [{"state": "done"}, {"state": "pending"}]})
            case = json.loads((ed / "case.json").read_text())
            case["seeds"].append({"value": "198.51.100.7", "slug": "02_ip", "group": gid, "gi": 1,
                                  "earliest": "-7d", "latest": "now"})
            case["groups"][gid]["values"].append("198.51.100.7")
            write(ed / "case.json", case)
            first, _ = self._seeds(ed, ["203.0.113.9"])
            self.assertEqual(first, [("stage1", "1795300000", "1795900000")])     # the reset, then interrupted
            again, case = self._seeds(ed, ["203.0.113.9"])
            self.assertEqual(again, [("stage1", "1795300000", "1795900000")])
            groups = {s.get("group") for s in case["seeds"]}
            self.assertEqual(len(groups), 1)                                    # the same team, together
            g = case["groups"][groups.pop()]
            self.assertEqual((g["search"]["earliest"], g["search"]["latest"]), (1795300000, 1795900000))
            # its options were assumed from the job that resumed it: never offered as the original search
            self.assertTrue(g["search"].get("assumed"))
            got, why = pivot_graph.legacy_definition(ed, case, case["seeds"][0])
            self.assertIsNone(got)
            self.assertIn("assumed", why)

    def test_a_legacy_search_with_only_pending_windows_keeps_its_planned_span(self):
        with tempfile.TemporaryDirectory() as tmp:
            ed, gid = self._legacy_group(tmp, {"query_sha256": "old", "earliest": 1795300000,
                                               "latest": 1795900000, "windows": [{"state": "pending"}]})
            calls, _ = self._seeds(ed, ["203.0.113.9"])
            self.assertEqual(calls, [("stage1", "1795300000", "1795900000")])

    def test_a_retry_interrupted_right_after_the_old_folder_goes_keeps_the_original_span(self):
        """The folder held the only record of the span (its stage-1 manifest): the kept definition is in case.json
        before it goes, so a retry after an interruption there still searches the original span, marked assumed."""
        from voyager import pivot_graph
        real = shutil.rmtree

        def interrupted(path, *a, **kw):
            real(path, *a, **kw)
            raise RuntimeError("interrupted")

        with tempfile.TemporaryDirectory() as tmp:
            ed, gid = self._legacy_group(tmp, {"query_sha256": "old", "earliest": 1795300000,
                                               "latest": 1795900000, "windows": [{"state": "pending"}]})
            ns = pivot_graph.argparse.Namespace(
                case=str(ed), iocs=["203.0.113.9"], incomplete=False, credentials=False, reset_range=False,
                base_search="", earliest="-7d", latest="now", chunk_stage1="1d", no_variants=True, dry_run=False,
                stage1_only=False, include=[], max_events=500000, min_window_events=1, max_window_events=50000,
                gap_hours=4,
            )
            with mock.patch.object(pivot_graph.shutil, "rmtree", interrupted), self.assertRaises(RuntimeError), \
                    contextlib.redirect_stdout(io.StringIO()):
                pivot_graph.cmd_seeds(ns)
            self.assertFalse((ed / "groups" / gid).exists())
            calls, case = self._seeds(ed, ["203.0.113.9"])
            self.assertEqual(calls, [("stage1", "1795300000", "1795900000")])
            g, = case["groups"].values()
            self.assertTrue(g["search"].get("assumed"))


class WorkbenchTest(unittest.TestCase):
    """Y1, Y2: the step ends the entities jobs; the page names a credential by its tag; unmapping works by it."""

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
        case_with(self.ed, [{"value": CLEAR, "kind": "credential", "slug": "02_credential_x"},
                            {"value": "203.0.113.9", "slug": "01_ip"}],
                  [{"ref": "K2", "value": CLEAR, "verdict": "in clear", "shape": "10 characters: lower, upper, "
                                                                                 "digits, symbols"}])

    def steps(self, jid):
        return json.loads((self.d / "jobs" / jid / "job.json").read_text())["steps"]

    def check_last(self, jid):
        st = self.steps(jid)
        self.assertEqual(st[-1]["name"], "Search what the report found")
        self.assertEqual(st[-1]["argv"][1:3], ["-m", "voyager.cred_seeds"])
        self.assertEqual(st[-2]["name"], "Incident report")
        self.assertNotIn(CLEAR, json.dumps(st))

    def test_jobs_end_with_the_step(self):
        """The owner's rule (auto-expansion = leaked passwords, 2026-12-11; Auto-add, 2026-12-17): undoes 545f837."""
        self.check_last(self.wb.start_entities("case", ["198.51.100.7"]))
        self.check_last(self.wb._report_job(self.d))

    def test_no_instance_no_step(self):
        with mock.patch.object(self.wb.core, "_common_export_args", side_effect=ValueError("no instance")):
            self.assertEqual(self.steps(self.wb._report_job(self.d))[-1]["name"], "Incident report")

    def test_page_shows_the_mapped_password_string_directly(self):
        inv = self.wb.get_investigation("case")
        seeds = inv["entities"]["seeds"]
        cred = next(s for s in seeds if s.get("credential"))
        self.assertEqual(cred["value"], CLEAR)
        self.assertEqual(cred["note"], "password K2")
        js = (ROOT / "app" / "static" / "js" / "workbench_inv.js").read_text(encoding="utf-8")
        self.assertIn("esc(s.value)", js)

    def test_unmap_by_value_or_legacy_tag(self):
        from voyager import cred_seeds
        asked = self.wb.impact("case", "delete_entities", values=[CLEAR])
        self.assertIsNotNone(asked)
        self.assertNotIn(CLEAR, json.dumps(asked))             # by its label, never its value
        self.assertIn("The values: password", json.dumps(asked))
        # Confirm dialog asks the user whether to clear only or also blacklist (defaulting True for auto-collected creds)
        self.assertEqual(asked["choice"]["key"], "blacklist")
        self.assertTrue(asked["choice"]["default"])
        self.assertEqual([o["value"] for o in asked["choice"]["options"]], [False, True])
        # Ordinary entity defaults to Clear only (blacklist=False)
        asked_ip = self.wb.impact("case", "delete_entities", values=["203.0.113.9"])
        self.assertFalse(asked_ip["choice"]["default"])
        self.wb.delete_entities("case", [CLEAR])
        case = json.loads((self.ed / "case.json").read_text())
        self.assertEqual([s["value"] for s in case["seeds"]], ["203.0.113.9"])
        self.assertEqual(cred_seeds.pending(self.ed), [])           # unmapped: not searched again

    def test_delete_clear_only_vs_blacklist(self):
        from voyager import cred_seeds
        # 1. Clear only (blacklist=False): clears the seed without blacklisting it and skips immediate cred re-pull
        jid = self.wb.delete_entities("case", [CLEAR], blacklist=False)
        self.assertIsNotNone(jid)
        self.assertEqual(self.steps(jid)[-1]["name"], "Incident report")
        self.assertNotIn(cred_seeds.tag(CLEAR), cred_seeds.unmapped(self.ed))
        self.assertEqual(cred_seeds.pending(self.ed), [CLEAR])      # still eligible to be collected again later

        # 2. Blacklist=True on a manually-added seed (kind != "credential"): still blacklists it
        jpath = self.d / "jobs" / jid / "job.json"
        jdata = json.loads(jpath.read_text(encoding="utf-8"))
        jdata["status"] = "done"
        jpath.write_text(json.dumps(jdata), encoding="utf-8")
        write(self.ed / "case.json", {"seeds": [
            {"value": "203.0.113.9", "slug": "01_ip"},
            {"value": CLEAR, "slug": "02_manual"},
        ]})
        self.wb.delete_entities("case", [CLEAR], blacklist=True)
        self.assertIn(cred_seeds.tag(CLEAR), cred_seeds.unmapped(self.ed))
        self.assertEqual(cred_seeds.pending(self.ed), [])           # blacklisted: never auto-collected again

        # 3. undismiss() clears the blacklist (called automatically when manually re-mapping)
        cred_seeds.undismiss(self.ed, [CLEAR])
        self.assertNotIn(cred_seeds.tag(CLEAR), cred_seeds.unmapped(self.ed))
        self.assertEqual(cred_seeds.pending(self.ed), [CLEAR])

    def test_opening_queues_a_pending_search_once(self):
        """A current report with a password in clear not searched yet queues its search (no confirmation), once:
        the same set is never queued again, even after that job ended; a dismissed password is never searched."""
        from voyager import cred_seeds
        from voyager.analyzers import incident
        res = {"period": [None, None], "hits": [], "findings": []}
        published.path(self.ed, "incident_report.html").write_text(
            incident.render_html("Case", res, incident.build(res, set())), encoding="utf-8")
        write(self.ed / "case.json", {"seeds": [{"value": "203.0.113.9", "slug": "01_ip", "done": True}]})
        jid = self.wb.refresh_report("case")
        self.assertIsNotNone(jid)
        self.check_last(jid)
        self.assertIsNone(self.wb.refresh_report("case"))
        from voyager import jobrun
        jobrun.modify(self.d / "jobs" / jid / "job.json", lambda j: j.update(status="done"))
        self.assertIsNone(self.wb.refresh_report("case"))                  # not searched twice
        self.assertEqual(self.wb.get_investigation("case")["entities"]["suggested"], [])   # searched, not suggested
        cred_seeds.dismiss(self.ed, [CLEAR])
        self.assertEqual(cred_seeds.pending_all(self.ed), [])

    def test_address_review_needs_the_selected_value_and_address_in_one_event(self):
        from voyager import blocklist
        write(self.ed / "case.json", {"seeds": [{"value": "alice@example.com"},
                                               {"value": "bob@example.net", "expanded": True}]})
        write(self.ed / "workspace.json", {
            "episodes": [{"id": "E2", "key_entities": ["alice@example.com"], "events": [
                [1, "", "", "", {"user": "alice@example.com"}],
                [2, "", "", "", {"user": "bob@example.net", "src_ip": "192.0.2.1"}],
                [3, "", "", "", {"user": "ALICE@example.com", "client_ip": "192.0.2.2"}],
                [4, "", "alice@example.com", "", {"user": "malice@example.com", "src_ip": "192.0.2.3"}],
            ]}],
            "http_analysis": {"items": [
                {"origin": "network_run", "run_id": run, "stage": "extraction", "category_label": rule,
                 "source_ips": ["192.0.2.1", "192.0.2.2", "192.0.2.3"]}
                for run, rule in [("run-a", "Read"), ("run-b", "Copy"), ("run-c", "Download")]]},
        })
        rows = self.wb.suggested_entities(self.d, bl=blocklist.Blocklist(""))
        self.assertEqual([r["value"] for r in rows], ["192.0.2.2", "192.0.2.1", "192.0.2.3"])
        self.assertEqual([r["same_event"] for r in rows], [True, False, False])
        for row in rows:
            self.assertNotIn("attacker", row["kind_label"].lower())
            for run, rule in [("run-a", "Read"), ("run-b", "Copy"), ("run-c", "Download")]:
                self.assertIn(f"{run}: Extraction ({rule})", row["meta"])

    def test_address_review_knows_the_selected_value_in_its_other_spellings(self):
        from voyager import blocklist
        bl = blocklist.Blocklist("")
        for selected, field, value, shared in (
                ("alice@example.com", "user", "EXAMPLE\\alice", True),
                ("alice@example.com", "target_account", "alice", True),
                ("alice", "user", "alice@example.com", True),
                ("alice@example.com", "user", "alice@example.net", False),
                ("alice@example.com", "user", "malice", False),
                ("192.0.2.50", "src_ip", "::ffff:192.0.2.50", True),
                ("2001:db8::5", "src_ip", "2001:0db8:0000:0000:0000:0000:0000:0005", True),
                ("192.0.2.50", "src_ip", "192.0.2.50:443", True),
                ("192.0.2.50", "src_ip", "192.0.2.5", False),
                ("web01.example.com", "host", "WEB01", True)):
            with self.subTest(selected=selected, value=value):
                write(self.ed / "case.json", {"seeds": [{"value": selected}]})
                write(self.ed / "workspace.json", {
                    "episodes": [{"id": "E1", "events": [[1, "", "", "", {field: value, "dst_ip": "198.51.100.9"}]]}],
                    "http_analysis": {"items": [{"stage": "extraction", "category_label": "Read",
                                                 "source_ips": ["198.51.100.9"]}]}})
                rows = {r["value"]: r for r in self.wb.suggested_entities(self.d, bl=bl)}
                self.assertEqual(rows["198.51.100.9"]["same_event"], shared)

    def test_suggested_entities_aggregates_high_signal_ips_and_excludes_low_signal_and_blocklisted(self):
        import sqlite3
        from voyager import attack_store, blocklist
        write(self.ed / "case.json", {"seeds": [{"value": "203.0.113.9", "slug": "01_ip", "done": True}]})
        # 1. Network run attack.db: exploitation IP included, probing-only IP excluded, already-mapped IP excluded
        nd = self.d / "network" / "network-20261214-01"
        nd.mkdir(parents=True)
        con = sqlite3.connect(nd / "attack.db")
        con.executescript(attack_store.SCHEMA)
        con.executemany("INSERT INTO target VALUES (?,?,?)", [(1, "shop.example.org", "/login")])
        con.executemany("INSERT INTO ip VALUES (?,?)", [
            (1, "198.51.100.11"), (2, "198.51.100.12"), (3, "203.0.113.9"), (4, "192.0.2.99"),
        ])
        con.executemany("INSERT INTO srcset VALUES (?,?)", [(1, 1), (2, 1), (3, 1), (4, 1)])
        con.executemany("INSERT INTO srcset_ip VALUES (?,?)", [(1, 1), (2, 2), (3, 3), (4, 4)])
        con.executemany("INSERT INTO payload VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", [
            (1, "u1", "sqli", 1, "exploitation", "", "", "", 1, "id", "1", "1", 1, 2, 12, 1, 1, 1, 0, 0, 0, 0, ""),
            (2, "u2", "xss", 1, "probing", "", "", "", 1, "q", "x", "x", 1, 2, 99, 1, 1, 1, 0, 0, 0, 0, ""),
            (3, "u3", "rce", 1, "extraction", "", "", "", 1, "c", "id", "id", 1, 2, 5, 1, 1, 1, 0, 0, 0, 0, ""),
            (4, "u4", "rce", 1, "exploitation", "", "", "", 1, "c", "id", "id", 1, 2, 7, 1, 1, 1, 0, 0, 0, 0, ""),
        ])
        con.executemany("INSERT INTO grp VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", [
            (1, 1, 1, 1, 2, 12, 1, 0, 0, 0, 0, 0, 0, "", ""),
            (2, 2, 1, 1, 2, 99, 2, 0, 0, 0, 0, 0, 0, "", ""),
            (3, 3, 1, 1, 2, 5, 3, 0, 0, 0, 0, 0, 0, "", ""),
            (4, 4, 1, 1, 2, 7, 4, 0, 0, 0, 0, 0, 0, "", ""),
        ])
        con.commit()
        con.close()

        def alert(signature, priority, src):
            return json.dumps({"event_type": "alert", "src_ip": src, "dest_ip": "10.0.0.5",
                               "alert": {"signature": signature, "severity": priority}})
        # 2. workspace.json: HTTP extraction IP, high IDS IP, Kerberos attack IP (and low-sev / probing excluded)
        write(self.ed / "workspace.json", {
            "http_analysis": {"items": [
                {"stage": "extraction", "category_label": "File Access", "origin": "http_logs", "requests": 4,
                 "source_ips": ["198.51.100.21"]},
                {"stage": "enumeration", "category_label": "SQLi", "origin": "http_logs", "requests": 10,
                 "source_ips": ["198.51.100.22"]},
            ]},
            "episodes": [
                {"id": "E1", "cats": ["ids", "http"], "sev": "high", "count": 9,
                 "events": [[1, "", alert("ET EXPLOIT Alert", 1, "198.51.100.31"), "", {}],
                            [2, "", "GET /a from 198.51.100.33", "", {"client_ip": "198.51.100.33"}]]},
                {"id": "E2", "cats": ["ids", "http"], "sev": "high", "count": 5,     # high for something else
                 "events": [[1, "", alert("ET INFO Scan", 3, "198.51.100.32"), "", {}]]},
            ],
            "kerberos_analysis": {"findings": [
                {"rule": "kerb.kerberoast", "severity": "high", "title": "Kerberoasting (RC4)", "count": 3,
                 "src_ips": ["198.51.100.41"]},
            ]},
        })
        bl = blocklist.Blocklist("192.0.2.99")
        sug = self.wb.suggested_entities(self.d, bl=bl)
        vals = {s["value"]: s for s in sug}
        self.assertNotIn(CLEAR, vals)          # a password in clear is searched on its own, never a suggestion
        self.assertEqual({s["kind"] for s in sug}, {"attacker_ip"})
        self.assertIn("network-20261214-01: Exploitation (SQLI)", vals["198.51.100.11"]["meta"])
        self.assertIn("198.51.100.21", vals)   # HTTP log extraction
        self.assertIn("198.51.100.31", vals)   # high IDS alert
        self.assertIn("198.51.100.41", vals)   # Kerberos attack
        self.assertNotIn("198.51.100.12", vals)  # probing excluded
        self.assertNotIn("198.51.100.22", vals)  # enumeration excluded
        self.assertNotIn("198.51.100.32", vals)  # low IDS excluded
        self.assertIn("Report · IDS alert E1: ET EXPLOIT Alert", vals["198.51.100.31"]["meta"])
        self.assertNotIn("198.51.100.33", vals)  # another event of the same episode, not the alert's
        self.assertNotIn("203.0.113.9", vals)    # already mapped
        self.assertNotIn("192.0.2.99", vals)     # blocklisted
        # Discarding an attacker IP removes it from future suggestions
        self.wb.discard_suggested("case", ["198.51.100.11"])
        self.assertNotIn("198.51.100.11", {s["value"] for s in self.wb.suggested_entities(self.d, bl=bl)})

    def test_invalid_auto_seed_stops_running_job_detaches_shared_group_and_blacklists(self):
        """Release 18.9: when an update rules an auto-added seed invalid (e.g. CLD4-HMAC-SHA256), refresh_report()
        stops any running entity search wasting Splunk time on it, detaches valid unfinished peers from the shared
        group, removes & blacklists the invalid seed, and queues a clean rebuild without looping."""
        from voyager import cred_seeds
        # Shared unfinished group containing BOTH a valid password and newly-invalid CLD4-HMAC-SHA256
        write(self.ed / "case.json", {
            "seeds": [
                {"value": "203.0.113.9", "slug": "01_ip", "done": True},
                {"value": CLEAR, "kind": "credential", "slug": "02_cred_valid", "group": "g01_mix", "gi": 0,
                 "earliest": "-7d", "latest": "now"},
                {"value": "CLD4-HMAC-SHA256", "kind": "credential", "slug": "03_cred_hdr", "group": "g01_mix", "gi": 1,
                 "earliest": "-7d", "latest": "now"},
            ],
            "groups": {"g01_mix": {"values": [CLEAR, "CLD4-HMAC-SHA256"], "earliest": "-7d", "latest": "now"}},
        })
        (self.ed / "groups" / "g01_mix" / "stage1").mkdir(parents=True)
        # Simulate an active entities job currently searching that poisoned group
        running_jd = self.d / "jobs" / "entities-busy"
        running_jd.mkdir(parents=True)
        write(running_jd / "job.json", {
            "id": "entities-busy", "kind": "entities", "title": "Search", "status": "queued",
            "lock": "entities", "created": self.wb._now(), "steps": [], "step": 0,
        })
        jid = self.wb.refresh_report("case")
        self.assertIsNotNone(jid)
        self.assertNotEqual(jid, "entities-busy")
        # Old running job was stopped
        self.assertEqual(json.loads((running_jd / "job.json").read_text())["status"], "stopped")
        # CLD4-HMAC-SHA256 was removed & blacklisted; valid peer CLEAR stayed and was detached from poisoned g01_mix
        case = json.loads((self.ed / "case.json").read_text())
        self.assertEqual([s["value"] for s in case["seeds"]], ["203.0.113.9", CLEAR])
        clear_seed = next(s for s in case["seeds"] if s["value"] == CLEAR)
        self.assertNotIn("group", clear_seed)
        self.assertFalse((self.ed / "groups" / "g01_mix").exists())
        self.assertIn(cred_seeds.tag("CLD4-HMAC-SHA256"), cred_seeds.unmapped(self.ed))
        # Second call does not loop (no invalid seeds left and new rebuild job is queued)
        self.assertIsNone(self.wb.refresh_report("case"))


class OutputsTest(unittest.TestCase):
    """Y2, Y3: entity list and report of an investigation with a credential mapped value; the value is only in the
    report's Credentials found table."""

    @classmethod
    def setUpClass(cls):
        from test_anomalies import iso
        from test_incident_report import SECRET, build_chain
        from test_mapper_stream import stream_copy
        from voyager import xlsx
        from test_single_report import run_incident
        cls.secret = SECRET
        cls.tag = "cred-" + hashlib.sha256(SECRET.encode()).hexdigest()[:8]
        cls.tmp = tempfile.TemporaryDirectory()
        src = Path(cls.tmp.name) / "src"
        build_chain(src)
        case = json.loads((src / "case.json").read_text())
        case["seeds"].append({"value": SECRET, "kind": "credential", "slug": "02_credential", "earliest": "-7d",
                              "latest": "now", "done": True})
        write(src / "case.json", case)
        sd = src / "seeds" / "02_credential"
        (sd / "stage1").mkdir(parents=True)
        (sd / "stage1" / "part-0001.jsonl").write_text(
            json.dumps({"index": "os", "sourcetype": "shell", "_time": iso(41), "count": "2"}) + "\n")
        (sd / "raw" / "os__shell").mkdir(parents=True)
        write(sd / "raw" / "os__shell" / "node.json", {"index": "os", "sourcetype": "shell"})
        rows = [{"_time": iso(41, 30), "host": "web-01", "index": "os", "sourcetype": "shell",
                 "_raw": f"config db_password={SECRET} loaded"},
                {"_time": iso(41, 50), "host": "web-02", "index": "os", "sourcetype": "shell",
                 "_raw": f"restore typed {SECRET} at the prompt for 203.0.113.7"}]
        (sd / "raw" / "os__shell" / "part-0001.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
        cls.inv = Path(cls.tmp.name) / "inv"
        cls.inv.mkdir()
        write(cls.inv / "investigation.json", {"slug": "inv", "name": "Case"})
        cls.ed = cls.inv / "entities"
        stream_copy(src, cls.ed)
        cls.r1 = run_incident(cls.inv)                                  # writes credentials_found.json
        cls.r2 = run_incident(cls.inv)                                  # the report, the value mapped
        # spec R13: the entity list is the workbook's Entities sheet, read from mapper.db
        cls.g = json.dumps(list(xlsx.read_rows(published.path(cls.ed, "incident_events.xlsx"), "Entities")))
        cls.html = published.path(cls.ed, "incident_report.html").read_text(encoding="utf-8")
        cls.md = published.path(cls.ed, "incident_report.md").read_text(encoding="utf-8")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_ran(self):
        self.assertEqual(self.r1.returncode, 0, self.r1.stderr[-2000:])
        self.assertEqual(self.r2.returncode, 0, self.r2.stderr[-2000:])

    def test_credentials_file(self):
        rows = json.loads(published.path(self.ed, "credentials_found.json").read_text(encoding="utf-8"))
        row = next(r for r in rows if r["value"] == self.secret)
        self.assertEqual(row["verdict"], "in clear")
        self.assertRegex(row["ref"], r"^K\d+$")

    def test_entity_list_holds_no_value(self):
        self.assertNotIn(self.secret, self.g)
        self.assertIn("203.0.113.7", self.g)                     # the list is there, only the value is not

    def test_report_holds_it_only_in_credentials_found(self):
        from test_creds_table import section
        sec = section(self.md, "Credentials found")
        self.assertIn(self.secret, sec)
        self.assertNotIn(self.secret, self.md.replace(sec, ""))
        a = self.html.find("Credentials found</h2>")
        self.assertGreater(a, 0)
        b = self.html.find("<h2", a)
        rest = self.html[:a] + self.html[b if b > 0 else len(self.html):]
        self.assertNotIn(self.secret, rest)
        self.assertRegex(self.md.replace(sec, ""), r"password (of \S+ \(K\d+\)|K\d+)|a password found in clear")            # named by whose it is and its row

    def test_scope_says_so(self):
        self.assertIn("Passwords found in clear (6 characters or more) were searched as mapped values", self.md)


class DigestTest(unittest.TestCase):
    """Y4: a credential mapped value is a placeholder with its shape in the digest."""

    def test_digest(self):
        from test_incident_report import SECRET, build_chain
        from test_mapper_stream import stream_copy
        from test_sources_digest import fake_pseudonym
        from voyager.sources import digest
        with tempfile.TemporaryDirectory() as t:
            src = Path(t) / "src"
            build_chain(src)
            case = json.loads((src / "case.json").read_text())
            case["seeds"].append({"value": SECRET, "kind": "credential", "slug": "02_credential"})
            write(src / "case.json", case)
            ed = Path(t) / "case"
            stream_copy(src, ed)
            body = digest.build(ed, fake_pseudonym, "inv-0123456789")
        self.assertNotIn(SECRET, body)
        row = next(ln for ln in body.splitlines() if ln.startswith("| SEED_2 "))
        self.assertIn("credential", row)
        self.assertIn("12 characters", row)


if __name__ == "__main__":
    unittest.main()
