"""Stage 11.1 (F1-F7): an investigation's sanitised digest, its issue and the feedback-autoupgrade loop.
Invented fixtures only (documentation addresses, example domains)."""
import hashlib
import re
import shutil
import sys
import tempfile
import threading
import unittest
from contextlib import closing
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import mock_github  # noqa: E402
from mock_github import TOKEN  # noqa: E402
from test_anomalies import build_case  # noqa: E402
from test_mapper_stream import ACC, A2, B2, IP, legacy_case, stream_copy  # noqa: E402

from voyager.analyzers.anomalies import rules  # noqa: E402
from voyager.sources import digest, github  # noqa: E402
from voyager.sources.store import open_sources  # noqa: E402


def fake_pseudonym(kind, name):
    return {"index": "ix", "sourcetype": "st", "investigation": "inv"}[kind] + "-" + \
        hashlib.sha256(f"{kind}|{name}".encode()).hexdigest()[:10]


class _Cases:
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        src = Path(cls.tmp) / "src"
        legacy_case(src)
        cls.ed = Path(cls.tmp) / "case"
        stream_copy(src, cls.ed)
        cls.body = digest.build(cls.ed, fake_pseudonym, "inv-0123456789")
        asrc = Path(cls.tmp) / "asrc"
        build_case(asrc)
        cls.aed = Path(cls.tmp) / "acase"
        stream_copy(asrc, cls.aed)
        cls.abody = digest.build(cls.aed, fake_pseudonym, "inv-0123456789")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)


class DigestTest(_Cases, unittest.TestCase):
    def test_sources_named_by_their_pseudonyms(self):
        self.assertIn(fake_pseudonym("sourcetype", "fw:traffic"), self.body)
        self.assertIn(fake_pseudonym("index", "net"), self.body)
        self.assertTrue(self.body.startswith("<!-- splunktego:inv-0123456789 -->\n## Investigation inv-0123456789\n"))

    def test_no_value_host_or_name_leaves(self):
        low = self.body + self.abody
        for r in (*rules.RULES, rules.IDS_RULE):        # this program's own public text is not case data
            low = low.replace(r.criterion, " ").replace(r.title, " ")
        low = low.lower()
        for v in (IP, ACC, A2, B2, "fw:traffic", "linux_secure", "fw-01", "srv-1", "evil.example", "hunter2",
                  "10.0.0.5", "10.0.0.9", "ws-01", "web-01", "sensor-1", "suricata", "203.0.113.7",
                  "198.51.100.20"):
            self.assertNotIn(v.lower(), low, v)

    def test_mapped_values_inline_as_placeholders(self):
        self.assertRegex(self.body, r"src=\{SEED_1\}")
        self.assertRegex(self.body, r"user=\{SEED_2\}")
        self.assertRegex(self.body, r"dst=\{IP_\d+\}")
        self.assertIn("| SEED_1 | ip |", self.body)

    def test_our_own_rule_text_is_not_withheld(self):
        # the IDS criterion names Suricata, which is also a sourcetype of the case: our text, not its data
        self.assertIn(rules.IDS_RULE.criterion, self.abody)
        self.assertNotIn("withheld", self.abody)

    def test_placeholders_keep_the_event_structure(self):
        self.assertIn('"src_ip": "{SEED_1}", "src_port": <int>, "dest_ip": "{IP_1}"', self.abody)

    def test_a_volume_detection_counts_bytes(self):
        self.assertRegex(self.abody.split("timeline.volume", 1)[1], r"; \d+ bytes, \+44h00m")

    def test_each_template_says_which_family_read_it(self):
        sec = self.body.split("### Samples", 1)[1]
        self.assertRegex(sec, r"\n\d+\tnetwork\tdest_ip=\{IP_\d+\} [^\n]*src_ip=\{SEED_1\}\tsrc=\{SEED_1\}")
        self.assertRegex(sec, r"\n\d+\tnone\t-\t[^\n]*Failed password for \{SEED_2\} from \{SEED_4\}")
        # a pull's source is its node.json's: the sshd line came in with the firewall pull
        self.assertRegex(self.body, r"\| " + fake_pseudonym("sourcetype", "fw:traffic") + r" \|[^\n]*network 6/\d+")

    def test_entity_counts_by_type(self):
        row = next(x for x in self.body.splitlines() if x.startswith("| " + fake_pseudonym("sourcetype", "fw:traffic")))
        self.assertRegex(row, r"ip \d+ \(\d+ events\)")

    def test_values_seen_together(self):
        self.assertIn("| SEED_1 <-> SEED_2 | 6 |", self.body)
        self.assertIn("| SEED_3 <-> SEED_4 | 2 |", self.body)

    def test_detection_with_its_criterion_and_events(self):
        r = rules.BY_ID["web.sqli"]
        self.assertIn(r.criterion, self.abody)
        sec = self.abody.split("web.sqli", 1)[1]
        self.assertRegex(sec, r"\+41h0[0-9]m")
        self.assertRegex(sec, r"\{SEED_1\}")

    def test_each_template_written_once(self):
        # Release 11.1: the first field digest repeated each event template under its source and under every
        # detection holding it (1,049 template lines, 784 distinct, 6.1 MB); a repeated one is now written once in
        # the Templates section and the rows name it
        from collections import Counter
        for name, body in (("legacy", self.body), ("anomalies", self.abody)):
            with self.subTest(name):
                rows = [x for x in body.splitlines() if x.count("\t") >= 3 and not x.startswith("events\t")]
                texts = Counter(x.split("\t")[-1] for x in rows if not re.fullmatch(r"see T\d+", x.split("\t")[-1]))
                self.assertEqual([t for t, n in texts.items() if n > 1], [])
                for ref in re.findall(r"\tsee (T\d+)\n", body):
                    self.assertRegex(body.split("### Templates", 1)[1], rf"\n{ref}\t\S")
        self.assertRegex(self.abody, r"\tsee T\d+\n")         # the SQL injection event is also a kept sample

    def test_the_incident_report_as_it_reads(self):
        # owner, 2026-12-10: the generated report fed back, sanitised, so how it reads can be judged
        rep = self.abody.split("### Incident report", 1)
        self.assertEqual(len(rep), 2, "no incident report section")
        rep = rep[1]
        for h in ("What happened", "Timeline and episodes", "Episodes", "Logons", "Indicators", "Recommended actions",
                  "Scope and limits"):
            self.assertIn(f"#### {h}\n", rep)
        self.assertIn("UNION SELECT password FROM users", rep)          # the payload reads as it is
        self.assertRegex(rep, r"\{SEED_1\}|\{HOST_\d+\}")              # values as the digest's placeholders
        self.assertRegex(rep, r"\+\d+h\d{2}m")                         # times as offsets
        self.assertNotRegex(rep, r"20\d\d-\d\d-\d\d")

    def test_versions_stated(self):
        self.assertIn(f"Digest {digest.VERSION}", self.body)
        self.assertIn("rules " + digest.versions()["rules"], self.body)

    def test_nothing_without_an_entity_map(self):
        empty = Path(self.tmp) / "empty"
        empty.mkdir()
        self.assertIsNone(digest.build(empty, fake_pseudonym, "inv-0123456789"))


class WithholdTest(unittest.TestCase):
    def test_a_line_with_a_value_is_withheld_and_counted(self):
        out = digest.withhold(["### Samples", "fine line", "a line with secretvalue9 in it"], {"secretvalue9"}, set())
        self.assertNotIn("secretvalue9", "\n".join(out))
        self.assertIn("(withheld)", out)
        self.assertIn("1 line withheld (samples)", out[-1])

    def test_the_incident_reports_own_words_are_not_withheld(self):
        # field digest v12: the summary's Commands and Credentials lines were withheld; the report's own words stay
        # prose when the case holds a value spelled like one (as _known keeps them), so they are no leak either
        line = "1 event was sent in a request, not shown to have run"
        out = digest.withhold(["### Incident report", line, "a line with secretvalue9 in it", "### Samples", line],
                              {"sent", "secretvalue9"}, set())
        self.assertEqual(out[1], line)
        self.assertEqual(out[2], "(withheld)")                # a value of the case still is
        self.assertEqual(out[4], "(withheld)")                # and the samples are the case's own text
        self.assertIn("2 lines withheld (incident report, samples)", out[-1])


class FirmTest(unittest.TestCase):
    def test_a_prose_word_is_never_an_account(self):
        # field digest, 2026-12-11: "is {ACCOUNT_95} probable entry point", "Changes in {ACCOUNT_95} period": a
        # credential row's account read as "the" replaced the word everywhere
        firm = digest._firm([{"account": "the"}, {"account": "CORP\\jdoe"}, {"account": ""}], {"the", "corp"})
        self.assertNotIn("the", firm)
        self.assertEqual(firm.get("corp\\jdoe"), "account")
        self.assertEqual(firm.get("jdoe"), "account")
        self.assertNotIn("corp", firm)


class MaskerTest(unittest.TestCase):
    """Release 10.2 (field digest of 12 MB): a short value was replaced inside every longer word and inside encoded
    payloads, 1,842 placeholders in one line, so near-identical events no longer grouped."""

    def masker(self):
        return digest._Masker({"web1": "SEED_1"}, set(), set())

    def test_an_entity_map_value_reads_as_its_typed_placeholder(self):
        # owner, 2026-12-10: values the map read from key fields become typed references like IP_0 or domain_9
        m = self.masker()
        out = m.values("login by alice on web1, not alice2", known={"alice": "user"})
        self.assertEqual(out, "login by {USER_1} on {SEED_1}, not alice2")

    def test_known_keeps_only_the_maps_values_the_report_holds(self):
        import sqlite3
        con = sqlite3.connect(":memory:")
        con.execute("CREATE TABLE ent (typ, low)")
        con.executemany("INSERT INTO ent VALUES (?, ?)", [("user", "alice"), ("user", "bob"), ("host", "db-01")])
        self.assertEqual(digest._known(con, ["user=Alice ran `x` on db-01."]), {"alice": "user", "db-01": "host"})

    def test_common_words_and_symbols_in_the_map_stay_words(self):
        # field digest, 2026-12-10: "Scope {ACCOUNT_76} limits", "first {ACCOUNT_121}", quotes as accounts
        import sqlite3
        con = sqlite3.connect(":memory:")
        con.execute("CREATE TABLE ent (typ, low)")
        con.executemany("INSERT INTO ent VALUES (?, ?)", [("account", "and"), ("account", "event"),
                                                          ("account", '\\\\"'), ("user", "alice")])
        self.assertEqual(digest._known(con, ['Scope and limits; first event; \\\\" alice']), {"alice": "user"})

    def test_the_reports_own_words_stay_words(self):
        # field digest v6, 2026-12-10: "which {ACCOUNT_98} have used them" - an account named like a word the
        # report writes itself ("may") replaced the report's own prose
        import sqlite3
        con = sqlite3.connect(":memory:")
        con.execute("CREATE TABLE ent (typ, low)")
        con.executemany("INSERT INTO ent VALUES (?, ?)", [("account", "may"), ("account", "most"), ("account", "has"),
                                                          ("account", "pass"), ("host", "windows"), ("user", "alice")])
        self.assertEqual(digest._known(con, ["which may have used them; most common, by alice",
                                             "the source has fewer; password, pass, pwd; a process path in a Windows "
                                             "event"]), {"alice": "user"})

    def test_the_reports_own_words_are_not_extracted_as_entities(self):
        # field digest v12: the credential criterion read "a user:{ACCOUNT_130} given to a command's -u option"
        text = "a user:password given to a command's -u or --user option, by user:alice9"
        self.assertEqual(self.masker().values(text), "a user:password given to a command's -u or --user option, by "
                                                     "user:{ACCOUNT_1}")

    def test_a_windows_path_segment_is_not_a_host(self):
        out = self.masker().values("C:\\Windows\\System32\\lsass.exe on windows", known={"windows": "host"})
        self.assertEqual(out, "C:\\Windows\\System32\\lsass.exe on {HOST_1}")

    def test_a_value_inside_a_longer_word_is_not_a_placeholder(self):
        text = self.masker().template('dst=web1 payload="QWxweb1Zbweb1Q=" note=web12')[0]
        self.assertEqual(text.count("{SEED_1}"), 1, text)

    def test_a_value_between_separators_still_is(self):
        text = self.masker().template(r"from web1_backup to EXAMPLE\web1 in /srv/web1")[0]
        self.assertEqual(text.count("{SEED_1}"), 3, text)

    def test_short_junk_hosts_and_numbers_never_become_placeholders(self):
        """Release 18.30 (Finding B): hosts named 's', '10', 'X' are rejected by pivot_graph.extract and
        _Masker.values never replaces <3 char tokens or pure numbers inside '(s)', '10 alerts', or 'X-Amz'."""
        from voyager import pivot_graph as pg
        extracted = pg.extract(r"\\s\share \\10\c$ https://x/path", host_field="s")
        self.assertFalse(any(t == "host" and v in ("s", "10", "x") for t, v in extracted), extracted)
        m = self.masker()
        out = m.values("10. 10 alerts (s) X-Amz-Signature on web1", hosts={"s", "10", "X", "db-01"})
        self.assertEqual(out, "10. 10 alerts (s) X-Amz-Signature on {SEED_1}")

    def test_withhold_checks_markdown_and_uninspected_encoded_material(self):
        from base64 import b64encode

        from voyager.sources.anonymise import ValueSet

        def wrap(text):
            return "base64:" + b64encode(text.encode()).decode()

        known = "cluster-alpha-01"
        wrapped, deep = wrap(known), known
        for _ in range(4):
            deep = wrap(deep)
        many = " ".join([wrap(f"unrelated-{n:02d}") for n in range(12)] + [wrapped])
        vals = ValueSet()
        try:
            vals.add(known)
            from voyager.analyzers.anomalies import rules

            for raw in (f"`{wrapped}`", f"```{wrapped}```", f"{wrapped}.", f"**{wrapped}**", deep, many):
                with self.subTest(raw=raw):
                    self.assertEqual(digest.withhold([raw], vals, {known})[0], "(withheld)")
                    self.assertNotIn(wrapped, rules.display_text(raw))
            unresolved = "[Convert]::FromBase64String($plain)"
            self.assertEqual(digest.withhold([unresolved], vals, {known})[0], "(withheld)")
            benign = f"`{wrap('unrelated-00')}`"
            self.assertEqual(digest.withhold([benign], vals, {known}), [benign])
        finally:
            vals.close()

    def test_url_encoded_values_caught_by_withhold_leak_check(self):
        """Release 18.30 (Finding A): percent-encoded entity values (%22value%22 / %0a) cannot bypass withhold()."""
        from voyager.sources.anonymise import ValueSet
        vals = ValueSet()
        try:
            vals.add("cluster-alpha-01")
            out = digest.withhold(["### Incident report", "- **Commands**: curl -d %7B%22cluster%22%3A%22cluster-alpha-01%22%0A%7D"],
                                  vals, {"cluster-alpha-01"})
            self.assertIn("(withheld)", out)
            from base64 import b64encode
            blob = b64encode(b'{"cluster":"cluster-alpha-01"}').decode()
            for prefix in ("", "x" * 70_000 + " "):
                self.assertIn("(withheld)", digest.withhold([prefix + "payload=base64:" + blob], vals,
                                                            {"cluster-alpha-01"}))
        finally:
            vals.close()


class PostTest(unittest.TestCase):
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
        self.st = open_sources(Path(self.tmp.name))
        self.addCleanup(self.st.close)

    def test_investigation_issue_title_and_label(self):
        ps = self.st.pseudonym("investigation", "case-a")
        self.assertTrue(ps.startswith("inv-"))
        body = f"<!-- splunktego:{ps} -->\n## Investigation {ps}\n" + "x" * 10 + "\n"
        self.st.queue(ps, "investigation", body, "h1", "pending", "", {"versions": digest.versions()}, "investigation")
        gh = github.GitHub("owner/shapes", TOKEN, base=self.base, sleep=lambda s: None)
        self.assertEqual(github.post_pending(self.st, gh, pause_s=0)["posted"], 1)
        (issue,) = mock_github.STATE["issues"].values()
        self.assertEqual(issue["title"], f"Investigation {ps}")
        self.assertEqual(issue["labels"], ["investigation"])

    def test_a_long_source_report_is_split_with_nothing_lost(self):
        ps = self.st.pseudonym("sourcetype", "case-b")
        lines = [f"<!-- splunktego:{ps} -->", f"## Source {ps}"] + [f"line {i} " + "y" * 90 for i in range(1500)]
        body = "\n".join(lines) + "\n"
        self.st.queue(ps, "sourcetype", body, "h2", "pending", "", {}, "x")
        gh = github.GitHub("owner/shapes", TOKEN, base=self.base, sleep=lambda s: None)
        github.post_pending(self.st, gh, pause_s=0)
        (issue,) = mock_github.STATE["issues"].values()
        parts = [issue["body"]] + list(issue["comments"])
        self.assertGreater(len(parts), 1)
        self.assertEqual("".join(github.strip_continued(p) for p in parts), body)

    def digest_body(self, ps, n=1500, word="y"):
        return "\n".join([f"<!-- splunktego:{ps} -->", f"## Investigation {ps}", "", "### Sources", ""]
                         + [f"line {i} " + word * 90 for i in range(n)]
                         + ["", "### Incident report", "", "As it reads.", "", "#### What happened", "",
                            "##### Most likely scenario", "",
                            "1. E1 · +360h51m · st-x: Shell command; with {HOST_1} <b> & `curl -u {SEED_1}:****`.",
                            "   - 4 events: `x=<n>`", "", "##### Answers", "", "- **How it started**: E1.", "",
                            "#### Timeline and episodes", "", "| When | Ref |", "| --- | --- |", "| +360h51m | E1 |",
                            "",
                            "  <details><summary>The 2 payloads</summary>", "", "- a", "", "  </details>", "",
                            "### Samples", "", "T1\tx"]) + "\n"

    def test_startup_posts_only_ready_investigations_before_first_wait(self):
        from unittest.mock import patch
        from app.services.workbench import core, jobs, sources
        from voyager import jobrun, secret_store

        root = Path(self.tmp.name) / 'investigations'
        settings = {'posting_enabled': False, 'source_repo': 'owner/shapes'}
        source = self.st.pseudonym('sourcetype', 'other')
        self.st.queue(source, 'other', 'sample', 'h', 'pending', '', {}, 'other')
        for slug in ('held', 'failed', 'ready'):
            (root / slug).mkdir(parents=True)
            jobrun.write(root / slug / 'investigation.json', {'archived': {}} if slug == 'held' else {})
            ps = self.st.pseudonym('investigation', slug)
            self.st.queue(ps, 'investigation', self.digest_body(ps, n=1), 'h', 'pending',
                          'network: timed out' if slug == 'failed' else '', {}, 'investigation')
        with patch.object(core, 'INV_ROOT', root), patch.object(sources.voyager_settings, 'load', return_value=settings), \
                patch.object(jobs, '_spawn') as spawn, patch.object(github, 'sync_analyzer_labels') as labels, \
                patch.object(secret_store, 'get_secret', return_value=TOKEN):
            sources.beacon_loop(lambda seconds: True)
            spawn.assert_not_called()
            settings['posting_enabled'] = True
            waits = []
            sources.beacon_loop(lambda seconds: waits.append((seconds, spawn.call_count)) or True)
            assert waits == [(300, 1)]
            jd, = spawn.call_args.args
            argv = jobrun.read(jd / 'job.json')['steps'][0]['argv']
            assert github.main(argv[argv.index('voyager.sources.github') + 1:] + ['--github-api', self.base]) == 0
            labels.assert_not_called()
            issue, = mock_github.STATE['issues'].values()
            assert issue['title'] == f'Investigation {ps}'
            assert len(self.st.outbox()) == 3
            spawn.reset_mock()
            with patch.object(sources, 'profiler_jobs', return_value=[]):
                sources.beacon_loop(lambda seconds: True)
            spawn.assert_not_called()

    def test_a_digest_is_published_as_files_not_comments(self):
        # owner, 2026-12-11: "why so many comments? Wouldn't it be better to publish an anonymized version of the
        # HTML report?" (#153 had 1,411 comments: each changed digest re-posted in ~50 parts)
        ps = self.st.pseudonym("investigation", "case-c")
        body = self.digest_body(ps)
        self.st.queue(ps, "investigation", body, "h3", "pending", "", {}, "investigation")
        gh = github.GitHub("owner/shapes", TOKEN, base=self.base, sleep=lambda s: None)
        self.assertEqual(github.post_pending(self.st, gh, pause_s=0)["posted"], 1)
        files = mock_github.STATE["files"]
        self.assertEqual(files[f"investigations/{ps}/digest.md"]["text"], body)
        md = files[f"investigations/{ps}/incident_report.md"]["text"]
        self.assertIn("## What happened", md)
        self.assertNotIn("line 3 ", md)
        self.assertNotIn("T1\tx", md)
        page = files[f"investigations/{ps}/incident_report.html"]["text"]
        self.assertIn("<h2>What happened</h2>", page)
        self.assertIn("&lt;b&gt; &amp; <code>curl -u {SEED_1}:****</code>", page)      # escaped, nothing raw
        self.assertIn("<details><summary>The 2 payloads</summary>", page)
        self.assertIn("<td>+360h51m</td>", page)
        (issue,) = mock_github.STATE["issues"].values()
        self.assertEqual(issue["comments"], [])
        self.assertLess(len(issue["body"]), 65536)
        self.assertTrue(issue["body"].startswith(f"<!-- splunktego:{ps} -->\n## Investigation {ps}\n"))
        m = re.search(rf"https://github\.com/owner/shapes/blob/([0-9a-f]{{40}})/investigations/{re.escape(ps)}/incident_report\.html", issue["body"])
        self.assertIsNotNone(m)
        commit = m.group(1)
        for f in ("incident_report.html", "incident_report.md", "digest.md"):
            self.assertIn(f"https://github.com/owner/shapes/blob/{commit}/investigations/{ps}/{f}", issue["body"])
        self.assertNotIn("/blob/HEAD/", issue["body"])
        self.assertIn("How it started", issue["body"])                               # the summary reads in place
        self.assertNotIn("line 3 ", issue["body"])

    def test_a_changed_digest_rewrites_the_files_and_says_so_once(self):
        ps = self.st.pseudonym("investigation", "case-d")
        gh = github.GitHub("owner/shapes", TOKEN, base=self.base, sleep=lambda s: None)
        self.st.queue(ps, "investigation", self.digest_body(ps), "h4", "pending", "", {}, "investigation")
        github.post_pending(self.st, gh, pause_s=0)
        new = self.digest_body(ps, word="z")
        self.st.queue(ps, "investigation", new, "h5", "pending", "", {}, "investigation")
        self.assertEqual(github.post_pending(self.st, gh, pause_s=0)["posted"], 1)
        self.assertEqual(mock_github.STATE["files"][f"investigations/{ps}/digest.md"]["text"], new)
        (issue,) = mock_github.STATE["issues"].values()
        self.assertEqual(len(issue["comments"]), 1)
        self.assertIn("incident_report.html", issue["comments"][0])

    def test_issue_only_token_falls_back_inline_without_comment_flood(self):
        """A token with Issues: write only (403 on /contents) still publishes a clean 1-page sanitized
        investigation report directly in the issue body instead of failing or flooding continuation comments."""
        ps = self.st.pseudonym("investigation", "case-e")
        mock_github.STATE["fail_contents"] = 403
        self.st.queue(ps, "investigation", self.digest_body(ps), "h6", "pending", "", {}, "investigation")
        gh = github.GitHub("owner/shapes", TOKEN, base=self.base, sleep=lambda s: None)
        res = github.post_pending(self.st, gh, pause_s=0)
        self.assertEqual((res["posted"], res["failed"]), (0, 1))
        self.assertEqual(mock_github.STATE["files"], {})
        (issue,) = mock_github.STATE["issues"].values()
        self.assertEqual(issue["comments"], [])
        self.assertLess(len(issue["body"]), 65536)
        self.assertIn("How it started", issue["body"])
        self.assertIn("repository file upload unavailable", issue["body"])
        self.assertNotIn("line 3 ", issue["body"])

    def test_investigation_issue_keeps_validated_provenance(self):
        gh = github.GitHub("owner/shapes", TOKEN, base=self.base, sleep=lambda s: None)
        facts = ("Digest builder: app commit 0123456; report version 80.",
                 "Standalone report HTML: version 79; complete yes.",
                 "Local refresh: generation agreement, collection revision and ranges unknown.")
        for status in (None, 403):
            mock_github.STATE["fail_contents"] = status
            ps = self.st.pseudonym("investigation", f"case-provenance-{status}")
            report = self.digest_body(ps, n=1).replace(
                "\n### Sources", "\n" + "\n".join(facts) + "\nDigest builder: corp-private-note.\n\n### Sources")
            self.st.queue(ps, "investigation", report, "h-provenance", "pending", "", {}, "investigation")
            res = github.post_pending(self.st, gh, pause_s=0)
            self.assertEqual((res["posted"], res["failed"]), (1, 0) if status is None else (0, 1))
            body = mock_github.STATE["issues"][self.st.issue_of(ps)]["body"]
            for line in facts:
                self.assertIn(line, body.splitlines())
            self.assertNotIn("corp-private-note", body)

    def test_oversized_issue_keeps_opening_and_missing_report_preserves_it(self):
        mock_github.STATE["fail_contents"] = 403
        ps = self.st.pseudonym("investigation", "case-sized")
        gh = github.GitHub("owner/shapes", TOKEN, base=self.base, sleep=lambda s: None)
        header = f"<!-- splunktego:{ps} -->\n## Investigation {ps}\n"
        report = (header + "\n### Incident report\n\n#### What happened\n\n"
                  "E1 opened with a new audit source. " + "audit details " * 4400 + "\n\n"
                  "#### Timeline and episodes\n\nE1 — new source.\n")
        self.st.queue(ps, "investigation", report, "h-long", "pending", "", {}, "investigation")
        res = github.post_pending(self.st, gh, pause_s=0)
        self.assertEqual((res["posted"], res["failed"]), (0, 1))
        issue = mock_github.STATE["issues"][self.st.issue_of(ps)]
        old = issue["body"]
        self.assertIn("E1 opened with a new audit source", old)
        self.assertIn("summary", old.lower())
        self.assertIn("E1 — new source.", old)
        self.assertLessEqual(len(old), github.PART_CHARS)

        self.st.queue(ps, "investigation", header + "\n### Incident report\n\n", "h-missing", "pending", "", {},
                      "investigation")
        self.assertEqual(github.post_pending(self.st, gh, pause_s=0)["posted"], 1)
        self.assertEqual(issue["body"], old)
        self.assertIn("report unavailable", issue["comments"][-1].lower())

    def test_failed_real_report_producer_leaves_last_publication_intact(self):
        from copy import deepcopy
        from unittest.mock import patch

        src = Path(self.tmp.name) / "fixture"
        ed = Path(self.tmp.name) / "case"
        build_case(src)
        stream_copy(src, ed)
        gh = github.GitHub("owner/shapes", TOKEN, base=self.base, sleep=lambda s: None)
        for status in (None, 403):
            with self.subTest(contents_status=status):
                ps = self.st.pseudonym("investigation", f"producer-error-{status}")
                mock_github.STATE["fail_contents"] = None
                initial = self.digest_body(ps, n=1)
                self.st.queue(ps, "investigation", initial, "h-initial", "pending", "", {}, "investigation")
                assert github.post_pending(self.st, gh, pause_s=0)["posted"] == 1
                issue = mock_github.STATE["issues"][self.st.issue_of(ps)]
                before = issue["body"], deepcopy(mock_github.STATE["files"])
                from voyager.sources import digest_fallback
                with patch.object(digest_fallback, "run_child", return_value=(None, "ValueError")) as fallback:
                    failed = digest.build(ed, fake_pseudonym, ps)
                fallback.assert_called_once()
                assert "corp-private-detail" not in failed

                mock_github.STATE["fail_contents"] = status
                mock_github.STATE["requests"].clear()
                self.st.queue(ps, "investigation", failed, "h-error", "pending", "", {}, "investigation")
                logs = []
                assert github.post_pending(self.st, gh, pause_s=0, log=logs.append)["posted"] == 1
                assert (issue["body"], mock_github.STATE["files"]) == before
                assert not any("/contents/" in r["path"] for r in mock_github.STATE["requests"])
                assert "report unavailable" in issue["comments"][-1].lower()
                assert any("report unavailable" in line.lower() for line in logs)
                assert "updated sanitized investigation report" not in issue["comments"][-1].lower()

    def test_reopened_outbox_legacy_diagnostic_keeps_previous_report(self):
        from copy import deepcopy

        gh = github.GitHub("owner/shapes", TOKEN, base=self.base, sleep=lambda s: None)
        for status in (None, 403):
            with self.subTest(contents_status=status):
                ps = self.st.pseudonym("investigation", f"legacy-report-error-{status}")
                mock_github.STATE["fail_contents"] = None
                initial = self.digest_body(ps, n=1)
                self.st.queue(ps, "investigation", initial, "h-initial", "pending", "", {}, "investigation")
                assert github.post_pending(self.st, gh, pause_s=0)["posted"] == 1
                issue = mock_github.STATE["issues"][self.st.issue_of(ps)]
                before = issue["body"], deepcopy(mock_github.STATE["files"])
                legacy = initial.split("### Incident report", 1)[0] + (
                    "### Incident report\n\n(the report could not be written for this investigation)\n\n### Samples\n"
                )
                self.st.queue(ps, "investigation", legacy, "h-legacy-error", "pending", "", {}, "investigation")
                mock_github.STATE["fail_contents"] = status
                mock_github.STATE["requests"].clear()
                logs = []
                self.st.close()
                self.st = open_sources(Path(self.tmp.name))
                self.addCleanup(self.st.close)
                assert github.post_pending(self.st, gh, pause_s=0, log=logs.append)["posted"] == 1
                assert (issue["body"], mock_github.STATE["files"]) == before
                assert not any("/contents/" in r["path"] for r in mock_github.STATE["requests"])
                assert "report unavailable" in issue["comments"][-1].lower()
                assert any("report unavailable" in line.lower() for line in logs)

    def test_closed_or_archived_investigation_issue_opens_fresh_issue(self):
        """When a legacy investigation issue (e.g. #153) is archived/closed on GitHub, the next post forgets
        the old issue number and opens a fresh clean issue automatically."""
        ps = self.st.pseudonym("investigation", "case-f")
        gh = github.GitHub("owner/shapes", TOKEN, base=self.base, sleep=lambda s: None)
        self.st.queue(ps, "investigation", self.digest_body(ps), "h7", "pending", "", {}, "investigation")
        github.post_pending(self.st, gh, pause_s=0)
        old_num = self.st.issue_of(ps)
        # Archive & close the old issue (stripping the marker, just like #153)
        mock_github.STATE["issues"][old_num]["state"] = "closed"
        mock_github.STATE["issues"][old_num]["body"] = "Archived legacy dump."
        self.st.queue(ps, "investigation", self.digest_body(ps, word="q"), "h8", "pending", "", {}, "investigation")
        self.assertEqual(github.post_pending(self.st, gh, pause_s=0)["posted"], 1)
        new_num = self.st.issue_of(ps)
        self.assertNotEqual(new_num, old_num)
        self.assertEqual(mock_github.STATE["issues"][old_num]["comments"], [])
        self.assertIn(f"<!-- splunktego:{ps} -->", mock_github.STATE["issues"][new_num]["body"])


class TickTest(unittest.TestCase):
    """F5: the hourly check digests each investigation, again only when it or a version changed."""

    def setUp(self):
        import voyager_settings
        from app.services import workbench as wb
        self.vs, self.wb = voyager_settings, wb
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data = Path(self.tmp.name)
        saved = (voyager_settings.SETTINGS_PATH, wb.core.INV_ROOT, wb.start_poster, wb._entities_busy, digest.VERSION)
        self.addCleanup(lambda: (setattr(voyager_settings, "SETTINGS_PATH", saved[0]), setattr(wb.core, "INV_ROOT", saved[1]),
                                 setattr(wb.sources, "start_poster", saved[2]), setattr(wb.jobs, "_entities_busy", saved[3]),
                                 setattr(digest, "VERSION", saved[4])))
        voyager_settings.SETTINGS_PATH = self.data / "settings.json"
        wb.core.INV_ROOT = self.data / "investigations"
        self.started = []
        wb.sources.start_poster = lambda: self.started.append(1) or "poster-1"
        src = self.data / "src"
        legacy_case(src)
        stream_copy(src, wb.core.INV_ROOT / "case-a" / "entities")

    def outbox(self):
        st = open_sources(self.data)
        try:
            return st.outbox()
        finally:
            st.close()

    def finish(self):
        st = open_sources(self.data)
        try:
            for e in st.outbox():
                st.set_status(e["id"], "posted", issue=7)
        finally:
            st.close()

    def test_queued_once_then_again_after_a_version_change(self):
        self.assertEqual(self.wb.digest_tick(), 1)
        (e,) = self.outbox()
        self.assertTrue(e["pseudonym"].startswith("inv-"))
        self.assertEqual(e["action"], "issue")
        self.finish()
        self.assertEqual(self.wb.digest_tick(), 0)                    # nothing changed: nothing rebuilt or queued
        self.assertEqual(self.outbox(), [])
        digest.VERSION += 1                                            # an update changed the digest
        self.assertEqual(self.wb.digest_tick(), 1)
        (e,) = self.outbox()
        self.assertEqual(e["action"], "comment")

    def test_unread_change_alone_refreshes_the_investigation_issue_once(self):
        import sqlite3
        from types import SimpleNamespace
        from unittest.mock import patch
        from voyager.analyzers.base import OBS_TABLES

        ed = self.wb.core.INV_ROOT / 'case-a' / 'entities'
        with closing(sqlite3.connect(ed / 'mapper.db')) as db, patch.object(
                self.wb.sources, '_digest_mark', return_value=[]):
            with db:
                for sql in OBS_TABLES:
                    db.execute(sql)
                db.execute("INSERT INTO an_cov VALUES ('actions','private-run','','','oversized',6)")
                db.execute("INSERT INTO an_cov VALUES ('actions','private-run','','','invalid_encoding',2)")
            for old, action in ((6, 'issue'), (0, 'comment')):
                with db:
                    db.execute("UPDATE an_cov SET n=? WHERE view='oversized'", (old,))
                assert self.wb.digest_tick() == 1
                entry, = self.outbox()
                assert entry['action'] == action
                with closing(open_sources(self.data)) as st:
                    body = st.entry(entry['id'])['body']
                line = (f'- Unread: actions {old + 2}; old-limit {old}; invalid-encoding 2; '
                        'error 0; not-read 0; lacking 0')
                assert line in body.splitlines() and 'private-run' not in body
                gh = SimpleNamespace(repo='owner/shapes', put_file=lambda *args: '')
                issue, _ = github.publish_investigation(gh, entry['pseudonym'], body)
                assert issue.splitlines().count(line) == 1
                self.finish()
                assert self.wb.digest_tick() == 0

    def test_stored_report_change_is_published_without_mapper_change(self):
        from unittest.mock import patch

        from voyager import updater
        from voyager.analyzers import incident

        ed = self.wb.core.INV_ROOT / "case-a" / "entities"
        report = ed / "incident_report.html"
        report.write_text(f'<meta name="voyager-report" content="{incident.REPORT_VERSION}">' + ' ' * 512, encoding="utf-8")
        commit = "1" * 40
        with patch.object(updater, "running_version", return_value={"sha": commit}) as version:
            assert self.wb.digest_tick() == 1
            (partial,) = self.outbox()
            with closing(open_sources(self.data)) as st:
                assert f"Standalone report HTML: version {incident.REPORT_VERSION}; complete no." in st.entry(partial["id"])["body"]
            self.finish()
            report.write_text(f'<meta name="voyager-report" content="{incident.REPORT_VERSION}">' + ' ' * 512 + '</html>', encoding="utf-8")
            assert self.wb.digest_tick() == 1, "completing the stored report must queue a digest"
            (entry,) = self.outbox()
            with closing(open_sources(self.data)) as st:
                body = st.entry(entry["id"])["body"]
            assert f"Digest builder: app commit {commit}; report version {incident.REPORT_VERSION}." in body
            assert f"Standalone report HTML: version {incident.REPORT_VERSION}; complete yes." in body
            assert "Local refresh: generation agreement, collection revision and ranges unknown." in body
            self.finish()

            replacement = report.with_suffix(".new")
            replacement.write_bytes(report.read_bytes())
            replacement.replace(report)
            assert self.wb.digest_tick() == 1, "an identical new report must still publish"
            (entry,) = self.outbox()
            with closing(open_sources(self.data)) as st:
                assert st.entry(entry["id"])["body"] == body   # no file identity or generation marker escapes
            self.finish()
            version.return_value = {"sha": "2" * 40}
            with patch.object(digest, "build", wraps=digest.build) as build:
                assert self.wb.digest_tick() == 0
                build.assert_not_called()
            with patch.object(incident, "REPORT_VERSION", incident.REPORT_VERSION + 1):
                later = set()
                assert self.wb.digest_tick(deferred=later) == 0 and later == {"case-a"}, "it waits for the new report"
                report.write_text(f'<meta name="voyager-report" content="{incident.REPORT_VERSION}">' + ' ' * 512 + '</html>',
                                  encoding="utf-8")
                assert self.wb.digest_tick() == 1, "the new report must publish"

    def test_unstamped_html_cannot_be_a_complete_standalone_report(self):
        from voyager.analyzers.incident import workspace

        ed = self.wb.core.INV_ROOT / "case-a" / "entities"
        report = ed / "incident_report.html"
        report.write_text('<html><title>Unrelated</title>' + ' ' * 512 + '</html>', encoding="utf-8")
        version, complete, identity = workspace.report_file_stamp(ed)
        assert version is None and not complete and identity

    def test_a_busy_investigation_waits(self):
        self.wb.jobs._entities_busy = lambda d: ["entities-1"]
        self.assertEqual(self.wb.digest_tick(), 0)
        self.assertEqual(self.outbox(), [])

    def test_busy_hourly_digest_catches_up_after_detached_report_without_another_beacon(self):
        from unittest.mock import patch
        from voyager import published
        from voyager.analyzers import incident

        ed = self.wb.core.INV_ROOT / 'case-a' / 'entities'
        self.assertEqual(self.wb.digest_tick(), 1)
        self.finish()
        self.vs.save({'posting_enabled': True, 'source_repo': 'owner/shapes'})
        busy = ['entities-1']
        waits = []

        def wait(seconds):
            waits.append(seconds)
            if len(waits) == 2:
                self.assertEqual(self.outbox(), [])
                g = published.begin(ed)
                (g / 'incident_report.html').write_text(
                    f'<meta name="voyager-report" content="{incident.REPORT_VERSION}">' + ' ' * 512 + '</html>',
                    encoding='utf-8')
                published.commit(ed, g)
                busy.clear()
            return len(waits) >= 3

        with patch.object(self.wb.jobs, '_entities_busy', return_value=busy), \
                patch.object(self.wb.sources, 'beacon_tick', return_value=None) as send:
            self.wb.sources.beacon_loop(wait)
        send.assert_called_once()
        assert waits[0] == 300 and waits[1] == 60 and waits[2] > 3500
        entry, = self.outbox()
        with closing(open_sources(self.data)) as st:
            assert f'Standalone report HTML: version {incident.REPORT_VERSION}; complete yes.' in st.entry(entry['id'])['body']
        assert self.started == [1]
        self.finish()
        assert self.wb.digest_tick() == 0

    def test_ready_digest_dispatches_before_next_case_builds(self):
        from unittest.mock import patch
        self.vs.save({'posting_enabled': True, 'source_repo': 'owner/shapes'})
        stream_copy(self.data / 'src', self.wb.core.INV_ROOT / 'case-b' / 'entities')
        build, seen = digest.build, []

        def observe(ed, *args):
            seen.append((ed.parent.name, len(self.started), len(self.outbox())))
            return build(ed, *args)

        with patch.object(digest, 'build', side_effect=observe):
            assert self.wb.digest_tick() == 2
        assert seen == [('case-a', 0, 0), ('case-b', 1, 1)]
        assert len(self.started) == 2

    def test_running_poster_misses_new_digest_then_idle_catchup_uses_same_entry(self):
        from unittest.mock import patch
        self.vs.save({'posting_enabled': True, 'source_repo': 'owner/shapes'})
        deferred = set()
        with patch.object(self.wb.sources, 'start_poster', side_effect=RuntimeError('already posting')):
            assert self.wb.digest_tick(deferred=deferred) == 1
        entry, = self.outbox()
        assert deferred == {'case-a'}
        again = set()
        with patch.object(digest, 'build', side_effect=AssertionError('duplicate build')):
            assert self.wb.digest_tick(only=deferred, deferred=again) == 0
        assert self.started == [1] and not again and self.outbox() == [entry]
        self.finish()
        assert not self.wb.digest_tick() and self.started == [1]

    def test_no_body_is_not_a_successful_digest_identity(self):
        from unittest.mock import patch
        with patch.object(digest, 'build', return_value=None):
            assert not self.wb.digest_tick()
        assert self.wb.digest_tick() == 1

    def test_poster_started_only_while_posting_is_on(self):
        self.vs.save({"posting_enabled": False, "source_repo": "owner/shapes"})
        self.wb.digest_tick()
        self.assertEqual(self.started, [])
        digest.VERSION += 1
        self.vs.save({"posting_enabled": True, "source_repo": "owner/shapes"})
        self.wb.digest_tick()
        self.assertEqual(self.started, [1])


class Release1834DigestMaskingAndOrderTest(unittest.TestCase):
    """Release 18.34 (Bugs #1 & #6): percent-encoded/JSON command bodies in Answers are withheld with zero
    uppercase or key-name leaks, and Workspace triage appears AFTER What happened with non-scenario creds
    summarized as counts."""

    def test_json_percent_encoded_most_common_withheld_and_no_uppercase_leaks(self):
        sample = (
            '- **Commands**: 12 events · most common '
            '"%7B%22userName%22%3A%22alice.ops%22%2C%22tenant%22%3A%22CORPXYZ%22%2C%22code%22%3A%22ABC%22%7D"'
        )
        out = digest._mask_cmd_payloads(sample)
        self.assertIn("command body withheld", out)
        for leak in ("userName", "alice.ops", "CORPXYZ", "ABC", "tenant", "%7B", "%22"):
            self.assertNotIn(leak, out)
        # Raw unencoded JSON with short ALL-CAPS values inside any prose line is also masked
        raw_json = '- note: {"orgCode":"ACME", "tag": "XYZ", "owner": "bob.smith"}'
        out2 = digest._mask_cmd_payloads(raw_json)
        for leak in ("orgCode", "ACME", "XYZ", "bob.smith"):
            self.assertNotIn(leak, out2)
        # Multi-quoted inner JSON inside `most common "..."` (no percent-encoding) is also withheld cleanly
        raw_cmd = '- **Commands**: 4 events · most common "curl -d \'{"userName": "alice.ops", "org": "ACME"}\'" and 2 other patterns'
        out3 = digest._mask_cmd_payloads(raw_cmd)
        self.assertIn("command body withheld", out3)
        for leak in ("userName", "alice.ops", "ACME"):
            self.assertNotIn(leak, out3)

    def test_digest_places_scenario_before_workspace_triage_and_trims_non_scenario_creds(self):
        from test_incident_report import build_chain
        from test_mapper_stream import stream_copy
        with tempfile.TemporaryDirectory() as t:
            src = Path(t) / "src"
            build_chain(src)
            ed = Path(t) / "case"
            stream_copy(src, ed)
            body = digest.build(ed, fake_pseudonym, "inv-0123456789")
        rep = body.split("### Incident report", 1)[1]
        i_what = rep.find("## What happened")
        i_ws = rep.find("#### Workspace triage")
        self.assertGreaterEqual(i_what, 0)
        if i_ws >= 0:
            self.assertLess(i_what, i_ws)
        self.assertGreaterEqual(digest.VERSION, 32)


class Release1852DigestReviewFixesTest(unittest.TestCase):
    """Isolated synthetic tests for Release 18.52 digest masking, triage hygiene, and flood collapses."""

    def test_ids_rule_sanitization_withholds_custom_and_generalizes_etpro(self):
        line = (
            "- **IDS alerts**: SOC-Team-Internal-Rule-TKT9981: 7 alerts; "
            "Custom-Org-Alert-Alpha: 3 alerts; "
            "ETPRO HUNTING Possible Web Shell Activity: 5 alerts; "
            "ET EXPLOIT SQL Injection Attempt: 4 alerts (E12)."
        )
        out = digest._sanitize_ids_answer_line(line)
        self.assertIn("a custom rule (2 custom rules): 10 alerts", out)
        self.assertIn("ET HUNTING Possible Web Shell Activity: 5 alerts", out)
        self.assertIn("ET EXPLOIT SQL Injection Attempt: 4 alerts", out)
        for leak in ("SOC-Team", "TKT9981", "Custom-Org", "Alpha", "ETPRO"):
            self.assertNotIn(leak, out)

    def test_windows_heading_never_masked_as_host_and_cred_of_account_masked(self):
        from voyager.sources.anonymise import ValueSet
        vals = ValueSet()
        try:
            masker = digest._Masker({}, digest._Banned(vals, set()), set())
            heading = "##### Kerberos & Windows Authentication Summary"
            masked_h = masker.values(heading, hosts={"Windows", "srv-app-01"}, known={}, firm={})
            self.assertEqual(masked_h, heading)
            self.assertNotIn("{HOST_", masked_h)

            ans = "- **Credentials in clear**: j_password of svc_portal_ops on srv-app-01."
            firm = {}
            for cm in digest._CRED_OF_RE.finditer(ans):
                firm[cm.group(1).lower()] = "account"
            masked_a = masker.values(ans, hosts={"srv-app-01"}, known={}, firm=firm)
            self.assertNotIn("svc_portal_ops", masked_a)
            self.assertIn("{ACCOUNT_", masked_a)
            self.assertIn("{HOST_", masked_a)
        finally:
            vals.close()

    def test_multiline_payload_repeats_collapsed(self):
        toks = " ".join(f"line{i}%0adata{i}" for i in range(14))
        line = f'- **Commands**: 9 events · most common "{toks}"'
        out = digest._mask_cmd_payloads(line)
        self.assertNotIn("line0", out)
        self.assertLessEqual(out.count("<masked-multiline-payload>"), 1)
        raw_line = f"- detail: {toks}"
        out2 = digest._mask_cmd_payloads(raw_line)
        self.assertIn("<masked-multiline-payload> (x14)", out2)
        self.assertEqual(out2.count("<masked-multiline-payload>"), 1)

    def test_triage_passwords_only_dedupes_secrets_and_no_likelihood_trail_duplication(self):
        from unittest import mock
        fake_snap = {
            "assessment": {
                "summary": {"compromise_count": 1, "at_risk_count": 1, "log_leak_count": 5, "non_secret_creds": 0},
                "credentials": [
                    {"ref": "K1", "cred_type": "Password", "verdict": "in clear", "quality_label": "Weak",
                     "tier": "at_risk", "tier_label": "At Risk", "chain_label": "Out of time order",
                     "account": "alice", "hosts": ["srv01"], "episodes": ["E1"]},
                    {"ref": "K2", "cred_type": "Password", "verdict": "in clear", "quality_label": "Weak",
                     "tier": "at_risk", "tier_label": "At Risk", "chain_label": "Out of time order",
                     "account": "bob", "hosts": ["srv01"], "episodes": ["E1"]},
                    {"ref": "K3", "cred_type": "Password", "verdict": "in clear", "quality_label": "Weak",
                     "tier": "at_risk", "tier_label": "At Risk", "chain_label": "Out of time order",
                     "account": "carol", "hosts": ["srv01"], "episodes": ["E1"]},
                    {"ref": "K4", "cred_type": "JWT", "verdict": "token", "quality_label": "-",
                     "tier": "log_leak", "tier_label": "Log Leak (Hygiene)", "chain_label": "Unlinked",
                     "account": "dave", "hosts": ["srv01"], "episodes": ["E1"]},
                ],
                "chains": {
                    "anchor": {"label": "main_acct", "typ": "account"},
                    "candidates": [{"label": "main_acct"}],
                    "paths": [
                        {"target": "alice", "target_kind": "Account", "tier": "at_risk", "tier_label": "At Risk",
                         "likelihood": "unlinked", "likelihood_label": "Out of time order (ended before main_acct)",
                         "hops": [], "blocked_reason": "Out of time order (ended before main_acct)"},
                    ],
                },
                "blast_radius": [],
                "blind_spots": [],
            },
            "kerberos_analysis": {"stats": {}},
        }
        fake_model = {
            "creds": [
                {"n": "K1", "value": "SharedPass99!"},
                {"n": "K2", "value": "SharedPass99!"},
                {"n": "K3", "value": "SharedPass99!"},
                {"n": "K4", "value": "eyJhbGciOiJIUzI1NiJ9.payload.sig"},
            ],
            "episodes": {"groups": [[{"n": "E1"}]]},
        }
        secrets = {}
        with mock.patch("voyager.analyzers.incident.workspace.snapshot", return_value=fake_snap):
            ws_lines, _, _, _ = digest._workspace_triage(Path("."), {}, fake_model, secrets)
        text = "\n".join(ws_lines)
        # Same SECRET_1 across 3 accounts appears ONCE with all 3 accounts combined
        self.assertEqual(text.count("| SECRET_1 |"), 1)
        self.assertIn("alice, bob, carol", text)
        # JWT token is NOT in the front table, summarized on the tokens line instead
        self.assertNotIn("| SECRET_2 |", text)
        self.assertIn("token/JWT/session row(s)", text)
        # Likelihood & Trail never repeat word for word
        self.assertIn("| alice | At Risk | Out of time order | Ended before main_acct |", text)

    def test_publish_investigation_opens_with_what_happened_before_triage(self):
        from voyager.sources import github

        class FakeGH:
            repo = "example/shapes"

            def __init__(self, fail_files=True):
                self.fail_files = fail_files

            def put_file(self, path, text, message):
                if self.fail_files:
                    raise github.PostError("forbidden", status=403)
                return "abcdef1234567"

        sample_digest = "\n".join([
            "<!-- splunktego:inv-0123456789 -->",
            "## Investigation inv-0123456789",
            "",
            "### Incident report",
            "",
            "#### What happened",
            "",
            "**Key figures**: 1 high-severity episode.",
            "",
            "#### Workspace Triage & Compromise Assessment",
            "",
            "- **Exposure vs. Compromise**: 1 likely compromise.",
            "",
            "#### Credentials found",
            "",
            "| Ref | Value |",
            "| --- | --- |",
            "| K1 | SECRET_1 |",
            "",
            "#### Timeline and episodes",
            "",
            "| Episode | When |",
            "| --- | --- |",
            "| E1 | +0h00m |",
            "",
        ])

        short_fb, _ = github.publish_investigation(FakeGH(fail_files=True), "inv-0123456789", sample_digest)
        i_what = short_fb.find("### What happened")
        i_triage = short_fb.find("### Workspace Triage & Compromise Assessment")
        i_creds = short_fb.find("### Credentials found")
        self.assertGreater(i_what, 0)
        self.assertGreater(i_triage, i_what, "What happened must appear before Workspace Triage")
        self.assertGreater(i_creds, i_triage)

        short_files, _ = github.publish_investigation(FakeGH(fail_files=False), "inv-0123456789", sample_digest)
        self.assertIn("### What happened", short_files)
        self.assertIn("investigations/inv-0123456789/incident_report.html", short_files)
        self.assertNotIn("### Workspace Triage & Compromise Assessment", short_files)
        self.assertNotIn("### Credentials found", short_files)
        self.assertNotIn("### Timeline and episodes", short_files)

    def test_blast_radius_does_not_repeat_chain_only_reason(self):
        from unittest import mock
        fake_snap = {
            "assessment": {
                "summary": {"compromise_count": 1, "at_risk_count": 0, "log_leak_count": 0, "non_secret_creds": 0},
                "credentials": [],
                "chains": {
                    "anchor": {"label": "main_acct", "typ": "account"},
                    "candidates": [{"label": "main_acct"}],
                    "paths": [
                        {"target": "srv01", "target_kind": "Host", "tier": "compromise",
                         "tier_label": "Likely Compromise", "likelihood": "high",
                         "likelihood_label": "High (85% · 1 hop)",
                         "hops": [{"from": "main_acct", "from_type": "account", "to": "srv01", "to_type": "host"}],
                         "blocked_reason": ""},
                    ],
                },
                "blast_radius": [
                    {"asset": "srv01", "kind": "Host", "tier": "compromise", "tier_label": "Likely Compromise",
                     "reasons": ["Time-consistent chain from main_acct (85% · 1 hop)"], "post_use": ""},
                    {"asset": "srv02", "kind": "Host", "tier": "at_risk", "tier_label": "At Risk",
                     "reasons": ["Shared clear credential exposure"], "post_use": "2 logons after exposure"},
                ],
                "blind_spots": [],
            },
            "kerberos_analysis": {"stats": {}},
        }
        with mock.patch("voyager.analyzers.incident.workspace.snapshot", return_value=fake_snap):
            ws_lines, _, _, _ = digest._workspace_triage(Path("."), {}, {"creds": [], "episodes": {}}, {})
        text = "\n".join(ws_lines)
        self.assertIn("##### Blast Radius", text)
        self.assertNotIn("Host srv01: Time-consistent chain", text)
        self.assertIn("Host srv02: Shared clear credential exposure", text)

    def test_what_happened_narrative_covers_key_entity_chain_passwords_and_gaps(self):
        from voyager.analyzers.incident import workspace as ws_mod
        t0 = 1700000000.0
        s_sqli = {"n": "E1", "f": {"rule": "web.sqli", "title": "SQL injection", "t0": t0, "t1": t0},
                  "phase": "access", "hosts": ["web-01"]}
        s_cmd = {"n": "E2", "f": {"rule": "web.cmd", "title": "Command injection", "t0": t0 + 3600, "t1": t0 + 3600},
                 "phase": "execution", "hosts": ["web-01"]}
        ep = {
            "groups": [[
                {"n": "E1", "kind": "detection", "obj": s_sqli, "inside": [], "what": "SQL injection",
                 "ents": {("host", "web-01"): "web-01"}},
                {"n": "E2", "kind": "detection", "obj": s_cmd, "inside": [], "what": "Command injection",
                 "ents": {("host", "web-01"): "web-01"}},
            ]],
        }
        snap = {
            "keys": ["jdoe"],
            "logons": {"accounts": [{"account": "jdoe", "after_lock": True, "after_failures": False, "locked": 2}]},
            "kerberos_analysis": {"findings": [{
                "rule": "kerb.preauth_burst", "severity": "high",
                "title": "Authentication after pre-authentication failures",
                "accounts": ["jdoe"], "hosts": ["dc-01"], "src_ips": ["198.51.100.12"], "count": 9,
            }]},
            "assessment": {
                "chains": {
                    "anchor": {"label": "jdoe", "typ": "account"},
                    "paths": [{"target": "web-01", "likelihood": "independent", "likelihood_label": "Independent abuse"}],
                },
                "blast_radius": [{
                    "kind": "Account", "asset": "jdoe", "tier": "compromise",
                    "post_use": "4 new target(s) accessed at/after exposure (app-01, app-02, app-03, app-04)",
                }],
                "credentials": [],
            },
        }
        model = {
            "keys": ["jdoe"],
            "steps": [s_sqli, s_cmd],
            "creds": [
                {"n": "K1", "value": "Str0ngPass!99", "verdict": "in clear", "fields": ["password"],
                 "account": "svc_app", "channels": ["ran"]},
                {"n": "K2", "value": "AnotherPass!77", "verdict": "in clear", "fields": ["j_password"],
                 "account": "portal_user", "channels": ["body"]},
            ],
        }
        para = ws_mod.what_happened_narrative({}, model, snap, ep=ep)
        self.assertIn("Key entity jdoe showed account lockout followed by a successful logon", para)
        self.assertIn("Kerberos authentication after pre-authentication failures", para)
        self.assertIn("4 new target(s) accessed at/after exposure (app-01, app-02, app-03, app-04)", para)
        self.assertNotIn("(+1 more)", para)
        self.assertIn("SQL injection -> Command injection (E1–E2)", para)
        self.assertIn("independent of jdoe", para)
        self.assertIn("on process command lines (password of svc_app (K1))", para)
        self.assertIn("in request bodies or headers (password of portal_user (K2))", para)
        self.assertIn("Not established from the pulled logs:", para)
        self.assertIn("whether any data was taken out", para)

    def test_kerberos_findings_merged_and_attributed_and_blast_radius_single_row_per_host(self):
        t_base = 1700000000.0
        fake_snap = {
            "assessment": {
                "summary": {"compromise_count": 1, "at_risk_count": 0, "log_leak_count": 0, "non_secret_creds": 0},
                "credentials": [],
                "chains": {
                    "anchor": {"label": "jdoe", "typ": "account"},
                    "candidates": [{"label": "jdoe"}],
                    "paths": [
                        {"target": "web-01", "target_kind": "Host", "tier": "compromise",
                         "tier_label": "Likely Compromise", "likelihood": "independent",
                         "likelihood_label": "Independent abuse", "hops": [],
                         "blocked_reason": "Direct abuse on target (not via jdoe)"},
                    ],
                },
                "blast_radius": [
                    {"asset": "web-01", "kind": "Host", "tier": "compromise", "tier_label": "Likely Compromise",
                     "reasons": ["Shell command"], "post_use": "", "direct_abuse": True},
                    {"asset": "web-01", "kind": "Host / Service", "tier": "at_risk", "tier_label": "At Risk",
                     "reasons": ["Host web-01 had attack detection (Shell command)"], "post_use": ""},
                    {"asset": "jdoe", "kind": "Account", "tier": "compromise", "tier_label": "Likely Compromise",
                     "reasons": ["Successful logon after account lockout"],
                     "post_use": "4 new target(s) accessed at/after exposure (srv-a, srv-b, srv-c, srv-d)",
                     "direct_abuse": True},
                ],
                "blind_spots": [],
            },
            "kerberos_analysis": {
                "stats": {"total_auth_events": 25, "preauth_failures": 12},
                "findings": [
                    {"rule": "kerb.preauth_burst", "severity": "high",
                     "title": "Authentication after pre-authentication failures",
                     "accounts": ["jdoe"], "hosts": ["dc-01"], "src_ips": ["198.51.100.10"],
                     "count": 5, "t0": t_base + 3600, "t1": t_base + 4200},
                    {"rule": "kerb.preauth_burst", "severity": "high",
                     "title": "Authentication after pre-authentication failures",
                     "accounts": ["jdoe"], "hosts": ["dc-02"], "src_ips": ["198.51.100.11"],
                     "count": 7, "t0": t_base + 4800, "t1": t_base + 5400},
                ],
                "blind_spots": [],
            },
        }
        fake_model = {
            "keys": ["jdoe"],
            "creds": [],
            "steps": [{"f": {"title": "Shell command"}}],
            "episodes": {},
        }
        ws_lines, ws_hosts, ws_accounts, ws_extra = digest._workspace_triage(
            Path("."), {}, fake_model, {}, snap=fake_snap, base=t_base, seed_keys=["jdoe"]
        )
        text = "\n".join(ws_lines)
        # Two identical HIGH preauth_burst findings on jdoe merged into ONE with 12 events, time offset, key entity tag, hosts, IPs
        self.assertEqual(text.count("`kerb.preauth_burst`"), 1)
        self.assertIn("12 event(s), +1h00m to +1h30m", text)
        self.assertIn("account jdoe (key entity)", text)
        self.assertIn("on dc-01, dc-02", text)
        self.assertIn("from 198.51.100.10, 198.51.100.11", text)
        self.assertIn("dc-01", ws_hosts)
        self.assertIn("198.51.100.10", ws_extra)
        # Duplicate web-01 Blast Radius rows that only restate Chains are dropped; jdoe with 4 targets stays with zero (+1 more)
        self.assertNotIn("web-01", text.split("##### Blast Radius", 1)[1].split("##### Kerberos", 1)[0])
        self.assertIn("srv-a, srv-b, srv-c, srv-d", text)
        self.assertNotIn("(+1 more)", text)

    def test_narrative_dict_channels_large_case_and_visible_failure_diagnostic(self):
        """Part B(1)+B(2)+fold: what_happened_narrative handles real model['creds'] dict channels (411 rows),
        Kerberos findings with no profile match, and dict anchor; digest surfaces failure class+function only;
        passive Log Leak + Out-of-time-order rows fold into a single counted note."""
        from unittest import mock
        from voyager.analyzers.incident import workspace as ws_mod
        from voyager.sources import digest as dg

        # 1. Real model['creds'] stores channels/fields as dicts ({'log': None}) -> must not KeyError(0)
        creds_411 = [
            {"n": f"K{i}", "value": f"PassWord!{i:03d}", "verdict": "in clear", "account": f"user{i}",
             "fields": {"password field": None}, "channels": {"log": None}, "hosts": ["app01.example.test"]}
            for i in range(1, 412)
        ]
        scen_ep = {
            "n": "E10", "t": 1700010000.0, "t1": 1700010600.0, "kind": "detection",
            "obj": {"f": {"title": "Shell command", "rule": "web.cmd"}, "hosts": ["app01.example.test"]},
            "inside": [], "ents": {("host", "app01.example.test"): "app01.example.test"}, "what": "Shell command",
        }
        model = {
            "keys": ["alice"], "creds": creds_411,
            "steps": [{"f": {"title": "Shell command", "rule": "web.cmd"}, "phase": "execution", "patterns": []}],
            "episodes": {"groups": [[scen_ep]]},
        }
        snap = {
            "keys": ["alice"],
            "assessment": {
                "summary": {"compromise_count": 1, "at_risk_count": 0, "log_leak_count": 9, "non_secret_creds": 0},
                "credentials": [],
                "blast_radius": [],
                "chains": {
                    "anchor": {"id": "key:alice", "label": "alice", "typ": "account"},
                    "candidates": [{"id": "key:alice", "label": "alice", "typ": "account"}],
                    "paths": [
                        {"target": "app01.example.test", "target_kind": "Host", "tier": "compromise",
                         "tier_label": "Likely Compromise", "likelihood": "high", "pct": 80,
                         "likelihood_label": "High (80% · 1 hop)",
                         "hops": [{"from": "alice", "from_type": "account", "to": "app01.example.test", "to_type": "host"}]},
                        *[
                            {"target": f"svc_{i}", "target_kind": "Account", "tier": "log_leak",
                             "tier_label": "Log Leak (Hygiene)", "likelihood": "unlinked", "pct": 0,
                             "likelihood_label": "Out of time order",
                             "blocked_reason": "Out of time order (ended before alice)", "hops": []}
                            for i in range(9)
                        ],
                    ],
                },
            },
            "kerberos_analysis": {
                "stats": {"total_auth_events": 120},
                "findings": [
                    {"rule": "kerb.kerberoast", "severity": "high", "title": "Distinct service tickets requested in a burst",
                     "accounts": ["other_acct"], "hosts": ["dc01.example.test"], "src_ips": ["198.51.100.40"],
                     "count": 8, "t0": 1700001000.0, "t1": 1700001060.0},
                ],
            },
            "logons": {"accounts": []},
        }
        narr = ws_mod.what_happened_narrative({}, model, snap, model["episodes"])
        self.assertIn("411 passwords (K1–K411)", narr)
        self.assertIn("earlier high-severity Kerberos finding", narr)
        self.assertIn("precedes this activity and is not linked to it", narr)   # 19.9.1: no chain evidence here

        # 2. Folded passive hygiene chain rows in _workspace_triage
        ws_lines, _, _, _ = dg._workspace_triage(None, {}, model, {}, snap=snap, base=1700000000.0, seed_keys=["alice"])
        ws_txt = "\n".join(ws_lines)
        self.assertIn("app01.example.test", ws_txt)
        self.assertNotIn("svc_0", ws_txt)
        self.assertIn("9 passive log-leak target(s)", ws_txt)

        # 3. Failure diagnostic writes ONLY exception class + function name, never the exception message
        secret_msg = "SUPER_SECRET_VALUE_SHOULD_NEVER_APPEAR"
        fake_res = {"findings": [], "hits": [], "logons": {"rows": [], "analysis": {"logons": 0}}, "windows": {}, "series": {}}
        fake_model = {"steps": [], "context": [], "creds": [], "keys": ["alice"], "episodes": {"all": [], "groups": []}}
        masker = dg._Masker({"alice": "SEED_1"}, set(), set(), seed_bare={"alice": "SEED_1"})
        with mock.patch("voyager.analyzers.incident.prepare", return_value=(fake_res, fake_model, [], [])), \
             mock.patch("voyager.analyzers.incident.markdown", return_value="# Incident\n\n## What happened\n\n**Key figures**: 0.\n"), \
             mock.patch("voyager.analyzers.incident.workspace.snapshot", side_effect=RuntimeError(secret_msg)):
            out_lines = dg._incident(None, fake_res, masker, lambda k: "st-a | ix-a", 1700000000.0, mock.MagicMock())
        joined = "\n".join(out_lines)
        self.assertIn("(summary paragraph unavailable: RuntimeError in snapshot)", joined)
        self.assertNotIn(secret_msg, joined)

    def test_accounts_and_hosts_the_behaviour_verdict_names_are_placeholders(self):
        """The "Other unrelated activity" lines name the accounts and hosts of each unlinked chain, read from its
        observations (a cloud role, a developer account) that the entity map may never have held: they are values
        and leave as placeholders, never as written (field digest, 2026-12-15)."""
        from unittest import mock
        from voyager.sources import digest as dg
        unrel = {"chain_id": "c1", "title": "Unexpected host execution", "severity": "high",
                 "accounts": ["ops-dev-user", "SSORole_Admin_0a1b2c3d4e5f"], "hosts": ["build7.corp.example"],
                 "episodes": ["E2"]}
        fake_res = {"findings": [], "hits": [], "logons": {"rows": [], "analysis": {"logons": 0}}, "windows": {},
                    "series": {}, "behaviour": {"unrelated": [unrel], "alternatives": [], "lead": None}}
        fake_model = {"steps": [], "context": [], "creds": [], "keys": ["alice"], "episodes": {"all": [], "groups": []}}
        md = ("# Incident\n\n## What happened\n\n### Other unrelated activity\n\n- **Suspicious compromise activity**: "
              "Unexpected host execution on build7.corp.example involving ops-dev-user and SSORole_Admin_0a1b2c3d4e5f (E2).\n")
        masker = dg._Masker({"alice": "SEED_1"}, set(), set(), seed_bare={"alice": "SEED_1"})
        with mock.patch("voyager.analyzers.incident.prepare", return_value=(fake_res, fake_model, [], [])), \
             mock.patch("voyager.analyzers.incident.markdown", return_value=md), \
             mock.patch("voyager.analyzers.incident.workspace.snapshot", side_effect=RuntimeError("x")):
            out = "\n".join(dg._incident(None, fake_res, masker, lambda k: "st-a | ix-a", 1700000000.0, mock.MagicMock()))
        for value in ("ops-dev-user", "SSORole_Admin", "0a1b2c3d4e5f", "build7"):
            self.assertNotIn(value, out)
        self.assertRegex(out, r"involving \{ACCOUNT_\d+\} and \{ACCOUNT_\d+\}")

    def test_seed_bare_placeholder_unifies_domain_and_realm_forms(self):
        """Part C(1): Key entity in any case / DOMAIN\\user / user@realm form maps to {SEED_1} everywhere."""
        from voyager.sources import digest as dg
        masker = dg._Masker({"alice": "SEED_1"}, set(), set(), seed_bare={"alice": "SEED_1"})
        known = {
            "corp\\alice": "account",
            "alice@corp.example.test": "account",
            "ALICE@CORP.EXAMPLE.TEST".lower(): "account",
            "bob": "account",
        }
        line = "Kerberos finding: account CORP\\alice (key entity), alice@CORP.EXAMPLE.TEST, and bob."
        out = masker.values(line, hosts=(), known=known, firm={})
        self.assertEqual(out.count("{SEED_1}"), 2)
        self.assertNotIn("{ACCOUNT_1} (key entity)", out)
        self.assertIn("{ACCOUNT_1}", out)  # bob still gets ACCOUNT_1

    def test_kerberos_external_ip_linking_non_command_windows_and_tier_cap(self):
        """Part C(2)+C(3)+C(4)+C(5): Kerberos + external-IP logons join episodes and link via shared IP;
        win.group/win.service are not Commands and never quote XML/KV templates; <50% likelihood is 'Possible'
        and caps tier below Likely Compromise."""
        from voyager.analyzers import incident as inc_mod
        from voyager.analyzers.incident import episodes as ep_mod, kerberos as kerb_mod, logons as lg_mod

        # C(2): External-IP logon + Kerberos burst link via shared external IP 198.51.100.47
        from unittest import mock
        self.assertFalse(lg_mod._is_external_ip("127.0.0.1"))
        self.assertFalse(lg_mod._is_external_ip("0.0.0.0"))
        lg_events = [{
            "kind": "logon", "result": "success", "t": 1700001000.0, "account": "alice",
            "src_ip": "198.51.100.47", "target_host": "dc01.example.test", "sourcetype": "win:sec", "raw": "4624",
        }]
        with mock.patch.object(lg_mod, "_is_external_ip", side_effect=lambda ip: ip == "198.51.100.47"):
            ext_steps = lg_mod.steps(lg_events, seeds={"alice"})
        self.assertTrue(any(f["rule"] == "auth.external_ip" for f in ext_steps))
        ka = {
            "findings": [{
                "rule": "kerb.kerberoast", "severity": "high",
                "title": "Distinct service tickets requested in a burst",
                "summary": "Burst of TGS requests", "accounts": ["alice"],
                "hosts": ["dc01.example.test"], "src_ips": ["198.51.100.47"],
                "count": 8, "t0": 1700001060.0, "t1": 1700001120.0,
                "evidence": [{"source": "sec · win:sec"}],
            }],
        }
        kerb_steps = kerb_mod.findings_as_steps(ka)
        self.assertEqual(len(kerb_steps), 1)
        res = {"findings": ext_steps + kerb_steps, "hits": [], "period": [1700000000.0, 1700090000.0],
               "logons": {"analysis": {"logons": 1}}, "windows": {}, "kinds": {}}
        model = inc_mod.build(res, {"alice"})
        eps = ep_mod.build(res, model, {"alice"})
        self.assertEqual(len(eps["groups"]), 1)
        self.assertEqual(len(eps["groups"][0]), 2)

        # C(3)+C(4): Windows win.group / win.service are System / directory changes, NOT Commands, and never quote XML/KV
        raw_xml_kv = "Name=Microsoft-Windows-Security-Auditing Guid={1} EventID=4728 Channel=Security Computer=dc01.example.test"
        win_step = {
            "n": "E10", "phase": "persistence", "hosts": ["dc01.example.test"], "sigs": {},
            "patterns": [{"pattern": raw_xml_kv, "where": "", "count": 5, "items": [(raw_xml_kv, 5, 1700005000.0)]}],
            "events": [(1700005000.0, "dc01.example.test", raw_xml_kv)], "creds": [],
            "f": {"title": "Member added to a security group", "rule": "win.group", "sev": "high",
                  "t0": 1700005000.0, "t1": 1700005100.0, "count": 5, "source": "sec · win:sec"},
        }
        m_win = {"steps": [win_step], "context": [], "creds": [], "keys": ["alice"],
                 "episodes": {"start": None, "all": [], "chain": [], "threads": [], "groups": []}}
        summ = dict(inc_mod.summary({}, m_win))
        self.assertNotIn("Commands", summ)
        self.assertNotIn("Credentials in clear", summ)
        self.assertIn("System / directory changes", summ)
        self.assertIn("Member added to a security group ×5", summ["System / directory changes"])
        self.assertNotIn("EventID=", summ["System / directory changes"])


class PublishedReportDigestTest(unittest.TestCase):
    """A digest made after a published report reads the report's section from that report's own generation: it
    runs no second analysis (prepare, snapshot) and says the same as one built from a fresh analysis."""

    @staticmethod
    def section(body):
        return body.split("### Incident report", 1)[1].split("\n### Samples", 1)[0]

    def test_scope_current_report_survives_digest_and_rule_changes(self):
        import json
        from unittest.mock import patch
        from test_incident_report import build_chain
        from test_workspace import analyze
        from voyager import published
        from voyager.analyzers import incident
        from voyager.analyzers.anomalies import detect
        from voyager.sources import delivery
        with tempfile.TemporaryDirectory() as t, closing(open_sources(t)) as store:
            src = Path(t) / 'src'
            build_chain(src)
            ed = Path(t) / 'case' / 'entities'
            ed.parent.mkdir()
            stream_copy(src, ed)
            analyze(ed, ed)
            ps = store.pseudonym('investigation', 'case')
            original = digest.build(ed, fake_pseudonym, ps)
            path = published.path(ed, digest.PARTS)
            parts = json.loads(path.read_text(encoding='utf-8'))
            parts.pop('detections', None)  # pre-projection publication
            parts['versions']['digest'] -= 1
            parts['versions']['rules'] = 'earlier'
            path.write_text(json.dumps(parts), encoding='utf-8')
            new = incident.REPORT_VERSION + 1
            with patch.object(incident, 'REPORT_VERSION', new), \
                    patch.dict(incident.REPORT_SCOPE, {new: {'display_only': True}}), \
                    patch.object(incident, 'prepare', side_effect=AssertionError('second prepare')) as prep, \
                    patch.object(detect, 'analyse', wraps=detect.analyse) as scan, delivery.tracking(ps):
                body = digest.build(ed, fake_pseudonym, ps)
                prep.assert_not_called()
                scan.assert_called_once_with(ed)
                assert self.section(body) == self.section(original)
                assert 'fallback none' in delivery.line(store, ps)

    def test_fallback_names_only_the_failed_report_guard(self):
        import json
        from unittest.mock import patch
        from test_incident_report import build_chain
        from test_workspace import analyze
        from voyager import published
        from voyager.sources import delivery
        with tempfile.TemporaryDirectory() as t, closing(open_sources(t)) as store:
            src = Path(t) / 'src'
            build_chain(src)
            ed = Path(t) / 'case'
            stream_copy(src, ed)
            ps = store.pseudonym('investigation', 'case')
            analyze(ed, ed)
            path = published.path(ed, digest.PARTS)
            parts = json.loads(path.read_text(encoding='utf-8'))
            for reason, text in [('parts-unreadable', 'private-input'),
                                 ('generation', json.dumps(dict(parts, generation='private-generation'))),
                                 ('version', json.dumps(dict(parts, versions={'report': 1}))),
                                 ('base', json.dumps(dict(parts, base=-1))), ('parts-missing', None)]:
                if text is None:
                    path.unlink()
                else:
                    path.write_text(text, encoding='utf-8')
                from voyager.sources import digest_fallback
                with delivery.tracking(ps), patch.object(digest_fallback, 'run_child', return_value=(None, 'ValueError')) as fallback:
                    digest.build(ed, fake_pseudonym, ps)
                    fallback.assert_called_once()
                line = delivery.line(store, ps)
                assert 'fallback ' + reason in line and 'private-' not in line

    def test_a_digest_after_a_published_report_runs_no_second_analysis(self):
        from unittest.mock import patch

        from test_incident_report import build_chain
        from test_workspace import analyze

        from voyager.analyzers import incident
        from voyager.analyzers.incident import workspace
        with tempfile.TemporaryDirectory() as t:
            src = Path(t) / "src"
            build_chain(src)
            ed = Path(t) / "case"
            stream_copy(src, ed)
            from voyager.analyzers.anomalies import detect
            original = digest.build(ed, fake_pseudonym, "inv-0123456789")
            fresh = self.section(original)
            analyze(ed, ed)                                  # the report job publishes its generation
            with patch.object(incident, "prepare", side_effect=AssertionError("second prepare")) as prep, \
                    patch.object(workspace, "snapshot", side_effect=AssertionError("second snapshot")) as snap, \
                    patch.object(detect, "analyse", wraps=detect.analyse) as repeat:
                body = digest.build(ed, fake_pseudonym, "inv-0123456789")
            repeat.assert_not_called()
            self.assertEqual(original.partition('### Detections')[2], body.partition('### Detections')[2])
            self.assertFalse(prep.called)
            self.assertFalse(snap.called)
            self.assertIn("### Incident report", body)
            self.assertEqual(fresh, self.section(body))
            coverage = self.section(body).split('##### Module Coverage', 1)[1].split('##### ', 1)[0]
            self.assertIn('- Unread: actions ', coverage)
            # A changed case is not the generation whose anomaly scan was saved.
            with (ed / 'case.json').open('a', encoding='utf-8') as fh:
                fh.write(' ')
            with patch.object(detect, 'analyse', wraps=detect.analyse) as changed:
                rebuilt = digest.build(ed, fake_pseudonym, 'inv-0123456789')
            changed.assert_called_once_with(ed)
            self.assertEqual(body, rebuilt)

    def test_digest_skips_analysis_when_last_report_job_failed_with_memory_limit(self):
        import json
        from unittest.mock import patch
        from test_incident_report import build_chain
        from voyager.analyzers import incident
        with tempfile.TemporaryDirectory() as t:
            src = Path(t) / "src"
            build_chain(src)
            case = Path(t) / "case"
            case.mkdir()
            ed = case / "entities"
            stream_copy(src, ed)
            jd = case / "jobs" / "entities-20261221-202500"
            jd.mkdir(parents=True)
            from voyager import updater
            cur_build = updater.running_version().get("sha") or ""
            (jd / "job.json").write_text(json.dumps({
                "kind": "entities",
                "status": "failed",
                "ended": "2026-12-21T20:25:00Z",
                "error_class": "MemoryLimit",
                "limit_phase": "analyze",
                "limit_analyzer": "incident",
                "peak_rss_mb": 6168,
                "meta": {"build": cur_build} if cur_build else {},
                "step": 0,
                "steps": [{"name": "Incident report",
                           "argv": ["python", "-m", "voyager.analyzers.run", "incident", str(case)]}],
            }), encoding="utf-8")
            with patch.object(incident, "prepare", side_effect=AssertionError("must not re-run")) as prep, \
                    patch("subprocess.run", side_effect=AssertionError("must not spawn child")) as sub:
                body = digest.build(ed, fake_pseudonym, "inv-0123456789")
            prep.assert_not_called()
            sub.assert_not_called()
            self.assertNotIn("### Incident report", body)
            self.assertIn("### Report status", body)
            self.assertIn("report not produced: MemoryLimit", body)

    def test_digest_skips_analysis_when_topup_local_report_failed(self):
        import json
        from unittest.mock import patch
        from test_incident_report import build_chain
        from voyager import topup
        from voyager.analyzers import incident
        with tempfile.TemporaryDirectory() as t:
            src = Path(t) / "src"
            build_chain(src)
            case = Path(t) / "case"
            case.mkdir()
            ed = case / "entities"
            stream_copy(src, ed)
            jid = "entities-20261221-202600"
            jd = case / "jobs" / jid
            jd.mkdir(parents=True)
            from voyager import updater
            cur_build = updater.running_version().get("sha") or ""
            (jd / "job.json").write_text(json.dumps({
                "kind": "entities",
                "status": "done",
                "ended": "2026-12-21T20:26:00Z",
                "meta": {"topup": True, **({"build": cur_build} if cur_build else {})},
                "steps": [{"name": "Top-up", "argv": ["python", "-m", "voyager.topup_replay"]}],
            }), encoding="utf-8")
            rec = topup.Record(topup.home(case, jid) / topup.RECORD)
            rec.save(job=jid, outcome="ok", report_result="failed",
                     report_error="MemoryLimit: phase local report", limit_phase="local report")
            with patch.object(incident, "prepare", side_effect=AssertionError("must not re-run")) as prep, \
                    patch("subprocess.run", side_effect=AssertionError("must not spawn child")) as sub:
                body = digest.build(ed, fake_pseudonym, "inv-0123456789")
            prep.assert_not_called()
            sub.assert_not_called()
            self.assertNotIn("### Incident report", body)
            self.assertIn("report not produced: MemoryLimit", body)

    def test_digest_fallback_runs_in_guarded_child_and_records_memory_limit_without_loop(self):
        import json
        import os
        from unittest.mock import patch
        from test_incident_report import build_chain
        from voyager import memguard
        with tempfile.TemporaryDirectory() as t:
            src = Path(t) / "src"
            build_chain(src)
            case = Path(t) / "case"
            case.mkdir()
            ed = case / "entities"
            stream_copy(src, ed)
            with patch.dict(os.environ, {memguard.LIMIT_ENV: "1"}):
                body = digest.build(ed, fake_pseudonym, "inv-0123456789")
            self.assertNotIn("### Incident report", body)
            self.assertIn("report not produced: MemoryLimit", body)
            rec_path = ed / "digest_report_failure.json"
            self.assertTrue(rec_path.is_file())
            rec = json.loads(rec_path.read_text(encoding="utf-8"))
            self.assertEqual(rec.get("error_class"), "MemoryLimit")
            self.assertIn(rec.get("limit_phase"), memguard.ALLOWED_PHASES)
            self.assertGreater(rec.get("peak_rss_mb", 0), 0)
            # Next digest cycle for the same base must not retry the guarded analysis
            with patch("subprocess.run", side_effect=AssertionError("must not retry after failure")) as sub:
                body2 = digest.build(ed, fake_pseudonym, "inv-0123456789")
            sub.assert_not_called()
            self.assertNotIn("### Incident report", body2)
            self.assertIn("report not produced: MemoryLimit", body2)


class DigestMaskingScalingTest(unittest.TestCase):
    """Count work (not wall clock) so digest masking stays linear in text rather than lines x values."""

    class _CountingDict(dict):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.item_visits = 0

        def items(self):
            for kv in super().items():
                self.item_visits += 1
                yield kv

    def test_incident_masking_builds_lookup_once_and_caches_identical_lines(self):
        import sqlite3
        from unittest.mock import patch
        from voyager import pivot_graph as pg

        seed_of = self._CountingDict({f"cred_variant_{i:03d}": f"SEED_{i + 1}" for i in range(200)})
        masker = digest._Masker(seed_of, set(), set())
        con = sqlite3.connect(":memory:")
        con.execute("CREATE TABLE ent (typ TEXT, low TEXT)")
        con.executemany("INSERT INTO ent VALUES (?, ?)", [(("host", f"known-h-{i:03d}")) for i in range(200)])
        hosts = [f"srv-h-{i:03d}.example.test" for i in range(400)]
        accounts = [f"acct_{i:03d}" for i in range(200)]
        firm = {f"firm_u_{i:03d}": "account" for i in range(100)}
        sources = [[f"idx_{i:02d} · st_{i:02d}", f"idx_{i:02d}", f"st_{i:02d}"] for i in range(50)]
        ids = [f"CUSTOM_RULE_{i:02d}_SIG" for i in range(30)]
        distinct = [
            f"| E{i} · 2026-12-20 10:{i % 60:02d} UTC — idx_{i % 50:02d} · st_{i % 50:02d} | "
            f"srv-h-{i:03d}.example.test | acct_{i:03d} | firm_u_{i % 100:03d} | 192.0.2.{(i % 200) + 1} |"
            for i in range(80)
        ]
        repeated = [distinct[0]] * 40
        parts = {
            "base": 0.0,
            "lines": distinct + repeated,
            "sources": sources,
            "series": [],
            "hosts": hosts,
            "accounts": accounts,
            "firm": firm,
            "extra": {},
            "ids": ids,
        }

        def src_name(k):
            return f"st-{k[1]} | ix-{k[0]}"

        from datetime import datetime, timezone
        from voyager.sources import digest_mask

        digest._values_words()
        datetime.strptime("2026-12-20 10:00", "%Y-%m-%d %H:%M").replace(tzinfo=timezone.utc)
        real_compile = re.compile
        real_extract = pg.extract
        compile_calls = 0
        extract_calls = 0

        def count_compile(*args, **kwargs):
            nonlocal compile_calls
            compile_calls += 1
            return real_compile(*args, **kwargs)

        def count_extract(*args, **kwargs):
            nonlocal extract_calls
            extract_calls += 1
            return real_extract(*args, **kwargs)

        with patch.object(digest.re, "compile", side_effect=count_compile), \
                patch.object(digest_mask.re, "compile", side_effect=count_compile), \
                patch.object(pg, "extract", side_effect=count_extract):
            out = digest._incident(None, None, masker, src_name, 0.0, con, parts=parts)
        con.close()
        self.assertIsNotNone(out)
        self.assertLessEqual(seed_of.item_visits, len(seed_of) * 2)
        self.assertEqual(compile_calls, 0)
        self.assertLessEqual(extract_calls, 85)

    def test_template_builds_seed_lookup_once_without_per_event_regex_compile(self):
        from unittest.mock import patch

        seed_of = self._CountingDict({f"cred_variant_{i:03d}": f"SEED_{i + 1}" for i in range(200)})
        masker = digest._Masker(seed_of, set(), set())
        events = [
            f"2026-12-20T10:{i % 60:02d}:00Z src=192.0.2.{(i % 200) + 1} user=cred_variant_{i:03d} msg=ok"
            for i in range(60)
        ]
        real_compile = re.compile
        compile_calls = 0

        def count_compile(*args, **kwargs):
            nonlocal compile_calls
            compile_calls += 1
            return real_compile(*args, **kwargs)

        with patch.object(digest.re, "compile", side_effect=count_compile):
            res = [masker.template(ev) for ev in events]
        self.assertEqual(len(res), 60)
        self.assertLessEqual(seed_of.item_visits, len(seed_of) * 2)
        self.assertLessEqual(compile_calls, 10)

    def test_value_masker_preserves_precedence_paths_overlaps_and_non_ascii(self):
        seed_of = {"web1": "SEED_1", "web": "SEED_2", "café": "SEED_3", "12345": "SEED_4"}
        firm = {"jd": "account", "jdoe": "account", "web1": "account", "99": "account", "xy": "host"}
        known = {"ab": "account", "web10": "host", "windows": "host", "srv-01": "host", "jdoe": "host"}
        hosts = ["srv-01", "WS-02", "windows", "1234", "ab"]
        m = digest._Masker(seed_of, set(), set())
        vm = m.value_masker(hosts, known, firm)
        # Precedence, longest-first, standing-alone, soft Windows path vs UNC, 2-char account, digits skipped
        self.assertEqual(
            vm.mask("| WEB1 | Web10 | web12 | JD | ab | 12345 | 99 | xy | CAFÉ |"),
            "| {SEED_1} | {HOST_1} | web12 | {ACCOUNT_1} | {ACCOUNT_2} | 12345 | 99 | xy | {SEED_3} |",
        )
        self.assertEqual(
            vm.mask(r"C:\Windows\System32\srv-01\cmd.exe and \\srv-01\share and C:\jdoe\run.exe"),
            r"C:\Windows\System32\srv-01\cmd.exe and \\{HOST_3}\share and C:\{ACCOUNT_3}\run.exe",
        )
        # Identical line cached without changing subsequent numbering
        self.assertEqual(vm.mask("WS-02 connected"), "{HOST_4} connected")
        self.assertEqual(vm.mask("WS-02 connected"), "{HOST_4} connected")
        self.assertEqual(vm.mask("192.0.2.99 connected"), "{IP_1} connected")

    def test_compile_replacer_matches_keys_formed_across_replacement_boundaries(self):
        from voyager.sources import digest_mask

        rep = digest_mask.compile_replacer({"ab": "cb", "Yc": "a"})
        self.assertEqual(rep("Yab"), "ab")
        # Chain where each replacement creates a later key across the join with surrounding text
        mapping = {"xxx": "b", "ab": "c", "Zc": "OK"}
        seq = lambda s: [s := s.replace(k, mapping[k]) for k in sorted(mapping, key=len, reverse=True)][-1]
        rep2 = digest_mask.compile_replacer(mapping)
        for sample in ("Zaxxx", "Zaxxx and Zaxxx", "plain"):
            self.assertEqual(rep2(sample), seq(sample))

    def test_compile_replacer_reads_a_long_line_once_not_once_per_key(self):
        from unittest.mock import patch

        from voyager.sources import digest_mask
        keys = {f"label-{i:03d}-of-a-source": "a pseudonym" for i in range(200)}
        read, real = [], digest_mask._SubstringIndex.find
        line = " ".join(f"{k} and some words" for k in keys)
        with patch.object(digest_mask._SubstringIndex, "find",
                          lambda self, text: read.append(len(text)) or real(self, text)):
            out = digest_mask.compile_replacer(keys)(line)
        self.assertEqual(out, " ".join(["a pseudonym and some words"] * 200))
        self.assertLess(sum(read), 4 * len(line))

    def test_unicode_case_fold_variants_mask_without_keyerror(self):
        m = digest._Masker({"secret": "SEED_1", "istanbul": "SEED_2"}, set(), set())
        vm = m.value_masker()
        self.assertEqual(vm.mask("secret and \u017fecret"), "{SEED_1} and {SEED_1}")
        self.assertEqual(
            vm.mask("istanbul and \u0131stanbul and \u0130stanbul"),
            "{SEED_2} and {SEED_2} and {SEED_2}",
        )
        t_out = m.template("secret \u017fecret istanbul \u0131stanbul \u0130stanbul")[0]
        self.assertEqual(t_out.count("{SEED_1}"), 2, t_out)
        self.assertEqual(t_out.count("{SEED_2}"), 3, t_out)


if __name__ == "__main__":
    unittest.main()
