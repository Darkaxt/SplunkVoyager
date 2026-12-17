"""Q4: posting outbox entries to GitHub (tests/mock_github.py), through an authenticated proxy, never leaking."""
import json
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
from voyager import secret_store  # noqa: E402
from voyager.sources import github, structure_job  # noqa: E402
from voyager.sources.store import open_sources  # noqa: E402

PROXY_PW = "proxy-Pass-0123456789"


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
        self.data = Path(self.tmp.name)
        self.st = open_sources(self.data)
        self.addCleanup(self.st.close)
        self.sleeps = []

    def gh(self, **kw):
        args = {"repo": "owner/shapes", "token": TOKEN, "base": self.base, "sleep": self.sleeps.append, **kw}
        return github.GitHub(**args)

    def queue(self, name, body_extra="x", status="pending", profile=None):
        ps = self.st.pseudonym("sourcetype", name)
        body = f"<!-- splunktego:{ps} -->\n## Source {ps}\n{body_extra}\n"
        return ps, self.st.queue(ps, "sourcetype", body, "h-" + body_extra[:20], status, "", profile or {}, "saved")

    def test_a_shape_made_by_older_parsers_waits_for_its_re_profile(self):
        """Field (shapes 67-113, Release 8.1): reports queued by an earlier version went out without parser metrics
        when the re-profile's first new report flushed the outbox. A profiler shape made by another profile version
        or other parsers stays pending until the re-profile refreshes it in place; then it goes."""
        from voyager import families
        from voyager.sources.store import PROFILE_VERSION
        ps = self.st.pseudonym("sourcetype", "old")
        body = f"<!-- splunktego:{ps} -->\n## Source {ps}\nold\n"
        self.st.queue(ps, "sourcetype", body, "h1", "pending", "", {"v": PROFILE_VERSION - 1}, "splunk")
        ps2 = self.st.pseudonym("sourcetype", "older-parsers")
        self.st.queue(ps2, "sourcetype", body.replace(ps, ps2), "h2", "pending", "",
                      {"v": PROFILE_VERSION, "family": {"name": "http", "versions": {"http": 0}}}, "splunk")
        logs = []
        self.assertEqual(github.post_pending(self.st, self.gh(), pause_s=0, log=logs.append)["posted"], 0)
        self.assertEqual({e["status"] for e in self.st.outbox()}, {"pending"})
        self.assertTrue(any("re-profile" in m for m in logs), logs)
        fresh = {"v": PROFILE_VERSION, "family": {"name": "http", "versions": families.versions()}}
        self.st.queue(ps, "sourcetype", body + "new\n", "h3", "pending", "", fresh, "splunk")
        self.assertEqual(github.post_pending(self.st, self.gh(), pause_s=0)["posted"], 1)

    def test_issue_labelled_with_its_family(self):
        self.queue("a", profile={"family": {"name": "http", "version": 1}})
        github.post_pending(self.st, self.gh(), pause_s=0)
        (n, issue), = mock_github.STATE["issues"].items()
        self.assertEqual(sorted(issue["labels"]), ["analyzer:yes", "family:http"])
        issue["labels"].append("triaged")                                      # a label set by hand stays
        self.queue("a", "changed", profile={"family": {"name": None, "version": None}})
        github.post_pending(self.st, self.gh(), pause_s=0)
        self.assertEqual(sorted(issue["labels"]), ["analyzer:none", "triaged", "unsupported"])
        self.queue("a", "again", profile={"family": {"name": "windows", "version": 1}})
        github.post_pending(self.st, self.gh(), pause_s=0)
        self.assertEqual(sorted(issue["labels"]), ["analyzer:yes", "family:windows", "triaged"])

    def test_issue_labelled_with_its_coverage(self):
        # The share of events the chosen family reads (the best family's when none is chosen), in the V7 bands.
        def fam(name, *scores):
            return {"family": {"name": name, "version": 1 if name else None, "scores": [list(s) for s in scores]}}
        self.queue("a", profile=fam("http", ("http", 0.97), ("app", 0.1)))
        github.post_pending(self.st, self.gh(), pause_s=0)
        (n, issue), = mock_github.STATE["issues"].items()
        self.assertEqual(sorted(issue["labels"]), ["analyzer:yes", "coverage:80-100", "family:http"])
        issue["labels"].append("triaged")
        self.queue("a", "changed", profile=fam("app", ("http", 0.62), ("app", 0.62)))
        github.post_pending(self.st, self.gh(), pause_s=0)
        self.assertEqual(sorted(issue["labels"]), ["analyzer:yes", "coverage:50-79", "family:app", "triaged"])
        self.queue("a", "again", profile=fam(None, ("unix", 0.31), ("app", 0.0)))
        github.post_pending(self.st, self.gh(), pause_s=0)
        self.assertEqual(sorted(issue["labels"]), ["analyzer:none", "coverage:0-49", "triaged", "unsupported"])
        self.queue("a", "once more", profile=fam("http", ("http", 0.8)))       # the band includes its lower bound
        github.post_pending(self.st, self.gh(), pause_s=0)
        self.assertEqual(sorted(issue["labels"]), ["analyzer:yes", "coverage:80-100", "family:http", "triaged"])

    def test_no_family_no_label(self):
        self.queue("a")                                                        # a profile from before families
        github.post_pending(self.st, self.gh(), pause_s=0)
        (n, issue), = mock_github.STATE["issues"].items()
        self.assertEqual(issue["labels"], [])

    def test_label_failure_does_not_fail_the_post(self):
        mock_github.STATE["fail_labels"] = 403
        ps, eid = self.queue("a", profile={"family": {"name": "http", "version": 1}})
        logs = []
        counts = github.post_pending(self.st, self.gh(), pause_s=0, log=logs.append)
        self.assertEqual(counts["posted"], 1)
        self.assertIsNone(self.st.entry(eid))                                  # posted: it left the queue
        self.assertTrue(any("label" in m for m in logs), logs)

    def test_new_issue_then_comment(self):
        ps, eid = self.queue("a")
        counts = github.post_pending(self.st, self.gh(), pause_s=10)
        self.assertEqual(counts["posted"], 1)
        (n, issue), = mock_github.STATE["issues"].items()
        self.assertEqual(issue["title"], f"Source {ps}")
        self.assertIsNone(self.st.entry(eid))
        self.assertEqual(self.st.issue_of(ps), n)
        # a changed shape: a comment on the same issue; an unchanged one: nothing
        ps, eid2 = self.queue("a", "changed")
        self.assertEqual(self.st.entry(eid2)["action"], "comment")
        github.post_pending(self.st, self.gh(), pause_s=10)
        self.assertEqual(len(mock_github.STATE["issues"]), 1)
        self.assertEqual(len(issue["comments"]), 1)
        self.assertIsNone(self.queue("a", "changed")[1])
        self.assertEqual(github.post_pending(self.st, self.gh())["posted"], 0)

    def test_marker_dedup_existing_issue(self):
        ps = self.st.pseudonym("sourcetype", "b")
        n = mock_github.add_issue(f"Source {ps}", f"<!-- splunktego:{ps} -->\nposted from another computer")
        self.queue("b")
        github.post_pending(self.st, self.gh())
        self.assertEqual(len(mock_github.STATE["issues"]), 1)
        self.assertEqual(len(mock_github.STATE["issues"][n]["comments"]), 1)

    def test_existing_issues_found_without_the_search_api(self):
        """Shapes issue 1: the search API answered 422 for a token that may read the repository but not search it,
        and every entry failed before its body was sent. Existing issues are found by listing the repository's."""
        found = {}
        for i in range(130):                                    # more than one page of issues
            ps = self.st.pseudonym("sourcetype", f"old{i}")
            found[ps] = mock_github.add_issue(f"Source {ps}", f"<!-- splunktego:{ps} -->\nearlier")
        mock_github.STATE["issues"][mock_github.add_issue("A pull request", "")]["extra"] = {"pull_request": {}}
        ps, eid = self.queue("old129")
        ps2, eid2 = self.queue("new")
        counts = github.post_pending(self.st, self.gh(), pause_s=0)
        self.assertEqual(counts, {"posted": 2, "failed": 0})
        self.assertEqual(self.st.issue_of(ps), found[ps])
        self.assertEqual(len(mock_github.STATE["issues"][found[ps]]["comments"]), 1)
        self.assertNotIn(self.st.issue_of(ps2), found.values())
        paths = [r["path"] for r in mock_github.STATE["requests"]]
        self.assertNotIn("/search/issues", paths)
        self.assertEqual(paths.count("/repos/owner/shapes/issues") - 1, 2)   # two listing pages, one creation

    def test_a_refused_request_says_why(self):
        self.queue("r")
        logs = []
        mock_github.STATE["fail"] = 422
        github.post_pending(self.st, self.gh(), log=logs.append)
        reason = self.st.outbox(["pending"])[0]["reason"]
        self.assertTrue(reason.startswith("GitHub refused the request: failure echoing "), reason)
        self.assertIn("a [31m second reason", reason)                    # control characters never stored
        self.assertNotIn(TOKEN, reason + "\n".join(logs))

    def test_long_body_split_not_cut(self):
        long = "\n".join(f"| `key{i}` | {i} | `<int:3>` {i} |" for i in range(6000))       # ~170,000 chars
        ps, eid = self.queue("c", long)
        body = self.st.entry(eid)["body"]
        github.post_pending(self.st, self.gh())
        (issue,) = mock_github.STATE["issues"].values()
        parts = [issue["body"], *issue["comments"]]
        self.assertGreater(len(parts), 2)
        self.assertTrue(all(len(p) <= 65536 for p in parts))
        self.assertEqual("".join(github.strip_continued(p) for p in parts), body)

    def test_retry_after(self):
        self.queue("d")
        mock_github.STATE["rate_limit"] = [7]
        self.assertEqual(github.post_pending(self.st, self.gh())["posted"], 1)
        self.assertIn(7, self.sleeps)
        ps, eid = self.queue("e")
        mock_github.STATE["rate_limit"] = [3600, 3600]                                   # over the 900 s cap
        counts = github.post_pending(self.st, self.gh())
        self.assertEqual(counts["posted"], 0)
        self.assertEqual(self.st.entry(eid)["status"], "pending")
        self.assertIn("rate limit", self.st.entry(eid)["reason"])
        self.assertNotIn(3600, self.sleeps)

    def test_pause_between_creations(self):
        self.queue("f")
        self.queue("g")
        github.post_pending(self.st, self.gh(), pause_s=10)
        self.assertEqual(self.sleeps.count(10), 1)

    def test_proxy_basic_auth(self):
        mock_github.reset(proxy_auth=("puser", PROXY_PW))
        self.queue("h")
        api = "http://api.github.test"
        bad = github.GitHub("owner/shapes", TOKEN, self.base, "puser", "wrong", base=api, sleep=self.sleeps.append)
        github.post_pending(self.st, bad)
        e = self.st.outbox(["pending"])[0]
        self.assertEqual(e["reason"], "proxy credentials rejected")
        good = github.GitHub("owner/shapes", TOKEN, self.base, "puser", PROXY_PW, base=api, sleep=self.sleeps.append)
        self.assertEqual(github.post_pending(self.st, good)["posted"], 1)
        self.assertTrue(all(r["proxied"] for r in mock_github.STATE["requests"]))

    def test_secrets_never_in_errors(self):
        self.queue("i")
        logs = []
        mock_github.STATE["fail"] = 500                                                  # the reply echoes the token
        github.post_pending(self.st, self.gh(), log=logs.append)
        dead = github.GitHub("owner/shapes", TOKEN, "http://127.0.0.1:9", "puser", PROXY_PW, base=self.base,
                             sleep=self.sleeps.append)
        github.post_pending(self.st, dead, log=logs.append)                             # unreachable proxy
        e = self.st.outbox(["pending"])[0]
        self.assertEqual(e["reason"], "network: could not connect")
        text = json.dumps(self.st.outbox()) + json.dumps(self.st.entry(e["id"])) + "\n".join(logs)
        for s in (TOKEN, PROXY_PW):
            self.assertNotIn(s, text)
        self.assertTrue(all("Bearer" not in r["path"] + r["query"] for r in mock_github.STATE["requests"]))

    def test_deleted_issue_recreated_not_blocking(self):
        ps, _ = self.queue("j")
        github.post_pending(self.st, self.gh())
        mock_github.STATE["issues"].clear()                                     # someone deleted the issue
        _, eid = self.queue("j", "changed")
        _, other = self.queue("k")
        counts = github.post_pending(self.st, self.gh(), pause_s=0)
        self.assertEqual(counts["posted"], 2)
        self.assertEqual(self.st.outbox(), [])
        self.assertEqual(len(mock_github.STATE["issues"]), 2)
        self.assertIn(self.st.issue_of(ps), mock_github.STATE["issues"])

    def test_partial_post_no_duplicate_issue(self):
        long = chr(10).join(f"| `key{i}` | {i} |" for i in range(6000))
        _, eid = self.queue("l", long)
        mock_github.STATE["fail_comments"] = 500                                 # the issue is made, a comment fails
        self.assertEqual(github.post_pending(self.st, self.gh())["posted"], 0)
        self.assertEqual(self.st.entry(eid)["status"], "pending")
        mock_github.STATE["fail_comments"] = None
        mock_github.STATE["requests"].clear()
        self.assertEqual(github.post_pending(self.st, self.gh())["posted"], 1)
        self.assertEqual(len(mock_github.STATE["issues"]), 1)
        self.assertFalse([r for r in mock_github.STATE["requests"] if r["path"] == "/search/issues"])

    def test_newer_shape_during_post_stays_pending(self):
        ps, eid = self.queue("m")
        gh = self.gh()
        real = gh.create_issue

        def create_then_refresh(title, body):
            n = real(title, body)
            self.queue("m", "newer shape")                                     # a job refreshes the entry meanwhile
            return n
        gh.create_issue = create_then_refresh
        github.post_pending(self.st, gh)
        e = self.st.entry(eid)
        self.assertEqual(e["status"], "pending")
        self.assertIn("newer shape", e["body"])
        github.post_pending(self.st, self.gh())                                 # the next run sends it as a comment
        (issue,) = mock_github.STATE["issues"].values()
        self.assertIn("newer shape", issue["comments"][-1])


def _saved_pulls(inv):
    """The raw-pull part of the former legacy fixture: three sources, one wrapped by the exporter."""
    pulls = (
        ("net", "fw:traffic", "fw-01", ["action=allowed src=198.51.100.23 dst=192.0.2.5 dport=443"] * 2),
        ("web", "access_combined", "web-01", ['198.51.100.23 - - "GET /status HTTP/1.1" 200 17']),
        ("os", "linux_secure", "ws-01", ["session opened for user corp-reader by (uid=0)"]),
    )
    for i, (idx, st, host, raws) in enumerate(pulls, 1):
        folder = inv / "entities" / "seeds" / "01" / "raw" / f"pull-{i}"
        folder.mkdir(parents=True)
        (folder / "node.json").write_text(json.dumps({"index": idx, "sourcetype": st}), encoding="utf-8")
        rows = [{"_time": f"2026-10-21T0{i}:0{j}:00.000+00:00", "_raw": raw, "host": host,
                 "index": idx, "sourcetype": st} for j, raw in enumerate(raws)]
        if idx == "os":
            rows = [{"result": row} for row in rows]
        (folder / "part-0001.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


class JobPostTest(unittest.TestCase):
    """The structure job posts after writing the outbox only when asked to; a failed post leaves it done."""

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
        self.inv = self.data / "investigations" / "case-one"
        _saved_pulls(self.inv)
        secret_store.set_secret(self.data, "github_token", TOKEN)
        self.post = ["--post", "--repo", "owner/shapes", "--github-api", self.base, "--pause-s", "0"]

    def run_job(self, *extra):
        logs = []
        rc = structure_job.main(["--inv", str(self.inv), "--data-dir", str(self.data), *extra], log=logs.append)
        return rc, logs

    def test_not_posted_without_flag(self):
        self.assertEqual(self.run_job()[0], 0)
        self.assertEqual(mock_github.STATE["requests"], [])

    def test_posted_with_flag(self):
        rc, logs = self.run_job(*self.post)
        self.assertEqual(rc, 0)
        self.assertEqual(len(mock_github.STATE["issues"]), 3)
        self.assertTrue(any("posted 3" in m for m in logs), logs)

    def test_failed_post_leaves_job_done(self):
        mock_github.STATE["fail"] = 502
        rc, logs = self.run_job(*self.post)
        self.assertEqual(rc, 0)
        st = open_sources(self.data)
        try:
            self.assertEqual({e["status"] for e in st.outbox()}, {"pending"})
            self.assertEqual({e["reason"] for e in st.outbox()}, {"GitHub error 502"})
        finally:
            st.close()
        self.assertNotIn(TOKEN, "\n".join(logs))


if __name__ == "__main__":
    unittest.main()
