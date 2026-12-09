"""Release 8.1: the beacon, one GitHub issue per install that the app rewrites every hour with its resource use
and the state of its areas (tests/mock_github.py)."""
import sys
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import mock_github  # noqa: E402
from mock_github import TOKEN  # noqa: E402
from voyager.sources import beacon, github  # noqa: E402
from voyager.sources.store import open_sources  # noqa: E402

REAL = "corp:secret-sourcetype"


def fam(name, events, recognised):
    return {"family": {"name": name, "version": 1}, "families": {name: {"events": events, "recognised": recognised}}}


class _MockGitHub(unittest.TestCase):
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

    def profile(self, name, profile, status="pending"):
        ps = self.st.pseudonym("sourcetype", name)
        self.st.queue(ps, "sourcetype", f"body {name}", "h-" + name, status, "", profile, "splunk")
        return ps


class BeaconTest(_MockGitHub):
    def test_body_reports_areas_and_coverage_without_names(self):
        read = self.profile(REAL, fam("http", 100, 90))
        under = self.profile("b", fam("app", 100, 20))
        near = self.profile("e", fam("unix", 100, 70))                   # V7: the bar is 80%, not detection's 50%
        none = self.profile("c", {"family": {"name": None, "scores": []}, "families": {"app": {"events": 10}}})
        self.profile("d", {})                                            # before Release 7: no parser metrics
        self.st.set_status(self.st.outbox()[0]["id"], "blocked", "leak check")
        snap = beacon.snapshot(self.st, self.data, profiler={"status": "running", "started": time.time() - 600},
                               poster={"status": "done", "started": time.time() - 3000, "ended": time.time() - 1200},
                               session=True, stale_parsers=False)
        body = beacon.render(snap)
        self.assertTrue(body.startswith(beacon.MARKER))
        self.assertIn("5 profiled: 1 read (at least 80% of events recognised), 2 under that", body)
        self.assertIn(f"`{near}` (unix 70%)", body)
        self.assertIn(f"`{under}` (app 20%)", body)
        self.assertIn(f"`{none}`", body)
        self.assertNotIn(f"`{read}`", body)                              # read sources are only counted
        self.assertIn("| Profiler | running, started 10 min ago |", body)
        self.assertIn("| Poster | done, started 50 min ago, finished 20 min ago |", body)
        self.assertIn("| Splunk session | active |", body)
        self.assertIn("1 blocked", body)
        self.assertIn("App memory", body)
        for leak in (REAL, str(self.data), self.tmp.name.replace("\\", "/")):
            self.assertNotIn(leak, body)

    def test_cpu_is_averaged_since_the_last_beacon(self):
        first = beacon.resources(self.data)
        sum(i * i for i in range(200000))
        second = beacon.resources(self.data)
        self.assertGreater(first["app_rss_mb"], 0)
        self.assertIsNotNone(second["app_cpu_pct"])
        self.assertGreaterEqual(second["app_cpu_pct"], 0)

    def test_same_issue_rewritten(self):
        n = beacon.send(self.st, self.gh(), beacon.MARKER + "\none\n")
        self.assertEqual(beacon.send(self.st, self.gh(), beacon.MARKER + "\ntwo\n"), n)
        (issue,) = mock_github.STATE["issues"].values()
        self.assertEqual(issue["title"], beacon.TITLE)
        self.assertEqual(issue["body"], beacon.MARKER + "\ntwo\n")
        self.assertEqual(issue["comments"], [])

    def test_deleted_issue_made_again(self):
        beacon.send(self.st, self.gh(), "one")
        mock_github.STATE["issues"].clear()
        n = beacon.send(self.st, self.gh(), "two")
        self.assertEqual(mock_github.STATE["issues"][n]["body"], "two")
        self.assertEqual(self.st.get_meta("beacon_issue"), str(n))


class BeaconTickTest(_MockGitHub):
    """The app's hourly beacon: only while posting is on, with the saved token."""

    def setUp(self):
        super().setUp()
        import voyager_settings
        from app.services import workbench as wb
        self.vs, self.wb = voyager_settings, wb
        saved = (voyager_settings.SETTINGS_PATH, wb.INV_ROOT)
        self.addCleanup(lambda: (setattr(voyager_settings, "SETTINGS_PATH", saved[0]),
                                 setattr(wb, "INV_ROOT", saved[1])))
        voyager_settings.SETTINGS_PATH = self.data / "settings.json"
        wb.INV_ROOT = self.data / "investigations"

    def test_nothing_while_posting_is_off(self):
        self.vs.save({"posting_enabled": False, "source_repo": "owner/shapes"})
        self.assertIsNone(self.wb.beacon_tick(active=True, gh=self.gh()))
        self.assertEqual(mock_github.STATE["requests"], [])

    def test_posts_while_posting_is_on(self):
        from voyager import secret_store
        self.vs.save({"posting_enabled": True, "source_repo": "owner/shapes"})
        self.assertIsNone(self.wb.beacon_tick(active=False))             # no token saved: nothing is sent
        secret_store.set_secret(self.data, "github_token", TOKEN)
        n = self.wb.beacon_tick(active=False, gh=self.gh())
        self.assertIn("| Splunk session | none |", mock_github.STATE["issues"][n]["body"])


if __name__ == "__main__":
    unittest.main()
