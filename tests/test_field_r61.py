"""Release 6.1: field fixes from shapes issue 1 (constant CPU, reports that never left, whole reports blocked).
All data here is invented."""
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import unittest.mock
from datetime import datetime, timedelta
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import mock_github  # noqa: E402
import mock_splunk  # noqa: E402
from mock_github import TOKEN  # noqa: E402
from test_sources_anonymise import NAMES  # noqa: E402
from voyager import secret_store  # noqa: E402
from voyager.sources import github, profiler  # noqa: E402
from voyager.sources.anonymise import anonymised_body  # noqa: E402
from voyager.sources.shape import Profile  # noqa: E402
from voyager.sources.store import open_sources, shape_hash  # noqa: E402


def profile_lines(lines):
    p, values = Profile(), set()
    for line in lines:
        for _, v in p.add({"_raw": line, "_time": "2026-12-08T10:00:00Z"}):
            values.add(v)
    return p.to_dict(), values


class SkeletonTest(unittest.TestCase):
    """The body's own text (table rules, fences, the marker, prose words with their punctuation) is no leak."""

    def test_punctuation_values_do_not_block(self):
        prof, values = profile_lines([f"user=a{i} note=--- tag=~~~ arrow=--> open=<!-- end=limit." for i in range(5)])
        self.assertIn("---", values)
        body = anonymised_body("st-0123456789", prof, None, values, NAMES, set())
        self.assertIn("### Samples", body)

    def test_vocabulary_name_does_not_block(self):
        prof, values = profile_lines(["user=a action=b"] * 3)
        prof["per_shape"] = True                                     # the "Sample:" line says "traffic"
        body = anonymised_body("st-0123456789", prof, None, values, NAMES | {"traffic"}, set())
        self.assertIn("traffic", body)

    def test_pseudonym_is_not_a_value(self):
        prof, values = profile_lines(["user=abcdef0123 action=b"] * 3)
        body = anonymised_body("st-abcdef0123", prof, None, values, NAMES, set())
        self.assertIn("## Source st-abcdef0123", body)

    def test_unicode_value_still_caught(self):
        prof, values = profile_lines(["user=a action=b"] * 3)
        prof["timestamps"] = {"ñoño": 3}                             # a renderer defect showing a value
        body = anonymised_body("st-0123456789", prof, None, values | {"ñoño"}, NAMES, set())
        self.assertNotIn("ñoño", body)


class WithholdTest(unittest.TestCase):
    def test_leaking_line_withheld_not_whole_report(self):
        prof, values = profile_lines([f"user=u{i} action=allow" for i in range(3)])
        prof["timestamps"] = {"zarqhost": 3}                         # a renderer defect showing a value
        body = anonymised_body("st-0123456789", prof, None, values | {"zarqhost"}, NAMES, set())
        self.assertNotIn("zarqhost", body)
        self.assertIn("`action`", body)                              # the rest of the report is there
        self.assertIn("### Samples", body)
        self.assertIn("1 line withheld (header)", body)

    def test_blocked_source_profiled_again(self):
        with tempfile.TemporaryDirectory() as d:
            st = open_sources(Path(d))
            try:
                prof, _ = profile_lines(["user=a action=b"])
                st.queue("st-000000000a", "sourcetype", "", shape_hash(prof), "blocked", "x", prof, "splunk")
                st.queue("st-000000000b", "sourcetype", "b", shape_hash(prof), "pending", "", prof, "splunk")
                self.assertEqual(st.profiled_since(0), {"st-000000000b"})
            finally:
                st.close()


class _GitHubServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gh_srv = ThreadingHTTPServer(("127.0.0.1", 0), mock_github.H)
        threading.Thread(target=cls.gh_srv.serve_forever, daemon=True).start()
        cls.gh_base = f"http://127.0.0.1:{cls.gh_srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.gh_srv.shutdown()

    def setUp(self):
        mock_github.reset()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data = Path(self.tmp.name)


class SecondaryLimitTest(_GitHubServer):
    def test_bare_403_rate_limit_waits_a_minute(self):
        """GitHub's secondary limit can answer 403 with neither Retry-After nor x-ratelimit headers."""
        st = open_sources(self.data)
        self.addCleanup(st.close)
        ps = st.pseudonym("sourcetype", "a")
        eid = st.queue(ps, "sourcetype", f"<!-- splunktego:{ps} -->\nx\n", "h", "pending", "", {}, "saved")
        mock_github.STATE["bare_limit"] = 1
        sleeps = []
        gh = github.GitHub("owner/shapes", TOKEN, base=self.gh_base, sleep=sleeps.append)
        self.assertEqual(github.post_pending(st, gh, pause_s=0)["posted"], 1)
        self.assertIsNone(st.entry(eid))                                    # posted: it left the queue
        self.assertIn(60, sleeps)


class PostAsYouGoTest(_GitHubServer):
    """The profiler posts each report as soon as it is made, not when the whole run ends."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.sp_srv = ThreadingHTTPServer(("127.0.0.1", 0), mock_splunk.H)
        threading.Thread(target=cls.sp_srv.serve_forever, daemon=True).start()
        cls.sp_base = f"http://127.0.0.1:{cls.sp_srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.sp_srv.shutdown()
        super().tearDownClass()

    def test_reports_posted_during_the_run(self):
        env = {"SPLUNK_COOKIE": "splunkd_8000=test", "SPLUNK_BASE": self.sp_base, "SPLUNK_LOCALE": "en-US",
               "VOYAGER_URL": "http://127.0.0.1:9", "PYTHONIOENCODING": "utf-8"}
        secret_store.set_secret(self.data, "github_token", TOKEN)
        seen, real = [], profiler.profile_one

        def spy(*a, **kw):
            seen.append(len(mock_github.STATE["issues"]))
            return real(*a, **kw)
        logs = []
        with unittest.mock.patch.dict(os.environ, env), unittest.mock.patch.object(profiler, "profile_one", spy):
            rc = profiler.main(["--data-dir", str(self.data), "--base", self.sp_base, "--locale", "en-US",
                                "--poll", "1", "--post", "--repo", "owner/shapes", "--github-api", self.gh_base,
                                "--pause-s", "0"], log=logs.append)
        self.assertEqual(rc, 0)
        self.assertGreater(len(seen), 1)
        self.assertEqual(seen[0], 0)
        self.assertGreater(seen[1], 0, logs)                        # the first report left before the second search
        self.assertEqual(len(mock_github.STATE["issues"]), len(seen))


class QueuedJobTest(unittest.TestCase):
    """A posting job whose runner died before it started no longer shows "queued" (and blocks the next) forever."""

    def test_queued_job_with_dead_runner_is_interrupted(self):
        from app.services import workbench as wb
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            jid = wb._new_job(d, "poster", "Post", [{"name": "x", "argv": ["python", "-c", "0"]}], lock="poster")
            self.assertEqual(wb.job_status(d, jid, tail=0)["status"], "queued")       # no runner yet: still queued
            dead = subprocess.Popen([sys.executable, "-c", "0"])
            dead.wait()
            made, real_thread = [], wb.jobs.threading.Thread

            def thread(*a, **kw):
                made.append(real_thread(*a, **kw))
                return made[-1]
            with unittest.mock.patch.object(wb.subprocess, "Popen", return_value=dead),                     unittest.mock.patch.object(wb.jobs.threading, "Thread", thread):
                wb._spawn(d / "jobs" / jid)
            self.assertEqual(json.loads((d / "jobs" / jid / "job.json").read_text())["runner"], dead.pid)
            st = wb.job_status(d, jid, tail=0)
            self.assertEqual(st["status"], "interrupted")
            self.assertIn("unner", st["error"])         # told by the status, or by the runner's watcher
            for t in made:                               # the watcher holds the job's lock while it records the exit
                t.join(30)

    def _age(self, jd, seconds):
        job = json.loads((jd / "job.json").read_text())
        job["created"] = (datetime.now() - timedelta(seconds=seconds)).isoformat(timespec="seconds")
        (jd / "job.json").write_text(json.dumps(job))

    def test_old_queued_job_without_runner_is_interrupted(self):
        """A job queued before Release 6.1 has no runner recorded; jobs are spawned as they are made, so one still
        queued minutes later never started, and must not block the next posting."""
        from app.services import workbench as wb
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            jid = wb._new_job(d, "poster", "Post", [{"name": "x", "argv": ["python", "-c", "0"]}], lock="poster")
            self._age(d / "jobs" / jid, 600)
            st = wb.job_status(d, jid, tail=0)
            self.assertEqual(st["status"], "interrupted")
            self.assertIn("never started", st["error"])

    def test_requeued_job_is_queued_until_spawned(self):
        """Resuming an old job queues it again: its age and its previous (dead) runner do not count."""
        from app.services import workbench as wb
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            inv = d / "inv"
            jid = wb._new_job(inv, "entities", "E", [{"name": "x", "argv": ["python", "-c", "0"]}], lock="entities")
            dead = subprocess.Popen([sys.executable, "-c", "0"])
            dead.wait()
            with unittest.mock.patch.object(wb.subprocess, "Popen", return_value=dead):
                wb._spawn(inv / "jobs" / jid)
            self._age(inv / "jobs" / jid, 600)
            with unittest.mock.patch.object(wb.core, "inv_dir", return_value=inv), \
                    unittest.mock.patch.object(wb.jobs, "_spawn"), \
                    unittest.mock.patch.object(wb.jobs, "_refresh_analysis_steps"):
                wb.start_job("x", jid)
            self.assertEqual(wb.job_status(inv, jid, tail=0)["status"], "queued")


class TerminalRedrawTest(unittest.TestCase):
    """The terminal monitor repaints when its data changes or a key is pressed, not ten times a second."""

    def test_idle_monitor_redraws_only_on_refresh(self):
        from monitors import terminal_ui as tu
        clock = [1000.0]
        calls = {"clear": 0, "erase": 0, "refresh": 0, "getch": 0}

        class Screen:
            def getmaxyx(self):
                return (40, 120)

            def addstr(self, *a):
                pass

            def keypad(self, *a):
                pass

            def timeout(self, ms):
                pass

            def clear(self):
                calls["clear"] += 1

            def erase(self):
                calls["erase"] += 1

            def refresh(self):
                calls["refresh"] += 1

            def getch(self):
                calls["getch"] += 1
                clock[0] += 0.1                                        # each wait is 100 ms
                return ord("q") if calls["getch"] >= 100 else -1     # 10 idle seconds, then quit

        with tempfile.TemporaryDirectory() as d, \
                unittest.mock.patch.multiple(tu.curses, initscr=lambda: Screen(), noecho=lambda: None,
                                             cbreak=lambda: None, curs_set=lambda n: None, has_colors=lambda: False,
                                             nocbreak=lambda: None, echo=lambda: None, endwin=lambda: None), \
                unittest.mock.patch.object(tu.time, "time", lambda: clock[0]):
            ui = tu.TerminalUI(str(Path(d) / "none.db"), refresh_interval=2)
            ui.run()
        self.assertEqual(calls["clear"], 0)                           # clear() repaints the whole terminal
        self.assertLessEqual(calls["refresh"], 7)                     # 10 s at a 2 s refresh: 6 paints, not 100


if __name__ == "__main__":
    unittest.main()
