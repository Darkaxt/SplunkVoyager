"""Q1: the quota-aware source profiler, against tests/mock_splunk.py (nothing is sent: entries stay in the outbox)."""
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import mock_splunk  # noqa: E402
from test_sources_coverage import graph, mapper  # noqa: E402
from voyager.sources import profiler  # noqa: E402
from voyager import families  # noqa: E402
from voyager.sources.store import open_sources  # noqa: E402

REAL = ["fw:traffic", "linux_secure", "squid", "access_combined", "fw-01", "app-01", "proxy-01", "web-01",
        "/var/log/"]


def sample_sourcetypes(searches):
    """The sourcetypes of the sample searches, in the order they were sent."""
    out = []
    for s in searches:
        if "| fields _time _raw" in s:
            out.append(s.split('sourcetype="', 1)[1].split('"', 1)[0])
    return out


class ProfilerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), mock_splunk.H)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        cls.env = {"SPLUNK_COOKIE": "splunkd_8000=test", "SPLUNK_BASE": cls.base, "SPLUNK_LOCALE": "en-US",
                   "VOYAGER_URL": "http://127.0.0.1:9", "PYTHONIOENCODING": "utf-8"}

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data = Path(self.tmp.name)
        self.inv_root = self.data / "investigations"
        self.inv_root.mkdir()
        p = unittest.mock.patch.dict(os.environ, self.env)
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(setattr, mock_splunk, "PROFILE_SUFFIX", "")

    def argv(self, *extra):
        return ["--data-dir", str(self.data), "--inv-root", str(self.inv_root), "--quota-mb", "700",
                "--base", self.base, "--locale", "en-US", "--poll", "1", *extra]

    def run_profiler(self, *extra):
        before = len(mock_splunk.JOBS)
        rc = profiler.main(self.argv(*extra), log=lambda m: None)
        self.assertEqual(rc, 0)
        return [j["search"] for j in list(mock_splunk.JOBS.values())[before:]]

    def counts(self):
        c = {}
        for ev in mock_splunk.EV:
            c[ev["sourcetype"]] = c.get(ev["sourcetype"], 0) + 1
        return c

    def test_export_passes_quota(self):
        a, got = profiler.parse(self.argv()), {}

        def run_pull(se_sp, query, out_dir, earliest, latest, sink, **kw):
            got.update(kw, earliest=earliest)
            return 0
        with unittest.mock.patch.object(profiler.pull, "run_pull", run_pull):
            self.assertTrue(profiler.search(a, self.data / "w", "index=x", lambda rows: None, lambda m: None))
        self.assertEqual((got["quota_mb"], got["max_jobs"], got["earliest"]), (700, 1, "-24h"))

    def test_sample_search_quotes_sourcetype(self):
        self.assertEqual(profiler.sample_spl('a"b\\c'),
                         'index=* sourcetype="a\\"b\\\\c" | head 1000 | fields _time _raw index sourcetype source host')
        self.assertEqual(profiler.summary_spl("fw:traffic"), 'index=* sourcetype="fw:traffic" | head 1000 | fieldsummary')

    def test_the_mappers_unparsed_sources_come_first_too(self):
        """Spec R13: the entity mapper's pulls feed the profiler's order (kinds no family reads)."""
        mapper(self.inv_root, "case-2", {"seeds/01_x/raw/main__app": ("app", [("a", 5, True), ("b", 7, False)]),
                                         "seeds/01_x/raw/main__fw": ("fw", [("c", 9, True)])})
        self.assertEqual(profiler.unparsed_sourcetypes(self.inv_root), {"app": 12})

    def test_queue_order_unparsed_first(self):
        graph(self.inv_root, "case-1", [("r1", 1, [({"squid": 1}, 0)])])
        searches = self.run_profiler()
        self.assertIn("| stats count by index, sourcetype", searches[0])
        by_count = sorted((st for st in self.counts() if st != "squid"), key=lambda s: -self.counts()[s])
        self.assertEqual(sample_sourcetypes(searches), ["squid", *by_count])
        self.assertEqual(sum("| fieldsummary" in s for s in searches), len(self.counts()))
        st = open_sources(self.data)
        try:
            entries = st.outbox()
            self.assertEqual(len(entries), len(self.counts()))
            self.assertEqual({e["status"] for e in entries}, {"pending"})
            self.assertEqual({e["action"] for e in entries}, {"issue"})
            for e in entries:
                body = st.entry(e["id"])["body"]
                self.assertNotIn("Splunk says", body)
                self.assertIn("### Samples", body)
                for s in REAL:
                    self.assertNotIn(s, body)
        finally:
            st.close()
        self.assertFalse(any((self.data / "sources" / "work").glob("*")))      # results deleted
        self.assertGreater(profiler.last_inventory(self.data), time.time() - 60)

    def test_signature_search_counts_in_the_report(self):
        """V11: one stats-only signature search per profiled source; the report gives every family's matches out of
        the window's events."""
        searches = self.run_profiler()
        sig = [s for s in searches if "| stats count AS events, " in s]
        self.assertEqual(len(sig), len(self.counts()))
        self.assertTrue(all("earliest=-24h latest=now | head 100000 | eval " in s for s in sig))
        st = open_sources(self.data)
        try:
            web = st.pseudonym("sourcetype", "access_combined")
            e = next(e for e in st.outbox() if e["pseudonym"] == web)
            body = st.entry(e["id"])["body"]
        finally:
            st.close()
        n = self.counts()["access_combined"]
        self.assertIn(f"Splunk-side signatures over the newest 100,000 events of the last 24 hours: {n:,} events; "
                      f"http {n:,} (100%)", body)

    def test_blocked_sources_profiled_first(self):
        """Release 10.1: a source whose report is blocked is made again first in the next run, not after the big
        sources (their rows sat in the outbox while a run worked through the rest)."""
        self.run_profiler()
        smallest = min(self.counts(), key=lambda s: (self.counts()[s], s))
        st = open_sources(self.data)
        try:
            st.db.execute("UPDATE profiles SET profiled_at = 0")          # every source is due again
            ps = st.pseudonym("sourcetype", smallest)
            st.set_status(next(e["id"] for e in st.outbox() if e["pseudonym"] == ps), "blocked", "leak check")
            st.db.commit()
        finally:
            st.close()
        self.assertEqual(sample_sourcetypes(self.run_profiler())[0], smallest)

    def test_profiles_before_signature_counts_are_made_again(self):
        """V11: a source profiled by Release 9 or earlier (profile version 2, no counts) is profiled again however
        recent, so its issue gets the counts."""
        self.run_profiler()
        st = open_sources(self.data)
        try:
            st.db.execute("UPDATE profiles SET profile_json = json_set(profile_json, '$.v', 2)")
            st.db.commit()
        finally:
            st.close()
        again = self.run_profiler()
        self.assertEqual(sum("| stats count AS events, " in s for s in again), len(self.counts()))

    def test_profile_writes_no_rows_to_disk(self):
        a = profiler.parse(self.argv())
        work, seen = self.data / "sources" / "work", []

        def consume(rows):
            on_disk = [p for p in work.rglob("*") if p.is_file() and p.name != "manifest.json"
                       and p.name != "query.spl"]
            self.assertEqual(on_disk, [])                   # the rows are in memory only
            seen.extend(rows)
        with unittest.mock.patch("subprocess.call", side_effect=AssertionError("no exporter child")):
            self.assertTrue(profiler.search(a, work, profiler.sample_spl("linux_secure"), consume, lambda m: None))
        self.assertTrue(seen)
        self.assertTrue(all(r.get("sourcetype") == "linux_secure" for r in seen))

    def test_recently_profiled_skipped(self):
        self.run_profiler()
        again = self.run_profiler()
        self.assertEqual(len(again), 1)                                        # the inventory only
        self.assertEqual(sample_sourcetypes(again), [])

    def test_run_records_parser_versions(self):
        self.run_profiler()
        st = open_sources(self.data)
        try:
            self.assertEqual(json.loads(st.get_meta("parser_versions")), families.versions())
        finally:
            st.close()

    def test_changed_shape_gives_comment(self):
        self.run_profiler()
        st = open_sources(self.data)
        try:
            for e in st.outbox():
                st.set_status(e["id"], "posted", issue=1)
            fw = st.pseudonym("sourcetype", "fw:traffic")
        finally:
            st.close()
        self.run_profiler("--refresh-days", "0")                               # unchanged: nothing new
        mock_splunk.PROFILE_SUFFIX = " rule=r1"
        self.run_profiler("--refresh-days", "0")
        st = open_sources(self.data)
        try:
            new = [e for e in st.outbox() if e["status"] == "pending"]
            self.assertIn(fw, {e["pseudonym"] for e in new})
            self.assertEqual({e["action"] for e in new}, {"comment"})
        finally:
            st.close()

    def test_code_change_checkpoints_and_reloads_without_losing_progress(self):
        """An on-disk update triggers a clean reload at the next sourcetype boundary; the resumed run reuses the
        inventory checkpoint and skips sourcetypes already profiled."""
        stamps = iter(["v1", "v2", "v2", "v2", "v2", "v2", "v2", "v2", "v2", "v2"])
        before1 = len(mock_splunk.JOBS)
        with unittest.mock.patch.object(profiler, "code_fingerprint", side_effect=lambda *a, **kw: next(stamps)):
            rc1 = profiler.main(self.argv(), log=lambda m: None)
        self.assertEqual(rc1, profiler.RELOAD_EXIT_CODE)
        searches1 = [j["search"] for j in list(mock_splunk.JOBS.values())[before1:]]
        first_done = sample_sourcetypes(searches1)
        self.assertEqual(len(first_done), 1)
        self.assertTrue(profiler._checkpoint_path(self.data).is_file())

        # Second run resumes from the checkpoint (no second inventory search) and skips the first sourcetype.
        before2 = len(mock_splunk.JOBS)
        with unittest.mock.patch.object(profiler, "code_fingerprint", return_value="v2"):
            rc2 = profiler.main(self.argv(), log=lambda m: None)
        self.assertEqual(rc2, 0)
        searches2 = [j["search"] for j in list(mock_splunk.JOBS.values())[before2:]]
        self.assertEqual(sum("| stats count by index, sourcetype" in s for s in searches2), 0)
        rest_done = sample_sourcetypes(searches2)
        self.assertNotIn(first_done[0], rest_done)
        self.assertEqual(set(first_done + rest_done), set(self.counts().keys()))
        self.assertFalse(profiler._checkpoint_path(self.data).is_file())

    def test_jobrun_respawns_step_on_reload_exit_code(self):
        from voyager import jobrun
        marker = self.data / "runs.txt"
        script = self.data / "reload_step.py"
        script.write_text(
            "import pathlib, sys\n"
            "p = pathlib.Path(sys.argv[1])\n"
            "n = int(p.read_text()) if p.exists() else 0\n"
            "p.write_text(str(n + 1))\n"
            "sys.exit(42 if n == 0 else 0)\n",
            encoding="utf-8",
        )
        jd = self.data / "sources" / "jobs" / "profiler-reload-test"
        jd.mkdir(parents=True)
        (jd / "job.json").write_text(json.dumps({
            "id": "profiler-reload-test", "kind": "profiler", "status": "queued", "step": 0,
            "steps": [{"name": "Profile sources", "argv": ["{python}", str(script), str(marker)]}],
        }), encoding="utf-8")
        j = jobrun.Job(jd)
        try:
            rc = j.run()
        finally:
            j.log.close()
        self.assertEqual(rc, 0)
        self.assertEqual(marker.read_text(), "2")
        self.assertEqual(json.loads((jd / "job.json").read_text())["status"], "done")
        self.assertIn("reloading on updated code (#1)", (jd / "log.txt").read_text(encoding="utf-8"))


class ProfilerScheduleTest(unittest.TestCase):
    """The app starts the profiler when the last inventory is over a week old and a Splunk session is active."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        import voyager_settings
        cls.vs, cls._orig = voyager_settings, voyager_settings.SETTINGS_PATH
        voyager_settings.SETTINGS_PATH = Path(cls.tmp.name) / "settings.json"
        for k in ("SPLUNK_BASE", "SPLUNK_LOCALE", "SPLUNK_APP", "VOYAGER_URL"):
            os.environ.pop(k, None)
        voyager_settings.save({"instances": [{"name": "prod", "base": "https://splunk.example.com"}],
                               "splunk_quota_mb": 900})
        from app.models import database as _db
        from app.services import session as _sess
        cls._paths = (_db.DB_PATH, _sess.COOKIE_DIR)
        from app import create_app
        from app.services import workbench as wb
        cls.wb, cls._inv_root, cls._spawn = wb, wb.core.INV_ROOT, wb._spawn
        wb.core.INV_ROOT = Path(cls.tmp.name) / "investigations"
        cls.spawned = []
        wb.jobs._spawn = cls.spawned.append
        cls.app = create_app(data_dir=cls.tmp.name)
        cls.token = cls.app.config["VOYAGER_TOKEN"]

    @classmethod
    def tearDownClass(cls):
        from app.models import database as _db
        from app.services import session as _sess
        _db.DB_PATH, _sess.COOKIE_DIR = cls._paths
        cls.vs.SETTINGS_PATH = cls._orig
        cls.wb.core.INV_ROOT, cls.wb.jobs._spawn = cls._inv_root, cls._spawn
        cls.tmp.cleanup()

    def setUp(self):
        self.spawned.clear()
        jobs = Path(self.tmp.name) / "sources" / "jobs"
        for jd in jobs.glob("*") if jobs.is_dir() else []:
            (jd / "job.json").write_text(json.dumps({**json.loads((jd / "job.json").read_text()), "status": "done"}))

    def test_start_profiler_job(self):
        jid = self.wb.start_profiler()
        job = json.loads((Path(self.tmp.name) / "sources" / "jobs" / jid / "job.json").read_text())
        argv = job["steps"][0]["argv"]
        self.assertEqual(argv[1:3], ["-m", "voyager.sources.profiler"])
        self.assertEqual(argv[argv.index("--quota-mb") + 1], "900")
        self.assertEqual(argv[argv.index("--base") + 1], "https://splunk.example.com")
        self.assertEqual(argv[argv.index("--inv-root") + 1], str(self.wb.core.INV_ROOT))
        self.assertEqual(len(self.spawned), 1)
        with self.assertRaises(RuntimeError):
            self.wb.start_profiler()                                           # one at a time

    def test_tick(self):
        self.assertIsNone(self.wb.profiler_tick(active=False))                 # no Splunk session
        jid = self.wb.profiler_tick(active=True)                               # never inventoried
        self.assertTrue(jid)
        self.setUp()
        st = open_sources(Path(self.tmp.name))
        try:
            st.set_meta("inventory_at", str(time.time() - 3600))
            st.set_meta("parser_versions", json.dumps(families.versions()))
        finally:
            st.close()
        self.assertIsNone(self.wb.profiler_tick(active=True))                  # inventoried an hour ago

    def tick_after(self, hours, versions):
        self.setUp()
        return self._tick_keeping_jobs(hours, versions)

    def test_tick_discovers_new_sources_daily(self):
        self.assertIsNone(self.tick_after(23, families.versions()))
        self.assertTrue(self.tick_after(25, families.versions()))             # not the 7 refresh days

    def test_tick_after_a_parser_update(self):
        self.assertTrue(self.tick_after(1, {**families.versions(), "http": 0}))
        self.assertTrue(self.tick_after(1, None))                              # never recorded: before 7.1
        self.assertIsNone(self.tick_after(1, families.versions()))

    def test_tick_replaces_a_run_started_by_older_parsers(self):
        """M2: a profiler run started before an update goes on with the code it started with (a job outlives the
        app's restart), and while it runs no new run can start; the hourly check stops it and starts one."""
        jobs = Path(self.tmp.name) / "sources" / "jobs"
        # Release 11.1: the same parsers but older code (10.1's whole-day search kept a run going 11 h after the
        # update, at 12 of 2301 sources): a run started by another app version is replaced too
        for meta in ({}, {"parser_versions": {**families.versions(), "http": 0}},
                     {"parser_versions": families.versions()},
                     {"parser_versions": families.versions(), "app_version": "10.1"}):
            with self.subTest(meta=meta):
                self.setUp()
                old = self.wb.start_profiler()
                jf = jobs / old / "job.json"
                jf.write_text(json.dumps({**json.loads(jf.read_text()), "meta": meta}))
                new = self._tick_keeping_jobs(1, None)
                self.assertTrue(new)
                self.assertNotEqual(new, old)
                self.assertEqual(json.loads(jf.read_text())["status"], "stopped")
        self.setUp()
        cur = self.wb.start_profiler()                                         # started by the current parsers
        self.assertIsNone(self._tick_keeping_jobs(1, None))
        self.assertEqual(json.loads((jobs / cur / "job.json").read_text())["status"], "queued")

    def _tick_keeping_jobs(self, hours, versions):
        st = open_sources(Path(self.tmp.name))
        try:
            st.set_meta("inventory_at", str(time.time() - hours * 3600))
            if versions is None:
                st.db.execute("DELETE FROM meta WHERE key='parser_versions'")
                st.db.commit()
            else:
                st.set_meta("parser_versions", json.dumps(versions))
        finally:
            st.close()
        return self.wb.profiler_tick(active=True)

    def test_route(self):
        c = self.app.test_client()
        self.assertEqual(c.post("/api/sources/profile").status_code, 403)
        c.environ_base["HTTP_X_VOYAGER_TOKEN"] = self.token
        r = c.post("/api/sources/profile")
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertTrue(r.get_json()["job"].startswith("profiler-"))
        self.assertIn("Profile sources now", c.get("/sources").get_data(as_text=True))

    def posting(self, on):
        self.vs.save({"posting_enabled": on, "source_repo": "owner/shapes" if on else "",
                      "proxy_url": "http://proxy.example:8080" if on else "", "proxy_user": "puser" if on else ""})
        self.addCleanup(self.vs.save, {"posting_enabled": False, "source_repo": "", "proxy_url": "", "proxy_user": ""})

    def test_post_args_only_when_posting(self):
        argv = json.loads((Path(self.tmp.name) / "sources" / "jobs" / self.wb.start_profiler() / "job.json")
                          .read_text())["steps"][0]["argv"]
        self.assertNotIn("--post", argv)
        self.assertIn("--families=", argv)                                    # L1: the owner's bindings
        self.setUp()
        self.posting(True)
        argv = json.loads((Path(self.tmp.name) / "sources" / "jobs" / self.wb.start_profiler() / "job.json")
                          .read_text())["steps"][0]["argv"]
        self.assertIn("--post", argv)
        self.assertEqual(argv[argv.index("--repo") + 1], "owner/shapes")
        self.assertEqual(argv[argv.index("--proxy-url") + 1], "http://proxy.example:8080")
        self.assertEqual(argv[argv.index("--proxy-user") + 1], "puser")
        self.assertFalse([a for a in argv if "token" in a.lower() or "password" in a.lower()])

    def test_post_route(self):
        c = self.app.test_client()
        c.environ_base["HTTP_X_VOYAGER_TOKEN"] = self.token
        self.assertEqual(c.post("/api/sources/post").status_code, 409)            # posting is off
        self.posting(True)
        r = c.post("/api/sources/post")
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertTrue(r.get_json()["job"].startswith("poster-"))
        argv = json.loads((Path(self.tmp.name) / "sources" / "jobs" / r.get_json()["job"] / "job.json")
                          .read_text())["steps"][0]["argv"]
        self.assertEqual(argv[1:3], ["-m", "voyager.sources.github"])
        self.assertEqual(c.post("/api/sources/post").status_code, 409)            # one at a time
        self.assertIn("Post pending now", c.get("/sources").get_data(as_text=True))

    def test_sources_page_refreshes_itself(self):
        """Release 6.1: the page marks the parts sources.js refreshes, and whether a job is active (it polls faster
        then); following a job needs no reload."""
        c = self.app.test_client()
        c.environ_base["HTTP_X_VOYAGER_TOKEN"] = self.token
        self.wb.start_profiler()
        html = c.get("/sources").get_data(as_text=True)
        for part in ('id="pf-live" data-active="1"', 'id="ob-live"', 'id="ob-list"'):
            self.assertIn(part, html)
        self.assertNotIn("reload this page", (ROOT / "app" / "static" / "js" / "sources.js").read_text())
        self.setUp()
        self.assertIn('id="pf-live" data-active="0"', c.get("/sources").get_data(as_text=True))

    def test_newest_job_only(self):
        for _ in range(3):
            self.wb.start_profiler()
            self.setUp()
        with unittest.mock.patch.object(self.wb.jobs, "job_status", wraps=self.wb.job_status) as js:
            jobs = self.wb.profiler_jobs(tail=12, limit=1)
        self.assertEqual(len(jobs), 1)
        self.assertEqual(js.call_count, 1)

    def test_coverage_page(self):
        c = self.app.test_client()
        c.environ_base["HTTP_X_VOYAGER_TOKEN"] = self.token
        html = c.get("/coverage").get_data(as_text=True)
        self.assertIn("Parser coverage", html)
        self.assertIn("Nothing has been pulled yet", html)
        self.assertIn("70%", html)                                                  # the default target

    def test_profiler_main_holds_and_releases_keep_awake(self):
        from voyager import splunk_export
        from voyager.sources import profiler

        for outcome, side_effect in (
            ("normal", lambda _argv, _log: 0),
            ("reload42", lambda _argv, _log: profiler.RELOAD_EXIT_CODE),
            ("error", RuntimeError("boom")),
        ):
            with self.subTest(outcome=outcome):
                calls = []
                with (
                    unittest.mock.patch.object(splunk_export, "keep_awake", side_effect=calls.append),
                    unittest.mock.patch.object(profiler, "_main", side_effect=side_effect),
                ):
                    if isinstance(side_effect, Exception):
                        with self.assertRaises(RuntimeError):
                            profiler.main([], log=lambda *_: None)
                    else:
                        rc = profiler.main([], log=lambda *_: None)
                        self.assertEqual(rc, 0 if outcome == "normal" else profiler.RELOAD_EXIT_CODE)
                self.assertEqual(calls, [True, False])


if __name__ == "__main__":
    unittest.main()
