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


def spin(seconds):
    end = time.time() + seconds
    x = 0
    while time.time() < end:
        for i in range(1000):
            x += i * i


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
        read = self.profile(REAL, fam("http", 100, 98))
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
        self.assertNotIn(f"`{read}`", body)                              # read sources without gaps are only counted
        self.assertIn("### Coverage gaps\n\nNone", body)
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

    def test_each_job_process_is_listed_by_its_program(self):
        # Release 10.2: Task Manager groups the job processes under run.py; the beacon says which one is busy
        import subprocess
        script = Path(self.tmp.name) / "busy_worker.py"
        script.write_text("import time\nend = time.time() + 1\nwhile time.time() < end:\n    pass\ntime.sleep(30)\n")
        p = subprocess.Popen([sys.executable, str(script)])
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        time.sleep(2)
        body = beacon.render(beacon.snapshot(self.st, self.data))
        self.assertIn("### Job processes", body)
        row = next(x for x in body.splitlines() if x.startswith("| busy_worker.py |"))
        self.assertRegex(row, r"^\| busy_worker\.py \| \d+ s \| [\d,]+ MB \| \d+ min ago \|$")
        self.assertNotIn(self.tmp.name.replace("\\", "/"), body.replace("\\", "/"))

    def test_a_job_runner_left_by_an_earlier_app_is_listed(self):
        # Release 11.1: a profiler job outlives the app's restart after an update; the beacon said "0 job processes"
        # while it ran for 11 hours, because it only looked at the app's own children
        import json
        import subprocess
        jid = "profiler-20261210-000000-abc"
        jd = self.data / "sources" / "jobs" / jid
        jd.mkdir(parents=True)
        launcher = ("import subprocess, sys; p = subprocess.Popen([sys.executable, '-c', "
                    "'import time; time.sleep(30)', 'jobrun', sys.argv[1]], stdout=subprocess.DEVNULL, "
                    "stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL); print(p.pid)")
        out = subprocess.run([sys.executable, "-c", launcher, jid], capture_output=True, text=True, check=True)
        pid = int(out.stdout.strip())
        import psutil
        self.addCleanup(lambda: psutil.pid_exists(pid) and psutil.Process(pid).kill())
        (jd / "job.json").write_text(json.dumps({"kind": "profiler", "status": "running", "pid": pid}),
                                     encoding="utf-8")
        r = beacon.resources(self.data)
        self.assertEqual([j for j in r["jobs"] if j.get("pid") == pid and j["earlier"]].__len__(), 1, r["jobs"])
        self.assertGreaterEqual(r["processes"], 1)
        body = beacon.render(beacon.snapshot(self.st, self.data))
        self.assertIn("(started by an earlier app run) |", body)

    def test_a_job_runner_is_named_by_its_job_kind(self):
        jd = Path(self.tmp.name) / "case-x" / "jobs" / "rebuild-1"
        jd.mkdir(parents=True)
        (jd / "job.json").write_text('{"kind": "rebuild"}', encoding="utf-8")
        self.assertEqual(beacon.program([sys.executable, "-m", "voyager.jobrun", str(jd)]), "jobrun rebuild")
        self.assertEqual(beacon.program([sys.executable, "-m", "voyager.splunk_export", "delete", "x"]),
                         "voyager.splunk_export")
        self.assertEqual(beacon.program([sys.executable, "-I", "C:/x/y/report_builder.py", "a"]), "report_builder.py")
        self.assertEqual(beacon.program(["C:/tools/other.exe", "secret-arg"]), "other")

    def test_a_job_start_given_as_a_date_is_an_age(self):
        # jobs record their start as an ISO date (local time): the beacon said "started unknown" for those
        from datetime import datetime, timedelta
        started = (datetime.now() - timedelta(minutes=30)).isoformat(timespec="seconds")
        snap = beacon.snapshot(self.st, self.data, profiler={"status": "running", "started": started})
        self.assertIn("| Profiler | running, started 30 min ago |", beacon.render(snap))

    def test_a_running_profiler_says_where_it_is(self):
        snap = beacon.snapshot(self.st, self.data, profiler={
            "status": "running", "started": time.time() - 600,
            "stage": {"stage": "Profiling sourcetypes", "done": 36, "total": 216}})
        self.assertIn("| Profiler | running, started 10 min ago, at Profiling sourcetypes 37 of 216 |",
                      beacon.render(snap))
        snap = beacon.snapshot(self.st, self.data, profiler={
            "status": "running", "started": time.time() - 600, "stage": {"stage": "secret words", "done": 1}})
        self.assertNotIn("secret", beacon.render(snap))           # only this program's own stage names

    def test_threads_counted_and_their_cpu_by_name(self):
        stop = threading.Event()
        idle = [threading.Thread(target=stop.wait, name=f"keepalive-{i}", daemon=True) for i in range(3)]
        for t in idle:
            t.start()
        self.addCleanup(stop.set)
        beacon.threads()                                   # the baseline
        busy = threading.Thread(target=spin, args=(0.4,), name="hotloop", daemon=True)
        busy.start()
        busy.join()
        groups = beacon.threads()
        stop.set()
        self.assertEqual(groups["keepalive"]["count"], 3)
        self.assertGreaterEqual(groups["MainThread"]["count"], 1)
        self.assertNotIn("hotloop", groups)                # ended before the beacon: its CPU is not attributed

    def test_busy_threads_sampled_to_our_functions(self):
        busy = threading.Thread(target=spin, args=(3.0,), name="hotloop", daemon=True)
        busy.start()
        stop = threading.Event()
        threading.Thread(target=stop.wait, name="sleeper", daemon=True).start()
        self.addCleanup(stop.set)
        frames = beacon.hot_frames(seconds=1.0)
        busy.join()
        names = [f for f, n in frames]
        self.assertTrue(any(f.startswith("tests.test_sources_beacon:spin") for f in names), names)
        self.assertFalse(any("wait" in f for f in names), names)     # an idle thread is not busy code
        for f in names:
            self.assertNotIn("\\", f)
            self.assertNotIn("/", f)

    def test_render_shows_threads_and_busy_code(self):
        snap = beacon.snapshot(self.st, self.data)
        snap["threads"] = {"keepalive": {"count": 960, "cpu_s": 4321.0}, "MainThread": {"count": 1, "cpu_s": 1.0}}
        snap["hot"] = [("app.services.session:session_beacon", 17)]
        body = beacon.render(snap)
        self.assertIn("| keepalive | 960 | 4,321 s |", body)
        self.assertLess(body.index("| keepalive |"), body.index("| MainThread |"))
        self.assertIn("`app.services.session:session_beacon` 17", body)

    def test_beacon_needs_only_source_presence_not_parser_totals(self):
        import sqlite3
        from contextlib import closing
        from unittest.mock import patch
        root = self.data / 'investigations'
        ed = root / 'case' / 'entities'
        ed.mkdir(parents=True)
        with closing(sqlite3.connect(ed / 'mapper.db')) as con:
            con.executescript("""
                CREATE TABLE kind(run TEXT, tag TEXT, sig TEXT, n INTEGER, PRIMARY KEY(run,tag,sig));
                CREATE TABLE anom_run(run TEXT PRIMARY KEY, idx TEXT, st TEXT);
                INSERT INTO kind VALUES ('one','','a',0),('one','','b',2),('two','','a',0);
                INSERT INTO anom_run VALUES ('one','','used'),('two','','empty'),('three','','unused');
                CREATE TABLE kind_fam(run,tag,sig);
            """)
        queries, connect = [], sqlite3.connect

        def traced(*args, **kwargs):
            db = connect(*args, **kwargs)
            db.set_trace_callback(queries.append)
            return db

        with patch.object(sqlite3, 'connect', traced):
            assert beacon._investigation_sourcetypes(root) == {'used'}
        assert not any('kind_fam' in q or 'sum(' in q.lower() for q in queries)

    def test_coverage_gaps_ranking_and_filters(self):
        import json
        from voyager import families
        for fam_obj in families.FAMILIES:
            self.assertTrue(fam_obj.identity_fields, fam_obj.name)
            self.assertTrue(set(fam_obj.identity_fields) <= set(fam_obj.fields), fam_obj.name)

        def make(fname, fver, events, rec, partly=0, fill=None, unmapped=None, sig_events=None):
            d = {
                "family": {"name": fname, "version": fver},
                "families": {fname: {
                    "version": fver, "events": events, "recognised": rec, "partly": partly,
                    "fill": fill or {}, "unmapped": unmapped or {},
                }},
            }
            if sig_events is not None:
                d["signatures"] = {"window": "24h", "events": sig_events, "families": {fname: sig_events}}
            return d

        # G1 unread: 90% recognised, 6% partly, 4% not read (10% unread >= 5%), no unmapped keys
        ps_g1 = self.profile("inv:app_unread", make("app", 14, 100, 90, partly=6, sig_events=20000))
        self.st.set_status(self.st.outbox()[0]["id"], "posted", issue=410)
        # G2 empty identity fields: 100% recognised, user & host < 50%, unmapped max 20% (< 50%, so G2 only)
        ps_g2 = self.profile("inv:http_idgap", make(
            "http", 5, 100, 100, partly=0,
            fill={"client_ip": 100, "user": 10, "host": 0},
            unmapped={"custom_alpha": 20, "custom_beta": 10},
            sig_events=50000,
        ))
        self.st.set_status(self.st.outbox()[0]["id"], "posted", issue=411)
        # G3 dominant unmapped key: 100% recognised, all identity fields >= 50%, largest unmapped 80% >= 50%
        ps_g3 = self.profile("inv:unix_unmapped", make(
            "unix", 4, 100, 100, partly=0,
            fill={"user": 100, "src_ip": 90, "host": 100},
            unmapped={"extra_tag": 80, "extra_flag": 10},
            sig_events=1000,
        ))
        # Passing source without any gap: 98% recognised (2% unread < 5%), all identity filled, max unmapped 5% < 50%
        ps_clean = self.profile("inv:net_clean", make(
            "network", 3, 100, 98, partly=2,
            fill={"src_ip": 98, "dest_ip": 98, "user": 98},
            unmapped={"minor_note": 5},
            sig_events=90000,
        ))
        # Under-the-bar source (< 80%): must not appear in Coverage gaps
        ps_under = self.profile("inv:app_under", make("app", 14, 100, 70, partly=10, sig_events=80000))

        # Mark g3 source as pulled by a stored investigation -> must rank #1 despite lower weight
        nd = self.data / "investigations" / "case-a" / "entities" / "run1"
        nd.mkdir(parents=True)
        (nd / "node.json").write_text(json.dumps({"sourcetype": "inv:unix_unmapped"}), encoding="utf-8")

        body = beacon.render(beacon.snapshot(self.st, self.data))
        self.assertIn("### Parser coverage (sourcetypes)", body)
        self.assertIn("### Coverage gaps", body)
        self.assertGreater(body.index("### Coverage gaps"), body.index("### Parser coverage (sourcetypes)"))

        gaps_sec = body.split("### Coverage gaps", 1)[1]
        self.assertIn(f"| 1 | `{ps_g3}` | - | unix v4 | 100% | 0% | 0% | - | 2 (80%) | yes | 1,000 |", gaps_sec)
        self.assertIn(f"| 2 | `{ps_g2}` | #411 | http v5 | 100% | 0% | 0% | user, host | 2 (20%) | no | 50,000 |",
                      gaps_sec)
        self.assertIn(f"| 3 | `{ps_g1}` | #410 | app v14 | 90% | 6% | 4% | - | 0 (0%) | no | 20,000 |", gaps_sec)
        self.assertNotIn(ps_clean, gaps_sec)
        self.assertNotIn(ps_under, gaps_sec)
        for leak in ("inv:app_unread", "inv:http_idgap", "inv:unix_unmapped", "inv:net_clean", "inv:app_under",
                     "custom_alpha", "custom_beta", "extra_tag", "extra_flag", "minor_note"):
            self.assertNotIn(leak, body)

    def test_coverage_gaps_g3_weight_and_eligible_event_types(self):
        def make(fname, fver, events, rec, fill=None, unmapped=None, types=None, sig_events=None):
            d = {
                "family": {"name": fname, "version": fver},
                "families": {fname: {
                    "version": fver, "events": events, "recognised": rec, "partly": 0,
                    "fill": fill or {}, "unmapped": unmapped or {}, "types": types or {},
                }},
            }
            if sig_events is not None:
                d["signatures"] = {"window": "24h", "events": sig_events, "families": {fname: sig_events}}
            return d

        # 1. Two G3-only sources (all identities filled, 90% unmapped key): 1M events MUST outrank 100 events
        ps_a = self.st.pseudonym("sourcetype", "g3:cand_one")
        ps_b = self.st.pseudonym("sourcetype", "g3:cand_two")
        small_name, big_name = ("g3:cand_one", "g3:cand_two") if ps_a < ps_b else ("g3:cand_two", "g3:cand_one")
        ps_small = self.profile(small_name, make(
            "unix", 4, 100, 100, fill={"user": 100, "src_ip": 100, "host": 100},
            unmapped={"extra_k": 90}, sig_events=100,
        ))
        ps_big = self.profile(big_name, make(
            "unix", 4, 100, 100, fill={"user": 100, "src_ip": 100, "host": 100},
            unmapped={"extra_k": 90}, sig_events=1_000_000,
        ))

        # 2. Windows 4688-only source (process creation: src_ip & target_account NOT applicable) must NOT trigger G2!
        ps_win_proc = self.profile("win:proc_only", make(
            "windows", 5, 100, 100,
            fill={"computer": 100, "subject_account": 100},
            unmapped={"extra_proc": 10},
            types={"4688": 100},
            sig_events=50000,
        ))
        # 3. Windows 4624 logon source missing src_ip MUST trigger G2 on src_ip!
        ps_win_logon = self.profile("win:logon_noip", make(
            "windows", 5, 100, 100,
            fill={"computer": 100, "subject_account": 100, "target_account": 100},
            unmapped={"extra_logon": 10},
            types={"4624": 100},
            sig_events=20000,
        ))

        gaps = beacon.coverage_gaps(self.st)
        by_ps = {g["pseudonym"]: g for g in gaps}
        self.assertIn(ps_big, by_ps)
        self.assertIn(ps_small, by_ps)
        self.assertGreater(by_ps[ps_big]["weight"], by_ps[ps_small]["weight"])
        order = [g["pseudonym"] for g in gaps]
        self.assertLess(order.index(ps_big), order.index(ps_small))
        self.assertNotIn(ps_win_proc, by_ps, "Windows 4688-only source should not flag missing logon-only src_ip!")
        self.assertIn(ps_win_logon, by_ps)
        self.assertEqual(by_ps[ps_win_logon]["empty_identity"], ["src_ip"])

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
        saved = (voyager_settings.SETTINGS_PATH, wb.core.INV_ROOT)
        self.addCleanup(lambda: (setattr(voyager_settings, "SETTINGS_PATH", saved[0]),
                                 setattr(wb.core, "INV_ROOT", saved[1])))
        voyager_settings.SETTINGS_PATH = self.data / "settings.json"
        wb.core.INV_ROOT = self.data / "investigations"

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

    def test_beacon_reports_running_profiler_parsers_and_pending_stale(self):
        import json
        from voyager import families
        old_versions = {**families.versions(), "app": 6}
        self.st.set_meta("profiler_running", json.dumps({"parsers": old_versions}))
        self.profile("stale_src", {"v": 3, "family": {"name": "app", "version": 6, "versions": old_versions},
                                   "families": {"app": {"events": 10, "recognised": 10}}})
        snap = beacon.snapshot(self.st, self.data, profiler={"status": "running", "started": time.time() - 600})
        body = beacon.render(snap)
        self.assertIn("(running profiler:", body)
        self.assertIn("app v6", body)
        self.assertIn("1 waiting for re-profile", body)

    def test_beacon_tick_kicks_poster_for_non_stale_pending(self):
        import unittest.mock
        from voyager import families, secret_store
        from voyager.sources.store import PROFILE_VERSION
        self.vs.save({"posting_enabled": True, "source_repo": "owner/shapes"})
        secret_store.set_secret(self.data, "github_token", TOKEN)
        self.profile("ready_src", {"v": PROFILE_VERSION, "family": {"name": "app", "version": families.versions()["app"],
                                                                    "versions": families.versions()},
                                   "families": {"app": {"events": 10, "recognised": 10}}})
        with unittest.mock.patch.object(self.wb.sources, "start_poster") as kick:
            n = self.wb.beacon_tick(active=True, gh=self.gh())
        self.assertTrue(n)
        kick.assert_called_once()


if __name__ == "__main__":
    unittest.main()
