"""T3: a long step tells what it is doing (stage, done of total, time in the step), and the investigation page
warns while a job runs and no keep-alive tab posts."""
import ast
import json
import os
import sys
import tempfile
import time
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from voyager import jobrun, progress  # noqa: E402

# the step modules that report their stage: each one's main work calls progress.stage
INSTRUMENTED = ["voyager/network/runner.py", "voyager/network/report.py", "voyager/network_stream.py",
                "voyager/attack_store.py", "voyager/pivot_graph.py", "voyager/graph/legacy.py",
                "voyager/analyzers/run.py", "voyager/mapper_store.py", "voyager/transform_job.py",
                "voyager/sources/profiler.py"]


class StageFileTest(unittest.TestCase):
    def test_no_env_var_is_a_no_op(self):
        with tempfile.TemporaryDirectory() as d, unittest.mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(progress.ENV, None)
            os.chdir(d)
            try:
                progress.stage("anything", 1, 2)
            finally:
                os.chdir(ROOT)
            self.assertEqual(list(Path(d).iterdir()), [])

    def test_stage_is_written_whole(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "stage.json"
            with unittest.mock.patch.dict(os.environ, {progress.ENV: str(f)}):
                progress.stage("Building the store", 3, 10)
                got = json.loads(f.read_text(encoding="utf-8"))
                self.assertEqual((got["stage"], got["done"], got["total"]), ("Building the store", 3, 10))
                self.assertAlmostEqual(got["t"], time.time(), delta=5)
                progress.stage("Ring figures")
                got = json.loads(f.read_text(encoding="utf-8"))
                self.assertEqual((got["stage"], got["done"], got["total"]), ("Ring figures", None, None))
            self.assertEqual(sorted(p.name for p in Path(d).iterdir()), ["stage.json"])   # no temp file left

    def test_a_stage_survives_one_refused_replace(self):
        """Deferred minor (Release 5): on Windows the page may hold stage.json open as the step replaces it."""
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "stage.json"
            real, calls = os.replace, []

            def busy_once(a, b):
                calls.append(a)
                if len(calls) == 1:
                    raise PermissionError(5, "Access is denied", str(b))
                return real(a, b)
            with unittest.mock.patch.dict(os.environ, {progress.ENV: str(f)}), \
                    unittest.mock.patch.object(progress.os, "replace", busy_once):
                progress.stage("Attack store: groupings")
            self.assertEqual(json.loads(f.read_text(encoding="utf-8"))["stage"], "Attack store: groupings")
            self.assertEqual(sorted(p.name for p in Path(d).iterdir()), ["stage.json"])

    def test_a_bad_stage_file_path_never_fails_the_step(self):
        with tempfile.TemporaryDirectory() as d:
            with unittest.mock.patch.dict(os.environ, {progress.ENV: str(Path(d) / "missing" / "x" / "stage.json")}):
                progress.stage("x")


class JobRunStageTest(unittest.TestCase):
    def test_each_step_gets_its_own_stage_file(self):
        with tempfile.TemporaryDirectory() as d:
            jd = Path(d) / "jobs" / "network-1"
            jd.mkdir(parents=True)
            marker = Path(d) / "seen.txt"
            one = "from voyager import progress; progress.stage('first step', 1, 4)"
            two = ("import os, sys; from pathlib import Path; from voyager import progress; "
                   "f = os.environ['VOYAGER_STAGE_FILE']; "
                   "Path(sys.argv[1]).write_text(f + '|' + str(os.path.exists(f))); progress.stage('second step')")
            jobrun.write(jd / "job.json", {"id": "network-1", "status": "queued", "steps": [
                {"name": "one", "argv": ["{python}", "-c", one]},
                {"name": "two", "argv": ["{python}", "-c", two, str(marker)]}]})
            job = jobrun.Job(jd)
            try:
                self.assertEqual(job.run(), 0)
            finally:
                job.log.close()
            path, existed = marker.read_text().split("|")
            self.assertEqual(Path(path), jd / "stage.json")
            self.assertEqual(existed, "False")            # the first step's stage was gone when the second began
            self.assertEqual(json.loads((jd / "stage.json").read_text())["stage"], "second step")

    def test_a_locked_stage_file_does_not_stop_the_job(self):
        """Review: on Windows the server may hold stage.json open at a step boundary; the runner goes on."""
        with tempfile.TemporaryDirectory() as d:
            jd = Path(d) / "jobs" / "network-2"
            jd.mkdir(parents=True)
            jobrun.write(jd / "job.json", {"id": "network-2", "status": "queued", "steps": [
                {"name": "one", "argv": ["{python}", "-c", "pass"]}, {"name": "two", "argv": ["{python}", "-c", "pass"]}]})
            real = Path.unlink

            def locked(p, *a, **k):
                if p.name == "stage.json":
                    raise PermissionError(32, "The process cannot access the file", str(p))
                return real(p, *a, **k)
            job = jobrun.Job(jd)
            try:
                with unittest.mock.patch.object(Path, "unlink", locked):
                    self.assertEqual(job.run(), 0)
            finally:
                job.log.close()
            self.assertEqual(jobrun.read(jd / "job.json")["status"], "done")


class WorkbenchStageTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        from voyager import voyager_settings
        from app.services import workbench as wb
        cls.vs, cls.wb = voyager_settings, wb
        cls._orig = (voyager_settings.SETTINGS_PATH, wb.INV_ROOT)
        voyager_settings.SETTINGS_PATH = Path(cls.tmp.name) / "settings.json"
        voyager_settings.save({"instances": [{"name": "prod", "base": "https://splunk.example.com"}]})
        wb.INV_ROOT = Path(cls.tmp.name) / "investigations"
        cls.slug = wb.create_investigation("Progress case", "-24h", "now")["slug"]

    @classmethod
    def tearDownClass(cls):
        cls.vs.SETTINGS_PATH, cls.wb.INV_ROOT = cls._orig
        cls.tmp.cleanup()

    def setUp(self):
        from app.services import bridge
        bridge.reset()
        self.jd = self.wb.inv_dir(self.slug) / "jobs" / "network-9"
        self.jd.mkdir(parents=True, exist_ok=True)
        (self.jd / "stage.json").unlink(missing_ok=True)
        jobrun.write(self.jd / "job.json", {"id": "network-9", "kind": "network", "title": "t", "status": "running",
                                            "pid": 4242, "step": 0, "step_started": time.time() - 125,
                                            "steps": [{"name": "Splunk stream and analysis", "argv": []}]})
        alive = unittest.mock.patch.object(self.wb, "_alive", return_value=True)
        alive.start()
        self.addCleanup(alive.stop)

    def test_job_status_shows_stage_and_time_in_step(self):
        with unittest.mock.patch.dict(os.environ, {progress.ENV: str(self.jd / "stage.json")}):
            progress.stage("Payload analysis: slices", 2, 7)
        js = self.wb.job_status(self.wb.inv_dir(self.slug), "network-9")
        self.assertEqual(js["stage"], {"stage": "Payload analysis: slices", "done": 2, "total": 7})
        self.assertAlmostEqual(js["elapsed"], 125, delta=5)

    def test_a_finished_job_shows_no_stage(self):
        with unittest.mock.patch.dict(os.environ, {progress.ENV: str(self.jd / "stage.json")}):
            progress.stage("Report view")
        jobrun.modify(self.jd / "job.json", lambda j: j.update(status="done", pid=None))
        js = self.wb.job_status(self.wb.inv_dir(self.slug), "network-9")
        self.assertIsNone(js["stage"])
        self.assertIsNone(js["elapsed"])

    def test_etag_follows_the_stage_file(self):
        before = self.wb.investigation_etag(self.slug)
        with unittest.mock.patch.dict(os.environ, {progress.ENV: str(self.jd / "stage.json")}):
            progress.stage("Attack store: groupings")
        self.assertNotEqual(self.wb.investigation_etag(self.slug), before)

    def test_payload_keepalive_follows_the_bridge(self):
        from app.services import bridge
        self.assertFalse(self.wb.get_investigation(self.slug)["keepalive"])
        before = self.wb.investigation_etag(self.slug)
        bridge.seen("https://splunk.example.com", None, keepalive=True)
        self.assertTrue(self.wb.get_investigation(self.slug)["keepalive"])
        self.assertNotEqual(self.wb.investigation_etag(self.slug), before)   # a cached 304 never hides it

    def test_keepalive_of_another_instance_does_not_count(self):
        """Review I1: a keep-alive tab on another Splunk does not keep this investigation's session alive."""
        from app.services import bridge
        bridge.seen("https://other.example.org", None, keepalive=True)
        self.assertFalse(self.wb.get_investigation(self.slug)["keepalive"])

    def test_only_steps_that_search_splunk_need_a_session(self):
        """Deferred minor (Release 5): the keep-alive warning is for jobs that still have a Splunk search to run."""
        def steps(*argvs):
            jobrun.modify(self.jd / "job.json", lambda j: j.update(step=0, steps=[{"name": f"s{i}", "argv": a}
                                                                                   for i, a in enumerate(argvs)]))
            return self.wb.job_status(self.wb.inv_dir(self.slug), "network-9")["needs_session"]
        local = ["{python}", "-m", "voyager.attack_store", "update", "x"]
        search = ["{python}", "-m", "voyager.network_feed", "--base", "https://splunk.example.com", "--locale", "en-US"]
        self.assertFalse(steps(local))
        self.assertTrue(steps(local, search))
        self.assertFalse(steps(["{python}", "-m", "voyager.transform_job", "--", "--base"]))   # a value, not an option
        jobrun.modify(self.jd / "job.json", lambda j: j.update(status="done", pid=None))
        self.assertFalse(self.wb.job_status(self.wb.inv_dir(self.slug), "network-9")["needs_session"])

    def test_stage_counts_are_numbers_only(self):
        (self.jd / "stage.json").write_text(json.dumps({"stage": "x", "done": "<img src=x>", "total": True, "t": 1}),
                                            encoding="utf-8")
        js = self.wb.job_status(self.wb.inv_dir(self.slug), "network-9")
        self.assertEqual(js["stage"], {"stage": "x", "done": None, "total": None})


class InstrumentedStepsTest(unittest.TestCase):
    def test_each_long_step_module_reports_its_stage(self):
        for rel in INSTRUMENTED:
            with self.subTest(module=rel):
                tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"))
                calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                         and n.func.attr == "stage" and isinstance(n.func.value, ast.Name)
                         and n.func.value.id == "progress"]
                self.assertTrue(calls, f"{rel} never calls progress.stage")

    def test_a_store_update_writes_its_stage(self):
        import test_attack_store_ring as ring
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "stage.json"
            with unittest.mock.patch.dict(os.environ, {progress.ENV: str(f)}):
                ring.make_store(Path(d) / "attack.db")
            self.assertTrue(json.loads(f.read_text(encoding="utf-8"))["stage"].startswith("Attack store"))


if __name__ == "__main__":
    unittest.main()
