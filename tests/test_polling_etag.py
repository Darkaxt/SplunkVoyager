"""Stage 7 (C5): the investigation page polls every few seconds; the answer carries an ETag over what the payload is
built from, so an unchanged investigation answers 304 with no body instead of reading every job, findings list
and output again."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from voyager import findings_store, voyager_settings  # noqa: E402
from test_findings_paging import FakePool  # noqa: E402
from test_findings_store import big_findings  # noqa: E402


class PollingEtagTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from app.models import database as _db
        from app.services import session as _sess
        from app.services import workbench as wb
        cls.wb = wb
        cls.tmp = tempfile.TemporaryDirectory()
        d = cls.d = Path(cls.tmp.name)
        cls.an = d / "analyzers"
        cls.an.mkdir()
        cls.patches = [mock.patch.object(voyager_settings, "SETTINGS_PATH", d / "settings.json"),
                       mock.patch.object(wb, "INV_ROOT", d / "investigations")]
        for p in cls.patches:
            p.start()
        (d / "settings.json").write_text(json.dumps({"analyzer_path": str(cls.an)}), encoding="utf-8")
        cls._paths = (_db.DB_PATH, _sess.COOKIE_DIR)
        from app import create_app
        cls.app = create_app(data_dir=cls.tmp.name)
        cls.c = cls.app.test_client()
        cls.c.environ_base["HTTP_X_VOYAGER_TOKEN"] = cls.app.config["VOYAGER_TOKEN"]
        _db.DB_PATH, _sess.COOKIE_DIR = cls._paths
        inv = cls.inv = d / "investigations" / "case"
        (inv / "entities").mkdir(parents=True)
        (inv / "investigation.json").write_text(json.dumps({"slug": "case", "name": "case", "version": 1}))
        cls.manifest = inv / "network" / "network-1" / "pull" / "manifest.json"
        cls.manifest.parent.mkdir(parents=True)
        cls.manifest.write_text(json.dumps({"windows": [{"state": "done"}, {"state": "running"}]}))
        jd = inv / "jobs" / "network-1"
        jd.mkdir(parents=True)
        cls.job = {"id": "network-1", "kind": "network", "title": "t", "status": "running", "pid": 4242, "step": 0,
                   "steps": [{"name": "pull", "progress": [str(inv / "network" / "network-1" / "pull" / "*.json")]}]}
        (jd / "job.json").write_text(json.dumps(cls.job))
        (jd / "log.txt").write_text("started\n")

    @classmethod
    def tearDownClass(cls):
        for p in cls.patches:
            p.stop()
        cls.tmp.cleanup()

    def setUp(self):
        self.wb._findings_cache.clear()
        self.wb._findings_jobs.clear()
        self.alive = mock.patch.object(self.wb, "_alive", return_value=True)
        self.alive.start()
        self.addCleanup(self.alive.stop)

    def test_unchanged_investigation_answers_304(self):
        r = self.c.get("/api/inv/case")
        self.assertEqual(r.status_code, 200)
        tag = r.headers.get("ETag")
        self.assertTrue(tag)
        self.assertIn("no-store", r.headers.get("Cache-Control", ""))
        r2 = self.c.get("/api/inv/case", headers={"If-None-Match": tag})
        self.assertEqual(r2.status_code, 304)
        self.assertEqual(r2.data, b"")
        r3 = self.c.get("/api/inv/case", headers={"If-None-Match": '"something-else"'})
        self.assertEqual(r3.status_code, 200)
        self.assertEqual(r3.json["jobs"][0]["id"], "network-1")

    def test_each_change_gives_a_new_tag(self):
        jd = self.inv / "jobs" / "network-1"
        nd = self.inv / "network" / "network-1"

        def rewrite_job():
            (jd / "job.json").write_text(json.dumps({**self.job, "title": "a longer title"}))

        def append_log():
            with open(jd / "log.txt", "a") as f:
                f.write("one more line\n")

        def touch_manifest():
            st = self.manifest.stat()
            os.utime(self.manifest, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))

        def save_settings():
            voyager_settings.save({"blocklist": "10.9.0.0/16\n"})

        def write_findings():
            findings_store.write(nd / "findings", big_findings())

        def analyzer_output():
            (self.inv / "entities" / "plugin_out.html").write_text("<p>out</p>")

        def new_analyzer():
            (self.an / "extra.py").write_text("TITLE = 'x'\n")

        def pid_dies():
            self.alive.stop()
            self.alive = mock.patch.object(self.wb, "_alive", return_value=False)
            self.alive.start()

        for name, change in [("job.json rewritten", rewrite_job), ("log appended", append_log),
                             ("progress manifest touched", touch_manifest), ("settings saved", save_settings),
                             ("findings summary written", write_findings), ("analyzer output created", analyzer_output),
                             ("analyzer added", new_analyzer), ("running job's pid died", pid_dies)]:
            with self.subTest(name):
                before = self.wb.investigation_etag("case")
                self.assertIsNotNone(before)
                change()
                self.assertNotEqual(self.wb.investigation_etag("case"), before)

    def test_no_tag_while_findings_load(self):
        nd = self.inv / "network" / "network-1"
        if findings_store.location(nd) is None:
            findings_store.write(nd / "findings", big_findings())
        pool = FakePool()
        with mock.patch.object(self.wb, "FINDINGS_SYNC_BYTES", 0), mock.patch.object(self.wb, "_pool", return_value=pool):
            r = self.c.get("/api/inv/case")
            self.assertEqual(r.status_code, 200)
            self.assertTrue(r.json["network"][0]["findings"]["loading"])
            self.assertIsNone(r.headers.get("ETag"))
            self.assertIsNone(self.wb.investigation_etag("case"))
            pool.ready[0] = True
            r = self.c.get("/api/inv/case")
            self.assertNotIn("loading", r.json["network"][0]["findings"])
            # the tag is taken before the answer is built (still loading then): the next answer carries it
            r = self.c.get("/api/inv/case")
            self.assertTrue(r.headers.get("ETag"))
            self.assertEqual(self.c.get("/api/inv/case", headers={"If-None-Match": r.headers["ETag"]}).status_code, 304)


if __name__ == "__main__":
    unittest.main()
