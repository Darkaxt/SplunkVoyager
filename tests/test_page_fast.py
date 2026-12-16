"""Opening an investigation never waits for its heavy summaries: the page is served from investigation.json and
case.json alone, and the poll answers at once with the last known suggested entities and event counts while a
single background pass per investigation computes fresh ones (no duplicate passes, no tag while it runs).
Invented values only."""
import json
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from voyager import voyager_settings  # noqa: E402


class PageFastTest(unittest.TestCase):
    def setUp(self):
        from app.models import database as _db
        from app.services import session as _sess
        from app.services import workbench as wb
        self.wb = wb
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self._paths = (_db, _sess, _db.DB_PATH, _sess.COOKIE_DIR)
        self.patches = [mock.patch.object(voyager_settings, "SETTINGS_PATH", d / "settings.json"),
                        mock.patch.object(wb.core, "INV_ROOT", d / "investigations")]
        for p in self.patches:
            p.start()
        from app import create_app
        app = create_app(data_dir=self.tmp.name)
        self.c = app.test_client()
        self.c.environ_base["HTTP_X_VOYAGER_TOKEN"] = app.config["VOYAGER_TOKEN"]
        inv = d / "investigations" / "case"
        (inv / "entities").mkdir(parents=True)
        (inv / "jobs").mkdir()
        (inv / "investigation.json").write_text(json.dumps({"slug": "case", "name": "Case one", "instance": "lab",
                                                            "earliest": "-7d", "latest": "now"}), encoding="utf-8")
        (inv / "entities" / "case.json").write_text(json.dumps({"seeds": [{"value": "user01", "slug": "01_user01"}]}),
                                                    encoding="utf-8")
        self.inv = inv
        self.slow_calls = 0
        self.gate = threading.Event()

    def tearDown(self):
        self.gate.set()
        for p in self.patches:
            p.stop()
        _db, _sess, db_path, cookie_dir = self._paths
        _db.DB_PATH, _sess.COOKIE_DIR = db_path, cookie_dir
        self.wb._SUMMARIES.clear()
        self.tmp.cleanup()

    def _slow_suggested(self, d, bl=None):
        self.slow_calls += 1
        self.gate.wait(10)
        return [{"kind": "credential", "kind_label": "Credential", "value": "pw-example", "meta": ""}]

    def test_the_page_is_served_without_building_the_investigation(self):
        with mock.patch.object(self.wb, "get_investigation", side_effect=AssertionError("built")), \
                mock.patch.object(self.wb, "refresh_report_async"):
            r = self.c.get("/investigations/case")
            self.assertEqual(r.status_code, 200)
            self.assertIn(b"Case one", r.data)
            self.assertIn(b"em-sum-loading", r.data)
            r = self.c.get("/investigations/case/workspace")
            self.assertEqual(r.status_code, 200)

    def test_the_poll_answers_at_once_and_one_pass_computes_the_summaries(self):
        with mock.patch.object(self.wb.summaries, "suggested_entities", self._slow_suggested), \
                mock.patch.object(self.wb, "refresh_report_async"):
            t0 = time.perf_counter()
            first = self.c.get("/api/inv/case")
            second = self.c.get("/api/inv/case")
            self.assertLess(time.perf_counter() - t0, 2)
            for r in (first, second):
                body = r.get_json()
                self.assertTrue(body["summaries_loading"])
                self.assertEqual(body["entities"]["suggested"], [])
                self.assertIsNone(r.headers.get("ETag"))       # no tag while the answer is still changing
            self.assertEqual(self.slow_calls, 1)                # one pass, not one per poll
            self.gate.set()
            for _ in range(100):
                body = self.c.get("/api/inv/case").get_json()
                if not body["summaries_loading"]:
                    break
                time.sleep(0.05)
            self.assertFalse(body["summaries_loading"])
            self.assertEqual([s["value"] for s in body["entities"]["suggested"]], ["pw-example"])

    def _settled(self, headers=None):
        for _ in range(100):
            r = self.c.get("/api/inv/case", headers=headers or {})
            if r.status_code == 304 or not r.get_json()["summaries_loading"]:
                return r
            time.sleep(0.05)
        return r

    def test_a_failed_summary_is_never_tagged_and_is_computed_again(self):
        calls = []

        def flaky(d, bl=None):
            calls.append(1)
            if len(calls) == 1:
                raise OSError("store busy")
            return [{"kind": "credential", "kind_label": "Credential", "value": "pw-example", "meta": ""}]
        with mock.patch.object(self.wb.summaries, "suggested_entities", flaky), \
                mock.patch.object(self.wb, "refresh_report_async"):
            first = self.c.get("/api/inv/case")
            for _ in range(100):
                if calls:
                    break
                time.sleep(0.02)
            time.sleep(0.3)                             # the failed pass has ended
            first = self.c.get("/api/inv/case", headers={"If-None-Match": first.headers.get("ETag") or '"x"'})
            self.assertEqual(first.status_code, 200)                   # the failure was never tagged as current
            done = self._settled()
            self.assertGreaterEqual(len(calls), 2)                     # computed again after the failure
            self.assertEqual(done.status_code, 200)
            self.assertEqual([s["value"] for s in done.get_json()["entities"]["suggested"]], ["pw-example"])
            tag = done.headers.get("ETag")
            if tag:                                                     # only a current answer is tagged
                self.assertEqual(self.c.get("/api/inv/case", headers={"If-None-Match": tag}).status_code, 304)

    def test_an_answer_built_while_its_summaries_were_loading_is_never_tagged(self):
        """The pass can end between building the answer and tagging it: the answer is still the loading one."""
        real = self.wb.get_investigation

        def built_then_released(slug):
            payload = real(slug)
            self.gate.set()                             # the pass ends right after the answer was built
            for _ in range(100):
                if not self.wb._summaries_loading(self.wb.inv_dir(slug)):
                    break
                time.sleep(0.02)
            return payload
        with mock.patch.object(self.wb.summaries, "suggested_entities", self._slow_suggested),                 mock.patch.object(self.wb, "refresh_report_async"),                 mock.patch.object(self.wb, "get_investigation", built_then_released):
            r = self.c.get("/api/inv/case")
        self.assertTrue(r.get_json()["summaries_loading"])
        self.assertIsNone(r.headers.get("ETag"))

    def test_a_pass_started_before_the_blocklist_changed_is_not_served_as_current(self):
        sig = ["old blocklist"]
        with mock.patch.object(self.wb.summaries, "suggested_entities", self._slow_suggested),                 mock.patch.object(self.wb, "refresh_report_async"),                 mock.patch.object(self.wb.summaries, "_suggested_sig", lambda d, bl: (sig[0],)):
            self.c.get("/api/inv/case")                 # a pass starts for the old blocklist
            sig[0] = "new blocklist"
            self.gate.set()
            for _ in range(100):
                if self.slow_calls and not any(e["thread"] for e in self.wb._SUMMARIES.values()):
                    break
                time.sleep(0.02)
            self.gate.clear()                           # the next pass (new blocklist) is held
            r = self.c.get("/api/inv/case")
            self.gate.set()
        self.assertTrue(r.get_json()["summaries_loading"])  # the old blocklist's answer is not passed off as current
        self.assertIsNone(r.headers.get("ETag"))


if __name__ == "__main__":
    unittest.main()
