"""Stage 7 (C1): a run's findings lists are served page by page; a large list is read in the worker and the request
answers "loading" at once instead of waiting for the whole list."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from voyager import findings_store, voyager_settings  # noqa: E402
from test_findings_store import big_findings  # noqa: E402


class FakeJob:
    def __init__(self, fn, args, ready):
        self.fn, self.args, self._ready = fn, args, ready

    def ready(self):
        return self._ready[0]

    def get(self, timeout=None):
        if timeout is not None:
            raise AssertionError("a request must never wait for the worker")
        return self.fn(*self.args)


class FakePool:
    def __init__(self):
        self.ready = [False]
        self.calls = 0

    def apply_async(self, fn, args):
        self.calls += 1
        return FakeJob(fn, args, self.ready)


class PagingTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from app.models import database as _db
        from app.services import session as _sess
        from app.services import workbench as wb
        cls.wb = wb
        cls.tmp = tempfile.TemporaryDirectory()
        d = Path(cls.tmp.name)
        cls.patches = [mock.patch.object(voyager_settings, "SETTINGS_PATH", d / "settings.json"),
                       mock.patch.object(wb.core, "INV_ROOT", d / "investigations")]
        for p in cls.patches:
            p.start()
        (d / "settings.json").write_text(json.dumps({"blocklist": "10.9.0.0/16\n"}), encoding="utf-8")
        cls._paths = (_db.DB_PATH, _sess.COOKIE_DIR)
        from app import create_app
        cls.app = create_app(data_dir=cls.tmp.name)
        cls.c = cls.app.test_client()
        cls.c.environ_base["HTTP_X_VOYAGER_TOKEN"] = cls.app.config["VOYAGER_TOKEN"]
        _db.DB_PATH, _sess.COOKIE_DIR = cls._paths
        inv = d / "investigations" / "case"
        (inv / "jobs").mkdir(parents=True)
        (inv / "investigation.json").write_text(json.dumps({"slug": "case", "name": "case", "version": 1}))
        cls.f = big_findings()
        findings_store.write(inv / "network" / "network-1" / "findings", cls.f)
        (inv / "network" / "network-2").mkdir(parents=True)
        (inv / "network" / "network-2" / "findings.json").write_text(json.dumps(cls.f, indent=1), encoding="utf-8")

    @classmethod
    def tearDownClass(cls):
        for p in cls.patches:
            p.stop()
        cls.tmp.cleanup()

    def setUp(self):
        self.wb._findings_cache.clear()
        self.wb._rows_cache.clear()
        self.wb._findings_jobs.clear()
        self.wb._rows_jobs.clear()

    def get(self, which, run="network-1", **q):
        r = self.c.get(f"/api/inv/case/network/{run}/findings/{which}", query_string=q)
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        return r.get_json()

    def test_pages_cover_every_item_once(self):
        kept = [s for s in self.f["sources"] if not s["value"].startswith("10.9.")]
        rows = []
        for off in (0, 500, 1000):
            p = self.get("sources", offset=off, limit=500)
            self.assertEqual((p["total"], p["offset"]), (len(kept), off))
            rows += p["rows"]
        self.assertEqual(rows, kept)
        hid = self.get("hidden-sources", offset=0, limit=500)
        self.assertEqual(hid["total"], 120)
        self.assertTrue(all(r["rule"] == "10.9.0.0/16" for r in hid["rows"]))

    def test_limit_is_clamped_to_the_page_size(self):
        p = self.get("sources", offset=0, limit=100000)
        self.assertEqual(len(p["rows"]), self.wb.FINDINGS_PAGE)
        self.assertEqual(self.c.get("/api/inv/case/network/network-1/findings/sources?offset=x").status_code, 400)
        self.assertEqual(self.c.get("/api/inv/case/network/network-1/findings/nope").status_code, 400)

    def test_list_page_answers_loading_then_rows_without_waiting(self):
        pool = FakePool()
        with mock.patch.object(self.wb.findings, "FINDINGS_SYNC_BYTES", 0), mock.patch.object(self.wb.findings, "_pool", lambda: pool):
            self.assertEqual(self.get("callbacks", offset=500, limit=500), {"loading": True})
            self.assertEqual(self.get("callbacks", offset=500, limit=500), {"loading": True})
            self.assertEqual(pool.calls, 1)                       # one worker job per page, not one per request
            pool.ready[0] = True
            p = self.get("callbacks", offset=500, limit=500)
            self.assertEqual((p["total"], p["rows"]), (600, self.f["callbacks"][500:]))
            self.assertEqual(self.get("callbacks", offset=500, limit=500), p)       # cached
            self.assertEqual(pool.calls, 1)

    def _touch_summary(self, run="network-1"):
        import os
        sm = self.wb.core.INV_ROOT / "case" / "network" / run / "findings" / "summary.json"
        st = sm.stat()
        os.utime(sm, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))   # a streaming run's refresh

    def test_a_refreshed_summary_never_stacks_overview_jobs(self):
        from voyager import blocklist
        nd = self.wb.core.INV_ROOT / "case" / "network" / "network-1"
        bl = blocklist.from_settings()
        pool = FakePool()
        with mock.patch.object(self.wb.findings, "FINDINGS_SYNC_BYTES", 0), mock.patch.object(self.wb.findings, "_pool", lambda: pool):
            self.assertTrue(self.wb.findings_page(nd, bl)["loading"])
            for _ in range(3):
                self._touch_summary()
                self.assertTrue(self.wb.findings_page(nd, bl)["loading"])
            self.assertEqual(pool.calls, 1)                 # one job per run at a time
            self.assertEqual(len(self.wb._findings_jobs), 1)
            pool.ready[0] = True
            self.assertTrue(self.wb.findings_page(nd, bl)["loading"])   # the finished job was for an older summary
            self.assertEqual(pool.calls, 2)
            self.assertEqual(self.wb.findings_page(nd, bl)["sources_total"], 1080)
            self.assertEqual(self.wb._findings_jobs, {})
            self.assertIsNotNone(self.wb.investigation_etag("case"))   # polling gets its 304s back

    def test_moving_through_pages_never_stacks_list_jobs(self):
        pool = FakePool()
        with mock.patch.object(self.wb.findings, "FINDINGS_SYNC_BYTES", 0), mock.patch.object(self.wb.findings, "_pool", lambda: pool):
            for off in (0, 500, 1000, 0, 500):
                self.assertEqual(self.get("sources", offset=off, limit=500), {"loading": True})
            self.assertEqual(pool.calls, 1)                 # one job per list at a time
            pool.ready[0] = True
            self.assertEqual(self.get("sources", offset=500, limit=500), {"loading": True})
            self.assertEqual(pool.calls, 2)
            self.assertEqual(self.get("sources", offset=500, limit=500)["offset"], 500)
            self.assertEqual(self.get("sources", offset=0, limit=500)["offset"], 0)   # the first job's page was kept
            self.assertEqual(pool.calls, 2)

    def test_overview_carries_the_top_rows_and_every_total(self):
        page = self.wb.findings_page(self.wb.core.INV_ROOT / "case" / "network" / "network-1",
                                     __import__("voyager.blocklist").blocklist.from_settings())
        self.assertEqual((len(page["sources"]), page["sources_total"]), (self.wb.FINDINGS_TOP, 1080))
        self.assertEqual(page["hidden_total"]["sources"], 120)
        self.assertEqual(page["layout"], "dir")

    def test_convert_route_turns_a_legacy_run_into_the_folder_layout(self):
        before = [self.get(w, run="network-2", offset=0, limit=500) for w in ("sources", "hidden-sources", "callbacks")]
        r = self.c.post("/api/inv/case/network/network-2/findings/convert", json={})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertEqual(r.get_json()["status"], "converted")
        nd = self.wb.core.INV_ROOT / "case" / "network" / "network-2"
        self.assertEqual(findings_store.location(nd)[0], "dir")
        self.assertTrue((nd / "findings.json.bak").is_file())
        self.wb._rows_cache.clear()
        self.assertEqual([self.get(w, run="network-2", offset=0, limit=500) for w in ("sources", "hidden-sources", "callbacks")],
                         before)
        self.assertEqual(self.c.post("/api/inv/case/network/network-2/findings/convert", json={}).status_code, 400)


    def test_convert_is_refused_while_the_run_is_reanalysed(self):
        """I4: a re-analysis rewrites the findings; a Convert at the same time would race it."""
        inv = self.wb.core.INV_ROOT / "case"
        nd = inv / "network" / "network-3"
        nd.mkdir(parents=True)
        (nd / "findings.json").write_text(json.dumps(self.f, indent=1), encoding="utf-8")
        jid = self.wb._new_job(inv, "reanalysis", "Re-analyse: network-3", [], meta={"target": "network-3"})
        try:
            r = self.c.post("/api/inv/case/network/network-3/findings/convert", json={})
            self.assertEqual(r.status_code, 400, r.get_data(as_text=True))
            self.assertTrue((nd / "findings.json").is_file())
            self.assertFalse((nd / "findings").exists())
        finally:
            import shutil
            shutil.rmtree(inv / "jobs" / jid)


if __name__ == "__main__":
    unittest.main()
