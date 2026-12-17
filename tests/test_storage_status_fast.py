"""The storage status the page polls answers from cheap facts: it never proves what a compaction may delete (an
integrity check and a full hash of a network run's raw requests, minutes on a large run). Only Compact proves that,
afresh, before deleting; when it finds nothing to remove, its verdict is kept with the run until a file in the run
changes. Repeated unchanged page views do no proof work. Only a writer on the same investigation makes Compact
unavailable, and the page is told which. Invented values only."""
import hashlib
import json
import sys
import tempfile
import time
import unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from voyager import storage_compact as sc  # noqa: E402
from voyager import voyager_settings  # noqa: E402
from test_storage_compact import _make_valid_net_derived  # noqa: E402


def make_inv(root, name="case"):
    inv = Path(root) / "investigations" / name
    (inv / "jobs").mkdir(parents=True)
    (inv / "investigation.json").write_text(json.dumps({"slug": name, "name": name, "version": 1}), encoding="utf-8")
    nd = inv / "network" / "net-ok"
    nd.mkdir(parents=True)
    req = b'{"site":"app.example.test","uri_path":"/login"}\n' * 500
    (nd / "requests.jsonl").write_bytes(req)
    _make_valid_net_derived(nd, source_sha256=hashlib.sha256(req).hexdigest())
    return inv, nd


def counting():
    calls = {"n": 0}
    real = sc._network_removable_inputs

    def wrapped(nd):
        calls["n"] += 1
        return real(nd)
    return calls, wrapped


class StatusDoesNotProveTest(unittest.TestCase):
    def setUp(self):
        sc.clear_inspection_cache()
        self.tmp = tempfile.TemporaryDirectory()
        self.inv, self.nd = make_inv(self.tmp.name)

    def tearDown(self):
        sc.clear_inspection_cache()
        self.tmp.cleanup()

    def test_an_unchecked_run_is_offered_without_proving_it(self):
        calls, wrapped = counting()
        with mock.patch.object(sc.network, "_network_removable_inputs", wrapped):
            info = sc.inspect_investigation(self.inv, verify=False)
        self.assertEqual(calls["n"], 0)
        runs = info["legacy_network_runs"]
        self.assertEqual([(r["run"], r["checked"]) for r in runs], [("net-ok", False)])
        self.assertTrue(info["needs_compaction"])

    def test_a_kept_verdict_is_used_until_a_file_in_the_run_changes(self):
        self.assertTrue(sc.network_run_verdict(self.nd))
        calls, wrapped = counting()
        with mock.patch.object(sc.network, "_network_removable_inputs", wrapped):
            sc.clear_inspection_cache()
            info = sc.inspect_investigation(self.inv, verify=False)
            self.assertEqual(calls["n"], 0)
            self.assertEqual([(r["run"], r["checked"], r["ready"]) for r in info["legacy_network_runs"]],
                             [("net-ok", True, True)])
            (self.nd / "requests.jsonl").write_bytes(b'{"site":"other.example.test"}\n' * 10)
            self.assertIsNone(sc.network_run_verdict(self.nd, compute=False))
            self.assertEqual(calls["n"], 0)

    def test_a_run_proven_not_covered_is_no_longer_offered(self):
        (self.nd / "attack.db").write_bytes(b"not a database")
        self.assertFalse(sc.network_run_verdict(self.nd))
        info = sc.inspect_investigation(self.inv, verify=False)
        self.assertEqual(info["legacy_network_runs"], [])
        self.assertEqual(info["network_runs_not_covered"], ["net-ok"])

    def test_a_busy_investigation_gets_the_last_answer(self):
        first = sc.inspect_investigation(self.inv, verify=False)
        (self.inv / "entities").mkdir(exist_ok=True)
        (self.inv / "entities" / "growing.bin").write_bytes(b"x" * 5000)
        stale = sc.inspect_investigation(self.inv, verify=False, allow_stale=True)
        self.assertEqual(stale["total_bytes"], first["total_bytes"])
        self.assertTrue(stale["stale"])
        fresh = sc.inspect_investigation(self.inv, verify=False)
        self.assertEqual(fresh["total_bytes"], first["total_bytes"] + 5000)


class CompactionOutcomeTest(unittest.TestCase):
    """A compaction that converted a run and still could not prove its raw inputs covered is a completed no-op: the
    run is no longer offered, the next compaction does not prove it again while it is unchanged, and the outcome
    (including returning nothing) is kept with its reason."""
    def setUp(self):
        sc.clear_inspection_cache()
        self.tmp = tempfile.TemporaryDirectory()
        inv = Path(self.tmp.name) / "investigations" / "case"
        (inv / "jobs").mkdir(parents=True)
        (inv / "investigation.json").write_text("{}", encoding="utf-8")
        nd = inv / "network" / "net-bad"
        nd.mkdir(parents=True)
        (nd / "requests.jsonl").write_bytes(b'{"site":"app.example.test"}\n' * 300)
        _make_valid_net_derived(nd, source_sha256="0" * 64)          # derived files from other raw requests
        (nd / "analysis.json").write_text("{}", encoding="utf-8")
        self.inv, self.nd = inv, nd

    def tearDown(self):
        sc.clear_inspection_cache()
        self.tmp.cleanup()

    def test_a_completed_no_op_is_kept_and_not_repeated(self):
        before = sc.inspect_investigation(self.inv, verify=False)
        self.assertEqual([r["run"] for r in before["legacy_network_runs"]], ["net-bad"])
        res = sc.compact_investigation(self.inv, by="automatic")
        self.assertEqual(res["reclaimed_bytes"], 0)
        after = sc.inspect_investigation(self.inv, verify=False)
        self.assertEqual(after["legacy_network_runs"], [])
        self.assertEqual(after["network_runs_not_covered"], ["net-bad"])
        calls, wrapped = counting()
        with mock.patch.object(sc.network, "_network_removable_inputs", wrapped):
            sc.compact_investigation(self.inv)
        self.assertEqual(calls["n"], 0)

    def test_the_outcome_says_why_nothing_was_returned(self):
        sc.compact_investigation(self.inv, by="automatic")
        last = sc.last_compaction(self.inv)
        self.assertEqual((last["by"], last["status"], last["reclaimed_bytes"]), ("automatic", "done", 0))
        self.assertIn("net-bad", last["reason"])

    def test_an_unchanged_investigation_is_not_measured_again_later(self):
        sc.inspect_investigation(self.inv, verify=False)
        with mock.patch.object(sc.inspection, "_inspect_investigation_now", side_effect=AssertionError("measured again")), \
                mock.patch.object(time, "monotonic", return_value=time.monotonic() + 86400):
            sc.inspect_investigation(self.inv, verify=False)


class StorageRouteTest(unittest.TestCase):
    def setUp(self):
        from app.models import database as _db
        from app.services import session as _sess
        from app.services import workbench as wb
        sc.clear_inspection_cache()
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
        self.inv, self.nd = make_inv(d)

    def tearDown(self):
        for p in self.patches:
            p.stop()
        _db, _sess, db_path, cookie_dir = self._paths
        _db.DB_PATH, _sess.COOKIE_DIR = db_path, cookie_dir
        sc.clear_inspection_cache()
        self.tmp.cleanup()

    def test_storage_and_discard_do_not_wait_for_mapper_or_archive_reads(self):
        from tests.test_storage_auto_guard import _export_run, _stage
        from voyager import network_stream
        nd = _export_run(self.inv)
        stage = _stage(nd)
        ed = self.inv / "entities"
        ed.mkdir(exist_ok=True)
        (ed / "mapper.db").write_bytes(b"x" * 8192)
        (ed / "mapper.db-wal").write_bytes(b"y" * 512)
        # an old complete report: its scoped-refresh check never reads the mapper on the status path (#98)
        (ed / "incident_report.html").write_text(
            '<!doctype html><html><head><meta name="voyager-report" content="1"></head><body>'
            + "<p>example report</p>" * 40 + "</body></html>", encoding="utf-8")
        url = "/api/inv/case/storage"
        with mock.patch.object(sc.inspection.sqlite3, "connect", side_effect=AssertionError("opened mapper")), \
                mock.patch.object(network_stream, "_source", side_effect=AssertionError("read archives")):
            response = self.c.get(url + "?summary=1")
        self.assertEqual(response.status_code, 200)
        info = response.get_json()
        self.assertEqual(info["mapper_db_bytes"], 8704)
        self.assertGreater(info["total_bytes"], info["network_bytes"] + 8192)
        self.assertGreater(info["staging_bytes"], 5700)
        run, = info["conversion_runs"]
        self.assertTrue(run["discard_preview"]["ok"])
        self.assertFalse(info["busy"])
        part = nd / "export" / "part-0001.jsonl"
        original = part.read_bytes()
        body = {"run": nd.name, "confirm": "discard-stage"}
        part.write_bytes(b"changed")
        self.assertEqual(self.c.post(url + "/discard-stage", json=body).status_code, 409)
        self.assertTrue((stage / "stream.db").exists())
        self.assertEqual(part.read_bytes(), b"changed")
        self.assertEqual((ed / "mapper.db").stat().st_size, 8192)
        self.assertNotEqual(part.read_bytes(), original)

    def test_confirm_once_queues_discard_despite_other_jobs_and_mapper_undo(self):
        from tests.test_storage_auto_guard import _export_run, _stage
        from voyager import jobrun
        nd = _export_run(self.inv)
        stage = _stage(nd)
        ed = self.inv / "entities"
        ed.mkdir(exist_ok=True)
        undo = ed / sc.UNDO_NAME
        undo.write_bytes(b"recover this round")
        jobrun.write(ed / sc.UNDO_JOB, {"job": "compact-previous"})
        jids = [self.wb._new_job(self.inv, kind, kind, []) for kind in ("entities", "compact")]
        url = "/api/inv/case/storage"
        info = self.c.get(url + "?summary=1").get_json()
        self.assertTrue(info["busy"] and info["interrupted_recovery"])
        stamp = info["conversion_runs"][0]["discard_preview"]["stamp"]
        body = {"run": nd.name, "stamp": stamp, "confirm": "pause-and-discard"}
        with mock.patch.object(self.wb.jobs, "_spawn", return_value=None):
            bad = self.c.post(url + "/discard-stage", json={**body, "stamp": "changed"})
            self.assertIn(bad.status_code, (400, 409))
            self.assertEqual(self.wb.jobs_running("case"), 2)
            result = self.c.post(url + "/discard-stage", json=body)
            self.assertEqual(result.status_code, 202, result.get_json())
            jid = result.get_json()["job"]
            self.assertEqual(self.c.post(url + "/discard-stage", json=body).get_json()["job"], jid)
            self.assertTrue(stage.exists())
            with self.assertRaises(RuntimeError):
                self.wb._new_job(self.inv, "entities", "Another job", [])
        runner = jobrun.Job(self.inv / "jobs" / jid)
        with runner.log, mock.patch.object(jobrun.signal, "signal"), mock.patch.object(jobrun, "job_process", return_value=True):
            self.assertEqual(runner.run(), 0)
        for old in jids:
            self.assertEqual(self.wb.job_status(self.inv, old, tail=0)["status"], "stopped")
        self.assertFalse(stage.exists())
        self.assertEqual(undo.read_bytes(), b"recover this round")
        self.assertTrue((nd / "export" / "part-0001.jsonl").exists())
        self.assertGreater(self.wb.job_status(self.inv, jid, tail=0)["freed_bytes"], 5700)
        with self.assertRaises(RuntimeError):
            self.wb.start_job("case", jid)

    def test_summary_after_discard_is_fresh_and_keeps_export(self):
        from tests.test_storage_auto_guard import _export_run, _stage
        nd = _export_run(self.inv)
        stage = _stage(nd)
        part = nd / "export" / "part-0001.jsonl"
        original = part.read_bytes()
        url = "/api/inv/case/storage"
        before = self.c.get(url + "?summary=1").get_json()
        response = self.c.post(url + "/discard-stage", json={"run": nd.name, "confirm": "discard-stage"})
        self.assertEqual(response.status_code, 200, response.get_json())
        after = self.c.get(url + "?summary=1").get_json()
        self.assertEqual(after["staging_bytes"], 0)
        self.assertEqual(before["network_bytes"] - after["network_bytes"], response.get_json()["freed_bytes"])
        self.assertFalse(stage.exists())
        self.assertEqual(part.read_bytes(), original)

    def test_repeated_page_views_do_no_proof_work(self):
        calls, wrapped = counting()
        with mock.patch.object(sc.network, "_network_removable_inputs", wrapped), \
                mock.patch.object(sc.network, "_attack_db_info", side_effect=AssertionError("proof on a page view")):
            for _ in range(3):
                r = self.c.get("/api/inv/case/storage")
                self.assertEqual(r.status_code, 200)
        self.assertEqual(calls["n"], 0)
        self.assertTrue(r.get_json()["needs_compaction"])

    def test_a_slow_proof_cannot_hold_the_route(self):
        def slow(nd):
            time.sleep(3)
            return set(), set()
        with mock.patch.object(sc.network, "_network_removable_inputs", slow):
            t0 = time.perf_counter()
            self.c.get("/api/inv/case/storage")
            self.assertLess(time.perf_counter() - t0, 2)

    def test_the_page_is_told_which_job_makes_compact_unavailable(self):
        r = self.c.get("/api/inv/case/storage").get_json()
        self.assertFalse(r["busy"])
        self.assertEqual(r["busy_reason"], "")
        jd = self.inv / "jobs" / "j1"
        jd.mkdir()
        (jd / "job.json").write_text(json.dumps({"id": "j1", "kind": "entities", "title": "Map 2 values",
                                                 "status": "queued", "queued_at": datetime.now().isoformat(),
                                                 "steps": []}), encoding="utf-8")
        r = self.c.get("/api/inv/case/storage").get_json()
        self.assertTrue(r["busy"])
        self.assertIn("Map 2 values", r["busy_reason"])
        self.assertIn("queued", r["busy_reason"])

    def test_compaction_elsewhere_does_not_disable_this_investigation(self):
        self.assertTrue(self.wb._COMPACT_LOCK.acquire(blocking=False))
        try:
            r = self.c.get("/api/inv/case/storage").get_json()
        finally:
            self.wb._COMPACT_LOCK.release()
        self.assertFalse(r["busy"])

    def test_a_waiting_source_profiler_does_not_keep_the_app_busy(self):
        with mock.patch.object(self.wb.sources, "profiler_jobs", return_value=[{"status": "running"}]):
            self.assertTrue(self.wb.is_app_idle())

    def test_the_idle_check_measures_without_holding_the_compactor_lock(self):
        seen = []
        real = sc.inspect_investigation

        def spy(p, **kw):
            seen.append((self.wb._COMPACT_LOCK.locked(), kw.get("verify", True)))
            return real(p, **kw)
        with mock.patch.object(self.wb.jobs, "is_app_idle", return_value=True), \
                mock.patch.object(sc, "inspect_investigation", spy), \
                mock.patch.object(self.wb.compaction, "_compact_job", return_value={"failed": False}) as comp:
            self.wb.compact_idle_tick()
        self.assertTrue(seen)
        self.assertEqual(seen, [(False, False)] * len(seen))
        comp.assert_called_once()                 # the idle pass compacts it as an automatic compaction job
        self.assertEqual(Path(comp.call_args.args[0]).resolve(), self.inv.resolve())
        self.assertNotIn("recovery_only", comp.call_args.kwargs)


if __name__ == "__main__":
    unittest.main()
