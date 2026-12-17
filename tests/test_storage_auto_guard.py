"""#81: storage maintenance never starts a bulk export conversion on its own, a user's Stop sticks, staging is not
counted as savings, and a pre-install conversion stage can be discarded on its own (synthetic only)."""
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from app.services import workbench as wb
from app.services.workbench import compaction
from tests.test_compact_recovery import _make_inv
from voyager import jobrun, network_stream, storage_compact as sc


def _export_run(inv: Path, name="run-1") -> Path:
    nd = inv / "network" / name
    (nd / "export").mkdir(parents=True)
    (nd / "export" / "part-0001.jsonl").write_text(json.dumps({"_raw": "GET /a HTTP/1.1", "_time": "1"}) + "\n",
                                                  encoding="utf-8")
    man = {"format": "jsonl", "windows": [{"n": 1, "state": "done", "records": 1, "file": "part-0001.jsonl",
                        "earliest": 1765000800, "latest": 1765087200}]}
    (nd / "export" / "manifest.json").write_text(json.dumps(man), encoding="utf-8")
    return nd


def _stage(nd: Path, *, source=None) -> Path:
    st = nd / network_stream.CONVERT_DIR
    (st / "findings").mkdir(parents=True)
    fp = source or network_stream._source(nd, network_stream.export_manifest(nd))[0]
    (st / "source.json").write_text(json.dumps({"source": fp}), encoding="utf-8")
    (st / "stream.db").write_bytes(b"s" * 5000)
    (st / "stream.db-wal").write_bytes(b"w" * 700)
    (st / "findings" / "summary.json").write_text("{}", encoding="utf-8")
    (st / "findings" / "sources.1.jsonl").write_text("", encoding="utf-8")
    return st


class AutoGuardTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.inv = self.root / "case"
        (self.inv / "entities").mkdir(parents=True)
        jobrun.write(self.inv / "investigation.json", {"name": "case"})
        sc.clear_inspection_cache()
        self.addCleanup(sc.clear_inspection_cache)

    def test_compact_never_starts_an_export_conversion_unless_asked(self):
        nd = _export_run(self.inv)
        with mock.patch.object(network_stream, "convert_export", wraps=network_stream.convert_export) as cv:
            sc.compact_investigation(self.inv, by="automatic")
        self.assertTrue(all(c.kwargs.get("recover_only") for c in cv.call_args_list), cv.call_args_list)
        self.assertFalse((nd / network_stream.CONVERT_DIR).exists())
        self.assertFalse((nd / "stream.db").exists())
        self.assertTrue((nd / "export" / "part-0001.jsonl").is_file())

    def test_interrupted_install_is_rolled_back_without_a_fresh_conversion(self):
        nd = _export_run(self.inv)
        (nd / network_stream.JOURNAL).write_text(json.dumps({"state": "installing", "install": [], "aside": []}),
                                                 encoding="utf-8")
        sc.compact_investigation(self.inv, by="automatic")
        self.assertFalse((nd / network_stream.JOURNAL).exists())
        self.assertFalse((nd / network_stream.CONVERT_DIR).exists())
        self.assertFalse((nd / "stream.db").exists())

    def test_installed_conversion_waits_for_an_explicit_finish(self):
        nd = _export_run(self.inv)
        (nd / network_stream.JOURNAL).write_text(json.dumps({"state": "installed", "install": [], "aside": []}),
                                                 encoding="utf-8")
        with mock.patch.object(network_stream, "_preserved") as heavy:
            res = sc.compact_investigation(self.inv, by="automatic")
        heavy.assert_not_called()
        self.assertTrue((nd / network_stream.JOURNAL).is_file())
        self.assertIn("finish", json.dumps(res["network"]))

    def test_inspection_tells_conversion_input_and_staging_from_savings(self):
        nd = _export_run(self.inv)
        _stage(nd)
        info = sc.inspect_investigation(self.inv, verify=False)
        self.assertFalse(info["needs_compaction"])
        self.assertEqual(info["reclaimable_bytes_est"], 0)
        self.assertGreater(info["conversion_input_bytes"], 0)
        self.assertEqual(info["staging_bytes"], 5000 + 700 + 2 + len((nd / ".convert" / "source.json").read_bytes()))
        self.assertEqual(info["old_bytes"], 0)
        (run,) = info["conversion_runs"]
        self.assertEqual(run["run"], "run-1")
        self.assertTrue(run["discard"]["ok"], run)

    def test_conversion_keeps_a_stale_stage_holding_unknown_files(self):
        nd = _export_run(self.inv)
        st = _stage(nd, source="an-older-export")
        (st / "notes.txt").write_text("mine", encoding="utf-8")
        res = network_stream.convert_export(nd)
        self.assertTrue(res["failed"])
        self.assertTrue((st / "notes.txt").is_file())

    def test_a_stale_stage_that_cannot_be_dropped_is_never_reused(self):
        """Audit of c8bdd89: a stage read from an earlier export whose store is locked must not be re-marked as read
        from the new export (its done windows would be installed as the new export's)."""
        nd = _export_run(self.inv)
        st = nd / network_stream.CONVERT_DIR
        res = network_stream.convert_export(nd, after_window=lambda: False)
        self.assertTrue(res["aborted"], res)
        old_marker = (st / "source.json").read_bytes()
        part = nd / "export" / "part-0001.jsonl"
        part.write_text(json.dumps({"_raw": "GET /second/longer HTTP/1.1", "_time": "2"}) + "\n", encoding="utf-8")
        with open(st / "stream.db", "rb"):                   # another reader holds the old store
            res = network_stream.convert_export(nd, after_window=lambda: False)
            self.assertFalse(res.get("converted"))
            self.assertTrue(res["failed"] or res["aborted"], res)
            self.assertEqual((st / "source.json").read_bytes(), old_marker)
        self.assertTrue(part.is_file())
        res = network_stream.convert_export(nd, after_window=lambda: False)     # released: started over
        self.assertTrue(res["aborted"], res)
        fp = network_stream._source(nd, network_stream.export_manifest(nd))[0]
        self.assertEqual(json.loads((st / "source.json").read_text(encoding="utf-8")), {"source": fp})

    def test_a_broken_export_never_costs_the_stage(self):
        """Audit of 6786357: the stage may be the only copy left of a window whose part file went missing."""
        nd = _export_run(self.inv)
        st = nd / network_stream.CONVERT_DIR
        self.assertTrue(network_stream.convert_export(nd, after_window=lambda: False)["aborted"])
        kept = {q.relative_to(st).as_posix() for q in st.rglob("*")}
        (nd / "export" / "part-0001.jsonl").rename(self.inv / "moved.jsonl")
        res = network_stream.convert_export(nd)
        self.assertTrue(res["failed"], res)
        self.assertIn("missing", res["reason"])
        self.assertEqual({q.relative_to(st).as_posix() for q in st.rglob("*")}, kept)

    def test_a_stage_with_unknown_entries_or_an_old_tree_is_never_reused(self):
        nd = _export_run(self.inv)
        st = _stage(nd)                                       # read from the export as it is now
        (st / "notes.txt").write_text("x", encoding="utf-8")
        res = network_stream.convert_export(nd)
        self.assertTrue(res["failed"], res)
        self.assertFalse((st / "pull_window").exists())
        self.assertEqual((st / "stream.db").read_bytes(), b"s" * 5000)
        (st / "notes.txt").unlink()
        (nd / network_stream.OLD_DIR).mkdir()
        res = network_stream.convert_export(nd)
        self.assertTrue(res["failed"], res)
        self.assertTrue((nd / network_stream.OLD_DIR).is_dir())
        self.assertEqual((st / "stream.db").read_bytes(), b"s" * 5000)

    def test_conversion_stops_with_its_stage_kept_when_disk_runs_low(self):
        nd = _export_run(self.inv)
        with mock.patch.object(network_stream, "_free_bytes", return_value=0):
            res = network_stream.convert_export(nd)
        self.assertTrue(res["aborted"])
        self.assertFalse(res["failed"])
        self.assertIn("free disk", res["reason"])
        self.assertFalse((nd / network_stream.JOURNAL).exists())
        self.assertTrue((nd / "export" / "part-0001.jsonl").is_file())


class DiscardStageTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.inv = Path(temp.name) / "case"
        (self.inv / "entities").mkdir(parents=True)
        self.nd = _export_run(self.inv)
        self.st = _stage(self.nd)

    def test_check_lists_owned_files_and_discard_removes_only_them(self):
        chk = sc.discard_convert_stage(self.nd, check_only=True, lock_held=True)
        self.assertTrue(chk["ok"], chk)
        self.assertEqual(sorted(chk["removed"]), [".convert/findings/sources.1.jsonl", ".convert/findings/summary.json",
                                                   ".convert/source.json", ".convert/stream.db",
                                                   ".convert/stream.db-wal"])
        self.assertTrue((self.st / "stream.db").is_file())
        res = sc.discard_convert_stage(self.nd)
        self.assertTrue(res["ok"], res)
        self.assertGreaterEqual(res["freed_bytes"], 5700)
        self.assertFalse(self.st.exists())
        self.assertTrue((self.nd / "export" / "part-0001.jsonl").is_file())

    def test_refused_without_touching_anything(self):
        cases = {
            "unknown file": lambda: (self.st / "notes.txt").write_text("x", encoding="utf-8"),
            "journal": lambda: (self.nd / network_stream.JOURNAL).write_text("{}", encoding="utf-8"),
            "old tree": lambda: (self.nd / network_stream.OLD_DIR).mkdir(),
            "other export": lambda: (self.st / "source.json").write_text('{"source": "x"}', encoding="utf-8"),
            "export gone": lambda: (self.nd / "export" / "part-0001.jsonl").unlink(),
        }
        for why, break_it in cases.items():
            with self.subTest(why):
                break_it()
                res = sc.discard_convert_stage(self.nd)
                self.assertFalse(res["ok"], why)
                self.assertTrue(res["reason"])
                self.assertNotIn(str(self.inv), res["reason"])
                self.assertTrue((self.st / "stream.db").is_file(), why)
                self.tearDown_case()

    def tearDown_case(self):
        import shutil
        shutil.rmtree(self.inv / "network")
        self.nd = _export_run(self.inv)
        self.st = _stage(self.nd)

    def test_route_needs_the_confirmation_and_discards(self):
        from app import create_app
        flask_app = create_app(data_dir=str(self.inv.parent / "flask-data"))
        client = flask_app.test_client()
        client.environ_base["HTTP_X_VOYAGER_TOKEN"] = flask_app.config["VOYAGER_TOKEN"]
        url = "/api/inv/case/storage/discard-stage"
        with mock.patch.object(wb.core, "inv_dir", return_value=self.inv):
            self.assertEqual(client.post(url, json={"run": "run-1"}).status_code, 400)
            self.assertTrue((self.st / "stream.db").is_file())
            self.assertEqual(client.post(url, json={"run": "..", "confirm": "discard-stage"}).status_code, 400)
            r = client.post(url, json={"run": "run-1", "confirm": "discard-stage"})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertFalse(self.st.exists())

    def test_refused_through_a_link(self):
        import _winapi
        target = self.inv / "elsewhere"
        target.mkdir()
        try:
            _winapi.CreateJunction(str(target), str(self.st / "findings" / "linked"))
        except OSError as e:
            self.skipTest(f"no junction here: {e}")
        res = sc.discard_convert_stage(self.nd)
        self.assertFalse(res["ok"])
        self.assertTrue((self.st / "stream.db").is_file())

    def test_refused_while_the_case_is_compacted(self):
        held, done = threading.Event(), threading.Event()

        def other():                                   # another thread (as a compaction job would be)
            lock = sc.locking._InvCompactLock(sc.locking._lock_path_for(self.inv))
            self.assertTrue(lock.acquire())
            held.set()
            done.wait(10)
            lock.release()

        t = threading.Thread(target=other)
        t.start()
        held.wait(10)
        try:
            res = sc.discard_convert_stage(self.nd)
        finally:
            done.set()
            t.join()
        self.assertFalse(res["ok"])
        self.assertTrue((self.st / "stream.db").is_file())


class UserStopTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.inv = _make_inv(Path(temp.name), "case")
        jobrun.write(self.inv / "investigation.json", {"name": "case"})

    def _stopped_job(self, by="automatic"):
        jid = wb._new_job(self.inv, "compact", "Compact", [], meta={"by": by, "compact": True})
        jd = self.inv / "jobs" / jid
        jobrun.modify(jd / "job.json", lambda j: j.update(status="stopped", pid=None))
        jobrun.write(jd / "yield.json", {"reason": "stopped by you"})
        return jd

    def _pass(self, *, undo=False):
        seen = []
        with mock.patch.object(wb.core, "INV_ROOT", self.inv.parent), \
                mock.patch.object(compaction, "_idle_estimate", return_value={"needs_compaction": True}), \
                mock.patch.object(sc, "interrupted_undo", return_value=undo), \
                mock.patch.object(compaction, "_compact_job",
                                  side_effect=lambda p, *a, **k: seen.append(k.get("recovery_only", False)) or {}):
            wb.compact_idle_tick(threading.Event())
        return seen

    def test_a_stop_keeps_the_case_off_automatic_passes_until_a_manual_compact(self):
        self.assertEqual(self._pass(), [False])
        self._stopped_job()
        self.assertEqual(self._pass(), [])
        self.assertEqual(self._pass(undo=True), [True])          # recovery is never skipped because of a stop
        jid = wb._new_job(self.inv, "compact", "Compact", [], meta={"by": "Compact", "compact": True})
        jobrun.modify(self.inv / "jobs" / jid / "job.json", lambda j: j.update(status="done", pid=None))
        self.assertEqual(self._pass(), [False])

    def test_conversion_is_its_own_explicit_job(self):
        spawned = []

        def spawn(jd):
            spawned.append(jd)
            jobrun.modify(jd / "job.json", lambda j: j.update(status="done", pid=None))

        with mock.patch.object(wb.jobs, "_spawn", side_effect=spawn):
            with mock.patch.object(wb.core, "inv_dir", return_value=self.inv):
                wb.start_compact("case")
                wb.start_compact("case", convert=True)
        argvs = [jobrun.read(jd / "job.json")["steps"][0]["argv"] for jd in spawned]
        self.assertNotIn("--convert", argvs[0])
        self.assertIn("--convert", argvs[1])


if __name__ == "__main__":
    unittest.main()
