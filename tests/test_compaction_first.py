"""Compaction before routine work: automatic compaction of an eligible investigation is not held back by jobs on
other investigations, an update waits for a running compaction (never longer than its bound), the compactor yields
between investigations once an update waits, a case it could not compact is not retried at every start, and routine
report regeneration leaves an investigation alone while it is compacted. Invented data only."""
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from voyager import storage_compact as sc  # noqa: E402
from voyager import updater  # noqa: E402


def _inv(root, name, job_status=None):
    p = root / name
    p.mkdir(parents=True)
    (p / "investigation.json").write_text(json.dumps({"slug": name, "name": name}), encoding="utf-8")
    if job_status:
        jd = p / "jobs" / "job-1"
        jd.mkdir(parents=True)
        (jd / "job.json").write_text(json.dumps({"id": "job-1", "kind": "entities", "status": job_status}),
                                     encoding="utf-8")
    return p


class CompactionFirst(unittest.TestCase):
    def setUp(self):
        from app.services import workbench as wb
        self.wb = wb
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        updater.holding.clear()
        self.addCleanup(updater.holding.clear)

    def _tick(self, compact):
        info = {"needs_compaction": True, "total_bytes": 100, "reclaimable_bytes_est": 50}
        with mock.patch.object(self.wb.core, "INV_ROOT", self.root), \
                mock.patch.object(self.wb.compaction, "_idle_estimate", return_value=info), \
                mock.patch.object(self.wb.compaction, "_compact_job", side_effect=compact) as comp:
            self.wb.compact_idle_tick()
        return [Path(c.args[0]).name for c in comp.call_args_list]

    def test_a_job_on_another_investigation_does_not_hold_back_compaction(self):
        _inv(self.root, "a-legacy")
        _inv(self.root, "b-working", job_status="queued")
        done = self._tick(lambda p, *_: {"failed": False, "reclaimed_bytes": 1})
        self.assertEqual(done, ["a-legacy"])        # b has a job: left alone; a is compacted anyway

    def test_an_update_that_starts_waiting_during_inspection_still_lets_one_compaction_run(self):
        _inv(self.root, "a-one")
        _inv(self.root, "b-two")
        info = {"needs_compaction": True, "total_bytes": 100, "reclaimable_bytes_est": 50}

        def inspect(p, **kw):
            updater.holding.set()                   # the update starts waiting while the pass looks at the cases
            return info
        with mock.patch.object(self.wb.core, "INV_ROOT", self.root), \
                mock.patch.object(self.wb.compaction, "_idle_estimate", side_effect=inspect), \
                mock.patch.object(self.wb.compaction, "_compact_job",
                                  side_effect=lambda p, *_: {"failed": False, "reclaimed_bytes": 1}) as comp:
            self.wb.compact_idle_tick()
        self.assertEqual(comp.call_count, 1)

    def test_a_case_whose_job_refuses_compaction_does_not_use_up_the_turn(self):
        _inv(self.root, "a-one")
        _inv(self.root, "b-two")
        info = {"needs_compaction": True, "total_bytes": 100, "reclaimable_bytes_est": 50}

        def inspect(p, **kw):
            updater.holding.set()
            return info

        def compact(p, *_):
            if Path(p).name == "a-one":
                return {"failed": True, "aborted": True, "busy": True}      # its job came under the case lock
            return {"failed": False, "reclaimed_bytes": 1}
        with mock.patch.object(self.wb.core, "INV_ROOT", self.root),                 mock.patch.object(self.wb.compaction, "_idle_estimate", side_effect=inspect),                 mock.patch.object(self.wb.compaction, "_compact_job", side_effect=compact) as comp:
            self.wb.compact_idle_tick()
        self.assertEqual([Path(c.args[0]).name for c in comp.call_args_list], ["a-one", "b-two"])

    def test_no_new_pass_starts_while_an_update_waits(self):
        _inv(self.root, "a-one")
        updater.holding.set()
        self.assertEqual(self._tick(lambda p, *_: {"failed": False, "reclaimed_bytes": 1}), [])

    def test_a_job_queued_while_the_lock_is_taken_stops_compaction_before_any_change(self):
        p = _inv(self.root, "a-legacy")
        (p / "network" / "run-1").mkdir(parents=True)
        (p / "entities").mkdir()
        with mock.patch.object(sc.network, "_legacy_net_bytes", return_value=10), \
                mock.patch.object(sc.network, "compact_network_run", side_effect=AssertionError("changed")), \
                mock.patch.object(sc.reclaim, "compact_legacy_entity_parts", side_effect=AssertionError("changed")), \
                mock.patch.object(sc.prune, "compact_mapper_db", side_effect=AssertionError("changed")):
            res = sc.compact_investigation(p, by="automatic", pre_swap_check=lambda: False)
        self.assertTrue(res["busy"])
        self.assertIsNone(sc.last_compaction(p))    # not recorded as a failure: tried again once the job is done
        self.assertFalse(sc.is_compaction_locked(p))

    def test_the_compactor_yields_between_investigations_once_an_update_waits(self):
        _inv(self.root, "a-one")
        _inv(self.root, "b-two")

        def compact(p, *_):
            updater.holding.set()                   # an update starts waiting during the first one
            return {"failed": False, "reclaimed_bytes": 1}
        self.assertEqual(len(self._tick(compact)), 1)

    def _real_tick(self, inner):
        """A tick through the real compact_investigation (which writes the outcome record); only the work inside
        is replaced. Nothing is kept in memory between ticks, as after a restart."""
        info = {"needs_compaction": True, "total_bytes": 100, "reclaimable_bytes_est": 50}
        def compact(p, *_):
            return sc.compact_investigation(p, by="automatic")

        with mock.patch.object(self.wb.core, "INV_ROOT", self.root), \
                mock.patch.object(self.wb.compaction, "_idle_estimate", return_value=info), \
                mock.patch.object(self.wb.compaction, "_compact_job", side_effect=compact), \
                mock.patch.object(sc.compact, "_compact_investigation", side_effect=inner) as comp:
            self.wb.compact_idle_tick()
        return comp.call_count

    def test_a_failed_case_is_not_retried_after_a_restart_until_it_changes(self):
        p = _inv(self.root, "a-fails")
        (p / "entities").mkdir()
        (p / "entities" / "mapper.db").write_bytes(b"x" * 64)
        failed = {"failed": True, "aborted": True, "reason": "anomaly analysis unavailable", "reclaimed_bytes": 0}
        self.assertEqual(self._real_tick(lambda inv, **kw: dict(failed)), 1)
        self.assertEqual(sc.last_compaction(p)["retry"], False)
        self.assertEqual(self._real_tick(lambda inv, **kw: dict(failed)), 0)    # unchanged: not tried again
        (p / "entities" / "mapper.db").write_bytes(b"x" * 65)                   # a job changed the case
        self.assertEqual(self._real_tick(lambda inv, **kw: dict(failed)), 1)

    def test_a_case_short_of_disk_space_is_tried_again_unchanged(self):
        _inv(self.root, "a-later")
        low = {"failed": True, "aborted": True, "reason": "not enough free disk space",
               "mapper": {"retry_later": True}}
        self.assertEqual(self._real_tick(lambda inv, **kw: dict(low)), 1)
        self.assertEqual(self._real_tick(lambda inv, **kw: dict(low)), 1)      # free space is not the case's own

    def test_a_job_queued_on_the_case_stops_its_compaction_and_waits_for_it(self):
        from voyager import jobrun
        p = _inv(self.root, "a-shared")
        jid = self.wb._new_job(p, "compact", "Compact", [], meta={"compact": True})
        check = sc.JobCheck(p / "jobs" / jid)
        self.assertTrue(check())                           # the compactor does not count itself
        jd = p / "jobs" / "job-1"
        jd.mkdir()
        jobrun.write(jd / "job.json", {"status": "queued", "runner": 123})
        with mock.patch.object(jobrun, "job_process", return_value=True) as alive:
            self.assertFalse(check())                      # the new writer at the next safe point
            alive.assert_called_once_with(123, "job-1")
        self.assertTrue(check.competing)
        # the job itself starts only once the case's compaction lock is free, and stays queued until then
        lock = sc._InvCompactLock(sc._lock_path_for(p))
        held = threading.Event()
        free = threading.Event()

        def holder():
            self.assertTrue(lock.acquire())
            held.set()
            free.wait(10)
            lock.release()
        t = threading.Thread(target=holder)
        t.start()
        held.wait(10)
        j = jobrun.Job(jd)
        said, statuses = [], []
        j.say = said.append

        def sleep(_s):
            statuses.append(json.loads((jd / "job.json").read_text(encoding="utf-8"))["status"])
            free.set()
            t.join(10)
        with mock.patch.object(jobrun.time, "sleep", sleep):
            j._wait_for_compaction()
        self.assertEqual(statuses, ["queued"])
        self.assertEqual(len(said), 1)
        self.assertFalse(sc.is_compaction_locked(p))

    def test_page_handlers_do_not_regenerate_reports_before_compaction_had_its_turn(self):
        self.wb.COMPACT_FIRST.clear()
        self.addCleanup(self.wb.COMPACT_FIRST.set)
        with mock.patch.object(self.wb.reports, "refresh_report", side_effect=AssertionError("regenerated")):
            self.assertFalse(self.wb.refresh_report_async("a-case"))

    def test_routine_report_regeneration_waits_for_a_running_compaction(self):
        p = _inv(self.root, "a-compacting")
        with mock.patch.object(self.wb.core, "inv_dir", return_value=p), \
                mock.patch.object(self.wb.entities, "_has_report_input", return_value=True), \
                mock.patch.object(sc, "is_compaction_locked", return_value=True), \
                mock.patch.object(self.wb.reports, "_report_is_valid_current", side_effect=AssertionError("looked")):
            self.assertIsNone(self.wb.refresh_report("a-compacting", include_creds=False))


class LegacyRunReport(unittest.TestCase):
    def test_an_old_run_whose_report_page_must_be_rebuilt_does_not_stop_compaction(self):
        from tests import test_storage_compact as tsc
        with tempfile.TemporaryDirectory() as d:
            nd = Path(d, "case", "network", "run-1")
            nd.mkdir(parents=True)
            tsc._make_valid_net_derived(nd)
            (nd / "report.html").unlink()
            (nd / "analysis.json").write_text(json.dumps({"units": []}), encoding="utf-8")   # an old run
            res = sc.compact_network_run(nd, log=lambda m: None)     # raised AttributeError before
            self.assertIn("bytes_after", res)


if __name__ == "__main__":
    unittest.main()


def test_idle_skips_low_or_unknown_space_without_scanning_and_explains_why(tmp_path, monkeypatch):
    import sqlite3
    from contextlib import closing
    from app.services import workbench as wb
    monkeypatch.setattr(wb.core, "INV_ROOT", tmp_path)
    small = _inv(tmp_path, "small")
    (small / "entities").mkdir()
    with closing(sqlite3.connect(small / "entities/mapper.db")) as con, con:
        con.execute("CREATE TABLE kind_ex(run, tag, sig)")
        con.executemany("INSERT INTO kind_ex VALUES (1, 1, 1)", [()] * 500)
    bad = _inv(tmp_path, "bad")
    (bad / "entities").mkdir()
    (bad / "entities/mapper.db").write_bytes(b"not a database" * 40)
    compact = mock.Mock(return_value={"busy": True})
    monkeypatch.setattr(wb.compaction, "_compact_job", compact)
    with mock.patch.object(sc, "inspect_investigation", wraps=sc.inspect_investigation) as heavy:
        wb.compact_idle_tick()
        assert not compact.called and not heavy.called
    assert "64 MiB" in wb.storage_info("small", summary=True)["auto_compact_skip"]
    assert "Compact to prune rows" in wb.storage_info("small", summary=True)["auto_compact_skip"]
    assert "unknown" in wb.storage_info("bad", summary=True)["auto_compact_skip"]


def test_idle_counts_only_returnable_pages_and_respects_disk_reserve(tmp_path, monkeypatch):
    import sqlite3
    from contextlib import closing
    from app.services.workbench import compaction
    ed = tmp_path / "entities"
    ed.mkdir()
    with closing(sqlite3.connect(ed / "mapper.db")) as con, con:
        con.execute("PRAGMA auto_vacuum=INCREMENTAL")
        con.execute("CREATE TABLE spare(payload)")
        con.execute("INSERT INTO spare VALUES (zeroblob(67108864))")
        con.execute("DROP TABLE spare")
        expected = con.execute("PRAGMA freelist_count").fetchone()[0] * con.execute("PRAGMA page_size").fetchone()[0]
    room = mock.Mock(free=sc.FREE_RESERVE + sc.ROUND_MIN)
    monkeypatch.setattr(compaction.shutil, "disk_usage", lambda p: room)
    assert compaction._idle_estimate(tmp_path)["reclaimable_bytes_est"] == expected >= 64 * 2**20
    room.free -= 1
    assert "not enough disk" in compaction._idle_estimate(tmp_path)["skip"]
