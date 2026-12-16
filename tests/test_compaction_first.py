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
        with mock.patch.object(self.wb, "INV_ROOT", self.root), \
                mock.patch.object(sc, "inspect_investigation", return_value=info), \
                mock.patch.object(sc, "compact_investigation", side_effect=compact) as comp:
            self.wb.compact_idle_tick()
        return [Path(c.args[0]).name for c in comp.call_args_list]

    def test_a_job_on_another_investigation_does_not_hold_back_compaction(self):
        _inv(self.root, "a-legacy")
        _inv(self.root, "b-working", job_status="queued")
        done = self._tick(lambda p, **kw: {"failed": False, "reclaimed_bytes": 1})
        self.assertEqual(done, ["a-legacy"])        # b has a job: left alone; a is compacted anyway

    def test_an_update_that_starts_waiting_during_inspection_still_lets_one_compaction_run(self):
        _inv(self.root, "a-one")
        _inv(self.root, "b-two")
        info = {"needs_compaction": True, "total_bytes": 100, "reclaimable_bytes_est": 50}

        def inspect(p, **kw):
            updater.holding.set()                   # the update starts waiting while the pass looks at the cases
            return info
        with mock.patch.object(self.wb, "INV_ROOT", self.root), \
                mock.patch.object(sc, "inspect_investigation", side_effect=inspect), \
                mock.patch.object(sc, "compact_investigation",
                                  side_effect=lambda p, **kw: {"failed": False, "reclaimed_bytes": 1}) as comp:
            self.wb.compact_idle_tick()
        self.assertEqual(comp.call_count, 1)

    def test_a_case_whose_job_refuses_compaction_does_not_use_up_the_turn(self):
        _inv(self.root, "a-one")
        _inv(self.root, "b-two")
        info = {"needs_compaction": True, "total_bytes": 100, "reclaimable_bytes_est": 50}

        def inspect(p, **kw):
            updater.holding.set()
            return info

        def compact(p, **kw):
            if Path(p).name == "a-one":
                return {"failed": True, "aborted": True, "busy": True}      # its job came under the case lock
            return {"failed": False, "reclaimed_bytes": 1}
        with mock.patch.object(self.wb, "INV_ROOT", self.root),                 mock.patch.object(sc, "inspect_investigation", side_effect=inspect),                 mock.patch.object(sc, "compact_investigation", side_effect=compact) as comp:
            self.wb.compact_idle_tick()
        self.assertEqual([Path(c.args[0]).name for c in comp.call_args_list], ["a-one", "b-two"])

    def test_no_new_pass_starts_while_an_update_waits(self):
        _inv(self.root, "a-one")
        updater.holding.set()
        self.assertEqual(self._tick(lambda p, **kw: {"failed": False, "reclaimed_bytes": 1}), [])

    def test_a_job_queued_while_the_lock_is_taken_stops_compaction_before_any_change(self):
        p = _inv(self.root, "a-legacy")
        (p / "network" / "run-1").mkdir(parents=True)
        (p / "entities").mkdir()
        with mock.patch.object(sc, "_legacy_net_bytes", return_value=10), \
                mock.patch.object(sc, "compact_network_run", side_effect=AssertionError("changed")), \
                mock.patch.object(sc, "compact_legacy_entity_parts", side_effect=AssertionError("changed")), \
                mock.patch.object(sc, "compact_mapper_db", side_effect=AssertionError("changed")):
            res = sc.compact_investigation(p, by="automatic", pre_swap_check=lambda: False)
        self.assertTrue(res["busy"])
        self.assertIsNone(sc.last_compaction(p))    # not recorded as a failure: tried again once the job is done
        self.assertFalse(sc.is_compaction_locked(p))

    def test_the_compactor_yields_between_investigations_once_an_update_waits(self):
        _inv(self.root, "a-one")
        _inv(self.root, "b-two")

        def compact(p, **kw):
            updater.holding.set()                   # an update starts waiting during the first one
            return {"failed": False, "reclaimed_bytes": 1}
        self.assertEqual(len(self._tick(compact)), 1)

    def _real_tick(self, inner):
        """A tick through the real compact_investigation (which writes the outcome record); only the work inside
        is replaced. Nothing is kept in memory between ticks, as after a restart."""
        info = {"needs_compaction": True, "total_bytes": 100, "reclaimable_bytes_est": 50}
        with mock.patch.object(self.wb, "INV_ROOT", self.root), \
                mock.patch.object(sc, "inspect_investigation", return_value=info), \
                mock.patch.object(sc, "_compact_investigation", side_effect=inner) as comp:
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
        import jobrun
        p = _inv(self.root, "a-shared", job_status="queued")
        jd = p / "jobs" / "job-1"
        checks, busy = [], [False]

        def inner(inv, **kw):
            busy[0] = True                          # the job is queued mid-pass
            checks.append(kw["pre_swap_check"]())   # the compactor's safe-point check sees it and stops
            return {"failed": True, "aborted": True, "reason": "returning space aborted or deferred"}
        info = {"needs_compaction": True, "total_bytes": 100, "reclaimable_bytes_est": 50}
        with mock.patch.object(self.wb, "INV_ROOT", self.root), \
                mock.patch.object(sc, "inspect_investigation", return_value=info), \
                mock.patch.object(self.wb, "_inv_busy", lambda d: busy[0]), \
                mock.patch.object(sc, "_compact_investigation", side_effect=inner):
            self.wb.compact_idle_tick()
        self.assertEqual(checks, [False])
        self.assertTrue(sc.last_compaction(p)["retry"])      # interrupted: tried again once the job is done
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
        with mock.patch.object(self.wb, "refresh_report", side_effect=AssertionError("regenerated")):
            self.assertFalse(self.wb.refresh_report_async("a-case"))

    def test_routine_report_regeneration_waits_for_a_running_compaction(self):
        p = _inv(self.root, "a-compacting")
        with mock.patch.object(self.wb, "inv_dir", return_value=p), \
                mock.patch.object(self.wb, "_has_report_input", return_value=True), \
                mock.patch.object(sc, "is_compaction_locked", return_value=True), \
                mock.patch.object(self.wb, "_report_is_valid_current", side_effect=AssertionError("looked")):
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


class UpdateWaitsForCompaction(unittest.TestCase):
    def setUp(self):
        self.addCleanup(setattr, updater, "hold_hook", updater.hold_hook)
        self.addCleanup(updater.holding.clear)
        self.mode = ["apply"]
        p = mock.patch("voyager.voyager_settings.load", lambda: {"auto_update": self.mode[0], "update_interval": 30})
        p.start()
        self.addCleanup(p.stop)

    def test_an_update_waits_while_compaction_runs_and_then_goes_ahead(self):
        looks = iter([True, True, False])
        seen = []
        updater.hold_hook = lambda: next(looks)
        with mock.patch.object(updater, "HOLD_POLL", 0), mock.patch.object(updater.time, "sleep",
                                                                           lambda s: seen.append(updater.holding.is_set())):
            self.assertTrue(updater._wait_for_hold(lambda m: None))
        self.assertEqual(seen, [True, True])        # the compactor saw the waiting update
        self.assertTrue(updater.holding.is_set())   # and nothing starts between here and the restart

    def test_turning_updates_off_while_one_waits_is_obeyed(self):
        looks = iter([True, True, True])

        def hook():
            busy = next(looks)
            self.mode[0] = "off"                    # the owner changes the setting during the wait
            return busy
        updater.hold_hook = hook
        applied, sleeps = [], []

        class Done(BaseException):
            pass

        def sleep(s):
            sleeps.append(s)
            if s >= 300:                            # the loop went back to its interval: the pass is over
                raise Done
        with mock.patch.object(updater, "HOLD_POLL", 0), mock.patch.object(updater.time, "sleep", sleep), \
                mock.patch.object(updater, "check", lambda: 1), \
                mock.patch.object(updater, "status", dict(updater.status, blocked=False)), \
                mock.patch.object(updater, "apply", lambda log: applied.append(1) or True):
            with self.assertRaises(Done):
                updater.loop(lambda: applied.append("restart"), lambda m: None, "apply", 30)
        self.assertEqual(applied, [])               # off before applying: nothing applied, no restart
        self.assertFalse(updater.holding.is_set())

    def test_an_update_never_waits_past_its_bound(self):
        updater.hold_hook = lambda: True
        clock = iter(range(0, 10 ** 6, 1000))
        with mock.patch.object(updater, "HOLD_POLL", 0), mock.patch.object(updater.time, "sleep", lambda s: None), \
                mock.patch.object(updater.time, "monotonic", lambda: next(clock)), \
                mock.patch.object(updater, "HOLD_MAX", 5000):
            self.assertTrue(updater._wait_for_hold(lambda m: None))   # a stuck compaction does not starve updates

    def test_the_loop_checks_github_then_waits_before_applying(self):
        order = []
        updater.hold_hook = lambda: order.append("hold") or False
        sleeps = []

        def sleep(_s):
            sleeps.append(_s)
            if len(sleeps) > 3:                 # the loop must return after its restart, never spin
                raise AssertionError(f"loop kept going: {order}")
        with mock.patch.object(updater, "check", lambda: order.append("check") or 1), \
                mock.patch.object(updater, "apply", lambda log: order.append("apply") or True), \
                mock.patch.object(updater.time, "sleep", sleep), \
                mock.patch.object(updater, "status", dict(updater.status, blocked=False)):
            updater.loop(lambda: order.append("restart"), lambda m: None, "apply", 30)
        self.assertEqual(order, ["check", "hold", "apply", "restart"])


if __name__ == "__main__":
    unittest.main()
