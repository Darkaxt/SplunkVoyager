"""Extend to now: a finished search (entity or streamed network run) is brought up to one end time fixed when the
owner asks, by pulling only the newer interval [where its verified coverage ends, that fixed end). Existing results,
the original start, settings and search membership are kept; a stopped extension resumes its own recorded interval
(no gap, no overlap, no new end); coverage advances only after success; searching again remakes each slice on its
own bounds; the page shows the absolute coverage apart from the configured "now". Synthetic data only, no Splunk.
Invented values only."""
import argparse
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from app.services import workbench as wb
from tests.test_extend_range import (T_DEC01, T_DEC05, T_DEC15, T_NOV01, T_OCT15, _exec_args, _FakeSplunk,
                                     _sample_events, _seed_args)
from voyager import pivot_graph as pg
from voyager import splunk_export

IP, USER = "198.51.100.41", "alice.example"


def _later(cdir, latest=None, iocs=()):
    a = _exec_args(cdir, iocs=iocs)
    a.latest = str(latest) if latest is not None else None
    return a


def _ended(inv, jid):
    """The job the test started (its process is never spawned) as it is once it stopped with an error."""
    p = inv / "jobs" / jid / "job.json"
    j = json.loads(p.read_text(encoding="utf-8"))
    j["status"] = "failed"
    p.write_text(json.dumps(j), encoding="utf-8")


def _inv(tmp, name="inv-now"):
    invs = Path(tmp) / "invs"
    inv = invs / name
    inv.mkdir(parents=True)
    (inv / "investigation.json").write_text(json.dumps({"id": name, "name": "Now", "earliest": "-30d",
                                                        "latest": "now"}), encoding="utf-8")
    return invs, inv, inv / "entities"


class EntityExtendToNowTests(unittest.TestCase):
    def test_only_the_newer_interval_is_pulled_once_with_the_team_and_settings_kept(self):
        with tempfile.TemporaryDirectory() as tmp:
            ed = Path(tmp) / "entities"
            fake = _FakeSplunk(_sample_events())
            with mock.patch.object(pg, "run_export", side_effect=fake):
                pg.cmd_seeds(_seed_args(ed, [IP, USER], T_NOV01, T_DEC01, max_events=777))
                case0 = pg.case_load(ed)
                prim = case0["seeds"][0]["group"]
                prim_def = dict(case0["groups"][prim]["search"])
                fake.calls.clear()
                pg.cmd_extend(_later(ed, T_DEC15, iocs=[IP]))      # naming one value extends its whole search

            self.assertTrue(fake.calls)
            for c in fake.calls:
                self.assertEqual((c["lo"], c["hi"]), (T_DEC01, T_DEC15), c)
            case1 = pg.case_load(ed)
            by_v = {s["value"]: s for s in case1["seeds"]}
            eg = by_v[IP]["extra_groups"][0]
            self.assertEqual(eg["direction"], "later")
            g = case1["groups"][eg["group"]]
            self.assertEqual(g["values"], [IP, USER])                        # one slice for the whole search
            self.assertEqual({k: v for k, v in g["search"].items() if k not in ("earliest", "latest")},
                             {k: v for k, v in prim_def.items() if k not in ("earliest", "latest")})
            self.assertEqual(case1["groups"][prim]["search"], prim_def)      # the original search is untouched
            for v in (IP, USER):
                self.assertEqual(pg.search_bounds(ed, case1, by_v[v]), [T_NOV01, T_DEC15])
                self.assertEqual(by_v[v]["search"]["latest"], T_DEC15)
                self.assertEqual(by_v[v]["latest"], str(T_DEC15))         # an absolute end, not a moving label
            # the event exactly on Dec 1 00:00Z is counted once (in the newer slice only)
            s1 = pg.seed_stage1(ed, by_v[IP])
            self.assertEqual(s1[("net", "fw:traffic")]["bins"].get(T_DEC01), 1)
            self.assertEqual(s1[("net", "fw:traffic")]["count"], 5)

            fake.calls.clear()
            with mock.patch.object(pg, "run_export", side_effect=fake):
                pg.cmd_extend(_later(ed, T_DEC05))                   # already covered: nothing is queried
                pg.cmd_extend(_later(ed, T_DEC15))
            self.assertEqual(fake.calls, [])

    def test_a_stopped_extension_resumes_its_own_interval_and_coverage_moves_only_after_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            ed = Path(tmp) / "entities"
            fail = {"on": True}
            fake = _FakeSplunk(_sample_events(), fail_if=lambda r: fail["on"] and not r["stage1"] and r["lo"] == T_DEC01)
            with mock.patch.object(pg, "run_export", side_effect=fake):
                pg.cmd_seeds(_seed_args(ed, [IP], T_NOV01, T_DEC01))
                with self.assertRaises(SystemExit) as cm:
                    pg.cmd_extend(_later(ed, T_DEC15))
            self.assertEqual(cm.exception.code, 1)
            case1 = pg.case_load(ed)
            sd = case1["seeds"][0]
            gid = sd["extra_groups"][0]["group"]
            self.assertEqual(pg.search_bounds(ed, case1, sd), [T_NOV01, T_DEC01])   # not advanced
            self.assertEqual(sd["search"]["latest"], T_DEC01)
            info = wb.extend_info(ed)
            self.assertEqual([(p["earliest"], p["latest"], p["direction"]) for p in info["pending"]],
                             [(T_DEC01, T_DEC15, "later")])

            # a later end, or an earlier start, is refused while that interval is unfinished
            fake.calls.clear()
            with mock.patch.object(pg, "run_export", side_effect=fake):
                pg.cmd_extend(_later(ed, T_DEC15 + 86400))
                pg.cmd_extend(_exec_args(ed, earliest=T_OCT15))
            self.assertEqual(fake.calls, [])
            self.assertIn("unfinished", pg.case_load(ed)["extend_skipped"][IP])

            # resume (a restart: nothing but case.json) pulls the same recorded interval, stage 1 kept
            fail["on"] = False
            fake.calls.clear()
            with mock.patch.object(pg, "run_export", side_effect=fake):
                pg.cmd_extend(_later(ed))
            self.assertTrue(fake.calls)
            self.assertFalse(any(c["stage1"] for c in fake.calls))
            self.assertTrue(all((c["lo"], c["hi"]) == (T_DEC01, T_DEC15) for c in fake.calls))
            case2 = pg.case_load(ed)
            sd2 = case2["seeds"][0]
            self.assertEqual([e["group"] for e in sd2["extra_groups"]], [gid])
            self.assertEqual(pg.search_bounds(ed, case2, sd2), [T_NOV01, T_DEC15])
            self.assertIsNone(wb.extend_info(ed, case2)["pending"])

    def test_earlier_and_newer_extensions_join_and_recreate_remakes_each_slice(self):
        with tempfile.TemporaryDirectory() as tmp:
            ed = Path(tmp) / "entities"
            fake = _FakeSplunk(_sample_events())
            with mock.patch.object(pg, "run_export", side_effect=fake):
                pg.cmd_seeds(_seed_args(ed, [IP], T_NOV01 + 86400 * 14, T_DEC05, max_events=10))
                pg.cmd_extend(_exec_args(ed, earliest=T_NOV01))
                pg.cmd_extend(_later(ed, T_DEC15))
            case1 = pg.case_load(ed)
            sd = case1["seeds"][0]
            self.assertEqual(pg.search_bounds(ed, case1, sd), [T_NOV01, T_DEC15])
            before = pg.seed_stage1(ed, sd)[("net", "fw:traffic")]["count"]

            fake.calls.clear()
            with mock.patch.object(pg, "run_export", side_effect=fake):
                pg.cmd_recreate(argparse.Namespace(**{**vars(_exec_args(ed)), "iocs": [IP]}))
            s1_calls = sorted((c["lo"], c["hi"]) for c in fake.calls if c["stage1"])
            self.assertEqual(s1_calls, [(T_NOV01, T_NOV01 + 86400 * 14), (T_NOV01 + 86400 * 14, T_DEC05),
                                        (T_DEC05, T_DEC15)])                 # each slice on its own bounds
            case2 = pg.case_load(ed)
            sd2 = case2["seeds"][0]
            self.assertEqual(pg.search_bounds(ed, case2, sd2), [T_NOV01, T_DEC15])
            self.assertEqual(pg.seed_stage1(ed, sd2)[("net", "fw:traffic")]["count"], before)
            for g in case2["groups"].values():
                self.assertEqual(g["search"]["max_events"], 10)

    def test_recreate_waits_for_an_unfinished_newer_slice(self):
        with tempfile.TemporaryDirectory() as tmp:
            ed = Path(tmp) / "entities"
            fake = _FakeSplunk(_sample_events(), fail_if=lambda r: not r["stage1"] and r["lo"] == T_DEC01)
            with mock.patch.object(pg, "run_export", side_effect=fake):
                pg.cmd_seeds(_seed_args(ed, [IP], T_NOV01, T_DEC01))
                with self.assertRaises(SystemExit):
                    pg.cmd_extend(_later(ed, T_DEC15))
                fake.calls.clear()
                pg.cmd_recreate(argparse.Namespace(**{**vars(_exec_args(ed)), "iocs": [IP]}))
            self.assertEqual(fake.calls, [])
            self.assertIn(IP, pg.case_load(ed).get("recreate_skipped") or {})


class WorkbenchExtendToNowTests(unittest.TestCase):
    def test_one_fixed_end_per_action_and_a_resume_keeps_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            invs, inv, ed = _inv(tmp)
            fail = {"on": True}
            fake = _FakeSplunk(_sample_events(), fail_if=lambda r: fail["on"] and not r["stage1"] and r["lo"] == T_DEC01)
            with mock.patch.object(pg, "run_export", side_effect=fake):
                pg.cmd_seeds(_seed_args(ed, [IP], T_NOV01, T_DEC01))
            spawned = []
            with mock.patch.object(wb.core, "INV_ROOT", invs), \
                 mock.patch.object(wb.core, "_common_export_args", return_value=[]), \
                 mock.patch.object(wb.jobs, "_spawn", side_effect=spawned.append), \
                 mock.patch.object(wb.time, "time", return_value=T_DEC15 + 0.7):
                jid = wb.extend_entities("inv-now", to_now=True)
            steps = json.loads((inv / "jobs" / jid / "job.json").read_text(encoding="utf-8"))["steps"]
            self.assertEqual(steps[-1]["name"], "Incident report")          # the report is written again locally
            argv = steps[0]["argv"]
            self.assertEqual(argv[argv.index("--latest") + 1], str(T_DEC15))
            self.assertNotIn("--earliest", argv)
            with mock.patch.object(pg, "run_export", side_effect=fake), self.assertRaises(SystemExit):
                pg.cmd_extend(_later(ed, T_DEC15))
            _ended(inv, jid)

            # the clock moved on: a new "Extend to now" is refused while that interval is unfinished, and
            # Finish resumes it with the end it recorded
            with mock.patch.object(wb.core, "INV_ROOT", invs), \
                 mock.patch.object(wb.core, "_common_export_args", return_value=[]), \
                 mock.patch.object(wb.jobs, "_spawn", side_effect=spawned.append), \
                 mock.patch.object(wb.time, "time", return_value=T_DEC15 + 9 * 86400):
                n_jobs = len(spawned)
                with self.assertRaises(RuntimeError) as cm:
                    wb.extend_entities("inv-now", to_now=True)
                self.assertIn("Finish", str(cm.exception))
                self.assertEqual(len(spawned), n_jobs)
                jid2 = wb.extend_entities("inv-now")
                page = wb.get_investigation("inv-now")
            argv2 = json.loads((inv / "jobs" / jid2 / "job.json").read_text(encoding="utf-8"))["steps"][0]["argv"]
            self.assertNotIn("--latest", argv2)
            self.assertIn("extend", argv2)
            seed = page["entities"]["seeds"][0]
            self.assertEqual(seed["covered"], [T_NOV01, T_DEC01])          # absolute, not "now"
            self.assertEqual(page["entities"]["extend"]["pending"][0]["direction"], "later")

    def test_network_run_extends_to_one_fixed_end_and_resumes_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            invs, inv, _ed = _inv(tmp, "inv-net-now")
            jid = "network-20261201-010101"
            nd = inv / "network" / jid
            pull = nd / "pull"
            pull.mkdir(parents=True)
            (inv / "jobs" / jid).mkdir(parents=True)
            (inv / "jobs" / jid / "job.json").write_text(json.dumps({
                "id": jid, "kind": "network", "title": "Shop", "status": "done", "steps": [],
                "meta": {"base": "index=web", "chunk": "1d", "earliest": "-30d", "latest": "now"}}), encoding="utf-8")
            (nd / "query.spl").write_text("index=web", encoding="utf-8")
            (nd / "stream.db").write_bytes(b"")
            orig = [{"n": 1, "earliest": T_NOV01 + 86400 * 15, "latest": T_DEC01, "state": "done"},
                    {"n": 2, "earliest": T_NOV01, "latest": T_NOV01 + 86400 * 15, "state": "done"}]
            (pull / "manifest.json").write_text(json.dumps({"query": "index=web", "earliest": T_NOV01,
                                                            "latest": T_DEC01, "chunk": "1d", "windows": orig}),
                                                encoding="utf-8")
            spawned = []
            with mock.patch.object(wb.core, "INV_ROOT", invs), \
                 mock.patch.object(wb.core, "_common_export_args", return_value=[]), \
                 mock.patch.object(wb.jobs, "_spawn", side_effect=spawned.append), \
                 mock.patch.object(wb.time, "time", return_value=T_DEC05 + 0.4):
                j2 = wb.extend_network("inv-net-now", jid, to_now=True)
            m = json.loads((pull / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(m["windows"][:2], orig)
            added = m["windows"][2:]
            self.assertEqual([(w["earliest"], w["latest"]) for w in added],
                             [(T_DEC01 + 86400 * i, T_DEC01 + 86400 * (i + 1)) for i in range(4)])  # oldest first
            self.assertEqual((m["earliest"], m["latest"]), (T_NOV01, T_DEC01))     # not advanced yet
            steps = json.loads((inv / "jobs" / j2 / "job.json").read_text(encoding="utf-8"))["steps"]
            self.assertEqual(steps[-1]["name"], "Incident report")
            argv = steps[0]["argv"]
            self.assertIn(f"--earliest={T_DEC01}", argv)
            self.assertIn(f"--latest={T_DEC05}", argv)
            _ended(inv, j2)

            # a later "now" while those windows are unfinished is refused; Finish resumes the recorded end
            with mock.patch.object(wb.core, "INV_ROOT", invs), \
                 mock.patch.object(wb.core, "_common_export_args", return_value=[]), \
                 mock.patch.object(wb.jobs, "_spawn", side_effect=spawned.append), \
                 mock.patch.object(wb.time, "time", return_value=T_DEC15):
                with self.assertRaises(RuntimeError):
                    wb.extend_network("inv-net-now", jid, to_now=True)
                j3 = wb.extend_network("inv-net-now", jid)
                page = wb.get_investigation("inv-net-now")
            argv3 = json.loads((inv / "jobs" / j3 / "job.json").read_text(encoding="utf-8"))["steps"][0]["argv"]
            self.assertIn(f"--latest={T_DEC05}", argv3)
            self.assertEqual(len(json.loads((pull / "manifest.json").read_text(encoding="utf-8"))["windows"]), 6)
            n = page["network"][0]
            self.assertEqual((n["extend_pending"]["earliest"], n["extend_pending"]["latest"],
                              n["extend_pending"]["direction"]), (T_DEC01, T_DEC05, "later"))
            self.assertEqual(n["range"], [T_NOV01, T_DEC01])
            with self.assertRaises(RuntimeError):                              # no earlier start meanwhile
                splunk_export.extend_manifest_backwards(pull, earliest=str(T_OCT15))

            m2 = json.loads((pull / "manifest.json").read_text(encoding="utf-8"))
            for w in m2["windows"]:
                w["state"] = "done"
            (pull / "manifest.json").write_text(json.dumps(m2), encoding="utf-8")
            self.assertTrue(splunk_export.finalize_backfill(pull))
            m3 = json.loads((pull / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual((m3["earliest"], m3["latest"]), (T_NOV01, T_DEC05))
            self.assertIsNone(splunk_export.pending_backfill_state(pull))

    def test_extend_to_now_never_runs_an_unfinished_earlier_backfill_instead(self):
        with tempfile.TemporaryDirectory() as tmp:
            invs, inv, ed = _inv(tmp)
            fake = _FakeSplunk(_sample_events(), fail_if=lambda r: not r["stage1"] and r["lo"] == T_NOV01)
            with mock.patch.object(pg, "run_export", side_effect=fake):
                pg.cmd_seeds(_seed_args(ed, [IP], T_DEC01, T_DEC15))
                with self.assertRaises(SystemExit):
                    pg.cmd_extend(_exec_args(ed, earliest=T_NOV01))
            spawned = []
            with mock.patch.object(wb.core, "INV_ROOT", invs), \
                 mock.patch.object(wb.core, "_common_export_args", return_value=[]), \
                 mock.patch.object(wb.jobs, "_spawn", side_effect=spawned.append):
                with self.assertRaises(RuntimeError) as cm:
                    wb.extend_entities("inv-now", to_now=True)
            self.assertIn("earlier", str(cm.exception))
            self.assertEqual(spawned, [])
            self.assertFalse((inv / "jobs").is_dir() and any((inv / "jobs").iterdir()))

    def test_the_page_offers_extend_to_now_and_shows_absolute_coverage(self):
        root = Path(__file__).resolve().parent.parent
        js = "\n".join((root / "app" / "static" / "js" / f).read_text(encoding="utf-8")
                       for f in ("workbench_inv.js", "workbench_inv_findings.js"))
        tpl = (root / "app" / "templates" / "investigation.html").read_text(encoding="utf-8")
        self.assertIn('id="em-extend-now"', tpl)
        self.assertIn("data-ext-net-now", js)
        self.assertIn("to_now: true", js)
        self.assertIn("rcRange(s.covered)", js)
        self.assertIn("$('#em-extend-now').disabled", js)            # not offered while an extension is unfinished


def _manifest(pull, windows, pb, earliest=T_NOV01, latest=T_DEC01):
    pull.mkdir(parents=True, exist_ok=True)
    (pull / "manifest.json").write_text(json.dumps({"query": "index=web", "earliest": earliest, "latest": latest,
                                                    "chunk": "1d", "windows": windows, "pending_backfill": pb}),
                                        encoding="utf-8")


def _w(n, lo, hi, state="done"):
    return {"n": n, "earliest": lo, "latest": hi, "state": state, "sid": None, "attempts": 0, "records": 0,
            "file": None, "notes": []}


ORIG = [_w(1, T_NOV01, T_DEC01)]
D = 86400


class NetworkPendingIntegrityTests(unittest.TestCase):
    """A pending extension advances coverage only when every window it planned is there, done, and together they
    cover its interval without a hole; otherwise it stays pending and Finish plans only the missing part."""

    def check(self, pb, present, lo_hi_after_finish):
        with tempfile.TemporaryDirectory() as tmp:
            pull = Path(tmp) / "pull"
            _manifest(pull, ORIG + present, pb)
            st = splunk_export.pending_backfill_state(pull)
            self.assertIsNotNone(st)
            self.assertGreaterEqual(st["remaining"], 1)
            self.assertFalse(splunk_export.finalize_backfill(pull))
            m = json.loads((pull / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual((m["earliest"], m["latest"]), (T_NOV01, T_DEC01))
            self.assertIn("pending_backfill", m)

            res = splunk_export.extend_manifest_backwards(pull)               # Finish
            self.assertTrue(res["resumed"])
            m2 = json.loads((pull / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(m2["windows"][:1 + len(present)], ORIG + present)  # nothing already there is rewritten
            new = m2["windows"][1 + len(present):]
            self.assertTrue(new)
            self.assertTrue(all(w["state"] == "pending" for w in new))
            self.assertTrue(all(pb["earliest"] <= w["earliest"] < w["latest"] <= pb["latest"] for w in new))
            self.assertEqual(sorted(m2["pending_backfill"]["window_ns"]),
                             sorted([w["n"] for w in present] + [w["n"] for w in new]))
            # a second Finish adds nothing
            splunk_export.extend_manifest_backwards(pull)
            self.assertEqual(len(json.loads((pull / "manifest.json").read_text(encoding="utf-8"))["windows"]),
                             len(m2["windows"]))
            for w in m2["windows"]:
                w["state"] = "done"
            (pull / "manifest.json").write_text(json.dumps(m2), encoding="utf-8")
            self.assertTrue(splunk_export.finalize_backfill(pull))
            m3 = json.loads((pull / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual((m3["earliest"], m3["latest"]), lo_hi_after_finish)

    def test_a_missing_newer_window_keeps_it_pending(self):
        self.check({"earliest": T_DEC01, "latest": T_DEC01 + 2 * D, "window_ns": [2, 3], "direction": "later"},
                   [_w(2, T_DEC01, T_DEC01 + D)], (T_NOV01, T_DEC01 + 2 * D))

    def test_a_missing_earlier_window_keeps_it_pending(self):
        self.check({"earliest": T_OCT15, "latest": T_NOV01, "window_ns": [2, 3]},
                   [_w(2, T_NOV01 - D, T_NOV01)], (T_OCT15, T_DEC01))

    def test_a_hole_between_present_windows_keeps_it_pending(self):
        self.check({"earliest": T_DEC01, "latest": T_DEC01 + 3 * D, "window_ns": [2, 3], "direction": "later"},
                   [_w(2, T_DEC01, T_DEC01 + D), _w(3, T_DEC01 + 2 * D, T_DEC01 + 3 * D)],
                   (T_NOV01, T_DEC01 + 3 * D))

    def test_an_extension_with_no_window_ids_stays_pending(self):
        self.check({"earliest": T_DEC01, "latest": T_DEC01 + 2 * D, "window_ns": [], "direction": "later"},
                   [], (T_NOV01, T_DEC01 + 2 * D))

    def test_a_window_outside_the_interval_never_takes_finish_past_its_end(self):
        self.check({"earliest": T_DEC01, "latest": T_DEC01 + 2 * D, "window_ns": [2, 3], "direction": "later"},
                   [_w(2, T_DEC01, T_DEC01 + D), _w(3, T_DEC01 + 5 * D, T_DEC01 + 6 * D)],
                   (T_NOV01, T_DEC01 + 2 * D))


if __name__ == "__main__":
    unittest.main()


class NetworkExtendKeepsTheRunsEndpointTests(unittest.TestCase):
    """An extension pulls from the run's own endpoint: a rebuild's saved binding, else the run's recorded stream
    command; changed settings never move it elsewhere (and never break the run's next rebuild)."""

    def _run(self, tmp, job_extra):
        invs, inv, _ed = _inv(tmp, "inv-net-pin")
        jid = "network-20261201-020202"
        nd = inv / "network" / jid
        (nd / "pull").mkdir(parents=True)
        (inv / "jobs" / jid).mkdir(parents=True)
        job = {"id": jid, "kind": "network", "title": "Shop", "status": "done", "steps": [],
               "meta": {"base": "index=web", "chunk": "1d"}}
        for k, v in job_extra.items():
            job[k] = {**job.get(k, {}), **v} if isinstance(v, dict) else v
        (inv / "jobs" / jid / "job.json").write_text(json.dumps(job), encoding="utf-8")
        (nd / "query.spl").write_text("index=web", encoding="utf-8")
        (nd / "stream.db").write_bytes(b"")
        (nd / "pull" / "manifest.json").write_text(json.dumps({
            "query": "index=web", "app": "example", "earliest": T_NOV01, "latest": T_DEC01, "chunk": "1d",
            "windows": [{"n": 1, "earliest": T_NOV01, "latest": T_DEC01, "state": "done"}]}), encoding="utf-8")
        moved = ["--base", "https://other.example.com", "--locale", "fr-FR", "--max-jobs", "4", "--app", "moved"]
        with mock.patch.object(wb.core, "INV_ROOT", invs), \
             mock.patch.object(wb.core, "_common_export_args", return_value=moved), \
             mock.patch.object(wb.jobs, "_spawn"), \
             mock.patch.object(wb.time, "time", return_value=T_DEC05):
            j2 = wb.extend_network("inv-net-pin", jid, to_now=True)
        return json.loads((inv / "jobs" / j2 / "job.json").read_text(encoding="utf-8"))["steps"][0]["argv"]

    def test_a_rebuilt_export_era_run_extends_with_its_binding(self):
        from voyager import rebuild

        binding = {"base": "https://splunk.example.com", "locale": "en-US", "app": "example", "max_jobs": 2,
                   "poll": 15, "quota_mb": 0}
        with tempfile.TemporaryDirectory() as tmp:
            argv = self._run(tmp, {"meta": {"rebuild_transport": binding}})
        self.assertNotIn("https://other.example.com", argv)
        self.assertEqual({**rebuild._transport(argv, {"app": "example"}), "quota_mb": 0}, binding)

    def test_a_streamed_run_extends_with_its_recorded_transport(self):
        from voyager import rebuild

        recorded = ["python", "-m", "voyager.network_feed", "stream", "run-dir", "--query", "@query.spl",
                    "--chunk", "1d", "--base", "https://splunk.example.com", "--locale", "en-US", "--max-jobs", "2",
                    "--app", "example"]
        with tempfile.TemporaryDirectory() as tmp:
            argv = self._run(tmp, {"steps": [{"name": "Pull", "argv": recorded}]})
        self.assertEqual(rebuild._transport(argv, {}), rebuild._transport(recorded, {}))

    def test_a_binding_quota_is_kept(self):
        binding = {"base": "https://splunk.example.com", "locale": "en-US", "app": "example", "max_jobs": 2,
                   "poll": 15, "quota_mb": 512}
        with tempfile.TemporaryDirectory() as tmp:
            argv = self._run(tmp, {"meta": {"rebuild_transport": binding}})
        self.assertEqual(argv[argv.index("--quota-mb") + 1], "512")

    def test_an_unusable_binding_is_refused_before_the_manifest_changes(self):
        good = {"base": "https://splunk.example.com", "locale": "en-US", "app": "example", "max_jobs": 2,
                "poll": 15, "quota_mb": 0}
        for change in ({"base": ""}, {"app": "other_example"}, {"max_jobs": 0}):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(ValueError):
                    self._run(tmp, {"meta": {"rebuild_transport": {**good, **change}}})
                pull = Path(tmp) / "invs" / "inv-net-pin" / "network" / "network-20261201-020202" / "pull"
                self.assertEqual(len(json.loads((pull / "manifest.json").read_text(encoding="utf-8"))["windows"]), 1)

    def test_a_run_without_a_recorded_endpoint_uses_the_settings(self):
        with tempfile.TemporaryDirectory() as tmp:
            argv = self._run(tmp, {})
        self.assertIn("https://other.example.com", argv)
