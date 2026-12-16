"""Searching again a search that was extended backwards: each slice (the original and every earlier backfill) is
made again with its own bounds and its own per-source limits, never as one wider search, so nothing it pulled is
lost, nothing is counted twice, and an interrupted run finishes on retry. Invented values only."""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests.test_extend_range import (T_DEC01, T_DEC15, T_NOV01, _exec_args, _FakeSplunk, _seed_args)
from voyager import mapper_store as ms
from voyager import pivot_graph as pg

IP = "198.51.100.41"


def _events():
    """One source with 6 events in November and 6 in December (one exactly on Dec 1 00:00Z)."""
    ev = []
    for i in range(6):
        ev.append({"t": T_NOV01 + (i + 1) * 3600, "index": "net", "sourcetype": "fw:traffic",
                   "raw": f"nov fw {i} src={IP} dst=192.0.2.{10 + i}", "vals": [IP]})
    for i in range(6):
        ev.append({"t": T_DEC01 + i * 3600, "index": "net", "sourcetype": "fw:traffic",
                   "raw": f"dec fw {i} src={IP} dst=192.0.2.{30 + i}", "vals": [IP]})
    return ev


def _ent(ed):
    con = sqlite3.connect(str(ms.path(ed)))
    try:
        return sorted(con.execute("SELECT val, sum(n) FROM ent GROUP BY val").fetchall())
    finally:
        con.close()


def _state(ed):
    case = pg.case_load(ed)
    sd = case["seeds"][0]
    slices = sorted((int(case["groups"][g]["search"]["earliest"]), int(case["groups"][g]["search"]["latest"]),
                     case["groups"][g]["search"]["max_events"])
                    for g in [sd["group"]] + [e["group"] for e in sd.get("extra_groups") or ()])
    pulled = sorted(p.parent.parent.name for p in (Path(ed) / "groups").glob("*/raw/*/node.json"))
    return {"slices": slices, "groups": sorted(case["groups"]), "dirs": sorted(p.name for p in (Path(ed) / "groups").iterdir()),
            "pulled": pulled, "bounds": pg.search_bounds(ed, case, sd), "search": (sd["search"]["earliest"], sd["search"]["latest"]),
            "count": pg.seed_stage1(ed, sd)[("net", "fw:traffic")]["count"], "ent": _ent(ed),
            "all_done": sd.get("done") and all(e.get("done") for e in sd.get("extra_groups") or ())}


def _extended(ed, fake):
    with mock.patch.object(pg, "run_export", side_effect=fake):
        pg.cmd_seeds(_seed_args(ed, [IP], T_DEC01, T_DEC15, max_events=10))
        pg.cmd_extend(_exec_args(ed, earliest=T_NOV01))
    return _state(ed)


class RecreateExtendedSearchTests(unittest.TestCase):
    def assertSameCoverage(self, before, after):
        for k in ("slices", "bounds", "search", "count", "ent", "all_done"):
            self.assertEqual(after[k], before[k], k)
        self.assertEqual(len(after["groups"]), 2)
        self.assertEqual(after["dirs"], after["groups"], "no folder of a discarded search stays")
        self.assertEqual(len(after["pulled"]), 2, "each slice pulls the source within its own limit")

    def test_each_slice_is_searched_again_with_its_own_bounds_and_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            ed = Path(tmp) / "entities"
            fake = _FakeSplunk(_events())
            before = _extended(ed, fake)
            self.assertEqual(before["count"], 12)
            self.assertEqual(len(before["pulled"]), 2)
            fake.calls.clear()
            with mock.patch.object(pg, "run_export", side_effect=fake):
                pg.cmd_recreate(_exec_args(ed, iocs=[IP]))
            self.assertEqual({(c["lo"], c["hi"]) for c in fake.calls}, {(T_NOV01, T_DEC01), (T_DEC01, T_DEC15)})
            after = _state(ed)
            self.assertSameCoverage(before, after)
            self.assertTrue(set(after["groups"]).isdisjoint(before["groups"]), "the searches were made anew")
            self.assertNotIn("recreate", pg.case_load(ed))

    def test_an_interrupted_search_again_finishes_on_retry_with_the_same_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            ed = Path(tmp) / "entities"
            before = _extended(ed, _FakeSplunk(_events()))
            fail = {"on": True}
            fake = _FakeSplunk(_events(), fail_if=lambda r: fail["on"] and not r["stage1"] and r["lo"] == T_NOV01)
            with mock.patch.object(pg, "run_export", side_effect=fake), self.assertRaises(SystemExit):
                pg.cmd_recreate(_exec_args(ed, iocs=[IP]))
            self.assertIn("recreate", pg.case_load(ed))
            fail["on"] = False
            with mock.patch.object(pg, "run_export", side_effect=fake):
                pg.cmd_recreate(_exec_args(ed))
            self.assertSameCoverage(before, _state(ed))
            self.assertNotIn("recreate", pg.case_load(ed))

    def test_allocation_failure_keeps_the_whole_search_resumable_and_its_notes(self):
        with tempfile.TemporaryDirectory() as tmp:
            ed = Path(tmp) / "entities"
            fake = _FakeSplunk(_events())
            before = _extended(ed, fake)
            note = ed / "groups" / before["groups"][0] / "my-note.txt"
            note.write_text("keep", encoding="utf-8")
            allocate = pg._add_backfill_group

            def interrupted(*args, **kwargs):
                allocate(*args, **kwargs)
                raise KeyboardInterrupt

            with mock.patch.object(pg, "_add_backfill_group", side_effect=interrupted), self.assertRaises(KeyboardInterrupt):
                pg.cmd_recreate(_exec_args(ed, iocs=[IP]))
            case = pg.case_load(ed)
            self.assertEqual(case["recreate"]["phase"], "discard")
            self.assertNotIn("groups", case["recreate"])
            self.assertEqual(case["groups"], {})
            with mock.patch.object(pg, "run_export", side_effect=fake):
                pg.cmd_recreate(_exec_args(ed))
            self.assertEqual(_state(ed)["slices"], before["slices"])
            self.assertNotIn("recreate", pg.case_load(ed))
            self.assertEqual(note.read_text(encoding="utf-8"), "keep")

    def test_search_again_waits_for_an_unfinished_backfill_which_still_resumes(self):
        with tempfile.TemporaryDirectory() as tmp:
            ed = Path(tmp) / "entities"
            fail = {"on": True}
            fake = _FakeSplunk(_events(), fail_if=lambda r: fail["on"] and not r["stage1"] and r["lo"] == T_NOV01)
            with mock.patch.object(pg, "run_export", side_effect=fake):
                pg.cmd_seeds(_seed_args(ed, [IP], T_DEC01, T_DEC15, max_events=10))
                with self.assertRaises(SystemExit):
                    pg.cmd_extend(_exec_args(ed, earliest=T_NOV01))
            groups = sorted(pg.case_load(ed)["groups"])
            fake.calls.clear()
            with mock.patch.object(pg, "run_export", side_effect=fake):
                pg.cmd_recreate(_exec_args(ed, iocs=[IP]))
            self.assertEqual(fake.calls, [])
            case = pg.case_load(ed)
            self.assertNotIn("recreate", case)
            self.assertIn("unfinished", case["recreate_skipped"][IP])
            self.assertEqual(sorted(case["groups"]), groups)
            fail["on"] = False
            with mock.patch.object(pg, "run_export", side_effect=fake):
                pg.cmd_extend(_exec_args(ed))
            st = _state(ed)
            self.assertTrue(st["all_done"])
            self.assertEqual((st["bounds"], st["count"]), ([T_NOV01, T_DEC15], 12))

    def test_a_slice_whose_definition_is_lost_leaves_the_whole_search_as_it_is(self):
        with tempfile.TemporaryDirectory() as tmp:
            ed = Path(tmp) / "entities"
            fake = _FakeSplunk(_events())
            _extended(ed, fake)
            case = pg.case_load(ed)
            nov = case["seeds"][0]["extra_groups"][0]["group"]
            case["groups"][nov].pop("search")
            pg.case_save(ed, case)
            before = (_ent(ed), sorted(p.name for p in (Path(ed) / "groups").iterdir()))
            fake.calls.clear()
            with mock.patch.object(pg, "run_export", side_effect=fake):
                pg.cmd_recreate(_exec_args(ed, iocs=[IP]))
            self.assertEqual(fake.calls, [])
            after = pg.case_load(ed)
            self.assertNotIn("recreate", after)
            self.assertIn(IP, after["recreate_skipped"])
            self.assertEqual((_ent(ed), sorted(p.name for p in (Path(ed) / "groups").iterdir())), before)
            self.assertEqual(after["seeds"][0]["extra_groups"], case["seeds"][0]["extra_groups"])


if __name__ == "__main__":
    unittest.main()
