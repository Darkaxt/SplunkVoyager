"""The removable-bytes counter: kept at write time, reset by compaction, read by the automatic trigger (synthetic)."""
import shutil
import sqlite3
import tempfile
import unittest
from collections import namedtuple
from contextlib import closing
from pathlib import Path
from unittest import mock

from app.services.workbench import compaction
from tests.test_compact_recovery import _kind_ex_rows, _make_inv
from voyager import common, mapper_store, storage_compact as sc
from voyager.storage_compact import common as scc

T0 = common.to_epoch("2026-03-05T00:00:00Z")
MIB = 2**20


def _pull(ed: Path, hours: int, *, start=0, win_n=1, folder="a"):
    d = ed / "seeds" / "01_k" / "raw" / folder
    d.mkdir(parents=True, exist_ok=True)
    sink = mapper_store.RawSink(ed, d, {"index": "main", "sourcetype": "syslog"},
                                {"seeds": [{"value": "exec01.example.net", "slug": "01_k"}]})
    w = {"n": win_n, "earliest": int(T0 + start * 3600 - 60), "latest": int(T0 + (start + hours) * 3600)}
    evs = [{"_time": T0 + (start + i) * 3600 + 5, "host": "exec01.example.net", "sourcetype": "syslog",
            "index": "main", "_raw": f"exec01.example.net cron[{100 + start + i}]: routine job finished"}
           for i in range(hours)]
    try:
        sink.begin(w)
        sink.rows(evs)
        sink.commit(w, len(evs))
    finally:
        sink.close()


def _meta(ed: Path):
    with closing(sqlite3.connect(str(ed / "mapper.db"))) as con:
        r = con.execute("SELECT value FROM mapper_meta WHERE key = ?", (scc.REMOVABLE_KEY,)).fetchone()
    return None if r is None else r[0]


def _set_meta(ed: Path, value):
    with closing(sqlite3.connect(str(ed / "mapper.db"))) as con:
        con.execute("CREATE TABLE IF NOT EXISTS mapper_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        con.execute("INSERT OR REPLACE INTO mapper_meta VALUES (?, ?)", (scc.REMOVABLE_KEY, str(value)))
        con.commit()


def _rows_bytes(ed: Path, since_hour: int) -> int:
    """What compaction would measure for the examples from since_hour on: each kind_ex row and its own event."""
    with closing(sqlite3.connect(str(ed / "mapper.db"))) as con:
        rows = con.execute("SELECT x.*, e.raw FROM kind_ex x JOIN sample_ev e ON e.id = x.ev WHERE x.hr >= ?",
                           (int(T0 + since_hour * 3600),)).fetchall()
    return sum(scc.kind_ex_bytes(r[:5]) + scc.sample_ev_bytes(r[5]) for r in rows)


class RemovableCounterTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        self.root = Path(tmp)
        self.ed = self.root / "case" / "entities"
        self.ed.mkdir(parents=True)

    def test_counter_grows_by_the_real_size_of_examples_past_the_cap_and_survives_restart(self):
        _pull(self.ed, scc.MAX_KIND_EX_PER_SIG)
        with closing(sqlite3.connect(str(self.ed / "mapper.db"))) as con:
            groups = con.execute("SELECT count(*) FROM kind_ex GROUP BY run, tag, sig").fetchall()
        self.assertEqual(groups, [(scc.MAX_KIND_EX_PER_SIG,)])          # one routine group, at the cap
        self.assertEqual(_meta(self.ed), "0")                            # a new store counts from zero
        _pull(self.ed, 4, start=scc.MAX_KIND_EX_PER_SIG, win_n=2)       # four hourly examples past the cap
        first = _rows_bytes(self.ed, scc.MAX_KIND_EX_PER_SIG)
        self.assertGreater(first, 4 * 64)
        self.assertEqual(int(_meta(self.ed)), first)
        _pull(self.ed, 3, start=scc.MAX_KIND_EX_PER_SIG + 4, win_n=3)   # a new sink: the count is read back
        self.assertEqual(int(_meta(self.ed)), _rows_bytes(self.ed, scc.MAX_KIND_EX_PER_SIG))

    def test_an_older_store_without_the_counter_is_not_measured_as_zero(self):
        _pull(self.ed, 2)
        with closing(sqlite3.connect(str(self.ed / "mapper.db"))) as con:
            con.execute("DELETE FROM mapper_meta WHERE key = ?", (scc.REMOVABLE_KEY,))
            con.commit()
        _pull(self.ed, 2, start=2, win_n=2)
        self.assertIsNone(_meta(self.ed))


class CompactionAndTriggerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.inv = _make_inv(Path(tmp.name), "case")
        self.ed = self.inv / "entities"

    def test_compaction_resets_the_counter_to_what_remains(self):
        _set_meta(self.ed, 12345)
        res = sc.compact_investigation(self.inv)
        self.assertFalse(res.get("failed"), res)
        self.assertLess(_kind_ex_rows(self.inv), 40)
        self.assertEqual(_meta(self.ed), "0")

    def _estimate(self):
        du = namedtuple("du", "total used free")(0, 0, 100 * 2**30)
        with mock.patch.object(compaction.shutil, "disk_usage", return_value=du):
            return compaction._idle_estimate(self.inv)

    def test_the_trigger_fires_on_removable_bytes_alone(self):
        self.assertTrue(self._estimate().get("skip"))                    # no free pages, nothing counted
        _set_meta(self.ed, 100 * MIB)
        info = self._estimate()
        self.assertTrue(info["needs_compaction"], info)
        self.assertGreaterEqual(info["reclaimable_bytes_est"], 100 * MIB)

    def test_an_unreadable_counter_is_unknown_never_zero(self):
        _set_meta(self.ed, "not a number")
        info = self._estimate()
        self.assertFalse(info["needs_compaction"])
        self.assertIn("unknown", info["skip"])


if __name__ == "__main__":
    unittest.main()
