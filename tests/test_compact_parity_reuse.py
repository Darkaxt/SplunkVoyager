"""A compaction's report parity check reads the tables pruning never changes (the anomaly scan, the window
contents) once per plan instead of once per round, and still proves every round. Invented fixtures only."""
import json
import shutil
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import test_anomalies as ta  # noqa: E402
from test_mapper_stream import stream_copy  # noqa: E402
from test_one_report import build_one  # noqa: E402

from voyager import storage_compact as sc  # noqa: E402
from voyager.analyzers.anomalies import detect  # noqa: E402
from voyager.analyzers.incident import window  # noqa: E402


def _case(root):
    """The story case, plus three days of routine requests before it: one kind per hour that pruning thins."""
    build_one(root / "src")
    web = root / "src" / "seeds" / "01_ip" / "raw" / "web__access" / "part-0001.jsonl"
    with web.open("a", encoding="utf-8") as f:
        for h in range(-72, 0):
            for m in range(0, 60, 10):
                r = ta.access(h, m, f"/page/{(h + m) % 7}?v={m}")
                r["_raw"] = r["_raw"].replace(ta.IP, f"198.51.100.{(h * 7 + m) % 50 + 1}", 1) + " " + "x" * 200
                f.write(json.dumps(r) + "\n")
    stream_copy(root / "src", root / "case")
    return root / "case"


class ParityReuseTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.ed = _case(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _spy(self, mod, name, calls):
        real = getattr(mod, name)

        def spy(*a, **k):
            calls.append(k.get("memo", "-"))
            return real(*a, **k)
        return mock.patch.object(mod, name, side_effect=spy)

    def test_rounds_reuse_the_unchanged_scans_and_every_round_is_still_proven(self):
        fresh = sc._report_parity_digest(self.ed)
        self.assertIsNotNone(fresh)
        scans, contents, digests = [], [], []
        with self._spy(detect, "analyse", scans), self._spy(window, "contents", contents), \
                self._spy(sc.parity, "_report_parity_digest", digests), \
                mock.patch.object(sc.prune, "_round_budget", return_value=1):
            res = sc.compact_mapper_db(self.ed)
        self.assertFalse(res["aborted"], res.get("reason"))
        self.assertGreaterEqual(res["rounds"], 3)
        self.assertEqual(len(digests), res["rounds"] + 1)            # before, and after each round
        self.assertEqual(len(scans), 1)                              # one plan: one anomaly scan
        self.assertEqual(len(contents), 1)
        self.assertEqual(sc._report_parity_digest(self.ed), fresh)  # what was reused is what a fresh read gives

    def test_another_writers_commit_makes_the_next_round_read_everything_again(self):
        scans, digests = [], []
        real = sc._report_parity_digest

        def digest_then_peer_write(*a, **k):
            digests.append(k.get("memo"))
            out = real(*a, **k)
            if len(digests) == 2:                    # after the first round: another connection commits
                con = sqlite3.connect(str(self.ed / "mapper.db"))
                try:
                    con.execute("INSERT OR REPLACE INTO mapper_meta (key, value) VALUES ('peer', 'x')")
                    con.commit()
                finally:
                    con.close()
            return out
        with self._spy(detect, "analyse", scans), \
                mock.patch.object(sc.parity, "_report_parity_digest", side_effect=digest_then_peer_write), \
                mock.patch.object(sc.prune, "_round_budget", return_value=1):
            res = sc.compact_mapper_db(self.ed)
        self.assertFalse(res["aborted"], res.get("reason"))
        self.assertGreaterEqual(res["rounds"], 2)
        self.assertIn(None, digests[2:])            # the round's proof was made again without what was reused
        self.assertEqual(len(scans), 3)             # the first plan, that fresh proof, the next round's new plan


if __name__ == "__main__":
    unittest.main()
