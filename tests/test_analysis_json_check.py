"""Checking that a network analysis file is covered by attack.db before compaction removes it reads the file one
element at a time: memory stays bounded by one element, not the file. The rules are unchanged: its recorded source
hash and its unit count must match. Invented values only."""
import json
import tempfile
import tracemalloc
import unittest
from pathlib import Path

from voyager import storage_compact as sc

SHA = "ab" * 32


def write(p, n_units, sha=SHA, one_line=False):
    meta = {"source_sha256": sha, "slices": 1}
    units = [{"unit_id": f"u{i}", "effective_category": "scan", "src": "198.51.100.7", "pad": "x" * 900}
             for i in range(n_units)]
    if one_line:
        p.write_text(json.dumps({"meta": meta, "series": [], "units": units, "unmatched": 0}), encoding="utf-8")
        return
    with open(p, "w", encoding="utf-8") as fh:
        fh.write('{\n  "meta": ' + json.dumps(meta) + ',\n  "series": [\n')
        fh.write('\n  ],\n  "units": [\n')
        fh.write(",\n".join("    " + json.dumps(u) for u in units))
        fh.write('\n  ],\n  "unmatched": 0\n}\n')


class AnalysisJsonCheckTest(unittest.TestCase):
    def test_a_large_file_is_checked_with_bounded_memory(self):
        """The peak does not grow with the file: four times the units, about the same peak, far below the file."""
        peaks = []
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "analysis.json"
            for n in (4000, 16000):
                write(p, n)
                tracemalloc.start()
                try:
                    ok = sc._analysis_json_covered(p, {"payloads": n, "store": {}}, SHA)
                    peaks.append(tracemalloc.get_traced_memory()[1])
                finally:
                    tracemalloc.stop()
                self.assertTrue(ok)
            self.assertGreater(p.stat().st_size, 14_000_000)
            self.assertLess(peaks[1], p.stat().st_size // 4)
            self.assertLess(peaks[1] - peaks[0], 1_000_000)

    def test_the_hash_and_unit_count_still_decide(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "analysis.json"
            write(p, 5)
            self.assertFalse(sc._analysis_json_covered(p, {"payloads": 6, "store": {}}, SHA))
            self.assertFalse(sc._analysis_json_covered(p, {"payloads": 5, "store": {}}, "cd" * 32))
            self.assertFalse(sc._analysis_json_covered(p, {"payloads": 5, "store": {}}, ""))
            write(p, 5, one_line=True)
            self.assertTrue(sc._analysis_json_covered(p, {"payloads": 5, "store": {}}, SHA))
            p.write_text('{\n  "meta": {"source_sha256": "' + SHA + '"},\n  "units": [\n    {"a": 1\n', encoding="utf-8")
            self.assertFalse(sc._analysis_json_covered(p, {"payloads": 1, "store": {}}, SHA))
            write(p, 5)
            p.write_bytes(p.read_bytes().rsplit(b"\n  ],", 1)[0] + b"\n")   # cut after the last complete unit
            self.assertFalse(sc._analysis_json_covered(p, {"payloads": 5, "store": {}}, SHA))


if __name__ == "__main__":
    unittest.main()
