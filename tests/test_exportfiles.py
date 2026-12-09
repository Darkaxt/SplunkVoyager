"""exportfiles: the per-window export parts, old packed runs and parts being written.  (Moved from tests/test_voyager.py, Stage 8 T1.)"""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import exportfiles  # noqa: E402


class ExportFilesTest(unittest.TestCase):
    def write_parts(self, d, n=3):
        for i in range(1, n + 1):
            (d / f"part-{i:04d}.jsonl").write_text(f'{{"n": {i}, "_raw": "{"x" * 500}"}}\n' * 50)

    def test_pack_read_and_replace(self):
        import exportfiles
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            self.write_parts(d)
            key = str(d / "part-0003.jsonl")                    # e.g. a sample pointer kept by an entity graph
            self.assertEqual(exportfiles.pack(d, log=lambda m: None), 3)
            self.assertEqual(sorted(p.name for p in d.iterdir()),
                             ["part-0001.jsonl.zip", "part-0002.jsonl.zip", "part-0003.jsonl.zip"])
            self.assertLess((d / "part-0001.jsonl.zip").stat().st_size, 50 * 520 / 5)     # compressed
            got = [p.name for p in exportfiles.parts(d, "jsonl")]
            self.assertEqual(got, ["part-0001.jsonl", "part-0002.jsonl", "part-0003.jsonl"])
            with exportfiles.open_part(key) as fh:             # pointers to the loose file still work
                self.assertEqual(json.loads(fh.readline())["n"], 3)
            # a window downloaded again (--retry-failed) wins over the compressed copy, then replaces it
            (d / "part-0002.jsonl").write_text('{"n": 22}\n')
            with [p for p in exportfiles.parts(d, "jsonl") if p.name == "part-0002.jsonl"][0].open() as fh:
                self.assertEqual(fh.read(), '{"n": 22}\n')
            exportfiles.pack(d, log=lambda m: None)
            with exportfiles.open_part(str(d / "part-0002.jsonl.zip") + "::part-0002.jsonl") as fh:
                self.assertEqual(fh.read(), '{"n": 22}\n')
            self.assertEqual(len(exportfiles.parts(d, "jsonl")), 3)
            # runs packed by older versions (one export.zip) are still read; per-window zips win over it
            import zipfile
            with zipfile.ZipFile(d / "export.zip", "w") as z:
                z.writestr("part-0001.jsonl", '{"n": "old"}\n')
                z.writestr("part-0004.jsonl", '{"n": 4}\n')
            ps = {p.name: p for p in exportfiles.parts(d, "jsonl")}
            self.assertEqual(sorted(ps), ["part-0001.jsonl", "part-0002.jsonl", "part-0003.jsonl", "part-0004.jsonl"])
            with ps["part-0001.jsonl"].open() as fh:
                self.assertEqual(json.loads(fh.readline())["n"], 1)
            (d / "part-0001.jsonl.zip").unlink()               # closing the stream released the archive (Windows)

    def test_short_download_is_noted(self):
        """A page that comes back empty before the job's count is reached leaves a note, not a silent gap."""
        import splunk_export

        class Page:
            def __init__(self, rows):
                self.rows = rows
                self.content = b""

            def json(self):
                return {"results": self.rows}

        class Sp:
            def results_page(self, sid, app, offset, count, fmt, endpoint):
                return Page([{"n": i} for i in range(offset, min(offset + count, 5))])   # 5 of the 10 announced

        with tempfile.TemporaryDirectory() as d:
            notes = []
            with unittest.mock.patch.object(splunk_export, "log", lambda m: None):
                got = splunk_export.download_job(Sp(), "sid1", "search", {"resultCount": 10, "reportSearch": "x"},
                                                 Path(d, "part.jsonl"), "jsonl", 3, quiet=True, notes=notes)
            self.assertEqual(got, 5)
            self.assertEqual(len(Path(d, "part.jsonl").read_text().splitlines()), 5)
            self.assertEqual(len(notes), 1)
            self.assertIn("5 of 10", notes[0])

    def test_only_finished_windows_and_one_packer_at_a_time(self):
        import exportfiles
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            self.write_parts(d)
            (d / "manifest.json").write_text(json.dumps({"windows": [
                {"state": "done", "file": "part-0001.jsonl"}, {"state": "downloading", "file": "part-0002.jsonl"},
                {"state": "done", "file": "part-0003.jsonl"}]}))
            (d / "part-0003.jsonl.zip.tmp").write_text("")      # another process is compressing it
            self.assertEqual(exportfiles.sweep(d, log=lambda m: None), 1)
            self.assertEqual(sorted(p.name for p in d.glob("part-*")),
                             ["part-0001.jsonl.zip", "part-0002.jsonl", "part-0003.jsonl", "part-0003.jsonl.zip.tmp"])
            old = time.time() - 3600                            # a crash left it: taken over
            os.utime(d / "part-0003.jsonl.zip.tmp", (old, old))
            self.assertEqual(exportfiles.pack_done(d, log=lambda m: None), 1)
            self.assertTrue((d / "part-0003.jsonl.zip").is_file())
            self.assertFalse((d / "part-0003.jsonl.zip.tmp").exists())

    def test_pack_command(self):
        with tempfile.TemporaryDirectory() as d:
            for name, state in (("done", "done"), ("busy", "running")):
                r = Path(d, "case", name)
                r.mkdir(parents=True)
                (r / "part-0001.csv").write_text("a,b\n1,2\n")
                (r / "manifest.json").write_text(json.dumps({"windows": [{"state": state, "file": "part-0001.csv"}]}))
            out = subprocess.run([sys.executable, str(ROOT / "exportfiles.py"), "pack", str(Path(d, "case"))],
                                 capture_output=True, text=True).stdout
            self.assertIn("1 part file(s) compressed in 2 run(s)", out)
            self.assertTrue(Path(d, "case", "done", "part-0001.csv.zip").is_file())
            self.assertTrue(Path(d, "case", "busy", "part-0001.csv").is_file())


if __name__ == "__main__":
    unittest.main()
