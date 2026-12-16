"""Stage 4.2 (X7): Voyager writes no CSV. The exporter writes JSONL only; CSV stays readable where it is input or an
older investigation's files (U1)."""
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import pivot_graph  # noqa: E402
import splunk_export as se  # noqa: E402


class ExporterTest(unittest.TestCase):
    def test_csv_format_refused(self):
        for cmd in (["run", "index=x", "--out-dir", "o", "--earliest", "-1h", "--latest", "now"],
                    ["search", "index=x", "-o", "o.jsonl"]):
            with self.subTest(cmd=cmd[0]), mock.patch.object(sys, "argv", ["splunk_export.py", *cmd, "-f", "csv"]), \
                    mock.patch("sys.stderr"), self.assertRaises(SystemExit) as e:
                se.main()
            self.assertEqual(e.exception.code, 2)                       # argparse: invalid choice

    def test_default_format_is_jsonl(self):
        self.assertEqual(se.output_format(None, "out.jsonl"), "jsonl")
        self.assertEqual(se.output_format(None, "results"), "jsonl")
        self.assertEqual(se.output_format("jsonl", "results"), "jsonl")
        with self.assertRaises(SystemExit) as e:
            se.output_format(None, "results.csv")
        self.assertIn("JSONL", str(e.exception.code))

    def test_unfinished_csv_run_of_an_older_version_refused(self):
        man = mock.Mock(path="m.json", data={"format": "csv"},
                        windows=[{"state": "done"}, {"state": "pending"}])
        with self.assertRaises(SystemExit) as e:
            se.check_format(man)
        self.assertIn("CSV", str(e.exception.code))
        man.windows = [{"state": "done"}, {"state": "done"}]
        se.check_format(man)                                            # finished: its parts stay readable
        man.data, man.windows = {"format": "jsonl"}, [{"state": "pending"}]
        se.check_format(man)

    def test_no_production_module_writes_csv(self):
        found = []
        for p in ROOT.rglob("*.py"):
            rel = p.relative_to(ROOT).as_posix()
            if rel.startswith(("venv/", "tests/", "payload_analyzer/tests/")) or "/." in "/" + rel:
                continue
            text = p.read_text(encoding="utf-8", errors="replace")
            if re.search(r"csv\.(writer|DictWriter)\b", text):
                found.append(rel)
        self.assertEqual(found, [])


class PivotStage1Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = Path(self.tmp.name) / "stage1"
        self.d.mkdir()

    def test_stage1_reads_jsonl(self):
        rows = [{"index": "os", "sourcetype": "linux_secure", "_time": "2026-01-01T10:00:00.000+00:00", "count": "3"},
                {"index": "os", "sourcetype": "linux_secure", "_time": "2026-01-01T11:00:00.000+00:00", "count": "2"}]
        (self.d / "part-0001.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
        nodes = pivot_graph.stage1_nodes(self.d)
        self.assertEqual(nodes[("os", "linux_secure")]["count"], 5)

    def test_stage1_reads_an_older_csv_pull(self):
        (self.d / "part-0001.csv").write_text("index,sourcetype,_time,count\nos,linux_secure,"
                                              "2026-01-01T10:00:00.000+00:00,4\n", encoding="utf-8")
        self.assertEqual(pivot_graph.stage1_nodes(self.d)[("os", "linux_secure")]["count"], 4)

    def test_unfinished_csv_stage1_starts_again(self):
        (self.d / "manifest.json").write_text(json.dumps({"query": "q", "format": "csv",
                                                          "windows": [{"state": "pending"}]}))
        self.assertTrue(pivot_graph.stale_pull(self.d, "q", (), "jsonl"))
        (self.d / "manifest.json").write_text(json.dumps({"query": "q", "format": "csv",
                                                          "windows": [{"state": "done"}]}))
        self.assertFalse(pivot_graph.stale_pull(self.d, "q", (), "jsonl"))   # finished: kept, read as CSV
        self.assertTrue(pivot_graph.stale_pull(self.d, "other", (), "jsonl"))

    def test_stage1_pulls_jsonl(self):
        src = (ROOT / "voyager" / "pivot_graph.py").read_text(encoding="utf-8")
        self.assertNotIn('"csv")', src.replace('read_parts(stage_dir, "csv")', ""))
        self.assertEqual(len(re.findall(r'(?:args\.chunk_stage1|o\["chunk_stage1"\]), "jsonl"', src)), 2)


if __name__ == "__main__":
    unittest.main()
