"""Stage 6 (P4): the documented example plugin works as docs/analyzers.md says, and the docs show its real code."""
import json
import re
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from voyager import analyzers, mapper_store as ms, voyager_settings  # noqa: E402
from voyager.analyzers import facts  # noqa: E402

FIXTURES = ROOT / "tests" / "fixtures" / "analyzers"
DOC = ROOT / "docs" / "analyzers.md"


def pull(case, st, rows):
    d = Path(case) / "entities" / "seeds" / "seed-a" / "raw" / f"x__{st.replace(':', '_')}"
    d.mkdir(parents=True, exist_ok=True)
    (d / "node.json").write_text(json.dumps({"sourcetype": st}))
    (d / "part-0001.jsonl").write_text("".join(json.dumps({"result": r}) + "\n" for r in rows))


def ev(st, host, minute, raw="GET /"):
    return {"_time": f"2026-11-26T06:{minute:02d}:00+00:00", "_raw": raw, "sourcetype": st, "host": host, "index": "i"}


class ExamplePluginTest(unittest.TestCase):
    def test_pull_keeps_the_selected_events_and_run_writes_html_and_facts(self):
        with tempfile.TemporaryDirectory() as tmp:
            settings = Path(tmp, "settings.json")
            settings.write_text(json.dumps({"analyzer_path": str(FIXTURES)}), encoding="utf-8")
            case = Path(tmp, "case")
            pull(case, "acme:web", [ev("acme:web", "web1", 1), ev("acme:web", "web1", 2), ev("acme:web", "web2", 3)])
            pull(case, "acme:db", [ev("acme:db", "db1", 4, "query")])
            with mock.patch.object(voyager_settings, "SETTINGS_PATH", settings):
                analyzers._cache.clear()
                try:
                    self.assertFalse(analyzers.get("example_count").broken)
                    ms.ingest_legacy(case / "entities", log=lambda m: None)
                finally:
                    analyzers._cache.clear()
            con = sqlite3.connect(ms.path(case / "entities"))
            try:
                kept = con.execute("SELECT st, host FROM an_event WHERE analyzer = 'example_count' ORDER BY t").fetchall()
            finally:
                con.close()
            self.assertEqual(kept, [("acme:web", "web1"), ("acme:web", "web1"), ("acme:web", "web2")])

            out = Path(tmp, "out")
            r = subprocess.run([sys.executable, "-B", "-c",
                                "import sys, runpy; from pathlib import Path; from voyager import voyager_settings as v; "
                                "v.SETTINGS_PATH = Path(sys.argv[1]); sys.argv = sys.argv[1:]; "
                                "runpy.run_module('voyager.analyzers.run', run_name='__main__')",
                                str(settings), "example_count", str(case), "-o", str(out)],
                               capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(r.returncode, 0, r.stderr)
            page = (out / "example_count.html").read_text(encoding="utf-8")
            self.assertRegex(page, r"<td>web1</td><td>2</td>.*<td>web2</td><td>1</td>")
            self.assertNotIn("db1", page)
            doc = facts.validate(json.loads((out / "example_count_facts.json").read_text(encoding="utf-8")))
            self.assertEqual({e["id"]: e["attributes"].get("events") for e in doc["entities"] if e["kind"] == "host"},
                             {"web1": 2, "web2": 1})
            self.assertEqual({(x["source"], x["count"]) for x in doc["relations"]},
                             {("host:web1", 2), ("host:web2", 1)})

    def test_the_docs_show_the_fixtures_code(self):
        text = DOC.read_text(encoding="utf-8")
        blocks = re.findall(r"```python\n(.*?)```", text, re.S)
        plugins = [b for b in blocks if "ANALYZER =" in b]
        self.assertTrue(plugins, "docs/analyzers.md shows no plugin")
        code = (FIXTURES / "example_count.py").read_text(encoding="utf-8")
        for b in plugins:
            self.assertEqual(b.strip(), code.strip())


if __name__ == "__main__":
    unittest.main()
