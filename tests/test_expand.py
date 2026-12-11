"""Stage 11.8 (Z3, owner 2026-12-11): "auto-detect sensible entities worth expanding to (like leaked passwords)".
The values the scenario rests on (an entity a link goes through, a driver first seen in its change) are searched
automatically, as the passwords found in clear are (Y), until none is new; one the user unmapped is not searched
again. Invented fixtures only."""
import contextlib
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from test_mapper_stream import stream_copy  # noqa: E402
from test_story import ATTACKER, KEY, build_story, section  # noqa: E402

from voyager import analyzers, cred_seeds  # noqa: E402

IP = "198.51.100.23"


def write(p, obj):
    Path(p).parent.mkdir(parents=True, exist_ok=True)
    Path(p).write_text(json.dumps(obj), encoding="utf-8")


class ReportTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        build_story(Path(cls.tmp) / "src")
        cls.ed = Path(cls.tmp) / "case"
        stream_copy(Path(cls.tmp) / "src", cls.ed)
        out = Path(cls.tmp) / "out"
        out.mkdir()
        an = analyzers.discover(None)["incident"]
        an.analyze(an.events(cls.ed), out, {"entities_dir": str(cls.ed)})
        cls.md = (out / "incident_report.md").read_text(encoding="utf-8")
        cls.rows = json.loads((cls.ed / cred_seeds.EXPAND).read_text(encoding="utf-8"))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_the_address_the_scenario_rests_on_is_expanded(self):
        row = next(r for r in self.rows if r["value"] == ATTACKER)
        self.assertEqual(row["typ"], "ip")
        self.assertEqual(row["item"], 1)                                     # the first item that names it
        self.assertIn(ATTACKER, cred_seeds.pending_all(self.ed))

    def test_the_hosts_first_seen_in_a_change_are_expanded(self):
        self.assertTrue({"vault-01", "app-02"} <= {r["value"] for r in self.rows}, self.rows)

    def test_never_the_key_entity_nor_a_value_named_nowhere(self):
        vals = {r["value"].lower() for r in self.rows}
        self.assertNotIn(KEY, vals)
        self.assertNotIn("203.0.113.10", vals)                              # the office: baseline only
        self.assertNotIn("portal-01", vals)                                  # named by no link or driver

    def test_the_report_says_what_it_expands(self):
        story = section(self.md, "## What happened")
        line = next(ln for ln in story.splitlines() if ln.startswith("Expanded"))
        self.assertIn(ATTACKER, line)
        self.assertIn("item 1", line)


class PendingTest(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.ed = Path(t.name) / "inv" / "entities"
        write(self.ed / "case.json", {"seeds": [{"value": KEY}]})
        write(self.ed / cred_seeds.EXPAND, [{"value": IP, "typ": "ip", "item": 2, "why": "x"},
                                            {"value": KEY, "typ": "account", "item": 1, "why": "x"}])

    def test_pending_all_adds_the_expansions(self):
        self.assertEqual(cred_seeds.pending_all(self.ed), [IP])
        self.assertEqual(cred_seeds.pending(self.ed), [])                    # the passwords alone, as in 13.3

    def test_an_unmapped_expansion_is_not_searched_again(self):
        cred_seeds.dismiss(self.ed, [IP])
        self.assertEqual(cred_seeds.pending_all(self.ed), [])

    def test_the_loop_searches_them(self):
        calls = []

        def run(argv):
            calls.append(argv)
            if "--credentials" in argv:                                      # the search maps it
                case = json.loads((self.ed / "case.json").read_text())
                case["seeds"].append({"value": IP})
                write(self.ed / "case.json", case)
            return 0
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cred_seeds.loop(self.ed, ["seeds"], ["build"], ["report"], run=run), 0)
        self.assertEqual(len(calls), 3)


class SeedSearchTest(unittest.TestCase):
    def test_an_expansion_is_mapped_as_a_value_with_its_reason(self):
        from voyager import pivot_graph
        with tempfile.TemporaryDirectory() as t:
            ed = Path(t) / "inv" / "entities"
            write(ed / "case.json", {"seeds": []})
            write(ed / cred_seeds.EXPAND, [{"value": IP, "typ": "ip", "item": 2, "why": "links item 2 to item 1"}])

            def export(*a, **kw):
                return 0
            argv = ["pivot_graph.py", "seeds", str(ed), "--earliest=-7d", "--latest=now", "--dry-run", "--credentials"]
            with mock.patch.object(sys, "argv", argv), mock.patch.object(pivot_graph, "run_export", export), \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                pivot_graph.main()
            sd = json.loads((ed / "case.json").read_text())["seeds"][0]
            self.assertEqual(sd["value"], IP)
            self.assertNotIn("kind", sd)
            self.assertEqual(sd["expanded"], "links item 2 to item 1")


if __name__ == "__main__":
    unittest.main()
