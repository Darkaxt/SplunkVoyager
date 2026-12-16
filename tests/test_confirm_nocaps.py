"""N5: the console tool and the confirmations list every item."""
import io
import json
import sys
import tempfile
import unittest
import unittest.mock
from collections import Counter
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import bf_check  # noqa: E402
from app.services import workbench as wb  # noqa: E402


def flow(accounts, codes, fails=1):
    n = Counter({"invalid credentials": fails})
    return {"n": n, "accounts": Counter({a: 1 for a in accounts}), "codes": Counter({c: 1 for c in codes}),
            "first": 1000.0, "last": 2000.0, "kinds": Counter()}


class BfCheckNoCapsTest(unittest.TestCase):
    def run_main(self, f, *argv):
        out = io.StringIO()
        with unittest.mock.patch.object(bf_check.aa, "read_dump", lambda *a, **k: ([], None)), \
             unittest.mock.patch.object(bf_check, "flows", lambda events: f), \
             unittest.mock.patch.object(sys, "argv", ["bf_check.py", "case", *argv]), redirect_stdout(out):
            bf_check.main()
        return out.getvalue()

    def test_every_account_and_code(self):
        accs, codes = [f"ACC{i}" for i in range(5)], [f"ORA-0{i} meaning {i}" for i in range(7)]
        out = self.run_main({("src1", "dst1"): flow(accs, codes)}, "dst1")
        for v in accs + codes:
            self.assertIn(v, out)
        self.assertNotIn("more", out)

    def test_every_row_and_whole_names(self):
        long_src = "client-" + "x" * 80 + ".example.org"
        f = {(f"src{i}" if i else long_src, "dst1"): flow(["A"], ["c"], fails=i + 1) for i in range(30)}
        out = self.run_main(f)
        for i in range(1, 30):
            self.assertIn(f"src{i} ", out)
        self.assertIn(long_src, out)
        self.assertNotIn("use --top", out)


class ConfirmationNoCapsTest(unittest.TestCase):
    def case(self, n, **seed):
        root = Path(self.tmp.name)
        d = root / "c"
        ed = d / "entities"
        seeds = [dict({"value": f"v{i:02d}", "slug": f"{i:02d}_v"}, **seed) for i in range(n)]
        for s in seeds:
            (ed / "seeds" / s["slug"]).mkdir(parents=True)
            (ed / "seeds" / s["slug"] / "part-0001.jsonl").write_text("{}\n")
        (d / "jobs").mkdir()
        (d / "investigation.json").write_text(json.dumps({"slug": "c", "name": "c"}))
        (ed / "case.json").write_text(json.dumps({"seeds": seeds}))
        return root, [s["value"] for s in seeds]

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_remove_names_every_value(self):
        root, vals = self.case(11)
        with unittest.mock.patch.object(wb.core, "INV_ROOT", root):
            imp = wb.impact("c", "delete_entities", values=vals)
        for v in vals:
            self.assertIn(v, imp["lines"][-1])
        self.assertNotIn("more", imp["lines"][-1])

    def test_reset_range_line_per_value(self):
        root, vals = self.case(21, earliest="-7d", latest="now")
        with unittest.mock.patch.object(wb.core, "INV_ROOT", root):
            imp = wb.impact("c", "reset_range", values=vals, earliest="-30d", latest="now")
        starts = [l.split(":")[0] for l in imp["lines"]]
        for v in vals:
            self.assertIn(v, starts)
        self.assertFalse([l for l in imp["lines"] if "more" in l])


if __name__ == "__main__":
    unittest.main()
