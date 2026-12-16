"""Stage 6 (P2, P5 for auth): the authentication analysis as the `auth` plugin gives the outputs Release 4 gave.

GOLDEN was computed from the Release 4 code (voyager/auth_analysis.py, bf_check.py, auth_samples.py at 9960548)
on tests/auth_fixture.py's dump with outputs() below, before the code moved. The report's since Release 18.90, whose
account summaries also say whether a lock was followed by an unlock (unlocked_after_lock): its only difference.
"""
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import auth_fixture  # noqa: E402

TITLE = "Golden <auth> & co"

GOLDEN = {                  # from the Release 4 code; see the module docstring
    "report": "b4ade6d08eef4057731eecdbb42dfe674cc9ed20558970fa139403c47db89452",
    "rows": 23,
    "xlsx": "720c4b5191a640a1b86f62f316ca981caa64898b2deadda897861dfece79e1e5",
    "bf": "1d105ab2d3123e9877479405a5bc8e85a4e32eab03f00add9223df936c289aab",
    "samples": "27094173de2ac436ef0ed8c8e343d7b644c0fe2b1b77f83bae92218a9cd70926",
}


def _sha(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def norm_html(text):
    return re.sub(r'"generated":\s*"[^"]*"', '"generated": ""', text)


def xlsx_rows(path):
    import openpyxl
    wb = openpyxl.load_workbook(path, read_only=True)
    try:
        return [[("" if v is None else str(v)) for v in row] for row in wb.active.iter_rows(values_only=True)]
    finally:
        wb.close()


def run(*argv):
    r = subprocess.run([sys.executable, "-B", *argv], capture_output=True, text=True, cwd=ROOT,
                       encoding="utf-8")
    if r.returncode:
        raise AssertionError(f"{argv}: {r.stderr}")
    return r


def outputs(case, report, bf, samples):
    """The fixture's outputs through the three commands given as argv prefixes (module and subcommand)."""
    case = Path(case)
    out = case / "out"
    out.mkdir(exist_ok=True)
    run(*report, str(case), "-o", str(out / "auth_report.html"), "--title", TITLE)
    rows = xlsx_rows(out / "auth_events.xlsx")
    b = run(*bf, str(case))
    run(*samples, str(case), "-o", str(out / "samples.txt"))
    st = (out / "samples.txt").read_text(encoding="utf-8").replace(str(case / "entities" / "seeds"), "<SEEDS>")
    return {"report": _sha(norm_html((out / "auth_report.html").read_text(encoding="utf-8"))),
            "rows": len(rows), "xlsx": _sha(json.dumps(rows)), "bf": _sha(b.stdout), "samples": _sha(st)}


OLD = (["-m", "voyager.auth_analysis"], ["-m", "voyager.bf_check"], ["-m", "voyager.auth_samples"])
NEW = (["-m", "voyager.analyzers.auth.cli", "report"], ["-m", "voyager.analyzers.auth.cli", "bf"],
       ["-m", "voyager.analyzers.auth.cli", "samples"])


class GoldenTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.case = Path(self.tmp.name, "case")
        auth_fixture.build(self.case)

    def test_old_commands_unchanged(self):
        self.assertEqual(outputs(self.case, *OLD), GOLDEN)

    def test_new_subcommands_same(self):
        self.assertEqual(outputs(self.case, *NEW), GOLDEN)

    def test_plugin_analyze_same_and_facts(self):
        from voyager import analyzers, mapper_store as ms
        from voyager.analyzers import facts as fx
        a = analyzers.get("auth")
        self.assertIsNotNone(a)
        self.assertFalse(a.broken)
        self.assertEqual(a.outputs, ("auth_report.html", "auth_events.xlsx", "auth_facts.json"))
        ed = self.case / "entities"
        ms.ingest_legacy(ed, log=lambda m: None)
        out = Path(self.tmp.name, "plugin")
        out.mkdir()
        summary = a.analyze(a.events(ed), out, {"title": TITLE, "entities_dir": str(ed)})
        self.assertEqual(summary["logons"], 18)
        self.assertEqual(_sha(norm_html((out / "auth_report.html").read_text(encoding="utf-8"))), GOLDEN["report"])
        self.assertEqual(_sha(json.dumps(xlsx_rows(out / "auth_events.xlsx"))), GOLDEN["xlsx"])
        doc = fx.validate(json.loads((out / "auth_facts.json").read_text(encoding="utf-8")))
        self.assertEqual(doc["analyzer"], "auth")
        logons = {}
        for r in doc["relations"]:
            if r["kind"].startswith("logon "):
                logons[r["kind"][6:]] = logons.get(r["kind"][6:], 0) + r["count"]
        self.assertEqual(logons, {"invalid credentials": 11, "locked": 3, "success": 4})
        ids = {(e["kind"], e["id"]) for e in doc["entities"]}
        self.assertIn(("account", "BS_APP@dbclu1.example"), ids)
        self.assertIn(("ip", "10.9.8.7"), ids)
        for r in doc["relations"]:
            for end in (r["source"], r["target"]):
                kind, _, eid = end.partition(":")
                self.assertIn((kind, eid), ids, end)

    def test_parser_modules(self):
        from voyager.analyzers.auth import parsers
        from voyager.analyzers.auth.parsers import linux, oracle, windows
        self.assertIs(parsers.parser_for("oracle:audit:db"), oracle.p_audit_db)
        self.assertIs(parsers.parser_for("oracle:listener:xml"), oracle.p_listener)
        self.assertIs(parsers.parser_for("XmlWinEventLog:Security"), windows.p_windows)
        self.assertIs(parsers.parser_for("linux_secure"), linux.p_linux)
        self.assertIsNone(parsers.parser_for("web:access"))
        for mod in (oracle, windows, linux):
            self.assertTrue(mod.SOURCETYPES)
        from voyager import auth_analysis, bf_check, auth_samples
        from voyager.analyzers.auth import bf, report, samples
        self.assertIs(auth_analysis, report)
        self.assertIs(bf_check, bf)
        self.assertIs(auth_samples, samples)
        self.assertIs(auth_analysis.p_alert, oracle.p_alert)


if __name__ == "__main__":
    unittest.main()
