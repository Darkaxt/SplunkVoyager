"""Stage 4.3 (W7, W8, U1): investigations of every earlier layout still open, list, re-analyse and remove; removing
values, runs or the whole entity mapping takes the Stage 4.3 stores with it."""
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import test_mapper_stream as tms  # noqa: E402


def investigation(root, slug):
    d = Path(root) / slug
    (d / "jobs").mkdir(parents=True)
    (d / "investigation.json").write_text(json.dumps({"slug": slug, "name": slug, "earliest": "-7d"}))
    return d


def job(d, jid, kind="network"):
    (d / "jobs" / jid).mkdir(parents=True)
    (d / "jobs" / jid / "job.json").write_text(json.dumps({"id": jid, "kind": kind, "title": jid, "status": "done",
                                                           "steps": []}))


class OlderLayoutsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name, "investigations")
        from app.services import workbench as wb
        self.wb = wb
        p1 = unittest.mock.patch.object(wb.core, "INV_ROOT", self.root)
        p2 = unittest.mock.patch.object(wb.jobs, "_spawn", lambda jd: None)
        p1.start()
        p2.start()
        self.addCleanup(p1.stop)
        self.addCleanup(p2.stop)

    def old_case(self):
        """Release 3.2: raw part files, auth_events.jsonl beside the report, a network run with its export."""
        d = investigation(self.root, "old")
        ed = d / "entities"
        tms.legacy_case(ed)
        (ed / "graph.html").write_text("old graph")
        (ed / "auth_events.jsonl").write_text("")
        job(d, "network-old")
        nd = d / "network" / "network-old"
        (nd / "export").mkdir(parents=True)
        (nd / "export" / "part-0001.jsonl").write_text("{}\n")
        (nd / "requests.jsonl.gz").write_bytes(b"")
        return d

    def test_old_investigation_opens_lists_and_reanalyses(self):
        d = self.old_case()
        before = {p: p.read_bytes() for p in (d / "entities").rglob("part-*")}
        self.assertIn("old", [i["slug"] for i in self.wb.list_investigations()])
        inv = self.wb.get_investigation("old")
        run = next(r for r in inv["network"] if r["job"] == "network-old")
        self.assertTrue(run["can_reanalyse"])
        steps = json.loads((d / "jobs" / self.wb.reanalyze_network("old", "network-old") / "job.json").read_text())["steps"]
        self.assertIn("Payload analysis", [s["name"] for s in steps])          # the old run's export, batch path
        r = subprocess.run([sys.executable, str(ROOT / "auth_analysis.py"), str(d)], capture_output=True, text=True,
                           cwd=ROOT)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue((d / "entities" / "auth_report.html").is_file())
        self.assertEqual({p: p.read_bytes() for p in (d / "entities").rglob("part-*")}, before)    # never changed
        g = tms.shape(d / "entities")                                   # read into the one store (spec R13)
        self.assertTrue(any(st == "fw:traffic" for _, st, _ in g["seen"]))

    def test_removal_takes_the_new_stores(self):
        d = investigation(self.root, "new")
        ed = d / "entities"
        old = Path(self.tmp.name, "src")
        tms.legacy_case(old)
        tms.stream_copy(old, ed)
        self.assertFalse(list(ed.rglob("part-*")))
        jid = self.wb.delete_entities("new", [tms.A2])                           # a value searched alone
        # Release 13 (K1): the report is written again (no Splunk instance here, so no graph); say it finished
        self.wb._modify_job(d / "jobs" / jid, lambda j: j.update(status="done"))
        con = sqlite3.connect(ed / "mapper.db")
        try:
            runs = {r for (r,) in con.execute("SELECT run FROM pull_window UNION SELECT run FROM ent")}
        finally:
            con.close()
        self.assertFalse([r for r in runs if r.startswith("seeds/03_a2/")])
        self.assertTrue([r for r in runs if r.startswith("seeds/04_b2/")])
        self.wb.delete_entities("new")
        self.assertFalse(ed.exists())
        job(d, "network-1")
        nd = d / "network" / "network-1"
        nd.mkdir(parents=True)
        for f in ("stream.db", "attack.db"):
            sqlite3.connect(nd / f).close()
        imp = self.wb.impact("new", "delete_job", jid="network-1")
        self.assertIn("what was kept from Splunk", " ".join(imp["lines"]))
        self.wb.delete_job("new", "network-1")
        self.assertFalse(nd.exists())


if __name__ == "__main__":
    unittest.main()
