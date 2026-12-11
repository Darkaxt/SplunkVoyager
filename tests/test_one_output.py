"""Release 13.2 (O1-O4): one output. The page offers the Report (one self-contained file, the evolution graph inside)
and the Workbook (one Excel file: findings, events, windows, logons, entities, network findings), the Graph tool and
each network run's attack map; files earlier releases wrote stay on disk, unlinked. Invented fixtures only."""
import json
import re
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from test_single_report import make_network, run_incident  # noqa: E402

from voyager import findings_store, xlsx  # noqa: E402

T = 1_760_000_000
LEFTOVERS = ("anomalies_report.html", "anomalies_events.xlsx", "anomalies_facts.json", "auth_report.html",
             "auth_events.xlsx", "auth_facts.json", "auth_events.csv", "graph.html", "graph_entities.xlsx",
             "graph_entities.csv", "incident_report.html", "incident_report.md", "incident_events.xlsx",
             "incident_facts.json")
GRAPH = '<html><body><p id="mark">GRAPH-MARK &amp; "q"</p></body></html>'
ENT_HEAD = ["type", "value", "events", "first_utc", "last_utc", "infrastructure", "in_graph", "sources"]
ENT_ROWS = [["ip", "203.0.113.9", 12, "2025-10-09 08:00:00", "2025-10-09 09:00:00", "", "yes", "web"],
            ["url", "https://shop.example/" + "a" * 40000, 1, "2025-10-09 08:30:00", "2025-10-09 08:30:00", "", "",
             "web"]]


def sheet_names(path):
    with zipfile.ZipFile(path) as z:
        return re.findall(r'<sheet name="([^"]*)"', z.read("xl/workbook.xml").decode("utf-8"))


class PageOutputsTest(unittest.TestCase):
    """O3: an investigation holding every file earlier releases wrote shows only Report, Workbook, the Graph tool
    and the run's attack map."""

    @classmethod
    def setUpClass(cls):
        from app import create_app
        from app.models import database as _db
        from app.services import session as _sess
        from app.services import workbench as wb
        cls.wb = wb
        cls.tmp = tempfile.TemporaryDirectory()
        cls._paths = (_db.DB_PATH, _sess.COOKIE_DIR)
        cls._root = wb.INV_ROOT
        wb.INV_ROOT = Path(cls.tmp.name) / "investigations"
        cls.app = create_app(data_dir=cls.tmp.name)
        cls.token = cls.app.config["VOYAGER_TOKEN"]
        d = cls.d = wb.INV_ROOT / "case"
        (d / "jobs").mkdir(parents=True)
        (d / "entities").mkdir()
        (d / "entities" / "case.json").write_text(json.dumps({"seeds": [{"value": "203.0.113.9"}]}))
        for f in LEFTOVERS:
            (d / "entities" / f).write_text("old")
        (d / "investigation.json").write_text(json.dumps({"slug": "case", "name": "Case"}))
        nd = make_network(d)
        (nd / "report.html").write_text("<html>run report</html>")
        (nd / "attack_map.html").write_text("<html>map</html>")

    @classmethod
    def tearDownClass(cls):
        from app.models import database as _db
        from app.services import session as _sess
        _db.DB_PATH, _sess.COOKIE_DIR = cls._paths
        cls.wb.INV_ROOT = cls._root
        cls.tmp.cleanup()

    def page(self):
        c = self.app.test_client()
        c.environ_base["HTTP_X_VOYAGER_TOKEN"] = self.token
        with mock.patch.object(self.wb, "_spawn", lambda jd: None):      # opening it may queue the report (L6)
            return c.get("/investigations/case").get_data(as_text=True)

    def test_investigation_names_report_and_workbook_only(self):
        inv = self.wb.get_investigation("case")
        self.assertEqual(inv["report"], "entities/incident_report.html")
        self.assertEqual(inv["workbook"], "entities/incident_events.xlsx")
        self.assertEqual(inv["timeline"], "entities/graph.html")       # T1: the timeline is its own page again
        for k in ("graph", "xlsx", "auth", "auth_xlsx", "csv", "auth_csv"):
            self.assertNotIn(k, inv["entities"])
        self.assertEqual([a["name"] for a in inv["entities"]["analyzers"] if a.get("outputs")], [])

    def test_network_run_keeps_its_attack_map_only(self):
        n = self.wb.get_investigation("case")["network"][0]
        self.assertEqual(n["map"], "network/network-1/attack_map.html")
        self.assertNotIn("report", n)

    def test_toolbar_has_report_workbook_and_graph(self):
        toolbar = self.page().split('id="range-editor"')[0]
        self.assertRegex(toolbar, r'id="inv-report"[^>]*href="/inv/case/files/entities/incident_report.html"[^>]*>'
                                  r'Report</a>')
        self.assertRegex(toolbar, r'id="inv-workbook"[^>]*href="/inv/case/files/entities/incident_events.xlsx"[^>]*>'
                                  r'Workbook</a>')
        self.assertIn(">Graph</a>", toolbar)
        self.assertRegex(toolbar, r'id="inv-timeline"[^>]*href="/inv/case/files/entities/graph.html"[^>]*>'
                                  r'Timeline</a>')                  # T1

    def test_page_script_lists_no_other_files(self):
        js = (ROOT / "app" / "static" / "js" / "workbench.js").read_text(encoding="utf-8")
        for gone in ("Open graph", "All entities", "Auth events (CSV)", ".outputs"):
            self.assertNotIn(gone, js)
        self.assertIn("#inv-workbook", js)
        self.assertIn("#inv-timeline", js)                              # T1: shown once a job writes it


class OneOutputTest(unittest.TestCase):
    """O1, O2: the report holds the graph; the workbook holds the entity list and the network findings."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        inv = cls.inv = Path(cls.tmp.name) / "case"
        (inv / "entities").mkdir(parents=True)
        (inv / "investigation.json").write_text(json.dumps({"slug": "case", "name": "Case"}))
        (inv / "entities" / "graph.html").write_text(GRAPH, encoding="utf-8")
        xlsx.write_xlsx(inv / "entities" / "graph_entities.xlsx", [("Entities", ENT_HEAD, ENT_ROWS)])
        nd = make_network(inv)
        findings_store.write(nd / findings_store.FOLDER, {
            "sources": [{"value": "203.0.113.9", "requests": 4, "categories": ["sqli"], "first": T, "last": T + 60}],
            "callbacks": [{"value": "cb.example", "requests": 1, "first": T + 30, "last": T + 30}],
            "credentials": [{"kind": "query", "site": "login.example", "masked": "se****", "requests": 3}]})
        cls.proc = run_incident(inv)
        ed = inv / "entities"
        cls.raw = (ed / "incident_report.html").read_text(encoding="utf-8")
        cls.md = (ed / "incident_report.md").read_text(encoding="utf-8")
        cls.book = ed / "incident_events.xlsx"

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_runs(self):
        self.assertEqual(self.proc.returncode, 0, self.proc.stderr)

    def test_report_links_the_timeline(self):
        # T1 (owner, 2026-12-11): 13.2 squeezed the timeline into a frame of the report, where it could not be used
        self.assertNotIn("<iframe", self.raw)
        self.assertNotIn("GRAPH-MARK", self.raw)
        self.assertIn('href="graph.html"', self.raw)
        from voyager.analyzers import incident
        self.assertIn(f'<meta name="voyager-report" content="{incident.REPORT_VERSION}">', self.raw)
        self.assertIn("graph.html", self.md)

    def test_workbook_sheets(self):
        names = sheet_names(self.book)
        for want in ("Findings", "Events", "Anomalous windows", "Logon events", "Entities", "Network findings"):
            self.assertIn(want, names)

    def test_entities_copied_whole(self):
        rows = list(xlsx.read_rows(self.book, "Entities"))
        self.assertEqual(rows, [ENT_HEAD] + ENT_ROWS)           # the long value whole, not its start and a pointer

    def test_network_findings_listed(self):
        rows = list(xlsx.read_rows(self.book, "Network findings"))
        head, body = rows[0], rows[1:]
        self.assertEqual(head[:3], ["Run", "List", "Value"])
        got = {(r[0], r[1], r[2]) for r in body}
        self.assertIn(("Web logs", "sources", "203.0.113.9"), got)
        self.assertIn(("Web logs", "callbacks", "cb.example"), got)
        cred = [r for r in body if r[1] == "credentials"]
        self.assertEqual(len(cred), 1)
        self.assertIn("login.example", " ".join(str(c) for c in cred[0]))


class ReadRowsTest(unittest.TestCase):
    """The reader returns what write_xlsx was given: escapes undone, long values whole, continued sheets joined."""

    def test_round_trip(self):
        rows = [["a_x0041_b", "line\x01x", 3, 2.5, True, None], ["z" * 70000, "", 0, -1.25, False, "end"]]
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "b.xlsx"
            xlsx.write_xlsx(p, [("S", ["h1", "h2", "h3", "h4", "h5", "h6"], rows)])
            got = list(xlsx.read_rows(p, "S"))
        self.assertEqual(got, [["h1", "h2", "h3", "h4", "h5", "h6"], ["a_x0041_b", "line\x01x", 3, 2.5, True, ""],
                               ["z" * 70000, "", 0, -1.25, False, "end"]])

    def test_continued_sheet_joined(self):
        with tempfile.TemporaryDirectory() as t, mock.patch.object(xlsx, "MAX_ROWS", 3):
            p = Path(t) / "b.xlsx"
            xlsx.write_xlsx(p, [("S", ["h"], [[i] for i in range(5)])])
            self.assertEqual(list(xlsx.read_rows(p, "S")), [["h"], [0], [1], [2], [3], [4]])

    def test_memory_flat_over_rows(self):
        # review of 13.2: rows read stayed attached to the parsed tree, so memory grew with the sheet
        import tracemalloc
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "b.xlsx"
            xlsx.write_xlsx(p, [("S", ["a", "b"], ([i, "v"] for i in range(200_000)))])
            tracemalloc.start()
            n = sum(1 for _ in xlsx.read_rows(p, "S"))
            peak = tracemalloc.get_traced_memory()[1]
            tracemalloc.stop()
        self.assertEqual(n, 200_001)
        self.assertLess(peak, 8 << 20)

    def test_damaged_entity_list_leaves_the_sheet_empty(self):
        # review of 13.2: a damaged graph_entities.xlsx must not sink the report
        from voyager.analyzers import incident
        with tempfile.TemporaryDirectory() as t:
            ed_ = Path(t)
            with zipfile.ZipFile(ed_ / "graph_entities.xlsx", "w") as z:
                z.writestr("xl/workbook.xml", '<sheets><sheet name="Entities" sheetId="1"/></sheets>')
                z.writestr("xl/worksheets/sheet1.xml", "<worksheet><sheetData><row")
            self.assertEqual(list(incident._entity_rows(ed_, xlsx)), [])

    def test_missing_sheet_is_empty(self):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "b.xlsx"
            xlsx.write_xlsx(p, [("S", ["h"], [])])
            self.assertEqual(list(xlsx.read_rows(p, "Other")), [])


if __name__ == "__main__":
    unittest.main()
