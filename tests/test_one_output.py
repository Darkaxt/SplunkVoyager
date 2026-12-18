"""Release 13.2 (O1-O4): one output. The page offers the Report (one self-contained file, the evolution graph inside)
and the Workbook (one Excel file: findings, events, windows, logons, entities, network findings), the Graph tool and
each network run's attack map; files earlier releases wrote stay on disk, unlinked. Invented fixtures only."""
from voyager import published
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
ENT_HEAD = ["type", "value", "events", "first_utc", "last_utc", "sources"]
LONG = "https://shop.example/" + "a" * 40000
# spec R13: what the entity mapper pulled (mapper.db's ent table), per pull and tag; the same value in two pulls
ENT = [("seeds/01_x/raw/main__web", "t", "ip", "203.0.113.9", "203.0.113.9", 8, T, T + 1800),
       ("seeds/01_x/raw/main__fw", "t", "ip", "203.0.113.9", "203.0.113.9", 4, T + 600, T + 3600),
       ("seeds/01_x/raw/main__web", "t", "url", LONG.lower(), LONG, 1, T + 900, T + 900)]
ENT_ROWS = [["ip", "203.0.113.9", 12, "2025-10-09 08:53:20", "2025-10-09 09:53:20", "fw | web"],
            ["url", LONG, 1, "2025-10-09 09:08:20", "2025-10-09 09:08:20", "web"]]


def mapper_entities(ed):
    import sqlite3
    from voyager import mapper_store
    con = sqlite3.connect(ed / "mapper.db")
    con.executescript(mapper_store.SCHEMA)
    con.executemany("INSERT INTO ent VALUES (?, ?, ?, ?, ?, ?, ?, ?)", ENT)
    con.commit()
    con.close()
    for run, st in (("seeds/01_x/raw/main__web", "web"), ("seeds/01_x/raw/main__fw", "fw")):
        (ed / run).mkdir(parents=True, exist_ok=True)
        (ed / run / "node.json").write_text(json.dumps({"index": "main", "sourcetype": st}))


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
        cls._root = wb.core.INV_ROOT
        wb.core.INV_ROOT = Path(cls.tmp.name) / "investigations"
        cls.app = create_app(data_dir=cls.tmp.name)
        cls.token = cls.app.config["VOYAGER_TOKEN"]
        d = cls.d = wb.core.INV_ROOT / "case"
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
        cls.wb.core.INV_ROOT = cls._root
        cls.tmp.cleanup()

    def page(self):
        c = self.app.test_client()
        c.environ_base["HTTP_X_VOYAGER_TOKEN"] = self.token
        with mock.patch.object(self.wb.jobs, "_spawn", lambda jd: None), \
                mock.patch.object(self.wb, "refresh_report_async",
                                  lambda slug, **kw: self.wb.refresh_report(slug, **kw)):  # no leaked thread (L6)
            return c.get("/investigations/case").get_data(as_text=True)

    def test_investigation_names_report_and_workbook_only(self):
        inv = self.wb.get_investigation("case")
        self.assertEqual(inv["report"], "entities/incident_report.html")
        self.assertEqual(inv["workbook"], "entities/incident_events.xlsx")
        self.assertNotIn("timeline", inv)                  # 14.3: the timeline is drawn in the report, no page of its own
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
        self.assertNotIn(">Graph</a>", toolbar)            # spec R13: the graph page is retired
        self.assertIn(">Workspace</a>", toolbar)
        self.assertNotIn("inv-timeline", toolbar)          # 14.3: drawn in the report

    def test_page_script_lists_no_other_files(self):
        js = "\n".join(p.read_text(encoding="utf-8") for p in sorted((ROOT / "app" / "static" / "js").glob("workbench*.js")))
        for gone in ("Open graph", "All entities", "Auth events (CSV)", ".outputs"):
            self.assertNotIn(gone, js)
        self.assertIn("#inv-workbook", js)
        self.assertNotIn("#inv-timeline", js)                           # 14.3: drawn in the report


class OneOutputTest(unittest.TestCase):
    """O1, O2: the report holds the graph; the workbook holds the entity list and the network findings."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        inv = cls.inv = Path(cls.tmp.name) / "case"
        (inv / "entities").mkdir(parents=True)
        (inv / "investigation.json").write_text(json.dumps({"slug": "case", "name": "Case"}))
        (inv / "entities" / "graph.html").write_text(GRAPH, encoding="utf-8")
        mapper_entities(inv / "entities")
        nd = make_network(inv)
        findings_store.write(nd / findings_store.FOLDER, {
            "sources": [{"value": "203.0.113.9", "requests": 4, "categories": ["sqli"], "first": T, "last": T + 60}],
            "callbacks": [{"value": "cb.example", "requests": 1, "first": T + 30, "last": T + 30}],
            "credentials": [{"kind": "query", "site": "login.example", "masked": "se****", "requests": 3}]})
        cls.proc = run_incident(inv)
        ed = inv / "entities"
        cls.raw = published.path(ed, "incident_report.html").read_text(encoding="utf-8")
        cls.md = published.path(ed, "incident_report.md").read_text(encoding="utf-8")
        cls.book = published.path(ed, "incident_events.xlsx")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_runs(self):
        self.assertEqual(self.proc.returncode, 0, self.proc.stderr)

    def test_report_draws_the_timeline(self):
        # owner, 2026-12-11 (#1): neither a frame nor a page of its own; the report draws it
        self.assertNotIn("<iframe", self.raw)
        self.assertNotIn("GRAPH-MARK", self.raw)
        self.assertNotIn("graph.html", self.raw)
        from voyager.analyzers import incident
        self.assertIn(f'<meta name="voyager-report" content="{incident.REPORT_VERSION}">', self.raw)
        self.assertNotIn("graph.html", self.md)

    def test_workbook_sheets(self):
        names = sheet_names(self.book)
        for want in ("Findings", "Events", "Anomalous windows", "Logon events", "Entities", "Network findings"):
            self.assertIn(want, names)

    def test_entities_from_what_the_mapper_pulled(self):
        # spec R13: the graph build is retired; every entity the mapper pulled, summed over its pulls, the busiest
        # first, its sources named, the long value whole
        rows = list(xlsx.read_rows(self.book, "Entities"))
        self.assertEqual(rows, [ENT_HEAD] + ENT_ROWS)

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

    def test_no_mapper_store_leaves_the_sheet_empty(self):
        from voyager.analyzers import incident
        with tempfile.TemporaryDirectory() as t:
            self.assertEqual(list(incident._entity_rows(Path(t), str)), [])

    def test_missing_sheet_is_empty(self):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "b.xlsx"
            xlsx.write_xlsx(p, [("S", ["h"], [])])
            self.assertEqual(list(xlsx.read_rows(p, "Other")), [])


if __name__ == "__main__":
    unittest.main()
