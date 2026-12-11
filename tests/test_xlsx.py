"""Stage 4.2 (X1): Voyager's workbooks hold every value as text, whole, never as a formula."""
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import openpyxl

from voyager import xlsx

FORMULAS = ['=HYPERLINK("http://x.example","y")', "+1", "-1+2", "@SUM(A1)", "=1+1", "\t=cmd"]
ODD = ["a\x00b", "esc\x1b[0m", "bell\x07", "lone \ud800 surrogate", "_x0041_", "x_x00e9_y", "tab\tnl\ncr\r", "é漢🙂"]


def read(path):
    wb = openpyxl.load_workbook(path)
    return {ws.title: [[c.value for c in row] for row in ws.iter_rows()] for ws in wb.worksheets}, wb


class WriterTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.p = Path(self.d.name) / "out.xlsx"

    def tearDown(self):
        self.d.cleanup()

    def test_formula_looking_values_stay_text(self):
        xlsx.write_xlsx(self.p, [("Values", ["v"], [[v] for v in FORMULAS])])
        sheets, wb = read(self.p)
        self.assertEqual([r[0] for r in sheets["Values"][1:]], FORMULAS)
        for row in wb["Values"].iter_rows(min_row=2):
            self.assertEqual(row[0].data_type, "s")
        with zipfile.ZipFile(self.p) as z:
            xml = z.read("xl/worksheets/sheet1.xml").decode()
        self.assertNotIn("<f>", xml)
        self.assertNotIn("<f ", xml)

    def test_odd_characters_round_trip(self):
        xlsx.write_xlsx(self.p, [("Values", ["v"], [[v] for v in ODD])])
        got = [r[0] for r in read(self.p)[0]["Values"][1:]]
        # openpyxl reads Excel's _xHHHH_ escapes back as text; decode them as Excel does
        self.assertEqual([xlsx.unescape(v) for v in got], ODD)

    def test_long_value_kept_whole(self):
        long = "".join(chr(65 + i % 26) for i in range(1000)) + "END"
        with mock.patch.object(xlsx, "MAX_CELL", 100):
            r = xlsx.write_xlsx(self.p, [("Values", ["id", "v"], [[1, "short"], [2, long]])])
        self.assertEqual(r["long_values"], 1)
        sheets = read(self.p)[0]
        cell = sheets["Values"][2][1]
        self.assertLessEqual(len(cell), 100)
        self.assertIn("Long values", cell)
        self.assertEqual(sheets["Long values"][0], ["value", "part", "text"])
        parts = [row for row in sheets["Long values"][1:] if row[0] == "L1"]
        self.assertEqual("".join(row[2] for row in sorted(parts, key=lambda r: r[1])), long)

    def test_split_pieces_each_read_back_exactly(self):
        # every piece is its own cell, so each must decode on its own: a cut never lands inside an escape,
        # including the protected literal _x005F_x0041_ whose closing "_" also opens a lookalike
        for token in ("_x0041_", "\x07", "_x0041_\x07_x00e9_"):
            for off in range(30):
                v = "a" * off + token + "b" * 40
                pieces = xlsx._pieces(xlsx.escape(v), 20)
                with self.subTest(token=token, off=off):
                    self.assertTrue(all(len(p) <= 20 for p in pieces))
                    self.assertEqual("".join(xlsx.unescape(p) for p in pieces), v)

    def test_rows_continue_on_next_sheet(self):
        with mock.patch.object(xlsx, "MAX_ROWS", 4):            # header + 3 rows per sheet
            r = xlsx.write_xlsx(self.p, [("Events", ["n"], [[i] for i in range(8)])])
        sheets = read(self.p)[0]
        self.assertEqual(r["sheets"], ["Events", "Events (2)", "Events (3)"])
        self.assertEqual(r["rows"], 8)
        got = []
        for name in r["sheets"]:
            self.assertEqual(sheets[name][0], ["n"])
            got += [row[0] for row in sheets[name][1:]]
        self.assertEqual(got, list(range(8)))

    def test_types(self):
        xlsx.write_xlsx(self.p, [("T", ["a", "b", "c", "d", "e", "f", "g"],
                                  [[1, 2.5, True, None, 1234567890123456789, float("nan"), {"k": 1}]])])
        row = read(self.p)[0]["T"][1]
        self.assertEqual(row[:4], [1, 2.5, True, None])
        self.assertEqual(row[4], "1234567890123456789")
        self.assertEqual(row[5], "nan")
        self.assertEqual(row[6], "{'k': 1}")

    def test_sheet_names_made_valid_and_unique(self):
        r = xlsx.write_xlsx(self.p, [("a/b:c*d?e[f]g\\h and a long tail past thirty-one", ["x"], [[1]]),
                                     ("a/b:c*d?e[f]g\\h and a long tail past thirty-one", ["x"], [[2]])])
        self.assertEqual(len(set(r["sheets"])), 2)
        for n in r["sheets"]:
            self.assertLessEqual(len(n), 31)
            self.assertFalse(set(n) & set("[]:*?/\\"))
        self.assertEqual(set(read(self.p)[0]), set(r["sheets"]))

    def test_streams_rows(self):
        """A generator of rows is consumed once, never listed: memory does not grow with rows."""
        seen = []

        def gen():
            for i in range(5000):
                seen.append(i)
                yield [i, "x" * 10]
        xlsx.write_xlsx(self.p, [("S", ["i", "x"], gen())])
        self.assertEqual(len(seen), 5000)
        self.assertEqual(read(self.p)[0]["S"][-1], [4999, "x" * 10])
        self.assertFalse(list(Path(self.d.name).glob("*.tmp")))


ROOT = Path(__file__).resolve().parent.parent


class InvestigationFilesTest(unittest.TestCase):
    """X2-X4: the investigation page links the workbooks (and an older investigation's CSVs), the route serves
    them as downloads, removing mapped values removes new and old files."""

    @classmethod
    def setUpClass(cls):
        import json
        cls.tmp = tempfile.TemporaryDirectory()
        import voyager_settings
        cls.vs = voyager_settings
        cls._orig = voyager_settings.SETTINGS_PATH
        voyager_settings.SETTINGS_PATH = Path(cls.tmp.name) / "settings.json"
        from app import create_app
        cls.c = create_app().test_client()
        from app.services import workbench as wb
        cls.wb = wb
        cls.root = Path(cls.tmp.name) / "investigations"
        new, old = ("graph_entities.xlsx", "auth_events.xlsx", "auth_events.jsonl"), ("graph_entities.csv", "auth_events.csv")
        # rm-new / rm-old: the removal test's own copies, so test order does not matter
        for slug, files in (("new", new), ("old", old), ("rm-new", new), ("rm-old", old)):
            ed = cls.root / slug / "entities"
            ed.mkdir(parents=True)
            (cls.root / slug / "investigation.json").write_text(json.dumps({"slug": slug, "name": slug}))
            (ed / "case.json").write_text(json.dumps({"seeds": [{"value": "x"}]}))
            for f in files:
                (ed / f).write_bytes(b"PK")
        cls.patch = mock.patch.object(wb, "INV_ROOT", cls.root)
        cls.patch.start()

    @classmethod
    def tearDownClass(cls):
        cls.patch.stop()
        cls.vs.SETTINGS_PATH = cls._orig
        cls.tmp.cleanup()

    def test_links(self):
        e = self.wb.get_investigation("new")["entities"]
        self.assertEqual((e["xlsx"], e["auth_xlsx"]), ("entities/graph_entities.xlsx", "entities/auth_events.xlsx"))
        self.assertFalse(e["csv"] or e["auth_csv"])
        e = self.wb.get_investigation("old")["entities"]
        self.assertEqual((e["csv"], e["auth_csv"]), ("entities/graph_entities.csv", "entities/auth_events.csv"))
        self.assertFalse(e["xlsx"] or e["auth_xlsx"])
        js = (ROOT / "app" / "static" / "js" / "workbench.js").read_text(encoding="utf-8")
        self.assertIn("All entities (Excel)", js)
        labels = {o["file"]: o["label"] for a in self.wb.analyzers("new") if a["name"] == "incident"
                  for o in a["outputs"]}
        self.assertEqual(labels["incident_events.xlsx"], "Incident events (Excel)")  # the plugin's link text (P3)
        self.assertIn("o.label", js)

    def test_route_serves_workbooks(self):
        r = self.c.get("/inv/new/files/entities/auth_events.xlsx")
        self.assertEqual(r.status_code, 200)
        self.assertIn("attachment", r.headers.get("Content-Disposition", ""))
        r.close()
        self.assertEqual(self.c.get("/inv/new/files/entities/auth_events.jsonl").status_code, 404)

    def test_route_serves_the_markdown_report(self):
        # Release 11: the incident report's Markdown copy, for tickets, downloads
        (self.root / "new" / "entities" / "incident_report.md").write_text("# Report", encoding="utf-8")
        r = self.c.get("/inv/new/files/entities/incident_report.md")
        self.assertEqual(r.status_code, 200)
        self.assertIn("attachment", r.headers.get("Content-Disposition", ""))
        r.close()

    def test_removing_values_removes_new_and_old_files(self):
        for slug in ("rm-new", "rm-old"):
            self.wb.delete_entities(slug, ["x"])
            self.assertEqual(sorted(p.name for p in (self.root / slug / "entities").iterdir()), ["case.json"])


class ExportsTest(unittest.TestCase):
    """X5-X6: the query results and the SQL console export workbooks (every row, values as text); no page builds
    a CSV."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        import voyager_settings
        cls.vs = voyager_settings
        cls._orig = voyager_settings.SETTINGS_PATH
        voyager_settings.SETTINGS_PATH = Path(cls.tmp.name) / "settings.json"
        from app import create_app
        app = create_app()
        cls.c = app.test_client()
        cls.h = {"X-Voyager-Token": app.config["VOYAGER_TOKEN"]}
        from tests.test_attack_map_nocaps import make_store
        cls.nd = Path(cls.tmp.name) / "inv" / "network" / "j1"
        make_store(cls.nd)

    @classmethod
    def tearDownClass(cls):
        cls.vs.SETTINGS_PATH = cls._orig
        cls.tmp.cleanup()

    def sql_xlsx(self, q):
        from app.routes import workbench as rw
        with mock.patch.object(rw, "_run_dir", return_value=self.nd):
            return self.c.post("/api/inv/case/network/j1/map/sql.xlsx", json={"sql": q}, headers=self.h)

    def test_sql_export_has_every_row(self):
        r = self.sql_xlsx("WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM c WHERE n < 2500) "
                          "SELECT n, '=1+' || n AS f FROM c")
        self.assertEqual(r.status_code, 200)
        self.assertIn("attachment", r.headers.get("Content-Disposition", ""))
        import io
        ws = openpyxl.load_workbook(io.BytesIO(r.data)).active
        rows = [[c.value for c in row] for row in ws.iter_rows()]
        self.assertEqual(rows[0], ["n", "f"])
        self.assertEqual(len(rows), 2501)                                # past the console's 1,000
        self.assertEqual(rows[-1], [2500, "=1+2500"])
        self.assertTrue(all(c.data_type != "f" for row in ws.iter_rows() for c in row))

    def test_sent_workbook_is_removed(self):
        import tempfile as tf
        d = Path(self.tmp.name) / "temp"
        d.mkdir()
        with mock.patch.object(tf, "tempdir", str(d)):
            r = self.sql_xlsx("SELECT 1 AS one")
            self.assertEqual(r.status_code, 200)
            self.assertTrue(r.data.startswith(b"PK"))
            r.close()
            bad = self.sql_xlsx("SELECT * FROM no_such_table")
            self.assertEqual(bad.status_code, 400)
        self.assertEqual(list(d.iterdir()), [])

    def test_sql_export_refuses_writes(self):
        r = self.sql_xlsx("DELETE FROM ip")
        self.assertEqual(r.status_code, 400)
        import attack_store
        self.assertEqual(attack_store.query(self.nd / "attack.db", "SELECT count(*) FROM ip")[1], [[7]])

    def test_execution_export_keeps_long_values_whole(self):
        import io
        from app.routes import api
        long = "x" * 1000 + "END"
        res = {"fields": ["v", "w"], "rows": [["=1+1", long], [{"k": 1}, None]]}
        with mock.patch.object(api.QueryExecution, "get_execution_details", return_value={"query_definition_id": 1}), \
                mock.patch.object(api.QueryDefinition, "get_by_id", return_value={"results": res}), \
                mock.patch.object(xlsx, "MAX_CELL", 100):
            r = self.c.get("/api/query/execution/1/export/xlsx", headers=self.h)
        self.assertEqual(r.status_code, 200)
        wb = openpyxl.load_workbook(io.BytesIO(r.data))
        rows = [[c.value for c in row] for row in wb.worksheets[0].iter_rows()]
        self.assertEqual(rows[0], ["v", "w"])
        self.assertEqual(rows[1][0], "=1+1")
        self.assertEqual(rows[2], ['{"k": 1}', None])
        parts = [row for row in wb["Long values"].iter_rows(min_row=2, values_only=True)]
        self.assertEqual("".join(p[2] for p in sorted(parts, key=lambda p: p[1])), long)

    def test_no_page_builds_a_csv(self):
        pages = ["app/templates/execution_detail.html", "app/static/js/execution_detail.js", "app/static/js/query.js",
                 "app/static/js/main.js", "templates/reports/attack_map_app.html"]
        for f in pages:
            text = (ROOT / f).read_text(encoding="utf-8")
            for bad in ("text/csv", "export-csv", "Export CSV", "sqlcsv", ".csv"):
                self.assertFalse(bad in text, f"{bad} in {f}")
        self.assertIn("sql.xlsx", (ROOT / "templates" / "reports" / "attack_map_app.html").read_text(encoding="utf-8"))
        self.assertIn("/export/xlsx", (ROOT / "app/static/js/query.js").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
