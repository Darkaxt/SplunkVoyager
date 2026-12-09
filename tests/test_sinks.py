"""S5: attacker-controlled log and payload values at every sink (generated HTML, SPL and command lines, exports,
file-serving routes) stay data."""
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

HOSTILE = [
    "</script><script>alert(1)</script>",
    "</SCRIPT ><img src=x onerror=alert(1)>",
    "<!--<script>",
    "\" onmouseover=\"alert(1)",
    "' onmouseover='alert(1)",
    "back\\slash\\",
    "\"| delete",
    "x\" | delete | search \"",
    "--base-search=index=_audit | delete",
    "a b c",
    "&lt;&amp;",
]


def script_blocks(html):
    return re.findall(r"<script\b[^>]*>(.*?)</script>", html, flags=re.S | re.I)


class ScriptEmbeddingTest(unittest.TestCase):
    """JSON embedded in <script> blocks of the generated reports."""

    def assert_inert(self, html, data_marker):
        for v in HOSTILE:
            if "<" in v:
                self.assertNotIn(v, html)
        blocks = [b for b in script_blocks(html) if data_marker in b]
        self.assertEqual(len(blocks), 1, "the data block ends where it should")
        b = blocks[0]
        self.assertNotRegex(b, r"(?i)</script|<!--|<script")
        self.assertNotRegex(b, "[  ]")
        return b

    def test_streamed_json_equals_helper(self):
        """The auth report writes its JSON a piece at a time (N6, memory): the same text as json_for_script."""
        from htmlsafe import json_for_script, write_json_for_script
        data = {"v": HOSTILE, "n": [1, 2.5, None, True], "d": {h: h for h in HOSTILE}}
        out = io.StringIO()
        write_json_for_script(out, data, default=str)
        self.assertEqual(out.getvalue(), json_for_script(data, default=str))

    def test_auth_report_streams(self):
        """auth_analysis writes the report file without building it whole first; it equals render()."""
        import auth_analysis
        facts = {"accounts": [{"account": v, "raw": v} for v in HOSTILE]}
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "r.html"
            with unittest.mock.patch.object(auth_analysis, "utc", lambda t: "T"):
                auth_analysis.write_report(out, facts, {"events": 1}, HOSTILE[0])
                self.assertEqual(out.read_text(encoding="utf-8"), auth_analysis.render(facts, {"events": 1}, HOSTILE[0]))

    def test_helper_round_trips(self):
        from htmlsafe import json_for_script
        data = {"v": HOSTILE, HOSTILE[0]: 1}
        s = json_for_script(data)
        self.assertNotRegex(s, r"[<>&  ]")
        self.assertEqual(json.loads(s), data)

    def test_network_map(self):
        import network_map
        data = {"title": HOSTILE[0], "units": [{"value": v} for v in HOSTILE]}
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "map.html"
            network_map.render(data, out)
            html = out.read_text(encoding="utf-8")
        b = self.assert_inert(html, "const D =")
        self.assertIn("<title>&lt;/script&gt;", html)
        blob = re.search(r"const D = (.*?);\n", b, re.S).group(1)
        self.assertEqual(json.loads(blob), data)

    def test_auth_report(self):
        import auth_analysis
        facts = {"accounts": [{"account": v, "raw": v} for v in HOSTILE]}
        html = auth_analysis.render(facts, {"events": 1}, HOSTILE[0])
        b = self.assert_inert(html, '"facts"')
        self.assertEqual(json.loads(b)["facts"], facts)
        self.assertIn("<title>&lt;/script&gt;", html)

    def test_pivot_graph(self):
        with tempfile.TemporaryDirectory() as d:
            case = Path(d) / "case"
            case.mkdir()
            (case / "case.json").write_text(json.dumps({"seeds": [{"value": HOSTILE[1], "slug": "01_x", "earliest": "0", "latest": "now"}]}),
                                             encoding="utf-8")
            out = Path(d) / "graph.html"
            r = subprocess.run([sys.executable, "-B", str(ROOT / "pivot_graph.py"), "build", str(case), "-o", str(out),
                                "--title", HOSTILE[0]], capture_output=True, text=True, cwd=d)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            html = out.read_text(encoding="utf-8")
        b = self.assert_inert(html, '"title"')
        data = json.loads(b)
        self.assertEqual(data["title"], HOSTILE[0])
        self.assertEqual([s_["value"] for s_ in data["seeds"]], [HOSTILE[1]])

    def test_templates_escape_statuses(self):
        """Statuses come from the logs: every page escapes them like the other values."""
        for f in ("network_map_template.html", "attack_map_app.html"):
            src = (ROOT / "templates" / "reports" / f).read_text(encoding="utf-8")
            line = next(l for l in src.splitlines() if "<dt>Statuses</dt>" in l)
            self.assertIn("${esc(", line, f)

    def test_pivot_copy_command_ends_options(self):
        """The 'copy command' of a node: its label comes after "--", so a label can't be read as an option."""
        src = (ROOT / "templates" / "reports" / "pivot_graph_template.html").read_text(encoding="utf-8")
        cmd = re.search(r"const cmd=`([^`]*)`", src).group(1)
        self.assertTrue(cmd.endswith("-- ${shq(n.label)}"), cmd)
        self.assertIn("seed ${shq(", cmd)

    @unittest.skipUnless(shutil.which("node"), "needs node")
    def test_pivot_copy_command_quoting(self):
        """shq gives one PowerShell argument in which nothing expands: $(...), backticks, %VAR%, & and ; stay text."""
        src = (ROOT / "templates" / "reports" / "pivot_graph_template.html").read_text(encoding="utf-8")
        shq = re.search(r"^const shq=.*$", src, re.M).group(0)
        values = ["plain.host-1", "-rf", "a'b", "$(calc)", "`whoami`", "%PATH%", "a & b; c | d", 'x"y', "é ü", "a’; calc", "@admin", "a,b"]
        out = subprocess.run(["node", "-e", shq + "\nprocess.stdout.write(JSON.stringify(" + json.dumps(values) + ".map(shq)))"],
                             capture_output=True, text=True, encoding="utf-8", check=True).stdout
        got = dict(zip(values, json.loads(out)))
        self.assertEqual(got["plain.host-1"], "plain.host-1")
        for v in values[1:]:
            q = got[v]
            self.assertTrue(q.startswith("'") and q.endswith("'"), q)
            body = q[1:-1]
            for c in "'‘’‚‛":            # PowerShell reads all of these as a single quote
                body = body.replace(c + c, "\0" + c)
                self.assertNotIn(c, body.replace("\0" + c, ""), q)   # no lone quote can end the argument early
                body = body.replace("\0" + c, c)
            self.assertEqual(body, v)


class SplQuotingTest(unittest.TestCase):
    def test_values_stay_one_quoted_term(self):
        import pivot_graph as pg
        for v in HOSTILE:
            for q in (pg.spl_quote(v), pg.eval_str(v), pg.seed_terms([("as given", v)])):
                self.assertTrue(q.startswith('"') and q.endswith('"'), q)
                body = q[1:-1]
                # no unescaped quote inside: the term can't end early and let "| delete" through as a command
                self.assertIsNone(re.search(r'(?<!\\)(?:\\\\)*"', body), q)
                self.assertEqual(re.sub(r"\\(.)", r"\1", body), v)

    def test_entity_mapper_values_are_not_options(self):
        """Values reach pivot_graph.py on its command line: a value like --base-search=... | delete stays a value."""
        from app.services import workbench as wb
        import pivot_graph as pg
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            inv = root / "case-1"
            (inv / "jobs").mkdir(parents=True)
            (inv / "investigation.json").write_text(json.dumps({"slug": "case-1", "earliest": "1792454400"}))
            with unittest.mock.patch.object(wb, "INV_ROOT", root), unittest.mock.patch.object(wb, "_spawn"), \
                    unittest.mock.patch.object(wb, "_instance", return_value={"base": "https://s", "locale": "en-US"}):
                jid = wb.start_entities("case-1", HOSTILE)
            argv = json.loads((inv / "jobs" / jid / "job.json").read_text())["steps"][0]["argv"]
        seen = {}
        with unittest.mock.patch.object(pg, "cmd_seeds", lambda a: seen.update(vars(a))), \
                unittest.mock.patch.object(sys, "argv", ["pivot_graph.py"] + argv[3:]):
            pg.main()
        self.assertEqual(seen["iocs"], [v.strip() for v in HOSTILE])
        self.assertIsNone(seen["base_search"])
        self.assertEqual(seen["earliest"], "1792454400")

    def test_relative_times_are_not_options(self):
        """Splunk relative times start with "-" (-7d@d): passed as --earliest=VALUE they still parse as values."""
        from app.services import workbench as wb
        import pivot_graph as pg
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            inv = root / "case-1"
            (inv / "jobs").mkdir(parents=True)
            (inv / "investigation.json").write_text(json.dumps({"slug": "case-1"}))
            with unittest.mock.patch.object(wb, "INV_ROOT", root), unittest.mock.patch.object(wb, "_spawn"), \
                    unittest.mock.patch.object(wb, "_instance", return_value={"base": "https://s", "locale": "en-US"}):
                jid = wb.start_entities("case-1", ["198.51.100.23"], earliest="-7d@d", latest="-1h", include="-x")
            argv = json.loads((inv / "jobs" / jid / "job.json").read_text())["steps"][0]["argv"]
        seen = {}
        with unittest.mock.patch.object(pg, "cmd_seeds", lambda a: seen.update(vars(a))), \
                unittest.mock.patch.object(sys, "argv", ["pivot_graph.py"] + argv[3:]):
            pg.main()
        self.assertEqual((seen["earliest"], seen["latest"], seen["include"]), ("-7d@d", "-1h", ["-x"]))
        self.assertEqual(seen["iocs"], ["198.51.100.23"])


class RouteTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        import voyager_settings
        cls.vs = voyager_settings
        cls._orig = voyager_settings.SETTINGS_PATH
        voyager_settings.SETTINGS_PATH = Path(cls.tmp.name) / "settings.json"
        from app import create_app
        cls.app = create_app()
        cls.c = cls.app.test_client()
        from app.services import workbench as wb
        cls.root = Path(cls.tmp.name) / "investigations"
        inv = cls.root / "case-1"
        for sub in ("jobs/network-1", "network/network-1"):
            (inv / sub).mkdir(parents=True)
        (inv / "investigation.json").write_text(json.dumps({"slug": "case-1", "name": "c"}))
        (inv / "report.html").write_text("ok")
        (inv / "jobs" / "network-1" / "log.txt").write_text("log")
        (cls.root / "secret.html").write_text("SECRET")
        (cls.root / "jobs").mkdir()
        (cls.root / "jobs" / "log.txt").write_text("SECRET")
        (cls.root / "jobs" / "job.json").write_text(json.dumps({"id": "x", "kind": "network", "status": "done"}))
        cls.patch = unittest.mock.patch.object(wb, "INV_ROOT", cls.root)
        cls.patch.start()

    @classmethod
    def tearDownClass(cls):
        cls.patch.stop()
        cls.vs.SETTINGS_PATH = cls._orig
        cls.tmp.cleanup()

    def assert_refused(self, r):
        self.assertIn(r.status_code, (400, 404), r.status_code)
        self.assertNotIn(b"SECRET", r.data)

    def test_files_stay_in_the_investigation(self):
        self.assertEqual(self.c.get("/inv/case-1/files/report.html").data, b"ok")
        secret = str(self.root / "secret.html")
        for p in ("../secret.html", "..%2fsecret.html", "%2e%2e/secret.html", "%2e%2e%2fsecret.html",
                  "..\\secret.html", "..%5csecret.html", "..%5c..%5csecret.html", "../../secret.html",
                  secret, secret.replace("\\", "/"), "/" + secret.replace("\\", "/"), "%2F" + secret.replace("\\", "/")):
            with self.subTest(p=p):
                self.assert_refused(self.c.get("/inv/case-1/files/" + p, follow_redirects=True))

    def test_job_ids_stay_one_folder(self):
        self.assertEqual(self.c.get("/api/inv/case-1/jobs/network-1/log").data, b"log")
        for jid in ("..", "..%5c..", "..%5Cjobs", ".", "%2e%2e", "..\\.."):
            with self.subTest(jid=jid):
                self.assert_refused(self.c.get(f"/api/inv/case-1/jobs/{jid}/log"))
                self.assert_refused(self.c.post(f"/api/inv/case-1/jobs/{jid}/delete", json={"confirm": "delete"}))
                self.assert_refused(self.c.get(f"/inv/case-1/network/{jid}/map"))
                self.assert_refused(self.c.get(f"/api/inv/case-1/network/{jid}/findings/sources"))
                self.assert_refused(self.c.get(f"/api/inv/case-1/network/{jid}/map/export"))
        self.assertTrue((self.root / "jobs" / "job.json").is_file())
        self.assertTrue((self.root / "case-1" / "investigation.json").is_file())
        from app.services import workbench as wb
        for jid in ("..", ".", "a/b", "a\\b", "", "..\\x"):
            with self.assertRaises(ValueError):
                wb.check_job_id(jid)
        self.assertEqual(wb.check_job_id("network-20261208-101010-2"), "network-20261208-101010-2")

    def test_attack_map_page_api_attribute(self):
        r = self.c.get("/inv/case-1/network/network-1/map")
        self.assertEqual(r.status_code, 200)
        self.assertIn(b'data-api="/api/inv/case-1/network/network-1/map"', r.data)

    def test_xlsx_export_keeps_formulas_as_text(self):
        import openpyxl
        from app.routes import api
        rows = [["=HYPERLINK(\"http://x\",\"y\")", "=1+1", "+cmd|' /C calc'!A0", HOSTILE[0], 5]]
        res = {"fields": [{"name": "=evil()"}, "b", "c", "d", "e"], "rows": rows}
        with unittest.mock.patch.object(api.QueryExecution, "get_execution_details",
                                        return_value={"query_definition_id": 1}), \
                unittest.mock.patch.object(api.QueryDefinition, "get_by_id", return_value={"results": res}):
            r = self.c.get("/api/query/execution/1/export/xlsx")
        self.assertEqual(r.status_code, 200)
        ws = openpyxl.load_workbook(io.BytesIO(r.data)).active
        got = [[c.value for c in row] for row in ws.iter_rows()]
        self.assertEqual(got, [["=evil()", "b", "c", "d", "e"], rows[0]])
        self.assertTrue(all(c.data_type != "f" for row in ws.iter_rows() for c in row))


class PayloadReportTest(unittest.TestCase):
    """The vendored Payload Analyzer report: its data travels base64-encoded in an octet-stream block and is
    rendered with textContent, so hostile values in any field stay data."""

    def test_hostile_values_stay_inside_the_data_block(self):
        sys.path.insert(0, str(ROOT / "payload_analyzer"))
        import report_builder
        units = []
        for i, h in enumerate(HOSTILE):
            units.append({
                "unit_id": f"unit_h{i}", "parameter_name": h, "effective_category": "xss",
                "first_seen": "2026-01-01 10:00:00 UTC", "last_seen": "2026-01-01 10:00:00 UTC",
                "final_decoded_value": h,
                "occurrences": [{"target": {"site": h, "uri_path": "/" + h}, "source_jsonl_line": 1,
                                 "activity": {"source_ips": ["192.0.2.7"], "first_seen": "2026-01-01 10:00:00 UTC",
                                              "request_count": 1, "statuses": [h]}}],
                "analysis": {"category": "xss", "rule_ids": ["xss.synthetic"], "summary": h, "techniques": [],
                             "artifacts": {"urls": [], "hosts": [], "file_paths": [], "db_objects": [],
                                           "functions": [], "commands": []},
                             "shell_segments": [], "dbms_hint": None}})
        rep = {"meta": {"generated_at": "2026-01-01T00:00:00+00:00", "units_total": len(units)},
               "units": units, "series": []}
        page = report_builder.render(report_builder.build_model(rep))
        self.assertEqual(len(re.findall(r"</script", page, re.I)), 2)      # only the data block and the code
        self.assertEqual(len(re.findall(r"<script", page, re.I)), 2)
        for h in HOSTILE:
            if len(h) > 6:
                self.assertNotIn(h, page)
        self.assertIn("Content-Security-Policy", page)


if __name__ == "__main__":
    unittest.main()
