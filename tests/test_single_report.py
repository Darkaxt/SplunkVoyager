"""Release 13 (K1-K5): a single report with everything. The incident report holds the evolution graph and the
network analysis, and every job that changes what it tells writes it again. Invented fixtures only (documentation
addresses, example domains)."""
from voyager import published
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
sys.path.insert(0, str(ROOT / "tests"))

from test_one_report import section, text_of  # noqa: E402

from voyager import attack_store, findings_store  # noqa: E402

T = 1_760_000_000
EXTRACT = ("' UNION SELECT name, pass FROM users--", "' UNION SELECT card FROM payments--")
PROBES = [f"' AND {n}={n}--" for n in range(1, 11)]


def make_network(inv, jid="network-1", title="Web logs"):
    """A finished network run: an attack store with two SQL injection extraction payloads from 203.0.113.9 and ten
    probing payloads of one pattern from 198.51.100.20, and one credential seen in a request URL."""
    jd = inv / "jobs" / jid
    jd.mkdir(parents=True)
    (jd / "job.json").write_text(json.dumps({"id": jid, "kind": "network", "title": title, "steps": []}))
    nd = inv / "network" / jid
    nd.mkdir(parents=True)
    db = sqlite3.connect(nd / "attack.db")
    db.executescript(attack_store.SCHEMA)
    db.execute("INSERT INTO target VALUES (1, 'shop.example', '/item.php')")
    db.execute("INSERT INTO target VALUES (2, 'shop.example', '/search')")
    db.execute("INSERT INTO ip VALUES (1, '203.0.113.9')")
    db.execute("INSERT INTO ip VALUES (2, '198.51.100.20')")
    for i in (1, 2):
        db.execute("INSERT INTO srcset VALUES (?, 1)", (i,))
        db.execute("INSERT INTO srcset_ip VALUES (?, ?)", (i, i))
    rows = [(EXTRACT[0], "extraction", 1, 1, 7200), (EXTRACT[1], "extraction", 1, 1, 7300)]
    rows += [(p, "probing", 2, 2, 60 * n) for n, p in enumerate(PROBES)]
    for pid, (value, phase, target, src, dt) in enumerate(rows, 1):
        db.execute("INSERT INTO payload (id, uid, cat, attack, phase, target, param, value, first, last, requests) "
                   "VALUES (?, ?, 'sqli', 1, ?, ?, 'id', ?, ?, ?, 2)", (pid, f"u{pid}", phase, target, value,
                                                                         T + dt, T + dt + 5))
        db.execute("INSERT INTO grp (payload, target, t, t_last, requests, srcset) VALUES (?, ?, ?, ?, 2, ?)",
                   (pid, target, T + dt, T + dt + 5, src))
    db.commit()
    db.close()
    findings_store.write(nd / findings_store.FOLDER, {"credentials": [
        {"kind": "query", "site": "login.example", "path": "/auth", "param": "password", "user": "jdoe",
         "masked": "se****", "length": 8, "fingerprint": "0" * 12, "requests": 3, "status": "200", "sources": 1,
         "attack_sources": [], "first": T + 9000, "last": T + 9100, "same_secret": 0}]})
    return nd


def step_of(md, title):
    """The Markdown card of the episode titled title (spec R7: "### E2: <title> in <source>")."""
    a = next(m.start() for m in re.finditer(r"^### E\d+: (.*)$", md, re.M) if m.group(1).startswith(title + " in "))
    b = md.find("\n### ", a + 1)
    return md[a:b if b > 0 else len(md)]


def run_incident(inv):
    r = subprocess.run([sys.executable, "-B", "-m", "voyager.analyzers.run", "incident", str(inv),
                        "--title", "Case: Incident report"], capture_output=True, text=True, cwd=ROOT)
    return r



def report_step(steps):
    """The step that writes the report: the last one, or the one before the search of passwords found in clear (Y1),
    which itself ends by writing the report."""
    if steps[-1]["name"] == "Search what the report found":
        assert "--report" in steps[-1]["argv"], steps[-1]["argv"]
        return steps[-2]
    return steps[-1]

class NetworkInReportTest(unittest.TestCase):
    """K3, K5: a network-only investigation gets the report, its network analysis told as attack steps."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.inv = Path(cls.tmp.name) / "case"
        cls.inv.mkdir()
        (cls.inv / "investigation.json").write_text(json.dumps({"slug": "case", "name": "Case"}))
        make_network(cls.inv)
        cls.proc = run_incident(cls.inv)
        ed = cls.inv / "entities"
        cls.raw = published.path(ed, "incident_report.html").read_text(encoding="utf-8") if published.path(ed, "incident_report.html").is_file() \
            else ""
        cls.html = text_of(cls.raw)
        cls.md = published.path(ed, "incident_report.md").read_text(encoding="utf-8") if published.path(ed, "incident_report.md").is_file() \
            else ""

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_network_only_investigation_gets_the_report(self):
        self.assertEqual(self.proc.returncode, 0, self.proc.stderr)
        self.assertIn("## Episodes", self.md)

    def test_the_source_its_detections_came_from_was_read(self):
        # a network run's detections come from the run, not from pulled events: it was read, not "not pulled"
        self.assertNotIn("Sources not pulled", self.md)
        self.assertIn("1 source read;", self.md)

    def test_extraction_payloads_listed_in_full(self):
        step = step_of(self.md, "SQL injection (extraction)")
        self.assertIn("Initial access", step)
        for p in EXTRACT:
            self.assertIn(p, step)
        self.assertIn("network analysis · Web logs", step)
        self.assertIn("203.0.113.9", self.md)                         # its source address, an indicator

    def test_probing_pattern_counted_with_the_attack_map(self):
        step = step_of(self.md, "SQL injection (probing)")
        self.assertIn("Probing and reconnaissance", step)
        self.assertIn("' AND N=N--", step)
        self.assertIn("10 distinct payloads", step)
        self.assertIn(PROBES[0], step)                                # one example
        self.assertNotIn(PROBES[6], step)                             # the rest are counted, in the attack map
        self.assertIn("attack map", step)
        self.assertIn('href="../../network/network-1/map"', self.raw)

    def test_techniques_in_the_timeline(self):
        cards = section(self.md, "## Episodes", "## Logons")
        self.assertIn("T1190", cards)
        self.assertIn("T1595", cards)

    def test_credentials_in_request_urls(self):
        step = step_of(self.md, "Credentials in request URLs")
        self.assertIn("T1552", self.md)
        self.assertIn("login.example", step)
        self.assertIn("password", step)
        self.assertNotIn("se****", self.md)

    def test_the_site_alone_does_not_link_episodes_of_one_source(self):
        # spec R5 (one shared-entity linker): the site is the host every request of this source names, so it links
        # nothing within the source; the probing and the extraction came from different addresses
        card = step_of(self.md, "SQL injection (extraction)")
        self.assertIn("shop.example", card)
        self.assertIn("no entity shared with another episode", card)

    def test_network_amounts_are_requests(self):
        self.assertIn("; 4 requests;", step_of(self.md, "SQL injection (extraction)"))
        self.assertIn("; 20 requests;", step_of(self.md, "SQL injection (probing)"))

    def test_period_from_the_network_runs(self):
        self.assertNotIn("unknown time to unknown time", section(self.md, "## Scope", "\n- Sources"))

    def test_no_graph_section_without_a_graph(self):
        self.assertNotIn("<iframe", self.raw)


class DigestTest(unittest.TestCase):
    """The digest's incident report holds the network steps with the run's title and sites as placeholders."""

    def test_network_steps_in_the_digest(self):
        from test_incident_report import build_chain
        from test_mapper_stream import stream_copy
        from test_sources_digest import fake_pseudonym

        from voyager.sources import digest
        with tempfile.TemporaryDirectory() as t:
            src = Path(t) / "src"
            build_chain(src)
            inv = Path(t) / "case"
            stream_copy(src, inv / "entities")
            make_network(inv, title="Private search title")
            body = digest.build(inv / "entities", fake_pseudonym, "inv-0123456789")
        rep = body.split("### Incident report", 1)[1]
        self.assertIn("SQL injection (extraction)", rep)
        self.assertIn(EXTRACT[0], rep)
        self.assertNotIn("Private search title", body)
        self.assertNotIn("shop.example", body)
        self.assertNotIn("login.example", body)
        self.assertGreaterEqual(digest.VERSION, 26)


class GraphSectionTest(unittest.TestCase):
    """T1: the report's Timeline section opens the timeline page (each source's events over time)."""

    def test_timeline_section_draws_the_timeline(self):
        with tempfile.TemporaryDirectory() as t:
            inv = Path(t) / "case"
            (inv / "entities").mkdir(parents=True)
            (inv / "investigation.json").write_text(json.dumps({"slug": "case", "name": "Case"}))
            (inv / "entities" / "graph.html").write_text("<html></html>")
            make_network(inv)
            r = run_incident(inv)
            self.assertEqual(r.returncode, 0, r.stderr)
            raw = published.path(inv / "entities", "incident_report.html").read_text(encoding="utf-8")
            md = published.path(inv / "entities", "incident_report.md").read_text(encoding="utf-8")
        self.assertNotIn("<iframe", raw)
        self.assertNotIn("Evolution graph", raw)
        tl = raw[raw.index("<h2>Timeline and episodes</h2>"):raw.index("<h2>Episodes</h2>")]
        self.assertIn("<svg", tl)                       # 14.3: drawn in the report, no page of its own
        self.assertNotIn("graph.html", raw)
        self.assertNotIn("graph.html", md)


class JobsEndWithReportTest(unittest.TestCase):
    """K1: every job that changes what the report tells writes it again as its last step."""

    @classmethod
    def setUpClass(cls):
        from app.services import workbench as wb
        cls.wb = wb
        cls.tmp = tempfile.TemporaryDirectory()
        cls._root = wb.core.INV_ROOT
        wb.core.INV_ROOT = Path(cls.tmp.name) / "investigations"
        cls.d = wb.core.INV_ROOT / "case"
        (cls.d / "jobs").mkdir(parents=True)
        (cls.d / "entities").mkdir()
        (cls.d / "entities" / "case.json").write_text(json.dumps({"seeds": [{"value": "203.0.113.9"}]}))
        (cls.d / "investigation.json").write_text(json.dumps({"slug": "case", "name": "Case", "earliest": "-7d"}))
        inst = {"name": "x", "base": "https://splunk.example", "locale": "en-US"}
        cls.patches = [mock.patch.object(wb.jobs, "_spawn", lambda jd: None),
                       mock.patch.object(wb.core, "_instance", lambda d: inst),
                       mock.patch.object(wb.core, "_common_export_args", lambda d: ["--base", inst["base"]])]
        for p in cls.patches:
            p.start()

    @classmethod
    def tearDownClass(cls):
        for p in cls.patches:
            p.stop()
        cls.wb.core.INV_ROOT = cls._root
        cls.tmp.cleanup()

    def last_step(self, jid, d=None):
        job = json.loads(((d or self.d) / "jobs" / jid / "job.json").read_text())
        return report_step(job["steps"])

    def assert_report(self, step):
        self.assertEqual(step["name"], "Incident report")
        self.assertEqual(step["argv"][1:5], ["-m", "voyager.analyzers.run", "incident", str(self.d)])

    def test_search_and_map(self):
        self.assert_report(self.last_step(self.wb.start_entities("case", ["203.0.113.9"])))

    def test_network_run(self):
        self.assert_report(self.last_step(self.wb.start_network("case", "index=web")))

    def test_analysis_steps(self):
        self.assert_report(self.wb._analysis_steps(self.d / "network" / "x")[-1])

    def test_removing_every_value_keeps_the_network_report(self):
        d = self.wb.core.INV_ROOT / "case2"
        (d / "jobs").mkdir(parents=True)
        (d / "entities").mkdir()
        (d / "entities" / "case.json").write_text(json.dumps({"seeds": [{"value": "203.0.113.9"}]}))
        (d / "investigation.json").write_text(json.dumps({"slug": "case2", "name": "Case 2"}))
        (d / "network" / "network-1").mkdir(parents=True)
        jid = self.wb.delete_entities("case2")
        self.assertIsNotNone(jid)
        self.assertEqual(self.last_step(jid, d)["argv"][1:5], ["-m", "voyager.analyzers.run", "incident", str(d)])

    def test_stream_reanalysis(self):
        jd = self.d / "jobs" / "network-9"
        jd.mkdir()
        (jd / "job.json").write_text(json.dumps({"id": "network-9", "kind": "network", "title": "W", "steps": [],
                                                 "status": "done"}))
        nd = self.d / "network" / "network-9"
        nd.mkdir(parents=True)
        (nd / "stream.db").write_bytes(b"")
        self.assert_report(self.last_step(self.wb.reanalyze_network("case", "network-9")))


class PageTest(unittest.TestCase):
    """K1, K4: no Incident report or Rebuild graph button; Share structure in Diagnostics; the toolbar links the
    report; the network panel links the attack map, not the run's own report."""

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
        d = wb.core.INV_ROOT / "case"
        (d / "jobs").mkdir(parents=True)
        (d / "entities").mkdir()
        (d / "entities" / "case.json").write_text(json.dumps({"seeds": [{"value": "203.0.113.9"}]}))
        published.path(d / "entities", "incident_report.html").write_text("<html></html>")
        (d / "investigation.json").write_text(json.dumps({"slug": "case", "name": "Case"}))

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
        from unittest import mock
        with mock.patch.object(self.wb, "refresh_report_async", return_value=False):
            return c.get("/investigations/case").get_data(as_text=True)

    def test_no_report_or_rebuild_button(self):
        html = self.page()
        self.assertNotIn('data-analyzer="incident"', html)
        self.assertNotIn('id="em-rebuild"', html)

    def test_share_structure_in_diagnostics(self):
        html = self.page()
        diag = html[html.index("<summary>Diagnostics</summary>"):]
        self.assertIn('id="em-structure"', diag[:diag.index("</details>")])

    def test_toolbar_links_the_report(self):
        toolbar = self.page().split('id="range-editor"')[0]
        self.assertIn("/inv/case/files/entities/incident_report.html", toolbar)

    def test_incident_is_automatic(self):
        got = {a["name"]: a for a in self.wb.analyzers("case")}
        self.assertTrue(got["incident"]["automatic"])
        self.assertFalse(got["incident"]["listed"])
        self.assertEqual({o["file"]: o["href"] for o in got["incident"]["outputs"]}["incident_report.html"],
                         "entities/incident_report.html")

    def test_network_panel_has_no_run_report(self):
        js = "\n".join(p.read_text(encoding="utf-8") for p in sorted((ROOT / "app" / "static" / "js").glob("workbench*.js")))
        self.assertNotIn(">Open report<", js)
        self.assertIn("Open attack map", js)
        self.assertNotIn("em-rebuild", js)
        self.assertNotIn("em-bin", js)                     # spec R13: the graph options are retired


class ReviewFixTest(unittest.TestCase):
    """Release 13 review: nothing left means no report job; deleting a run rewrites the report; one unreadable store
    does not sink the report; concurrent writers do not share a temporary file."""

    def setUp(self):
        from app.services import workbench as wb
        self.wb = wb
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name) / "investigations"
        for p in (mock.patch.object(wb.core, "INV_ROOT", root), mock.patch.object(wb.jobs, "_spawn", lambda jd: None),
                  mock.patch.object(wb.core, "_instance", lambda d: None)):
            p.start()
            self.addCleanup(p.stop)
        self.d = root / "case"
        (self.d / "jobs").mkdir(parents=True)
        (self.d / "entities").mkdir()
        (self.d / "entities" / "case.json").write_text(json.dumps({"seeds": [{"value": "203.0.113.9"}]}))
        (self.d / "investigation.json").write_text(json.dumps({"slug": "case", "name": "Case"}))

    def jobs(self):
        return sorted(p.name for p in (self.d / "jobs").iterdir())

    def test_removing_the_last_value_alone_queues_nothing(self):
        self.assertIsNone(self.wb.delete_entities("case", ["203.0.113.9"]))
        self.assertEqual(self.jobs(), [])

    def test_removing_everything_alone_queues_nothing(self):
        self.assertIsNone(self.wb.delete_entities("case"))
        self.assertEqual(self.jobs(), [])

    def test_deleting_a_network_run_rewrites_the_report(self):
        make_network(self.d)
        self.wb._modify_job(self.d / "jobs" / "network-1", lambda j: j.update(status="done"))
        self.wb.delete_job("case", "network-1")
        new = [j for j in self.jobs() if j.startswith("entities-")]
        self.assertEqual(len(new), 1)
        steps = json.loads((self.d / "jobs" / new[0] / "job.json").read_text())["steps"]
        self.assertEqual(report_step(steps)["name"], "Incident report")

    def test_deleting_the_last_run_with_nothing_mapped_removes_the_report(self):
        (self.d / "entities" / "case.json").unlink()
        make_network(self.d)
        self.wb._modify_job(self.d / "jobs" / "network-1", lambda j: j.update(status="done"))
        published.path(self.d / "entities", "incident_report.html").write_text("old")
        self.wb.delete_job("case", "network-1")
        self.assertEqual(self.jobs(), [])
        self.assertFalse(published.path(self.d / "entities", "incident_report.html").exists())

    def test_an_unreadable_store_skips_its_run(self):
        from voyager.analyzers.incident import network
        make_network(self.d, "network-1")
        make_network(self.d, "network-2")
        (self.d / "network" / "network-1" / "attack.db").write_bytes(b"not a database" * 100)
        got = network.findings(self.d)
        self.assertTrue(any(f["st"] == "network-2" and f["rule"] != "net.creds" for f in got))
        self.assertFalse(any(f["st"] == "network-1" and f["rule"] != "net.creds" for f in got))

    def test_writers_do_not_share_a_temporary_file(self):
        from voyager.analyzers import incident
        p = Path(self.tmp.name) / "r.html"
        (Path(self.tmp.name) / "r.html.tmp").mkdir()          # another writer's fixed temporary name, in the way
        incident._write(p, "x")
        self.assertEqual(p.read_text(encoding="utf-8"), "x")
        self.assertEqual(sorted(q.name for q in Path(self.tmp.name).iterdir()), ["investigations", "r.html",
                                                                                 "r.html.tmp"])


if __name__ == "__main__":
    unittest.main()
