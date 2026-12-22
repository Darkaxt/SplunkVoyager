"""The web app: investigations, jobs and their pages through the Flask test client.  (Moved from tests/test_voyager.py, Stage 8 T1.)"""
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))



class WebAppTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        import voyager_settings
        cls.vs = voyager_settings
        cls._orig = voyager_settings.SETTINGS_PATH
        voyager_settings.SETTINGS_PATH = Path(cls.tmp.name) / "settings.json"
        for k in ("SPLUNK_BASE", "SPLUNK_LOCALE", "SPLUNK_APP", "VOYAGER_URL"):
            os.environ.pop(k, None)
        from app.models import database as _db
        from app.services import session as _sess
        cls._paths = (_db.DB_PATH, _sess.COOKIE_DIR)   # create_app(data_dir) points them into the temp dir
        from app import create_app
        cls.app = create_app(data_dir=cls.tmp.name)
        cls.c = cls.app.test_client()
        cls.c.environ_base["HTTP_X_VOYAGER_TOKEN"] = cls.app.config["VOYAGER_TOKEN"]

    @classmethod
    def tearDownClass(cls):
        from app.models import database as _db
        from app.services import session as _sess
        _db.DB_PATH, _sess.COOKIE_DIR = cls._paths
        cls.vs.SETTINGS_PATH = cls._orig
        cls.tmp.cleanup()

    def test_settings_and_userscript(self):
        r = self.c.post("/api/settings", json={"splunk_base": "https://splunk.example.com/", "splunk_locale": "en-GB"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["splunk_base"], "https://splunk.example.com")
        self.assertEqual(self.vs.splunk_url("config"), "https://splunk.example.com/en-GB/config")
        js = self.c.get("/voyager.user.js").get_data(as_text=True)
        self.assertIn("// @match        https://splunk.example.com/*", js)
        self.assertIn("http://localhost/api/receive_cookies", js)
        self.assertEqual(self.c.post("/api/settings", json={"splunk_base": "not a url"}).status_code, 400)

    def test_update_status_is_local_and_settings_wake_the_scheduler(self):
        from voyager import updater

        patch = unittest.mock.patch
        with (patch.dict(os.environ, {"VOYAGER_CHILD": "1"}),
              patch.object(updater, "STATE", Path(self.tmp.name) / "update_state.json"),
              patch.object(updater, "status", updater.status.copy()),
              patch.object(updater, "settings_changed") as wake,
              patch.object(updater, "_git", side_effect=RuntimeError("simulated offline")) as git):
            saved = self.c.post("/api/settings", json={"auto_update": "apply", "update_interval": 5})
            self.assertEqual(saved.status_code, 200)
            wake.assert_called_once_with()
            updater.write_state(last_auto_check="earlier", next_check="later", hold_reason="compaction")
            polled = self.c.get("/api/update")
            self.assertEqual(polled.status_code, 200)
            self.assertTrue(polled.cache_control.no_store)
            state = polled.get_json()
            self.assertEqual((state["last_auto_check"], state["next_check"], state["hold_reason"]),
                             ("earlier", "later", "compaction"))
            self.assertIsNone(state["last_manual_check"])
            git.assert_not_called()
            manual = self.c.post("/api/update/check", json={})
            git.assert_called_once_with("fetch", "--quiet", "origin", timeout=120)
            self.assertTrue(manual.get_json()["last_manual_check"])
            self.assertEqual(updater.read_state()["next_check"], "later")

    def test_blocklist(self):
        import blocklist
        bl = blocklist.Blocklist(blocklist.DEFAULT + "203.0.113.0/24\n*.cdn.example\n=http://exact\nre:\\.local(/|$)\n")
        hidden = {"a": "single-label name", "http://a": "single-label name", "www.w3.org": "w3.org",
                  "http://www.w3.org/1999/XSL/Transform": "w3.org", "xml.apache.org": "apache.org",
                  "http://203.0.113.9:8080/x": "203.0.113.0/24", "x.cdn.example": "*.cdn.example",
                  "http://exact": "=http://exact", "intranet.local": "re:\\.local(/|$)"}
        for v, rule in hidden.items():
            self.assertEqual(bl.match(v), rule, v)
        for v in ("cb.attacker.example", "evilw3.org", "localhost", "127.0.0.1", "198.51.100.23", "http://exact.example"):
            self.assertIsNone(bl.match(v), v)
        self.assertIsNone(blocklist.Blocklist("", single_label=False).match("http://a"))
        self.assertEqual(blocklist.suggest("http://cdn.evil.co.uk/x.js"), "evil.co.uk")
        self.assertEqual(blocklist.suggest("http://1.2.3.4/x"), "1.2.3.4")
        # through the app: the default list, a bad regex refused, an entry added from a findings row
        self.assertIn("w3.org", self.c.get("/api/settings").get_json()["blocklist"])
        self.assertEqual(self.c.post("/api/settings", json={"blocklist": "re:(unclosed"}).status_code, 400)
        r = self.c.post("/api/blocklist/add", json={"entry": "evil.example"})
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.get_json()["blocklist"].rstrip().endswith("evil.example"))
        self.assertEqual(self.c.post("/api/blocklist/suggest", json={"value": "http://a.b.evil.example/"}).get_json(),
                         {"entry": "evil.example"})
        f = blocklist.filter_findings({"sources": [{"value": "198.51.100.23"}],
                                       "callbacks": [{"value": "http://x.evil.example/p"}, {"value": "cb.attacker.example"}]},
                                      blocklist.from_settings())
        self.assertEqual([c["value"] for c in f["callbacks"]], ["cb.attacker.example"])
        self.assertEqual(f["hidden"]["callbacks"][0]["rule"], "evil.example")

    def test_large_findings_sent_in_part(self):
        import blocklist
        from app.services import workbench as wb
        root = Path(self.tmp.name, "invs")
        nd = root / "big-case" / "network" / "network-1"
        nd.mkdir(parents=True)
        (root / "big-case" / "investigation.json").write_text(json.dumps({"slug": "big-case", "name": "big"}))
        f = {"categories": {"sqli": 3}, "sources": [{"value": f"198.51.100.{i % 250}", "n": i} for i in range(1200)],
             "callbacks": [{"value": f"http://cb{i}.example/x"} for i in range(900)] + [{"value": "www.w3.org"}],
             "targets": [{"site": "x"}] * 5000,
             "credentials": [{"site": f"s{i}.example"} for i in range(10)]}
        (nd / "findings.json").write_text(json.dumps(f))
        bl = blocklist.from_settings()
        page = wb.findings_page(nd, bl)
        self.assertEqual((len(page["sources"]), page["sources_total"]), (wb.FINDINGS_TOP, 1200))
        self.assertEqual((page["callbacks_total"], page["hidden_total"]["callbacks"]), (900, 1))
        self.assertEqual((page["credentials_total"], len(page["credential_sites"])), (10, 6))
        self.assertNotIn("targets", page)
        self.assertIs(wb.findings_page(nd, bl), wb.findings_page(nd, bl))                # read once
        with unittest.mock.patch.object(wb.findings, "FINDINGS_SYNC_BYTES", 10):                  # large: in the worker process
            wb._findings_cache.clear()
            first = wb.findings_page(nd, bl)
            self.assertTrue(first["loading"])
            for _ in range(100):
                page2 = wb.findings_page(nd, bl)
                if not page2.get("loading"):
                    break
                time.sleep(0.2)
            self.assertEqual(page2["sources_total"], 1200)
            with unittest.mock.patch.object(wb.core, "INV_ROOT", root):
                for _ in range(100):                                                     # a page, read by the worker
                    p = wb.findings_rows("big-case", "network-1", "sources", 1000, 500)
                    if not p.get("loading"):
                        break
                    time.sleep(0.2)
                self.assertEqual((p["total"], len(p["rows"])), (1200, 200))
        with unittest.mock.patch.object(wb.core, "INV_ROOT", root):
            r = self.c.get("/api/inv/big-case/network/network-1/findings/sources")
            self.assertEqual((r.get_json()["total"], len(r.get_json()["rows"])), (1200, wb.FINDINGS_PAGE))
            r = self.c.get("/api/inv/big-case/network/network-1/findings/hidden-callbacks")
            self.assertEqual([x["value"] for x in r.get_json()["rows"]], ["www.w3.org"])
            self.assertEqual(self.c.get("/api/inv/big-case/network/network-1/findings/nope").status_code, 400)
        log = nd / "log.txt"
        log.write_text("".join(f"line {i}\n" for i in range(100000)))
        self.assertEqual(wb._tail(log, 3), "line 99997\nline 99998\nline 99999\n")

    def test_remove_mapped_values(self):
        from app.services import workbench as wb
        root = Path(self.tmp.name, "invs_rm")
        d = root / "rm-case"
        ed = d / "entities"
        for sub in ("seeds/01_a/raw/x", "groups/g01_x/raw/y", "groups/g01_x/stage1"):
            (ed / sub).mkdir(parents=True)
            (ed / sub / "part-0001.jsonl").write_text("{}\n" * 10)
        (d / "jobs").mkdir()
        (d / "investigation.json").write_text(json.dumps({"slug": "rm-case", "name": "rm"}))
        seeds = [{"value": "a", "slug": "01_a"}, {"value": "b", "slug": "02_b", "group": "g01_x", "gi": 0},
                 {"value": "c", "slug": "03_c", "group": "g01_x", "gi": 1}]
        (ed / "case.json").write_text(json.dumps({"seeds": seeds, "groups": {"g01_x": {"values": ["b", "c"]}}}))
        (ed / "graph.html").write_text("x")
        with unittest.mock.patch.object(wb.core, "INV_ROOT", root), unittest.mock.patch.object(wb.jobs, "_spawn") as spawn:
            imp = wb.impact("rm-case", "delete_entities", values=["b"])
            self.assertEqual(imp["token"], "delete")
            self.assertIn("shared with values that stay", " ".join(imp["lines"]))
            self.assertIn("shown again only after the values that stay are searched again", " ".join(imp["lines"]))
            r = self.c.delete("/api/inv/rm-case/entities", json={"values": ["b"]})
            self.assertEqual(r.status_code, 409)                       # the double check first
            cbody = r.get_json()["confirm"]
            self.assertEqual(cbody["choice"]["key"], "blacklist")      # Clear only vs Clear & blacklist reaches client
            self.assertTrue((ed / "groups" / "g01_x").is_dir())
            r = self.c.delete("/api/inv/rm-case/entities", json={"values": ["b"], "confirm": "delete", "blacklist": True})
            self.assertEqual(r.status_code, 200, r.get_json())
            self.assertTrue((ed / "groups" / "g01_x").is_dir())        # still used by c
            self.assertFalse((ed / "graph.html").exists())
            self.assertLessEqual(spawn.call_count, 1)                  # graph rebuilt from a and c (with an instance)
            self.assertEqual([s_["value"] for s_ in json.loads((ed / "case.json").read_text())["seeds"]], ["a", "c"])
            busy = wb._entities_busy(d)
            if busy:                                                    # the rebuild job (not started: _spawn mocked)
                rb = self.c.delete("/api/inv/rm-case/entities", json={"values": ["c"]})
                self.assertEqual(rb.status_code, 409)                  # asked first: the job is stopped by the removal
                self.assertIn("stopped first", " ".join(rb.get_json()["confirm"]["lines"]))
                with self.assertRaises(RuntimeError):
                    wb.delete_entities("rm-case", ["c"])
                shutil.rmtree(d / "jobs")
                (d / "jobs").mkdir()
            wb.delete_entities("rm-case", ["c", "a"])
            self.assertFalse((ed / "groups" / "g01_x").exists())
            self.assertFalse((ed / "seeds" / "01_a").exists())
            self.assertEqual(json.loads((ed / "case.json").read_text()), {"seeds": [], "groups": {}})
            (ed / "case.json").write_text(json.dumps({"seeds": seeds[:1]}))
            self.assertIn("All 1 mapped value(s)", wb.impact("rm-case", "delete_entities")["lines"][0])
            wb.delete_entities("rm-case")
            self.assertFalse(ed.exists())

    def test_seed_status_never_shows_searching_when_only_report_runs(self):
        from app.services import workbench as wb
        root = Path(self.tmp.name) / "invs_status"
        d = root / "st-case"
        ed = d / "entities"
        (d / "jobs" / "entities-rep").mkdir(parents=True)
        (d / "investigation.json").write_text(json.dumps({"slug": "st-case", "name": "Status", "earliest": "-1d", "latest": "now", "version": 1}))
        # Seed A: Stage-1 manifest completed (0 hits), done flag not set; Seed B: Stage-1 never finished
        (ed / "seeds" / "01_a" / "stage1").mkdir(parents=True)
        (ed / "seeds" / "01_a" / "stage1" / "manifest.json").write_text(json.dumps({"windows": [{"state": "done"}]}))
        (ed / "seeds" / "02_b").mkdir(parents=True)
        (ed / "case.json").write_text(json.dumps({"seeds": [
            {"value": "a", "slug": "01_a"},
            {"value": "b", "slug": "02_b"},
        ]}))
        now = wb._now()
        # Active job is ONLY Incident report (no Splunk search running)
        (d / "jobs" / "entities-rep" / "job.json").write_text(json.dumps({
            "id": "entities-rep", "kind": "entities", "title": "Incident report",
            "status": "queued", "step": 0, "created": now,
            "steps": [{"name": "Incident report", "argv": ["python", "-m", "voyager.analyzers.run", "incident", str(d)]}],
        }))
        with unittest.mock.patch.object(wb.core, "INV_ROOT", root):
            inv = wb.get_investigation("st-case")
            by_v = {s["value"]: s for s in inv["entities"]["seeds"]}
            self.assertEqual((by_v["a"]["events"], by_v["a"]["status"]), (0, "mapped"))
            self.assertEqual(by_v["b"]["status"], "incomplete")
            self.assertIsNone(by_v["b"].get("events"))
            # When a Splunk search step IS active, unfinished seed shows "searching"
            (d / "jobs" / "entities-rep" / "job.json").write_text(json.dumps({
                "id": "entities-rep", "kind": "entities", "title": "Map b",
                "status": "queued", "step": 0, "created": now,
                "steps": [{"name": "Search b", "argv": ["python", "-m", "voyager.pivot_graph", "seeds", str(ed), "--base", "https://splunk.example"]}],
            }))
            inv2 = wb.get_investigation("st-case")
            by_v2 = {s["value"]: s for s in inv2["entities"]["seeds"]}
            self.assertEqual(by_v2["b"]["status"], "searching")

    def test_incomplete_seeds_auto_resume_and_combine_with_url_variants(self):
        import argparse
        from app.services import workbench as wb
        from voyager import pivot_graph as pg
        root = Path(self.tmp.name) / "invs_inc"
        d = root / "inc-case"
        ed = d / "entities"
        (d / "jobs").mkdir(parents=True)
        ed.mkdir(parents=True)
        (d / "investigation.json").write_text(json.dumps({
            "slug": "inc-case", "name": "Inc", "earliest": "-7d", "latest": "now", "version": 1,
        }))
        # Two incomplete seeds sitting in separate zero-progress groups
        (ed / "case.json").write_text(json.dumps({
            "seeds": [
                {"value": "p@ss/w+1", "slug": "01_a", "earliest": "-7d", "latest": "now", "group": "g01_old", "gi": 0},
                {"value": "user/admin", "slug": "02_b", "earliest": "-7d", "latest": "now", "group": "g02_old", "gi": 0},
            ],
            "groups": {
                "g01_old": {"values": ["p@ss/w+1"], "earliest": "-7d", "latest": "now"},
                "g02_old": {"values": ["user/admin"], "earliest": "-7d", "latest": "now"},
            },
        }))
        inst = {"base": "https://splunk.example", "locale": "en-US"}
        with unittest.mock.patch.object(wb.core, "INV_ROOT", root), \
             unittest.mock.patch.object(wb.jobs, "_spawn", lambda jd: None), \
             unittest.mock.patch.object(wb.core, "_instance", lambda _d: inst), \
             unittest.mock.patch.object(wb.core, "_common_export_args", lambda _d: ["--base", inst["base"]]):
            # 1. refresh_report automatically queues ONE combined --incomplete search job (once)
            jid = wb.refresh_report("inc-case")
            self.assertIsNotNone(jid)
            job = json.loads((d / "jobs" / jid / "job.json").read_text(encoding="utf-8"))
            self.assertIn("--incomplete", job["steps"][0]["argv"])
            self.assertIsNone(wb.refresh_report("inc-case"))  # never double-queues
            # 2. Clicking "Search and map" with empty values launches combined --incomplete search
            job["status"] = "done"
            (d / "jobs" / jid / "job.json").write_text(json.dumps(job), encoding="utf-8")
            jid2 = wb.start_entities("inc-case", [])
            job2 = json.loads((d / "jobs" / jid2 / "job.json").read_text(encoding="utf-8"))
            self.assertIn("--incomplete", job2["steps"][0]["argv"])
        # 3. cmd_seeds --incomplete merges both zero-progress groups into ONE combined group with URL-encoding variants
        args = argparse.Namespace(
            case=str(ed), iocs=[], incomplete=True, credentials=False,
            earliest="-7d", latest="now", reset_range=False, no_variants=False,
            max_events=500000, include=[], stage1_only=False, base_search=None,
            chunk_stage1="1d", chunk_raw="6h", min_window_events=1000,
            max_window_events=50000, gap_hours=2, max_jobs=2, app=None,
            exporter=str(pg.EXPORTER), base=None, locale=None, db=None,
            cookies=None, poll=None, dry_run=True,
        )
        pg.cmd_seeds(args)
        case_after = json.loads((ed / "case.json").read_text(encoding="utf-8"))
        self.assertEqual(len(case_after["groups"]), 1)
        gids = {s["group"] for s in case_after["seeds"]}
        self.assertEqual(len(gids), 1)
        # URL-encoding variants recorded & generated for special characters
        for s in case_after["seeds"]:
            self.assertIn("url-encoded", s["variants"])
        vs = {v for _, v in pg.variants("p@ss/w+1")}
        self.assertIn("p%40ss%2Fw%2B1", vs)

    def test_several_instances(self):
        self.vs.SETTINGS_PATH.write_text(json.dumps({"splunk_base": "https://old.example.com", "splunk_locale": "en-GB"}))
        s = self.vs.load()                                   # single-URL settings convert to one instance
        self.assertEqual([(i["name"], i["locale"]) for i in s["instances"]], [("old.example.com", "en-GB")])
        r = self.c.post("/api/settings", json={"instances": [
            {"name": "prod", "base": "https://splunk.example.com/", "locale": "en-GB", "app": "secops"},
            {"name": "lab", "base": "https://lab-splunk.example.org", "locale": ""}], "default_instance": "lab"})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        s = self.vs.load()
        self.assertEqual(s["splunk_base"], "https://lab-splunk.example.org")      # default instance
        self.assertEqual(self.vs.instance(".example.com")["name"], "prod")         # by cookie domain
        self.assertEqual(self.vs.instance("splunk.example.com")["app"], "secops")
        self.assertEqual(self.vs.instance("nowhere.test")["name"], "lab")           # unknown -> default
        with self.vs.use_instance("splunk.example.com"):
            self.assertEqual(self.vs.splunk_url("config"), "https://splunk.example.com/en-GB/config")
        self.assertEqual(self.vs.splunk_url("config"), "https://lab-splunk.example.org/en-US/config")
        js = self.c.get("/voyager.user.js").get_data(as_text=True)
        self.assertIn("// @match        https://splunk.example.com/*", js)
        self.assertIn("// @match        https://lab-splunk.example.org/*", js)
        for o in ("https://splunk.example.com", "https://lab-splunk.example.org"):
            pre = self.c.options("/api/receive_cookies", headers={"Origin": o, "Access-Control-Request-Method": "POST"})
            self.assertEqual(pre.headers.get("Access-Control-Allow-Origin"), o)
        bad = self.c.post("/api/settings", json={"instances": [{"name": "a", "base": "https://x.example"},
                                                               {"name": "A", "base": "https://y.example"}]})
        self.assertEqual(bad.status_code, 400)

    def test_origin_guard(self):
        self.c.post("/api/settings", json={"splunk_base": "https://splunk.example.com"})
        evil = {"Origin": "https://evil.example"}
        self.assertEqual(self.c.post("/api/inv", json={"name": "x", "earliest": "-1d"}, headers=evil).status_code, 403)
        self.assertEqual(self.c.post("/api/request_refresh", json={}, headers=evil).status_code, 403)
        self.assertEqual(self.c.post("/api/receive_cookies", json={}, headers=evil).status_code, 403)
        self.assertEqual(self.c.post("/api/inv", data="name=x").status_code, 415)   # plain form posts refused
        pre = self.c.options("/api/receive_cookies", headers={"Origin": "https://splunk.example.com",
                                                              "Access-Control-Request-Method": "POST"})
        self.assertEqual(pre.headers.get("Access-Control-Allow-Origin"), "https://splunk.example.com")
        self.assertIsNone(self.c.options("/api/receive_cookies", headers=evil).headers.get("Access-Control-Allow-Origin"))
        # DNS rebinding: evil.example resolved to 127.0.0.1 is same-origin to the browser; its Host header gives it away
        for host in ("evil.example:8080", "evil.example"):
            rebound = {"Host": host, "Origin": f"http://{host}"}
            self.assertEqual(self.c.get("/api/sessions/active", headers=rebound).status_code, 403)
            self.assertEqual(self.c.post("/api/inv", json={"name": "x", "earliest": "-1d"}, headers=rebound).status_code, 403)
        for host in ("localhost:8080", "127.0.0.1:8080", "[::1]:8080"):
            self.assertNotEqual(self.c.get("/api/sessions/active", headers={"Host": host}).status_code, 403)

    def test_files_stay_inside_investigation(self):
        from app.services import workbench as wb
        self.c.post("/api/settings", json={"instances": [{"base": "https://splunk.example.com"}]})
        with tempfile.TemporaryDirectory() as d:
            orig = wb.core.INV_ROOT
            wb.core.INV_ROOT = Path(d)
            try:
                inv = wb.create_investigation("Guard test", "-1d", "now")
                (Path(d) / inv["slug"] / "x.html").write_text("ok")
                self.assertEqual(self.c.get(f"/inv/{inv['slug']}/files/x.html").status_code, 200)
                self.assertEqual(self.c.get(f"/inv/{inv['slug']}/files/../../settings.json").status_code, 404)
                self.assertEqual(self.c.get(f"/inv/{inv['slug']}/files/investigation.py").status_code, 404)
                self.assertEqual(self.c.get("/inv/..%2f..%2fapp/files/x.html").status_code, 404)
                evil = {"Origin": "https://evil.example"}
                self.assertEqual(self.c.delete(f"/api/inv/{inv['slug']}", headers=evil).status_code, 403)
                # double check: refused with what would be removed until the name is typed
                r = self.c.delete(f"/api/inv/{inv['slug']}", json={})
                self.assertEqual(r.status_code, 409)
                c = r.get_json()["confirm"]
                self.assertEqual(c["type"], "Guard test")
                self.assertNotIn("token", c)
                self.assertTrue(any("cannot be undone" in l for l in c["lines"]))
                self.assertEqual(self.c.delete(f"/api/inv/{inv['slug']}", json={"confirm": "guard test"}).status_code, 409)
                self.assertTrue((Path(d) / inv["slug"]).exists())
                self.assertEqual(self.c.delete(f"/api/inv/{inv['slug']}", json={"confirm": "Guard test"}).status_code, 200)
                self.assertFalse((Path(d) / inv["slug"]).exists())
                self.assertEqual(self.c.get(f"/investigations/{inv['slug']}").status_code, 404)
            finally:
                wb.core.INV_ROOT = orig

    def test_investigation_header_groups_results_maintenance_and_case(self):
        from html.parser import HTMLParser
        from app.services import workbench as wb

        class _Tree(HTMLParser):
            VOID = frozenset({"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source"})

            def __init__(self):
                super().__init__()
                self.stack = []
                self.nodes = []

            def handle_starttag(self, tag, attrs):
                ad = dict(attrs)
                node = {
                    "tag": tag, "attrs": ad, "id": ad.get("id"),
                    "classes": set((ad.get("class") or "").split()),
                    "ancestors": [n["id"] for n in self.stack if n["id"]],
                    "ancestor_classes": {c for n in self.stack for c in n["classes"]},
                    "idx": len(self.nodes),
                }
                self.nodes.append(node)
                if tag not in self.VOID:
                    self.stack.append(node)

            def handle_endtag(self, tag):
                for i in range(len(self.stack) - 1, -1, -1):
                    if self.stack[i]["tag"] == tag:
                        del self.stack[i:]
                        break

        self.c.post("/api/settings", json={"instances": [{"base": "https://splunk.example.com"}]})
        with tempfile.TemporaryDirectory() as d:
            orig = wb.core.INV_ROOT
            wb.core.INV_ROOT = Path(d)
            try:
                inv = wb.create_investigation("Toolbar layout", "-1d", "now")
                slug = inv["slug"]
                r = self.c.get(f"/investigations/{slug}")
                self.assertEqual(r.status_code, 200)
                html = r.get_data(as_text=True)

                tree = _Tree()
                tree.feed(html)
                by_id = {}
                counts = {}
                for n in tree.nodes:
                    nid = n["id"]
                    if nid:
                        counts[nid] = counts.get(nid, 0) + 1
                        by_id[nid] = n

                maint_ids = (
                    "inv-storage", "inv-storage-details", "inv-storage-extra",
                    "inv-compact", "inv-convert", "inv-rebuild",
                )
                case_ids = ("inv-archive", "inv-delete")
                result_ids = ("inv-report", "inv-workbook")
                all_ids = ("inv-results", "inv-maint-menu", "inv-case-menu",
                           "inv-archived", "edit-range") + maint_ids + case_ids + result_ids

                for eid in all_ids:
                    self.assertEqual(counts.get(eid, 0), 1, f"expected #{eid} exactly once, got {counts.get(eid, 0)}")

                # Results links sit in #inv-results, separate from Maintenance and Case menus
                ws_links = [n for n in tree.nodes if n["tag"] == "a"
                            and n["attrs"].get("href") == f"/investigations/{slug}/workspace"]
                self.assertEqual(len(ws_links), 1)
                self.assertIn("inv-results", ws_links[0]["ancestors"])
                for rid in result_ids:
                    self.assertIn("inv-results", by_id[rid]["ancestors"], rid)
                    self.assertNotIn("inv-maint-menu", by_id[rid]["ancestors"], rid)
                    self.assertNotIn("inv-case-menu", by_id[rid]["ancestors"], rid)

                # Maintenance controls live inside #inv-maint-menu, never in #inv-results or #inv-case-menu
                for mid in maint_ids:
                    self.assertIn("inv-maint-menu", by_id[mid]["ancestors"], mid)
                    self.assertNotIn("inv-results", by_id[mid]["ancestors"], mid)
                    self.assertNotIn("inv-case-menu", by_id[mid]["ancestors"], mid)
                self.assertIn("danger", by_id["inv-rebuild"]["classes"])

                # Case lifecycle controls live inside #inv-case-menu, Delete last after a separator and danger-styled
                for cid in case_ids:
                    self.assertIn("inv-case-menu", by_id[cid]["ancestors"], cid)
                    self.assertNotIn("inv-results", by_id[cid]["ancestors"], cid)
                    self.assertNotIn("inv-maint-menu", by_id[cid]["ancestors"], cid)
                self.assertIn("danger", by_id["inv-delete"]["classes"])
                self.assertLess(by_id["inv-archive"]["idx"], by_id["inv-delete"]["idx"])
                case_seps = [n for n in tree.nodes if n["tag"] == "hr" and "inv-case-menu" in n["ancestors"]]
                self.assertTrue(
                    any(by_id["inv-archive"]["idx"] < s["idx"] < by_id["inv-delete"]["idx"] for s in case_seps),
                    "expected separator between Archive and Delete inside Case menu",
                )
                # Case menu sits after Maintenance menu (at the right end of the header)
                self.assertLess(by_id["inv-maint-menu"]["idx"], by_id["inv-case-menu"]["idx"])

                # Analysis actions remain in their own sections, not in the header menus or results bar
                for aid in ("na-run", "em-run", "em-extend", "em-extend-now", "em-analyzers", "em-clear", "em-structure"):
                    self.assertEqual(counts.get(aid, 0), 1, aid)
                    for hdr in ("inv-results", "inv-maint-menu", "inv-case-menu"):
                        self.assertNotIn(hdr, by_id[aid]["ancestors"], f"#{aid} should not be inside #{hdr}")

                # Archived investigation hides Rebuild and range edit
                meta_path = Path(d) / slug / "investigation.json"
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                meta["archived"] = {"at": "2026-03-05T07:04:00Z", "report_version": 90}
                meta_path.write_text(json.dumps(meta), encoding="utf-8")
                r_arch = self.c.get(f"/investigations/{slug}")
                self.assertEqual(r_arch.status_code, 200)
                t_arch = _Tree()
                t_arch.feed(r_arch.get_data(as_text=True))
                by_id_a = {n["id"]: n for n in t_arch.nodes if n["id"]}
                self.assertNotIn("hidden", by_id_a["inv-archived"]["attrs"])
                self.assertEqual(by_id_a["inv-archive"]["attrs"].get("data-on"), "1")
                self.assertIn("hidden", by_id_a["inv-rebuild"]["attrs"])
                self.assertIn("hidden", by_id_a["edit-range"]["attrs"])
            finally:
                wb.core.INV_ROOT = orig

    def test_investigation_header_menu_keyboard_focus_and_hidden_badge_css(self):
        import subprocess

        css = (ROOT / "app" / "static" / "css" / "workbench.css").read_text(encoding="utf-8")
        self.assertRegex(
            css,
            r"\.wb\s+\.badge\[hidden\]\s*\{[^}]*display\s*:\s*none",
            "expected scoped .wb .badge[hidden] { display: none; } in workbench.css",
        )

        # Drive the real WB.invPage menu listeners in Node with a minimal fake DOM (no jsdom).
        harness = r"""
const assert = require('assert');

class El {
  constructor(tag, { id = '', classes = [], attrs = {}, parent = null } = {}) {
    this.tagName = tag.toUpperCase();
    this.nodeType = 1;
    this.id = id;
    this.classes = new Set(classes);
    this.attrs = { ...attrs };
    this.hidden = !!attrs.hidden;
    this.disabled = !!attrs.disabled;
    this.open = false;
    this.children = [];
    this.parentElement = null;
    this.listeners = new Map();
    this.style = {};
    this.dataset = {};
    this.textContent = '';
    this.value = '';
    this.classList = {
      add: c => this.classes.add(c),
      remove: c => this.classes.delete(c),
      toggle: (c, f) => (f === undefined ? (this.classes.has(c) ? this.classes.delete(c) : this.classes.add(c)) : (f ? this.classes.add(c) : this.classes.delete(c))),
      contains: c => this.classes.has(c),
    };
    if (parent) parent.appendChild(this);
  }
  appendChild(c) { c.parentElement = this; this.children.push(c); return c; }
  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(fn);
  }
  dispatch(type, ev = {}) {
    ev.type = type;
    ev.target = ev.target || this;
    ev.preventDefault = ev.preventDefault || (() => { ev.defaultPrevented = true; });
    for (const fn of (this.listeners.get(type) || [])) fn(ev);
  }
  focus() { globalThis.document.activeElement = this; }
  matches(sel) {
    return sel.split(',').map(s => s.trim()).filter(Boolean).some(part => {
      if (part === '.wb-menu') return this.classes.has('wb-menu');
      if (part === '.wb-menu-pop') return this.classes.has('wb-menu-pop');
      if (part === '.wb-menu-pop > button') return this.tagName === 'BUTTON' && this.parentElement && this.parentElement.classes.has('wb-menu-pop');
      if (part === '.wb-menu-pop button') return this.tagName === 'BUTTON' && !!this.closest('.wb-menu-pop');
      if (part === '[hidden]') return !!this.hidden;
      if (part === 'summary') return this.tagName === 'SUMMARY';
      if (part === 'a[href]') return this.tagName === 'A' && 'href' in this.attrs;
      if (part === 'button:not([disabled])') return this.tagName === 'BUTTON' && !this.disabled;
      if (part === 'input:not([disabled])') return this.tagName === 'INPUT' && !this.disabled;
      if (part === 'select:not([disabled])') return this.tagName === 'SELECT' && !this.disabled;
      if (part === 'textarea:not([disabled])') return this.tagName === 'TEXTAREA' && !this.disabled;
      if (part === '[tabindex]:not([tabindex="-1"])') return 'tabindex' in this.attrs && String(this.attrs.tabindex) !== '-1';
      if (part === '[contenteditable]:not([contenteditable="false"])') return 'contenteditable' in this.attrs && String(this.attrs.contenteditable) !== 'false';
      return false;
    });
  }
  closest(sel) {
    for (let cur = this; cur; cur = cur.parentElement) if (cur.matches(sel)) return cur;
    return null;
  }
  _walk(out = []) {
    for (const c of this.children) { out.push(c); c._walk(out); }
    return out;
  }
  querySelectorAll(sel) { return this._walk().filter(n => n.matches(sel)); }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
}

const body = new El('body');
const outsideDiv = new El('div', { id: 'outside-inert', parent: body });
const outsideBtn = new El('button', { id: 'outside-btn', parent: body });

const maintMenu = new El('details', { id: 'inv-maint-menu', classes: ['wb-menu'], parent: body });
const maintSum = new El('summary', { parent: maintMenu });
const maintPop = new El('div', { classes: ['wb-menu-pop'], parent: maintMenu });
const maintInfo = new El('div', { classes: ['wb-menu-info'], parent: maintPop });
const invStorage = new El('span', { id: 'inv-storage', parent: maintInfo });
const resolveBtn = new El('button', { id: 'dyn-resolve', parent: invStorage });
const discardBtn = new El('button', { id: 'dyn-discard', parent: invStorage });
const detailsBtn = new El('button', { id: 'inv-storage-details', parent: maintPop });
const compactBtn = new El('button', { id: 'inv-compact', attrs: { hidden: true }, parent: maintPop });
const convertBtn = new El('button', { id: 'inv-convert', attrs: { disabled: true }, parent: maintPop });
const rebuildBtn = new El('button', { id: 'inv-rebuild', classes: ['danger'], parent: maintPop });

const caseMenu = new El('details', { id: 'inv-case-menu', classes: ['wb-menu'], parent: body });
const caseSum = new El('summary', { parent: caseMenu });
const casePop = new El('div', { classes: ['wb-menu-pop'], parent: caseMenu });
const archiveBtn = new El('button', { id: 'inv-archive', parent: casePop });
const deleteBtn = new El('button', { id: 'inv-delete', classes: ['danger'], parent: casePop });

const byId = new Map();
for (const n of body._walk()) if (n.id) byId.set(n.id, n);
const stubs = new Map();
const docListeners = new Map();

globalThis.document = {
  hidden: true,
  activeElement: null,
  body,
  getElementById: id => byId.get(id) || null,
  querySelector: sel => {
    if (sel.startsWith('#')) {
      const id = sel.slice(1);
      if (byId.has(id)) return byId.get(id);
      if (!stubs.has(id)) stubs.set(id, new El('div', { id }));
      return stubs.get(id);
    }
    return body.querySelector(sel);
  },
  querySelectorAll: sel => body.querySelectorAll(sel),
  addEventListener: (type, fn) => {
    if (!docListeners.has(type)) docListeners.set(type, []);
    docListeners.get(type).push(fn);
  },
  dispatch: (type, ev) => {
    for (const fn of (docListeners.get(type) || [])) fn(ev);
  },
  createElement: tag => new El(tag),
};
globalThis.window = { Voyager: { vConfirm: async () => false }, confirm: () => false };
globalThis.setInterval = () => 0;
globalThis.setTimeout = () => 0;
globalThis.clearTimeout = () => {};
globalThis.fetch = () => new Promise(() => {});

process.on('beforeExit', () => {
  if (globalThis.__tested) return;
  globalThis.__tested = true;
  window.WB.invPage('case');

  // 1) Case menu: ArrowUp from summary -> last item (Delete); ArrowDown from summary -> first item (Archive)
  caseMenu.open = true;
  caseMenu.dispatch('toggle');
  caseSum.focus();
  caseMenu.dispatch('keydown', { key: 'ArrowUp' });
  assert.strictEqual(document.activeElement, deleteBtn, 'ArrowUp on Case summary must select Delete (last item)');
  caseSum.focus();
  caseMenu.dispatch('keydown', { key: 'ArrowDown' });
  assert.strictEqual(document.activeElement, archiveBtn, 'ArrowDown on Case summary must select Archive (first item)');

  // 2) Maintenance menu: arrows traverse nested Resolve / Discard buttons + top-level enabled visible buttons in DOM order
  maintMenu.open = true;
  maintMenu.dispatch('toggle');
  assert.strictEqual(caseMenu.open, false, 'Opening Maintenance must close Case');
  maintSum.focus();
  const seen = [];
  for (let k = 0; k < 4; k++) {
    maintMenu.dispatch('keydown', { key: 'ArrowDown' });
    seen.push(document.activeElement.id);
  }
  assert.deepStrictEqual(seen, ['dyn-resolve', 'dyn-discard', 'inv-storage-details', 'inv-rebuild'],
    'ArrowDown in Maintenance must cover nested Resolve/Discard and enabled visible items in DOM order');
  maintSum.focus();
  maintMenu.dispatch('keydown', { key: 'ArrowUp' });
  assert.strictEqual(document.activeElement, rebuildBtn, 'ArrowUp on Maintenance summary must select Rebuild (last item)');
  maintMenu.dispatch('keydown', { key: 'ArrowUp' });
  assert.strictEqual(document.activeElement, detailsBtn);
  maintMenu.dispatch('keydown', { key: 'ArrowUp' });
  assert.strictEqual(document.activeElement, discardBtn);
  maintMenu.dispatch('keydown', { key: 'ArrowUp' });
  assert.strictEqual(document.activeElement, resolveBtn);
  assert.ok(!seen.includes(compactBtn.id) && !seen.includes(convertBtn.id));

  // 3) Outside click on non-focusable element closes menu and returns focus to its summary
  document.activeElement = body;
  document.dispatch('click', { target: outsideDiv });
  assert.strictEqual(maintMenu.open, false, 'Outside click must close Maintenance');
  assert.strictEqual(document.activeElement, maintSum, 'Outside click on non-focusable target must return focus to summary');

  // Outside click on focusable button closes menu without stealing focus away from that button
  caseMenu.open = true;
  caseMenu.dispatch('toggle');
  outsideBtn.focus();
  document.dispatch('click', { target: outsideBtn });
  assert.strictEqual(caseMenu.open, false, 'Outside click on button must close Case');
  assert.strictEqual(document.activeElement, outsideBtn, 'Outside click on focusable button must keep focus on that button');

  // Escape closes open menu and returns focus to summary
  caseMenu.open = true;
  caseMenu.dispatch('toggle');
  archiveBtn.focus();
  document.dispatch('keydown', { key: 'Escape' });
  assert.strictEqual(caseMenu.open, false, 'Escape must close Case');
  assert.strictEqual(document.activeElement, caseSum, 'Escape must return focus to summary');
});
"""
        with tempfile.TemporaryDirectory() as td:
            hpath = Path(td) / "harness.js"
            hpath.write_text(harness, encoding="utf-8")
            js_dir = ROOT / "app" / "static" / "js"
            proc = subprocess.run(
                ["node", "-r", str(hpath),
                 "-r", str(js_dir / "workbench.js"),
                 "-r", str(js_dir / "workbench_inv_storage.js"),
                 "-r", str(js_dir / "workbench_inv_findings.js"),
                 str(js_dir / "workbench_inv.js")],
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(proc.returncode, 0, f"workbench.js menu test failed:\n{proc.stdout}\n{proc.stderr}")


if __name__ == "__main__":
    unittest.main()
