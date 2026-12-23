"""Both modules against the mock Splunk, end to end (export, analysis, findings, map, GUI jobs).  (Moved from tests/test_voyager.py, Stage 8 T1.)"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
from collections import Counter
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from voyager_helpers import _count_rows  # noqa: E402
import network_feed  # noqa: E402
from voyager.network import runner  # noqa: E402  (the analysis run: its memory plan and analyser processes)
from voyager import findings_store  # noqa: E402


class EndToEndTest(unittest.TestCase):
    """Both modules against the mock Splunk: export -> merge -> Payload Analyzer -> findings, and pivot seed/build."""

    @classmethod
    def setUpClass(cls):
        import mock_splunk
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), mock_splunk.H)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        cls.tmp = tempfile.TemporaryDirectory()
        cls.env = dict(os.environ, SPLUNK_COOKIE="splunkd_8000=test", SPLUNK_BASE=cls.base, SPLUNK_LOCALE="en-US",
                       VOYAGER_URL="http://127.0.0.1:9", PYTHONIOENCODING="utf-8")

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.tmp.cleanup()

    def run_py(self, *argv, isolated=False):
        cmd = [sys.executable] + (["-I"] if isolated else []) + [str(a) for a in argv]
        r = subprocess.run(cmd, cwd=ROOT, env=self.env, capture_output=True, text=True, timeout=600)
        self.assertEqual(r.returncode, 0, r.stdout[-2000:] + r.stderr[-4000:])
        return r

    def test_network_pipeline(self):
        d = Path(self.tmp.name, "net")
        spl = network_feed.build_query("index=web sourcetype=access_combined")
        self.run_py("splunk_export.py", "run", spl, "--earliest", "1792454400", "--latest", "1792713600",
                    "--chunk", "1d", "--out-dir", d / "export", "-f", "jsonl", "--poll", "1")
        self.run_py("network_feed.py", "merge", d / "export", "-o", d / "requests.jsonl")
        self.run_py(ROOT / "payload_analyzer" / "payload_analyzer.py", "pipeline", d / "requests.jsonl",
                    "-o", d / "analysis.json", isolated=True)
        self.run_py(ROOT / "payload_analyzer" / "report_builder.py", d / "analysis.json", "-o", d / "report.html",
                    isolated=True)
        self.run_py("network_feed.py", "iocs", d / "analysis.json", "-o", d / "findings.json")
        f = findings_store.read_all(d)
        srcs = {s["value"]: s for s in f["sources"]}
        self.assertEqual(set(srcs), {"203.0.113.7", "198.51.100.23", "192.0.2.200"})
        self.assertIn("sqli", srcs["203.0.113.7"]["categories"])
        self.assertTrue({"ssrf", "file_access", "rce"} <= set(srcs["198.51.100.23"]["categories"]))
        self.assertIn("cb.attacker.example", {c["value"] for c in f["callbacks"]})
        self.assertTrue((d / "report.html").stat().st_size > 10000)
        # attack map: levels from the payloads' phases and progression
        self.run_py("network_map.py", d / "analysis.json", "-o", d / "attack_map.html")
        import network_map
        m = network_map.build(d / "analysis.json")
        lv = {(p["src"], p["site"]): network_map.LEVELS[p["level"]][0] for p in m["pairs"]}
        self.assertEqual(lv[("203.0.113.7", "shop.example")], "sustained")      # 9 SQLi payloads, rising
        self.assertEqual(lv[("192.0.2.200", "shop.example")], "probing")        # the scanner
        self.assertEqual(lv[("198.51.100.23", "app.example")], "extraction")    # 2 payloads: too few for "in order"
        self.assertIn("sustained", (d / "attack_map.html").read_text(encoding="utf-8"))
        # a large export is analysed in slices by site + path within the memory budget: the same result
        size = (d / "requests.jsonl").stat().st_size
        with unittest.mock.patch.dict(os.environ, {"VOYAGER_ANALYSIS_MEMORY_GB": str(size * 15 / 3.5 / 2**30)}):
            network_feed.analyse(d / "requests.jsonl", d / "sliced.json")
            single = d / "single.json"
            with unittest.mock.patch.object(runner, "MATCHED_FACTOR", 0.001):
                network_feed.analyse(d / "requests.jsonl", single, low_memory=True)
        self.assertEqual(json.loads((d / "sliced.mode.json").read_text())["slices"], 4)
        self.assertNotIn("slices", json.loads((d / "single.mode.json").read_text()))
        a, b = (json.loads((d / f).read_text(encoding="utf-8")) for f in ("single.json", "sliced.json"))
        sys.path.insert(0, str(ROOT / "payload_analyzer"))
        from report_builder import ATTACK
        units = lambda r: {u["unit_id"]: (u["effective_category"], sorted(o["source_jsonl_line"] for o in u["occurrences"]))
                           for u in r["units"] if u["effective_category"] in ATTACK and not u.get("voyager_summary")}
        self.assertEqual(units(a), units(b))                 # attack units whole, with their lines in requests.jsonl
        kept = {x["series_id"] for x in b["series"]}
        self.assertEqual({k: x for k, x in ((x["series_id"], x) for x in a["series"]) if k in kept},
                         {x["series_id"]: x for x in b["series"]})
        self.assertEqual(len(a["series"]) - len(kept), b["meta"]["compacted"]["series_dropped"])
        for k in ("category_counts", "units_total", "units_emitted", "source", "source_sha256"):
            self.assertEqual(a["meta"][k], b["meta"][k], k)
        self.assertFalse((d / "sliced.determined.json").exists())   # not merged: nothing reads it
        self.assertFalse(list(d.glob(".slices-*")))
        self.assertTrue(json.loads((d / "sliced.mode.json").read_text())["compacted"])
        # slices in parallel, one stopped and queued again when free memory runs low: the same analysis
        import contextlib, io, threading
        low = [0]

        def mem():
            if low[0] < 2 and sum(t.name.startswith("slice-") for t in threading.enumerate()) >= 3:
                low[0] += 1
                return (16 * 2**30, 2**30)
            return (16 * 2**30, 12 * 2**30)
        real_once = network_feed._analyse_once

        def slow(*a, **k):
            r = real_once(*a, **k)
            time.sleep(2)
            return r
        err = io.StringIO()
        with unittest.mock.patch.dict(os.environ, {"VOYAGER_ANALYSIS_MEMORY_GB": "1", "VOYAGER_ANALYSIS_WORKERS": "4"}), \
                unittest.mock.patch.object(runner, "MATCHED_FACTOR", int(2**30 * 6.5 / size)), \
                unittest.mock.patch.object(runner, "_mem", mem), \
                unittest.mock.patch.object(runner, "_analyse_once", slow), contextlib.redirect_stderr(err):
            network_feed.analyse(d / "requests.jsonl", d / "parallel.json", low_memory=True)
        log = err.getvalue()
        self.assertTrue(re.search(r"; [3-4] running", log), "\n".join(l for l in log.splitlines() if not l.startswith("[slice")))
        self.assertIn("stopped and queued again", log)
        c = json.loads((d / "parallel.json").read_text(encoding="utf-8"))
        self.assertEqual(units(b), units(c))
        self.assertEqual(b["meta"]["compacted"], c["meta"]["compacted"])
        # compaction: a full analysis dealt into 3 compressed slices merges into a far smaller one whose report
        # model is identical (unrelated count restored, related crawling kept exactly)
        import gzip
        from array import array
        sys.path.insert(0, str(ROOT / "payload_analyzer"))
        import report_builder as rb
        full = json.loads((d / "analysis.json").read_text(encoding="utf-8"))
        self.assertGreater(sum(u["effective_category"] not in rb.ATTACK for u in full["units"]), 50)
        n = sum(1 for _ in open(d / "requests.jsonl", encoding="utf-8"))
        home = {u["unit_id"]: j % 3 for j, u in enumerate(full["units"])}
        parts = []
        for i in range(3):
            pmeta = dict(full["meta"]) if i == 0 else {"units_total": 0}
            body = {"series": [x for x in full["series"] if home.get(x["members"][0]["unit_id"]) == i], "meta": pmeta,
                    "units": [u for u in full["units"] if home[u["unit_id"]] == i], "unmatched": []}
            with gzip.open(d / f"p{i}.json.gz", "wt", encoding="utf-8") as fh:
                json.dump(body, fh, indent=2)
            (d / f"p{i}.map").write_bytes(array("I", range(1, n + 1)).tobytes())
            parts.append((d / f"p{i}.json.gz", d / f"p{i}.map"))
        self.assertEqual([v for _, v in network_feed.iter_analysis(parts[0][0]) if _ == "units"],
                         [u for u in full["units"] if home[u["unit_id"]] == 0])
        attackers = {ip for u in full["units"] if u["effective_category"] in rb.ATTACK
                     for o in u["occurrences"] for ip in (o.get("activity") or {}).get("source_ips") or []}
        network_feed._merge_slices(ROOT / "payload_analyzer", parts, d / "compact.json", d / "requests.jsonl", "x", 3, attackers)
        comp = json.loads((d / "compact.json").read_text(encoding="utf-8"))
        self.assertLess((d / "compact.json").stat().st_size * 3, (d / "analysis.json").stat().st_size)
        ma, mb = rb.build_model(full), rb.build_model(comp)
        mb["scope"]["unrelated"] = comp["meta"]["compacted"]["unrelated_units"]
        ma["meta"] = mb["meta"] = {}
        self.assertEqual(ma, mb)
        self.assertGreater(ma["crawl"]["other_requests"], 0)
        # credentials in URLs: full values in credentials.jsonl; in the report and findings never as plain text
        creds = [json.loads(l) for l in (d / "credentials.jsonl").read_text(encoding="utf-8").splitlines()]
        got = {(c["kind"], c["site"], c["user"], c["secret"]) for c in creds}
        self.assertIn(("url-credentials", "files.example", "svc_backup", "W1nter#Pass"), got)
        self.assertIn(("password", "shop.example", "jdoe", "Summer2026!"), got)
        login = next(c for c in creds if c["user"] == "jdoe")
        self.assertEqual((login["requests"], login["status"], login["src"]), (3, ["302"], ["10.20.30.40"]))
        report = (d / "report.html").read_text(encoding="utf-8")
        self.assertIn('id="s-cred"', report)
        self.assertEqual(report.count('href="#s-cred"'), 1)
        findings = findings_store.read_all(d)
        for secret in ("W1nter#Pass", "W1nter%23Pass", "Summer2026!", "Summer2026%21"):
            self.assertNotIn(secret, report.split("<!--voyager-credentials-->", 1)[1])   # the section and after
            self.assertNotIn(secret, json.dumps(findings["credentials"]))
        cbu = next(c for c in findings["callbacks"] if "svc_backup" in c["value"])   # Payload Analyzer's artifact
        self.assertEqual(cbu["display"], "http://svc_backup:W•••••••••s@192.168.10.5/admin")
        fc = {c["user"]: c for c in findings_store.read_all(d)["credentials"]}
        self.assertEqual((fc["jdoe"]["masked"], fc["jdoe"]["length"]), ("S•••••••••!", 11))
        self.assertEqual(fc["svc_backup"]["attack_sources"], ["198.51.100.23"])
        # running the findings step again replaces the section instead of adding a second one
        network_feed.iocs(d / "analysis.json", d / "findings.json")
        report = (d / "report.html").read_text(encoding="utf-8")
        self.assertEqual((report.count('id="s-cred"'), report.count('href="#s-cred"')), (1, 1))
        # sizes: from the export through requests.jsonl to each payload (by Payload Analyzer's line references)
        self.assertEqual(m["sizes"], {"req": True, "resp": True})
        us = {u["id"]: u for u in m["units"]}
        ext = [u for u in us.values() if u["site"] == "shop.example" and u["phase"] == "extraction" and u["statuses"] == ["200"]]
        probe = [u for u in us.values() if u["path"] == "/item"]
        self.assertTrue(ext and probe)
        self.assertTrue(all(u["resp_avg"] > 150000 and u["resp_ratio"] > 20 for u in ext), ext)
        self.assertTrue(all(3000 <= u["resp_avg"] <= 6000 and u["req_avg"] > 350 for u in probe), probe)
        self.assertTrue(all("bo" in e and "bi" in e for e in m["events"]))
        pair = next(p for p in m["pairs"] if (p["src"], p["site"]) == ("203.0.113.7", "shop.example"))
        self.assertGreater(pair["bo"], 3 * 150000)
        self.assertEqual(network_map.build(d / "analysis.json", requests=False)["sizes"], {"req": False, "resp": False})
        s = json.dumps(network_map.build(d / "analysis.json", sanitize=True))
        for leak in ("203.0.113", "198.51.100", "shop.example", "/search", "information_schema"):
            self.assertNotIn(leak, s)
        # attack store: every payload and request group, phases as the report computes them, sizes by line
        import attack_store, sqlite3
        st = attack_store.build(d / "analysis.json", log=lambda m: None)
        model = rb_model = __import__("report_builder").build_model(json.loads((d / "analysis.json").read_text(encoding="utf-8")))
        db = sqlite3.connect(st)
        got = {r[0]: (r[1], r[2], r[3]) for r in db.execute("SELECT uid, phase, lane, requests FROM payload WHERE attack = 1")}
        self.assertEqual(got, {u["id"]: (u["phase"], u["lane"], u["count"]) for u in model["units"]})
        full_units = [u for k, u in network_feed.iter_analysis(d / "analysis.json") if k == "units"]
        self.assertEqual(db.execute("SELECT count(*) FROM payload").fetchone()[0], len(full_units))
        self.assertEqual(db.execute("SELECT count(*) FROM grp").fetchone()[0], sum(len(u["occurrences"]) for u in full_units))
        self.assertTrue(db.execute("SELECT count(*) FROM grp WHERE resp_bytes > 0").fetchone()[0])
        ext = db.execute("SELECT max(resp_ratio) FROM payloads WHERE phase = 'extraction' AND site = 'shop.example'").fetchone()[0]
        self.assertGreater(ext, 20)                                    # big responses against the path's median
        cols, rows, more = attack_store.query(st, "SELECT ip, count(*) FROM event_ips WHERE cat = 'sqli' GROUP BY ip")
        self.assertIn("203.0.113.7", {r[0] for r in rows})
        with self.assertRaises(sqlite3.Error):                          # the console can't change the store
            attack_store.query(st, "DELETE FROM payload")
        with self.assertRaises(sqlite3.Error):                          # nor run forever
            attack_store.query(st, "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT count(*) FROM c",
                               timeout_s=1)
        db.close()

        # merged requests compressed: same lines, same identity, same sliced analysis
        network_feed.merge(d / "export", d / "requests.jsonl.gz", log=lambda m: None)
        import gzip
        self.assertEqual(gzip.open(d / "requests.jsonl.gz", "rb").read(), (d / "requests.jsonl").read_bytes())
        self.assertEqual(network_feed.requests_info(d / "requests.jsonl.gz")["sha256"], network_feed._sha256(d / "requests.jsonl"))
        size = (d / "requests.jsonl").stat().st_size
        with unittest.mock.patch.dict(os.environ, {"VOYAGER_ANALYSIS_MEMORY_GB": str(size * 15 / 3.5 / 2**30)}):
            network_feed.analyse(d / "requests.jsonl.gz", d / "slicedgz.json")
        units_of = lambda f: sorted(json.dumps(u, sort_keys=True) for k, u in network_feed.iter_analysis(f) if k == "units")
        self.assertEqual(units_of(d / "slicedgz.json"), units_of(d / "sliced.json"))

        # report view: a small analysis whole; a large one a selection with the totals of all of it
        import report_builder as rb
        full = json.loads((d / "analysis.json").read_text(encoding="utf-8"))
        att = [u for u in full["units"] if u["effective_category"] in rb.ATTACK]
        v = network_feed.view(d / "analysis.json", d / "all.view.json", compress=False, log=lambda m: None)
        vd = json.loads(v.read_text(encoding="utf-8"))
        self.assertTrue(vd["meta"]["voyager_view"]["complete"])
        self.assertEqual(sorted(u["unit_id"] for u in vd["units"] if u["effective_category"] in rb.ATTACK),
                         sorted(u["unit_id"] for u in att))
        self.assertTrue((d / "analysis.json").is_file())
        vdir = d / "viewed"
        vdir.mkdir()
        shutil.copy(d / "analysis.json", vdir / "analysis.json")
        shutil.copy(d / "requests.jsonl", vdir / "requests.jsonl")
        v = network_feed.view(vdir / "analysis.json", budget=4, log=lambda m: None)
        self.assertEqual(v, vdir / "analysis.view.json")
        self.assertFalse((vdir / "analysis.json").exists())                   # compressed once the view is made
        self.assertEqual(list(network_feed.iter_analysis(vdir / "analysis.json.gz")), list(network_feed.iter_analysis(d / "analysis.json")))
        vd = json.loads(v.read_text(encoding="utf-8"))
        vm = vd["meta"]["voyager_view"]
        shown = [u for u in vd["units"] if u["effective_category"] in rb.ATTACK]
        self.assertFalse(vm["complete"])
        self.assertEqual((vm["attack_units"], vm["shown"]), (len(att), len(shown)))
        self.assertLess(len(shown), len(att))
        self.assertLessEqual({u["unit_id"] for u in shown}, {u["unit_id"] for u in att})
        cnt = Counter(u["effective_category"] for u in att)
        self.assertEqual(vm["units"], dict(cnt))
        self.assertEqual(sum(vm["requests"].values()),
                         sum(int(o["activity"].get("request_count") or 1) for u in att for o in u["occurrences"]))
        self.run_py(ROOT / "payload_analyzer" / "report_builder.py", v, "-o", vdir / "report.html", isolated=True)
        network_feed.iocs(vdir / "analysis.json", vdir / "findings.json")     # finds the .gz
        self.assertEqual(findings_store.read_all(vdir)["sources"],
                         findings_store.read_all(d)["sources"])
        h = (vdir / "report.html").read_text(encoding="utf-8")
        model = json.loads(rb.decode_html(h))
        self.assertEqual({c: n for c, n in model["scope"]["units"].items() if n}, dict(cnt))
        self.assertEqual(len(model["units"]), len(shown))
        self.assertIn(f"Payloads described: {len(shown):,} of {len(att):,}", h)
        network_feed.iocs(vdir / "analysis.json", vdir / "findings.json")     # again: one note, not two
        self.assertEqual((vdir / "report.html").read_text(encoding="utf-8").count("Payloads described"), 1)
        self.assertTrue(network_map.build(v)["units"])

    def test_resume_gets_current_analysis_steps(self):
        from app.services import workbench as wb
        d = Path(self.tmp.name, "resume")
        nd = d / "network" / "network-1"
        nd.mkdir(parents=True)
        old = [{"name": n, "argv": []} for n in ("Splunk export", "Merge time windows", "Payload analysis",
                                                   "HTML report", "Findings and credentials", "Attack map")]
        job = {"id": "network-1", "title": "t", "steps": old, "step": 3, "meta": {}}
        wb._refresh_analysis_steps(d, job)
        names = [s["name"] for s in job["steps"]]
        self.assertEqual(names[2:], ["Payload analysis", "Attack store", "Report view", "HTML report", "Findings and credentials",
                                     "Incident report"])                  # Release 13 (K1)
        self.assertEqual(names[job["step"]], "Report view")                   # its view does not exist yet
        (nd / "analysis.view.json").write_text("{}")
        job["steps"], job["step"] = old, 5                               # stopped in the static map, which is gone
        wb._refresh_analysis_steps(d, job)
        self.assertEqual(job["step"], len(job["steps"]))                   # nothing left to run
        job["step"] = len(job["steps"])
        wb._refresh_analysis_steps(d, job)
        self.assertEqual(job["step"], len(job["steps"]))

    def test_gui_jobs(self):
        """The jobs the GUI starts (job runner + generated command lines), both modules at once."""
        import voyager_settings
        from app.services import workbench as wb
        d = Path(self.tmp.name, "gui")
        orig_settings, orig_root = voyager_settings.SETTINGS_PATH, wb.core.INV_ROOT
        voyager_settings.SETTINGS_PATH, wb.core.INV_ROOT = d / "settings.json", d / "investigations"
        env = unittest.mock.patch.dict(os.environ)          # the test cookie must not outlive this test
        env.start()
        self.addCleanup(env.stop)
        os.environ["SPLUNK_COOKIE"] = "splunkd_8000=test"
        saved ={k: os.environ.pop(k, None) for k in ("SPLUNK_BASE", "SPLUNK_LOCALE", "SPLUNK_APP")}
        try:
            voyager_settings.save({"instances": [{"name": "mock", "base": self.base, "locale": "en-GB"}]})
            inv = wb.create_investigation("GUI test", "1792454400", "1792713600")
            jn = wb.start_network(inv["slug"], "index=web sourcetype=access_combined", chunk="1d")
            je = wb.start_entities(inv["slug"], ["203.0.113.7"])
            deadline = time.time() + 300
            while time.time() < deadline:
                st = {j["id"]: j for j in wb.get_investigation(inv["slug"])["jobs"]}
                if all(st[j]["status"] in ("done", "failed", "interrupted") for j in (jn, je)):
                    break
                time.sleep(1)
            for j in (jn, je):
                self.assertEqual(st[j]["status"], "done", wb.read_log(inv["slug"], j))
            got = wb.get_investigation(inv["slug"])
            self.assertEqual({s["value"] for s in got["network"][0]["findings"]["sources"]},
                             {"203.0.113.7", "198.51.100.23", "192.0.2.200"})
            self.assertTrue(got["network"][0]["map_url"])
            nd = wb.inv_dir(inv["slug"]) / "network" / jn
            # analysed window by window (Stage 4.3): no export, no merged requests, what matters in stream.db
            self.assertEqual([p.name for p in nd.rglob("*") if "requests" in p.name or p.name.startswith("part-")
                              or p.name == "export"], [])
            self.assertTrue((nd / "stream.db").is_file())
            from app.services import attack_map as am                           # the served map, from the store
            self.assertTrue(am.summary(nd)["sizes"]["req"])                     # sizes read from stream.db
            self.assertTrue(am.activity(nd))
            from app import create_app
            from app.models import database as _db
            from app.services import session as _sess
            self.addCleanup(setattr, _db, "DB_PATH", _db.DB_PATH)
            self.addCleanup(setattr, _sess, "COOKIE_DIR", _sess.COOKIE_DIR)
            c = create_app(data_dir=self.tmp.name).test_client()
            # The page uses the initialized fixture DB and hands out the API token cookie.
            page = c.get(f"/inv/{inv['slug']}/network/{jn}/map")
            self.assertEqual(page.status_code, 200)
            self.assertIn(f'data-api="/api/inv/{inv["slug"]}/network/{jn}/map"', page.get_data(as_text=True))
            api = f"/api/inv/{inv['slug']}/network/{jn}/map"
            summ = c.get(api + "/summary").get_json()
            self.assertEqual({s_["id"] for s_ in summ["sources"]}, {"203.0.113.7", "198.51.100.23", "192.0.2.200"})
            self.assertEqual(summ["totals"]["payloads"], sum(r[3] for r in summ["tl"]))      # every payload once
            lv = {(p_["src"], p_["site"]): summ["levels"][p_["level"]]["name"] for p_ in summ["pairs"]}
            self.assertEqual(lv[("203.0.113.7", "shop.example")], "sustained")
            det = c.get(api + "/detail", query_string={"src": "203.0.113.7", "site": "shop.example"}).get_json()
            self.assertEqual((det["payloads"], det["level"]), (9, 3))
            self.assertEqual([x["t"] for x in det["list"]], sorted(x["t"] for x in det["list"]))
            self.assertTrue(c.get(api + "/act", query_string={"expanded": "shop.example"}).get_json())
            self.assertTrue(c.get(api + "/feed", query_string={"t0": 0, "t1": 2e9}).get_json())
            r = c.post(api + "/sql", json={"sql": "SELECT count(*) FROM payload WHERE attack = 1"}).get_json()
            self.assertEqual(r["rows"], [[summ["totals"]["payloads"]]])
            self.assertEqual(c.post(api + "/sql", json={"sql": "DROP TABLE payload"}).status_code, 400)
            self.assertEqual(c.get(f"/api/inv/{inv['slug']}/network/nope/map/summary").status_code, 404)
            # ring map: groups, what the payloads reached for, callback hosts
            ring = c.get(api + "/summary2").get_json()
            self.assertEqual({n["label"] for n in ring["nodes_src"] if n["kind"] == "address"}, {"203.0.113.7", "198.51.100.23", "192.0.2.200"})
            kinds = {r["kind"] for r in ring["res"]}
            self.assertTrue({"db_object", "file"} <= kinds, kinds)
            self.assertIn("cb.attacker.example", {c_["host"] for c_ in ring["callbacks"]})
            self.assertFalse(any("W1nter" in r["label"] for r in ring["res"]))          # passwords masked on the map
            act2 = c.post(api + "/act2", json={"src": {"203.0.113.7": "A", "198.51.100.23": "B", "192.0.2.200": "B"},
                                               "site": {"shop.example": "S", "app.example": "S", "files.example": "S"}}).get_json()
            self.assertEqual({r[0] for r in act2}, {"A", "B"})
            self.assertEqual(sum(r[6] for r in act2 if r[0] == "A"),
                             c.post(api + "/detail2", json={"sel": {"srcs": ["203.0.113.7"]}}).get_json()["groups"])
            users = next(r for r in ring["res"] if r["label"] == "users")
            d2 = c.post(api + "/detail2", json={"sel": {"res": [int(users["id"][2:])]}}).get_json()
            self.assertEqual(d2["payloads"], users["payloads"])

            # the copy that opens without Voyager: page + data script, every figure of the whole run
            import zipfile
            z = am.export_zip(nd, "t", log=lambda m: None)
            with zipfile.ZipFile(z) as zz:
                self.assertEqual(sorted(zz.namelist()), ["attack_map/attack_map.data.js", "attack_map/attack_map.html"])
                html = zz.read("attack_map/attack_map.html").decode()
                js = zz.read("attack_map/attack_map.data.js").decode()
            self.assertIn('<script src="attack_map.data.js"></script>', html)
            from export_data import read_export
            data = read_export(js)
            self.assertEqual(data["summary"]["totals"], summ["totals"])
            self.assertTrue(data["summary"]["nodes_src"])
            self.assertIn("node:203.0.113.7", data["details"])
            self.assertEqual(len(data["act"]), _count_rows(nd / "attack.db", "act_ip_site"))
            self.assertEqual(c.get(api + "/export", query_string={"status": 1}).get_json()["ready"], True)
            with c.get(api + "/export") as r:          # closed: an open download keeps the zip locked (Windows)
                self.assertEqual(r.status_code, 200)
            entities = got["entities"]
            # leaked passwords are searched on their own, never offered as suggestions
            self.assertEqual([s["value"] for s in entities["seeds"]], ["203.0.113.7", "Summer2026!", "W1nter#Pass"])
            self.assertNotIn("Summer2026!", {s["value"] for s in entities["suggested"]})
            self.assertFalse((wb.inv_dir(inv["slug"]) / "entities" / "graph.html").exists())   # R13: no graph build
            # re-analyse the finished export (as after updating Payload Analyzer): no Splunk step
            rep = wb.inv_dir(inv["slug"]) / "network" / jn / "report.html"
            rep.unlink()
            jr = wb.reanalyze_network(inv["slug"], jn)
            for _ in range(120):
                st = {j["id"]: j for j in wb.get_investigation(inv["slug"])["jobs"]}
                if st[jr]["status"] in ("done", "failed"):
                    break
                time.sleep(1)
            self.assertEqual(st[jr]["status"], "done", wb.read_log(inv["slug"], jr))
            self.assertNotIn("Splunk export", st[jr]["steps"])
            # from stream.db; then the incident report is written again (Release 13, K1)
            self.assertEqual(st[jr]["steps"], ["Analysis from the stream", "Incident report"])
            self.assertTrue(rep.is_file())
            with self.assertRaises(RuntimeError):            # belongs to its run
                wb.delete_job(inv["slug"], jr)
            # what the double check tells before each destructive action
            imp = wb.impact(inv["slug"], "delete_job", jn)
            self.assertEqual((imp["type"], imp["token"]), ("delete", "delete"))
            self.assertIn("kept from Splunk", imp["lines"][0])
            self.assertIn("1 re-analysis job(s)", imp["lines"][0])
            self.assertIn("report.html", " ".join(wb.impact(inv["slug"], "reanalyze", jn)["lines"]))
            self.assertIn("Resume", " ".join(wb.impact(inv["slug"], "stop", jn)["lines"]))
            reset = wb.impact(inv["slug"], "reset_range", values=["203.0.113.7", "new.example"], earliest="2026-10-01")
            self.assertEqual(len(reset["lines"]), 1)
            self.assertIn("203.0.113.7", reset["lines"][0])
            seed = wb.get_investigation(inv["slug"])["entities"]["seeds"][0]
            self.assertIsNone(wb.impact(inv["slug"], "reset_range", values=["203.0.113.7"],
                                        earliest=seed["earliest"], latest=seed["latest"]))
            wb.delete_job(inv["slug"], jn)                   # the run takes its re-analyses with it
            left = {j["id"] for j in wb.get_investigation(inv["slug"])["jobs"]}
            self.assertFalse({jn, jr} & left)
            self.assertFalse((wb.inv_dir(inv["slug"]) / "network" / jn).exists())
            # the report job the deletion starts (K1) ends before the folder goes: it holds the entities lock
            for _ in range(300):
                if all(j["status"] not in ("running", "waiting", "queued")
                       for j in wb.get_investigation(inv["slug"])["jobs"]):
                    break
                time.sleep(1)
            self.assertTrue(all(j["status"] not in ("running", "waiting", "queued")
                                for j in wb.get_investigation(inv["slug"])["jobs"]))
        finally:
            voyager_settings.SETTINGS_PATH, wb.core.INV_ROOT = orig_settings, orig_root
            for k, v in saved.items():
                if v is not None:
                    os.environ[k] = v

    def test_keepalive(self):
        import voyager_settings
        from app.services import session as ss
        import app.routes.api as api
        orig = voyager_settings.SETTINGS_PATH
        voyager_settings.SETTINGS_PATH = Path(self.tmp.name, "ka_settings.json")
        saved = os.environ.pop("SPLUNK_BASE", None)
        try:
            voyager_settings.save({"instances": [{"name": "mock", "base": self.base}]})
            self.assertEqual(ss.keepalive_ping({"splunkd_8000": "x"}, "127.0.0.1"), ("ok", "tester"))
            self.assertEqual(ss.keepalive_ping({"splunkd_8000": "expired"}, "127.0.0.1")[0], "expired")
            voyager_settings.save({"instances": [{"name": "down", "base": "http://127.0.0.1:9"}]})
            self.assertEqual(ss.keepalive_ping({"splunkd_8000": "x"}, "127.0.0.1")[0], "error")
            # the loop: network error -> keeps going; expired -> stops and queues a reload of the keep-alive tab
            answers = iter([("error", "down"), ("ok", "tester"), ("expired", "HTTP 401")])
            calls, statuses = [], []
            fake_session = type("S", (), {"get_by_id": staticmethod(lambda i: {"id": i}),
                                          "update_status": staticmethod(lambda i, v: statuses.append(v))})
            fake_cookie = type("C", (), {"get_for_session": staticmethod(lambda i: {"splunkd_8000": "x"})})
            with unittest.mock.patch.object(ss, "keepalive_ping", lambda c, d: calls.append(1) or next(answers)), \
                 unittest.mock.patch.object(ss, "Session", fake_session), unittest.mock.patch.object(ss, "Cookie", fake_cookie), \
                 unittest.mock.patch.object(ss, "BEACON_INTERVAL", 0), unittest.mock.patch.object(ss, "KEEPALIVE_RETRY", 0):
                before = api._refresh["requested"]
                ss.active_beacons["d_1"] = True
                ss.session_beacon("d", 1)
            self.assertEqual(len(calls), 3)
            self.assertEqual(statuses, [True, False])
            self.assertGreater(api._refresh["requested"], before)
        finally:
            voyager_settings.SETTINGS_PATH = orig
            if saved is not None:
                os.environ["SPLUNK_BASE"] = saved

    @staticmethod
    def store(case):
        """What the entity mapper keeps of a case (spec R13: mapper.db is the one store): the sources its pulls
        came from, the entities it extracted, the pairs seen in one event and the sample events."""
        import sqlite3
        con = sqlite3.connect(Path(case) / "mapper.db")
        try:
            runs = [r for (r,) in con.execute("SELECT DISTINCT run FROM ent")]
            ents = set(con.execute("SELECT typ, low FROM ent"))
            co = [(a, b) for a, b in con.execute("SELECT a, b FROM co")]
            raws = [r for (r,) in con.execute("SELECT raw FROM sample_ev")]
            var = {lbl for (lbl,) in con.execute("SELECT label FROM pt_var")}
        finally:
            con.close()
        sts = {json.loads((Path(case) / r / "node.json").read_text())["sourcetype"] for r in runs
               if (Path(case) / r / "node.json").is_file()}
        return {"sourcetypes": sts, "ents": ents, "co": co, "raws": raws, "variants": var}

    def test_entity_mapper(self):
        case = Path(self.tmp.name, "case")
        for v in ("198.51.100.23", "cb.attacker.example"):
            self.run_py("pivot_graph.py", "seed", case, v, "--earliest", "1792454400", "--latest", "1792713600",
                        "--poll", "1")
        self.assertFalse(list(case.rglob("part-*")))           # Stage 4.3: no pulled event is kept as a file
        self.assertTrue((case / "mapper.db").is_file())
        one = self.store(case)
        self.assertTrue({"fw:traffic", "linux_secure"} <= one["sourcetypes"], one["sourcetypes"])
        self.assertTrue(any("198.51.100.23" in a + b and "cb.attacker.example" in a + b for a, b in one["co"]),
                        one["co"])                    # the two seeds appear in the same web request
        self.assertTrue(any(re.search("TCP_MISS/200.*(pad ){250}", r) for r in one["raws"]))   # N4: kept whole
        # the same two values searched together: one search, shared events stored once, the same graph
        both = Path(self.tmp.name, "case_both")
        r = self.run_py("pivot_graph.py", "seeds", both, "198.51.100.23", "cb.attacker.example", "--earliest", "1792454400",
                        "--latest", "1792713600", "--poll", "1")
        exports = re.findall(r">>> export -> (\S+)", r.stdout)
        self.assertEqual(sum(e.endswith("stage1") for e in exports), 1)              # one stage-1 search for both
        self.assertFalse((both / "seeds").exists())
        self.assertFalse(list(both.rglob("part-*")))
        for man in both.glob("groups/*/raw/*/manifest.json"):          # Splunk refuses mvappend() of one argument
            q = json.loads(man.read_text())["query"]
            self.assertTrue("mvappend(" not in q or q.count("searchmatch(") >= 2, q)
        self.assertTrue(any("mvappend(" not in json.loads(m.read_text())["query"] for m in both.glob("groups/*/raw/*/manifest.json")))
        cj = json.loads((both / "case.json").read_text())
        self.assertTrue(all(s_["done"] and s_["group"] for s_ in cj["seeds"]))
        two = self.store(both)
        self.assertEqual((one["sourcetypes"], one["ents"]), (two["sourcetypes"], two["ents"]))   # the same entities
        st = self.run_py("pivot_graph.py", "status", both).stdout
        self.assertIn("raw", st)
        again = self.run_py("pivot_graph.py", "seeds", both, "198.51.100.23", "--earliest", "1792454400",
                            "--latest", "1792713600", "--poll", "1").stdout
        self.assertIn("already searched", again)
        import auth_analysis
        self.assertTrue(auth_analysis.read_dump(both, log=lambda *x: None))

    def test_raw_windows_hold_a_minimum_of_events(self):
        import pivot_graph as pg
        H = 3600
        bins = {0: 5, 10 * H: 300, 50 * H: 400, 51 * H: 600, 52 * H: 10, 200 * H: 70000, 300 * H: 20, 301 * H: 5}
        w, n = pg.pack_windows(bins, 1000, 50000, 2)
        self.assertEqual(w, [(0, 53 * H), (200 * H, 201 * H), (300 * H, 302 * H)])
        self.assertEqual(sum(n), sum(bins.values()))                 # every hour with hits is in a window
        self.assertEqual(n[0], 1315)       # 0h..51h merged up to 1,000 events, then 52h (within 2 h of it)
        self.assertIn(70000, n)                                       # an hour over the maximum stays alone
        self.assertTrue(all(b > a for a, b in w) and all(w[i][1] <= w[i + 1][0] for i in range(len(w) - 1)))
        covered = lambda h: any(a <= h < b for a, b in w)
        self.assertTrue(all(covered(h) for h in bins))
        self.assertEqual(len(pg.pack_windows({h * H: 1 for h in range(0, 5000, 5)}, 1000, 50000, 2)[0]), 1)
        self.assertEqual(pg.pack_windows({}, 1000, 50000, 2), ([], []))

    def test_entity_mapper_report_uses_every_searched_form(self):
        """A seed typed decoded ('../etc/passwd') is found in the logs only URL-encoded ('..%2Fetc%2Fpasswd'):
        the report's Splunk links must search every form, not only the one typed."""
        case = Path(self.tmp.name, "case_enc")
        self.run_py("pivot_graph.py", "seed", case, "../etc/passwd", "--earliest", "1792454400", "--latest", "1792713600",
                    "--poll", "1")
        self.assertIn("url-encoded", self.store(case)["variants"])    # found through the encoded form


if __name__ == "__main__":
    unittest.main()
