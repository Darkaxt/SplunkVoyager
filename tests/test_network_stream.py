"""Stage 4.3 (W2, W6): network runs analyse each window into stream.db and attack.db; no export part, no requests file."""
import json
import os
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
from base64 import b64encode
from contextlib import closing
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import mock_splunk  # noqa: E402
import network_feed  # noqa: E402
from voyager import network_stream  # noqa: E402
from voyager import findings_store  # noqa: E402

EARLIEST, LATEST = "1792454400", "1792713600"            # the mock's 3 days
SPL = network_feed.build_query("index=web sourcetype=access_combined")
SQLI = "q=%27%20OR%201%3D1--"


def row(query, count, et, lt, src, site="shop.example", path="/search", **kw):
    return {"site": site, "uri_path": path, "uri_query": query, "count": str(count), "et": str(et), "lt": str(lt),
            "src": src, "status": ["500"], "action": "allowed", **kw}


class SinkTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.sink = network_stream.NetworkSink(self.tmp.name)
        self.addCleanup(self.sink.close)

    def window(self, n, rows):
        w = {"n": n, "earliest": 1792454400 + n * 3600, "latest": 1792454400 + (n + 1) * 3600}
        self.sink.begin(w)
        self.sink.rows(rows)
        self.sink.commit(w, len(rows))

    def test_group_merged_across_windows(self):
        self.window(1, [row(SQLI, 2, 1792458000, 1792458100, ["203.0.113.7"])])
        self.window(2, [row(SQLI, 3, 1792454500, 1792454600, ["198.51.100.23", "203.0.113.7"])])
        got = self.sink.con.execute("SELECT site, uri_path, uri_query, count, et, lt, src FROM grp").fetchall()
        self.assertEqual(len(got), 1)
        site, path, query, count, et, lt, src = got[0]
        self.assertEqual((site, path, query, count, et, lt), ("shop.example", "/search", SQLI, 5, 1792454500, 1792458100))
        self.assertEqual(json.loads(src), ["198.51.100.23", "203.0.113.7"])

    def test_unmatched_groups_not_kept(self):
        self.window(1, [row("q=shoes", 7, 1792458000, 1792458100, ["192.0.2.1"], site="app.example", path="/item",
                            resp_bytes="9000", resp_n="2")])
        con = self.sink.con
        self.assertEqual(con.execute("SELECT count(*) FROM grp").fetchone()[0], 0)
        self.assertEqual(con.execute("SELECT requests FROM site_count WHERE site='app.example'").fetchone()[0], 7)
        n, res = con.execute("SELECT n, reservoir FROM target_size WHERE site='app.example' AND path='/item'").fetchone()
        self.assertEqual((n, json.loads(res)), (1, [4500.0]))

    def test_only_benign_same_host_redirects_are_dropped(self):
        url = "https://shop.example.com/account?tab=3"
        benign = [url, quote(url, safe=""), b64encode(url.encode()).decode()]
        suspicious = [quote(value, safe="") for value in (
            "https://other.example.com/account",
            "http://127.0.0.1/",
            "file:///example",
            "https://shop.example.com/search?" + SQLI,
        )]
        for value in benign + suspicious:
            self.assertIsNotNone(next(self.sink.ass.analyze_record(
                {"site": "shop.example.com", "uri_query": "redirect=" + value}, 0, network_stream.DEPTH), None))
        self.window(1, [row("redirect=" + value, 1, 1792458000, 1792458100, ["192.0.2.1"],
                            site="shop.example.com") for value in benign + suspicious])
        kept = {query for query, in self.sink.con.execute("SELECT uri_query FROM grp")}
        self.assertEqual(kept, {"redirect=" + value for value in suspicious})

    def test_abort_keeps_nothing_of_the_window(self):
        w = {"n": 1, "earliest": 1, "latest": 2}
        self.sink.begin(w)
        self.sink.rows([row(SQLI, 2, 1792458000, 1792458100, ["203.0.113.7"], resp_bytes="10", resp_n="1")])
        self.sink.abort(w)
        con = self.sink.con
        self.assertEqual([con.execute(f"SELECT count(*) FROM {t}").fetchone()[0]
                          for t in ("grp", "target_size", "site_count", "cred", "pull_window")], [0] * 5)


    def test_related_crawling_of_attacking_sources_kept(self):
        """Review I4: an attacking source's other requests (the report's "related crawling") are kept whether
        their window arrives before or after the attack's; other sources' are dropped when the run ends."""
        atk, other = "203.0.113.7", "192.0.2.1"
        self.window(1, [row("q=shoes", 4, 1792461700, 1792461800, [atk]),           # after the attack, seen first
                        row("q=shoes", 9, 1792461700, 1792461800, [other])])
        self.window(2, [row(SQLI, 2, 1792458000, 1792458100, [atk]),
                        row("q=boots", 3, 1792454500, 1792454600, [atk])])          # reconnaissance, seen last
        network_stream.refresh(self.tmp.name, log=lambda m: None, final=True)
        import gzip
        a = json.loads(gzip.decompress(Path(self.tmp.name, "analysis.json.gz").read_bytes()))     # the whole one
        crawl = [o["activity"] for u in a["units"] if u.get("voyager_summary") for o in u["occurrences"]]
        self.assertEqual(sorted((c["first_seen"], c["request_count"], c["source_ips"]) for c in crawl),
                         [(network_feed._utc(1792454400), 3, [atk]), (network_feed._utc(1792461600), 4, [atk])])
        sys.path.insert(0, str(ROOT / "payload_analyzer"))
        import report_builder
        v = json.loads(Path(self.tmp.name, "analysis.view.json").read_text(encoding="utf-8"))
        self.assertEqual(report_builder.build_model(v)["crawl"]["requests"], 7)            # what the report shows
        con = sqlite3.connect(Path(self.tmp.name, "stream.db"))
        try:
            self.assertEqual({ip for (ip,) in con.execute("SELECT ip FROM crawl")}, {atk})
        finally:
            con.close()


class StreamTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), mock_splunk.H)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        cls.env = {"SPLUNK_COOKIE": "splunkd_8000=test", "SPLUNK_BASE": cls.base, "SPLUNK_LOCALE": "en-US",
                   "VOYAGER_URL": "http://127.0.0.1:9", "PYTHONIOENCODING": "utf-8"}

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        p = unittest.mock.patch.dict(os.environ, self.env)
        p.start()
        self.addCleanup(p.stop)
        mock_splunk.HOLD_BEFORE = None
        self.addCleanup(setattr, mock_splunk, "HOLD_BEFORE", None)

    def stream(self, nd):
        return network_stream.stream(nd, SPL, EARLIEST, LATEST, "1d", base=self.base, locale="en-US", poll=1,
                                     log=lambda m: None)

    def batch(self, d):
        """The batch path (export, merge, matched-only analysis, store, view, findings) on the same data."""
        from voyager import pull
        import attack_store
        se, sp = pull.session(self.base, "en-US")
        import argparse
        a = argparse.Namespace(query=SPL, out_dir=str(d / "export"), earliest=EARLIEST, latest=LATEST, chunk="1d",
                               format="jsonl", app=None, max_jobs=2, max_attempts=4, accept_incomplete=False,
                               retry_failed=False, keep_jobs=False, merge=False, page_size=se.PAGE_SIZE, poll=1,
                               job_ttl=600, search_level=None, mask=None, windows=None, grow=False, max_chunk=None,
                               quota_mb=0, no_pack=True)
        se.run(a, sp)
        network_feed.merge(d / "export", d / "requests.jsonl.gz", log=lambda m: None)
        network_feed.analyse(d / "requests.jsonl.gz", d / "analysis.json", low_memory=True)
        attack_store.build(d / "analysis.json", log=lambda m: None)
        network_feed.view(d / "analysis.json", log=lambda m: None)
        network_feed.iocs(d / "analysis.json", d / "findings.json")

    @staticmethod
    def pairs(nd):
        con = sqlite3.connect(nd / "attack.db")
        try:
            return sorted(con.execute("SELECT ip, site, payloads, requests, first, last, cats, phases, statuses, level, "
                                      "reasons, bi, bo FROM pair"))
        finally:
            con.close()

    def test_findings_equal_batch(self):
        nd, bd = Path(self.tmp.name, "stream"), Path(self.tmp.name, "batch")
        self.assertEqual(self.stream(nd), 0)
        self.batch(bd)
        f, g = (findings_store.read_all(x) for x in (nd, bd))
        self.assertEqual({s["value"] for s in f["sources"]}, {"203.0.113.7", "198.51.100.23", "192.0.2.200"})
        for k in ("sources", "callbacks", "targets", "categories", "credentials"):
            self.assertEqual(f.get(k), g.get(k), k)
        self.assertEqual(self.pairs(nd), self.pairs(bd))
        self.assertTrue((nd / "report.html").stat().st_size > 10000)

    def test_findings_while_window_held(self):
        nd = Path(self.tmp.name, "stream")
        mock_splunk.HOLD_BEFORE = int(EARLIEST) + 1          # the oldest day waits; the attacks are on day 2
        box = {}
        with unittest.mock.patch.object(network_stream, "REFRESH_S", 0):
            t = threading.Thread(target=lambda: box.setdefault("rc", self.stream(nd)), daemon=True)
            t.start()
            try:
                deadline, early = time.time() + 120, None
                while time.time() < deadline and early is None:
                    try:
                        f = findings_store.read_all(nd) or {}
                    except (OSError, ValueError):
                        f = {}
                    if "203.0.113.7" in {s["value"] for s in f.get("sources", [])} and (nd / "attack.db").is_file():
                        early = f
                    time.sleep(0.3)
                self.assertIsNotNone(early, "findings of a finished window while an older one is held")
                self.assertTrue(t.is_alive(), "the run still waits for the oldest window")
            finally:
                mock_splunk.HOLD_BEFORE = None
            t.join(180)
        self.assertEqual(box.get("rc"), 0)

    def test_no_raw_file_after_network_run(self):
        nd = Path(self.tmp.name, "stream")
        self.assertEqual(self.stream(nd), 0)
        names = [p.relative_to(nd).as_posix() for p in nd.rglob("*")]
        bad = [n for n in names if "export" in n.split("/") or n.split("/")[-1].startswith("part-")
               or "requests" in n or "bucket" in n]
        self.assertEqual(bad, [])
        self.assertTrue((nd / "attack.db").is_file() and (nd / "findings" / "summary.json").is_file())


    def test_old_export_run_converted_by_compaction(self):
        """shapes #1: an export-era run keeps only what matters (stream.db) once its every window is proven read;
        its findings stay the same and it can still be extended."""
        from voyager import storage_compact as sc
        bd = Path(self.tmp.name, "network", "old")
        self.batch(bd)
        (bd / "export" / "notes.txt").write_text("not the conversion's", encoding="utf-8")
        before, pairs = findings_store.read_all(bd), self.pairs(bd)
        res = sc.compact_network_run(bd, convert=True, log=lambda m: None)
        names = {p.name for p in bd.iterdir()}
        self.assertFalse({"requests.jsonl.gz", "requests.jsonl", "requests.jsonl.gz.info.json", ".convert",
                          ".convert-old", ".convert.json"} & names, names)
        self.assertEqual([p.name for p in (bd / "export").iterdir()], ["notes.txt"])     # only what it owns went
        self.assertTrue((bd / "stream.db").is_file() and (bd / "pull" / "manifest.json").is_file())
        after = findings_store.read_all(bd)
        for k in ("sources", "callbacks", "targets", "categories", "credentials"):
            self.assertEqual(after.get(k), before.get(k), k)
        self.assertEqual(self.pairs(bd), pairs)
        self.assertTrue(res["removed_files"])
        self.assertEqual(sc._legacy_net_bytes(bd), 0)

    def test_update_yields_after_one_converted_window_and_a_new_process_resumes(self):
        """#64: a waiting update gets its yield after ONE newly committed conversion window, not after the whole
        run; a restarted job (a new process) resumes from the committed windows without redoing them, yields again
        after its first new window while the update still waits, and the finished result equals an uninterrupted
        conversion."""
        import shutil
        import subprocess
        from app.services import workbench as wb
        from voyager import jobrun, storage_compact as sc
        inv = Path(self.tmp.name, "case")
        bd = inv / "network" / "old"
        self.batch(bd)
        jobrun.write(inv / "investigation.json", {"name": "case"})
        ref = Path(self.tmp.name, "ref", "network", "old")
        shutil.copytree(bd, ref)
        self.assertFalse(sc.compact_network_run(ref, convert=True, log=lambda m: None).get("failed"))
        windows = len(json.loads((bd / "export" / "manifest.json").read_text(encoding="utf-8"))["windows"])
        self.assertGreaterEqual(windows, 3)

        def committed():            # the windows converted so far (in the stage, or installed once all were)
            db = bd / network_stream.CONVERT_DIR / "stream.db"
            con = sqlite3.connect(db if db.is_file() else bd / "stream.db")
            try:
                return dict(con.execute("SELECT n, finished FROM pull_window"))
            finally:
                con.close()

        def job():
            jid = wb._new_job(inv, "compact", "Compact", [], meta={"by": "automatic", "compact": True})
            jd = inv / "jobs" / jid
            wb._request_compact_yield(jd, sc.UPDATE_YIELD_REASON)
            return jd

        def done(jd):
            self.assertEqual(jobrun.read(jd / "outcome.json")["status"], "stopped")
            jobrun.modify(jd / "job.json", lambda j: j.update(status="stopped", pid=None, rc=0))

        jd = job()
        with unittest.mock.patch.dict(os.environ, VOYAGER_STAGE_FILE=str(jd / "stage.json")):
            self.assertEqual(sc.main(["compact", str(inv), "--convert"]), 0)
        first = committed()
        self.assertEqual(len(first), 1, "yielded after exactly one committed window")
        done(jd)

        jd = job()                                     # the job restarted in a new process, the update still waiting
        env = {**os.environ, "VOYAGER_STAGE_FILE": str(jd / "stage.json")}
        r = subprocess.run([sys.executable, "-B", "-m", "voyager.storage_compact", "compact", str(inv), "--convert"],
                           cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=300)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        second = committed()
        self.assertEqual(len(second), 2, "the restarted job yields after its first new window")
        self.assertEqual({n: second[n] for n in first}, first, "the committed window was not redone")
        done(jd)

        res = sc.compact_network_run(bd, convert=True, log=lambda m: None)            # the update installed: the rest runs
        self.assertTrue(res.get("converted") and not res.get("failed"), res)
        self.assertTrue((bd / "stream.db").is_file())
        self.assertEqual(self.pairs(bd), self.pairs(ref))
        for k in ("sources", "callbacks", "targets", "categories", "credentials"):
            self.assertEqual(findings_store.read_all(bd).get(k), findings_store.read_all(ref).get(k), k)
        grp = "SELECT * FROM grp ORDER BY 1, 2, 3"
        a, b = (sqlite3.connect(x / "stream.db") for x in (bd, ref))
        try:
            self.assertEqual(a.execute(grp).fetchall(), b.execute(grp).fetchall())
        finally:
            a.close()
            b.close()

    def test_precise_admission_survives_reopen_and_conversion_yield(self):
        import subprocess
        from app.services import workbench as wb
        from voyager import jobrun, storage_compact as sc

        site = "shop.example.com"
        url = f"https://{site}/account?tab=3"
        redirects = ["redirect=" + value for value in (url, quote(url, safe=""), b64encode(url.encode()).decode())]

        def redirects_kept(db):
            with closing(sqlite3.connect(db)) as con:
                return con.execute("SELECT count(*) FROM grp WHERE uri_query LIKE 'redirect=%'").fetchone()[0]

        run = Path(self.tmp.name, "fresh")
        run.mkdir()
        for n in (1, 2):
            w = {"n": n, "earliest": 1792454400 + n * 3600, "latest": 1792454400 + (n + 1) * 3600}
            rows = [row(q, 1, w["earliest"], w["latest"], ["192.0.2.1"], site=site) for q in redirects]
            with closing(network_stream.NetworkSink(run)) as sink:
                sink.begin(w)
                sink.rows(rows)
                sink.commit(w, len(rows))
            with self.subTest(fresh_window=n):
                self.assertEqual(redirects_kept(run / "stream.db"), 0)

        inv = Path(self.tmp.name, "case")
        legacy = inv / "network" / "old"
        export = legacy / "export"
        export.mkdir(parents=True)
        jobrun.write(inv / "investigation.json", {"name": "case"})
        windows = []
        for n in (1, 2, 3):
            earliest = 1792454400 + (3 - n) * 3600
            latest = earliest + 3600
            part = f"part-{n:04d}.jsonl"
            rows = [row(q, 1, earliest + 60, earliest + 120, ["192.0.2.1"], site=site)
                    for q in [*redirects, SQLI]]
            (export / part).write_text("".join(json.dumps({"result": r}) + "\n" for r in rows), encoding="utf-8")
            windows.append({"n": n, "earliest": earliest, "latest": latest, "state": "done",
                            "records": len(rows), "file": part})
        (export / "manifest.json").write_text(json.dumps({"format": "jsonl", "windows": windows}), encoding="utf-8")
        jid = wb._new_job(inv, "compact", "Compact", [], meta={"by": "automatic", "compact": True})
        jd = inv / "jobs" / jid
        wb._request_compact_yield(jd, sc.UPDATE_YIELD_REASON)
        with unittest.mock.patch.dict(os.environ, VOYAGER_STAGE_FILE=str(jd / "stage.json")):
            self.assertEqual(sc.main(["compact", str(inv), "--convert"]), 0)
        self.assertEqual(jobrun.read(jd / "outcome.json")["status"], "stopped")
        stage_db = legacy / network_stream.CONVERT_DIR / "stream.db"
        with closing(sqlite3.connect(stage_db)) as con:
            first = con.execute("SELECT n, finished FROM pull_window").fetchall()
        self.assertEqual([n for n, _ in first], [1])
        self.assertEqual(redirects_kept(stage_db), 0)
        proc = subprocess.run([sys.executable, "-B", "-c",
                               "import sys; from voyager.network_stream import convert_export; "
                               "result = convert_export(sys.argv[1]); assert result['converted'], result",
                               str(legacy)], cwd=str(ROOT), capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        installed = legacy / "stream.db"
        with closing(sqlite3.connect(installed)) as con:
            completed = con.execute("SELECT n, finished FROM pull_window ORDER BY n").fetchall()
        self.assertEqual([n for n, _ in completed], [1, 2, 3])
        self.assertEqual(completed[:1], first)
        self.assertEqual(redirects_kept(installed), 0)

    def test_legacy_conversion_preserves_same_site_redirect_evidence(self):
        import attack_store
        from voyager import exportfiles

        nd = Path(self.tmp.name, "legacy")
        export = nd / "export"
        export.mkdir(parents=True)
        part = "part-0001.jsonl"
        redirect = "redirect=" + quote("https://shop.example.com/account?tab=3", safe="")
        records = [row(q, 1, 1792458000, 1792458100, ["192.0.2.1"], site="shop.example.com")
                   for q in (redirect, SQLI)]
        (export / part).write_text("".join(json.dumps({"result": r}) + "\n" for r in records), encoding="utf-8")
        (export / "manifest.json").write_text(json.dumps({"format": "jsonl", "windows": [
            {"n": 1, "earliest": 1792454400, "latest": 1792540800, "state": "done", "records": 2, "file": part}
        ]}), encoding="utf-8")
        self.assertEqual(len(exportfiles.parts(export, "jsonl")), 1)
        requests = nd / "requests.jsonl.gz"
        analysis = nd / "analysis.json"
        network_feed.merge(export, requests, log=lambda m: None)
        network_feed.analyse(requests, analysis, low_memory=True)
        attack_store.build(analysis, log=lambda m: None)
        network_feed.view(analysis, log=lambda m: None)
        network_feed.iocs(analysis, nd / "findings.json")

        def evidence():
            with closing(sqlite3.connect(nd / "attack.db")) as con:
                return tuple(set(con.execute(query.format(s="main"))) for query in (
                    network_stream._PAYLOADS, network_stream._EVIDENCE, network_stream._SOURCES))

        before = evidence()
        self.assertTrue(all(any(entry[3] == "redirect" for entry in projection) for projection in before))
        result = network_stream.convert_export(nd)
        self.assertFalse(result.get("failed"), result)
        self.assertTrue((nd / "stream.db").is_file())
        self.assertFalse((export / part).exists())
        self.assertEqual(evidence(), before)

    def _stopped_after_analysis(self):
        """An export-era run whose conversion stopped after the final rebuild's analysis phase, and a copy of it
        converted without a stop: (run, reference run, stage)."""
        import shutil
        from voyager import storage_compact as sc
        bd = Path(self.tmp.name, "network", "old")
        self.batch(bd)
        ref = Path(self.tmp.name, "ref", "network", "old")
        shutil.copytree(bd, ref)
        self.assertFalse(sc.compact_network_run(ref, convert=True, log=lambda m: None).get("failed"))
        windows = len(json.loads((bd / "export" / "manifest.json").read_text(encoding="utf-8"))["windows"])
        calls = []

        def after_window():                         # every window goes on; the first rebuild phase stops it
            calls.append(1)
            return len(calls) <= windows
        res = network_stream.convert_export(bd, log=lambda m: None, after_window=after_window)
        self.assertEqual(len(calls), windows + 1)
        self.assertTrue(res["aborted"] and not res["failed"], res)
        self.assertEqual(res["reason"], "stopped in the final rebuild; resumed next time")
        stage = bd / network_stream.CONVERT_DIR
        self.assertEqual(json.loads((stage / "refresh.json").read_text(encoding="utf-8"))["done"], ["analysis"])
        self.assertFalse((bd / "stream.db").exists())                   # nothing installed yet
        return bd, ref, stage

    def test_final_rebuild_stops_after_a_phase_and_resumes_without_redoing_it(self):
        """A conversion asked to stop after the final rebuild's first phase (the analysis) stops there; the next call
        resumes from the phases done, does not build the analysis again, and installs what an uninterrupted
        conversion does."""
        from voyager import storage_compact as sc
        bd, ref, stage = self._stopped_after_analysis()
        ass, pan = network_stream._modules()

        class NoAnalysis:                           # the analyzer, refusing to build the analysis again
            def __getattr__(self, name):
                return getattr(pan, name)

            def build_report(self, *a, **k):
                raise AssertionError("the analysis was built again")
        with unittest.mock.patch.object(network_stream, "_modules", return_value=(ass, NoAnalysis())):
            res = sc.compact_network_run(bd, convert=True, log=lambda m: None)
        self.assertTrue(res.get("converted") and not res.get("failed"), res)
        self.assertFalse((bd / "refresh.json").exists() or (stage / "refresh.json").exists())
        self.assertEqual(self.pairs(bd), self.pairs(ref))
        for k in ("sources", "callbacks", "targets", "categories", "credentials"):
            self.assertEqual(findings_store.read_all(bd).get(k), findings_store.read_all(ref).get(k), k)
        a, b = (json.loads((x / "analysis.view.json").read_text(encoding="utf-8")) for x in (bd, ref))
        self.assertEqual(len(a.get("units", [])), len(b.get("units", [])))

    def test_a_refresh_between_does_not_touch_the_record_and_a_rewritten_phase_is_redone(self):
        """#68: a non-final refresh of the stopped store leaves the final rebuild's record as it was; its rewritten
        analysis is not trusted, so the resumed final rebuild builds the analysis again and installs what an
        uninterrupted conversion does."""
        from voyager import storage_compact as sc
        bd, ref, stage = self._stopped_after_analysis()
        record = (stage / "refresh.json").read_bytes()
        network_stream.refresh(stage, log=lambda m: None)
        self.assertEqual((stage / "refresh.json").read_bytes(), record)
        ass, pan = network_stream._modules()
        built = []

        class Counted:                              # the analyzer, counting the analyses it builds
            def __getattr__(self, name):
                return getattr(pan, name)

            def build_report(self, *a, **k):
                built.append(1)
                return pan.build_report(*a, **k)
        with unittest.mock.patch.object(network_stream, "_modules", return_value=(ass, Counted())):
            res = sc.compact_network_run(bd, convert=True, log=lambda m: None)
        self.assertTrue(res.get("converted") and not res.get("failed"), res)
        self.assertEqual(len(built), 1, "the rewritten analysis is built again")
        self.assertEqual(self.pairs(bd), self.pairs(ref))
        for k in ("sources", "callbacks", "targets", "categories", "credentials"):
            self.assertEqual(findings_store.read_all(bd).get(k), findings_store.read_all(ref).get(k), k)

    def test_old_export_run_kept_when_a_window_does_not_add_up(self):
        from voyager import exportfiles, storage_compact as sc
        bd = Path(self.tmp.name, "network", "old")
        self.batch(bd)
        part = Path(exportfiles.parts(bd / "export", "jsonl")[-1].key)
        lines = part.read_text(encoding="utf-8").splitlines(keepends=True)
        part.write_text("".join(lines[:-1]), encoding="utf-8")         # one row of a window lost
        self.assertGreater(sc._legacy_net_bytes(bd), 0)                 # offered for compaction
        res = sc.compact_network_run(bd, convert=True, log=lambda m: None)
        self.assertTrue(res.get("failed"))
        self.assertTrue((bd / "export" / "manifest.json").is_file() and part.is_file())
        self.assertFalse((bd / "stream.db").exists())
        stopped = sc.compact_network_run(bd, convert=True, log=lambda m: None, stop=lambda: True)
        self.assertTrue(stopped.get("aborted"))
        self.assertTrue(part.is_file())

    @staticmethod
    def _files(d):
        return sorted((p.relative_to(d).as_posix(), p.stat().st_size) for p in d.rglob("*") if p.is_file())

    def test_old_export_run_with_a_store_it_did_not_make_is_left_alone(self):
        """#9: a run that already has a window-by-window store, a missing part and a file of someone else in
        export/ is refused and nothing of it is removed."""
        from voyager import exportfiles
        bd = Path(self.tmp.name, "network", "old")
        self.batch(bd)
        con = sqlite3.connect(bd / "stream.db")
        con.execute("CREATE TABLE pull_window(run TEXT, n INTEGER, records INTEGER)")
        con.commit()
        con.close()
        Path(exportfiles.parts(bd / "export", "jsonl")[0].key.split("::")[0]).unlink()
        (bd / "export" / "notes.txt").write_text("kept", encoding="utf-8")
        before = self._files(bd)
        res = network_stream.convert_export(bd)
        self.assertTrue(res["failed"])
        self.assertIn("mixed layout", res["reason"])
        self.assertEqual(self._files(bd), before)

    def test_old_export_run_whose_window_is_listed_twice_is_refused(self):
        bd = Path(self.tmp.name, "network", "old")
        self.batch(bd)
        mp = bd / "export" / "manifest.json"
        man = json.loads(mp.read_text(encoding="utf-8"))
        man["windows"].append(dict(man["windows"][0], file=None, records=0))
        mp.write_text(json.dumps(man), encoding="utf-8")
        before = self._files(bd)
        res = network_stream.convert_export(bd)
        self.assertTrue(res["failed"])
        self.assertIn("twice", res["reason"])
        self.assertEqual(self._files(bd), before)

    def test_old_export_resumed_store_is_dropped_when_the_export_changed(self):
        from voyager import exportfiles
        bd = Path(self.tmp.name, "network", "old")
        self.batch(bd)
        calls = []
        res = network_stream.convert_export(bd, stop=lambda: calls.append(1) or len(calls) > 1)
        self.assertTrue(res["aborted"])

        def done():
            con = sqlite3.connect(bd / network_stream.CONVERT_DIR / "stream.db")
            try:
                return con.execute("SELECT count(*) FROM pull_window").fetchone()[0]
            finally:
                con.close()
        self.assertEqual(done(), 1)
        part = exportfiles.parts(bd / "export", "jsonl")[0].key.split("::")[0]
        st = os.stat(part)
        os.utime(part, ns=(st.st_atime_ns, st.st_mtime_ns + 10**9))      # the export changed since
        self.assertTrue(network_stream.convert_export(bd, stop=lambda: True)["aborted"])
        self.assertEqual(done(), 0)                                       # not resumed from the old read

    def test_old_export_install_interrupted_is_undone_and_converted_again(self):
        bd = Path(self.tmp.name, "network", "old")
        self.batch(bd)
        before, pairs = findings_store.read_all(bd), self.pairs(bd)
        real = os.replace

        def dies(a, b):
            if Path(a).parent.name == network_stream.CONVERT_DIR and Path(b).parent == bd:
                raise SystemExit("killed")      # the app stops once the old results are aside, mid-install
            return real(a, b)
        with unittest.mock.patch.object(network_stream.os, "replace", dies):
            with self.assertRaises(SystemExit):
                network_stream.convert_export(bd)
        self.assertTrue((bd / network_stream.JOURNAL).is_file())
        res = network_stream.convert_export(bd)
        self.assertTrue(res["converted"], res)
        self.assertFalse((bd / network_stream.JOURNAL).exists() or (bd / network_stream.OLD_DIR).exists())
        after = findings_store.read_all(bd)
        for k in ("sources", "callbacks", "targets", "categories", "credentials"):
            self.assertEqual(after.get(k), before.get(k), k)
        self.assertEqual(self.pairs(bd), pairs)

    def test_old_export_resumed_cleanup_checks_the_store_and_each_file_again(self):
        """#9 B1: a cleanup stopped once it was recorded removes nothing when the installed store went away or an
        owned file was replaced since."""
        from voyager import exportfiles
        bd = Path(self.tmp.name, "network", "old")
        self.batch(bd)
        with unittest.mock.patch.object(network_stream, "_cleanup", side_effect=SystemExit("killed")):
            with self.assertRaises(SystemExit):
                network_stream.convert_export(bd)
        self.assertEqual(json.loads((bd / network_stream.JOURNAL).read_text(encoding="utf-8"))["state"], "cleaning")
        part = Path(exportfiles.parts(bd / "export", "jsonl")[0].key.split("::")[0])
        part.write_bytes(part.read_bytes() + b"\n")                     # replaced since it was checked
        res = network_stream.convert_export(bd)
        self.assertTrue(res["failed"])
        self.assertIn("changed", res["reason"])
        os.replace(bd / "stream.db", Path(self.tmp.name, "moved.db"))   # and the installed store went away
        before = self._files(bd)
        res = network_stream.convert_export(bd)
        self.assertTrue(res["failed"])
        self.assertIn("store", res["reason"])
        self.assertEqual(self._files(bd), before)

    def test_old_export_resumed_cleanup_needs_the_installed_results_it_proved(self):
        """#9: a cleanup stopped once it was recorded removes nothing when the installed results it proved were
        removed, or their store, pull manifest or attack groups changed since."""
        import shutil as sh
        src = Path(self.tmp.name, "network", "old")
        self.batch(src)
        with unittest.mock.patch.object(network_stream, "_cleanup", side_effect=SystemExit("killed")):
            with self.assertRaises(SystemExit):
                network_stream.convert_export(src)

        def sql(db, q):
            con = sqlite3.connect(db)
            con.execute(q)
            con.commit()
            con.close()

        def gone(d):
            (d / "attack.db").unlink()
            sh.rmtree(d / findings_store.FOLDER)
        changes = {"results removed": gone,
                   "window bounds": lambda d: sql(d / "stream.db", "UPDATE pull_window SET earliest = earliest + 60"),
                   "pull manifest": lambda d: (d / "pull" / "manifest.json").write_text("{}", encoding="utf-8"),
                   "attack groups": lambda d: sql(d / "attack.db", "DELETE FROM grp")}
        for i, (what, change) in enumerate(changes.items()):
            bd = Path(self.tmp.name, "network", f"c{i}")
            sh.copytree(src, bd)
            change(bd)
            before = self._files(bd)
            res = network_stream.convert_export(bd)
            self.assertTrue(res["failed"], what)
            self.assertEqual(self._files(bd), before, what)
        bd = Path(self.tmp.name, "network", "open")                  # a write whose connection is still open
        sh.copytree(src, bd)
        con = sqlite3.connect(bd / "stream.db")
        try:
            con.execute("PRAGMA journal_mode=WAL")
            con.execute("UPDATE pull_window SET earliest = earliest + 60")
            con.commit()
            res = network_stream.convert_export(bd)
            self.assertTrue(res["failed"], "open connection")
            self.assertTrue((bd / "export").is_dir() and (bd / network_stream.OLD_DIR).is_dir())
        finally:
            con.close()
        res = network_stream.convert_export(src)                   # unchanged: the cleanup finishes
        self.assertFalse(res["failed"], res)
        self.assertFalse((src / "export").exists())

    def test_old_export_preservation_needs_the_attack_evidence_and_whole_findings(self):
        """#9 B2: converted results without the attack groups, or whose summary declares a list that is not there,
        don't count as holding the earlier ones."""
        import shutil as sh
        bd = Path(self.tmp.name, "network", "old")
        self.batch(bd)
        scratch = Path(self.tmp.name, "cmp.db")
        new = Path(self.tmp.name, "new")
        sh.copytree(bd, new)
        self.assertEqual(network_stream._preserved(bd, new, scratch), "")
        con = sqlite3.connect(new / "attack.db")
        con.execute("DELETE FROM grp")
        con.commit()
        con.close()
        self.assertIn("request counts", network_stream._preserved(bd, new, scratch))
        sh.rmtree(new)
        sh.copytree(bd, new)
        s = findings_store.summary(new / findings_store.FOLDER)
        findings_store.list_path(new / findings_store.FOLDER, s, "sources").unlink()
        self.assertIn("sources list is missing", network_stream._preserved(bd, new, scratch))
        self.assertIn("sources list is missing", network_stream._preserved(Path(self.tmp.name, "none"), new, scratch))
        self.assertFalse(scratch.exists())

    def test_old_export_kept_when_converted_findings_miss_a_record(self):
        bd = Path(self.tmp.name, "network", "old")
        self.batch(bd)
        f = findings_store.read_all(bd)
        f["sources"] = f["sources"] + [dict(f["sources"][0], value="192.0.2.99")]
        findings_store.write(bd / findings_store.FOLDER, f)
        before = self._files(bd)
        res = network_stream.convert_export(bd)
        self.assertTrue(res["failed"])
        self.assertIn("sources", res["reason"])
        self.assertEqual(self._files(bd), before)

    def test_a_conversion_left_with_only_its_journal_is_still_taken_up(self):
        """#9 B3: an interrupted conversion whose journal is all that is left is dispatched again."""
        from voyager import storage_compact as sc
        d = Path(self.tmp.name, "network", "run-1")
        d.mkdir(parents=True)
        (d / network_stream.JOURNAL).write_text(json.dumps({"state": "cleaning"}), encoding="utf-8")
        self.assertEqual(sc._legacy_net_bytes(d), 0)
        self.assertTrue(sc._net_pending(d))


class WorkbenchTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_old_run_still_reanalysed(self):
        from app.services import workbench as wb
        root = Path(self.tmp.name, "investigations")
        d = root / "case-1"
        (d / "jobs" / "network-old").mkdir(parents=True)
        (d / "jobs" / "network-new").mkdir(parents=True)
        (d / "investigation.json").write_text(json.dumps({"slug": "case-1", "earliest": "-7d"}))
        for jid in ("network-old", "network-new"):
            (d / "jobs" / jid / "job.json").write_text(json.dumps({"id": jid, "kind": "network", "title": jid,
                                                                   "status": "done", "steps": []}))
        (d / "network" / "network-old").mkdir(parents=True)
        (d / "network" / "network-old" / "requests.jsonl.gz").write_bytes(b"")
        (d / "network" / "network-new").mkdir(parents=True)
        sqlite3.connect(d / "network" / "network-new" / "stream.db").close()
        with unittest.mock.patch.object(wb.core, "INV_ROOT", root), unittest.mock.patch.object(wb.jobs, "_spawn", lambda jd: None):
            old = json.loads((d / "jobs" / wb.reanalyze_network("case-1", "network-old") / "job.json").read_text())
            self.assertIn("Payload analysis", [s["name"] for s in old["steps"]])
            new = json.loads((d / "jobs" / wb.reanalyze_network("case-1", "network-new") / "job.json").read_text())
            self.assertEqual([s["name"] for s in new["steps"]], ["Analysis from the stream", "Incident report"])
            self.assertEqual(new["steps"][0]["argv"][1:5], ["-m", "voyager.network_feed", "refresh", str(d / "network" / "network-new")])


    def test_search_again_from_provenance(self):
        """W6: a run can query Splunk again from what started it (query, range, windows); a new run, the old one
        stays as it is."""
        from app.services import workbench as wb
        root = Path(self.tmp.name, "investigations")
        d = root / "case-1"
        d.mkdir(parents=True)
        (d / "investigation.json").write_text(json.dumps({"slug": "case-1", "earliest": "-7d"}))
        with unittest.mock.patch.object(wb.core, "INV_ROOT", root), unittest.mock.patch.object(wb.jobs, "_spawn", lambda jd: None),                 unittest.mock.patch.object(wb.core, "_common_export_args", lambda d: ["--base", "https://s", "--max-jobs", "2"]):
            first = wb.start_network("case-1", "index=web", "", {"src": "clientip"}, "-3d", "-1d", "4h", "web")
            wb._modify_job(d / "jobs" / first, lambda j: j.update(status="done"))
            run = next(r for r in wb.get_investigation("case-1")["network"] if r["job"] == first)
            self.assertTrue(run["can_search_again"])
            again = wb.search_network_again("case-1", first)
            self.assertNotEqual(again, first)
            a, b = (json.loads((d / "jobs" / j / "job.json").read_text()) for j in (first, again))
            self.assertEqual(b["meta"]["spl"], a["meta"]["spl"])
            argv = b["steps"][0]["argv"]
            self.assertIn("--earliest=-3d", argv)
            self.assertIn("--latest=-1d", argv)
            self.assertEqual(argv[argv.index("--chunk") + 1], "4h")
            self.assertEqual((d / "network" / again / "query.spl").read_text(), a["meta"]["spl"])
            self.assertTrue((d / "network" / first).is_dir())


if __name__ == "__main__":
    unittest.main()
