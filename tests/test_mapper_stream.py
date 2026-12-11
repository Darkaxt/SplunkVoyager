"""Stage 4.3 (W3, W4): entity-mapper pulls keep what matters in <entities>/mapper.db; no raw part, no event dump.

The "batch" reference is a pre-4.3 case of the same events (part files read at build time, U1); the stream case
gets the same events through the sinks window by window, newest first, and keeps no part file."""
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import auth_fixture  # noqa: E402
import mock_splunk  # noqa: E402

IP, ACC, A2, B2 = "198.51.100.23", "jdoe", "203.0.113.50", "10.9.9.9"


def ev(h, m, raw, host="fw-01", st="fw:traffic", idx="net", **kw):
    return {"_time": f"2026-10-21T{h:02d}:{m:02d}:00.000+00:00", "_raw": raw, "host": host, "sourcetype": st,
            "index": idx, **kw}


def legacy_case(cdir):
    """A pre-4.3 entity-mapper case: two values searched together (group g1), two alone, shared events, seed
    pairs in one event, stage-1 counts and raw part files."""
    cdir = Path(cdir)
    seeds = [{"value": IP, "slug": "01_ip", "group": "g1", "gi": 0, "earliest": "-7d", "latest": "now", "done": True},
             {"value": ACC, "slug": "02_jdoe", "group": "g1", "gi": 1, "earliest": "-7d", "latest": "now", "done": True},
             {"value": A2, "slug": "03_a2", "earliest": "-7d", "latest": "now", "done": True},
             {"value": B2, "slug": "04_b2", "earliest": "-7d", "latest": "now", "done": True}]
    cdir.mkdir(parents=True, exist_ok=True)
    (cdir / "case.json").write_text(json.dumps({"seeds": seeds, "groups": {"g1": {"values": [IP, ACC]}}}),
                                    encoding="utf-8")

    def pull(folder, meta, rows):
        folder.mkdir(parents=True)
        (folder / "node.json").write_text(json.dumps(meta), encoding="utf-8")
        (folder / "part-0001.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")

    def stage1(folder, rows):
        folder.mkdir(parents=True)
        (folder / "part-0001.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")

    g = []
    for h in range(1, 7):
        g.append({**ev(h, 5, f"src={IP} user={ACC} GET http://evil.example/a?{h} dst=10.0.0.5"), "voyager_seeds": ["0", "1"]})
        g.append({**ev(h, 20, f"src={IP} dst=10.0.0.{h} dport=443"), "voyager_seeds": ["0"]})
        g.append({**ev(h, 40, f"session opened for user {ACC} on ws-0{h % 3} by (uid=0)"), "voyager_seeds": ["1"]})
    pull(cdir / "groups" / "g1" / "raw" / "net__fw_traffic", {"index": "net", "sourcetype": "fw:traffic", "seeds": ["0", "1"]}, g)
    same = [ev(h, 7, f"src={A2} dst={B2} GET http://evil.example/b password=Hunter2") for h in (2, 4)]
    pull(cdir / "seeds" / "03_a2" / "raw" / "net__fw_traffic", {"index": "net", "sourcetype": "fw:traffic"},
         same + [ev(5, 1, f"src={A2} dst=10.0.0.9")])
    pull(cdir / "seeds" / "04_b2" / "raw" / "net__fw_traffic", {"index": "net", "sourcetype": "fw:traffic"},
         same + [ev(3, 3, f"src={B2} dst=10.0.0.7"), ev(6, 3, f"srv-1 sshd[1]: Failed password for {ACC} from {B2} port 22 ssh2",
                                                         host="srv-1", st="linux_secure", idx="os")])
    t = lambda h: f"2026-10-21T{h:02d}:00:00.000+00:00"
    stage1(cdir / "groups" / "g1" / "stage1",
           [{"index": "net", "sourcetype": "fw:traffic", "_time": t(h), "count": "3", "s0": "2", "s1": "2"} for h in range(1, 7)]
           + [{"index": "web", "sourcetype": "big", "_time": t(2), "count": "900000", "s0": "900000", "s1": "0"}])
    stage1(cdir / "seeds" / "03_a2" / "stage1", [{"index": "net", "sourcetype": "fw:traffic", "_time": t(h), "count": "1"}
                                                 for h in (2, 4, 5)])
    stage1(cdir / "seeds" / "04_b2" / "stage1", [{"index": "net", "sourcetype": "fw:traffic", "_time": t(h), "count": "1"}
                                                 for h in (2, 3, 4)])


def rows_of(folder):
    out = []
    for p in sorted(Path(folder).glob("part-*.jsonl")):
        out += [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]
    return [r.get("result", r) if isinstance(r.get("result"), dict) else r for r in out]


def stream_copy(src, dst):
    """The same case as a 4.3 run would leave it: every pull's events through its sink in two windows (newer
    half first), then no part file."""
    from voyager import mapper_store as ms
    shutil.copytree(src, dst)
    folders = sorted(p.parent for p in Path(dst).rglob("part-0001.jsonl"))
    for f in folders:
        rows = rows_of(f)
        rows.sort(key=lambda r: r["_time"], reverse=True)
        meta = json.loads((f / "node.json").read_text()) if (f / "node.json").is_file() else None
        sink = ms.stage1_sink(dst, f) if meta is None else ms.raw_sink(dst, f, meta)
        try:
            half = len(rows) // 2
            for n, chunk in ((1, rows[:half]), (2, rows[half:])):
                w = {"n": n, "earliest": 0, "latest": 1}
                sink.begin(w)
                sink.rows(chunk)
                sink.commit(w, len(chunk))
        finally:
            sink.close()
        for p in f.glob("part-*"):
            p.unlink()


def graph(cdir, *extra):
    out = Path(cdir) / "graph.html"
    subprocess.run([sys.executable, str(ROOT / "pivot_graph.py"), "build", str(cdir), "-o", str(out), "--bin", "1",
                    *extra], check=True, capture_output=True, cwd=ROOT)
    html = out.read_text(encoding="utf-8")
    return json.loads(re.search(r'<script type="application/json" id="data">(.*?)</script>', html, re.S).group(1))


def shape(g):
    nodes = {n["id"]: {k: v for k, v in n.items()} for n in g["nodes"]}
    edges = {(e["s"], e["t"], e["kind"]): (e["count"], e["b"], e["ft"], e["last"], e["share"]) for e in g["edges"]}
    samples = {k: len(v) for k, v in g["samples"].items()}
    return nodes, edges, samples


def parts_anywhere(d):
    return sorted(str(p.relative_to(d)) for p in Path(d).rglob("*") if p.name.startswith("part-"))


class GraphTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.old = Path(self.tmp.name, "old")
        legacy_case(self.old)

    def test_graph_equal_batch(self):
        new = Path(self.tmp.name, "new")
        stream_copy(self.old, new)
        self.assertEqual(parts_anywhere(new), [])
        a, b = graph(self.old), graph(new)
        na, ea, sa = shape(a)
        nb, eb, sb = shape(b)
        self.assertEqual(set(na), set(nb))
        for k in na:
            self.assertEqual(na[k], nb[k], k)
        self.assertEqual(ea, eb)
        self.assertEqual(sa, sb)
        both = {(s, t, k) for s, t, k in ea} | {(t, s, k) for s, t, k in ea}
        self.assertIn(("ip:" + A2, "ip:" + B2, "cooccur"), both)          # seed pair in one event
        self.assertIn(("ip:" + IP, "ioc:" + ACC, "cooccur"), both)
        self.assertEqual(na["st:fw:traffic"]["raw_events"], 18 + 3 + 2)  # the two shared events counted once
        self.assertTrue(all("Hunter2" not in x["raw"] for v in b["samples"].values() for x in v))   # redacted
        self.assertTrue(any("Hunter2" in x["raw"] for v in graph(new, "--no-redact")["samples"].values() for x in v))

    def test_old_dump_investigation_still_reads(self):
        """U1: a pre-4.3 case builds, its parts are read where they are and never changed."""
        before = {p: p.read_bytes() for p in self.old.rglob("*") if p.is_file()}
        g = graph(self.old)
        self.assertTrue(any(n["id"] == "st:fw:traffic" for n in g["nodes"]))
        import auth_analysis
        events, stats = auth_analysis.read_dump(self.old, log=lambda m: None)
        self.assertEqual([e["account"] for e in events if e["kind"] == "logon"], [ACC])
        for p, data in before.items():
            self.assertEqual(p.read_bytes(), data, p)
        self.assertTrue((self.old / "mapper.db").is_file())
        again = graph(self.old)                                          # read once: the second build is the same
        self.assertEqual(shape(again), shape(g))

    def test_resumed_read_counts_the_folders_already_read(self):
        """Review: the stage line of a resumed read says how far it is, not how many folders this run read."""
        import unittest.mock
        from voyager import mapper_store as ms
        ms.ingest_legacy(self.old)
        seen = []
        with unittest.mock.patch.object(ms.progress, "stage", lambda text, done=None, total=None: seen.append(done)):
            ms.ingest_legacy(self.old)
        self.assertGreaterEqual(len(seen), 2)
        self.assertEqual(seen, list(range(len(seen))))

    def test_old_pull_read_in_bounded_windows(self):
        """Review I3: an earlier version's pull is read in windows of LEGACY_CHUNK events (memory bounded by the
        window, not the folder); stopped part way, the next read resumes and counts nothing twice."""
        import unittest.mock
        from voyager import mapper_store as ms
        new = Path(self.tmp.name, "new")
        stream_copy(self.old, new)
        real, calls = ms._part_rows, []

        def stop_once(folder):
            for i, r in enumerate(real(folder)):
                if not calls and i == 7:
                    calls.append(folder)
                    raise KeyboardInterrupt
                yield r
        with unittest.mock.patch.object(ms, "LEGACY_CHUNK", 3), unittest.mock.patch.object(ms, "_part_rows", stop_once):
            with self.assertRaises(KeyboardInterrupt):
                ms.ingest_legacy(self.old)
            ms.ingest_legacy(self.old)
        con = sqlite3.connect(self.old / "mapper.db")
        try:
            wins = con.execute("SELECT count(*) FROM pull_window WHERE run = 'groups/g1/raw/net__fw_traffic'").fetchone()[0]
        finally:
            con.close()
        self.assertEqual(wins, 18 // 3 + 1)                                  # six windows of three, then the mark
        a, b = shape(graph(self.old)), shape(graph(new))
        self.assertEqual(a, b)


    def test_removing_a_value_forgets_its_pulls(self):
        """A value removed (or its range reset): what its pulls kept goes with its folder; other runs stay."""
        from voyager import mapper_store as ms
        new = Path(self.tmp.name, "new")
        stream_copy(self.old, new)
        con = sqlite3.connect(new / "mapper.db")
        con.execute("INSERT INTO ent (run, tag, typ, low, val, n) VALUES ('seeds/03_a2x/raw/y', '', 'ip', 'z', 'z', 1)")
        con.commit()
        con.close()
        shutil.rmtree(new / "seeds" / "03_a2")
        ms.drop(new, "seeds/03_a2")
        con = sqlite3.connect(new / "mapper.db")
        try:
            runs = {r for (r,) in con.execute("SELECT run FROM ent UNION SELECT run FROM pull_window "
                                              "UNION SELECT run FROM seen UNION SELECT run FROM co")}
            orphan = con.execute("SELECT count(*) FROM sample_ev WHERE id NOT IN "
                                 "(SELECT ev FROM ent_sample UNION SELECT ev FROM co_sample "
                                 "UNION SELECT ev FROM kind UNION SELECT ev FROM kind_ex)").fetchone()[0]          # Z2: kinds keep an example
        finally:
            con.close()
        self.assertFalse([r for r in runs if r.startswith("seeds/03_a2/")])
        self.assertIn("seeds/03_a2x/raw/y", runs)
        self.assertIn("seeds/04_b2/raw/net__fw_traffic", runs)
        self.assertEqual(orphan, 0)
        cj = json.loads((new / "case.json").read_text())
        cj["seeds"] = [s for s in cj["seeds"] if s["value"] != A2]
        (new / "case.json").write_text(json.dumps(cj))
        g = graph(new)
        self.assertNotIn("ip:" + A2, {n["id"] for n in g["nodes"]})
        self.assertFalse([e for e in g["edges"] if "ip:" + A2 in (e["s"], e["t"])])


class AuthTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.old = Path(self.tmp.name, "old")
        auth_fixture.build(self.old)
        self.new = Path(self.tmp.name, "new")
        stream_copy(self.old / "entities", self.new / "entities")

    def test_auth_report_equal_batch(self):
        import auth_analysis as aa
        ea, sa = aa.read_dump(self.old, log=lambda m: None)
        eb, sb = aa.read_dump(self.new, log=lambda m: None)
        self.assertEqual(parts_anywhere(self.new), [])
        self.assertEqual(sa, sb)
        self.assertEqual(sa["duplicates"], 25)
        key = lambda e: json.dumps(e, sort_keys=True, default=str)
        self.assertEqual(sorted(map(key, ea)), sorted(map(key, eb)))
        self.assertEqual(aa.analyse(ea), aa.analyse(eb))

    def test_no_auth_events_jsonl(self):
        r = subprocess.run([sys.executable, str(ROOT / "auth_analysis.py"), str(self.new)], capture_output=True,
                           text=True, cwd=ROOT)
        self.assertEqual(r.returncode, 0, r.stderr)
        ed = self.new / "entities"
        self.assertTrue((ed / "auth_report.html").is_file())
        import openpyxl
        wb = openpyxl.load_workbook(ed / "auth_events.xlsx")
        try:
            self.assertEqual(wb.active.max_row, 1 + 22)
        finally:
            wb.close()
        self.assertFalse((ed / "auth_events.jsonl").exists())
        self.assertFalse([p for p in ed.rglob("*") if p.suffix in (".jsonl", ".csv", ".gz")])

    def test_attack_map_auth_from_table(self):
        from app.services import attack_map
        import auth_analysis as aa
        nd = self.new / "network" / "network-1"
        nd.mkdir(parents=True)
        evs = list(attack_map._auth_events(nd))
        self.assertEqual(len(evs), 22)
        self.assertEqual(set(evs[0]), set(aa.EVENT_COLS))
        self.assertTrue(any(e["account"] == "BS_APP" and e["result"] == "locked" for e in evs))
        self.assertGreater(attack_map._auth_mtime(nd), 0)
        # an older investigation: auth_events.jsonl is still read when there is no table (U1)
        old_nd = self.old / "network" / "network-1"
        old_nd.mkdir(parents=True)
        (self.old / "entities" / "auth_events.jsonl").write_text(json.dumps(dict.fromkeys(aa.EVENT_COLS, "x")) + "\n")
        self.assertEqual([e["kind"] for e in attack_map._auth_events(old_nd)], ["x"])


class LegacyResumeTest(unittest.TestCase):
    def test_unfinished_earlier_pull_is_finished_where_it_is(self):
        """Review I2 (W8): a pull an earlier version left unfinished keeps the windows it has and is finished
        the way it was started (part files), not deleted and pulled again."""
        import argparse
        import unittest.mock
        import pivot_graph as pg
        from voyager import pull
        with tempfile.TemporaryDirectory() as d:
            case = Path(d, "case")
            legacy_case(case)
            out = case / "seeds" / "03_a2" / "raw" / "net__fw_traffic"
            (out / "node.json").unlink()
            (out / "manifest.json").write_text(json.dumps({"query": "q", "format": "jsonl", "windows": [
                {"n": 1, "state": "done"}, {"n": 2, "state": "pending"}]}))
            before = (out / "part-0001.jsonl").read_bytes()
            calls = []

            class FakeSe:
                PAGE_SIZE = 50000

                @staticmethod
                def run(ns, sp, sink=None):
                    calls.append((ns, sink))
                    (Path(ns.out_dir) / "part-0002.jsonl").write_text("")

            args = argparse.Namespace(dry_run=False, case=str(case), app=None, max_jobs=2, poll=1)
            with unittest.mock.patch.object(pg, "exporter", lambda a: (FakeSe, None)), \
                    unittest.mock.patch.object(pull, "run_pull", side_effect=AssertionError("pulled again")):
                rc = pg.run_export(args, "q", out, "-7d", "now", None, "jsonl", [], windows=[(1, 2)],
                                   sink=lambda: self.fail("no sink for an earlier version's pull"))
            self.assertEqual(rc, 0)
            self.assertEqual((out / "part-0001.jsonl").read_bytes(), before)
            self.assertEqual(len(calls), 1)
            ns, sink = calls[0]
            self.assertIsNone(sink)
            self.assertEqual((ns.out_dir, ns.query, ns.windows), (str(out), "q", [(1, 2)]))


class MockRunTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), mock_splunk.H)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.env = dict(os.environ, SPLUNK_COOKIE="splunkd_8000=test", SPLUNK_LOCALE="en-US", VOYAGER_URL="http://127.0.0.1:9",
                       SPLUNK_BASE=f"http://127.0.0.1:{cls.srv.server_address[1]}", PYTHONIOENCODING="utf-8")

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def test_mapper_writes_no_raw(self):
        with tempfile.TemporaryDirectory() as d:
            case = Path(d, "case")
            r = subprocess.run([sys.executable, str(ROOT / "pivot_graph.py"), "seeds", str(case), IP, "cb.attacker.example",
                                "--earliest", "1792454400", "--latest", "1792713600", "--poll", "1"],
                               env=self.env, capture_output=True, text=True, cwd=ROOT, timeout=600)
            self.assertEqual(r.returncode, 0, r.stdout[-2000:] + r.stderr[-3000:])
            self.assertEqual(parts_anywhere(case), [])
            self.assertTrue(list(case.glob("groups/*/raw/*/node.json")))
            self.assertFalse([p for p in case.rglob("*") if p.suffix in (".jsonl", ".csv", ".zip", ".gz")])
            con = sqlite3.connect(case / "mapper.db")
            try:
                self.assertGreater(con.execute("SELECT count(*) FROM s1").fetchone()[0], 0)
                self.assertGreater(con.execute("SELECT count(*) FROM ent").fetchone()[0], 0)
                self.assertGreater(con.execute("SELECT count(*) FROM auth_block").fetchone()[0], 0)   # linux_secure
            finally:
                con.close()
            g = graph(case)
            self.assertTrue(any(e["kind"] == "cooccur" for e in g["edges"]))
            self.assertTrue(any(re.search("TCP_MISS/200[^\"]*(pad ){250}", x["raw"])
                                for v in g["samples"].values() for x in v))    # N4: a sample event kept whole


if __name__ == "__main__":
    unittest.main()
