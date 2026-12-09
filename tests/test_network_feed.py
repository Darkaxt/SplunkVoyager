"""network_feed: merging the exported windows, payload slicing and the request stream.  (Moved from tests/test_voyager.py, Stage 8 T1.)"""
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import network_feed  # noqa: E402


class NetworkFeedTest(unittest.TestCase):
    def test_query_maps_fields_and_keeps_extraction(self):
        spl = network_feed.build_query("index=web", '| rex field=uri "(?<uri_path>[^?]*)"', {"site": "host", "src": "clientip"})
        lines = spl.splitlines()
        self.assertEqual(lines[0], "index=web")
        self.assertTrue(lines[1].startswith("| rex"))
        self.assertIn("| eval site='host', src='clientip'", spl)
        self.assertTrue(lines[-1].endswith("by site uri_path uri_query"))

    def test_query_rejects_injection_in_field_names(self):
        with self.assertRaises(ValueError):
            network_feed.build_query("index=web", "", {"site": "host' | delete"})
        with self.assertRaises(ValueError):
            network_feed.build_query("   ", "", {})
        q = network_feed.build_query("index=web")
        self.assertIn("req_bytes=coalesce(tonumber('cs_bytes'), tonumber('cs_B'), tonumber('bytes_out'))", q)
        self.assertIn("sum(resp_bytes) as resp_bytes count(resp_bytes) as resp_n max(resp_bytes) as resp_max", q)
        q = network_feed.build_query("index=web", "", {"req_bytes": "-", "resp_bytes": "bytes"})
        self.assertNotIn("req_bytes", q)
        self.assertIn("resp_bytes=tonumber('bytes')", q)
        with self.assertRaises(ValueError):
            network_feed.build_query("index=web", "", {"resp_bytes": "sc_bytes, x' | delete"})

    def test_merge_combines_windows_and_writes_utc(self):
        with tempfile.TemporaryDirectory() as d:
            rows1 = [{"site": "a.example", "uri_path": "/x", "uri_query": "q=1", "count": "2", "et": "1792540800.000",
                      "lt": "1792540900.000", "src": "192.0.2.1", "status": "200", "action": "allowed"}]
            rows2 = [{"site": "a.example", "uri_path": "/x", "uri_query": "q=1", "count": "3", "et": "1792627200.000",
                      "lt": "1792627300.000", "src": ["192.0.2.1", "192.0.2.2"], "status": ["200", "500"], "action": "allowed"},
                     {"site": "a.example", "uri_path": "/y", "uri_query": "", "count": "1", "et": "1792627200",
                      "lt": "1792627200", "src": "192.0.2.3", "status": "404", "action": "blocked"}]
            for i, rows in enumerate((rows1, rows2), 1):
                Path(d, f"part-{i:04d}.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
            out = Path(d, "requests.jsonl")
            network_feed.merge(d, out)
            got = [json.loads(l) for l in out.read_text().splitlines()]
        self.assertEqual(len(got), 2)
        x = got[0]
        self.assertEqual((x["uri_path"], x["count"]), ("/x", 5))
        self.assertEqual(x["src"], ["192.0.2.1", "192.0.2.2"])
        self.assertEqual(x["status"], ["200", "500"])
        self.assertEqual(x["et"], "2026-10-21 00:00:00")
        self.assertEqual(x["lt"], "2026-10-22 00:01:40")

    def test_memory_guard_stops_a_stage(self):
        """Windows pages instead of raising MemoryError: a stage past the limit is stopped and reported."""
        t = time.time()
        rc, oom = network_feed._run_tee([sys.executable, "-c", "x = bytearray(400 * 2**20); import time; time.sleep(30)"],
                                        limit=150 * 2**20)
        self.assertTrue(oom)
        self.assertNotEqual(rc, 0)
        self.assertLess(time.time() - t, 20)
        rc, oom = network_feed._run_tee([sys.executable, "-c", "print('[Write] ok')"], limit=150 * 2**20)
        self.assertEqual((rc, oom), (0, False))

    def test_progress_lines_condensed_with_total_and_time_left(self):
        import io
        out, t = io.StringIO(), [0.0]
        p = network_feed._Progress(out=out, every=30, clock=lambda: t[0])
        p.line("[Done] 100.0% (1.0/1.0 MiB) lines=2 parameters=100,000 nodes=9 elapsed=6.0s format=jsonl\n")
        for i in range(1, 91):                                   # one line per 1,000 records, one per second
            t[0] += 1
            p.line(f"[Analyze] records={i * 1000:,} units={i * 500:,}\n")
        p.line("[Analyze] analysed=2000/45000\n")
        p.flush()
        lines = out.getvalue().splitlines()
        rec = [l for l in lines if "records=" in l]
        self.assertEqual(len(rec), 4)                           # t=1, 31, 61 and the last before the next stage
        self.assertIn("records=31,000/100,000 units=15,500  (31.0% of 100,000, 1,000/s, about 1m09s left)", rec[1])
        self.assertIn("records=90,000/100,000", rec[-1])
        self.assertIn("analysed=2,000/45,000", lines[-1])

    def test_large_merge_in_buckets_matches(self):
        """Exports too big for memory are merged through on-disk buckets in several processes: same rows."""
        import random, zipfile
        rnd = random.Random(3)
        with tempfile.TemporaryDirectory() as d:
            for w in range(1, 7):
                rows = [{"result": {"site": f"s{rnd.randint(1, 3)}.example", "uri_path": f"/p{rnd.randint(1, 9)}",
                                    "uri_query": f"id={rnd.randint(1, 400)}", "count": str(rnd.randint(1, 5)),
                                    "et": str(1792540800 + w * 3600), "lt": str(1792540800 + w * 3600 + 60),
                                    "src": f"192.0.2.{rnd.randint(1, 50)}", "status": "200", "action": "allowed",
                                    "resp_bytes": "4000", "resp_n": "1", "resp_max": "4000"}} for _ in range(500)]
                text = "".join(json.dumps(r) + "\n" for r in rows)
                if w % 2:                                    # some windows already compressed, as in a real run
                    with zipfile.ZipFile(Path(d, f"part-{w:04d}.jsonl.zip"), "w", zipfile.ZIP_DEFLATED) as z:
                        z.writestr(f"part-{w:04d}.jsonl", text)
                else:
                    Path(d, f"part-{w:04d}.jsonl").write_text(text)
            msgs = []
            network_feed.merge(d, Path(d, "one.jsonl"), log=msgs.append)
            network_feed.merge(d, Path(d, "many.jsonl"), log=msgs.append, bucket_rows=250, workers=2)
            one = sorted(Path(d, "one.jsonl").read_text().splitlines())
            many = sorted(Path(d, "many.jsonl").read_text().splitlines())
            self.assertEqual(one, many)
            self.assertGreater(len(one), 1000)
            self.assertTrue(any("Pass 1 of 2" in m for m in msgs) and any("Merge pass 2: " in m for m in msgs), msgs)
            self.assertFalse(list(Path(d).glob("*.buckets")))  # temporary buckets removed


if __name__ == "__main__":
    unittest.main()
