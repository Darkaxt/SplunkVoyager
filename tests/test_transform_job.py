"""G4/G6: transform and machine jobs ingest each window as it arrives (against tests/mock_splunk.py)."""
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import mock_splunk  # noqa: E402
from voyager import transform_job  # noqa: E402
from voyager.graph import store  # noqa: E402

A2 = "198.51.100.23"
DAY2 = mock_splunk.T0 + 86400
RANGE = [f"--earliest={DAY2}", f"--latest={DAY2 + 6 * 3600}"]


class TransformJobTest(unittest.TestCase):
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

    def argv(self, inv, run, *extra, value=A2, kind="ip", transform="anywhere"):
        return ["--inv", str(inv), "--run", run, "--kind", kind, "--transform", transform, *RANGE, "--base", self.base,
                "--poll", "1", "--chunk", "1h", *extra, "--", value]

    def content(self, inv):
        st = store.open_store(Path(inv) / "graph.db")
        try:
            ch = st.changes_since(0)
            return sorted((tuple(r["src"]), tuple(r["dst"]), r["rel"], r["count"]) for r in ch["relations"])
        finally:
            st.close()

    def test_windows_ingested_while_running(self):
        inv = Path(self.tmp.name, "inv")
        mock_splunk.HOLD_BEFORE = DAY2 + 3 * 3600          # the oldest window (with the firewall events) waits
        p = subprocess.Popen([sys.executable, "-m", "voyager.transform_job", *self.argv(inv, "r1")], cwd=ROOT,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            deadline, early = time.time() + 60, None
            while time.time() < deadline and early is None:
                if (inv / "graph.db").exists():
                    got = self.content(inv)
                    if any(d == ("account", "admin") for _, d, _, _ in got):
                        early = got                          # the ssh window (03:00) is in
                time.sleep(0.3)
            self.assertIsNotNone(early, "facts of the newer window arrived before the job ended")
            self.assertIsNone(p.poll(), "the job is still running: the oldest window is held")
            self.assertFalse(any(d == ("ip", "10.0.0.5") for _, d, _, _ in early))
        finally:
            mock_splunk.HOLD_BEFORE = None
        out = p.communicate(timeout=120)[0]
        self.assertEqual(p.returncode, 0, out[-3000:])
        self.assertTrue(any(d == ("ip", "10.0.0.5") for _, d, _, _ in self.content(inv)))

    def test_no_raw_left(self):
        inv = Path(self.tmp.name, "inv")
        self.assertEqual(transform_job.main(self.argv(inv, "r1")), 0)
        left = [p for p in inv.rglob("*") if p.is_file() and p.suffix in (".jsonl", ".csv", ".zip")]
        self.assertEqual(left, [])
        self.assertTrue(self.content(inv))

    def test_no_export_folder(self):
        inv = Path(self.tmp.name, "inv")
        with unittest.mock.patch.object(subprocess, "Popen", side_effect=AssertionError("no exporter child")):
            self.assertEqual(transform_job.main(self.argv(inv, "r1")), 0)
        self.assertEqual([p for p in inv.rglob("*") if p.name == "export" or p.name.startswith("part-")], [])
        self.assertTrue(self.content(inv))

    def test_facts_visible_while_later_window_held(self):
        inv = Path(self.tmp.name, "inv")
        mock_splunk.HOLD_BEFORE = DAY2 + 3 * 3600          # the oldest window (with the firewall events) waits
        box = {}
        t = threading.Thread(target=lambda: box.setdefault("rc", transform_job.main(self.argv(inv, "r1"))),
                             daemon=True)
        with unittest.mock.patch.object(subprocess, "Popen", side_effect=AssertionError("no exporter child")):
            t.start()
            try:
                deadline, early = time.time() + 60, None
                while time.time() < deadline and early is None:
                    if (inv / "graph.db").exists():
                        got = self.content(inv)
                        if any(d == ("account", "admin") for _, d, _, _ in got):
                            early = got
                    time.sleep(0.3)
                self.assertIsNotNone(early, "facts of the newer window arrived before the job ended")
                self.assertTrue(t.is_alive(), "the job is still running: the oldest window is held")
                self.assertFalse(any(d == ("ip", "10.0.0.5") for _, d, _, _ in early))
            finally:
                mock_splunk.HOLD_BEFORE = None
            t.join(120)
        self.assertEqual(box.get("rc"), 0)
        self.assertTrue(any(d == ("ip", "10.0.0.5") for _, d, _, _ in self.content(inv)))

    def test_resume_after_kill(self):
        clean, killed = Path(self.tmp.name, "clean"), Path(self.tmp.name, "killed")
        self.assertEqual(transform_job.main(self.argv(clean, "r1")), 0)
        real, calls = store.Store.ingest_window, []

        def die_after_commit(self_, *a, **k):
            v = real(self_, *a, **k)
            calls.append(v)
            if len(calls) == 1:
                raise KeyboardInterrupt                      # killed after the commit, before the raw file goes
            return v
        with unittest.mock.patch.object(store.Store, "ingest_window", die_after_commit):
            with self.assertRaises(KeyboardInterrupt):
                transform_job.main(self.argv(killed, "r1"))
        self.assertEqual(transform_job.main(self.argv(killed, "r1")), 0)
        self.assertEqual(self.content(killed), self.content(clean))
        left = [p for p in killed.rglob("part-*") if p.is_file()]
        self.assertEqual(left, [])

    def test_machine_depth_and_filters(self):
        inv = Path(self.tmp.name, "inv")
        self.assertEqual(transform_job.main(self.argv(inv, "m1", "--machine", "two-hops", transform="")), 0)
        st = store.open_store(inv / "graph.db")
        runs = st.runs()
        st.close()
        steps = sorted({r["meta"]["step"] for r in runs})
        self.assertEqual(steps, [0, 1])                      # depth 2
        second = {(r["meta"]["kind"], v) for r in runs if r["meta"]["step"] == 1 for v in r["meta"]["values"]}
        self.assertIn(("ip", "10.0.0.5"), second)
        self.assertTrue(all(k in ("ip", "host", "account") for k, _ in second), second)
        self.assertNotIn(("ip", A2), second)                 # already searched in step 0

    def test_job_values_are_not_options(self):
        inv = Path(self.tmp.name, "inv")
        self.assertEqual(transform_job.main(self.argv(inv, "r1", value="--base-search=x", kind="account")), 0)
        st = store.open_store(inv / "graph.db")
        meta = st.runs()[0]["meta"]
        st.close()
        self.assertEqual(meta["values"], ["--base-search=x"])
        q = next(inv.rglob("query.spl")).read_text(encoding="utf-8")
        self.assertTrue(q.startswith('index=* ("--base-search=x" OR '), q)

    def test_workbench_starts_jobs(self):
        from app.services import workbench as wb
        root = Path(self.tmp.name, "investigations")
        (root / "case-1" / "jobs").mkdir(parents=True)
        (root / "case-1" / "investigation.json").write_text(json.dumps({"slug": "case-1", "earliest": "-7d"}))
        with unittest.mock.patch.object(wb, "INV_ROOT", root), unittest.mock.patch.object(wb, "_spawn", lambda jd: None), \
                unittest.mock.patch.object(wb, "_common_export_args", lambda d: ["--base", self.base, "--max-jobs", "2"]):
            jid = wb.start_transform("case-1", "account", "--base-search=x", "anywhere")
            job = json.loads((root / "case-1" / "jobs" / jid / "job.json").read_text())
            self.assertEqual((job["kind"], job["lock"]), ("transform", "transform"))
            self.assertEqual({k: job["meta"][k] for k in ("kind", "key", "transform")},
                             {"kind": "account", "key": "--base-search=x", "transform": "anywhere"})
            argv = job["steps"][0]["argv"]
            self.assertEqual(argv[-2:], ["--", "--base-search=x"])
            # the progress glob finds the manifest the job writes
            with unittest.mock.patch.object(subprocess, "Popen", side_effect=AssertionError("no exporter child")):
                transform_job.main(argv[3:-2] + ["--base", self.base, "--poll", "1", "--", A2])
            import glob as _glob
            self.assertTrue(_glob.glob(job["steps"][0]["progress"][0]), job["steps"][0]["progress"])
            a = transform_job.parse(argv[3:])
            self.assertEqual((a.values, a.transform, a.earliest, a.run), (["--base-search=x"], "anywhere", "-7d",
                                                                         job["meta"]["run"]))
            mid = wb.start_machine("case-1", "ip", A2, "two-hops")
            self.assertIn("--machine=two-hops", json.loads((root / "case-1" / "jobs" / mid / "job.json").read_text())
                          ["steps"][0]["argv"])
            for bad in (("ip", "not-an-ip", "anywhere"), ("ip", A2, "same-host"), ("ip", A2, "nope"),
                        ("planet", "x", "anywhere")):
                with self.assertRaises(ValueError, msg=bad):
                    wb.start_transform("case-1", *bad)


if __name__ == "__main__":
    unittest.main()
