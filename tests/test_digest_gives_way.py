"""The sanitised copy never holds up a report: it waits for one that is due, and stops for any other heavy work."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from voyager import progress, workslot  # noqa: E402
from voyager.sources import digest_fallback  # noqa: E402


REPORT = """import sys; sys.path.insert(0, sys.argv[1])
from voyager import workslot
with workslot.heavy_slot(sys.argv[2], kind="report", priority="background", inv="case-b"):
    print("report has the slot")
"""


class GivesWayTest(unittest.TestCase):
    def test_the_digests_own_analysis_stops_when_other_heavy_work_waits(self):
        """On the owner's laptop it held the slot for six hours while two reports waited for it."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ed = root / "case-a" / "entities"
            ed.mkdir(parents=True)
            real, waiter = digest_fallback.subprocess.Popen, []

            def slow(argv, **kw):
                """The analysis has begun, and another job asks for the slot."""
                waiter.append(real([sys.executable, "-c", REPORT, str(ROOT), str(root)], stdout=subprocess.PIPE, text=True,
                                   env={**os.environ, workslot.MIN_FREE_RAM_ENV: "0"}))
                return real([sys.executable, "-c", "import time; time.sleep(60)"], **kw)
            t0 = time.monotonic()
            with mock.patch.object(digest_fallback.subprocess, "Popen", side_effect=slow), \
                    mock.patch.dict(os.environ, {workslot.MIN_FREE_RAM_ENV: "0"}):
                with self.assertRaises(workslot.SlotBusy):
                    digest_fallback.run_child(ed, None)
            out, _ = waiter[0].communicate(timeout=40)
            self.assertIn("report has the slot", out)
            self.assertLess(time.monotonic() - t0, 40)
            self.assertFalse((ed / digest_fallback.FAILURE_FILE).exists())      # giving way is no failure

    def test_a_digest_waits_for_a_report_that_is_due(self):
        from app.services.workbench import core, reports, sources
        from voyager.analyzers import incident
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "investigations"
            ed = root / "case-a" / "entities"
            ed.mkdir(parents=True)
            (root / "case-a" / "investigation.json").write_text(json.dumps({"slug": "case-a"}), encoding="utf-8")
            (ed / "mapper.db").write_bytes(b"")
            stamp = [(incident.REPORT_VERSION - 1, True, 1)]
            with mock.patch.object(core, "INV_ROOT", root), \
                    mock.patch.object(sources, "sources_data_dir", return_value=Path(tmp)), \
                    mock.patch.object(reports, "_report_current", side_effect=lambda d, *a, **k: stamp[0][0] == incident.REPORT_VERSION), \
                    mock.patch("voyager.analyzers.incident.workspace.report_file_stamp", side_effect=lambda ed: stamp[0]), \
                    mock.patch("voyager.sources.digest.build", return_value=None) as build:
                later = set()
                sources.digest_tick(deferred=later)
                self.assertEqual((build.call_count, later), (0, {"case-a"}))
                stamp[0] = (incident.REPORT_VERSION, True, 1)
                sources.digest_tick(deferred=set())
                self.assertEqual(build.call_count, 1)


class ProfilerProgressTest(unittest.TestCase):
    def test_a_job_waiting_for_a_sign_in_says_so_and_then_what_it_did_before(self):
        from voyager import splunk_export
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "stage.json"
            seen = []
            sp = splunk_export.Splunk.__new__(splunk_export.Splunk)
            sp.user, sp.cookie_source = "u", lambda quiet: "a=b"
            sp._apply = lambda header: None
            sp.ask_browser_refresh = lambda reason: None
            sp.whoami = lambda: seen.append(json.loads(path.read_text(encoding="utf-8")))
            with mock.patch.dict("os.environ", {progress.ENV: str(path)}):
                progress.stage("Profiling sourcetypes", 3, 10)
                sp.reauth_wait("HTTP 401")
                after = json.loads(path.read_text(encoding="utf-8"))
        self.assertIn("sign-in", seen[0]["stage"])
        self.assertEqual((seen[0]["done"], seen[0]["total"]), (3, 10))
        self.assertEqual((after["stage"], after["done"], after["total"]), ("Profiling sourcetypes", 3, 10))


if __name__ == "__main__":
    unittest.main()
