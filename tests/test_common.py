"""Stage 5 (A2, U1): one implementation of timestamp parsing, SPL quoting and atomic JSON writes, and a version on
the investigation and job JSON that readers of every earlier release accept."""
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

T = 1792562580.0                                    # 2026-10-21 06:03:00 UTC


def local(y, mo, d, h, mi, s):
    return datetime(y, mo, d, h, mi, s).timestamp()  # a naive time read as local time


class ToEpochTest(unittest.TestCase):
    # (input, expected with naive="utc", expected with naive="local") - every format the callers meet
    TABLE = [
        ("2026-10-21T06:03:00.000+00:00", T, T),                 # Splunk _time
        ("2026-10-21T08:03:00.000+02:00", T, T),
        ("2026-10-21T06:03:00Z", T, T),
        ("2026-10-21T06:03:00.123456789Z", T + 0.123456, T + 0.123456),   # more than 6 fraction digits
        ("2026-10-21T07:03:00+0100", T, T),                      # +HHMM
        ("2026-10-21 06:03:00", T, local(2026, 10, 21, 6, 3, 0)),          # auth_analysis utc() / attack map
        ("2026-10-21T06:03:00", T, local(2026, 10, 21, 6, 3, 0)),
        ("2026-10-21", T - 6 * 3600 - 180, local(2026, 10, 21, 0, 0, 0)),
        (" 2026-10-21T06:03:00Z ", T, T),
        ("1792562580", T, T),                                    # epoch strings (Splunk info_min_time)
        ("1792562580.500", T + 0.5, T + 0.5),
        ("0.000", 0.0, 0.0),
        (1792562580, T, T),
        (1792562580.25, T + 0.25, T + 0.25),
        (None, None, None), ("", None, None), ("   ", None, None), ("garbage", None, None),
        ("2026-13-45T00:00:00Z", None, None), (float("nan"), None, None), (float("inf"), None, None),
        ("nan", None, None), (True, None, None), ([T], None, None),
    ]

    def test_table(self):
        from voyager.common import to_epoch
        for v, utc, loc in self.TABLE:
            for naive, want in (("utc", utc), ("local", loc)):
                got = to_epoch(v, naive=naive)
                if want is None:
                    self.assertIsNone(got, (v, naive))
                else:
                    self.assertAlmostEqual(got, want, places=5, msg=(v, naive))

    def test_callers_use_the_shared_parser(self):
        from voyager import common
        import auth_analysis
        import network_feed
        import pivot_graph
        from app.services import attack_map
        self.assertEqual(pivot_graph.to_epoch("2026-10-21T06:03:00"), local(2026, 10, 21, 6, 3, 0))
        self.assertEqual(network_feed._epoch("2026-10-21T06:03:00"), T)
        self.assertEqual(attack_map._epoch("2026-10-21 06:03:00"), T)
        self.assertEqual(auth_analysis._epoch("2026-10-21T06:03:00Z"), T)
        for f in (pivot_graph.to_epoch, network_feed._epoch, attack_map._epoch, auth_analysis._epoch):
            with mock.patch.object(common, "to_epoch", return_value=42.0):
                self.assertEqual(f("x"), 42.0, f)


class SplQuoteTest(unittest.TestCase):
    def test_quoting(self):
        from voyager.common import spl_quote
        for v, want in [("a", '"a"'), ('say "hi"', '"say \\"hi\\""'), ("C:\\x", '"C:\\\\x"'), ("", '""'),
                        ('\\"', '"\\\\\\""'), (5, '"5"')]:
            self.assertEqual(spl_quote(v), want, v)

    def test_one_implementation(self):
        from voyager import common
        import pivot_graph
        from voyager.sources import profiler
        self.assertIs(pivot_graph.spl_quote, common.spl_quote)
        self.assertIs(profiler.spl_quote, common.spl_quote)


class AtomicJsonTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = Path(self.tmp.name)

    def test_write_leaves_no_temporary_file(self):
        from voyager.common import write_json_atomic, read_json
        p = self.d / "sub" / "a.json"
        write_json_atomic(p, {"x": 1})
        write_json_atomic(p, {"x": 2})
        self.assertEqual(read_json(p), {"x": 2})
        self.assertEqual([f.name for f in p.parent.iterdir()], ["a.json"])
        self.assertEqual(read_json(self.d / "missing.json", {"d": 1}), {"d": 1})

    def test_write_survives_a_held_file(self):
        from voyager import common
        real, calls = os.replace, []

        def flaky(a, b):
            calls.append(a)
            if len(calls) == 1:
                raise PermissionError("held")
            return real(a, b)
        p = self.d / "b.json"
        with mock.patch.object(common.os, "replace", flaky), mock.patch.object(common.time, "sleep"):
            common.write_json_atomic(p, [1])
        self.assertEqual((len(calls), json.loads(p.read_text())), (2, [1]))

    def test_state_writers_use_it(self):
        from voyager import common
        import jobrun
        import pivot_graph
        import voyager_settings
        from app.services import workbench as wb
        seen = []
        with mock.patch.object(common, "write_json_atomic", lambda p, o, **k: seen.append(Path(p).name)):
            jobrun.write(self.d / "job.json", {})
            wb._write(self.d / "investigation.json", {})
            pivot_graph.case_save(self.d, {"seeds": []})
            with mock.patch.object(voyager_settings, "SETTINGS_PATH", self.d / "settings.json"), \
                    mock.patch.object(voyager_settings, "load", return_value=json.loads(json.dumps(voyager_settings.DEFAULTS))):
                voyager_settings.save({})
        self.assertEqual(seen, ["job.json", "investigation.json", "case.json", "settings.json"])


class VersionTest(unittest.TestCase):
    """U1: the investigation and job JSON carry a version; files of Releases 1-4 (no version) are read as before,
    and a file written by a newer Voyager is refused, never misread."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name, "investigations")
        self.root.mkdir()

    def test_check_version(self):
        from voyager.common import check_version, FORMAT_VERSION
        self.assertEqual(FORMAT_VERSION, 1)
        self.assertEqual(check_version({}, "x"), 0)
        self.assertEqual(check_version({"version": 1}, "x"), 1)
        with self.assertRaisesRegex(ValueError, "newer Voyager"):
            check_version({"version": 2}, "This investigation")

    def test_release1_investigation_and_job_open(self):
        from app.services import workbench as wb
        d = self.root / "case-a"
        (d / "jobs" / "j1").mkdir(parents=True)
        (d / "investigation.json").write_text(json.dumps(
            {"slug": "case-a", "name": "Case A", "created": "2026-12-08T10:00:00", "earliest": "-7d",
             "latest": "now"}))
        (d / "jobs" / "j1" / "job.json").write_text(json.dumps(
            {"id": "j1", "kind": "network", "title": "Network", "status": "done", "steps": []}))
        with mock.patch.object(wb.core, "INV_ROOT", self.root):
            self.assertEqual([i["slug"] for i in wb.list_investigations()], ["case-a"])
            self.assertEqual(wb.get_investigation("case-a")["name"], "Case A")
            self.assertEqual(wb.job_status(d, "j1")["status"], "done")

    def test_newer_investigation_refused(self):
        from app.services import workbench as wb
        d = self.root / "case-b"
        d.mkdir()
        (d / "investigation.json").write_text(json.dumps({"slug": "case-b", "name": "B", "version": 99}))
        with mock.patch.object(wb.core, "INV_ROOT", self.root):
            with self.assertRaisesRegex(ValueError, "newer Voyager"):
                wb.get_investigation("case-b")
            listed = wb.list_investigations()
        self.assertEqual([(i["slug"], bool(i.get("error"))) for i in listed], [("case-b", True)])

    def test_newer_job_not_run(self):
        import jobrun
        jd = Path(self.tmp.name, "job")
        jd.mkdir()
        (jd / "job.json").write_text(json.dumps({"id": "j", "version": 99, "status": "queued", "steps": []}))
        with self.assertRaisesRegex(ValueError, "newer Voyager"):
            jobrun.Job(jd).run()
        self.assertEqual(json.loads((jd / "job.json").read_text())["status"], "queued")

    def test_new_files_carry_the_version(self):
        from app.services import workbench as wb
        with mock.patch.object(wb.core, "INV_ROOT", self.root),                 mock.patch.object(wb.voyager_settings, "instance", return_value={"name": "i", "base": "http://x"}):
            inv = wb.create_investigation("Case C", "-7d", "now")
            d = self.root / inv["slug"]
            self.assertEqual(json.loads((d / "investigation.json").read_text())["version"], 1)
            jid = wb._new_job(d, "test", "Test", [{"name": "s", "argv": ["{python}", "-c", "0"]}])
            job = json.loads((d / "jobs" / jid / "job.json").read_text())
        self.assertEqual(job["version"], 1)


if __name__ == "__main__":
    unittest.main()
