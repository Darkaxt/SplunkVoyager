"""Stage 5 (A6): network_feed split into voyager/network/; the analysis run ends when a slice fails, even with
slices still queued, and every module finds the vendored Payload Analyzer from where it now lives."""
import os
import re
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


class SliceFailureTest(unittest.TestCase):
    def test_failed_slice_with_queued_slices_ends_the_run(self):
        """One slice at a time; the first fails: the run stops with the failure instead of waiting forever."""
        from voyager.network import runner
        with tempfile.TemporaryDirectory() as t:
            sdir = Path(t)
            for i in range(3):
                (sdir / f"s{i:04d}.jsonl").write_text("{}\n")
                (sdir / f"s{i:04d}.map").write_bytes(b"\0" * 4)
            result = {}

            def run():
                try:
                    runner._run_slices(ROOT / "payload_analyzer", sdir, [0, 1, 2], 3, 2**30, 2**30, lambda m: None)
                except SystemExit as e:
                    result["exit"] = str(e)
            with mock.patch.dict(os.environ, {"VOYAGER_ANALYSIS_WORKERS": "1"}), \
                    mock.patch.object(runner, "_analyse_once", lambda *a, **k: (1, False)), \
                    mock.patch.object(runner, "_mem", lambda: None), \
                    mock.patch.object(runner.time, "sleep", lambda s: None):
                th = threading.Thread(target=run, daemon=True)
                th.start()
                th.join(30)
            self.assertFalse(th.is_alive(), "the slice loop never ended")
            self.assertIn("Slice 1 failed", result.get("exit", ""))


class LayoutTest(unittest.TestCase):
    def test_payload_analyzer_path_from_the_vendored_loader(self):
        """No module of the package works out the Payload Analyzer folder from its own location."""
        found = [f"{p.name}:{n}" for p in (ROOT / "voyager" / "network").glob("*.py")
                 for n, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1)
                 if re.search(r"__file__", line)]
        self.assertEqual(found, [])

    def test_cli_names_are_the_package_names(self):
        import network_feed
        from voyager.network import merge, query, report, runner
        for mod, name in ((query, "build_query"), (merge, "merge"), (runner, "analyse"), (report, "view"),
                          (report, "iocs"), (report, "iter_analysis")):
            self.assertIs(getattr(network_feed, name), getattr(mod, name), name)


if __name__ == "__main__":
    unittest.main()
