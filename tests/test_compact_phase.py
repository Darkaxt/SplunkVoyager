"""Compaction names the phase it is in after the report check's last counted window, so a long final step of the
check reads differently from a stalled one (synthetic, isolated)."""
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from voyager import progress
from voyager.storage_compact import parity


class ReportCheckTailTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        self.root = Path(tmp)
        self.ed = self.root / "case" / "entities"
        self.ed.mkdir(parents=True)
        (self.ed / "case.json").write_text(json.dumps({"seeds": []}))
        self.stage = self.root / "stage.json"
        progress._last[0] = None

    def _stages(self, run):
        seen = []
        real = progress.stage

        def record(text, done=None, total=None):
            seen.append((text, done, total))
            real(text, done, total)

        with mock.patch.dict("os.environ", {progress.ENV: str(self.stage)}), \
                mock.patch.object(progress, "stage", record):
            run()
        return seen

    def test_the_check_names_episodes_and_the_report_text_after_the_window_counts(self):
        def run():
            got = parity._report_parity_digest(self.ed, [], phase="report check after round 1")
            self.assertIsNotNone(got)

        seen = [t for t, _, _ in self._stages(run)]
        kinds = max(i for i, t in enumerate(seen) if ": Incident report: window " in t)
        tail = seen[kinds + 1:]
        self.assertIn("report check after round 1: Incident report: episodes", tail)
        self.assertEqual(tail[-1], "report check after round 1: Incident report: rendering HTML/MD")
        last = json.loads(self.stage.read_text(encoding="utf-8"))
        self.assertEqual(last["stage"], "report check after round 1: Incident report: rendering HTML/MD")
        self.assertIsNone(last["total"])                # no finished count left standing while it works


if __name__ == "__main__":
    unittest.main()
