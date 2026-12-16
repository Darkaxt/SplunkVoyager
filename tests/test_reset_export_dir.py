"""An unfinished pull started again (its query or group changed) forgets its stored rows before its folder goes: a
removal that stops keeps the folder, so running it again finds the old pull and finishes the removal. Invented data."""
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from voyager import mapper_store, pivot_graph


class ResetExportDirTest(unittest.TestCase):
    def test_a_removal_that_stops_keeps_the_folder_and_says_so(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        out = Path(tmp) / "groups" / "g1" / "raw" / "net__fw"
        out.mkdir(parents=True)
        (out / "export_manifest.json").write_text("{}", encoding="utf-8")
        with mock.patch.object(mapper_store, "drop", side_effect=mapper_store.DropBusy("busy")):
            with self.assertRaises(mapper_store.DropBusy):
                pivot_graph._reset_export_dir(tmp, out)
        self.assertTrue((out / "export_manifest.json").is_file())

    def test_the_rows_go_before_the_folder(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        out = Path(tmp) / "groups" / "g1" / "raw" / "net__fw"
        out.mkdir(parents=True)
        seen = []
        with mock.patch.object(mapper_store, "drop", side_effect=lambda c, rel: seen.append((rel, out.is_dir()))):
            pivot_graph._reset_export_dir(tmp, out)
        self.assertEqual(seen, [("groups/g1/raw/net__fw", True)])
        self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
