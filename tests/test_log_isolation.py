"""I5: importing the app must not leave the test run logging into the real data/logs (it holds the user's own log)."""
import logging
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


class LogIsolationTest(unittest.TestCase):
    def test_no_file_handler_into_real_data(self):
        import app.config  # noqa: F401  (configures logging on import)
        real = (ROOT / "data").resolve()
        bad = [h.baseFilename for lg in (logging.getLogger(), logging.getLogger("splunkvoyager"))
               for h in lg.handlers if isinstance(h, logging.FileHandler)
               and Path(h.baseFilename).resolve().is_relative_to(real)]
        self.assertEqual(bad, [])

    def test_log_to_file_once(self):
        """run.py turns the file log on: one handler, however often it is called."""
        import tempfile
        from app.config import log_to_file
        root = logging.getLogger()
        with tempfile.TemporaryDirectory() as d:
            path = str(Path(d) / "x.log")
            log_to_file(path)
            log_to_file(path)
            mine = [h for h in root.handlers if isinstance(h, logging.FileHandler) and h.baseFilename == path]
            try:
                self.assertEqual(len(mine), 1)
                logging.getLogger("splunkvoyager").warning("isolation check")
                mine[0].flush()
                self.assertIn("isolation check", Path(path).read_text())
            finally:
                for h in mine:
                    root.removeHandler(h)
                    h.close()


if __name__ == "__main__":
    unittest.main()
