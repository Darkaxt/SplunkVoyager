"""A5: no dead imports, redefinitions or misplaced imports (ruff F401, F811, E402 as set in pyproject.toml).
ruff is a dev tool (the optional `dev` group): without it this test is skipped and says why."""
import importlib.util
import subprocess
import sys
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class LintTest(unittest.TestCase):
    def test_ruff_is_configured(self):
        cfg = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(sorted(cfg["tool"]["ruff"]["lint"]["select"]), ["E402", "F401", "F811"])
        self.assertIn("payload_analyzer", cfg["tool"]["ruff"]["extend-exclude"])      # vendored: fixed upstream
        self.assertTrue(any(d.startswith("ruff") for d in cfg["project"]["optional-dependencies"]["dev"]))

    @unittest.skipUnless(importlib.util.find_spec("ruff"), "ruff is not installed (pip install -e .[dev])")
    def test_ruff_check_is_clean(self):
        r = subprocess.run([sys.executable, "-m", "ruff", "check", "--output-format", "concise", "."], cwd=ROOT,
                           capture_output=True, text=True, timeout=300)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
