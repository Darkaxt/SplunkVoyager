"""Stage 5 (A3): settings and environment variables are read in one place, voyager_settings; every variable is
listed in the README; reading the settings file catches only file and JSON errors."""
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

# a read of the environment: os.environ.get(...), os.getenv(...), os.environ["X"] not followed by an assignment
READ = re.compile(r"os\.environ\.get\(|os\.getenv\(|os\.environ\[[^\]]+\](?!\s*=[^=])")
SKIP = ("venv", "tests", "payload_analyzer", "tools", ".git", ".superpowers", "data", "debug")


def library_files():
    for p in ROOT.rglob("*.py"):
        rel = p.relative_to(ROOT)
        if rel.parts[0] in SKIP or p.name == "voyager_settings.py":
            continue
        yield rel, p.read_text(encoding="utf-8")


class EnvTest(unittest.TestCase):
    def test_no_other_module_reads_the_environment(self):
        found = [f"{rel}:{n}" for rel, text in library_files()
                 for n, line in enumerate(text.splitlines(), 1) if READ.search(line)]
        self.assertEqual(found, [])

    def test_every_variable_is_in_the_readme(self):
        import voyager_settings
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertGreaterEqual(len(voyager_settings.ENV), 15)
        self.assertEqual([n for n in voyager_settings.ENV if f"`{n}`" not in readme], [])

    def test_env_reads_known_names_only(self):
        import voyager_settings
        with mock.patch.dict(os.environ, {"VOYAGER_PORT": "9090"}):
            self.assertEqual(voyager_settings.env("VOYAGER_PORT"), "9090")
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(voyager_settings.env("VOYAGER_PORT"), "8080")
            self.assertIsNone(voyager_settings.env("SPLUNK_COOKIE"))
        with self.assertRaises(KeyError):
            voyager_settings.env("NOT_A_VOYAGER_VARIABLE")

    def test_variables_named_in_code_are_registered(self):
        """Every VOYAGER_/SPLUNK_ name the library code passes to env() is registered."""
        import voyager_settings
        used = {m for _, text in library_files() for m in re.findall(r"env\(\"([A-Z_]+)\"", text)}
        self.assertTrue(used)
        self.assertEqual(sorted(used - set(voyager_settings.ENV)), [])


class SettingsFileTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name, "settings.json")

    def test_broken_file_falls_back_to_defaults(self):
        import voyager_settings
        self.path.write_text("{not json")
        with mock.patch.object(voyager_settings, "SETTINGS_PATH", self.path):
            self.assertEqual(voyager_settings.load()["instances"], [])

    def test_other_errors_propagate(self):
        import voyager_settings
        self.path.write_text(json.dumps({"instances": []}))
        with mock.patch.object(voyager_settings, "SETTINGS_PATH", self.path), \
                mock.patch.object(voyager_settings.json, "loads", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                voyager_settings.load()

    def test_exporters_use_the_settings_module(self):
        """No private fallback that reads the environment when the settings module fails."""
        for name in ("splunk_export.py", "pivot_graph.py"):
            text = (ROOT / "voyager" / name).read_text(encoding="utf-8")
            self.assertNotIn("except Exception:\n    SETTINGS", text, name)


if __name__ == "__main__":
    unittest.main()


class IsolationTest(unittest.TestCase):
    def test_tests_and_their_subprocesses_never_read_the_real_settings(self):
        import subprocess
        from voyager import voyager_settings
        real = (ROOT / "data" / "settings.json").resolve()
        r = subprocess.run([sys.executable, "-B", "-c", "from voyager import voyager_settings as v; print(v.SETTINGS_PATH)"],
                           capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotEqual(Path(r.stdout.strip()).resolve(), real)
        self.assertNotEqual(Path(voyager_settings.SETTINGS_PATH).resolve(), real)
