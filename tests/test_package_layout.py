"""Stage 5 (A1, A7 templates): library code lives in voyager/, root scripts are thin entry points, background
steps start with python -m and their output reaches the job log; Release 4 jobs and documented commands keep
working (U1)."""
import importlib
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
PY = sys.executable

MOVED = ["attack_store", "auth_analysis", "auth_samples", "bf_check", "blocklist", "cookie_crypt", "credentials",
         "exportfiles", "findings_worker", "htmlsafe", "jobrun", "network_feed", "network_map", "pivot_graph",
         "splunk_export", "updater", "voyager_settings"]
COMMANDS = ["attack_store", "auth_analysis", "auth_samples", "bf_check", "exportfiles", "network_feed",
            "network_map", "pivot_graph", "splunk_export"]
TEMPLATES = ["attack_map_app.html", "auth_report_template.html", "network_map_template.html",
             "pivot_graph_template.html"]
SKIP = ("venv", "tests", "payload_analyzer", "tools", ".git", ".superpowers", "data", "debug")


def library_files():
    for p in ROOT.rglob("*.py"):
        rel = p.relative_to(ROOT)
        if rel.parts[0] not in SKIP:
            yield rel, p.read_text(encoding="utf-8")


class LayoutTest(unittest.TestCase):
    def test_root_names_are_the_package_modules(self):
        for name in MOVED:
            self.assertTrue((ROOT / "voyager" / f"{name}.py").is_file(), name)
            self.assertIs(importlib.import_module(name), importlib.import_module(f"voyager.{name}"), name)
            self.assertLessEqual(len((ROOT / f"{name}.py").read_text(encoding="utf-8").splitlines()), 8, name)

    def test_no_sys_path_edits_in_library_code(self):
        found = [f"{rel}:{n}" for rel, text in library_files() for n, line in enumerate(text.splitlines(), 1)
                 if re.search(r"sys\.path\.(insert|append)", line) and rel.as_posix() != "voyager/vendored.py"]
        self.assertEqual(found, [])

    def test_usage_lines_start_modules_with_m(self):
        """Review: without the by-path bootstrap `python voyager/x.py` fails; a module's usage says `python -m`."""
        found = [f"{rel}:{n}" for rel, text in library_files() for n, line in enumerate(text.splitlines(), 1)
                 if re.search(r"python voyager/", line)]
        self.assertEqual(found, [])

    def test_steps_start_with_python_m(self):
        """No launch names a library script by path; the vendored Payload Analyzer scripts are the exception."""
        names = "|".join(MOVED)
        found = [f"{rel}:{n}" for rel, text in library_files() for n, line in enumerate(text.splitlines(), 1)
                 if re.search(rf'["/](voyager/[a-z_/]+|{names})\.py"', line) and "EXPORTER" not in line]
        self.assertEqual(found, [])

    def test_templates_under_templates_reports(self):
        for t in TEMPLATES:
            self.assertTrue((ROOT / "templates" / "reports" / t).is_file(), t)
            self.assertFalse((ROOT / t).exists(), t)


class CommandTest(unittest.TestCase):
    def test_documented_commands_answer_help_from_any_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in COMMANDS:
                r = subprocess.run([PY, "-B", str(ROOT / f"{name}.py"), "--help"], cwd=tmp, capture_output=True,
                                   text=True, timeout=60)
                self.assertEqual(r.returncode, 0, (name, r.stderr[-2000:]))
                r = subprocess.run([PY, "-B", "-m", f"voyager.{name}", "--help"], cwd=ROOT, capture_output=True,
                                   text=True, timeout=60)
                self.assertEqual(r.returncode, 0, (name, r.stderr[-2000:]))

    def test_templates_load_from_another_folder(self):
        code = ("import os, sys; sys.path.insert(0, sys.argv[1]); os.chdir(sys.argv[2]);"
                "from voyager import pivot_graph, network_map, auth_analysis;"
                "assert pivot_graph.TEMPLATE.lstrip().startswith('<'), 'pivot';"
                "assert network_map.template().lstrip().startswith('<'), 'map';"
                "assert auth_analysis.template()[0].lstrip().startswith('<'), 'auth'")
        with tempfile.TemporaryDirectory() as tmp:
            r = subprocess.run([PY, "-B", "-c", code, str(ROOT), tmp], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])


class JobTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.jd = Path(self.tmp.name, "inv", "jobs", "j1")
        self.jd.mkdir(parents=True)

    def job(self, steps, **kv):
        (self.jd / "job.json").write_text(json.dumps({"id": "j1", "kind": "t", "title": "t", "status": "queued",
                                                       "step": 0, "steps": steps, **kv}))

    def run_job(self):
        return subprocess.run([PY, "-B", "-m", "voyager.jobrun", str(self.jd)], cwd=ROOT, capture_output=True,
                              text=True, timeout=120)

    def test_release4_job_with_root_and_voyager_script_paths_runs(self):
        self.job([{"name": "root script", "argv": ["{python}", str(ROOT / "exportfiles.py"), "--help"]},
                  {"name": "voyager script", "argv": ["{python}", str(ROOT / "voyager" / "sources" / "profiler.py"),
                                                      "--help"]}])
        r = self.run_job()
        job = json.loads((self.jd / "job.json").read_text())
        self.assertEqual((r.returncode, job["status"]), (0, "done"), (self.jd / "log.txt").read_text())

    def test_runner_failure_reaches_the_job_log(self):
        """A runner that cannot start the job (here: a job from a newer Voyager) says why in the job's log."""
        import subprocess as sp
        from app.services import workbench as wb
        self.job([], version=99)
        started, real = [], sp.Popen
        with mock.patch.object(wb.subprocess, "Popen", lambda *a, **k: started.append(real(*a, **k)) or started[-1]):
            wb._spawn(self.jd)
        self.assertEqual(len(started), 1)
        started[0].wait(timeout=120)   # the runner holds log.txt open until it exits; the temp folder goes after it
        self.assertIn("newer Voyager", (self.jd / "log.txt").read_text(encoding="utf-8", errors="replace"))



class Release4LaunchTest(unittest.TestCase):
    """A Release 4 job's stored steps name these scripts by path; jobrun runs them as package modules (U1)."""
    SCRIPTS = ["voyager/transform_job.py", "voyager/graph/legacy.py", "voyager/sources/structure_job.py",
               "voyager/sources/github.py", "voyager/sources/profiler.py"]

    def test_release4_step_argv_runs_as_a_module(self):
        from voyager import jobrun
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        with tempfile.TemporaryDirectory() as tmp:
            for rel in self.SCRIPTS:
                with self.subTest(rel):
                    argv = jobrun._modern([PY, str(ROOT / rel), "--help"])
                    self.assertEqual(argv[1:3], ["-m", rel[:-3].replace("/", ".")])
                    r = subprocess.run(argv, cwd=ROOT, env=env, capture_output=True, text=True, timeout=120)
                    self.assertEqual(r.returncode, 0, (rel, r.stderr[-1500:]))

class PackagingTest(unittest.TestCase):
    """A4: pyproject.toml describes the project; setup.py is gone and nothing refers to it."""

    def test_pyproject(self):
        import tomllib
        cfg = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(cfg["project"]["requires-python"], ">=3.11")
        self.assertIn("dependencies", cfg["project"]["dynamic"])
        self.assertEqual(cfg["tool"]["setuptools"]["dynamic"]["dependencies"]["file"], ["requirements.txt"])
        self.assertEqual(sorted(cfg["tool"]["setuptools"]["packages"]["find"]["include"]),
                         ["app*", "monitors*", "voyager*"])

    def test_no_setup_py(self):
        self.assertFalse((ROOT / "setup.py").exists())
        found = []
        for p in ROOT.rglob("*"):
            rel = p.relative_to(ROOT)
            if rel.parts[0] in SKIP or not p.is_file() or p.suffix not in (".py", ".md", ".bat", ".ps1", ".toml", ".txt"):
                continue
            if (rel.as_posix() in ("docs/MATURATION.md", "docs/RELEASE_NOTES.md")
                    or rel.parts[:2] in (("docs", "plans"), ("docs", "decisions"))):
                continue                     # the spec, plans, release notes and decisions record what was replaced
            if "setup.py" in p.read_text(encoding="utf-8", errors="replace"):
                found.append(rel.as_posix())
        self.assertEqual(found, [])


if __name__ == "__main__":
    unittest.main()
