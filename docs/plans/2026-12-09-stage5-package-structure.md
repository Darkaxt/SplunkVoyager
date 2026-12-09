# Stage 5: package structure and shared helpers, implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans (the owner's chosen method for this
> program: native execution, one final review). Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The library code lives in `voyager/`, each helper has one implementation, settings and environment
variables are read in one place, and every command, stored investigation and running job keeps working (A1-A4,
A6, A7, U1). No behaviour change.

**Architecture:** Root modules move into `voyager/` under the same names; each root file stays as a thin entry
point that runs the module's `main()` and, when imported, aliases itself to the package module
(`sys.modules[__name__] = module`), so `import network_feed`, `python network_feed.py ...` and the argv stored in
older job files all reach the same code. New launches use `python -m voyager.<name>`.

**Tech Stack:** Python 3.11 standard library; no new dependency.

**Spec:** `docs/MATURATION.md` sections "A: architecture and maintainability" and "U: updates and stored data",
plus the Stage 3 tracked deferral (versions of the investigation and job JSON).

## Global Constraints

- AppLocker: Python only; no new dependency. Low-mid laptop: no extra process or memory per job.
- U1: an update never breaks a stored investigation or a job started by Release 4 (its stored argv names root
  scripts). Readers accept every earlier released format.
- Tests never touch the real `data/`; the app is never run against it.
- `payload_analyzer/` is vendored from Darkaxt/payload-analyzer: not moved or edited here.
- `app/` and `monitors/` are already packages imported from the repository root: they stay where they are.
- LF line endings; one commit per task.

## Review Focus

- A Release 4 job folder whose `job.json` steps say `{python} network_feed.py stream ...` resumes after the update.
- An investigation and a job written by Release 1-4 (no `version` field) open, list and re-analyse; a file whose
  `version` is newer than the code's is refused with a clear message, not misread.
- `python pivot_graph.py build ...` and the other documented commands run from any working directory.
- The report templates are found when the app is started from another working directory.
- A step that crashes during a job leaves its traceback in the job log (nothing goes to DEVNULL).

---

### Task 1: shared helpers and stored-format versions (A2, U1)

**Files:** Create `voyager/common.py`. Modify every caller listed below. Test: `tests/test_common.py`.

**Produces:**
- `to_epoch(v) -> float | None`: int/float, numeric strings, ISO 8601 with `Z`, `+HH:MM`, `+HHMM`, fractions and a
  space instead of `T`, a date alone; anything else (empty, garbage, NaN, inf) is `None`. Replaces
  `pivot_graph.to_epoch`, `network_feed._epoch`, `auth_analysis._epoch`, `app/services/attack_map._epoch` and
  `voyager/mapper_store._epoch` when their accepted formats are a subset (each caller's behaviour on its own
  inputs is pinned by the table).
- `spl_quote(s) -> str`: replaces `pivot_graph.spl_quote` and `voyager/sources/profiler.spl_quote`.
- `write_json_atomic(path, obj, **dump_kw)`: same-folder temporary file, `os.replace`, retried on Windows
  `PermissionError` (up to 5 times, 0.1 s apart); `read_json(path, default=None)`.
- `FORMAT_VERSION = 1`; `check_version(obj, what) -> int`: a missing `version` is 0 (Releases 1-4), a newer one
  raises `ValueError(f"{what} was written by a newer Voyager")`.
- The investigation and job JSON writers (`app/services/workbench.py`, `jobrun.py`) write `version: 1` through
  `write_json_atomic`; their readers call `check_version`.

- [ ] Tests (RED): a table of every timestamp format found in the callers and their fixtures, through `to_epoch`;
  `spl_quote` on quotes, backslashes and empty; an atomic write leaves no temporary file and survives one
  `PermissionError`; an investigation and a job without `version` (Release 1 fixtures) read and list; a newer one
  is refused; a new investigation and job carry `version: 1`.
- [ ] Implement; replace the duplicates; targeted tests GREEN; commit.

### Task 2: settings and environment variables in one place (A3)

**Files:** `voyager_settings.py`, `app/config.py`, `app/routes/workbench.py`, `app/services/session.py`,
`app/utils/debug.py`, `monitors/config.py`, `network_feed.py`, `pivot_graph.py`, `run.py`, `splunk_export.py`,
`jobrun.py`, `README.md`. Test: `tests/test_settings_env.py`.

**Produces:** `voyager_settings.ENV`, a dict of every variable name to its one-line description and default, and
`voyager_settings.env(name) -> str` (raises `KeyError` for a name not in `ENV`). Every other module reads the
environment only through `env()` (writes for child processes stay where they are). `voyager_settings` catches
only `OSError` and `json.JSONDecodeError` / `ValueError` from reading its file.

- [ ] Tests (RED): no module outside `voyager_settings` reads `os.environ` / `os.getenv` (source scan, tests and
  `payload_analyzer/` excluded); every name in `ENV` is listed in the README; `env()` refuses an unknown name;
  a broken settings file falls back to defaults, any other exception propagates.
- [ ] Implement; tests GREEN; commit.

### Task 3: library code in `voyager/` (A1, A7 templates)

**Files:** Move to `voyager/` (same module names): `attack_store`, `auth_analysis`, `auth_samples`, `bf_check`,
`blocklist`, `cookie_crypt`, `credentials`, `exportfiles`, `findings_worker`, `htmlsafe`, `jobrun`,
`network_feed`, `network_map`, `pivot_graph`, `splunk_export`, `updater`, `voyager_settings`. Root files become
entry points (template below). Move `attack_map_app.html`, `auth_report_template.html`,
`network_map_template.html`, `pivot_graph_template.html` to `templates/reports/`. Remove every `sys.path` edit
outside `tests/`, `tools/` and `payload_analyzer/`. Launches in `app/services/workbench.py`, `jobrun.py` and
`voyager/transform_job.py` use `[sys.executable, "-m", "voyager.<name>", ...]` with `cwd` = repository root, and
their stdout/stderr go to the job's log file. Test: `tests/test_package_layout.py`.

Root entry point:

```python
"""Command-line entry point; the code is voyager/<name>.py."""
import sys
from voyager import <name> as _m

if __name__ == "__main__":
    sys.exit(_m.main())
sys.modules[__name__] = _m
```

(`blocklist`, `cookie_crypt`, `credentials`, `findings_worker`, `htmlsafe`, `updater`, `voyager_settings` have no
command line: only the alias line.)

- [ ] Tests (RED): `import network_feed is voyager.network_feed` for every moved name; no `sys.path` edit in
  library code (source scan); each documented root command answers `--help` with exit 0 from another working
  directory; a Release 4 `job.json` whose steps name root scripts runs to completion through `jobrun`; a step that
  raises leaves its traceback in the job log; the report templates load with another working directory.
- [ ] Implement; targeted tests GREEN, then the full suite; commit.

### Task 4: `network_feed` split by responsibility (A6)

**Files:** Create `voyager/network/__init__.py`, `query.py` (SPL building), `runner.py` (memory budget, workers,
child processes), `merge.py`, `report.py` (analyse, view, iocs, HTML). `voyager/network_feed.py` keeps the CLI and
re-exports the public names its callers and tests use. Tests: existing `tests/test_network_*`.

- [ ] Before moving, list every name tests patch on `network_feed`; each such name is patched where it is looked
  up after the split (the test changes its target, the behaviour test stays the same).
- [ ] Move; the existing network tests and `test_findings_equal_batch` GREEN unchanged in assertions; commit.

### Task 5: `pyproject.toml` (A4)

**Files:** Create `pyproject.toml` (`[project]` name, version, `requires-python = ">=3.11"`, dependencies read
from `requirements.txt` through `[tool.setuptools.dynamic]`, packages `voyager`, `app`, `monitors`). Delete
`setup.py`; `docs/DESIGN_NOTES.md` file list. README install steps unchanged. Test: `tests/test_package_layout.py`.

- [ ] Test (RED): `pyproject.toml` parses with `tomllib`, its dependency file is `requirements.txt`, and no file
  refers to `setup.py`.
- [ ] Implement; GREEN; commit.

### Task 6: page scripts in `window.Voyager` (A7)

**Files:** `app/static/js/*.js`, inline scripts in `app/templates/*.html`. Test: `tests/test_page_scripts.py`.

**Produces:** `main.js` defines `window.Voyager` with its shared helpers (`apiRequest`, `showError`,
`showSuccess`, `escapeHTML`, `formatDate`, `formatJSON`, `exportData`, `copyToClipboard`, `getCookie`,
`vConfirm`, `updateUserDropdown`). Each page script is one IIFE that adds its page object
(`Voyager.query`, `Voyager.executionDetail`, `Voyager.sessions`, `Voyager.dashboard`, `Voyager.workbench`,
`Voyager.graph`, `Voyager.sources`, `Voyager.sessionDetail`) and declares nothing else globally; `WB` stays as an
alias of `Voyager.workbench` for templates and the userscript.

- [ ] Test (RED): each script, run in Node with a stub `window`/`document`, adds only `Voyager` (and `WB`) to the
  global object; templates call only `Voyager.*` / `WB.*`; `node --check` on every script.
- [ ] Implement; GREEN; check the pages in the isolated harness (no clicks that contact real hosts); commit.

### Closure

- [ ] Full suite through the pipeline gate; whole-branch review of the stage diff; fix pass; MATURATION Stage 5
  row and evidence (including the closed U1 deferral). No release: Stage 5 ships with Release 4.1 (Stage 7).
