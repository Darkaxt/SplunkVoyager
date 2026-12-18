"""The investigation's job list keeps the last 10 finished jobs in view (owner: "I would just keep the last 10"); a
job that runs or needs attention is always listed. Display only: the investigation still reads every job, and no
job, log or record changes on disk. Invented jobs only."""
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.services import workbench as wb  # noqa: E402
from voyager import jobrun  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def _jobs(running):
    """Newest first, as the investigation lists them: one running, one failed, then 12 finished of mixed kinds."""
    kinds = ("entities", "network", "reanalysis", "compact")
    out = [{"id": "entities-20260102-120000", "kind": "entities", "status": running, "created": "2026-01-02 12:00:00"},
           {"id": "network-20260102-110000", "kind": "network", "status": "failed", "created": "2026-01-02 11:00:00"}]
    out += [{"id": f"{kinds[i % 4]}-20260101-{23 - i:02d}0000", "kind": kinds[i % 4], "status": "done",
             "created": f"2026-01-01 {23 - i:02d}:00:00"} for i in range(12)]
    return out


def _render(jobs):
    """The page's own jobsHtml (workbench_inv.js) on these jobs: the ids of its rows and its text."""
    js = (ROOT / "app" / "static" / "js" / "workbench_inv.js").read_text(encoding="utf-8")
    keep = re.search(r"\n\s*(const shownJobs = .*?;)\n", js)
    table = re.search(r"\n\s*(function jobsHtml\(inv\) \{.*?\n    \})\n", js, re.S)
    assert keep and table
    rows = [{"title": j["id"], "steps": ["one"], "step": 0, "progress": None, "meta": {}, **j} for j in jobs]
    prog = ("const esc = s => String(s ?? ''); const badge = s => `[${s}]`; const fmt = s => s || '';\n"
            "const stageHtml = () => ''; const openLogs = new Set();\n"
            + keep[1] + "\n" + table[1] + "\n"
            + "console.log(JSON.stringify(jobsHtml({jobs: " + json.dumps(rows) + "})));")
    out = subprocess.run(["node", "-"], input=prog.encode("utf-8"), capture_output=True, timeout=60)
    assert out.returncode == 0, out.stderr.decode("utf-8", "replace")
    html = json.loads(out.stdout.decode("utf-8"))
    return re.findall(r'data-log="([^"]+)"', html), html


@pytest.mark.skipif(not shutil.which("node"), reason="node is not installed")
def test_the_list_shows_the_last_10_finished_and_every_running_or_failed_job():
    jobs = _jobs("running")
    ids, html = _render(jobs)
    assert ids == [j["id"] for j in jobs[:12]]                    # running, failed, then the 10 newest finished
    assert "2 older finished jobs are kept but not listed" in html


@pytest.mark.skipif(not shutil.which("node"), reason="node is not installed")
def test_a_stopped_or_interrupted_job_needing_resume_is_listed_however_old():
    jobs = _jobs("running") + [{"id": "network-20251201-000000", "kind": "network", "status": "stopped",
                                "created": "2025-12-01 00:00:00"},
                               {"id": "entities-20251130-000000", "kind": "entities", "status": "interrupted",
                                "created": "2025-11-30 00:00:00"}]
    ids, html = _render(jobs)
    assert ids[-2:] == ["network-20251201-000000", "entities-20251130-000000"] and len(ids) == 14
    assert 'data-act="resume" data-j="network-20251201-000000"' in html


@pytest.mark.skipif(not shutil.which("node"), reason="node is not installed")
def test_ten_or_fewer_finished_jobs_are_all_listed_with_no_note():
    jobs = _jobs("running")[:12]
    ids, html = _render(jobs)
    assert ids == [j["id"] for j in jobs] and "not listed" not in html


def _tree(d):
    return {str(p.relative_to(d)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(d.rglob("*"))
            if p.is_file()}


def test_the_investigation_still_reads_every_job_and_nothing_on_disk_changes(tmp_path, monkeypatch):
    r = tmp_path / "investigations"
    d = r / "case-a"
    (d / "entities").mkdir(parents=True)
    jobrun.write(d / "investigation.json", {"slug": "case-a", "name": "case-a", "instance": "lab", "version": 1})
    jobs = _jobs("queued")
    for j in jobs:
        jobrun.write(d / "jobs" / j["id"] / "job.json", {**j, "title": j["id"], "queued_at": j["created"],
                                                         "steps": [{"name": "one", "argv": []}], "step": 0})
        (d / "jobs" / j["id"] / "log.txt").write_text("a line\n", encoding="utf-8")
    monkeypatch.setattr(wb.core, "INV_ROOT", r)
    monkeypatch.setattr(wb.jobs, "_spawn", mock.Mock())
    monkeypatch.setattr(wb.jobs, "QUEUED_GRACE_S", 10 ** 9)               # the queued one stays queued
    before = _tree(d)
    inv = wb.get_investigation("case-a")
    assert [j["id"] for j in inv["jobs"]] == [j["id"] for j in jobs]       # all 14, newest first
    assert _tree(d) == before
