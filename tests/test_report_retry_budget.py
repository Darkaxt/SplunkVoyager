"""Tests for per-build report retry budget and digest fallback failure tracking."""
import json
import unittest
from pathlib import Path
from unittest import mock

from app.services import workbench as wb
from app.services.workbench import reports
from voyager import topup, updater
from voyager.analyzers import incident
from voyager.sources import digest_fallback


def _seed_case(root: Path, slug: str = "case-retry") -> Path:
    inv = root / slug
    ed = inv / "entities"
    ed.mkdir(parents=True)
    (inv / "investigation.json").write_text(
        json.dumps({"slug": slug, "name": "Retry Budget Test"}), encoding="utf-8"
    )
    (ed / "case.json").write_text(
        json.dumps({"seeds": [{"value": "alice", "slug": "01_alice"}]}), encoding="utf-8"
    )
    return inv


def _write_job(inv: Path, jid: str, *, status: str, meta: dict, error: str = "MemoryLimit",
               ended: str = "2026-12-21T20:00:00Z") -> Path:
    jd = inv / "jobs" / jid
    jd.mkdir(parents=True, exist_ok=True)
    (jd / "job.json").write_text(json.dumps({
        "id": jid,
        "kind": "entities",
        "title": "Incident report",
        "status": status,
        "error": error,
        "error_class": error,
        "ended": ended,
        "meta": meta,
        "steps": [{"name": "Incident report",
                   "argv": ["python", "-m", "voyager.analyzers.run", "incident", str(inv)]}],
    }), encoding="utf-8")
    return jd


class TestReportRetryBudget(unittest.TestCase):
    def setUp(self):
        import tempfile
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name)
        self._saved_root = wb.core.INV_ROOT
        wb.core.INV_ROOT = self.root

    def tearDown(self):
        wb.core.INV_ROOT = self._saved_root
        self._td.cleanup()

    def test_new_build_retries_report_after_old_build_and_legacy_failures(self):
        inv = _seed_case(self.root)
        # Two failures from an older build + one pre-fix failure with no build recorded
        _write_job(inv, "rep-old-1", status="failed",
                   meta={"report": incident.REPORT_VERSION, "build": "old1111"})
        _write_job(inv, "rep-old-2", status="failed",
                   meta={"report": incident.REPORT_VERSION, "build": "old1111"})
        _write_job(inv, "rep-legacy", status="failed",
                   meta={"report": incident.REPORT_VERSION})

        spawned = []
        with mock.patch.object(updater, "running_version", return_value={"sha": "new2222"}), \
                mock.patch.object(wb.jobs, "_spawn", side_effect=lambda jd: spawned.append(Path(jd).name)):
            rs = wb.report_status("case-retry")
            self.assertEqual(rs["auto_failed"], 0)
            self.assertFalse(rs["needs_manual_retry"])

            jid = wb.refresh_report("case-retry", include_creds=False)
            self.assertIsNotNone(jid)
            self.assertEqual(len(spawned), 1)
            job = json.loads((inv / "jobs" / jid / "job.json").read_text(encoding="utf-8"))
            self.assertEqual(job.get("build"), "new2222")

    def test_detached_old_build_job_charged_to_old_build_after_update(self):
        inv = _seed_case(self.root)
        # Job created while running old build
        with mock.patch.object(updater, "running_version", return_value={"sha": "old1111"}), \
                mock.patch.object(wb.jobs, "_spawn"):
            jid = wb.refresh_report("case-retry", include_creds=False)
        self.assertIsNotNone(jid)
        job_path = inv / "jobs" / jid / "job.json"
        job = json.loads(job_path.read_text(encoding="utf-8"))
        self.assertEqual(job.get("build"), "old1111")

        # Update installed while detached runner finishes and fails
        job["status"] = "failed"
        job["error"] = "MemoryLimit"
        job_path.write_text(json.dumps(job), encoding="utf-8")

        with mock.patch.object(updater, "running_version", return_value={"sha": "new2222"}):
            rs = wb.report_status("case-retry")
            self.assertEqual(rs["auto_failed"], 0)
            self.assertFalse(rs["needs_manual_retry"])

    def test_bound_still_holds_for_same_build_and_unknown_sha(self):
        inv = _seed_case(self.root)
        spawned = []
        with mock.patch.object(updater, "running_version", return_value={"sha": "new2222"}), \
                mock.patch.object(wb.jobs, "_spawn", side_effect=lambda jd: spawned.append(Path(jd).name)):
            for _ in range(reports.REPORT_AUTO_RETRIES):
                jid = wb.refresh_report("case-retry", include_creds=False)
                self.assertIsNotNone(jid)
                jp = inv / "jobs" / jid / "job.json"
                j = json.loads(jp.read_text(encoding="utf-8"))
                j["status"] = "failed"
                j["error"] = "MemoryLimit"
                jp.write_text(json.dumps(j), encoding="utf-8")
            self.assertIsNone(wb.refresh_report("case-retry", include_creds=False))
            rs = wb.report_status("case-retry")
            self.assertEqual(rs["auto_failed"], reports.REPORT_AUTO_RETRIES)
            self.assertTrue(rs["needs_manual_retry"])

        # Unknown sha behaves as before: counts jobs without recorded build

    def test_new_build_gets_one_attempt_after_full_ceiling_memory_limit_and_two_after_other(self):
        inv = _seed_case(self.root, "case-mem-one")
        _write_job(inv, "rep-old-mem", status="failed",
                   meta={"report": incident.REPORT_VERSION, "build": "old1111"}, error="MemoryLimit")
        spawned = []
        with mock.patch.object(updater, "running_version", return_value={"sha": "new2222"}), \
                mock.patch.object(wb.jobs, "_spawn", side_effect=lambda jd: spawned.append(Path(jd).name)):
            rs0 = wb.report_status("case-mem-one")
            self.assertEqual(rs0["max_auto_retries"], 1)
            self.assertFalse(rs0["needs_manual_retry"])
            jid1 = wb.refresh_report("case-mem-one", include_creds=False)
            self.assertIsNotNone(jid1)
            jp = inv / "jobs" / jid1 / "job.json"
            j = json.loads(jp.read_text(encoding="utf-8"))
            j.update(status="failed", error="MemoryLimit", error_class="MemoryLimit")
            jp.write_text(json.dumps(j), encoding="utf-8")
            # Second automatic attempt is blocked: new build got 1, not 2
            self.assertIsNone(wb.refresh_report("case-mem-one", include_creds=False))
            rs1 = wb.report_status("case-mem-one")
            self.assertTrue(rs1["needs_manual_retry"])

        # Non-MemoryLimit failure on old build keeps 2 automatic attempts on new build
        inv2 = _seed_case(self.root, "case-other-two")
        _write_job(inv2, "rep-old-err", status="failed",
                   meta={"report": incident.REPORT_VERSION, "build": "old1111"}, error="RuntimeError")
        with mock.patch.object(updater, "running_version", return_value={"sha": "new2222"}), \
                mock.patch.object(wb.jobs, "_spawn"):
            rs2 = wb.report_status("case-other-two")
            self.assertEqual(rs2["max_auto_retries"], 2)

        # Lowered-ceiling MemoryLimit keeps its own bound of 2 and marks retry_after_lowered_memory
        inv3 = _seed_case(self.root, "case-lowered-two")
        jd3 = _write_job(inv3, "rep-low-1", status="failed",
                         meta={"report": incident.REPORT_VERSION, "build": "new2222"}, error="MemoryLimit")
        j3 = json.loads((jd3 / "job.json").read_text(encoding="utf-8"))
        j3["limit_lowered"] = True
        (jd3 / "job.json").write_text(json.dumps(j3), encoding="utf-8")
        with mock.patch.object(updater, "running_version", return_value={"sha": "new2222"}), \
                mock.patch.object(wb.jobs, "_spawn"):
            jid_retry = wb.refresh_report("case-lowered-two", include_creds=False)
            self.assertIsNotNone(jid_retry)
            jr = json.loads((inv3 / "jobs" / jid_retry / "job.json").read_text(encoding="utf-8"))
            self.assertTrue(jr["meta"].get("retry_after_lowered_memory"))
        inv2 = _seed_case(self.root, "case-nosha")
        for i in range(reports.REPORT_AUTO_RETRIES):
            _write_job(inv2, f"rep-{i}", status="failed", meta={"report": incident.REPORT_VERSION})
        with mock.patch.object(updater, "running_version", return_value={"sha": ""}), \
                mock.patch.object(wb.jobs, "_spawn"):
            self.assertIsNone(wb.refresh_report("case-nosha", include_creds=False))
            rs2 = wb.report_status("case-nosha")
            self.assertEqual(rs2["auto_failed"], reports.REPORT_AUTO_RETRIES)
            self.assertTrue(rs2["needs_manual_retry"])

    def test_digest_failure_record_is_scoped_to_build(self):
        inv = _seed_case(self.root, "case-digest")
        ed = inv / "entities"
        base = 1765000000.0

        # Failure recorded under old build
        with mock.patch.object(updater, "running_version", return_value={"sha": "old1111"}):
            digest_fallback.record_failure(ed, base, "MemoryLimit")
            self.assertEqual(digest_fallback.report_failure(ed, base), "MemoryLimit")
        rec = json.loads((ed / digest_fallback.FAILURE_FILE).read_text(encoding="utf-8"))
        self.assertEqual(rec.get("build"), "old1111")

        # Also a failed report job from old build in jobs/
        _write_job(inv, "rep-old", status="failed",
                   meta={"report": incident.REPORT_VERSION, "build": "old1111"},
                   ended="2026-12-21T20:05:00Z")

        # New build must not skip analysis due to old build's failure
        with mock.patch.object(updater, "running_version", return_value={"sha": "new2222"}):
            self.assertIsNone(digest_fallback.report_failure(ed, base))

        # Pre-fix record without build must not block new build
        rec.pop("build", None)
        (ed / digest_fallback.FAILURE_FILE).write_text(json.dumps(rec), encoding="utf-8")
        with mock.patch.object(updater, "running_version", return_value={"sha": "new2222"}):
            self.assertIsNone(digest_fallback.report_failure(ed, base))

        # Unknown sha still respects record without build
        with mock.patch.object(updater, "running_version", return_value={"sha": ""}):
            self.assertEqual(digest_fallback.report_failure(ed, base), "MemoryLimit")

    def test_topup_local_report_failure_scoped_to_build(self):
        inv = _seed_case(self.root, "case-topup-digest")
        ed = inv / "entities"
        base = 1765000000.0

        # Allocate a real top-up job under old1111 via jobs._allocate_job (no report meta)
        with mock.patch.object(updater, "running_version", return_value={"sha": "old1111"}):
            jid = wb.jobs._allocate_job(
                inv, "entities", "Top-up",
                [{"name": "Top-up", "argv": ["python", "-m", "voyager.topup_replay"]}],
                lock="entities", meta={"topup": True},
            )
        jp = inv / "jobs" / jid / "job.json"
        job = json.loads(jp.read_text(encoding="utf-8"))
        job.update(status="done", ended="2026-12-21T20:26:00Z")
        jp.write_text(json.dumps(job), encoding="utf-8")
        rec = topup.Record(topup.home(inv, jid) / topup.RECORD)
        rec.save(job=jid, outcome="ok", report_result="failed",
                 report_error="MemoryLimit: phase local report", limit_phase="local report")

        # Under the same build that ran the top-up, digest must skip analysis
        with mock.patch.object(updater, "running_version", return_value={"sha": "old1111"}):
            self.assertEqual(digest_fallback.report_failure(ed, base), "MemoryLimit")

        # Under a newer build, the older build's top-up failure must not block digest analysis
        with mock.patch.object(updater, "running_version", return_value={"sha": "new2222"}):
            self.assertIsNone(digest_fallback.report_failure(ed, base))


if __name__ == "__main__":
    unittest.main()
