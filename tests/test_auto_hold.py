"""The owner's Stop pauses the automatic work of an investigation: nothing starts again by itself until they resume,
and values can be removed while a job runs. No Splunk and no runner here: a queued job is one whose spawn is mocked."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

A, B, C = "203.0.113.9", "198.51.100.4", "jdoe"


class AutoHoldTest(unittest.TestCase):
    def setUp(self):
        from app import create_app
        from app.models import database as db
        from app.services import session as sess
        from app.services import workbench as wb
        from voyager import voyager_settings
        self.wb = wb
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name) / "inv"
        self.d = root / "case"
        (self.d / "jobs").mkdir(parents=True)
        (self.d / "entities").mkdir()
        (self.d / "entities" / "case.json").write_text(json.dumps(
            {"seeds": [{"value": v, "slug": f"0{i}_x"} for i, v in enumerate((A, B, C))]}))
        (self.d / "investigation.json").write_text(json.dumps({"slug": "case", "name": "Case"}))
        for p in (mock.patch.object(wb.core, "INV_ROOT", root),
                  mock.patch.object(voyager_settings, "SETTINGS_PATH", Path(tmp.name) / "settings.json"),
                  mock.patch.object(wb, "refresh_report_async", wb.refresh_report),      # in this thread, not after
                  mock.patch.object(db, "DB_PATH", db.DB_PATH), mock.patch.object(sess, "COOKIE_DIR", sess.COOKIE_DIR),
                  mock.patch.object(wb.jobs, "_spawn")):
            p.start()
            self.addCleanup(p.stop)
        app = create_app(data_dir=os.path.join(tmp.name, "data"))
        app.config["TESTING"] = True
        self.c = app.test_client()
        self.c.environ_base["HTTP_X_VOYAGER_TOKEN"] = app.config["VOYAGER_TOKEN"]

    def jobs(self):
        return sorted(p.name for p in (self.d / "jobs").iterdir())

    def values(self):
        return [s["value"] for s in json.loads((self.d / "entities" / "case.json").read_text())["seeds"]]

    def stop(self, jid):
        url = f"/api/inv/case/jobs/{jid}/stop"
        tok = self.c.post(url, json={}).get_json()["confirm"]["token"]
        r = self.c.post(url, json={"confirm": tok})
        self.assertEqual(r.status_code, 200, r.get_json())

    def remove(self, *values):
        r = self.c.delete("/api/inv/case/entities", json={"values": list(values)})
        self.assertEqual(r.status_code, 409, r.get_json())
        self.assertIn("confirm", r.get_json())
        return self.c.delete("/api/inv/case/entities", json={"values": list(values), "confirm": "delete"})

    def automatic(self):
        """Everything that starts work by itself, one after the other."""
        from app.services.workbench import compaction, reports, topups
        return [self.wb.refresh_report("case"), self.wb.refresh_report("case", include_creds=False, background=True),
                compaction.priority_topup(self.d), topups.queue_topup(self.d), reports.queue_accounts(self.d),
                *self.wb.refresh_stale_reports(wait=False)]

    def test_a_removal_waits_for_a_check_the_app_is_finishing(self):
        """Owner, 2026-12-22: the removal answered 500 after 30 s, and the value stayed."""
        import threading
        from voyager import jobrun, rebuild
        go, inside = threading.Event(), threading.Event()

        def check():
            with rebuild.admission(self.d):
                inside.set()
                go.wait(20)
        t = threading.Thread(target=check)
        t.start()
        self.addCleanup(go.set)
        inside.wait(5)
        with mock.patch.object(jobrun.locked.__wrapped__, "__defaults__", (0.2,)):
            r = self.remove(A)
            self.assertEqual((r.status_code, r.get_json()["status"]), (409, "busy"))
            self.assertIn(A, self.values())
            self.assertIsNotNone(self.wb.hold.held(self.d))         # the check stops at its next step
        go.set()
        t.join()
        self.assertEqual(self.remove(A).status_code, 200)
        self.assertNotIn(A, self.values())

    def test_a_check_stops_when_the_owner_pauses_meanwhile(self):
        from voyager import cred_seeds
        before = self.jobs()

        def slow(*_a, **_k):
            (self.d / self.wb.hold.MARK).write_text("{}")
            return []
        with mock.patch.object(cred_seeds, "auto_added", slow):
            self.assertIsNone(self.wb.refresh_report("case"))
        self.assertEqual(self.jobs(), before)

    def test_a_removal_that_fails_says_so(self):
        from voyager import mapper_store
        import sqlite3
        (self.d / "entities" / "seeds" / "00_x").mkdir(parents=True)
        with mock.patch.object(mapper_store, "drop", side_effect=sqlite3.OperationalError("database is locked")):
            r = self.remove(A)
        self.assertIn("did not finish (OperationalError)", r.get_json()["message"])
        self.assertEqual(self.remove(A).status_code, 200)
        self.assertNotIn(A, self.values())

    def test_the_question_never_shows_a_password(self):
        p = self.d / "entities" / "case.json"
        case = json.loads(p.read_text())
        case["seeds"].append({"value": "Ex4mple!Pass99", "slug": "03_cred-1", "kind": "credential"})
        p.write_text(json.dumps(case))
        r = self.c.delete("/api/inv/case/entities", json={"values": ["Ex4mple!Pass99"]})
        self.assertEqual(r.status_code, 409)
        self.assertNotIn("Ex4mple", json.dumps(r.get_json()))

    def test_after_a_stop_nothing_starts_until_the_owner_resumes(self):
        jid = self.wb.refresh_report("case")
        self.assertTrue(jid)                                       # the report is missing: written by itself
        self.stop(jid)
        before = self.jobs()
        self.assertEqual([x for x in self.automatic() if x], [])
        self.assertEqual(self.jobs(), before)
        self.assertTrue(self.c.get("/api/inv/case").get_json()["automatic_paused"])
        r = self.c.post("/api/inv/case/automatic/resume", json={})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertFalse(self.c.get("/api/inv/case").get_json()["automatic_paused"])
        self.assertEqual(len(self.wb.jobs._entities_busy(self.d)), 1)          # the report, once

    def test_values_are_removed_while_a_job_runs_and_nothing_follows(self):
        jid = self.wb.refresh_report("case")
        r = self.remove(A)
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(self.wb.job_status(self.d, jid, tail=0)["status"], "stopped")
        self.assertEqual(self.values(), [B, C])
        self.assertEqual(self.jobs(), [jid])                       # no report job in the way of the next removal
        self.assertEqual(self.remove(B).status_code, 200)
        self.assertEqual([x for x in self.automatic() if x], [])
        self.assertEqual((self.values(), self.jobs()), ([C], [jid]))
        self.assertTrue(self.c.post("/api/inv/case/automatic/resume", json={}).get_json()["job"])

    def test_a_removal_refused_or_not_confirmed_stops_nothing(self):
        jid = self.wb.refresh_report("case")
        self.assertEqual(self.c.delete("/api/inv/case/entities", json={"values": [A]}).status_code, 409)
        self.assertEqual(self.wb.job_status(self.d, jid, tail=0)["status"], "queued")
        self.assertFalse(self.c.get("/api/inv/case").get_json()["automatic_paused"])

    def test_a_process_still_ending_keeps_the_pause_and_the_values(self):
        self.wb.refresh_report("case")
        with mock.patch.object(self.wb.jobs, "stop_job", side_effect=RuntimeError("have not exited yet")):
            self.assertEqual(self.remove(A).status_code, 409)
        self.assertEqual(self.values(), [A, B, C])
        self.assertTrue(self.c.get("/api/inv/case").get_json()["automatic_paused"])

    def test_a_search_the_owner_starts_ends_the_pause(self):
        self.stop(self.wb.refresh_report("case"))
        with mock.patch.object(self.wb, "start_entities", return_value="entities-x"):
            r = self.c.post("/api/inv/case/entities", json={"values": [A]})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertFalse(self.c.get("/api/inv/case").get_json()["automatic_paused"])

    def test_a_removal_pauses_also_when_nothing_runs(self):
        """Owner, 2026-12-22: "one of them keeps coming back"."""
        self.assertEqual(self.remove(A).status_code, 200)
        self.assertEqual((self.values(), self.jobs()), ([B, C], []))
        self.assertEqual([x for x in self.automatic() if x], [])

    def test_a_value_is_removed_by_its_id_whatever_its_characters(self):
        odd = "Ex4\r\nmple!\u00a0Pass "
        p = self.d / "entities" / "case.json"
        p.write_text(json.dumps({"seeds": [{"value": odd, "slug": "01_cred-x", "kind": "credential"},
                                           {"value": B, "slug": "02_x"}]}))
        seed = next(s for s in self.c.get("/api/inv/case").get_json()["entities"]["seeds"] if s["value"] == odd)
        self.assertEqual(self.remove(seed["id"]).status_code, 200)
        self.assertEqual(self.values(), [B])

    def test_a_removal_that_matches_nothing_says_so_and_changes_nothing(self):
        jid = self.wb.refresh_report("case")
        r = self.c.delete("/api/inv/case/entities", json={"values": ["not there"], "confirm": "delete"})
        self.assertEqual(r.status_code, 404)
        self.assertEqual(self.wb.job_status(self.d, jid, tail=0)["status"], "queued")
        self.assertFalse(self.c.get("/api/inv/case").get_json()["automatic_paused"])

    def test_a_password_the_logs_hold_is_not_offered_to_come_back_by_default(self):
        (self.d / "entities" / "credentials_found.json").write_text(json.dumps(
            [{"ref": "K1", "value": C, "verdict": "in clear", "account": "jdoe"}]))
        ask = lambda v: self.c.delete("/api/inv/case/entities", json={"values": [v]}).get_json()["confirm"]  # noqa: E731
        self.assertTrue(ask(C)["choice"]["default"])
        self.assertFalse(ask(A)["choice"]["default"])

    def test_resuming_an_old_search_does_not_bring_back_what_was_removed(self):
        argv = ["py", "-m", "voyager.pivot_graph", "seeds", "x", "--max-events", "5"]
        both = self.wb._new_job(self.d, "entities", "Map", [{"name": "s", "argv": [*argv, "--", A, B]}], lock="entities")
        only = self.wb._new_job(self.d, "entities", "Map", [{"name": "s", "argv": [*argv, "--", A]}], lock="entities")
        for jid in (both, only):
            self.stop(jid)
        self.c.delete("/api/inv/case/entities", json={"values": [A], "confirm": "delete", "blacklist": True})
        self.assertEqual(self.c.post(f"/api/inv/case/jobs/{only}/resume", json={}).status_code, 400)
        self.assertEqual(self.c.post(f"/api/inv/case/jobs/{both}/resume", json={}).status_code, 200)
        self.assertEqual(json.loads((self.d / "jobs" / both / "job.json").read_text())["steps"][0]["argv"][-2:], ["--", B])

    def test_a_linked_account_stays_removed_in_every_form_of_its_name(self):
        from voyager import cred_seeds
        cred_seeds.dismiss(self.d / "entities", ["svc_batch"])
        for form in ("svc_batch", "CORP\\svc_batch", "SVC_Batch@corp.example.com"):
            self.assertTrue(cred_seeds.account_unmapped(self.d / "entities", form), form)
        self.assertFalse(cred_seeds.account_unmapped(self.d / "entities", "svc_batch2"))
        self.assertIn("svc_other", cred_seeds.account_names("CORP" + chr(92) + "svc_other"))

    def test_the_page_is_told_when_the_pause_changes(self):
        tag = self.c.get("/api/inv/case").headers.get("ETag")
        from app.services.workbench import hold
        hold.put(self.d)
        self.assertEqual(self.c.get("/api/inv/case", headers={"If-None-Match": tag or ""}).status_code, 200)


if __name__ == "__main__":
    unittest.main()
