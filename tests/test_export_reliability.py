"""Exporter reliability (MATURATION R2, R3): expired jobs don't use attempts, no Splunk job is orphaned."""
import argparse
import json
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import splunk_export  # noqa: E402


class FakeSplunk:
    """In-memory Splunk: jobs keyed by SID, with the custom marker field create attaches."""

    def __init__(self, expire_first=0):
        self.jobs, self.n, self.cancelled = {}, 0, []
        self.expire_left = expire_first        # the first N job lookups answer "no such job" (TTL, sleep)
        self.crash_after_create = False        # raise after the job exists, before the SID is returned
        self.reject = False                    # answer create with HTTP 400 (sys.exit, as the real one)

    def create(self, app, query, earliest, latest, ttl, max_time=0, level="fast", marker=None):
        if self.reject:
            sys.exit("Splunk rejected the search (HTTP 400): test")
        self.n += 1
        sid = f"job.{self.n}"
        self.jobs[sid] = {"marker": marker}
        if self.crash_after_create:
            self.crash_after_create = False
            raise KeyboardInterrupt  # the process dies here: the SID never reaches the manifest
        return sid

    def job(self, sid):
        if sid not in self.jobs:
            return None
        if self.expire_left:
            self.expire_left -= 1
            del self.jobs[sid]
            return None
        return {"isDone": True, "dispatchState": "DONE", "resultCount": 1, "messages": []}

    def control(self, sid, action, **extra):
        if action == "cancel":
            self.cancelled.append(sid)
            self.jobs.pop(sid, None)
        return True, ""

    def find_jobs(self, marker):
        return [sid for sid, j in self.jobs.items() if j["marker"] == marker]


def args_for(out_dir, query="search index=x", **kw):
    a = dict(query=query, out_dir=out_dir, earliest="1792454400", latest="1792461600", chunk="1h",
             app="search", format="jsonl", search_level=None, mask=None, windows=None, max_jobs=2,
             job_ttl=600, poll=0, max_attempts=2, accept_incomplete=False, keep_jobs=True, page_size=100,
             no_pack=True, merge=False)
    a.update(kw)
    return argparse.Namespace(**a)


def fake_download(sp, sid, app, c, out, fmt, page_size, quiet=False, notes=None):
    Path(out).write_text('{"a": 1}\n', encoding="utf-8")
    return 1


class ExportReliabilityTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        for target, value in (("log", lambda m="": None), ("download_job", fake_download),
                              ("summarize", lambda *a, **k: None), ("keep_awake", lambda on: None)):
            p = unittest.mock.patch.object(splunk_export, target, value)
            p.start()
            self.addCleanup(p.stop)

    def manifest(self):
        return json.loads((Path(self.tmp.name) / "manifest.json").read_text(encoding="utf-8"))

    def test_endless_expiry_ends_as_failed(self):
        """Jobs that always expire count as attempts after MAX_RESTARTS, so the run can't loop forever."""
        import splunk_export as se
        with unittest.mock.patch.object(se, "MAX_RESTARTS", 3):
            w = {"n": 1, "notes": [], "sid": "job.1", "state": "running", "attempts": 1}
            sp = unittest.mock.Mock()
            args = unittest.mock.Mock(max_attempts=2)
            for _ in range(3):
                se.restart(w, sp, args, "expired")
                self.assertEqual((w["state"], w["attempts"]), ("pending", 0))
                w.update(state="running", sid="job.x", attempts=1)
            se.restart(w, sp, args, "expired")
            self.assertEqual(w["state"], "pending")      # 1 of 2 attempts used
            w.update(state="running", sid="job.y", attempts=2)
            se.restart(w, sp, args, "expired")
            self.assertEqual(w["state"], "failed")

    def test_marker_found_in_any_response_shape(self):
        import splunk_export as se
        sp = se.Splunk.__new__(se.Splunk)
        sp.root = "https://x"
        entries = [{"content": {"sid": "a", "custom": {"voyager_marker": "m1"}}},
                   {"content": {"sid": "b", "custom.voyager_marker": "m1"}},
                   {"content": {"sid": "c", "custom": {"voyager_marker": "m2"}}}]
        resp = unittest.mock.Mock(json=lambda: {"entry": entries})
        sp._req = lambda *a, **k: resp
        self.assertEqual(sp.find_jobs("m1"), ["a", "b"])

    def test_expiry_does_not_use_attempts(self):
        sp = FakeSplunk(expire_first=7)   # far more expiries than max_attempts=2
        splunk_export.run(args_for(self.tmp.name), sp)
        ws = self.manifest()["windows"]
        self.assertEqual([w["state"] for w in ws], ["done", "done"])
        self.assertTrue(all(w["attempts"] == 1 for w in ws), ws)
        self.assertEqual(sp.expire_left, 0)

    def test_crash_between_create_and_save_leaves_no_orphan(self):
        sp = FakeSplunk()
        sp.crash_after_create = True
        with self.assertRaises(KeyboardInterrupt):
            splunk_export.run(args_for(self.tmp.name), sp)
        w = self.manifest()["windows"][0]
        self.assertEqual((w["state"], w["sid"]), ("submitting", None))
        self.assertEqual(sp.find_jobs(w["marker"]), ["job.1"])   # Splunk has a job the manifest doesn't know
        splunk_export.run(args_for(self.tmp.name, query=None), sp)   # resume
        self.assertIn("job.1", sp.cancelled)
        ws = self.manifest()["windows"]
        self.assertEqual([w["state"] for w in ws], ["done", "done"])
        owned = {w["sid"] for w in ws}
        self.assertFalse(set(sp.jobs) - owned, "a job on Splunk no window owns")
        self.assertEqual(ws[0]["attempts"], 1)

    def test_refused_cancel_keeps_the_marker_until_it_goes_through(self):
        """A leftover job whose cancel Splunk refuses stays findable (marker kept) and is cancelled later."""
        sp = FakeSplunk()
        sp.jobs["job.9"] = {"marker": "m9"}
        refusals = [2]

        def control(sid, action, **extra):
            if action == "cancel" and refusals[0]:
                refusals[0] -= 1
                return False, "503 busy"
            return FakeSplunk.control(sp, sid, action, **extra)
        sp.control = control
        man = unittest.mock.Mock(windows=[{"n": 1, "state": "submitting", "marker": "m9", "sid": None, "attempts": 1}])
        w = man.windows[0]
        for _ in range(2):
            splunk_export.recover_submitting(man, sp)
            self.assertEqual((w["state"], w["marker"]), ("submitting", "m9"))
        splunk_export.recover_submitting(man, sp)
        self.assertEqual((w["state"], w["marker"], w["attempts"]), ("pending", None, 0))
        self.assertEqual(sp.cancelled, ["job.9"])
        self.assertNotIn("cancel_tries", w)

    def test_cancel_refused_for_good_is_given_up_after_the_cap(self):
        sp = FakeSplunk()
        sp.jobs["job.9"] = {"marker": "m9"}
        sp.control = lambda sid, action, **extra: (False, "403 forbidden")
        man = unittest.mock.Mock(windows=[{"n": 1, "state": "submitting", "marker": "m9", "sid": None, "attempts": 1}])
        for _ in range(splunk_export.MAX_CANCEL_TRIES):
            splunk_export.recover_submitting(man, sp)
        self.assertEqual(man.windows[0]["state"], "pending")

    def test_old_manifest_without_new_fields_resumes(self):
        sp = FakeSplunk()
        a = args_for(self.tmp.name)
        man = splunk_export.Manifest(self.tmp.name)
        man.data = splunk_export.plan(a, sp)
        man.save()
        splunk_export.run(args_for(self.tmp.name, query=None), sp)
        self.assertEqual([w["state"] for w in self.manifest()["windows"]], ["done", "done"])

    def test_fatal_400_cancels_active_jobs(self):
        sp = FakeSplunk()
        real_create = sp.create

        def create(*a, **k):
            sid = real_create(*a, **k)
            sp.reject = True          # the second window's submit is rejected
            return sid
        sp.create = create
        with self.assertRaises(SystemExit):
            splunk_export.run(args_for(self.tmp.name, max_jobs=2), sp)
        self.assertEqual(sp.cancelled, ["job.1"])
        self.assertFalse(sp.jobs)
        ws = self.manifest()["windows"]
        self.assertEqual([(w["state"], w["sid"]) for w in ws], [("pending", None), ("pending", None)])


if __name__ == "__main__":
    unittest.main()
