"""Q7: analyse the logs an investigation already holds into anonymised structure reports (outbox only)."""
import json
import os
import sys
import tempfile
import tracemalloc
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from voyager.sources import saved, structure_job  # noqa: E402
from voyager.sources.store import open_sources  # noqa: E402

SECRET = "Hunter2Secret"
REAL_NAMES = ["fw:traffic", "access_combined", "linux_secure", "fw-01", "web-01", "ws-01", "jdoe", SECRET,
              "198.51.100.23"]


def release1_case(inv_dir):
    """The former legacy fixture's saved pulls, without the retired graph artifacts."""
    ed = Path(inv_dir) / "entities"
    ip = "198.51.100.23"
    seeds = [{"value": ip, "slug": "198-51-100-23", "earliest": "-7d", "latest": "now", "done": True},
             {"value": "jdoe", "slug": "jdoe", "earliest": "-7d", "latest": "now", "done": True}]
    ed.mkdir(parents=True, exist_ok=True)
    (ed / "case.json").write_text(json.dumps({"created": "2026-10-22T10:00:00", "seeds": seeds}), encoding="utf-8")
    pulls = (
        ("198-51-100-23", "net__fw", "net", "fw:traffic", "fw-01", 2,
         [f"action=allowed src={ip} dst=10.0.0.5 dport=443"] * 2),
        ("198-51-100-23", "web__access", "web", "access_combined", "web-01", 4,
         [f'{ip} - - "GET /status HTTP/1.1" 200 password={SECRET}']),
        ("jdoe", "os__secure", "os", "linux_secure", "ws-01", 5,
         ["session opened for user jdoe on ws-01 by (uid=0)"]),
    )
    for slug, source, idx, st, host, hour, raws in pulls:
        folder = ed / "seeds" / slug / "raw" / source
        folder.mkdir(parents=True)
        (folder / "node.json").write_text(json.dumps({"index": idx, "sourcetype": st}), encoding="utf-8")
        rows = [{"_time": f"2026-10-21T{hour + i:02d}:00:00.000+00:00", "_raw": raw, "host": host,
                 "sourcetype": st, "index": idx} for i, raw in enumerate(raws)]
        if source == "os__secure":
            rows = [{"result": row} for row in rows]
        (folder / "part-0001.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def snapshot(d):
    return {str(p.relative_to(d)): (p.stat().st_size, p.stat().st_mtime_ns, p.read_bytes())
            for p in Path(d).rglob("*") if p.is_file()}


class SavedEventsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.inv = Path(self.tmp.name) / "investigations" / "case-one"
        release1_case(self.inv)
        self.data = Path(self.tmp.name)

    def add_group_pull(self):
        d = self.inv / "entities" / "groups" / "g1" / "raw" / "net__fw"
        d.mkdir(parents=True)
        (d / "node.json").write_text(json.dumps({"index": "net", "sourcetype": "fw:traffic", "seeds": ["0"]}))
        (d / "part-0001.jsonl").write_text(json.dumps({"_raw": "action=blocked src=203.0.113.5 dport=22",
                                                       "_time": "2026-10-21T09:00:00.000+00:00",
                                                       "host": "fw-01"}) + "\n")

    def test_saved_events_both_layouts(self):
        self.add_group_pull()
        evs = list(saved.saved_events(self.inv))
        self.assertEqual(len(evs), 5)
        by = {(e["sourcetype"], e["index"]) for e in evs}
        self.assertEqual(by, {("fw:traffic", "net"), ("access_combined", "web"), ("linux_secure", "os")})
        self.assertTrue(all("_raw" in e and "_time" in e for e in evs))      # the {"result": ...} wrapping undone
        self.assertEqual(saved.skipped_jobs(self.inv), [])

    def test_saved_events_stage43(self):
        """A Stage 4.3 pull keeps no part file: the raw events it kept of each shape (mapper.db) are profiled."""
        import test_mapper_stream as tms
        self.add_group_pull()
        legacy = list(saved.saved_events(self.inv))
        new = Path(self.tmp.name) / "investigations" / "case-new"
        new.mkdir(parents=True)
        tms.stream_copy(self.inv / "entities", new / "entities")
        self.assertFalse(list((new / "entities").glob("*/*/raw/*/part-*")))
        evs = list(saved.saved_events(new))
        self.assertEqual({(e["sourcetype"], e["index"]) for e in evs}, {(e["sourcetype"], e["index"]) for e in legacy})
        self.assertTrue(evs and all(e["_raw"] and e["_time"] for e in evs))
        self.assertLessEqual({e["_raw"] for e in evs}, {e["_raw"] for e in legacy})
        rc = structure_job.main(["--inv", str(new), "--data-dir", str(self.data)])
        self.assertEqual(rc, 0)
        st = open_sources(self.data)
        try:
            self.assertEqual(len(st.outbox()), 3)                             # one per sourcetype
            for e in st.outbox():                  # review: a profile of kept samples says its counts are of them
                self.assertIn("not of the traffic", st.entry(e["id"])["body"])
        finally:
            st.close()

    def test_structure_job_outbox(self):
        before = snapshot(self.inv)
        rc = structure_job.main(["--inv", str(self.inv), "--data-dir", str(self.data)])
        self.assertEqual(rc, 0)
        self.assertEqual(snapshot(self.inv), before)                       # the case files unchanged
        self.assertEqual([f.name for f in (self.data / "sources").glob("values-*")], [])   # temp value db removed
        st = open_sources(self.data)
        try:
            entries = st.outbox()
            self.assertEqual(len(entries), 3)                                 # one per sourcetype
            self.assertEqual({e["action"] for e in entries}, {"issue"})
            self.assertEqual({e["status"] for e in entries}, {"pending"})
            for e in entries:
                body = st.entry(e["id"])["body"]
                self.assertTrue(body.startswith(f"<!-- splunktego:{e['pseudonym']} -->"))
                for s in REAL_NAMES:
                    self.assertNotIn(s.lower(), body.lower())
                self.assertNotIn("not of the traffic", body)                  # every event of the pull
                self.assertEqual(st.name_of(e["pseudonym"])[0], "sourcetype")
            # a second run with the same shapes adds nothing: the pending entries are refreshed in place
            structure_job.main(["--inv", str(self.inv), "--data-dir", str(self.data)])
            self.assertEqual(len(st.outbox()), 3)
        finally:
            st.close()

    def test_value_set_under_data_dir(self):
        seen = []
        orig = structure_job.ValueSet

        def spy(*a, **k):
            seen.append(a or tuple(k.values()))
            return orig(*a, **k)
        structure_job.ValueSet = spy
        try:
            structure_job.main(["--inv", str(self.inv), "--data-dir", str(self.data)])
        finally:
            structure_job.ValueSet = orig
        self.assertEqual(seen, [(self.data / "sources",)])

    def test_saved_profile_bounded(self):
        """200,000 events of one sourcetype, half with a unique user name: memory stays bounded, one entry."""
        d = self.inv / "entities" / "seeds" / "big" / "raw" / "big__src"
        d.mkdir(parents=True)
        (d / "node.json").write_text(json.dumps({"index": "big", "sourcetype": "big:src"}))
        with open(d / "part-0001.jsonl", "w", encoding="utf-8", newline="\n") as fh:
            for i in range(200_000):
                fh.write(json.dumps({"_raw": f"user=u{i:07d}x action=allow src=10.{i % 250}.0.1 bytes={i}",
                                     "_time": "2026-10-21T09:00:00.000+00:00", "host": "h1"}) + "\n")
        tracemalloc.start()
        try:
            structure_job.main(["--inv", str(self.inv), "--data-dir", str(self.data)])
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 64 * 1024 * 1024, f"peak {peak / 2**20:.0f} MiB")
        st = open_sources(self.data)
        try:
            big = [e for e in st.outbox() if st.name_of(e["pseudonym"]) == ("sourcetype", "big:src")]
            self.assertEqual(len(big), 1)
            self.assertEqual(big[0]["status"], "pending")
            body = st.entry(big[0]["id"])["body"]
            self.assertIn("Sample: 200000 events", body)
            self.assertNotIn("u0000001x", body)
        finally:
            st.close()


class StructureRoutesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        import voyager_settings
        cls.vs, cls._orig = voyager_settings, voyager_settings.SETTINGS_PATH
        voyager_settings.SETTINGS_PATH = Path(cls.tmp.name) / "settings.json"
        for k in ("SPLUNK_BASE", "SPLUNK_LOCALE", "SPLUNK_APP", "VOYAGER_URL"):
            os.environ.pop(k, None)
        voyager_settings.save({"instances": [{"name": "prod", "base": "https://splunk.example.com"}]})
        from app.models import database as _db
        from app.services import session as _sess
        cls._paths = (_db.DB_PATH, _sess.COOKIE_DIR)
        from app import create_app
        from app.services import workbench as wb
        cls.wb, cls._inv_root, cls._spawn = wb, wb.core.INV_ROOT, wb._spawn
        wb.core.INV_ROOT = Path(cls.tmp.name) / "investigations"
        cls.spawned = []
        wb.jobs._spawn = cls.spawned.append
        cls.app = create_app(data_dir=cls.tmp.name)
        cls.token = cls.app.config["VOYAGER_TOKEN"]
        cls.inv = wb.create_investigation("Case one", "-7d", "now")["slug"]
        release1_case(wb.core.INV_ROOT / cls.inv)
        structure_job.main(["--inv", str(wb.core.INV_ROOT / cls.inv), "--data-dir", cls.tmp.name])

    @classmethod
    def tearDownClass(cls):
        from app.models import database as _db
        from app.services import session as _sess
        _db.DB_PATH, _sess.COOKIE_DIR = cls._paths
        cls.vs.SETTINGS_PATH = cls._orig
        cls.wb.core.INV_ROOT, cls.wb.jobs._spawn = cls._inv_root, cls._spawn
        cls.tmp.cleanup()

    def c(self, token=True):
        c = self.app.test_client()
        if token:
            c.environ_base["HTTP_X_VOYAGER_TOKEN"] = self.token
        return c

    def test_routes_need_token(self):
        for method, url in (("post", f"/api/inv/{self.inv}/structure"), ("get", "/api/sources/outbox"),
                            ("get", "/api/sources/outbox/1"), ("post", "/api/sources/outbox/1/discard")):
            self.assertEqual(getattr(self.c(False), method)(url).status_code, 403, url)

    def test_start_structure_job(self):
        r = self.c().post(f"/api/inv/{self.inv}/structure")
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        jid = r.get_json()["job"]
        job = json.loads((self.wb.core.INV_ROOT / self.inv / "jobs" / jid / "job.json").read_text())
        argv = job["steps"][0]["argv"]
        self.assertEqual(argv[1:3], ["-m", "voyager.sources.structure_job"])
        self.assertEqual(argv[argv.index("--data-dir") + 1], str(Path(self.tmp.name)))
        self.assertIn("--families=", argv)
        self.assertEqual(self.c().post(f"/api/inv/{self.inv}/structure").status_code, 409)   # one at a time

    def test_outbox_api_has_no_secrets_or_names(self):
        c = self.c()
        lst = c.get("/api/sources/outbox").get_json()["entries"]
        self.assertEqual(len(lst), 3)
        self.assertNotIn("body", lst[0])
        text = json.dumps(lst) + "".join(c.get(f"/api/sources/outbox/{e['id']}").get_data(as_text=True) for e in lst)
        for s in REAL_NAMES:
            self.assertNotIn(s, text)
        page = c.get("/sources").get_data(as_text=True)
        self.assertIn("fw:traffic", page)                    # the local map is on the page, rendered server-side
        self.assertIn(lst[0]["pseudonym"], page)
        r = c.post(f"/api/sources/outbox/{lst[0]['id']}/discard")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(c.get(f"/api/sources/outbox/{lst[0]['id']}").status_code, 404)    # it left the queue
        self.assertEqual(len(c.get("/api/sources/outbox").get_json()["entries"]), 2)
        self.assertEqual(c.get("/api/sources/outbox/99999").status_code, 404)


if __name__ == "__main__":
    unittest.main()
