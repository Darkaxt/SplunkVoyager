"""G5/G7/U1: Release 1 (entity-mapper) investigations open on the graph page, import into graph.db without
deleting anything, and the graph exports with or without sanitising."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

SPLUNK = "https://splunk.example.com"
IP = "198.51.100.23"
EVIL_URL = "http://evil.example/<script>alert(1)</script>"
SECRET = "Hunter2Secret"


def ev(t, raw, host="fw-01", st="fw:traffic", idx="net"):
    return {"_time": f"2026-10-21T0{t}:00:00.000+00:00", "_raw": raw, "host": host, "sourcetype": st, "index": idx}


def release1_case(inv_dir):
    """An entity-mapper case as Release 1 wrote it: case.json, one raw pull per seed and source (one of them in
    the exporter's {"result": ...} wrapping), plus the graph and stage-1 files that must survive an import."""
    e = Path(inv_dir) / "entities"
    seeds = [{"value": IP, "slug": "198-51-100-23", "earliest": "-7d", "latest": "now", "done": True},
             {"value": "jdoe", "slug": "jdoe", "earliest": "-7d", "latest": "now", "done": True}]
    e.mkdir(parents=True, exist_ok=True)
    (e / "case.json").write_text(json.dumps({"created": "2026-10-22T10:00:00", "seeds": seeds}), encoding="utf-8")
    pulls = {
        ("198-51-100-23", "net__fw"): [ev(2, f"action=allowed src={IP} dst=10.0.0.5 dport=443"),
                                      ev(3, f"action=allowed src={IP} dst=10.0.0.5 dport=443")],
        ("198-51-100-23", "web__access"): [ev(4, f'{IP} - - "GET /?u={EVIL_URL} HTTP/1.1" 200 password={SECRET}',
                                              host="web-01", st="access_combined", idx="web")],
        ("jdoe", "os__secure"): [ev(5, "session opened for user jdoe on ws-01 by (uid=0)", host="ws-01",
                                    st="linux_secure", idx="os")],
    }
    for (slug, src), rows in pulls.items():
        d = e / "seeds" / slug / "raw" / src
        d.mkdir(parents=True, exist_ok=True)
        idx, st = rows[0]["index"], rows[0]["sourcetype"]
        (d / "node.json").write_text(json.dumps({"index": idx, "sourcetype": st}), encoding="utf-8")
        wrap = src == "os__secure"
        (d / "part-0001.jsonl").write_text("".join(json.dumps({"result": r} if wrap else r) + "\n" for r in rows),
                                           encoding="utf-8")
    (e / "graph.html").write_text("<html>release 1 graph</html>", encoding="utf-8")
    (e / "seeds" / "jdoe" / "stage1").mkdir(parents=True)
    (e / "seeds" / "jdoe" / "stage1" / "part-0001.csv").write_text("index,sourcetype,count\nos,linux_secure,1\n")


def snapshot(d):
    return {str(p.relative_to(d)): (p.stat().st_size, p.stat().st_mtime_ns, p.read_bytes())
            for p in Path(d).rglob("*") if p.is_file()}


class LegacyGraphTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)                            # last: after the stores tests close
        import voyager_settings
        self.vs = voyager_settings
        self._orig = voyager_settings.SETTINGS_PATH
        voyager_settings.SETTINGS_PATH = Path(self.tmp.name) / "settings.json"
        for k in ("SPLUNK_BASE", "SPLUNK_LOCALE", "SPLUNK_APP", "VOYAGER_URL"):
            os.environ.pop(k, None)
        voyager_settings.save({"instances": [{"name": "prod", "base": SPLUNK}]})
        from app.models import database as _db
        from app.services import session as _sess
        self._paths = (_db.DB_PATH, _sess.COOKIE_DIR)
        from app import create_app
        from app.services import workbench as wb
        self.wb = wb
        self._inv_root = wb.INV_ROOT
        wb.INV_ROOT = Path(self.tmp.name) / "investigations"
        self.app = create_app(data_dir=self.tmp.name)
        self.slug = wb.create_investigation("Release one case", "-7d", "now")["slug"]
        self.dir = wb.INV_ROOT / self.slug
        release1_case(self.dir)
        self.client = self.app.test_client()
        self.client.environ_base["HTTP_X_VOYAGER_TOKEN"] = self.app.config["VOYAGER_TOKEN"]

    def tearDown(self):
        from app.models import database as _db
        from app.services import session as _sess
        _db.DB_PATH, _sess.COOKIE_DIR = self._paths
        self.vs.SETTINGS_PATH = self._orig
        self.wb.INV_ROOT = self._inv_root

    def api(self, tail=""):
        return f"/api/inv/{self.slug}/graph{tail}"

    def do_import(self):
        """POST the import; its job runs to the end before the request returns (jobrun.py in the foreground)."""
        import subprocess
        import unittest.mock
        run = lambda jd: subprocess.run([sys.executable, str(ROOT / "jobrun.py"), str(jd)], cwd=str(ROOT), check=True,
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
        with unittest.mock.patch.object(self.wb, "_spawn", run):
            r = self.client.post(self.api("/import"))
        self.assertEqual(r.status_code, 200, r.get_json())
        job = self.wb.job_status(self.dir, r.get_json()["job"])
        self.assertEqual(job["status"], "done", job)
        return job

    def test_release1_investigation_opens(self):
        before = snapshot(self.dir)
        self.assertEqual(self.client.get(f"/investigations/{self.slug}/graph").status_code, 200)
        g = self.client.get(self.api("?since=0")).get_json()
        self.assertEqual((g["version"], g["entities"], g["importable"]), (0, [], True))
        self.assertEqual(snapshot(self.dir), before)                 # opening creates nothing (no graph.db)
        # an investigation without entity-mapper files has nothing to import
        other = self.wb.create_investigation("Fresh case", "-1d", "now")["slug"]
        self.assertFalse(self.client.get(f"/api/inv/{other}/graph").get_json()["importable"])
        self.assertEqual(self.client.post(f"/api/inv/{other}/graph/import").status_code, 400)

    def test_import_keeps_files(self):
        before = snapshot(self.dir)
        job = self.do_import()
        self.assertIn("Imported 4 events from 3 pull(s)", job["log"])
        from voyager.graph import store
        st = store.open_store(self.dir / "graph.db")
        runs = st.runs()
        st.close()
        self.assertEqual([r["id"][:7] for r in runs], ["legacy-"])
        self.assertEqual((runs[0]["meta"]["events"], runs[0]["meta"]["sources"]), (4, 3))
        after = snapshot(self.dir)
        for k, v in before.items():                                  # every Release 1 file is still there, unchanged
            self.assertEqual(after.get(k), v, k)
        self.assertFalse([k for k in after if k not in before and not k.startswith(("graph.db", "jobs", ".transform.lock"))])
        self.assertTrue((self.dir / "graph.db").is_file())
        g = self.client.get(self.api("?since=0")).get_json()
        self.assertFalse(g["importable"])
        rels = {(r["src"][1], r["dst"][1]): r["count"] for r in g["relations"]}
        self.assertEqual(rels[(IP, "10.0.0.5")], 2)
        self.assertEqual(rels[("jdoe", "ws-01")], 1)                 # the seed is in its own pull's events
        # importing again adds nothing and counts nothing twice
        self.assertEqual(self.client.post(self.api("/import")).status_code, 409)
        g2 = self.client.get(self.api("?since=0")).get_json()
        self.assertEqual({(r["src"][1], r["dst"][1]): r["count"] for r in g2["relations"]}, rels)

    def test_interrupted_import_resumes(self):
        """A crash part-way leaves the case importable; importing again finishes it with the same counts as one
        uninterrupted import."""
        from voyager.graph import legacy, store
        full_dir = self.wb.INV_ROOT / self.wb.create_investigation("Uninterrupted", "-7d", "now")["slug"]
        release1_case(full_dir)
        st_full = store.open_store(full_dir / "graph.db")
        self.addCleanup(st_full.close)
        legacy.import_entity_case(full_dir, st_full, log=lambda s: None)
        st = store.open_store(self.dir / "graph.db")
        self.addCleanup(st.close)
        real, calls = st.ingest_window, []

        def crash_on_second(*a, **k):
            calls.append(1)
            if len(calls) == 2:
                raise KeyboardInterrupt("killed")
            return real(*a, **k)
        st.ingest_window = crash_on_second
        with self.assertRaises(KeyboardInterrupt):
            legacy.import_entity_case(self.dir, st, log=lambda s: None)
        st.ingest_window = real
        self.assertFalse(legacy.imported(st))
        self.assertTrue(legacy.importable(self.dir, st))
        res = legacy.import_entity_case(self.dir, st, log=lambda s: None)
        self.assertTrue(legacy.imported(st))
        self.assertEqual([r["id"] for r in st.runs()], [res["run"]])          # the same run, finished
        counts = lambda s: sorted((tuple(r["src"]), tuple(r["dst"]), r["rel"], r["count"])
                                  for r in s.changes_since(0)["relations"])
        self.assertEqual(counts(st), counts(st_full))

    def test_shared_pulls_count_once(self):
        """Values searched together share one pull, and values searched alone can pull the same event: each
        event's pair of seeds and its structural facts count once."""
        from voyager.graph import legacy, store
        d = self.wb.INV_ROOT / self.wb.create_investigation("Shared", "-7d", "now")["slug"]
        e = d / "entities"
        seeds = [{"value": IP, "slug": "198-51-100-23", "group": "g1", "gi": 0},
                 {"value": "jdoe", "slug": "jdoe", "group": "g1", "gi": 1},
                 {"value": "203.0.113.50", "slug": "203-0-113-50"}, {"value": "10.9.9.9", "slug": "10-9-9-9"}]
        e.mkdir(parents=True)
        (e / "case.json").write_text(json.dumps({"seeds": seeds}), encoding="utf-8")

        def pull(folder, meta, rows):
            folder.mkdir(parents=True)
            (folder / "node.json").write_text(json.dumps(meta), encoding="utf-8")
            (folder / "part-0001.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
        both = {**ev(2, f"src={IP} user=jdoe GET http://evil.example/a"), "voyager_seeds": ["0", "1"]}
        only_ip = {**ev(3, f"src={IP} dst=10.0.0.5"), "voyager_seeds": ["0"]}
        pull(e / "groups" / "g1" / "raw" / "net__fw", {"index": "net", "sourcetype": "fw:traffic", "seeds": [0, 1]},
             [both, only_ip])
        same = ev(4, "src=203.0.113.50 dst=10.9.9.9 GET http://evil.example/b")
        pull(e / "seeds" / "203-0-113-50" / "raw" / "net__fw", {"index": "net", "sourcetype": "fw:traffic"}, [same])
        pull(e / "seeds" / "10-9-9-9" / "raw" / "net__fw", {"index": "net", "sourcetype": "fw:traffic"},
             [same, ev(5, "src=10.9.9.9 dst=10.0.0.7")])
        st = store.open_store(d / "graph.db")
        self.addCleanup(st.close)
        legacy.import_entity_case(d, st, log=lambda s: None)
        rels = {}
        for r in st.changes_since(0)["relations"]:
            k = (r["rel"], frozenset((r["src"][1], r["dst"][1])))
            self.assertNotIn(k, rels, "one relation per pair")
            rels[k] = r["count"]
        self.assertEqual(rels[("seen-with", frozenset((IP, "jdoe")))], 1)
        self.assertEqual(rels[("seen-with", frozenset((IP, "10.0.0.5")))], 1)
        self.assertEqual(rels[("seen-with", frozenset(("203.0.113.50", "10.9.9.9")))], 1)
        self.assertEqual(rels[("seen-with", frozenset(("10.9.9.9", "10.0.0.7")))], 1)
        self.assertEqual(rels[("on-host", frozenset(("http://evil.example/a", "evil.example")))], 1)
        self.assertEqual(rels[("on-host", frozenset(("http://evil.example/b", "evil.example")))], 1)

    def test_sanitized_export_has_no_excerpts(self):
        self.do_import()
        full = self.client.get(self.api("/export")).get_json()
        text = json.dumps(full)
        self.assertIn(IP, text)
        self.assertNotIn(SECRET, text)                               # excerpts are redacted even unsanitised
        self.assertTrue(any(p.get("excerpt") for r in full["relations"] for p in r["provenance"]))
        r = self.client.get(self.api("/export?sanitize=1"))
        self.assertEqual(r.status_code, 200)
        self.assertIn("attachment", r.headers.get("Content-Disposition", ""))
        san = r.get_json()
        text = r.get_data(as_text=True)
        for value in (IP, "10.0.0.5", "jdoe", "ws-01", "fw-01", "evil.example", "<script", SECRET, "fw:traffic",
                      "linux_secure", "access_combined", self.slug, "Release one case"):
            self.assertNotIn(value, text, value)
        self.assertTrue(san["sanitized"])
        self.assertTrue(all("provenance" not in r and "excerpt" not in r for r in san["relations"]))
        labels = {e["key"] for e in san["entities"]}
        self.assertIn("IP_1", labels)
        self.assertEqual(len(san["relations"]), len(full["relations"]))
        self.assertEqual(self.client.get("/api/inv/no-such-case/graph/export").status_code, 404)


if __name__ == "__main__":
    unittest.main()
