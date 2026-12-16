"""Stage 6 (P3): the core uses the analyzer registry; the entity mapper lists the installed analyzers."""
import json
import re
import sqlite3
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import auth_fixture  # noqa: E402
from test_auth_plugin import GOLDEN, TITLE, _sha, norm_html, run  # noqa: E402
from voyager import analyzers, mapper_store as ms, voyager_settings  # noqa: E402

COUNT_PLUGIN = textwrap.dedent('''
    from voyager.analyzers.base import Analyzer

    class Count(Analyzer):
        name = "count_test"
        title = "Count (test)"
        sourcetypes = ("linux_secure",)
        outputs = ("count_test.json",)

        def analyze(self, events, out_dir, options):
            import json, pathlib
            n = sum(1 for _ in events)
            pathlib.Path(out_dir, "count_test.json").write_text(json.dumps({"n": n}))
            return {"events": n}

    ANALYZER = Count()
''')
RAISING_PLUGIN = textwrap.dedent('''
    from voyager.analyzers.base import Analyzer

    class Boom(Analyzer):
        name = "boom_test"
        title = "Boom"
        sourcetypes = ("",)

        def ingest(self, con, run, event):
            raise RuntimeError("boom in ingest")

    ANALYZER = Boom()
''')

CORE_WORDS = re.compile(r"\b(oracle|tns|listener|p_audit\w*|ora_\w*)\b", re.I)


class Plugins:
    """Settings in a temp folder whose analyzer_path holds the given plugins; the registry cache is reset."""
    def __init__(self, tmp, **plugins):
        self.folder = Path(tmp, "plugins")
        self.folder.mkdir(exist_ok=True)
        for name, code in plugins.items():
            (self.folder / f"{name}.py").write_text(code, encoding="utf-8")
        self.settings = Path(tmp, "settings.json")
        self.settings.write_text(json.dumps({"analyzer_path": str(self.folder)}), encoding="utf-8")

    def __enter__(self):
        self.p = mock.patch.object(voyager_settings, "SETTINGS_PATH", self.settings)
        self.p.start()
        analyzers._cache.clear()
        return self

    def __exit__(self, *exc):
        self.p.stop()
        analyzers._cache.clear()


class CoreWordsTest(unittest.TestCase):
    def test_core_knows_nothing_oracle_specific(self):
        hits = []
        for top in ("voyager", "app", "monitors"):
            for p in (ROOT / top).rglob("*"):
                if p.suffix not in (".py", ".js", ".html", ".css", ".json") or "__pycache__" in p.parts:
                    continue
                if p.is_relative_to(ROOT / "voyager" / "analyzers"):
                    continue
                for i, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                    if CORE_WORDS.search(line):
                        hits.append(f"{p.relative_to(ROOT)}:{i}: {line.strip()[:100]}")
        self.assertEqual(hits, [])


HALF_PLUGIN = textwrap.dedent('''
    from voyager.analyzers.base import Analyzer

    class Half(Analyzer):
        name = "half_test"
        title = "Half"
        sourcetypes = ("acme",)
        n = 0

        def ingest(self, con, run, event):
            kept = super().ingest(con, run, event)
            Half.n += 1
            if Half.n == 2:
                raise RuntimeError("half way")
            return kept

    ANALYZER = Half()
''')
BAD_DROP_PLUGIN = textwrap.dedent('''
    from voyager.analyzers.base import Analyzer

    class BadDrop(Analyzer):
        name = "bad_drop"
        title = "Bad drop"
        sourcetypes = ("acme",)

        def drop(self, con, prefix):
            con.execute("DELETE FROM an_event WHERE analyzer = ?", (self.name,))
            raise RuntimeError("drop failed half way")

    ANALYZER = BadDrop()
''')


def acme(minute, raw="GET /"):
    return {"_time": f"2026-11-26T06:{minute:02d}:00+00:00", "_raw": raw, "sourcetype": "acme:web", "host": "w1",
            "index": "i"}


def pull(case, seed, rows):
    d = Path(case) / "entities" / "seeds" / seed / "raw" / "x__acme_web"
    d.mkdir(parents=True, exist_ok=True)
    (d / "node.json").write_text(json.dumps({"sourcetype": "acme:web"}))
    (d / "part-0001.jsonl").write_text("".join(json.dumps({"result": r}) + "\n" for r in rows))


class KeptOnceTest(unittest.TestCase):
    """Review fixes: an event two pulls kept is read once; a failing hook leaves nothing half written."""
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.case = Path(self.tmp.name, "case")
        self.ed = self.case / "entities"

    def test_overlapping_pulls_count_once_and_repeats_within_a_pull_stay(self):
        pull(self.case, "seed-a", [acme(1), acme(1), acme(2)])
        pull(self.case, "seed-b", [acme(1), acme(2), acme(3)])
        with Plugins(self.tmp.name, count_test=COUNT_PLUGIN.replace('("linux_secure",)', '("acme",)')):
            ms.ingest_legacy(self.ed, log=lambda m: None)
            count = analyzers.get("count_test")
            got = [e["_raw"] + str(e["_time"]) for e in count.events(self.ed)]
            self.assertEqual(len(got), 4)                    # minute 1 twice (one pull logged it twice), 2 and 3 once
            ms.drop(self.ed, "seeds/seed-a")
            self.assertEqual(len(list(count.events(self.ed))), 3)   # seed-b still holds 1, 2 and 3

    def test_a_failing_ingest_keeps_nothing_of_that_pull(self):
        pull(self.case, "seed-a", [acme(1), acme(2), acme(3)])
        with Plugins(self.tmp.name, half_test=HALF_PLUGIN, count_test=COUNT_PLUGIN.replace('("linux_secure",)', '("acme",)')):
            ms.ingest_legacy(self.ed, log=lambda m: None)
            self.assertEqual(list(analyzers.get("half_test").events(self.ed)), [])
            self.assertEqual(len(list(analyzers.get("count_test").events(self.ed))), 3)

    def test_a_failing_drop_stops_naming_the_analyzer_and_keeps_nothing_of_the_run(self):
        # Release 19.1: a drop commits in small batches (a large search never needs a log its size), so a failing
        # analyzer no longer rolls the whole removal back: it stops, names the analyzer, and a rerun finishes it.
        # Nothing of the removed run is left half there in the tables the store knows.
        pull(self.case, "seed-a", [acme(1), acme(2)])
        with Plugins(self.tmp.name, bad_drop=BAD_DROP_PLUGIN):
            ms.ingest_legacy(self.ed, log=lambda m: None)
            with self.assertRaisesRegex(RuntimeError, "bad_drop.*again"):
                ms.drop(self.ed, "seeds/seed-a")
            self.assertEqual(len(list(analyzers.get("bad_drop").events(self.ed))), 0)
            con = sqlite3.connect(ms.path(self.ed))
            try:
                self.assertFalse(con.execute("SELECT count(*) FROM pull_window").fetchone()[0])
            finally:
                con.close()


class StoreLoopTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.case = Path(self.tmp.name, "case")
        self.ev = auth_fixture.build(self.case)
        self.ed = self.case / "entities"

    def test_every_installed_analyzer_ingests_and_a_raising_one_stops_nothing(self):
        with Plugins(self.tmp.name, count_test=COUNT_PLUGIN, boom_test=RAISING_PLUGIN,
                     bad_import="raise ImportError('no such module')\n"):
            found = analyzers.installed()
            self.assertTrue(found["bad_import"].broken)
            ms.ingest_legacy(self.ed, log=lambda m: None)
            count = analyzers.get("count_test")
            n = len(list(count.events(self.ed)))
            auth = analyzers.get("auth")
            summary = auth.analyze(auth.events(self.ed), Path(self.tmp.name), {"title": TITLE, "entities_dir": str(self.ed)})
        self.assertEqual(n, len(self.ev["linux_secure"]))           # read by two seeds' pulls, counted once
        self.assertEqual(summary["logons"], 18)
        con = sqlite3.connect(ms.path(self.ed))
        try:
            sts = {st for (st,) in con.execute("SELECT DISTINCT st FROM an_event WHERE analyzer = 'count_test'")}
        finally:
            con.close()
        self.assertEqual(sts, {"linux_secure"})

    def test_drop_forgets_a_plugins_events(self):
        with Plugins(self.tmp.name, count_test=COUNT_PLUGIN):
            ms.ingest_legacy(self.ed, log=lambda m: None)
            count = analyzers.get("count_test")
            runs = {e["run"] for e in count.events(self.ed)}
            self.assertTrue(runs)
            gone = sorted(runs)[0].rsplit("/raw/", 1)[0]
            ms.drop(self.ed, gone)
            self.assertFalse([e for e in count.events(self.ed) if e["run"].startswith(gone + "/")])

    def test_release4_store_without_the_new_table(self):
        ms.ingest_legacy(self.ed, log=lambda m: None)
        con = sqlite3.connect(ms.path(self.ed))
        con.execute("DROP TABLE IF EXISTS an_event")
        con.commit()
        con.close()
        auth = analyzers.get("auth")
        self.assertEqual(len(list(auth.events(self.ed))), len(list(ms.auth_events(self.ed))))
        out = Path(self.tmp.name, "out")
        run("-m", "voyager.analyzers.run", "auth", str(self.case), "-o", str(out), "--title", TITLE)
        self.assertEqual(_sha(norm_html((out / "auth_report.html").read_text(encoding="utf-8"))), GOLDEN["report"])
        self.assertTrue((out / "auth_facts.json").is_file())

    def test_runner_refuses_unknown_and_broken(self):
        import subprocess
        r = subprocess.run([sys.executable, "-B", "-m", "voyager.analyzers.run", "no_such", str(self.case)],
                           capture_output=True, text=True, cwd=ROOT)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no_such", r.stderr)


class ApiTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.plugins = Plugins(cls.tmp.name, count_test=COUNT_PLUGIN, bad_import="raise ImportError('nope')\n")
        cls.plugins.__enter__()
        from app import create_app
        from app.models import database as _db
        from app.services import session as _sess
        from app.services import workbench as wb
        cls._paths = (_db.DB_PATH, _sess.COOKIE_DIR)
        cls.wb = wb
        cls._inv_root = wb.core.INV_ROOT
        wb.core.INV_ROOT = Path(cls.tmp.name) / "investigations"
        cls.app = create_app(data_dir=cls.tmp.name)
        cls.token = cls.app.config["VOYAGER_TOKEN"]
        d = wb.core.INV_ROOT / "case"
        auth_fixture.build(d)
        (d / "investigation.json").write_text(json.dumps({"slug": "case", "name": "Case"}))
        (d / "entities" / "auth_report.html").write_text("<html></html>")

    @classmethod
    def tearDownClass(cls):
        from app.models import database as _db
        from app.services import session as _sess
        _db.DB_PATH, _sess.COOKIE_DIR = cls._paths
        cls.wb.core.INV_ROOT = cls._inv_root
        cls.plugins.__exit__()
        cls.tmp.cleanup()

    def client(self):
        c = self.app.test_client()
        c.environ_base["HTTP_X_VOYAGER_TOKEN"] = self.token
        return c

    def test_list(self):
        got = {a["name"]: a for a in self.client().get("/api/inv/case/analyzers").get_json()["analyzers"]}
        # Release 12 (J1): the auth and anomalies analyzers collect for the incident report, which tells them
        # with no button; auth's earlier report here stays linked, anomalies left no files and is not listed
        self.assertFalse(got["auth"]["listed"])
        # Release 13 (K1): the incident report is written by every job that changes it: no button, files linked
        self.assertFalse(got["incident"]["listed"])
        self.assertTrue(got["incident"]["automatic"])
        self.assertNotIn("anomalies", got)
        self.assertEqual(got["incident"]["title"], "Incident report")
        self.assertEqual({o["file"]: o["label"] for o in got["count_test"]["outputs"]},
                         {"count_test.json": "Count (test): count_test.json"})
        self.assertIs({o["file"]: o["href"] for o in got["incident"]["outputs"]}["incident_events.xlsx"], False)
        self.assertFalse(got["count_test"]["broken"])
        self.assertTrue(got["bad_import"]["broken"])
        self.assertIn("nope", got["bad_import"]["error"])
        inv = self.wb.get_investigation("case")
        self.assertEqual({a["name"] for a in inv["entities"]["analyzers"]}, set(got))

    def test_page_lists_analyzers(self):
        with mock.patch.object(self.wb.jobs, "_spawn", lambda jd: None):  # opening it may queue the report (L6)
            html = self.client().get("/investigations/case").get_data(as_text=True)
        self.assertNotIn('data-analyzer="incident"', html)
        self.assertNotIn('data-analyzer="auth"', html)
        self.assertIn('data-analyzer="count_test"', html)
        self.assertIn("bad_import", html)

    def test_start(self):
        with mock.patch.object(self.wb.jobs, "_spawn", lambda jd: None):
            for url, name in (("/api/inv/case/analyzers/count_test", "count_test"),
                              ("/api/inv/case/entities/auth", "auth")):
                r = self.client().post(url, json={})
                self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
                jid = r.get_json()["job"]
                job = json.loads((self.wb.core.INV_ROOT / "case" / "jobs" / jid / "job.json").read_text())
                argv = job["steps"][0]["argv"]
                self.assertEqual(argv[1:5], ["-m", "voyager.analyzers.run", name, str(self.wb.core.INV_ROOT / "case")])
            self.assertEqual(self.client().post("/api/inv/case/analyzers/bad_import", json={}).status_code, 400)
            self.assertEqual(self.client().post("/api/inv/case/analyzers/nope", json={}).status_code, 400)


if __name__ == "__main__":
    unittest.main()
