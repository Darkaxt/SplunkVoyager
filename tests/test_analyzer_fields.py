"""Stage 6 (P5): analyzers see Splunk's extracted fields only for allowlisted sourcetypes; transform windows count
the events an analyzer's parser read, and the coverage page ranks the rest as unparsed."""
import json
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from voyager import analyzers, mapper_store as ms, voyager_settings  # noqa: E402

PROBE = textwrap.dedent('''
    from voyager.analyzers.base import Analyzer

    class Probe(Analyzer):
        name = "fields_probe"
        title = "Fields probe"
        sourcetypes = ("acme",)
        seen = []

        def ingest(self, con, run, event):
            self.seen.append(dict(event))
            return False

    ANALYZER = Probe()
''')

AUTH_RAW = "Nov 26 07:00:00 apphost1 sshd[1]: Failed password for invalid user admin from 10.9.8.7 port 4242 ssh2"


class Settings:
    def __init__(self, tmp, **values):
        self.path = Path(tmp, "settings.json")
        self.path.write_text(json.dumps(values), encoding="utf-8")

    def __enter__(self):
        self.p = mock.patch.object(voyager_settings, "SETTINGS_PATH", self.path)
        self.p.start()
        analyzers._cache.clear()
        return self

    def __exit__(self, *exc):
        self.p.stop()
        analyzers._cache.clear()


def pull(case, st, rows):
    d = Path(case) / "entities" / "seeds" / "seed-a" / "raw" / f"x__{st.replace(':', '_')}"
    d.mkdir(parents=True, exist_ok=True)
    (d / "node.json").write_text(json.dumps({"sourcetype": st}))
    (d / "part-0001.jsonl").write_text("".join(json.dumps({"result": r}) + "\n" for r in rows))


class TrustedFieldsTest(unittest.TestCase):
    def test_only_listed_sourcetypes_keep_their_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            plugins = Path(tmp, "plugins")
            plugins.mkdir()
            (plugins / "fields_probe.py").write_text(PROBE, encoding="utf-8")
            case = Path(tmp, "case")
            for st in ("acme:listed", "acme:other"):
                pull(case, st, [{"_time": "2026-11-26T06:00:00+00:00", "_raw": "user=jdoe action=x", "sourcetype": st,
                                 "host": "h1", "index": "i", "user": "jdoe", "action": "x"}])
            with Settings(tmp, analyzer_path=str(plugins), field_sourcetypes=["ACME:Listed"]):
                ms.ingest_legacy(case / "entities", log=lambda m: None)
                seen = {e["sourcetype"]: e for e in analyzers.get("fields_probe").seen}
        self.assertEqual(seen["acme:listed"].get("user"), "jdoe")
        self.assertNotIn("user", seen["acme:other"])
        self.assertNotIn("action", seen["acme:other"])
        self.assertEqual(seen["acme:other"]["_raw"], "user=jdoe action=x")
        self.assertEqual(seen["acme:other"]["host"], "h1")


class ParsedCoverageTest(unittest.TestCase):
    def test_transform_window_counts_parsed_and_coverage_ranks_unparsed(self):
        from voyager import transform_job as tj
        from voyager.graph import store as gstore
        from voyager.sources import coverage
        with tempfile.TemporaryDirectory() as tmp, Settings(tmp):
            inv = Path(tmp, "investigations", "case")
            inv.mkdir(parents=True)
            st = gstore.open_store(inv / "graph.db")
            st.set_run_meta("r1.s0.ip.0", {"run": "r1", "step": 0, "transform": "anywhere", "kind": "ip",
                                           "values": ["10.9.8.7"], "spl": 'index=* "10.9.8.7"'})
            sink = tj.GraphSink(st, "r1.s0.ip.0", ["10.9.8.7"], "h")
            sink.begin({"n": 1, "earliest": 0, "latest": 2e9})
            sink.rows([{"_time": "2026-11-26T06:00:00+00:00", "_raw": AUTH_RAW, "sourcetype": "linux_secure",
                        "host": "apphost1", "index": "os"},
                       {"_time": "2026-11-26T06:00:01+00:00", "_raw": "widget 10.9.8.7 spun", "sourcetype": "acme:widget",
                        "host": "w1", "index": "app"}])
            sink.commit({"n": 1, "earliest": 0, "latest": 2e9}, 2)
            st.close()
            import sqlite3
            con = sqlite3.connect(inv / "graph.db")
            try:
                summary = json.loads(con.execute("SELECT summary FROM windows").fetchone()[0])
            finally:
                con.close()
            cov = coverage.coverage(inv.parent)
        self.assertEqual((summary["events"], summary["parsed"], summary["unparsed"]), (2, 1, 1))
        self.assertEqual(summary["parsed_sourcetypes"], {"linux_secure": 1})
        self.assertEqual([u["sourcetype"] for u in cov["unparsed"]], ["acme:widget"])


class SettingsPageTest(unittest.TestCase):
    def test_the_settings_page_edits_the_allowlist_and_the_plugin_folder(self):
        from app import create_app
        from app.models import database as _db
        from app.services import session as _sess
        paths = (_db.DB_PATH, _sess.COOKIE_DIR)
        with tempfile.TemporaryDirectory() as tmp, Settings(tmp, analyzer_path="D:/x/plugins",
                                                            field_sourcetypes=["acme:a", "acme:b"]):
            try:
                app = create_app(data_dir=tmp)
                c = app.test_client()
                c.environ_base["HTTP_X_VOYAGER_TOKEN"] = app.config["VOYAGER_TOKEN"]
                html = c.get("/settings").get_data(as_text=True)
                self.assertIn('id="a-path"', html)
                self.assertIn('value="D:/x/plugins"', html)
                self.assertRegex(html, r'<textarea id="a-fields"[^>]*>acme:a\nacme:b</textarea>')
                r = c.post("/api/settings", json={"field_sourcetypes": "ACME:C\nacme:c\n\nweb:x"})
                self.assertEqual(r.get_json()["field_sourcetypes"], ["acme:c", "web:x"])
            finally:
                _db.DB_PATH, _sess.COOKIE_DIR = paths
        js = (ROOT / "app" / "static" / "js" / "workbench.js").read_text(encoding="utf-8")
        self.assertIn("field_sourcetypes: $('#a-fields').value", js)
        self.assertIn("analyzer_path: $('#a-path').value", js)


if __name__ == "__main__":
    unittest.main()
