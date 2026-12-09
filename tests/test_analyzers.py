"""Stage 6 (P1): the analyzer interface, its registry and the facts shape."""
import json
import sqlite3
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from voyager import analyzers  # noqa: E402
from voyager.analyzers import facts  # noqa: E402
from voyager.analyzers.base import Analyzer  # noqa: E402

PLUGIN = textwrap.dedent('''
    from voyager.analyzers.base import Analyzer

    class Hosts(Analyzer):
        name = "hosts_test"
        title = "Hosts (test)"
        sourcetypes = ("web:access",)
        patterns = (r"\\bFAILED\\b",)
        outputs = ("hosts_test.json",)

        def analyze(self, events, out_dir, options):
            return {"events": sum(1 for _ in events)}

    ANALYZER = Hosts()
''')


class Sel(Analyzer):
    name, title = "sel", "Selector"
    sourcetypes = ("linux_secure", "wineventlog")
    patterns = (r"logon (failed|denied)",)


def ev(st, raw, t="2026-11-26T08:00:00+00:00", **kv):
    return {"_time": t, "_raw": raw, "sourcetype": st, "host": "h1", "index": "x", "source": "s", **kv}


class RegistryTest(unittest.TestCase):
    def test_builtin_and_extra_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "hosts_test.py").write_text(PLUGIN, encoding="utf-8")
            found = analyzers.discover(tmp)
        self.assertIn("hosts_test", found)
        a = found["hosts_test"]
        self.assertFalse(getattr(a, "broken", False))
        self.assertEqual((a.title, a.outputs), ("Hosts (test)", ("hosts_test.json",)))

    def test_a_broken_plugin_is_listed_and_the_others_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "hosts_test.py").write_text(PLUGIN, encoding="utf-8")
            Path(tmp, "bad_one.py").write_text("raise RuntimeError('boom at import')\n", encoding="utf-8")
            Path(tmp, "empty_one.py").write_text("X = 1\n", encoding="utf-8")
            found = analyzers.discover(tmp)
        self.assertIn("hosts_test", found)
        self.assertTrue(found["bad_one"].broken)
        self.assertIn("boom at import", found["bad_one"].error)
        self.assertTrue(found["empty_one"].broken)
        self.assertIn("ANALYZER", found["empty_one"].error)

    def test_an_extra_plugin_cannot_replace_a_builtin(self):
        builtin = sorted(n for n, a in analyzers.discover(None).items() if not getattr(a, "broken", False))
        if not builtin:
            self.skipTest("no built-in analyzer yet")
        name = builtin[0]
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "dup.py").write_text(PLUGIN.replace('"hosts_test"', repr(name)), encoding="utf-8")
            found = analyzers.discover(tmp)
        self.assertFalse(getattr(found[name], "broken", False))
        self.assertTrue(found["dup"].broken)
        self.assertIn("already", found["dup"].error)

    def test_a_missing_extra_path_is_no_error(self):
        found = analyzers.discover(str(ROOT / "no-such-folder"))
        self.assertTrue(all(not getattr(a, "broken", False) for a in found.values()), found)


class SelectorTest(unittest.TestCase):
    def test_sourcetype_and_pattern(self):
        a = Sel()
        self.assertTrue(a.selects(ev("Linux_Secure", "anything")))
        self.assertTrue(a.selects(ev("XmlWinEventLog:Security", "x")))
        self.assertTrue(a.selects(ev("app:log", "user bob logon failed from 10.0.0.1")))
        self.assertFalse(a.selects(ev("app:log", "user bob logged in")))
        self.assertFalse(a.selects(ev("app:log", "")))

    def test_trusted_view(self):
        e = ev("web:access", "GET /", user="bob", src_ip="10.0.0.1")
        self.assertEqual(sorted(analyzers.trusted_view(e, [])), sorted(analyzers.META))
        self.assertEqual(analyzers.trusted_view(e, ["WEB:access"])["user"], "bob")
        self.assertNotIn("user", analyzers.trusted_view(e, ["linux_secure"]))


class StoreTest(unittest.TestCase):
    def test_base_ingest_and_events_in_time_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp, "mapper.db")
            con = sqlite3.connect(db)
            a = Sel()
            a.open(con)
            a.open(con)                                  # idempotent
            self.assertTrue(a.ingest(con, "r1", ev("linux_secure", "late", t="2026-11-26T09:00:00+00:00")))
            self.assertTrue(a.ingest(con, "r1", ev("linux_secure", "early", t="2026-11-26T08:00:00+00:00")))
            self.assertFalse(a.ingest(con, "r1", ev("app:log", "nothing to see")))
            con.commit()
            con.close()
            got = list(a.events(tmp))
        self.assertEqual([e["_raw"] for e in got], ["early", "late"])
        self.assertEqual(got[0]["sourcetype"], "linux_secure")
        self.assertEqual(got[0]["host"], "h1")
        self.assertAlmostEqual(got[0]["_time"], 1795680000.0)

    def test_events_of_a_db_without_the_table(self):
        with tempfile.TemporaryDirectory() as tmp:
            sqlite3.connect(Path(tmp, "mapper.db")).close()
            self.assertEqual(list(Sel().events(tmp)), [])
            self.assertEqual(list(Sel().events(Path(tmp, "nowhere"))), [])


class FactsTest(unittest.TestCase):
    def test_write_and_validate(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = facts.write_facts(tmp, "sel", [{"kind": "account", "id": "bob", "attributes": {"locked": True}}],
                                  [{"source": "ip:10.0.0.1", "target": "account:bob", "kind": "logon-failed",
                                    "first": 1.0, "last": 2.0, "count": 3, "evidence": "auth_events.xlsx#2"}])
            self.assertEqual(p.name, "sel_facts.json")
            doc = json.loads(p.read_text(encoding="utf-8"))
        facts.validate(doc)
        self.assertEqual((doc["version"], doc["analyzer"]), (1, "sel"))

    def test_validate_refuses_a_wrong_shape(self):
        good = {"version": 1, "analyzer": "a", "entities": [{"kind": "k", "id": "i", "attributes": {}}],
                "relations": [{"source": "s", "target": "t", "kind": "k", "first": 0, "last": 0, "count": 1,
                               "evidence": ""}]}
        facts.validate(good)
        for broken in ({**good, "version": 2}, {**good, "entities": [{"kind": "k"}]},
                       {**good, "relations": [{**good["relations"][0], "count": "1"}]}, {"version": 1}):
            with self.assertRaises(ValueError):
                facts.validate(broken)


class SettingsTest(unittest.TestCase):
    def test_analyzer_settings_round_trip(self):
        from unittest import mock
        from voyager import voyager_settings as vs
        with tempfile.TemporaryDirectory() as tmp,                 mock.patch.object(vs, "SETTINGS_PATH", Path(tmp, "settings.json")):
            self.assertEqual((vs.load()["analyzer_path"], vs.load()["field_sourcetypes"]), ("", []))
            vs.save({"analyzer_path": "  D:/inhouse/analyzers ", "field_sourcetypes": ["WinEventLog", " ", "x:y "]})
            got = vs.load()
            self.assertEqual(got["analyzer_path"], "D:/inhouse/analyzers")
            self.assertEqual(got["field_sourcetypes"], ["wineventlog", "x:y"])
            vs.save({"field_sourcetypes": "a:b\nc:d"})
            self.assertEqual(vs.load()["field_sourcetypes"], ["a:b", "c:d"])


if __name__ == "__main__":
    unittest.main()
