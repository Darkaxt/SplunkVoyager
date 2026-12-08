"""G2/G6: the transform and machine registry."""
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from test_sinks import HOSTILE  # noqa: E402
from voyager import transforms  # noqa: E402

QUOTED = re.compile(r'"(?:[^"\\]|\\.)*"')


class TransformsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.reg = transforms.load(self.tmp.name)       # an empty in-house folder: built-ins only

    def test_builtins_by_kind(self):
        self.assertEqual(self.reg.errors, [])
        ip = self.reg.for_kind("ip")
        self.assertEqual([t["name"] for t in ip["transforms"]], ["anywhere"])
        self.assertEqual([m["name"] for m in ip["machines"]], ["two-hops"])
        self.assertEqual({t["name"] for t in self.reg.for_kind("host")["transforms"]}, {"anywhere", "same-host"})
        self.assertEqual(self.reg.spl("same-host", "host", ["ws-01"]), 'index=* host="ws-01"')
        self.assertEqual(self.reg.spl("anywhere", "ip", ["198.51.100.23"]), 'index=* "198.51.100.23"')
        self.assertEqual(self.reg.spl("same-host", "host", ["a", "b"]), 'index=* (host="a" OR host="b")')
        m = self.reg.machine("two-hops")
        self.assertEqual((m["depth"], [s["transform"] for s in m["steps"]]), (2, ["anywhere", "anywhere"]))
        self.assertEqual(m["steps"][1]["kinds"], ["ip", "host", "account"])

    def test_hostile_value_one_term(self):
        for v in HOSTILE:
            for name, kind in (("anywhere", "url"), ("same-host", "host")):
                spl = self.reg.spl(name, kind, [v])
                rest = QUOTED.sub("", spl)
                self.assertNotIn("|", rest, (v, spl))
                self.assertNotIn("[", rest, (v, spl))
                self.assertTrue(rest.startswith("index=* "), (v, spl))
                self.assertRegex(rest[len("index=* "):], r'^(\(( OR )*\)|host=)?$', (v, spl))

    def test_unknown_refused(self):
        with self.assertRaises(KeyError):
            self.reg.spl("nope", "ip", ["x"])
        with self.assertRaises(KeyError):
            self.reg.spl("same-host", "ip", ["198.51.100.23"])
        with self.assertRaises(KeyError):
            self.reg.machine("nope")

    def test_inhouse_folder_overrides(self):
        d = Path(self.tmp.name)
        (d / "ours.json").write_text(json.dumps({
            "transforms": [{"name": "anywhere", "label": "Proxy only", "kinds": ["*"], "spl": "index=proxy {terms}"},
                           {"name": "vpn-user", "kinds": ["account"], "spl": "index=vpn {field:user}"},
                           {"name": "bad", "kinds": ["planet"], "spl": "index=x {terms}"},
                           {"name": "ignores", "kinds": ["ip"], "spl": "index=x"}],
            "machines": [{"name": "broken", "kinds": ["*"], "steps": [{"transform": "missing", "kinds": ["*"]}]}],
        }), encoding="utf-8")
        (d / "junk.json").write_text("{not json", encoding="utf-8")
        reg = transforms.load(self.tmp.name)
        self.assertEqual(reg.spl("anywhere", "ip", ["198.51.100.23"]), 'index=proxy "198.51.100.23"')
        self.assertEqual(reg.spl("vpn-user", "account", ["jdoe"]), 'index=vpn user="jdoe"')
        self.assertNotIn("bad", reg.transforms)
        self.assertNotIn("ignores", reg.transforms)
        self.assertNotIn("broken", reg.machines)
        self.assertEqual(len(reg.errors), 4, reg.errors)
        self.assertIn("two-hops", reg.machines)         # built-ins the folder doesn't override stay


if __name__ == "__main__":
    unittest.main()
