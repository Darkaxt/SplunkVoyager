"""T2: Settings shows the session bridge's state: which userscript posted from which instance, whether it is the
current version with the current instance list, how it reads cookies, and whether a keep-alive tab posts."""
import json
import os
import re
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.services import bridge  # noqa: E402

A, B = "https://splunk.example.com", "https://siem.example.org:8000"
NOW = 1_000_000.0


def script(matches=(A, B), version=None, api="gm"):
    return {"version": version or bridge.USERSCRIPT_VERSION, "matches": list(matches), "cookie_api": api}


class BridgeStateTest(unittest.TestCase):
    def setUp(self):
        bridge.reset()

    def inst(self, st, origin):
        return next(i for i in st["instances"] if i["origin"] == origin)

    def test_current_script_is_connected_and_ok(self):
        bridge.seen(A, script(), keepalive=False, now=NOW)
        st = bridge.state([A, B], now=NOW + 10)
        a = self.inst(st, A)
        self.assertEqual((a["connected"], a["version"], a["version_ok"], a["matches_ok"], a["cookie_api"]),
                         (True, bridge.USERSCRIPT_VERSION, True, True, "gm"))
        self.assertEqual(st["script_version"], bridge.USERSCRIPT_VERSION)
        self.assertFalse(st["reinstall"])

    def test_an_older_script_that_delivers_the_session_needs_no_reinstall(self):
        """Owner (2026-12-09): the script only has to deliver the session; an older version is information only."""
        for script_block in (None, script(version="0.6"), {"version": "0.6", "matches": [A]}):
            with self.subTest(script=script_block):
                bridge.reset()
                bridge.seen(A, script_block, keepalive=False, now=NOW)
                st = bridge.state([A], now=NOW)
                a = self.inst(st, A)
                self.assertFalse(a["version_ok"])
                self.assertTrue(a["matches_ok"])
                self.assertFalse(st["reinstall"])
                self.assertTrue(st["update_available"])
        bridge.reset()
        bridge.seen(A, script(), keepalive=False, now=NOW)
        self.assertFalse(bridge.state([A, B], now=NOW)["update_available"])

    def test_a_changed_instance_list_asks_for_a_reinstall(self):
        bridge.seen(A, script(matches=[A]), keepalive=False, now=NOW)
        st = bridge.state([A, B], now=NOW)
        self.assertFalse(self.inst(st, A)["matches_ok"])       # the script does not run on B: B gets no session
        self.assertTrue(st["reinstall"])
        bridge.seen(A, script(matches=[A, B, "https://removed.example.net"]), keepalive=False, now=NOW)
        st = bridge.state([A, B], now=NOW)
        self.assertTrue(self.inst(st, A)["matches_ok"])        # an extra, removed instance costs no session
        self.assertFalse(st["reinstall"])
        # the script's @match patterns may carry the "/*" suffix and any case
        bridge.seen(A, script(matches=[A.upper() + "/*", B + "/*"]), keepalive=False, now=NOW)
        self.assertTrue(self.inst(bridge.state([A, B], now=NOW), A)["matches_ok"])

    def test_never_seen_and_stale_are_not_connected(self):
        bridge.seen(A, script(), keepalive=False, now=NOW)
        st = bridge.state([A, B], now=NOW + 91)
        self.assertFalse(self.inst(st, A)["connected"])
        self.assertFalse(self.inst(st, B)["connected"])
        self.assertIsNone(self.inst(st, B)["last_seen"])
        self.assertFalse(st["reinstall"])            # nothing seen from B: nothing to reinstall yet

    def test_keepalive_open_follows_recent_keepalive_posts(self):
        self.assertFalse(bridge.keepalive_open(now=NOW))
        bridge.seen(A, script(), keepalive=False, now=NOW)
        self.assertFalse(bridge.keepalive_open(now=NOW))
        bridge.seen(B, script(), keepalive=True, now=NOW)
        self.assertTrue(bridge.keepalive_open(now=NOW + 89))
        self.assertTrue(self.inst(bridge.state([A, B], now=NOW), B)["keepalive"])
        bridge.seen(B, script(), keepalive=False, now=NOW + 30)   # an ordinary tab of the same instance
        self.assertTrue(bridge.keepalive_open(now=NOW + 89))
        self.assertFalse(bridge.keepalive_open(now=NOW + 91))

    def test_a_malformed_script_block_never_errors(self):
        for bad in ("x", 3, {"version": 7, "matches": "nope", "cookie_api": "<b>"}, {"matches": [1, None]}):
            with self.subTest(bad=bad):
                bridge.seen(A, bad, keepalive=False, now=NOW)
                a = self.inst(bridge.state([A], now=NOW), A)
                self.assertFalse(a["version_ok"])
                self.assertIn(a["cookie_api"], (None, "gm", "gm-no-httponly", "document"))

    def test_template_version_is_the_servers(self):
        tmpl = (ROOT / "app" / "static" / "voyager.user.js.tmpl").read_text(encoding="utf-8")
        self.assertEqual(re.search(r"// @version\s+(\S+)", tmpl).group(1), bridge.USERSCRIPT_VERSION)
        # Release 18.6: keep-alive survives SSO & Splunk Web redirects via window.name + query + clickable toggle
        self.assertIn("splunkvoyager-keepalive", tmpl)
        self.assertIn("voyager_keepalive=1", tmpl)
        self.assertIn("hashchange", tmpl)

    def test_bridge_state_includes_keepalive_url(self):
        st = bridge.state([A, B], now=NOW)
        for inst in st["instances"]:
            self.assertIn("keepalive_url", inst)
            self.assertIn("voyager_keepalive=1", inst["keepalive_url"])
            self.assertTrue(inst["keepalive_url"].startswith(inst["origin"] + "/"))


class BridgeRoutesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        import voyager_settings
        cls.vs = voyager_settings
        cls._orig = voyager_settings.SETTINGS_PATH
        voyager_settings.SETTINGS_PATH = Path(cls.tmp.name) / "settings.json"
        for k in ("SPLUNK_BASE", "SPLUNK_LOCALE", "SPLUNK_APP", "VOYAGER_URL"):
            os.environ.pop(k, None)
        voyager_settings.save({"instances": [{"name": "prod", "base": A}, {"name": "dev", "base": B}]})
        from app.models import database as _db
        from app.services import session as _sess
        cls._paths = (_db.DB_PATH, _sess.COOKIE_DIR)
        from app import create_app
        cls.app = create_app(data_dir=cls.tmp.name)
        cls.tok = {"X-Voyager-Token": cls.app.config["VOYAGER_TOKEN"]}

    @classmethod
    def tearDownClass(cls):
        from app.models import database as _db
        from app.services import session as _sess
        _db.DB_PATH, _sess.COOKIE_DIR = cls._paths
        cls.vs.SETTINGS_PATH = cls._orig
        cls.tmp.cleanup()

    def setUp(self):
        bridge.reset()

    def post(self, body, origin=A):
        with unittest.mock.patch("app.routes.api.process_cookies", return_value=(None, False, None)) as pc:
            r = self.app.test_client().post("/api/receive_cookies", json=body, headers={**self.tok, "Origin": origin})
        return r, pc

    def settings_bridge(self):
        r = self.app.test_client().get("/api/settings", headers=self.tok)
        self.assertEqual(r.status_code, 200)
        return {i["origin"]: i for i in r.get_json()["bridge"]["instances"]}, r.get_json()["bridge"]

    def test_a_current_script_post_shows_on_settings(self):
        r, pc = self.post({"cookies": {"splunkd_8000": {"value": "x"}}, "script": script()})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(pc.call_count, 1)
        inst, st = self.settings_bridge()
        self.assertTrue(inst[A]["connected"] and inst[A]["version_ok"] and inst[A]["matches_ok"])
        self.assertFalse(inst[B]["connected"])
        self.assertFalse(st["reinstall"])

    def test_an_old_script_post_still_stores_cookies(self):
        r, pc = self.post({"cookies": {"splunkd_8000": {"value": "x"}}, "keepalive": True})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(pc.call_count, 1)                      # cookies accepted as before
        inst, st = self.settings_bridge()
        self.assertIsNone(inst[A]["version"])
        self.assertFalse(st["reinstall"])
        self.assertTrue(st["update_available"])
        self.assertTrue(bridge.keepalive_open())

    def test_a_refused_origin_is_not_recorded(self):
        r, pc = self.post({"cookies": {"splunkd_8000": {"value": "x"}}, "script": script()},
                          origin="https://other.example.net")
        self.assertEqual(r.status_code, 403)
        self.assertEqual(pc.call_count, 0)                      # no cookie of an unconfigured origin is kept
        inst, st = self.settings_bridge()
        self.assertNotIn("https://other.example.net", inst)
        self.assertFalse(any(i["connected"] for i in inst.values()))
        # review I2: a script still running on a replaced instance can only be fixed by reinstalling it
        self.assertTrue(st["reinstall"])

    def test_a_refused_preflight_asks_for_a_reinstall(self):
        """In a browser the userscript's fetch sends a preflight first, which the origin guard refuses."""
        c = self.app.test_client()
        c.post("/api/settings", headers={"Origin": "https://other.example.net", **self.tok}, json={})
        self.assertFalse(self.settings_bridge()[1]["reinstall"])          # another path: no hint
        r = c.options("/api/receive_cookies", headers={"Origin": "https://other.example.net",
                                                       "Access-Control-Request-Method": "POST",
                                                       "Access-Control-Request-Headers": "content-type,x-voyager-token"})
        self.assertNotIn("Access-Control-Allow-Origin", r.headers)
        self.assertTrue(self.settings_bridge()[1]["reinstall"])

    def test_keepalive_of_one_instance(self):
        self.post({"cookies": {"splunkd_8000": {"value": "x"}}, "script": script(), "keepalive": True})
        self.assertTrue(bridge.keepalive_open(A))
        self.assertFalse(bridge.keepalive_open(B))
        self.assertTrue(bridge.keepalive_open())                # instance not known: any keep-alive tab counts

    def test_the_served_script_reports_the_configured_instances(self):
        c = self.app.test_client()
        c.get("/settings")
        js = c.get("/voyager.user.js").get_data(as_text=True)
        got = json.loads(re.search(r"const SCRIPT = (\{.*\});", js).group(1))
        self.assertEqual(got, {"version": bridge.USERSCRIPT_VERSION, "matches": [A, B]})
        self.assertIn("script: { ...SCRIPT, cookie_api: cookieApi }", js)


if __name__ == "__main__":
    unittest.main()
