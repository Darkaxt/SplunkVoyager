"""S1/S4: the per-install access token and where received cookies are filed."""
import os
import re
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

SPLUNK = "https://splunk.example.com"


class AccessTokenTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        import voyager_settings
        cls.vs = voyager_settings
        cls._orig = voyager_settings.SETTINGS_PATH
        voyager_settings.SETTINGS_PATH = Path(cls.tmp.name) / "settings.json"
        for k in ("SPLUNK_BASE", "SPLUNK_LOCALE", "SPLUNK_APP", "VOYAGER_URL"):
            os.environ.pop(k, None)
        voyager_settings.save({"instances": [{"name": "prod", "base": SPLUNK}]})
        from app.models import database as _db
        from app.services import session as _sess
        cls._paths = (_db.DB_PATH, _sess.COOKIE_DIR)   # create_app(data_dir) points them into the temp dir
        from app import create_app
        cls.create_app = staticmethod(create_app)
        cls.app = create_app(data_dir=cls.tmp.name)
        cls.token = cls.app.config["VOYAGER_TOKEN"]

    @classmethod
    def tearDownClass(cls):
        from app.models import database as _db
        from app.services import session as _sess
        _db.DB_PATH, _sess.COOKIE_DIR = cls._paths
        cls.vs.SETTINGS_PATH = cls._orig
        cls.tmp.cleanup()

    def test_token_made_once_and_kept(self):
        self.assertGreaterEqual(len(self.token), 32)
        self.assertEqual(Path(self.tmp.name, "access_token").read_text(encoding="utf-8"), self.token)
        self.assertEqual(self.create_app(data_dir=self.tmp.name).config["VOYAGER_TOKEN"], self.token)

    def test_no_token_gives_403(self):
        c = self.app.test_client()
        for method, path in (("get", "/api/sessions/active"), ("get", "/api/settings"), ("get", "/api/debug/stacks"),
                             ("post", "/api/inv/x/network/y/map/sql"), ("post", "/api/request_refresh"),
                             ("get", "/voyager.user.js")):
            r = getattr(c, method)(path, json={})
            self.assertEqual(r.status_code, 403, path)
            self.assertIn("access token", r.get_json()["message"])
        r = c.get("/api/settings", headers={"X-Voyager-Token": "wrong"})
        self.assertEqual(r.status_code, 403)
        self.assertIn("Reinstall the userscript", r.get_json()["message"])
        self.assertEqual(c.get("/api/settings", headers={"X-Voyager-Token": self.token}).status_code, 200)

    def test_account_switch_is_not_a_get(self):
        """A cross-site link must not switch the account: the switch is a POST, which needs the token."""
        c = self.app.test_client()
        self.assertEqual(c.get("/set_active_session/1").status_code, 405)
        self.assertEqual(c.post("/set_active_session/1").status_code, 403)
        self.assertEqual(c.post("/set_active_session/1", headers={"X-Voyager-Token": self.token}).status_code, 302)

    def test_page_flow(self):
        c = self.app.test_client()
        page = c.get("/settings")
        self.assertEqual(page.status_code, 200)
        cookie = page.headers.get("Set-Cookie", "")
        self.assertIn(f"voyager_token={self.token}", cookie)
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        self.assertEqual(c.get("/api/settings").status_code, 200)             # the page's fetches carry the cookie
        self.assertEqual(c.get("/api/debug/stacks").status_code, 200)

    def test_userscript_flow(self):
        c = self.app.test_client()
        c.get("/settings")
        js = c.get("/voyager.user.js").get_data(as_text=True)
        got = re.search(r"const accessToken = '([^']+)'", js)
        self.assertEqual(got.group(1), self.token)
        self.assertIn("'X-Voyager-Token': accessToken", js)
        script = self.app.test_client()                                     # the Splunk page: no Voyager cookie
        pre = script.options("/api/receive_cookies", headers={"Origin": SPLUNK, "Access-Control-Request-Method": "POST",
                                                              "Access-Control-Request-Headers": "content-type,x-voyager-token"})
        self.assertEqual(pre.headers.get("Access-Control-Allow-Origin"), SPLUNK)
        self.assertIn("X-Voyager-Token", pre.headers.get("Access-Control-Allow-Headers"))
        body = {"domain": "splunk.example.com", "cookies": {"splunkd_8000": {"value": "x"}}}
        self.assertEqual(script.post("/api/receive_cookies", json=body, headers={"Origin": SPLUNK}).status_code, 403)
        with unittest.mock.patch("app.routes.api.process_cookies", return_value=(None, False, None)):
            r = script.post("/api/receive_cookies", json=body, headers={"Origin": SPLUNK, "X-Voyager-Token": got.group(1)})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.headers.get("Access-Control-Allow-Origin"), SPLUNK)

    def test_cookies_filed_under_the_origin_instance(self):
        c = self.app.test_client()
        tok = {"X-Voyager-Token": self.token}
        body = {"domain": "other-splunk.example.org", "cookies": {"splunkd_8000": {"value": "x"}}}
        with unittest.mock.patch("app.routes.api.process_cookies", return_value=(None, False, None)) as pc:
            r = c.post("/api/receive_cookies", json=body, headers={**tok, "Origin": SPLUNK})
            self.assertEqual(r.status_code, 200)
            self.assertEqual(pc.call_args[0][0], "splunk.example.com")          # not the body's domain
            self.assertEqual(c.post("/api/receive_cookies", json=body, headers=tok).status_code, 403)   # no Origin
            own = {**tok, "Origin": "http://localhost"}                         # same-origin, but not a Splunk instance
            self.assertEqual(c.post("/api/receive_cookies", json=body, headers=own).status_code, 403)
            self.assertEqual(pc.call_count, 1)

    def test_dns_rebinding_still_refused_with_token(self):
        c = self.app.test_client()
        r = c.get("/api/settings", headers={"Host": "evil.example:8080", "X-Voyager-Token": self.token})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(c.get("/settings", headers={"Host": "evil.example"}).status_code, 403)

    def test_non_loopback_needs_token_everywhere(self):
        app = self.create_app(data_dir=self.tmp.name, host="0.0.0.0")
        c = app.test_client()
        self.assertEqual(c.get("/settings").status_code, 403)
        self.assertEqual(c.get("/settings?token=wrong").status_code, 403)
        self.assertEqual(c.get("/api/settings").status_code, 403)
        r = c.get(f"/settings?token={self.token}&x=1")      # sets the cookie, then drops ?token= from the URL
        self.assertEqual(r.status_code, 302)
        self.assertEqual(r.headers["Location"], "/settings?x=1")
        self.assertIn(f"voyager_token={self.token}", r.headers.get("Set-Cookie", ""))
        self.assertEqual(c.get("/settings").status_code, 200)
        self.assertEqual(c.get("/investigations").status_code, 200)
        self.assertEqual(c.get("/api/settings").status_code, 200)
        self.assertEqual(c.get("/static/js/main.js").status_code, 200)


if __name__ == "__main__":
    unittest.main()
