"""Q5: source-reporting settings, DPAPI secrets that never leave the server, and the connection test."""
import base64
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import cookie_crypt  # noqa: E402
from voyager import secret_store as secrets  # noqa: E402

TOKEN = "github_pat_TESTONLY0123456789abcdef"
PROXY_PW = "proxy-Pass-0123456789"


class SecretsTest(unittest.TestCase):
    def test_round_trip(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertFalse(secrets.has_secret(d, "github_token"))
            self.assertIsNone(secrets.get_secret(d, "github_token"))
            secrets.set_secret(d, "github_token", TOKEN)
            self.assertTrue(secrets.has_secret(d, "github_token"))
            self.assertEqual(secrets.get_secret(d, "github_token"), TOKEN)
            raw = json.loads((Path(d) / "secrets.json").read_text())
            self.assertEqual(raw["version"], 1)
            if cookie_crypt.ENCRYPTS:
                self.assertNotIn(TOKEN, json.dumps(raw))
            secrets.clear_secret(d, "github_token")
            self.assertFalse(secrets.has_secret(d, "github_token"))

    def test_unknown_name(self):
        with tempfile.TemporaryDirectory() as d, self.assertRaises(ValueError):
            secrets.set_secret(d, "aws_key", "x")


class FakeGitHub(BaseHTTPRequestHandler):
    """GitHub's GET /repos/{repo}, and a forward proxy: requests with an absolute URL went through the proxy."""
    seen = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        via_proxy = self.path.startswith("http://")
        FakeGitHub.seen.append({"path": self.path, "auth": self.headers.get("Authorization"),
                                "proxy_auth": self.headers.get("Proxy-Authorization")})
        if via_proxy:
            want = "Basic " + base64.b64encode(f"puser:{PROXY_PW}".encode()).decode()
            if self.headers.get("Proxy-Authorization") != want:
                return self.reply(407, {})
        path = "/" + self.path.split("/", 3)[3] if via_proxy else self.path
        if self.headers.get("Authorization") != f"Bearer {TOKEN}":
            return self.reply(401, {"message": "Bad credentials"})
        if path == "/repos/owner/shapes":
            return self.reply(200, {"full_name": "owner/shapes", "private": True, "has_issues": True})
        return self.reply(404, {"message": "Not Found"})

    def reply(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


class SettingsRoutesTest(unittest.TestCase):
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
        cls.wb, cls._inv_root = wb, wb.core.INV_ROOT
        wb.core.INV_ROOT = Path(cls.tmp.name) / "investigations"
        cls.app = create_app(data_dir=cls.tmp.name)
        cls.token = cls.app.config["VOYAGER_TOKEN"]
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeGitHub)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.gh = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        from voyager.sources import github
        cls.github, cls._api = github, github.API

    @classmethod
    def tearDownClass(cls):
        from app.models import database as _db
        from app.services import session as _sess
        cls.srv.shutdown()
        cls.github.API = cls._api
        _db.DB_PATH, _sess.COOKIE_DIR = cls._paths
        cls.vs.SETTINGS_PATH = cls._orig
        cls.wb.core.INV_ROOT = cls._inv_root
        cls.tmp.cleanup()

    def setUp(self):
        self.github.API = self.gh
        self.vs.save({"proxy_url": "", "proxy_user": "", "source_repo": "owner/shapes"})
        for n in ("github_token", "proxy_password"):
            secrets.clear_secret(self.tmp.name, n)
        FakeGitHub.seen.clear()

    def c(self):
        c = self.app.test_client()
        c.environ_base["HTTP_X_VOYAGER_TOKEN"] = self.token
        return c

    def test_secret_never_returned(self):
        c = self.c()
        self.assertEqual(self.app.test_client().post("/api/settings/secret", json={"name": "github_token",
                                                                                    "value": TOKEN}).status_code, 403)
        r = c.post("/api/settings/secret", json={"name": "github_token", "value": TOKEN})
        self.assertEqual(r.status_code, 200)
        r2 = c.post("/api/settings/secret", json={"name": "proxy_password", "value": PROXY_PW})
        s = c.get("/api/settings")
        page = c.get("/settings").get_data(as_text=True)
        for text in (r.get_data(as_text=True), r2.get_data(as_text=True), s.get_data(as_text=True), page):
            self.assertNotIn(TOKEN, text)
            self.assertNotIn(PROXY_PW, text)
        self.assertEqual(s.get_json()["secrets"], {"github_token": True, "proxy_password": True})
        self.assertIn("Source reporting", page)
        self.assertNotIn("reviewed", page)                  # there is no review step: say what posting does
        self.assertIn("every pending report is posted", page)
        self.assertNotIn('id="sr-families"', page)       # parsers are fixed from the metrics, not by the owner
        c.post("/api/settings/secret", json={"name": "github_token", "value": ""})       # empty clears
        self.assertEqual(c.get("/api/settings").get_json()["secrets"]["github_token"], False)
        self.assertEqual(c.post("/api/settings/secret", json={"name": "other", "value": "x"}).status_code, 400)

    def test_settings_values(self):
        s = self.vs.save({"coverage_target": 99, "profile_refresh_days": 0, "posting_enabled": 1,
                          "shape_key_words": " Foo  bar ", "proxy_url": "http://proxy.example:8080"})
        self.assertEqual(s["coverage_target"], 95)
        self.assertEqual(self.vs.save({"coverage_target": 10})["coverage_target"], 50)
        self.assertEqual(s["profile_refresh_days"], 1)
        self.assertIs(s["posting_enabled"], True)
        self.assertEqual(s["shape_key_words"], "foo bar")
        s = self.vs.save({"source_families": " st-0123456789=http junk st-abcdefabcd=nope st-1111111111=windows "})
        self.assertEqual(s["source_families"], "st-0123456789=http st-1111111111=windows")      # L1 bindings
        for bad in ({"source_repo": "not a repo"}, {"proxy_url": "proxy.example:8080"}):
            with self.assertRaises(ValueError):
                self.vs.save(bad)

    def test_connection_direct(self):
        c = self.c()
        r = c.post("/api/sources/test").get_json()
        self.assertFalse(r["ok"])                                                   # no token yet
        secrets.set_secret(self.tmp.name, "github_token", TOKEN)
        r = c.post("/api/sources/test").get_json()
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["status"], 200)
        self.assertEqual(FakeGitHub.seen[-1]["path"], "/repos/owner/shapes")
        self.vs.save({"source_repo": "owner/missing"})
        r = c.post("/api/sources/test").get_json()
        self.assertEqual((r["ok"], r["status"]), (False, 404))
        self.assertNotIn(TOKEN, json.dumps(r))

    def test_connection_through_proxy(self):
        secrets.set_secret(self.tmp.name, "github_token", TOKEN)
        self.github.API = "http://api.github.test"
        self.vs.save({"proxy_url": self.gh, "proxy_user": "puser"})
        r = self.c().post("/api/sources/test").get_json()
        self.assertEqual(r["status"], 407)                                          # no proxy password yet
        self.assertIn("proxy", r["message"].lower())
        secrets.set_secret(self.tmp.name, "proxy_password", PROXY_PW)
        r = self.c().post("/api/sources/test").get_json()
        self.assertTrue(r["ok"], r)
        self.assertEqual(FakeGitHub.seen[-1]["path"], "http://api.github.test/repos/owner/shapes")
        self.assertNotIn(PROXY_PW, json.dumps(r))


if __name__ == "__main__":
    unittest.main()
