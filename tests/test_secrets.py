"""S2: session cookies encrypted at rest (DB and <host>_latest.json), old dated plaintext copies removed."""
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import cookie_crypt  # noqa: E402
import splunk_export  # noqa: E402
from app.models import database as db  # noqa: E402
from app.services import session as sess  # noqa: E402

SECRET = "splunkd_8000-SECRET-VALUE"


class CookieDbTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="secrets-test-")
        self.patch = mock.patch.object(db, "DB_PATH", os.path.join(self.tmp, "app.db"))
        self.patch.start()
        db.init_db()

    def tearDown(self):
        self.patch.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def raw_values(self):
        con = sqlite3.connect(db.DB_PATH)
        try:
            return [r[0] for r in con.execute("SELECT cookie_value FROM cookies")]
        finally:
            con.close()

    def test_round_trip_and_not_plaintext(self):
        sid = db.Session.create("splunk.example", "u", is_active=True)
        db.Cookie.add_cookies(sid, {"splunkd_8000": SECRET})
        self.assertEqual(db.Cookie.get_for_session(sid), {"splunkd_8000": SECRET})
        db.Cookie.replace_for_session(sid, {"splunkd_8000": SECRET + "2"})
        self.assertEqual(db.Cookie.get_for_session(sid), {"splunkd_8000": SECRET + "2"})
        if os.name == "nt":
            for v in self.raw_values():
                self.assertTrue(v.startswith("dpapi:"))
                self.assertNotIn(SECRET, v)
        # splunk_export reads the same database
        self.assertEqual(splunk_export.cookies_from_db(db.DB_PATH, "splunk.example", quiet=True),
                         f"splunkd_8000={SECRET}2")

    def test_plaintext_row_from_before_still_reads_and_is_encrypted_on_start(self):
        sid = db.Session.create("splunk.example", "u", is_active=True)
        con = sqlite3.connect(db.DB_PATH)
        con.execute("INSERT INTO cookies (session_id, cookie_name, cookie_value) VALUES (?, ?, ?)",
                    (sid, "splunkd_8000", SECRET))
        con.commit()
        con.close()
        self.assertEqual(db.Cookie.get_for_session(sid), {"splunkd_8000": SECRET})
        db.init_db()                    # the next start migrates it
        self.assertEqual(db.Cookie.get_for_session(sid), {"splunkd_8000": SECRET})
        if os.name == "nt":
            self.assertNotIn(SECRET, self.raw_values()[0])


class CookieFileTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="secrets-cookies-")
        self.patch = mock.patch.object(sess, "COOKIE_DIR", self.dir)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_dated_copies_removed_with_log_line(self):
        for n in ("a.example_20240101_120000.json", "a.example_20240102_120000.json"):
            with open(os.path.join(self.dir, n), "w") as f:
                f.write("{}")
        latest = os.path.join(self.dir, "a.example_latest.json")
        with open(latest, "w") as f:
            json.dump({"cookies": {"splunkd_8000": SECRET}}, f)       # plaintext from an earlier version
        with self.assertLogs(sess.logger, "INFO") as cm:
            self.assertEqual(sess.secure_cookie_files(), 2)
        self.assertTrue(any("Removed 2 old plaintext cookie file(s)" in m for m in cm.output))
        self.assertEqual(os.listdir(self.dir), ["a.example_latest.json"])
        if os.name == "nt":
            with open(latest, encoding="utf-8") as f:
                self.assertNotIn(SECRET, f.read())
        self.assertEqual(splunk_export.find_cookies(latest, None, "a.example", quiet=True), f"splunkd_8000={SECRET}")

    def test_latest_json_not_plaintext_and_export_reads_it(self):
        sess.save_cookies_to_file("b.example", {"splunkd_8000": SECRET}, True, "u")
        path = os.path.join(self.dir, "b.example_latest.json")
        with open(path, encoding="utf-8") as f:
            text = f.read()
        if os.name == "nt":
            self.assertTrue(text.startswith(cookie_crypt.PREFIX))
            self.assertNotIn(SECRET, text)
        else:
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.assertEqual(splunk_export.find_cookies(path, None, "b.example", quiet=True), f"splunkd_8000={SECRET}")


if __name__ == "__main__":
    unittest.main()
