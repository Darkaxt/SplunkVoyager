"""Stage 11.8 (Z2, owner 2026-12-11): "We must understand the content of those logs, how they link to the entity and
what do they mean". Events of the key entities are grouped by kind at pull time: the message with its values
replaced, the key entity's place in it kept. Invented values only."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from voyager import kinds  # noqa: E402


class TemplateTest(unittest.TestCase):
    def test_values_are_replaced_and_the_key_is_kept_in_place(self):
        a = kinds.template("sudo: jdoe : TTY=pts/0 ; COMMAND=/usr/bin/curl -s http://198.51.100.77/x0.sh", ["jdoe"])
        b = kinds.template("sudo: JDoe : TTY=pts/3 ; COMMAND=/usr/bin/curl -s http://203.0.113.9/x11.sh", ["jdoe"])
        self.assertEqual(a, b)
        self.assertEqual(a, "sudo: <key> : TTY=pts/<n> ; COMMAND=/usr/bin/curl -s http://<ip>/x<n>.sh")

    def test_a_password_never_reaches_the_kind(self):
        t = kinds.template("GET /login?user=jdoe&password=Zq7mPw2xLk9 HTTP/1.1", ["jdoe"])
        self.assertNotIn("Zq7mPw2xLk9", t)
        self.assertIn("user=<key>", t)

    def test_query_values_and_times_do_not_split_kinds(self):
        a = kinds.template('203.0.113.10 - - [01/Oct/2026:00:05:00 +0000] "GET /portal/home?user=jdoe&s=ab12 '
                           'HTTP/1.1" 200 512', ["jdoe"])
        b = kinds.template('203.0.113.11 - - [02/Oct/2026:13:45:10 +0000] "GET /portal/home?user=jdoe&s=zz '
                           'HTTP/1.1" 200 90', ["jdoe"])
        self.assertEqual(a, b)
        self.assertIn("/portal/home?user=<key>&s=<v>", a)

    def test_other_emails_and_long_hex_are_values(self):
        t = kinds.template("from=<jdoe@corp.example> id=9f86d081884c7d65 status=sent", ["jdoe"])
        self.assertEqual(t, "from=<<key>@corp.example> id=<hex> status=sent")      # the key stays in its address
        self.assertEqual(kinds.template("to=<ann@corp.example>", ["jdoe"]), "to=<<email>>")


if __name__ == "__main__":
    unittest.main()
