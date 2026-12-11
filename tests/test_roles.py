"""Release 14.5 (work order 3, 2026-12-11): each change says the key entity's role in its events, read from where the
key entity sits in each kind of message (the word naming it: user=, from, to, src ...). Generic: the words come from
the raw messages, never from a list of sources. Invented messages."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def kind(sig, n):
    return {"sig": sig, "n": n, "first": 0, "last": 0, "t": 0, "raw": ""}


class RoleTest(unittest.TestCase):
    def test_the_word_that_names_the_key_entity(self):
        from voyager.analyzers.incident import story
        self.assertEqual(story.role("Accepted password for <key> from <ip> port <n>"), "")   # a preposition
        self.assertEqual(story.role("action=login user=<key> src=<ip>"), "user")
        self.assertEqual(story.role('{"client": "<key>", "status": <n>}'), "client")
        self.assertEqual(story.role("<key> GET /index.html <n>"), "")
        self.assertEqual(story.role("session opened for user <key> by <v>"), "user")
        self.assertEqual(story.role("sudo <key> : TTY=<v>"), "")
        self.assertEqual(story.role("session opened for user <key> by <v>"), "user")
        self.assertEqual(story.role("sudo <key> : TTY=<v>"), "")

    def test_a_change_says_the_key_entitys_role(self):
        from voyager.analyzers.incident import story
        i = {"kinds": [kind("action=login user=<key> src=<ip>", 120), kind("action=logout user=<key>", 30),
                       kind("deny src=<key> dst=<ip>", 4), kind("<key> GET /index.html <n>", 2)]}
        self.assertEqual(story.roles_text(i), "the key entity is named as user in 150 events (2 kinds), as src in "
                                              "4 events, and in 2 events by no field")

    def test_no_field_naming_it_says_nothing(self):
        from voyager.analyzers.incident import story
        self.assertEqual(story.roles_text({"kinds": [kind("<key> GET /index.html <n>", 2)]}), "")

    def test_no_kinds_no_role(self):
        from voyager.analyzers.incident import story
        self.assertEqual(story.roles_text({"kinds": False}), "")
        self.assertEqual(story.roles_text({"kinds": {"old": []}}), "")
