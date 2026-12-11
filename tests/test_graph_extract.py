"""G4: facts from raw events with the generic extractor."""
import sys
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from voyager.graph.extract import facts_from_event, summarize  # noqa: E402

SEED = ("ip", "198.51.100.23")


def ev(raw, st="fw"):
    return {"_time": "1700000000", "_raw": raw, "index": "main", "sourcetype": st, "host": "fw-01"}


class ExtractTest(unittest.TestCase):
    def test_seen_with_from_seed(self):
        facts = facts_from_event(ev("deny src=198.51.100.23 dst=203.0.113.9 user=jdoe"), [SEED])
        seen = {(f.src, f.dst) for f in facts if f.rel == "seen-with"}
        self.assertIn((SEED, ("ip", "203.0.113.9")), seen)
        self.assertIn((SEED, ("account", "jdoe")), seen)
        self.assertIn((SEED, ("host", "fw-01")), seen)
        self.assertNotIn((SEED, SEED), seen)
        f = facts[0]
        self.assertEqual((f.count, f.first, f.last, f.index, f.sourcetype, f.parser, f.parser_version),
                         (1, 1700000000.0, 1700000000.0, "main", "fw", "generic", "1"))
        # no seed in the event: no seen-with facts
        self.assertFalse([f for f in facts_from_event(ev("src=203.0.113.9 user=jdoe"), [SEED]) if f.rel == "seen-with"])

    def test_two_seeds_one_pair(self):
        """Two seeds in one event (a machine's group of values) give their seen-with pair once, not both ways."""
        other = ("ip", "203.0.113.9")
        facts = facts_from_event(ev("deny src=198.51.100.23 dst=203.0.113.9"), [SEED, other])
        pairs = [frozenset((f.src, f.dst)) for f in facts if f.rel == "seen-with"]
        self.assertEqual(pairs.count(frozenset((SEED, other))), 1)
        self.assertEqual(len(pairs), len(set(pairs)))

    def test_structural_url_and_email(self):
        facts = facts_from_event(ev("GET https://CB.Attacker.example/x?a=1 from alice@Example.com"), [])
        rels = {(f.src, f.rel, f.dst) for f in facts}
        self.assertIn((("url", "https://cb.attacker.example/x?a=1"), "on-host", ("domain", "cb.attacker.example")), rels)
        self.assertIn((("email", "alice@example.com"), "in-domain", ("domain", "example.com")), rels)
        ip = facts_from_event(ev("GET http://198.51.100.23:8080/p"), [])
        self.assertIn((("url", "http://198.51.100.23:8080/p"), "on-host", SEED), {(f.src, f.rel, f.dst) for f in ip})

    def test_excerpt_redacted_and_short(self):
        raw = "login 198.51.100.23 user=jdoe password=Hunter2Secret " + "x" * 600
        facts = facts_from_event(ev(raw), [SEED])
        self.assertTrue(facts)
        for f in facts:
            self.assertNotIn("Hunter2Secret", f.excerpt)
            self.assertLessEqual(len(f.excerpt), 240)

    def test_auth_header_credential_redacted_not_its_scheme(self):
        # field digest, 2026-12-10: "Authorization: Basic <credential>" redacted the word Basic only
        from voyager.pivot_graph import redact
        cred = "dXNlcjpwYXNzd29yZDEyMzQ1Njc4OTA="
        out = redact(f"curl -H 'Authorization: Basic {cred}' https://example.com/")
        self.assertNotIn(cred, out)
        self.assertIn("Authorization: Basic REDACTED", out)

    def test_command_line_password_redacted_not_its_user(self):
        # field digest v9, 2026-12-10: curl --ntlm -u DOMAIN\user:password kept the password
        from voyager.pivot_graph import redact
        out = redact("curl -s --ntlm -u CORP\\jdoe:Winter2026@x -H Host: example.org https://example.org/")
        self.assertNotIn("Winter2026", out)
        self.assertIn("-u CORP\\jdoe:REDACTED -H", out)
        self.assertNotIn("S3cretPass1", redact("curl --user=jdoe:S3cretPass1 https://example.org/"))
        self.assertIn("-u 1000:1000", redact("docker run -u 1000:1000 img"))
        self.assertIn("-u, jdoe:REDACTED,", redact("curl, -s, -u, jdoe:S3cretPass1, https://example.org/"))

    def test_prose_about_a_user_names_no_account(self):
        # field digest v15: "the user has", "user and", "user files" in a chat body became accounts has, and, files;
        # a step's link then read "both hold has"
        from voyager.pivot_graph import extract
        got = extract('{"content":"the user has two files; ask the user and the user profile"}')
        self.assertEqual({v for t, v in got if t == "account"}, set())
        self.assertIn(("account", "jdoe"), extract("ftp: USER jdoe"))            # the FTP command still names one
        self.assertIn(("account", "jdoe"), extract("login=jdoe from 203.0.113.9"))
        # sshd and PAM write the keyword in lower case
        ssh = extract("sshd[2211]: Failed password for invalid user admin from 203.0.113.9 port 40001 ssh2")
        self.assertEqual({v for t, v in ssh if t == "account"}, {"admin"})
        self.assertIn(("account", "root"), extract("sshd[1]: Invalid user root from 203.0.113.9"))
        self.assertIn(("account", "jdoe"), extract("pam_unix(sshd:session): session opened for user jdoe by (uid=0)"))

    def test_a_prose_word_after_the_keyword_is_no_account(self):
        # field digest 2026-12-11: accounts "and" and "message" in a key entity's list
        from voyager.pivot_graph import extract
        for raw in ("notification queued for user message delivery", "THE USER AND GROUP TABLES WERE SYNCED",
                    "prompt login: and then password", "audit for user with no profile", "account: was locked"):
            self.assertEqual({v for t, v in extract(raw) if t == "account"}, set(), raw)
        self.assertIn(("account", "admin"), extract("Failed password for user admin from 203.0.113.9"))

    def test_an_escaped_path_names_no_host(self):
        # field digest v15: JSON-escaped paths (a\\b\\c, C:\\Windows\\x, \\n\\) became hosts b, windows, n
        from voyager.pivot_graph import extract
        got = extract(r'{"cmd":"type C:\\Windows\\win.ini & dir a\\nt\\x\\10\\y","user":"\\\\\\\\"}')
        self.assertEqual({v for t, v in got if t in ("host", "account")}, set())
        self.assertIn(("host", "fs-01"), extract(r"copy \\fs-01\share\a.txt"))
        self.assertIn(("host", "fs-01"), extract(r'{"path":"\\\\fs-01\\share\\a.txt"}'))   # a UNC path in JSON
        # field digest v21: escaped newlines starting a value (\\n\\n) were host n; a share path has as many
        # backslashes after its host as one level of escaping gives, \\host\ or \\\\host\\, never \\host\\
        got = extract(r'{"messages":[{"content":"\\n\\n## Plan\\r\\n\\t\\tstep"}]}')
        self.assertEqual({v for t, v in got if t == "host"}, set())

    def test_generic_counts_as_unparsed(self):
        s = summarize(Counter({"fw": 3, "px": 2}), 0)
        self.assertEqual(s["events"], 5)
        self.assertEqual(s["parsed"], 0)
        self.assertEqual(s["unparsed"], 5)
        self.assertEqual(s["sourcetypes"], {"fw": 3, "px": 2})
        facts = facts_from_event(ev("src=198.51.100.23"), [SEED])
        self.assertTrue(all(f.parser == "generic" for f in facts))


if __name__ == "__main__":
    unittest.main()
