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
