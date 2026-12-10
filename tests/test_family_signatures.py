"""V11: each family's Splunk-side signature, the stats-only search that counts its matches over a stated window, and
the counts in the report's Parser metrics. Every fixture is invented (documentation addresses, example domains)."""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from test_families import FIX, events  # noqa: E402
from voyager import families  # noqa: E402
from voyager.common import spl_quote  # noqa: E402

SHARE = 0.95          # of the fixture events a family's parser reads, its signature selects at least this share


def matches(fam, raw):
    return any(re.search(r, raw) for r in fam.signature)


class SignatureTest(unittest.TestCase):
    def test_every_family_has_a_signature_python_and_splunk_read(self):
        for f in families.FAMILIES:
            with self.subTest(family=f.name):
                self.assertTrue(f.signature)
                for r in f.signature:
                    re.compile(r)
                    self.assertNotIn("(?P<", r)        # named groups: Python and PCRE spell them differently

    def test_signature_selects_what_its_parser_reads(self):
        read, hit, missed = {}, {}, {}
        for p in sorted(FIX.glob("*.log")):
            for e in events(p.name):
                f = families.read(e)[0]
                if f is None:
                    continue
                read[f.name] = read.get(f.name, 0) + 1
                if matches(f, e["_raw"]):
                    hit[f.name] = hit.get(f.name, 0) + 1
                else:
                    missed.setdefault(f.name, []).append(f"{p.name}: {e['_raw'][:80]}")
        self.assertEqual(set(read), {f.name for f in families.FAMILIES})
        for name, n in read.items():
            with self.subTest(family=name):
                self.assertGreaterEqual(hit.get(name, 0) / n, SHARE, missed.get(name, [])[:5])

    def test_an_unrelated_source_matches_no_signature(self):
        for e in events("unrelated.log"):
            for f in families.FAMILIES:
                with self.subTest(family=f.name, raw=e["_raw"]):
                    self.assertFalse(matches(f, e["_raw"]))


class SearchTest(unittest.TestCase):
    def test_stats_only_with_the_window_stated(self):
        # Release 10.1: the newest 100,000 events of the day, so Splunk stops early; over a whole day of a big source
        # the regexes ran for hours and the profiler finished nothing
        spl = families.signature_spl('a"b')
        self.assertTrue(spl.startswith('index=* sourcetype="a\\"b" earliest=-24h latest=now | head 100000 | eval '),
                        spl)
        self.assertRegex(spl, r"\| stats count AS events, ")
        for word in ("| fields", "| table", "_raw AS", "| rex"):
            self.assertNotIn(word, spl)
        for f in families.FAMILIES:
            self.assertIn(f"sum(sig_{f.name}) AS {f.name}", spl)
            for r in f.signature:
                self.assertIn(f"match(_raw, {spl_quote(r)})", spl)
        self.assertEqual(families.SIGNATURE_WINDOW, "newest 100,000 events of the last 24 hours")

    def test_counts_from_the_row(self):
        row = {"events": "1200", **{f.name: "0" for f in families.FAMILIES}, "http": "900"}
        got = families.signature_counts([row])
        self.assertEqual(got["events"], 1200)
        self.assertEqual(got["window"], families.SIGNATURE_WINDOW)
        self.assertEqual(got["families"]["http"], 900)
        self.assertEqual(set(got["families"]), {f.name for f in families.FAMILIES})
        self.assertIsNone(families.signature_counts([]))


if __name__ == "__main__":
    unittest.main()
