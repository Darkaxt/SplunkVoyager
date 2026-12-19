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

    def test_app_signature_ignores_quoted_kv_values_and_keeps_real_levels(self):
        app = families.get("app")
        quoted_kv = (
            'id="00112233445566778899aabbccddeeff",updated="2026-12-18 10:00:00",'
            'payload="sync completed with error retry and info trace",state="ready",'
            'topic="corp.notice.events",queue="default"',
            'id="11223344556677889900aabbccddeeff",updated="2026-12-18 10:00:00",'
            'name="critical warning check",topic="corp.debug.bus",payload="no fatal issues"',
        )
        for raw in quoted_kv:
            with self.subTest(kind="negative", raw=raw):
                self.assertFalse(matches(app, raw))

        real_levels = (
            "2026-12-18 10:00:00 [ERROR] corp.worker failed to connect to 192.0.2.10",
            "ERROR:corp.service:connection refused from 198.51.100.5",
            "2026-12-18T10:00:00Z INFO corp.api request handled",
            'ts=2026-12-18T10:00:00Z host=app1.example.com level=INFO msg="started"',
            "ts=2026-12-18T10:00:00Z severity: warning component=corp.jobs",
            '{"ts":"2026-12-18T10:00:00Z","level":"info","msg":"started"}',
        )
        for raw in real_levels:
            with self.subTest(kind="positive", raw=raw):
                self.assertTrue(matches(app, raw))

    def test_windows_signature_excludes_non_windows_endpoint_xml(self):
        win = families.get("windows")
        non_win = (
            'Relay 17 corp.example 192.0.2.15 1 2026-04-03T08:12:34Z audit.example corp - - '
            '[audit site="west" seq="73"] <?xml version="1.0"?> '
            '<Audit><MachineInfo><MachineName>node01.example</MachineName><IPAddress>192.0.2.41</IPAddress>'
            '<OSName>Linux</OSName><UserName></UserName></MachineInfo>'
            '<Agent ProductName="Endpoint Agent" ProductVersion="1.0" ProductFamily="SEC">'
            '<StatusEvent><EventID>1346</EventID><Severity>2</Severity></StatusEvent></Agent></Audit>'
        )
        win_endpoint = non_win.replace("<OSName>Linux</OSName>", "<OSName>Windows Server 2022</OSName>")
        native_xml = (
            '<Event><System><EventID>4624</EventID><Computer>srv01.corp.example</Computer></System>'
            '<EventData><Data Name="TargetUserName">corp-reader</Data></EventData></Event>'
        )
        self.assertFalse(matches(win, non_win))
        self.assertTrue(matches(win, win_endpoint))
        self.assertTrue(matches(win, native_xml))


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
