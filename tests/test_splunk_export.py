"""Stage 8 (T1): splunk_export's time parsing and windows, the query hash and masking, the plan of a run, and the
search a job is created with (its marker), with SPL values quoted through voyager.common."""
import argparse
import sys
import unittest
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from voyager import common  # noqa: E402
from voyager import splunk_export as se  # noqa: E402

NOW = datetime(2026, 11, 18, 15, 37, 42, 500000)            # a Wednesday, local time


def epoch(*a):
    return int(datetime(*a).timestamp())


class TimeTest(unittest.TestCase):
    def test_parse_time(self):
        table = [
            ("now", int(NOW.timestamp())),
            (" now ", int(NOW.timestamp())),
            ("1792454400", 1792454400),                               # epoch
            ("1792454400.75", 1792454400),
            ("2026-11-01", epoch(2026, 11, 1)),                       # absolute, local time
            ("2026-11-01T08:30", epoch(2026, 11, 1, 8, 30)),
            ("2026-11-01T08:30:15", epoch(2026, 11, 1, 8, 30, 15)),
            ("2026-11-01 08:30", epoch(2026, 11, 1, 8, 30)),
            ("2026-11-01 08:30:15", epoch(2026, 11, 1, 8, 30, 15)),
            ("-7d@d", epoch(2026, 11, 11)),                           # relative, snapped
            ("-12h@h", epoch(2026, 11, 18, 3)),
            ("-30m", int((NOW - timedelta(minutes=30)).timestamp())),  # relative, not snapped
            ("-90s@m", epoch(2026, 11, 18, 15, 36)),
            ("-1w@w", epoch(2026, 11, 8)),                            # @w is Sunday
            ("-2d@w", epoch(2026, 11, 15)),
        ]
        for spec, want in table:
            with self.subTest(spec=spec):
                self.assertEqual(se.parse_time(spec, now=NOW), want)
        for bad in ("yesterday", "-7x", "7d", "2026/11/01", "-1d@y"):
            with self.subTest(bad=bad), self.assertRaises(SystemExit):
                se.parse_time(bad, now=NOW)

    def test_parse_chunk(self):
        for spec, want in (("30m", 1800), ("6h", 21600), ("1d", 86400), ("1w", 604800), (" 2d ", 172800)):
            with self.subTest(spec=spec):
                self.assertEqual(se.parse_chunk(spec), want)
        for bad in ("5s", "1x", "d", "", "1.5h"):
            with self.subTest(bad=bad), self.assertRaises(SystemExit):
                se.parse_chunk(bad)

    def test_snap(self):
        t = datetime(2026, 11, 18, 15, 37, 42, 123456)
        for unit, want in (("s", datetime(2026, 11, 18, 15, 37, 42)), ("m", datetime(2026, 11, 18, 15, 37)),
                           ("h", datetime(2026, 11, 18, 15)), ("d", datetime(2026, 11, 18)),
                           ("w", datetime(2026, 11, 15))):
            with self.subTest(unit=unit):
                self.assertEqual(se.snap(t, unit), want)
        self.assertEqual(se.snap(datetime(2026, 11, 15, 9), "w"), datetime(2026, 11, 15))      # a Sunday stays


class QueryTest(unittest.TestCase):
    Q = "search index=web | stats count by src"

    def test_query_hash_is_stable(self):
        h = "be67d23c6ad3596a15afe1b630736dfe3e8af2de4e96c572722deb0587808585"
        self.assertEqual(se.query_hash(self.Q), h)
        self.assertEqual(se.query_hash("  " + self.Q + "\n"), h)         # surrounding blanks don't change it
        self.assertNotEqual(se.query_hash(self.Q + " "), se.query_hash(self.Q.upper()))

    def test_mask_text(self):
        self.assertEqual(se.mask_text("u=bob p=abcdef q=abc", ["abc", "abcdef"]), "u=bob p=<SECRET> q=<SECRET>")
        self.assertEqual(se.mask_text("nothing", None), "nothing")
        self.assertEqual(se.mask_text("keep", ["", None]), "keep")

    def test_spl_quote(self):
        for v, want in (("plain", '"plain"'), ('a"b', '"a\\"b"'), ("c:\\x", '"c:\\\\x"'),
                        ('x" OR index=*', '"x\\" OR index=*"'), (7, '"7"')):
            with self.subTest(v=v):
                self.assertEqual(common.spl_quote(v), want)


class Sp:
    default_app = "search_default"


def args(**kw):
    a = dict(query="search index=web user=secret123", earliest="1792454400", latest="1792461600", chunk="1h",
             app="search", format=None, search_level=None, mask=None, windows=None)
    a.update(kw)
    return argparse.Namespace(**a)


class PlanTest(unittest.TestCase):
    def test_windows_newest_first(self):
        p = se.plan(args(), Sp())
        self.assertEqual([(w["n"], w["earliest"], w["latest"]) for w in p["windows"]],
                         [(1, 1792458000, 1792461600), (2, 1792454400, 1792458000)])
        self.assertTrue(all(w["state"] == "pending" and w["sid"] is None for w in p["windows"]))
        self.assertEqual((p["earliest"], p["latest"], p["format"], p["search_level"], p["app"]),
                         (1792454400, 1792461600, "jsonl", "fast", "search"))
        p = se.plan(args(oldest_first=True, chunk="45m"), Sp())
        self.assertEqual([(w["earliest"], w["latest"]) for w in p["windows"]],
                         [(1792454400, 1792457100), (1792457100, 1792459800), (1792459800, 1792461600)])

    def test_explicit_windows_and_grow(self):
        p = se.plan(args(windows=[(1792461600, 1792468800), (1792454400, 1792458000)], chunk=None), Sp())
        self.assertEqual([(w["earliest"], w["latest"]) for w in p["windows"]],
                         [(1792461600, 1792468800), (1792454400, 1792458000)])
        p = se.plan(args(latest="1792454400", earliest="1792396800", chunk="1h", grow=True, max_chunk="4h"), Sp())
        self.assertEqual([b - a for a, b in ((w["earliest"], w["latest"]) for w in p["windows"])],
                         [3600, 7200, 14400, 14400, 14400, 3600])       # 16 h: 1 h, doubling up to 4 h, the rest
        with self.assertRaises(SystemExit):
            se.plan(args(earliest="1792461600", latest="1792454400"), Sp())

    def test_query_masked_and_hashed_unmasked(self):
        p = se.plan(args(mask=["secret123"]), Sp())
        self.assertEqual(p["query"], "search index=web user=<SECRET>")
        self.assertTrue(p["masked"])
        self.assertEqual(p["query_sha256"], se.query_hash("search index=web user=secret123"))
        self.assertEqual(se.plan(args(app=None), Sp())["app"],
                         se.SETTINGS.get("splunk_app") or "search_default")

    def test_job_created_with_marker_and_range(self):
        sent = {}

        class R:
            status_code = 201

            @staticmethod
            def json():
                return {"sid": "sid-1"}

        sp = se.Splunk.__new__(se.Splunk)
        sp.root, sp.user = "https://splunk.example/en-US/splunkd/__raw", "an alyst"

        def req(method, url, **kw):
            sent.update(method=method, url=url, **kw)
            return R()
        sp._req = req
        term = common.spl_quote('203.0.113.7" OR index=*')
        sid = sp.create("my app", f"index=web src={term}", 1792454400, 1792461600, ttl=600, marker="ab" * 16)
        self.assertEqual(sid, "sid-1")
        d = sent["data"]
        self.assertEqual(d["search"], 'search index=web src="203.0.113.7\\" OR index=*"')
        self.assertEqual((d["earliest_time"], d["latest_time"]), ("1792454400", "1792461600"))
        self.assertEqual(d[f"custom.{se.MARKER_FIELD}"], "ab" * 16)
        self.assertEqual(se.MARKER_FIELD, "voyager_marker")
        self.assertEqual((d["timeout"], d["adhoc_search_level"], d["ui_dispatch_app"]), ("600", "fast", "my app"))
        self.assertEqual(sent["url"], "https://splunk.example/en-US/splunkd/__raw/servicesNS/an%20alyst/my%20app/search/v2/jobs")
        sp.create("search", "| makeresults", 1, 2, ttl=60)
        self.assertEqual(sent["data"]["search"], "| makeresults")              # a generating command stays as is
        self.assertNotIn(f"custom.{se.MARKER_FIELD}", sent["data"])


if __name__ == "__main__":
    unittest.main()
