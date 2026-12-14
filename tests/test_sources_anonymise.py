"""Q3: the default-deny anonymiser. Nothing from a sample but shape tokens and generic key names may reach a body."""
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from voyager.sources.anonymise import anonymised_body, key_ok, leaks  # noqa: E402
from voyager.sources.shape import Profile  # noqa: E402
from voyager.sources.store import open_sources  # noqa: E402

HOSTILE = ROOT / "tests" / "fixtures" / "sources" / "hostile"
NAMES = {"examplecorp_sec", "examplecorp:fw", "/var/log/examplecorp/fw.log", "fw-examplecorp-01"}
SENSITIVE = ["jdoe", "asmith", "Hunter2Secret", "203.0.113", "198.51.100", "examplecorp", "eyJhbGci", "AKIA",
             "ws-jdoe", "emea", "apac", "operator", "guest", "corp.example", "4624"]


def profile_of(name):
    p, values = Profile(), set()
    for line in (HOSTILE / name).read_text().splitlines():
        for _, v in p.add({"_raw": line, "_time": "2026-12-08T10:00:00Z"}):
            values.add(v)
    return p.to_dict(), values


def body_of(name, extra=frozenset(), splunk_says=None):
    prof, values = profile_of(name)
    return anonymised_body("st-0123456789", prof, splunk_says, values, NAMES, set(extra))


class AnonymiseTest(unittest.TestCase):
    def test_no_fixture_value_in_body(self):
        for f in sorted(HOSTILE.glob("*.log")):
            with self.subTest(fixture=f.name):
                body = body_of(f.name).lower()
                self.assertTrue(body.startswith("<!-- splunktego:st-0123456789 -->"))
                for s in SENSITIVE:
                    self.assertNotIn(s.lower(), body, f"{s} leaked from {f.name}")

    def test_value_shaped_key_dropped(self):
        body = body_of("value_keys.log")
        self.assertIn("`user`", body)
        self.assertIn("`role`", body)
        self.assertNotIn("`admin`", body)
        self.assertNotIn("`operator`", body)
        self.assertIn("<key#1>", body)

    def test_json_data_keys(self):
        body = body_of("json_data_keys.log")
        self.assertIn("`action`", body)
        self.assertIn("<key#", body)
        self.assertNotIn("logins`", body.replace("<key#", ""))   # the data key's child path is replaced whole

    def test_company_key_replaced(self):
        body = body_of("company_keys.log")
        self.assertNotIn("examplecorp", body)
        self.assertIn("`action`", body)
        self.assertEqual(len(set(re.findall(r"<key#\d+>", body))), 2)       # two masked keys (also in samples)

    def test_windows_event_keys(self):
        body = body_of("winevent.log")
        self.assertIn("`Event.EventData.Data[TargetUserName]`", body)
        self.assertIn("<ipv4>", body)

    def test_real_windows_logon_not_blocked(self):
        """A 4624 with Channel Security and SubjectUserName SYSTEM: key words that equal a value are not leaks."""
        body = body_of("winevent_4624.log")
        self.assertIn("`Event.System.Channel`", body)
        self.assertIn("`Event.EventData.Data[SubjectUserName]`", body)

    def test_value_set_on_disk_under_directory(self):
        from voyager.sources.anonymise import ValueSet
        with tempfile.TemporaryDirectory() as d:
            vs = ValueSet(d)
            vs.add("someone")
            self.assertIn("someone", vs)
            self.assertEqual(len(list(Path(d).iterdir())), 1)
            vs.close()
            self.assertEqual(list(Path(d).iterdir()), [])

    def test_key_test(self):
        self.assertTrue(key_ok("src_ip", set(), set()))
        self.assertTrue(key_ok("destinationPort", set(), set()))
        self.assertFalse(key_ok("jdoe_id", set(), set()))
        self.assertTrue(key_ok("jdoe_id", set(), {"jdoe"}))
        self.assertFalse(key_ok("user", {"user"}, set()))            # a key that is also a value
        self.assertFalse(key_ok("192.0.2.1", set(), set()))
        self.assertFalse(key_ok("port123", set(), set()))            # more than 2 digits
        self.assertFalse(key_ok("x" * 41, set(), {"x" * 41}))

    def test_splunk_says_values_not_leaked(self):
        says = {"user": {"count": 3, "distinct_count": 2, "values": '[{"value":"jdoe","count":2}]',
                         "min": "", "max": ""},
                "examplecorp_dept": {"count": 3, "distinct_count": 1, "values": [{"value": "Finance", "count": 3}]}}
        body = body_of("secrets.log", splunk_says=says)
        self.assertNotIn("Splunk says", body)                         # K1: Splunk's extraction is not trusted
        self.assertNotIn("jdoe", body)
        self.assertNotIn("Finance", body)
        self.assertNotIn("examplecorp", body)

    def test_leak_check_blocks(self):
        self.assertEqual(leaks("a `jdoe` b", {"jdoe"}, set()), ["value"])
        self.assertEqual(leaks("a examplecorp:fw b", set(), {"examplecorp:fw"}), ["name"])
        self.assertEqual(leaks("<domain> 443 events json", {"main", "443", "events", "json"}, {"main"}), [])
        # the owner lets a data word through the key test; the sample also has it as a value (a user name usually
        # is): the final check still keeps it out, withholding the lines that hold it (Release 6.1: not the body)
        prof, values = profile_of("json_data_keys.log")
        body = anonymised_body("st-0123456789", prof, None, values | {"jdoe"}, NAMES, {"jdoe", "logins"})
        self.assertNotIn("jdoe", body.lower())
        self.assertIn("withheld (key table", body)
        self.assertIn("`action`", body)

    def test_parser_metrics_not_withheld_for_family_or_template_words(self):
        """Regression: family names ('directory'), text labels ('exception'), fixed levels ('WARN'), and
        template percentages ('100%') in sample values or names must not withhold Parser metrics lines."""
        from voyager import families
        p, values = Profile(), {"directory", "warn", "exception", "100%", "1,000"}
        for i in range(4):
            raw = f"2026-12-14 15:59:0{i},123 [WARN] [com.example.Svc] - directory lookup hitRate=100% count=1,000"
            for _, v in p.add({"_raw": raw, "_time": "2026-12-14T15:59:00Z"}):
                values.add(v)
        prof = p.to_dict()
        families.bind(prof, None)
        prof["signatures"] = {
            "window": "newest 100,000 events of the last 24 hours", "events": 100000,
            "families": {"app": 100000, "directory": 0, "http": 0, "mail": 0, "network": 0, "unix": 0, "windows": 0},
        }
        body = anonymised_body("st-0123456789", prof, None, values, NAMES | {"directory"}, set())
        self.assertIn("Splunk-side signatures over", body)
        self.assertIn("Family: app", body)
        self.assertIn("Readings:", body)
        self.assertIn("| WARN | 4 |", body)
        self.assertNotIn("(withheld)", body)

    def test_withhold_footer_words_never_cause_blocked(self):
        """Regression: _withhold() writes 'them', 'key table', and 'notes' into its footer; having those words in
        sample values must not cause anonymised_body() to raise Blocked."""
        prof, values = profile_of("json_data_keys.log")
        values = values | {"jdoe", "them", "table", "notes"}
        body = anonymised_body("st-0123456789", prof, None, values, NAMES, {"jdoe", "logins"})
        self.assertIn("withheld (key table", body)
        self.assertNotIn("jdoe", body.lower())

    def test_pseudonym_stable(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            sa, sb = open_sources(Path(a)), open_sources(Path(b))
            try:
                p1 = sa.pseudonym("sourcetype", "examplecorp:fw")
                self.assertRegex(p1, r"^st-[0-9a-f]{10}$")
                self.assertEqual(p1, sa.pseudonym("sourcetype", "examplecorp:fw"))
                self.assertRegex(sa.pseudonym("index", "examplecorp_sec"), r"^ix-[0-9a-f]{10}$")
                self.assertNotEqual(p1, sb.pseudonym("sourcetype", "examplecorp:fw"))
                self.assertEqual(sa.name_of(p1), ("sourcetype", "examplecorp:fw"))
                sa.close()
                sa = open_sources(Path(a))                            # the key survives a reopen
                self.assertEqual(p1, sa.pseudonym("sourcetype", "examplecorp:fw"))
            finally:
                sa.close()
                sb.close()


if __name__ == "__main__":
    unittest.main()
