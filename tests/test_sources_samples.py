"""Stage 9 (K1-K7): shape reports that can be parsed. Masked samples, line templates, parse coverage, structural keys."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tests.test_sources_anonymise import NAMES, SENSITIVE, body_of, profile_of  # noqa: E402
from voyager.sources.anonymise import anonymised_body  # noqa: E402
from voyager.sources.shape import Profile  # noqa: E402
from voyager.sources.store import open_sources, shape_hash  # noqa: E402


def profile_lines(lines):
    p, values = Profile(), set()
    for line in lines:
        for _, v in p.add({"_raw": line, "_time": "2026-12-08T10:00:00Z"}):
            values.add(v)
    return p.to_dict(), values


def section(body, title):
    """The text of one `### title` section of a body."""
    part = body.split(f"### {title}\n", 1)
    return part[1].split("\n### ", 1)[0] if len(part) == 2 else ""


class SamplesTest(unittest.TestCase):
    def test_kv_sample_keeps_keys_and_masks_values(self):                      # K3
        samples = section(body_of("secrets.log"), "Samples")
        self.assertIn("user=<word> password=<text:9-32> action=<word> src=<ipv4>", samples)

    def test_json_sample_keeps_quoted_keys(self):                             # K3
        samples = section(body_of("json_data_keys.log"), "Samples")
        self.assertIn('"action": "<word>"}', samples)
        self.assertIn('"<key', samples)                                        # the data keys stay masked

    def test_freetext_template_keeps_generic_words(self):                     # K4
        templates = section(body_of("freetext.log"), "Line templates")
        self.assertIn("1\tLogin failed for <words> from <ipv4> with password <text>", templates)

    def test_whole_event_in_sample(self):                                     # K3: every line of an event
        prof, values = profile_lines(["first line status=ok\nnext line code=7"])
        body = anonymised_body("st-0123456789", prof, None, values, NAMES, set())
        self.assertIn("line status=<word>\nnext line code=<int:1>", section(body, "Samples"))

    def test_structural_key_needs_enough_events(self):                         # K2
        lines = [f"zorbleflux={i} action=allow" + (" quuxbar=1" if i < 2 else "") for i in range(20)]
        prof, values = profile_lines(lines)
        body = anonymised_body("st-0123456789", prof, None, values, NAMES, set())
        self.assertIn("`zorbleflux`", body)
        self.assertIn("zorbleflux=<int:", section(body, "Samples"))
        self.assertNotIn("quuxbar", body)

    def test_structural_key_never_a_value(self):                               # K2: no piece of it is a value
        lines = [f"zorbleflux={i} owner=zorbleflux" for i in range(20)]
        prof, values = profile_lines(lines)
        body = anonymised_body("st-0123456789", prof, None, values, NAMES, set())
        self.assertNotIn("zorbleflux", body)

    def test_body_stays_under_github_limit(self):                           # a stated criterion, not a count cap
        prof, values = profile_lines(["user=a action=b " + "1.5 " * 5000] * 5)
        body = anonymised_body("st-0123456789", prof, None, values, NAMES, set())
        self.assertLessEqual(len(body), 65536)
        self.assertNotIn("Sample 1 not shown", body)
        self.assertIn("Sample 2 not shown: with its", body)
        self.assertIn("1 more templates (5 events) not shown", body)

    def test_masked_words_joined(self):                                    # K3 sample, K4 template
        prof, values = profile_lines(["user=jdoe action=allow went very badly wrong"])
        body = anonymised_body("st-0123456789", prof, None, values, NAMES, set())
        self.assertIn("user=<word> action=<word> <words:4>", section(body, "Samples"))
        self.assertIn("1	user=<words> action=<words> <words>", section(body, "Line templates"))

    def test_one_event_cannot_make_a_key_structural(self):                  # review 1: events, not occurrences
        prof, values = profile_lines([json.dumps({"rows": [{"zarqcorp": i} for i in range(12)]})])
        body = anonymised_body("st-0123456789", prof, None, values, NAMES, set())
        self.assertNotIn("zarqcorp", body)

    def test_angle_brackets_in_free_text_are_not_keys(self):                # review 3: K6
        prof, _ = profile_lines(["mail from John <jkowalski@zarq.example> rejected"])
        self.assertNotIn("jkowalski", json.dumps([prof["samples"], prof["templates"]]))

    def test_words_with_digits_masked(self):                                # review 5: host names in free text
        prof, values = profile_lines(["connect to web01 from proxy02 failed"])
        body = anonymised_body("st-0123456789", prof, None, values, NAMES, set())
        self.assertNotIn("web01", body)
        self.assertNotIn("proxy02", body)

    def test_large_json_sample_checked_quickly(self):                        # review 4: laptops
        import time
        lines = [json.dumps({f"field{i}": f"val-{i}-x" for i in range(1500)}, separators=(",", ":"))] * 5
        prof, values = profile_lines(lines)
        t = time.perf_counter()
        anonymised_body("st-0123456789", prof, None, values, NAMES, set())
        self.assertLess(time.perf_counter() - t, 2)

    def test_no_splunk_says(self):                                          # K1
        says = {"user": {"count": 3, "distinct_count": 2, "values": '[{"value":"jdoe","count":2}]'}}
        body = body_of("secrets.log", splunk_says=says)
        self.assertNotIn("Splunk says", body)

    def test_parse_coverage(self):                                            # K5
        self.assertIn("Parsed: kv 3 whole.", body_of("secrets.log"))
        self.assertIn("Parsed: text 2 template only.", body_of("freetext.log"))
        prof, values = profile_lines(["user=a action=b went wrong", "user=c action=d", "<Event><broken>"])
        body = anonymised_body("st-0123456789", prof, None, values, NAMES, set())
        self.assertIn("Parsed: kv 1 whole, 1 with text outside key=value; xml 1 not parsed.", body)

    def test_profile_keeps_no_raw_value(self):                                # K6
        for f in ("secrets.log", "freetext.log", "syslog.log", "winevent_4624.log"):    # key names may stay (K6)
            with self.subTest(fixture=f):
                prof, _ = profile_of(f)
                kept = json.dumps([prof["samples"], prof["templates"]]).lower()
                for s in SENSITIVE:
                    self.assertNotIn(s.lower(), kept)

    def test_shape_hash(self):                                                # K7
        prof, _ = profile_of("secrets.log")
        self.assertEqual(prof["v"], 3)                                         # V11: signature counts
        self.assertEqual(shape_hash(prof), shape_hash({**prof, "samples": []}))
        old = {k: v for k, v in prof.items() if k not in ("v", "templates", "samples", "parse", "other_templates")}
        self.assertNotEqual(shape_hash(prof), shape_hash(old))
        other, _ = profile_of("freetext.log")
        self.assertNotEqual(shape_hash(prof), shape_hash({**prof, "templates": other["templates"]}))

    def test_old_profile_profiled_again(self):                                # K7
        with tempfile.TemporaryDirectory() as d:
            st = open_sources(Path(d))
            try:
                new, _ = profile_of("secrets.log")
                old = {k: v for k, v in new.items() if k != "v"}
                st.queue("st-000000000a", "sourcetype", "body a", shape_hash(old), "pending", "", old, "splunk")
                st.queue("st-000000000b", "sourcetype", "body b", shape_hash(new), "pending", "", new, "splunk")
                self.assertEqual(st.profiled_since(0), {"st-000000000b"})
            finally:
                st.close()


if __name__ == "__main__":
    unittest.main()
