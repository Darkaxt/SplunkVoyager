"""Spec R, stage A1 (R1): drift is read per key entity. A source new to one key entity is a change even when another
key entity was there from the start; a change names the hosts and addresses first seen with its key entity inside
it; a source seen for less than a day is read in 15- or 5-minute bins; a source active only in business hours is
judged against its active hours; an entity active at an hour of the day it never used before says so. Invented
data (documentation addresses)."""
import json
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from test_mapper_stream import stream_copy  # noqa: E402

from voyager.analyzers.anomalies import detect  # noqa: E402

H = 3600
H0 = int(datetime(2026, 10, 20, tzinfo=timezone.utc).timestamp())
USER, IP = "jdoe", "203.0.113.7"
NEW_DST, OLD_DST = "198.51.100.77", "198.51.100.5"


def iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


def write_case(src, seeds, stage1, pulls):
    """seeds [(value, slug)]; stage1 {slug: [(idx, st, t, n)]}; pulls {slug: {(idx, st): [(t, raw)]}}."""
    src = Path(src)
    src.mkdir(parents=True)
    (src / "case.json").write_text(json.dumps({"seeds": [{"value": v, "slug": s, "done": True} for v, s in seeds]}),
                                   encoding="utf-8")
    for slug, rows in stage1.items():
        d = src / "seeds" / slug / "stage1"
        d.mkdir(parents=True)
        d.joinpath("part-0001.jsonl").write_text("".join(json.dumps(
            {"index": i, "sourcetype": s, "_time": iso(t), "count": str(n)}) + "\n" for i, s, t, n in rows),
            encoding="utf-8")
    for slug, srcs in pulls.items():
        for (i, s), evs in srcs.items():
            f = src / "seeds" / slug / "raw" / f"{i}__{s}"
            f.mkdir(parents=True)
            (f / "node.json").write_text(json.dumps({"index": i, "sourcetype": s}), encoding="utf-8")
            f.joinpath("part-0001.jsonl").write_text("".join(json.dumps(
                {"_time": iso(t), "host": "h1", "index": i, "sourcetype": s, "_raw": raw}) + "\n" for t, raw in evs),
                encoding="utf-8")


class PerEntityTest(unittest.TestCase):
    """jdoe uses the web from the start; the address appears in the web only at hour 60, carrying a destination
    never seen with it before. Merged, the web is a known source; per key entity it is new for the address."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        hours = range(72)
        stage1 = {"01_user": [("web", "access", H0 + h * H, 5) for h in hours],
                  "02_ip": [("net", "fw", H0 + h * H, 3) for h in hours]
                  + [("web", "access", H0 + h * H, 20) for h in range(60, 66)]}
        pulls = {"01_user": {("web", "access"): [(H0 + h * H + 600, f"{USER} GET /index.html from 192.0.2.10")
                                                 for h in hours]},
                 "02_ip": {("net", "fw"): [(H0 + h * H + 600, f"deny src={IP} dst={OLD_DST}") for h in hours],
                           ("web", "access"): [(H0 + h * H + 600, f"{IP} GET /admin dst={NEW_DST} via {OLD_DST}")
                                               for h in range(60, 66)]}}
        write_case(Path(cls.tmp) / "src", [(USER, "01_user"), (IP, "02_ip")], stage1, pulls)
        cls.ed = Path(cls.tmp) / "case"
        stream_copy(Path(cls.tmp) / "src", cls.ed)
        cls.res = detect.analyse(cls.ed)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_a_source_new_to_one_key_entity(self):
        new = [(f["source"], f["value"], f["t0"]) for f in self.res["findings"] if f["cat"] == "new"]
        self.assertEqual(new, [("web · access", IP, H0 + 60 * H)])

    def test_the_change_names_what_was_first_seen_with_its_key_entity(self):
        f = next(f for f in self.res["findings"] if f["cat"] == "new")
        firsts = {(e["typ"], e["value"]) for e in f["first_seen"]}
        self.assertIn(("ip", NEW_DST), firsts)
        self.assertNotIn(("ip", OLD_DST), firsts)               # seen with the address from the start, in the firewall
        self.assertNotIn(("ip", IP), firsts)                    # the key entity itself
        self.assertIn("first seen with it", f["detail"])


class SharedChangeTest(unittest.TestCase):
    def test_one_change_of_several_key_entities_is_one_finding_naming_them(self):
        tmp = tempfile.mkdtemp()
        try:
            stage1, pulls = {}, {}
            for v, slug in ((USER, "01_user"), (IP, "02_ip")):
                stage1[slug] = [("net", "fw", H0 + h * H, 3) for h in range(72)] + \
                               [("mail", "smtp", H0 + h * H, 9) for h in range(50, 53)]
            write_case(Path(tmp) / "src", [(USER, "01_user"), (IP, "02_ip")], stage1, pulls)
            stream_copy(Path(tmp) / "src", Path(tmp) / "case")
            new = [f for f in detect.analyse(Path(tmp) / "case")["findings"] if f["cat"] == "new"]
            self.assertEqual([(f["source"], f["value"]) for f in new], [("mail · smtp", f"{IP} | {USER}")])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class ShortPeriodTest(unittest.TestCase):
    """A six-hour triage window: hourly bins are too few, 15-minute bins find the burst."""

    def test_a_burst_inside_six_hours(self):
        tmp = tempfile.mkdtemp()
        try:
            evs = [(H0 + m * 60, f"{USER} GET /index.html") for m in range(0, 360, 5)]
            evs += [(H0 + 3 * H + s * 10, f"{USER} GET /export?id={s}") for s in range(60)]
            stage1 = {"01_user": [("web", "access", H0 + h * H, 12 + (60 if h == 3 else 0)) for h in range(6)]}
            write_case(Path(tmp) / "src", [(USER, "01_user")], stage1, {"01_user": {("web", "access"): evs}})
            stream_copy(Path(tmp) / "src", Path(tmp) / "case")
            sp = [f for f in detect.analyse(Path(tmp) / "case")["findings"] if f["cat"] == "spike"]
            self.assertEqual([(f["source"], f["value"], f["t0"], f["t1"]) for f in sp],
                             [("web · access", USER, H0 + 3 * H, H0 + 3 * H + 900 - 1)])
            self.assertIn("15-minute", sp[0]["criterion"])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_bins_follow_the_span(self):
        self.assertEqual(detect.short_step(20 * H), 900)
        self.assertEqual(detect.short_step(4 * H), 300)
        self.assertIsNone(detect.short_step(H))                 # under two hours: too few 5-minute bins


class SparseTest(unittest.TestCase):
    def test_a_business_hours_source_is_judged_on_its_active_hours(self):
        s = {}
        for d in range(5):
            for h in range(9, 17):
                s[H0 + d * 86400 + h * H] = 4
        s[H0 + 3 * 86400 + 11 * H] = 60
        sp = detect.spikes(s)
        self.assertEqual([(x["t0"], x["peak"]) for x in sp], [(H0 + 3 * 86400 + 11 * H, 60)])
        self.assertTrue(sp[0]["sparse"])


class OffHoursTest(unittest.TestCase):
    def office(self):
        return {H0 + d * 86400 + h * H: 4 for d in range(5) for h in range(9, 17)}

    def test_an_hour_of_the_day_never_used_before(self):
        s = self.office()
        s[H0 + 5 * 86400 + 2 * H] = 25
        s[H0 + 5 * 86400 + 3 * H] = 12
        got = detect.off_hours(s)
        self.assertEqual([(x["t0"], x["t1"], x["count"], x["days"]) for x in got],
                         [(H0 + 5 * 86400 + 2 * H, H0 + 5 * 86400 + 4 * H - 1, 37, 5)])

    def test_few_events_or_little_history_is_no_shift(self):
        s = self.office()
        s[H0 + 5 * 86400 + 2 * H] = 3                          # under MIN_EVENTS
        self.assertEqual(detect.off_hours(s), [])
        young = {H0 + h * H: 4 for h in range(9, 17)}
        young[H0 + 86400 + 2 * H] = 50                         # one earlier day only
        self.assertEqual(detect.off_hours(young), [])

    def test_criterion_is_stated(self):
        self.assertIn("hour of the day", detect.OFF_CRITERION)


class StoryTest(unittest.TestCase):
    """The report's line for a change names its key entity and marks what was first seen with it."""

    def onset(self, value, first_seen=None):
        f = {"rule": "timeline.new", "title": "New source", "value": value, "t0": H0, "t1": H0 + H, "id": "d1",
             "source": "web · access", "count": 3}
        if first_seen is not None:
            f["first_seen"] = first_seen
        return {"n": "C1", "phase": "follow", "f": f, "led": [], "hosts": [], "ents": [], "patterns": [],
                "hits": set()}

    def build(self, w, vals):
        from voyager.analyzers.incident import episodes
        res = {"windows": {"d1": {"values": vals}}}
        model = {"context": [w], "steps": [], "wide": []}
        return episodes.build(res, model, [USER])["all"][0]

    def test_the_change_names_its_key_entity(self):
        from voyager.analyzers.incident import story
        self.assertIn(f"of {IP} in", story._onset_what(self.onset(IP)["f"]))
        self.assertIn(f"of {IP} and {USER} in", story._onset_what(self.onset(f"{IP} | {USER}")["f"]))
        self.assertIn("of the key entities", story._onset_what(self.onset("")["f"]))   # an older stored result

    def test_first_seen_with_the_key_entity(self):
        v = {"typ": "ip", "value": NEW_DST, "inn": 3, "out": 0, "out_hours": 0, "first": H0, "new": True,
             "driver": False}
        old = dict(v, value=OLD_DST)
        i = self.build(self.onset(IP, [{"typ": "ip", "value": NEW_DST, "t": H0}]), [v, old])
        self.assertEqual(i["notes"][("ip", NEW_DST.lower())], "first seen with the key entity")
        self.assertEqual(i["notes"][("ip", OLD_DST.lower())], "")
        i = self.build(self.onset(IP), [v])                                           # an older stored result
        self.assertEqual(i["notes"][("ip", NEW_DST.lower())], "first seen here")



class LateKeyEntityTest(unittest.TestCase):
    """A key entity that first shows up late in the investigation (a leaked password found on day two): its
    appearance is a change, even though its own history starts there."""

    def test_its_first_events_are_a_new_source(self):
        tmp = tempfile.mkdtemp()
        try:
            pw = "Winter-2026-x"
            stage1 = {"01_user": [("web", "access", H0 + h * H, 5) for h in range(72)],
                      "02_pw": [("os", "shell", H0 + 41 * H, 2)]}
            pulls = {"01_user": {("web", "access"): [(H0 + h * H + 60, f"{USER} GET /") for h in range(72)]},
                     "02_pw": {("os", "shell"): [(H0 + 41 * H + 60, f"restore typed {pw} at the prompt"),
                                                 (H0 + 41 * H + 120, f"db_password={pw}")]}}
            write_case(Path(tmp) / "src", [(USER, "01_user"), (pw, "02_pw")], stage1, pulls)
            stream_copy(Path(tmp) / "src", Path(tmp) / "case")
            new = [(f["source"], f["t0"]) for f in detect.analyse(Path(tmp) / "case")["findings"]
                   if f["cat"] == "new"]
            self.assertEqual(new, [("os · shell", H0 + 41 * H)])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class NewSourceSpikeTest(unittest.TestCase):
    """A source new to the key entity whose first day peaks: "first events, with a spike" already tells that peak,
    so the same peak is not told again as a separate spike of the same source (each thing said once)."""

    def test_a_first_day_peak_after_a_gap_keeps_its_own_hour(self):
        with tempfile.TemporaryDirectory() as tmp:
            late = [(40, 2), (50, 80)] + [(h, 2) for h in range(51, 85)]
            stage1 = {"01_user": [("web", "access", H0 + h * H, 5) for h in range(85)]
                      + [("ids", "alert", H0 + h * H, n) for h, n in late]}
            pulls = {"01_user": {("web", "access"): [(H0 + h * H + 60, f"{USER} GET /") for h in range(85)],
                                 ("ids", "alert"): [(H0 + h * H + 60 + i, f"alert for {USER} sig {i}")
                                                    for h, n in late for i in range(n)]}}
            write_case(Path(tmp) / "src", [(USER, "01_user")], stage1, pulls)
            stream_copy(Path(tmp) / "src", Path(tmp) / "case")
            ids = [(f["cat"], f["title"], f["t0"]) for f in detect.analyse(Path(tmp) / "case")["findings"]
                   if f["source"] == "ids · alert"]
            self.assertIn(("new", "New source", H0 + 40 * H), ids)
            self.assertIn(("spike", "Event spike", H0 + 50 * H), ids)

    def test_the_first_day_peak_is_told_once(self):
        tmp = tempfile.mkdtemp()
        try:
            late = [(40, 80)] + [(h, 2) for h in range(41, 72)]
            stage1 = {"01_user": [("web", "access", H0 + h * H, 5) for h in range(72)]
                      + [("ids", "alert", H0 + h * H, n) for h, n in late]}
            pulls = {"01_user": {("web", "access"): [(H0 + h * H + 60, f"{USER} GET /") for h in range(72)],
                                 ("ids", "alert"): [(H0 + h * H + 60 + i, f"alert for {USER} sig {i}")
                                                    for h, n in late for i in range(n)]}}
            write_case(Path(tmp) / "src", [(USER, "01_user")], stage1, pulls)
            stream_copy(Path(tmp) / "src", Path(tmp) / "case")
            ids = [(f["cat"], f["title"], f["t0"]) for f in detect.analyse(Path(tmp) / "case")["findings"]
                   if f["source"] == "ids · alert"]
            self.assertIn(("new", "New source with a spike", H0 + 40 * H), ids)
            self.assertEqual([x for x in ids if x[0] == "spike" and x[2] < H0 + 64 * H], [])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
