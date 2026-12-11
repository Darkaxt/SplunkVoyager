"""Release 14.4 (GPT + Gemini evaluations of the real report, 2026-12-11): a finding or a logon belongs to a change by
its source and its time, never by time alone; a rule's hits weeks apart are separate episodes; a change ends when
its burst ends, not at the source's last event; every logon after failures from a new source is told; a window's
example comes from inside it; a byte spike is not data taken out; and an unproven start says so. Invented data."""
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

H = 3600
T = 1_700_000_000 // H * H


def step(n, source, t0, t1=None, rule="web.cmd", title="Command injection", cat="web"):
    return {"n": n, "phase": "execution", "led": [], "hosts": [], "ents": [], "patterns": [],
            "f": {"source": source, "t0": t0, "t1": t1 if t1 is not None else t0, "rule": rule, "title": title,
                  "cat": cat, "st": source.split(" · ")[-1], "id": f"d{n}", "count": 1, "criterion": "c.",
                  "sev": "high", "detail": "", "hits": [], "accounts": [], "addresses": []}}


def change(n, source, t0, t1, rule="timeline.new"):
    s = step(n, source, t0, t1, rule=rule, title="New source", cat="new")
    s["f"]["value"] = ""
    return s


class EpisodeTest(unittest.TestCase):
    def test_hits_weeks_apart_are_separate_episodes(self):
        from voyager.analyzers.anomalies import detect
        ts = [(T, 0), (T + 60, 1), (T + 14 * 86400, 2), (None, 3)]
        self.assertEqual(detect.episodes(ts), [[0, 1, 3], [2]])

    def test_a_change_ends_with_its_burst(self):
        from voyager.analyzers.anomalies import detect
        s = {T: 5, T + H: 7, T + 2 * H: 1, T + 10 * 86400: 3}
        self.assertEqual(detect.run_end(s, T), T + 3 * H - 1)


class LogonTest(unittest.TestCase):
    def test_every_success_after_failures_from_a_new_source(self):
        from voyager.analyzers.incident import logons

        def ev(t, result, ip):
            return {"t": t, "result": result, "account": "jdoe", "target_host": "srv1", "src_ip": ip}
        lg = [ev(T, "failure", "192.0.2.5"), ev(T + 60, "success", "192.0.2.5"),
              ev(T + 86400, "failure", "192.0.2.5"), ev(T + 86460, "success", "192.0.2.5"),      # same source again
              ev(T + 2 * 86400, "failure", "203.0.113.9"), ev(T + 2 * 86400 + 60, "success", "203.0.113.9")]
        got = [(a["t"], a["src"]) for a in logons.after_failures(lg)]
        self.assertEqual(got, [(T + 60, "192.0.2.5"), (T + 2 * 86400 + 60, "203.0.113.9")])


class WindowAttributionTest(unittest.TestCase):
    def setUp(self):
        self.w = change("C1", "web · access", T, T + 2 * H)
        self.same = step(1, "web · access", T + H)
        self.other = step(2, "os · shell", T + H)                     # the same hour, another source
        self.later = step(3, "web · access", T + 20 * 86400)          # the same source, weeks later
        self.model = {"context": [self.w], "steps": [self.same, self.other, self.later]}

    def test_a_window_holds_the_steps_of_its_own_source(self):
        from voyager.analyzers import incident
        res = {"windows": {}, "logons": {"times": [(T + H, "success", "access"), (T + H, "failure", "shell")]}}
        x = incident.windows(res, self.model)[0]
        self.assertEqual(x["inside"], [self.same])
        self.assertEqual(x["logons"], "1 successful and 0 failed logons")

    def test_a_burst_names_the_steps_in_its_time_and_source(self):
        from voyager.analyzers import incident
        text = incident.changes({}, self.model)
        self.assertIn("where step 1 was seen", text)
        self.assertNotIn("step 3", text)
        self.assertNotIn("step 2", text)


class ExampleInsideTest(unittest.TestCase):
    def test_the_example_of_a_kind_is_inside_the_window(self):
        from voyager.analyzers.incident import window
        with tempfile.TemporaryDirectory() as t:
            con = sqlite3.connect(Path(t) / "mapper.db")
            con.executescript("""
                CREATE TABLE anom_run(run, idx, st); CREATE TABLE ent(run); CREATE TABLE kind(run, sig, ev, tmin);
                CREATE TABLE kind_bin(run, sig, b, n); CREATE TABLE sample_ev(id, t, raw);
                INSERT INTO anom_run VALUES ('r1', 'web', 'access'); INSERT INTO ent VALUES ('r1');
                INSERT INTO sample_ev VALUES (1, 100, 'before the window'), (2, 5000, 'inside the window');
                INSERT INTO kind VALUES ('r1', 'GET <path>', 1, 100), ('r1', 'GET <path>', 2, 5000);
                INSERT INTO kind_bin VALUES ('r1', 'GET <path>', 100, 1), ('r1', 'GET <path>', 5000, 1);""")
            con.commit()
            con.close()
            got = window.kinds(t, [("k", "web", "access", 4000, 6000)])["k"][0]
        self.assertEqual((got["t"], got["raw"]), (5000, "inside the window"))


class SummaryTest(unittest.TestCase):
    def test_a_byte_spike_is_not_data_taken_out(self):
        from voyager.analyzers import incident
        self.assertNotEqual(incident.RULE_PHASE["timeline.volume"], "exfil")

    def test_an_unproven_start_says_so(self):
        from voyager.analyzers import incident
        s = step(1, "web · access", T)
        model = {"steps": [s], "context": [], "entry": None, "sign": s, "story": None, "wide": []}
        lines = dict(incident.summary({"period": [T, T + H]}, model))
        self.assertIn("initial access not established", lines["How it started"])
