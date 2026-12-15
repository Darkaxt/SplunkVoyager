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
    return {"n": n, "phase": "execution", "led": [], "hosts": [], "ents": [], "patterns": [], "hits": set(),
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

    def test_a_change_holds_the_detections_of_its_own_source_and_time(self):
        # spec R6 as 18.80 made it strict: time alone is not a link. A detection in a change's window in its own
        # source with no entity in common is that change's context, not part of it; the same hour in another
        # source, or the same source weeks later, is not even context
        from voyager.analyzers.incident import episodes
        ep = episodes.build({}, self.model)
        w = next(e for e in ep["all"] if e["kind"] == "change")
        self.assertEqual(w["inside"], [])
        self.assertEqual(w["context"], [self.same])
        alone = [e["obj"] for e in ep["all"] if e["kind"] == "detection"]
        self.assertEqual(sorted(s["f"]["id"] for s in alone), ["d1", "d2", "d3"])

    def test_a_change_counts_the_logons_of_its_own_source(self):
        from voyager.analyzers import incident
        res = {"logons": {"times": incident.logon_times([dict(t=T + H, result="success", sourcetype="access"),
                                                         dict(t=T + H, result="failure", sourcetype="shell")])}}
        self.assertEqual(incident._logons_in(res, self.w["f"]), "1 successful and 0 failed logons")


class ExampleInsideTest(unittest.TestCase):
    """A kind keeps its first event as its example; 14.4 asked for one inside the window and got none when the kind
    began earlier (Gemini review). The map now keeps each kind's first event of every hour."""

    def kinds(self, hourly):
        from voyager.analyzers.incident import window
        with tempfile.TemporaryDirectory() as t:
            con = sqlite3.connect(Path(t) / "mapper.db")
            con.executescript("""
                CREATE TABLE anom_run(run, idx, st); CREATE TABLE ent(run); CREATE TABLE kind(run, sig, ev, tmin);
                CREATE TABLE kind_bin(run, sig, b, n); CREATE TABLE sample_ev(id, t, raw);
                INSERT INTO anom_run VALUES ('r1', 'web', 'access'); INSERT INTO ent VALUES ('r1');
                INSERT INTO sample_ev VALUES (1, 100, 'before the window'), (2, 5000, 'inside the window');
                INSERT INTO kind VALUES ('r1', 'GET <path>', 1, 100);
                INSERT INTO kind_bin VALUES ('r1', 'GET <path>', 100, 1), ('r1', 'GET <path>', 5000, 1);""")
            if hourly:
                con.executescript("""CREATE TABLE kind_ex(run, tag, sig, hr, ev);
                    INSERT INTO kind_ex VALUES ('r1', 't', 'GET <path>', 0, 1), ('r1', 't', 'GET <path>', 3600, 2);""")
            con.commit()
            con.close()
            return window.kinds(t, [("k", "web", "access", 4000, 6000)])["k"][0]

    def test_the_example_of_a_kind_is_inside_the_window(self):
        got = self.kinds(True)
        self.assertEqual((got["t"], got["raw"]), (5000, "inside the window"))

    def test_an_older_map_shows_the_first_example_and_says_when(self):
        got = self.kinds(False)
        self.assertEqual((got["t"], got["raw"]), (100, "before the window"))
        from voyager.analyzers import incident
        line = incident._kind_items({"t": 4000, "kinds": [dict(got, n=1, first=100, last=100)]}, True)[0]
        flat = "".join(x if isinstance(x, str) else x[1] for x in line)
        self.assertIn("example from before this change (" + incident.when(100) + ")", flat)

    def test_the_map_keeps_a_first_event_per_hour(self):
        from voyager import mapper_store
        self.assertIn("kind_ex", mapper_store.RUN_TABLES)
        self.assertIn("CREATE TABLE IF NOT EXISTS kind_ex", mapper_store.SCHEMA)

    def test_bulk_kinds_matches_per_kind_examples_and_scales_linearly(self):
        import time
        from voyager import mapper_store
        from voyager.analyzers.incident import window

        with tempfile.TemporaryDirectory() as td:
            con = sqlite3.connect(Path(td) / "mapper.db")
            try:
                con.executescript(mapper_store.SCHEMA)
                con.execute("CREATE TABLE anom_run(run TEXT, idx TEXT, st TEXT)")
                con.execute("INSERT INTO anom_run VALUES ('r1', 'web', 'access')")
                con.execute("INSERT INTO ent VALUES ('r1', 't0', 'ip', '192.0.2.1', '192.0.2.1', 10, 0, 36000)")

                # 1,200 distinct kinds across 10 hours (12,000 kind_ex rows) + 1 fallback-only kind
                ev_id = 1
                sample_rows, kind_rows, bin_rows, ex_rows, fam_rows = [], [], [], [], []
                for k in range(1200):
                    sig = f"GET /path/{k} <int>"
                    first_ev = ev_id
                    for h in range(10):
                        ts = h * 3600 + 120
                        sample_rows.append((ev_id, f"h{ev_id}".encode(), ts, f"raw-k{k}-h{h}"))
                        bin_rows.append(("r1", "t0", sig, ts, 3))
                        ex_rows.append(("r1", "t0", sig, h * 3600, ev_id))
                        ev_id += 1
                    kind_rows.append(("r1", "t0", sig, 30, 120, 9 * 3600 + 120, first_ev))
                    fam_rows.append(("r1", "t0", sig, "http", "client", "GET", '{"status":"200"}'))

                # One kind whose only example is before the window (tests kind fallback when kind_ex misses)
                sample_rows.append((ev_id, f"h{ev_id}".encode(), 50, "raw-fallback-early"))
                kind_rows.append(("r1", "t0", "LEGACY <word>", 5, 50, 5 * 3600 + 60, ev_id))
                bin_rows.append(("r1", "t0", "LEGACY <word>", 5 * 3600 + 60, 5))

                con.executemany("INSERT INTO sample_ev VALUES (?,?,?,?)", sample_rows)
                con.executemany("INSERT INTO kind VALUES (?,?,?,?,?,?,?)", kind_rows)
                con.executemany("INSERT INTO kind_bin VALUES (?,?,?,?,?)", bin_rows)
                con.executemany("INSERT INTO kind_ex VALUES (?,?,?,?,?)", ex_rows)
                con.executemany("INSERT INTO kind_fam VALUES (?,?,?,?,?,?,?)", fam_rows)
                con.commit()
            finally:
                con.close()

            wins = [(f"w{i}", "web", "access", (i % 10) * 3600, (i % 10) * 3600 + 3599) for i in range(40)]
            prog = []
            t0 = time.monotonic()
            got = window.kinds(td, wins, on_progress=lambda d, tot: prog.append((d, tot)))
            elapsed = time.monotonic() - t0

            self.assertEqual(len(got), 40)
            self.assertEqual(prog[-1], (40, 40))
            self.assertLess(elapsed, 3.0, f"bulk window.kinds took {elapsed:.2f}s (expected <3s)")

            # Verify exact values on window w5 (hour 5: has all 1,200 kinds + LEGACY fallback)
            by_sig = {r["sig"]: r for r in got["w5"]}
            self.assertEqual(len(by_sig), 1201)
            self.assertEqual(by_sig["GET /path/42 <int>"]["raw"], "raw-k42-h5")
            self.assertEqual(by_sig["GET /path/42 <int>"]["t"], 5 * 3600 + 120)
            self.assertEqual(by_sig["GET /path/42 <int>"]["fam"], "http")
            self.assertEqual(by_sig["GET /path/42 <int>"]["fields"], {"status": "200"})
            self.assertEqual(by_sig["LEGACY <word>"]["raw"], "raw-fallback-early")
            self.assertEqual(by_sig["LEGACY <word>"]["t"], 50)


class ChainLineTest(unittest.TestCase):
    def test_only_linked_items_are_joined(self):
        from voyager.analyzers.incident import timechart
        def ep(n, source, t, link=None):
            return {"n": f"E{n}", "t": t, "t1": t, "kind": "detection", "obj": step(n, source, t), "what": "x",
                    "source": source, "link": link, "also": [], "inside": [], "state": "chain" if link else "unlinked"}
        a, b = ep(1, "web · access", T), ep(2, "os · shell", T + H)
        c = ep(3, "os · shell", T + 2 * H, {"to": b, "via": [("ip", "203.0.113.9")]})
        b["state"] = "chain"
        model = {"steps": [a["obj"], b["obj"], c["obj"]], "context": [], "episodes": {"all": [a, b, c]}}
        svg = timechart.html_block({"period": [T, T + 3 * H], "series": {}}, model, str)
        self.assertNotIn("<polyline", svg)
        self.assertEqual(svg.count('class="link"'), 1)              # 2 -> 3 only: 1 and 2 share nothing


class SummaryTest(unittest.TestCase):
    def test_a_byte_spike_is_not_data_taken_out(self):
        from voyager.analyzers import incident
        self.assertNotEqual(incident.RULE_PHASE["timeline.volume"], "exfil")

    def test_an_unproven_start_says_so(self):
        from voyager.analyzers import incident
        s = step(1, "web · access", T)
        model = {"steps": [s], "context": [], "wide": []}
        lines = dict(incident.summary({"period": [T, T + H]}, model))
        self.assertIn("initial access not established", lines["How it started"])
