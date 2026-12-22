"""Stage 11.3 (J1-J5): one report, built on the timeline. The incident report carries the attack steps, every
anomalous window with what it holds, and the logons. Invented fixtures only (documentation addresses)."""
import html
import json
import re
import shutil
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from test_anomalies import IP, access, iso  # noqa: E402
from test_incident_report import build_chain  # noqa: E402
from test_mapper_stream import stream_copy  # noqa: E402

from voyager import analyzers  # noqa: E402

DRV = "203.0.113.50"          # new in the spike hour: drives it
STEADY = "198.51.100.5"       # two requests every hour, the spike hour included: not a driver
GUESS = "198.51.100.77"       # guesses jdoe's password, then logs on


def build_one(src):
    """build_chain, plus: 70 requests from DRV in the spike hour (h30) with one SQL injection, STEADY's requests every
    hour, and 12 failed SSH logons for jdoe from GUESS within 5 minutes followed by a success (h43)."""
    build_chain(src)
    web = Path(src) / "seeds" / "01_ip" / "raw" / "web__access" / "part-0001.jsonl"

    def from_(addr, h, m, path):
        r = access(h, m, path)
        return dict(r, _raw=r["_raw"].replace(IP, addr, 1) + f" via={IP}")      # the search finds what names the key

    rows = [from_(DRV, 30, i % 60, f"/catalog/{i}") for i in range(70)]
    rows.append(from_(DRV, 30, 50, "/item.php?id=2%27%20UNION%20SELECT%20name%20FROM%20accounts--"))
    rows += [from_(STEADY, h, m, "/health") for h in range(48) for m in (1, 31)]
    with web.open("a", encoding="utf-8") as f:
        f.write("".join(json.dumps(r) + "\n" for r in rows))
    d = Path(src) / "seeds" / "01_ip" / "raw" / "os__linux_secure"
    d.mkdir(parents=True)
    (d / "node.json").write_text(json.dumps({"index": "os", "sourcetype": "linux_secure"}), encoding="utf-8")

    def ssh(m, s, word):
        return {"_time": iso(43, m)[:17] + f"{s:02d}" + iso(43, m)[19:], "host": "bastion-1", "index": "os",
                "sourcetype": "linux_secure",
                "_raw": f"Oct 21 19:{m:02d}:{s:02d} bastion-1 sshd[4242]: {word} password for jdoe from {GUESS} "
                        f"port {50000 + m * 60 + s} ssh2 via={IP}"}

    logons = [ssh(i * 25 // 60, i * 25 % 60, "Failed") for i in range(12)] + [ssh(7, 0, "Accepted")]
    (d / "part-0001.jsonl").write_text("".join(json.dumps(r) + "\n" for r in logons), encoding="utf-8")


def text_of(raw):
    return re.sub(r"[ \t]+", " ", html.unescape(re.sub(r"<[^>]+>", " ", raw)))


def section(text, head, nxt):
    a = text.find(head)
    return text[a:text.find(nxt, a + 1)] if a >= 0 else ""


class OneReportTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        src = Path(cls.tmp) / "src"
        build_one(src)
        cls.ed = Path(cls.tmp) / "case"
        stream_copy(src, cls.ed)
        cls.out = Path(cls.tmp) / "out"
        cls.out.mkdir()
        cls.an = analyzers.discover(None)["incident"]
        cls.summary = cls.an.analyze(cls.an.events(cls.ed), cls.out,
                                     {"title": "Case: Incident report", "entities_dir": str(cls.ed)})
        cls.html_raw = (cls.out / "incident_report.html").read_text(encoding="utf-8")
        cls.html = text_of(cls.html_raw)
        cls.md = (cls.out / "incident_report.md").read_text(encoding="utf-8")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def both(self):
        return (("html", self.html), ("md", self.md))

    def part(self, name, head):
        """The level-2 section head to the next one (tag-stripped for html)."""
        if name == "md":
            a = self.md.index(f"\n## {head}\n")
            b = self.md.find("\n## ", a + 3)
            return self.md[a:b if b >= 0 else len(self.md)]
        a = self.html_raw.index(f"<h2>{head}</h2>")
        b = self.html_raw.find("<h2>", a + 4)
        return text_of(self.html_raw[a:b if b >= 0 else len(self.html_raw)])

    def card(self, name, n):
        cards = self.part(name, "Episodes")
        a = cards.index(f"{n}: ")
        b = cards.find(f"E{int(n[1:]) + 1}: ", a)
        return cards[a:b if b >= 0 else len(cards)]

    # J1
    def test_only_the_incident_report_is_offered(self):
        from app.services import workbench
        self.assertEqual([a["name"] for a in workbench._analyzer_list(self.ed)], ["incident"])
        installed = analyzers.installed()
        self.assertIn("anomalies", installed)            # still collecting at pull time
        self.assertIn("auth", installed)
        self.assertIn("auth_report.html", workbench.entity_outputs())     # earlier files still cleaned

    def test_an_earlier_investigations_reports_stay_linked_without_a_button(self):
        from flask import Flask, render_template_string

        from app.services import workbench
        ed = Path(self.tmp) / "older"
        ed.mkdir()
        (ed / "auth_report.html").write_text("x", encoding="utf-8")
        got = {a["name"]: a for a in workbench._analyzer_list(ed)}
        self.assertEqual(set(got), {"incident", "auth"})
        self.assertFalse(got["auth"]["listed"])
        self.assertFalse(got["incident"]["listed"])          # Release 13 (K1): written by every job, no button
        self.assertTrue(got["incident"]["automatic"])
        self.assertEqual({o["file"]: o["href"] for o in got["auth"]["outputs"]}["auth_report.html"],
                         "entities/auth_report.html")
        tpl = (ROOT / "app" / "templates" / "investigation.html").read_text(encoding="utf-8")
        line = next(x for x in tpl.splitlines() if 'id="em-analyzers"' in x)
        with Flask(__name__).app_context():          # the template line alone; no app, no data folder
            out = render_template_string(line, inv={"entities": {"analyzers": list(got.values()), "seeds": [1]}})
        self.assertNotIn('data-analyzer="incident"', out)
        self.assertNotIn('data-analyzer="auth"', out)

    # J2
    def test_one_workbook_and_one_facts_file(self):
        self.assertEqual(set(self.an.outputs), {"incident_report.html", "incident_report.md", "incident_events.xlsx",
                                                "incident_facts.json"})
        for f in self.an.outputs:
            self.assertTrue((self.out / f).is_file(), f)
        facts = json.loads((self.out / "incident_facts.json").read_text(encoding="utf-8"))
        kinds = {e["kind"] for e in facts["entities"]}
        self.assertIn("detection", kinds)                # the anomalies' facts
        self.assertIn("account", kinds)                  # the logons' facts

    def workbook(self):
        with zipfile.ZipFile(self.out / "incident_events.xlsx") as z:
            return "\n".join(z.read(n).decode("utf-8") for n in z.namelist() if n.endswith(".xml"))

    def test_the_workbook_holds_every_value_of_a_window_and_every_logon(self):
        book = self.workbook()
        for sheet in ("Findings", "Events", "Logon events", "Anomalous windows"):
            self.assertIn(sheet, book)
        self.assertIn(DRV, book)
        self.assertIn(STEADY, book)                      # not a driver, still listed
        self.assertIn("bastion-1", book)                 # the logon events

    # J3
    def test_the_timeline_holds_steps_and_anomalous_windows_in_time_order(self):
        for name, text in self.both():
            with self.subTest(name):
                tl = self.part(name, "Timeline and episodes")
                words = ("a spike of the events", "SQL injection", "Password guessing", "Logon after failed attempts")
                flat = " ".join(tl.split())
                pos = [flat.find(w) for w in words]
                self.assertTrue(all(p >= 0 for p in pos), pos)
                self.assertEqual(pos, sorted(pos))
                self.assertIn("change", tl)                          # spec R6: one table, each episode's kind
                self.assertIn("detection", tl)
                self.assertIn("peak 80 events in an hour", self.card(name, "E1"))      # why it is anomalous

    def test_the_table_tells_the_scenario_from_other_linked_groups(self):
        rows = {r.split(" | ")[0].strip("| "): r for r in self.part("md", "Timeline and episodes").splitlines()
                if r.startswith("| E")}
        self.assertIn("| in the scenario |", rows["E4"])
        # the guessing of another account from another address: no key entity takes part in it (stage F)
        self.assertIn("| in another linked group |", rows["E9"])

    def test_what_happened_opens_with_the_story(self):
        top = self.part("md", "What happened")
        self.assertIn("The most likely attack chain is", top)
        self.assertLess(top.index("The most likely attack chain is"), top.index("Key figures"))

    def test_how_it_started_counts_the_scenario_only(self):
        from voyager.analyzers import incident
        from voyager.analyzers.incident import episodes
        start = next(x for x in self.part("md", "What happened").splitlines() if "How it started" in x)
        self.assertIn("SQL injection", start)
        # In build_one, the command injection was sent in a request (not shown to have run), so entry stays suspected.
        self.assertIn("suspected mechanism", start)
        # When an observed host process execution follows the entry mechanism, how_it_started counts ONLY the
        # scenario's own later episodes (excluding other linked groups).
        s1 = {"f": {"id": "m1", "rule": "web.sqli", "cat": "web", "title": "SQL injection", "sev": "high",
                    "source": "web · access", "t0": 1000.0, "t1": 1000.0, "count": 1, "criterion": "sqli"},
              "phase": "access", "hosts": ["web-01"], "ents": [("host", "web-01"), ("account", "seed")], "hits": {1},
              "creds": []}
        s2 = {"f": {"id": "m2", "rule": "web.cmd", "cat": "web", "title": "Shell command", "sev": "high",
                    "source": "os · shell", "t0": 1200.0, "t1": 1200.0, "count": 1, "criterion": "cmd"},
              "phase": "execution", "hosts": ["web-01"], "ents": [("host", "web-01")],
              "patterns": [{"where": "run as a process", "count": 1, "pattern": "id", "items": [("id", 1, 1200)]}],
              "hits": {2}, "creds": []}
        s3 = {"f": {"id": "m3", "rule": "leak.tool", "cat": "exfil", "title": "Archive", "sev": "high",
                    "source": "os · shell", "t0": 1400.0, "t1": 1400.0, "count": 1, "criterion": "tool"},
              "phase": "exfil", "hosts": ["web-01"], "ents": [("host", "web-01")], "hits": {3}, "creds": []}
        # Separate unrelated linked group that must NOT be counted in the scenario's follow count
        o1 = {"f": {"id": "o1", "rule": "auth.guessing", "cat": "logon", "title": "Guessing", "sev": "medium",
                    "source": "os · ssh", "t0": 2000.0, "t1": 2000.0, "count": 5, "criterion": "guess"},
              "phase": "guessing", "hosts": ["bastion-1"], "ents": [("ip", "198.51.100.77"), ("account", "seed")],
              "hits": {4}, "creds": []}
        o2 = {"f": {"id": "o2", "rule": "auth.valid", "cat": "logon", "title": "Logon", "sev": "medium",
                    "source": "os · ssh", "t0": 2100.0, "t1": 2100.0, "count": 1, "criterion": "ok"},
              "phase": "valid", "hosts": ["bastion-1"], "ents": [("ip", "198.51.100.77")], "hits": {5}, "creds": []}
        ep_scen = episodes.build({"period": [0, 5000], "windows": {}, "kinds": {}},
                                 {"keys": ["seed"], "steps": [s1, s2, s3, o1, o2], "context": [], "wide": []}, {"seed"})
        self.assertIn("the probable entry point: 2 later episodes of the scenario follow it",
                      incident.how_it_started(ep_scen))

    def test_what_happened_links_its_episodes_and_credentials(self):
        # the external review (stage A): level 1 is clickable like levels 2 and 3, and each line carries its
        # episode for the workspace's selection
        a = self.html_raw.index("<h2>What happened</h2>")
        top = self.html_raw[a:self.html_raw.index("<h2>", a + 4)]
        self.assertIn('<li data-ep="E4"><a href="#E4">E4</a> · ', top)          # the scenario
        self.assertIn('<li data-ep="E9"><a href="#E9">E9</a> · ', top)          # another linked group
        self.assertIn('<li data-ep="E7"><a href="#E7">E7</a> · ', top)          # not linked
        self.assertIn('follows <a href="#E4">E4</a>', top)
        self.assertIn('credentials <a href="#cred-K1">K1</a>', top)
        self.assertNotIn("data-ep", self.md)

    # J4
    def test_a_spike_names_its_drivers_and_the_steps_inside_it(self):
        for name, text in self.both():
            with self.subTest(name):
                sec = self.card(name, "E1")
                self.assertIn("Event spike", sec)
                self.assertIn(DRV, sec)
                # steady: never named as the window's entity (a raw example line of its kind may hold it)
                self.assertNotIn(STEADY, sec.split("kinds of its events")[0])
                drivers = next(x for x in sec.splitlines() if "drivers:" in x)
                self.assertNotIn(IP, drivers)                         # the investigated value is never a driver
                self.assertRegex(sec, r"first seen in the window")
                self.assertRegex(sec, r"\d+ other values?")
                self.assertIn("SQL injection", sec)                   # the detection inside the spike

    def test_a_value_steady_in_its_source_links_nothing(self):
        # STEADY asks for /health twice every hour: it is in the spike and in the volume spike as in every other
        # hour, which says nothing of a link between them (time alone links nothing)
        self.assertNotIn(STEADY, self.part("md", "What happened"))
        self.assertIn("link: no entity shared", self.card("md", "E10"))

    # J5
    def test_summary_tells_the_logons(self):
        for name, text in self.both():
            with self.subTest(name):
                summ = self.part(name, "What happened")
                line = next(x for x in summ.splitlines() if "Logons" in x)
                self.assertIn("1 successful", line)
                self.assertIn("12 failed", line)
                self.assertIn("jdoe", line)
                self.assertIn(GUESS, line)
                self.assertIn("after 12 failed attempts", line)

    def test_logon_steps_with_their_techniques(self):
        for name, text in self.both():
            with self.subTest(name):
                cards = self.part(name, "Episodes")
                self.assertIn("Password guessing", cards)
                self.assertIn("Logon after failed attempts", cards)
                self.assertIn("T1110", cards)
                self.assertIn("T1078", cards)

    def test_a_logons_section_lists_every_account(self):
        for name, text in self.both():
            with self.subTest(name):
                sec = self.part(name, "Logons")
                self.assertIn("jdoe", sec)
                self.assertIn(GUESS, sec)
                self.assertIn("bastion-1", sec)

    def test_the_digest_carries_the_one_report_without_its_values(self):
        from test_sources_digest import fake_pseudonym

        from voyager.sources import digest
        body = digest.build(self.ed, fake_pseudonym, "inv-0123456789")
        rep = body.split("### Incident report", 1)[1]
        for h in ("#### Episodes", "#### Logons", "Logon after failed attempts", "Event spike"):
            self.assertIn(h, rep)
        # Stage E: the digest tells the report's own story, once (no paragraph of its own on top)
        self.assertEqual(rep.count("The most likely attack chain is"), 1)
        for v in ("jdoe", "bastion-1", DRV, GUESS, STEADY, "linux_secure", "web-01"):
            self.assertNotIn(v, rep.lower())

    def test_layers_in_order(self):
        for name, text, head in (("html", self.html_raw, "<h2>{}</h2>"), ("md", self.md, "\n## {}\n")):
            with self.subTest(name):
                pos = [text.find(head.format(h)) for h in ("What happened", "Timeline and episodes", "Episodes",
                                                            "Credentials found", "Logons", "Indicators",
                                                            "Recommended actions", "Scope and limits")]
                self.assertTrue(all(p >= 0 for p in pos), pos)
                self.assertEqual(pos, sorted(pos))

    # review fixes
    def test_window_values_are_named_from_the_windows_own_rows(self):
        """The display values come with each window's own values, not from a scan of the source's whole map."""
        import sqlite3 as real

        from voyager.analyzers.incident import window
        seen = []
        orig = real.connect

        def connect(*a, **k):
            con = orig(*a, **k)
            con.set_trace_callback(seen.append)
            return con
        from unittest import mock
        from voyager.analyzers import incident
        res, model, wins, _ = incident.prepare(self.ed)
        keys = [(w["f"]["id"], w["f"]["idx"], w["f"]["st"], w["f"]["t0"], w["f"]["t1"]) for w in wins]
        with mock.patch.object(window.sqlite3, "connect", connect):
            got = window.contents(self.ed, keys, set())
        self.assertTrue(any(v["value"] == DRV for c in got.values() for v in c["drivers"]))
        alone = [q for q in seen if "max(val)" in q and "ent_bin" not in q]     # the source's whole map, per window
        self.assertEqual(alone, [])

    def test_incident_does_not_scan_all_auth_blocks_again_for_temporal_evidence(self):
        import sqlite3
        from unittest import mock

        reads = []
        connect = sqlite3.connect

        def traced_connect(*args, **kwargs):
            con = connect(*args, **kwargs)
            con.set_trace_callback(reads.append)
            return con

        out = Path(self.tmp) / "out-auth-scan"
        out.mkdir()
        with mock.patch.object(sqlite3, "connect", traced_connect):
            result = self.an.analyze(None, out, {"entities_dir": str(self.ed)})
        self.assertEqual(result["logons"], 13)
        self.assertIn("Logon after failed attempts", (out / "incident_report.md").read_text(encoding="utf-8"))
        sql = [" ".join(q.lower().split()) for q in reads]
        # Workbook export and targeted witness reads are separate consumers. An unfiltered blob scan
        # between report prepare and publication is the redundant temporal pass.
        self.assertFalse([q for q in sql if "from auth_block" in q and "data" in q and " where " not in q])

    def test_connection_events_reach_summary_and_workbook(self):
        from unittest import mock

        from voyager.analyzers import incident
        from voyager.analyzers.auth import store
        real = store.events

        def events(ed, **kwargs):
            for e in real(ed, **kwargs):
                yield e
                if e["result"] == "success":
                    yield dict(e, kind="connection", account="conn-marker")
        out = Path(self.tmp) / "out-mem"
        out.mkdir()
        with mock.patch.object(store, "events", events):
            res, _, _, _ = incident.prepare(self.ed)
            self.an.analyze(None, out, {"entities_dir": str(self.ed)})
        self.assertEqual(res["logons"]["analysis"]["logons"], 13)
        self.assertTrue(res["logons"]["analysis"]["connections"])
        with zipfile.ZipFile(out / "incident_events.xlsx") as z:
            book = "\n".join(z.read(n).decode("utf-8") for n in z.namelist() if n.endswith(".xml"))
        self.assertIn("conn-marker", book)


def fail(t, account="jdoe", src="", host="bastion-1"):
    return {"t": t, "result": "failure", "account": account, "src_ip": src if src[:1].isdigit() else "",
            "src_host": "" if src[:1].isdigit() else src, "target_host": host, "host": host,
            "sourcetype": "linux_secure"}


class LogonStepsTest(unittest.TestCase):
    def test_failures_without_a_source_are_not_pooled_into_one(self):
        from voyager.analyzers.incident import logons
        spread = [fail(i * 30, account=f"user{i}") for i in range(12)]          # 12 accounts, no source
        self.assertEqual([f["rule"] for f in logons.steps(spread)], [])
        one = [fail(i * 30) for i in range(12)]                                 # one account, no source
        got = logons.steps(one)
        self.assertEqual([f["rule"] for f in got], ["auth.guessing"])
        self.assertIn("an unnamed source", got[0]["detail"])

    def test_a_guessing_step_spans_its_burst_and_tells_the_rest(self):
        from voyager.analyzers.incident import logons
        evs = [fail(i * 20, src=GUESS) for i in range(12)] + [fail(7 * 86400 + i, src=GUESS) for i in range(3)]
        f = logons.steps(evs)[0]
        self.assertEqual((f["t0"], f["t1"], f["count"]), (0, 220, 12))
        self.assertIn("15 failed logons in all", f["detail"])


class DigestLogonsTest(unittest.TestCase):
    def test_short_accounts_and_named_sources_of_logons_are_placeholders(self):
        from test_sources_digest import fake_pseudonym

        from voyager.sources import digest
        tmp = tempfile.mkdtemp()
        try:
            src = Path(tmp) / "src"
            build_chain(src)
            d = Path(src) / "seeds" / "01_ip" / "raw" / "os__linux_secure"
            d.mkdir(parents=True)
            (d / "node.json").write_text(json.dumps({"index": "os", "sourcetype": "linux_secure"}), encoding="utf-8")
            rows = [{"_time": iso(43, i)[:17] + "00" + iso(43, i)[19:], "host": "bastion-1", "index": "os",
                     "sourcetype": "linux_secure",
                     "_raw": f"Oct 21 19:{i:02d}:00 bastion-1 sshd[4242]: {'Accepted' if i == 12 else 'Failed'} "
                             f"password for jd from gw7 port {50000 + i} ssh2 via={IP}"} for i in range(13)]
            (d / "part-0001.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
            ed = Path(tmp) / "case"
            stream_copy(src, ed)
            body = digest.build(ed, fake_pseudonym, "inv-0123456789")
            rep = body.split("### Incident report", 1)[1]
            self.assertIn("Logon after failed attempts", rep)
            for v in ("jd", "gw7"):
                self.assertNotRegex(rep, rf"(?i)(?<![A-Za-z0-9]){v}(?![A-Za-z0-9])")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class WhatHappenedOnceTest(unittest.TestCase):
    """Stage E (real report): episodes told in the scenario or another linked group are never listed again as
    'Other unrelated activity'; activity whose episodes are told nowhere else stays."""

    def test_episodes_told_in_a_group_are_not_called_unrelated(self):
        from unittest import mock

        from voyager.analyzers import incident
        from voyager.analyzers.incident import episodes

        s1 = {"f": {"id": "m1", "rule": "web.sqli", "cat": "web", "title": "SQL injection", "sev": "high",
                    "source": "web · access", "t0": 1000.0, "t1": 1000.0, "count": 1, "criterion": "sqli"},
              "phase": "access", "hosts": ["web-01"], "ents": [("host", "web-01"), ("account", "seed")], "hits": {1},
              "creds": []}
        s2 = {"f": {"id": "m2", "rule": "web.cmd", "cat": "web", "title": "Shell command", "sev": "high",
                    "source": "os · shell", "t0": 1200.0, "t1": 1200.0, "count": 1, "criterion": "cmd"},
              "phase": "execution", "hosts": ["web-01"], "ents": [("host", "web-01")], "hits": {2}, "creds": []}
        o1 = {"f": {"id": "o1", "rule": "auth.guessing", "cat": "logon", "title": "Guessing", "sev": "medium",
                    "source": "os · ssh", "t0": 2000.0, "t1": 2000.0, "count": 5, "criterion": "guess"},
              "phase": "guessing", "hosts": ["bastion-1"], "ents": [("ip", "198.51.100.77"), ("account", "seed")],
              "hits": {4}, "creds": []}
        o2 = {"f": {"id": "o2", "rule": "auth.valid", "cat": "logon", "title": "Logon", "sev": "medium",
                    "source": "os · ssh", "t0": 2100.0, "t1": 2100.0, "count": 1, "criterion": "ok"},
              "phase": "valid", "hosts": ["bastion-1"], "ents": [("ip", "198.51.100.77")], "hits": {5}, "creds": []}
        steps = [s1, s2, o1, o2]
        model = {"keys": ["seed"], "steps": steps, "context": [], "wide": [], "creds": []}
        ep = episodes.build({"period": [0, 5000], "windows": {}, "kinds": {}}, model, {"seed"})
        self.assertEqual(len(ep["groups"]), 2)
        scen, other = ep["groups"][0][0]["n"], ep["groups"][1][0]["n"]
        res = {"behaviour": {"lead_line": "A lead.", "unrelated": [
            {"title": "Told in the scenario", "summary": "s1", "episodes": [scen]},
            {"title": "Told in another group", "summary": "s2", "episodes": [other]},
            {"title": "Told nowhere else", "summary": "s3", "episodes": ["E99"]}]}}
        with mock.patch.object(incident.report, "summary", return_value=[]),                 mock.patch.object(incident.report, "_key_figures", return_value=["k"]):
            text = json.dumps(incident._forest(res, model, ep))
        self.assertNotIn("Told in the scenario", text)
        self.assertNotIn("Told in another group", text)
        self.assertIn("Told nowhere else", text)

    def test_the_story_opens_and_a_compromise_lead_is_not_told_twice(self):
        from unittest import mock

        from voyager.analyzers import incident
        ep = {"all": [], "groups": [], "unlinked": [], "baseline": [], "chain": []}
        res = {"what_happened": "The one story.", "behaviour": {
            "verdict": "lead", "lead": {"kind": "compromise", "title": "Confirmed compromise activity"},
            "lead_line": "The same chain told again.", "status_line": "Severity high · confidence strong (x) · coverage complete"}}
        with mock.patch.object(incident.report, "summary", return_value=[]),                 mock.patch.object(incident.report, "_key_figures", return_value=["k"]):
            text = json.dumps(incident._forest(res, {"creds": []}, ep))
        self.assertLess(text.index("The one story."), text.index("Confirmed compromise activity"))
        self.assertNotIn("The same chain told again.", text)
        self.assertIn("confidence strong", text)

    def test_an_undecided_verdict_still_says_what_would_separate(self):
        from unittest import mock

        from voyager.analyzers import incident
        ep = {"all": [], "groups": [], "unlinked": [], "baseline": [], "chain": []}
        res = {"what_happened": "The one story.", "behaviour": {
            "verdict": "unknown", "lead": None, "lead_line": "Unknown — logs X would separate them.",
            "status_line": "Severity low · confidence insufficient (y) · coverage complete"}}
        with mock.patch.object(incident.report, "summary", return_value=[]),                 mock.patch.object(incident.report, "_key_figures", return_value=["k"]):
            text = json.dumps(incident._forest(res, {"creds": []}, ep), ensure_ascii=False)
        self.assertLess(text.index("The one story."), text.index("Unknown — logs X would separate them."))


if __name__ == "__main__":
    unittest.main()
