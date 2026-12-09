"""auth_analysis: the authentication report and its analysis.  (Moved from tests/test_voyager.py, Stage 8 T1.)"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))



class AuthNoCapsTest(unittest.TestCase):
    """N1: the authentication report keeps every event (grouped by what it says), user, path, target and row."""

    @staticmethod
    def ev(kind, t, **kw):
        e = {"kind": kind, "t": t, "sourcetype": "oracle:audit:db", "host": "h", "account": "APP", "code": "1017",
             "result": "invalid credentials", "meaning": "bad", "target": "DB1", "target_host": "dbh",
             "src_ip": "10.0.0.1", "src_port": "", "src_host": "", "os_user": "", "program": "", "privilege": "",
             "via": "", "raw": f"raw {t}"}
        e.update(kw)
        return e

    def test_nothing_capped(self):
        import auth_analysis
        ev = self.ev
        events = [ev("logon", 1000 + i, src_port=str(40000 + i), os_user=f"os{i % 6}", via=f"via{i % 6}")
                  for i in range(40)]
        events += [ev("logon", 2000 + i, code="0", result="success", meaning="ok") for i in range(7)]
        events += [ev("logon", 3000 + i, account="SPRAY", src_ip="10.0.0.9", target=f"T{i:02d}") for i in range(60)]
        events += [ev("connection", 4000 + i, src_ip=f"10.1.{i // 250}.{i % 250}", code="0", meaning="ok")
                   for i in range(2001)]
        events += [ev("outbound failure", 5000 + i, target_host=f"10.2.{i // 250}.{i % 250}") for i in range(2001)]
        events += [ev("alert logon", 6000 + i, account=f"A{i}", result="success") for i in range(1999)]
        events += [ev("alert logon", 9000 + i, account="TWICE", result="success") for i in range(2)]
        long_raw = "x" * 3000
        events.append(ev("logon", 9500, account="LONG", raw=long_raw))
        events.sort(key=lambda e: e["t"])
        f = auth_analysis.analyse(events)
        acc = {(a["account"], a["target"]): a for a in f["accounts"]}
        app = acc[("APP", "DB1")]
        self.assertEqual(sum(g["count"] for g in app["groups"]), 47)
        self.assertEqual(len(app["os_users"]), 6)
        self.assertEqual(len(app["via"]), 6)
        self.assertEqual(acc[("LONG", "DB1")]["groups"][0]["raw"], long_raw)
        src = {s["source"]: s for s in f["sources"]}["10.0.0.9"]
        self.assertEqual(len(src["target_list"]), 60)
        self.assertEqual(len(f["connections"]), 2001)
        self.assertEqual(len(f["outbound"]), 2001)
        self.assertEqual(len(f["alert_logons"]), 2000)
        twice = [a for a in f["alert_logons"] if a["account"] == "TWICE"]
        self.assertEqual((twice[0]["count"], twice[0]["first"], twice[0]["last"]), (2, 9000, 9001))

    def test_raw_kept_whole_from_the_dump(self):
        import auth_analysis
        raw = ("Nov 26 07:00:00 apphost1 sshd[1]: Failed password for invalid user admin from 10.9.8.7 port 4242 ssh2 "
               + "y" * 3000)
        with tempfile.TemporaryDirectory() as d:
            sd = Path(d, "entities", "seeds", "s", "raw", "x__linux_secure")
            sd.mkdir(parents=True)
            (sd / "node.json").write_text(json.dumps({"sourcetype": "linux_secure"}))
            (sd / "part-0001.jsonl").write_text(json.dumps({"result": {
                "_time": "2026-11-26T06:00:00.000+00:00", "_raw": raw, "sourcetype": "linux_secure", "host": "a"}}) + chr(10))
            events, _ = auth_analysis.read_dump(d, log=lambda m: None)
        self.assertEqual(events[0]["raw"], raw)


class AuthAnalysisTest(unittest.TestCase):
    def test_dump_to_facts_and_report(self):
        import auth_analysis
        import auth_fixture
        with tempfile.TemporaryDirectory() as d:
            auth_fixture.build(d)
            events, stats = auth_analysis.read_dump(d, log=lambda m: None)
            self.assertEqual(stats["duplicates"], 25)                       # same events under two mapped values
            f = auth_analysis.analyse(events)
            self.assertEqual(f["logons"], 18)
            self.assertEqual(f["totals"], {"invalid credentials": 11, "locked": 3, "success": 4})
            acc = {(a["account"], a["target"]): a for a in f["accounts"]}
            bs = acc[("BS_APP", "PAYDB_01_P (CDB01)")]
            self.assertEqual((bs["invalid credentials"], bs["locked"], bs["success"]), (3, 2, 1))
            self.assertEqual(auth_analysis.utc(bs["first_locked"]), "2026-11-26 08:03:00")
            self.assertEqual(auth_analysis.utc(bs["success_after_lock"]), "2026-11-26 08:30:00")
            self.assertEqual(bs["sources"][0], ("10.9.8.7 (apphost1.example)", 6))
            self.assertIn("db link PAY.EXAMPLE from HRDB_01_A", dict(acc[("SVC_LINK", "PAYDB_01_P (CDB01)")]["via"]))
            # OS audit: only CONNECT records; SQL text holding STATUS:[4] '1017' or LOCKED_BY is not a logon
            text = [e for e in events if e["sourcetype"] == "oracle:audit:text"]
            self.assertEqual(sorted((e["account"], e["code"], e["privilege"]) for e in text), [("SCOTT", "1017", ""), ("SYS", "0", "SYSDBA")])
            src = {s["source"]: s for s in f["sources"]}["10.9.8.7"]
            self.assertEqual((src["failed_accounts"], src["max_per_account"], src["peak_10min"]), (9, 5, 5))
            self.assertEqual({(c["service"], c["results"][0][0]) for c in f["connections"]},
                             {("PAYDB_TAF.example", "0 connection established"), ("NOPE.example", "12514 listener does not know the requested service")})
            self.assertEqual(f["outbound"][0]["to"], "10.3.3.3, 10.3.3.4")
            self.assertEqual((f["alert_logons"][0]["account"], f["alert_logons"][0]["src_ip"]), ("RECO", "10.1.1.1"))
            win = {e["code"]: e for e in events if e["sourcetype"] == "XmlWinEventLog"}
            self.assertEqual((win["4625 0xc000006a"]["result"], win["4625 0xc000006a"]["meaning"]), ("invalid credentials", "bad password"))
            self.assertEqual(win["4740"]["result"], "locked")
            # report and CSV
            subprocess.run([sys.executable, str(ROOT / "auth_analysis.py"), d], check=True, capture_output=True)
            html_ = Path(d, "entities", "auth_report.html").read_text(encoding="utf-8")
            self.assertIn('"logons": 18', html_)
            self.assertNotIn("__DATA__", html_)
            import openpyxl                     # X2: a workbook for people; the attack map reads mapper.db; no CSV
            wb = openpyxl.load_workbook(Path(d, "entities", "auth_events.xlsx"))
            ws = wb.active
            self.assertEqual(ws.max_row, 1 + 22)
            self.assertEqual(ws.cell(1, 1).value, "time_utc")
            wb.close()
            self.assertFalse(Path(d, "entities", "auth_events.jsonl").exists())
            self.assertFalse(Path(d, "entities", "auth_events.csv").exists())
            # quick check: who sent failures to whom, and each named system's place
            import bf_check
            fl = bf_check.flows(events)
            x = fl[("apphost1.example (10.9.8.7)", "dbclu1.example / PAYDB_01_P (CDB01)")]
            self.assertEqual((bf_check.fails(x), x["n"]["locked"], x["n"]["success"], x["accounts"]["BS_APP"]), (10, 2, 1, 5))
            self.assertIn(("WS1", "dc1.example / CORP"), fl)                       # lockout source from CallerComputerName
            out = subprocess.run([sys.executable, str(ROOT / "bf_check.py"), d, "apphost1", "dbclu1", "nothere"],
                                 capture_output=True, text=True, check=True).stdout
            self.assertIn("as SOURCE      : 13 failures (11 wrong password / locked) sent to 4 destination(s)", out)
            self.assertIn("as DESTINATION : 10 failures (10 wrong password / locked) received from 1 source(s)", out)
            self.assertIn("not found in any failed logon", out)
            Path(d, "entities", "case.json").write_text(json.dumps({"seeds": [{"value": "apphost1.example"}, {"value": "10.9.8.7"}]}))
            r = subprocess.run([sys.executable, str(ROOT / "bf_check.py"), d], capture_output=True, text=True, check=True)
            self.assertIn("the values the entity mapper searched: apphost1.example, 10.9.8.7", r.stderr)
            self.assertIn("\n10.9.8.7\n  as SOURCE      : 14 failures (13 wrong password / locked) sent to 5 destination(s)", r.stdout)
            # the full name of a seed also finds the short name a Linux log uses (apphost1 / ssh)
            self.assertIn("\napphost1.example\n  as SOURCE      : 13 failures (11 wrong password / locked) sent to 4 destination(s), "
                          "9 account(s); 4 successful logons/connections sent\n  as DESTINATION : 1 failures (1 wrong password / locked) "
                          "received from 1 source(s)", r.stdout)
            self.assertFalse(bf_check.matcher("apphost1.example")("apphost12 / ssh"))
            self.assertFalse(bf_check.matcher("10.9.8.7")("ws (10.9.8.70)"))
            self.assertTrue(bf_check.matcher("10.9.8.7")("ws (10.9.8.7)"))


if __name__ == "__main__":
    unittest.main()
