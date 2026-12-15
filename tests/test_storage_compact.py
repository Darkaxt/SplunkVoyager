"""Tests for proof-preserving storage compaction, lean defaults, Kerberos parity, and idle compaction."""
import hashlib
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from voyager import mapper_store as ms  # noqa: E402
from voyager import storage_compact as sc  # noqa: E402
from voyager.analyzers.anomalies import SCHEMA as ANOM_SCHEMA  # noqa: E402
from voyager.analyzers.auth import report as auth_report  # noqa: E402
from voyager.analyzers.auth import store as auth_store  # noqa: E402
from voyager.analyzers.incident import kerberos  # noqa: E402


def _make_attack_db(path: Path):
    con = sqlite3.connect(str(path))
    try:
        con.executescript(
            "CREATE TABLE payload (id INTEGER PRIMARY KEY, cat TEXT, phase TEXT);"
            "CREATE TABLE grp (id INTEGER PRIMARY KEY, payload INTEGER, requests INTEGER);"
            "INSERT INTO payload VALUES (1, 'sqli', 'exploitation');"
            "INSERT INTO grp VALUES (1, 1, 5);"
        )
        con.commit()
    finally:
        con.close()


def _win_xml(eid, acct, ip, *, pkg="Kerberos", ltype="3", elevated="%%1843", status="0x0",
             svc="", enc="", host="SRV01.example.local", pad=""):
    extra = ""
    if svc:
        extra += f"<Data Name='ServiceName'>{svc}</Data>"
    if enc:
        extra += f"<Data Name='TicketEncryptionType'>{enc}</Data>"
    return (
        f"<Event><System><EventID>{eid}</EventID><Computer>{host}</Computer></System>"
        f"<EventData><Data Name='TargetUserName'>{acct}</Data><Data Name='SubjectUserName'>svc_acct</Data>"
        f"<Data Name='IpAddress'>{ip}</Data><Data Name='AuthenticationPackageName'>{pkg}</Data>"
        f"<Data Name='LogonType'>{ltype}</Data><Data Name='ElevatedToken'>{elevated}</Data>"
        f"<Data Name='Status'>{status}</Data>{extra}</EventData>"
        f"<RenderingInfo>{pad or ('x' * 600)}</RenderingInfo></Event>"
    )


class StorageCompactTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_legacy_network_run_compaction_and_safety_guard(self):
        inv = self.root / "case-net"
        nd_ok = inv / "network" / "net-01"
        (nd_ok / "findings").mkdir(parents=True)
        (nd_ok / "export").mkdir(parents=True)
        (nd_ok / "slices").mkdir(parents=True)
        _make_attack_db(nd_ok / "attack.db")
        (nd_ok / "analysis.view.json").write_text('{"ok": true}', encoding="utf-8")
        (nd_ok / "findings" / "summary.json").write_text('{"counts": {}}', encoding="utf-8")
        (nd_ok / "report.html").write_text("<html>report</html>", encoding="utf-8")
        # Legacy bulk files to reclaim
        (nd_ok / "export" / "part_0001.jsonl").write_text("x" * 20000, encoding="utf-8")
        (nd_ok / "slices" / "s0001.jsonl").write_text("y" * 10000, encoding="utf-8")
        (nd_ok / "requests.jsonl").write_text("z" * 30000, encoding="utf-8")
        (nd_ok / "analysis.json.gz").write_bytes(b"g" * 15000)

        # Incomplete run without attack.db or analysis.json: must NOT be stripped!
        nd_bad = inv / "network" / "net-02"
        (nd_bad / "export").mkdir(parents=True)
        (nd_bad / "requests.jsonl").write_text("keep-me" * 500, encoding="utf-8")

        info = sc.inspect_investigation(inv)
        self.assertTrue(info["needs_compaction"])
        self.assertEqual([r["run"] for r in info["legacy_network_runs"]], ["net-01"])

        res = sc.compact_investigation(inv)
        self.assertGreater(res["reclaimed_bytes"], 70000)
        # Proof artifacts preserved
        self.assertTrue((nd_ok / "attack.db").is_file())
        self.assertTrue((nd_ok / "analysis.view.json").is_file())
        self.assertTrue((nd_ok / "findings" / "summary.json").is_file())
        self.assertTrue((nd_ok / "report.html").is_file())
        # Legacy bulk removed
        self.assertFalse((nd_ok / "export").exists())
        self.assertFalse((nd_ok / "slices").exists())
        self.assertFalse((nd_ok / "requests.jsonl").exists())
        self.assertFalse((nd_ok / "analysis.json.gz").exists())
        # Safety guard kept incomplete run untouched
        self.assertTrue((nd_bad / "requests.jsonl").is_file())

    def test_mapper_kind_ex_seen_and_auth_proof_preservation_with_kerberos_parity(self):
        inv = self.root / "case-main"
        ed = inv / "entities"
        run_done = "seeds/01_alice/raw/win__sec"
        run_open = "seeds/02_open/raw/app__log"
        (ed / run_done).mkdir(parents=True)
        (ed / run_open).mkdir(parents=True)
        (ed / run_done / "node.json").write_text('{"index": "win", "sourcetype": "WinEventLog:Security"}', encoding="utf-8")

        db = ed / "mapper.db"
        con = sqlite3.connect(str(db))
        try:
            con.executescript(ms.SCHEMA + auth_store.SCHEMA + ANOM_SCHEMA)

            # 1. Insert 50 hours of kind_ex: mostly routine, plus 1 anomalous hour and 1 PowerShell event
            base_hr = 490000
            anom_hr = base_hr + 25
            ps_hr = base_hr + 17
            con.execute("INSERT INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?,?,?,?,?,?,?,?)",
                        (b"anom1", run_done, anom_hr * 3600 + 120, "win", "WinEventLog:Security", "SRV01",
                         "test.rule", "anomalous proof event"))
            for i in range(50):
                hr = base_hr + i
                t = hr * 3600 + 10
                if hr == ps_hr:
                    raw = "2026-12-10 10:00:00 powershell.exe -EncodedCommand SQBFAFgA"
                elif hr == anom_hr:
                    raw = f"2026-12-10 18:00:00 routine event inside anomalous window hr={hr}"
                else:
                    raw = f"2026-12-10 00:00:00 benign heartbeat status ok seq={i} " + ("a" * 300)
                h = hashlib.sha1(raw.encode()).digest()
                con.execute("INSERT INTO sample_ev (h, t, raw) VALUES (?,?,?)", (h, t, raw))
                ev_id = con.execute("SELECT id FROM sample_ev WHERE h = ?", (h,)).fetchone()[0]
                if i == 0:
                    con.execute("INSERT INTO kind VALUES (?,?,?,?,?,?,?)", (run_done, "", "sig-hb", 50, t, t + 50 * 3600, ev_id))
                con.execute("INSERT INTO kind_ex VALUES (?,?,?,?,?)", (run_done, "", "sig-hb", hr, ev_id))

            # 2. Insert seen & co_seen rows for both finished and unfinished runs
            for i in range(20):
                con.execute("INSERT INTO seen VALUES (?,?,?,?)", ("win", "WinEventLog:Security", f"h{i}".encode(), run_done))
                con.execute("INSERT INTO co_seen VALUES (?,?,?,?)", ("a", "b", f"c{i}".encode(), run_done))
            con.execute("INSERT INTO seen VALUES (?,?,?,?)", ("app", "app:log", b"open1", run_open))

            # 3. Insert auth_block events: 40 routine internal 4624s + failures + post-failure + Kerberos 4769 RC4 + Elevated + Explicit 4648
            base_t = 1765000000.0
            auth_lines = []

            def add_auth(idx, t, kind, acct, ip, res, raw, via="Kerberos"):
                kh = hashlib.blake2b(f"{idx}:{t}:{raw}".encode(), digest_size=12).hexdigest()
                ev = {
                    "t": t, "sourcetype": "WinEventLog:Security", "host": "SRV01.example.local",
                    "raw": raw, "kind": kind, "account": acct, "target": "SRV01.example.local",
                    "target_host": "SRV01.example.local", "src_ip": ip, "src_host": "",
                    "result": res, "code": "0x0" if res == "success" else "0xc000006a",
                    "meaning": "logon type 3" if res == "success" else "bad password",
                    "via": via, "os_user": "",
                }
                auth_lines.append((t, json.dumps([t, kh, ev])))

            for i in range(40):
                raw = _win_xml("4624", "alice", "192.0.2.5", pad=f"routine-{i}-" + ("p" * 800))
                add_auth(i, base_t + i * 1800, "logon", "alice", "192.0.2.5", "success", raw)
            # Failures + post-failure success for bob
            add_auth(100, base_t + 1000, "logon", "bob", "192.0.2.9", "invalid credentials",
                     _win_xml("4625", "bob", "192.0.2.9", status="0xc000006a"))
            add_auth(101, base_t + 1060, "logon", "bob", "192.0.2.9", "invalid credentials",
                     _win_xml("4625", "bob", "192.0.2.9", status="0xc000006a"))
            add_auth(102, base_t + 1120, "logon", "bob", "192.0.2.9", "success",
                     _win_xml("4624", "bob", "192.0.2.9"))
            # Kerberos 4769 RC4 ticket
            add_auth(103, base_t + 2000, "kerberos", "alice", "192.0.2.5", "success",
                     _win_xml("4769", "alice", "192.0.2.5", svc="MSSQLSvc/db01.example.local:1433", enc="0x17"),
                     via="MSSQLSvc/db01.example.local:1433 (0x17)")
            # Elevated Token 4624
            add_auth(104, base_t + 2500, "logon", "admin_ops", "192.0.2.5", "success",
                     _win_xml("4624", "admin_ops", "192.0.2.5", elevated="%%1842"))
            # Explicit credential 4648
            add_auth(105, base_t + 3000, "logon", "charlie", "198.51.100.42", "success",
                     _win_xml("4648", "charlie", "198.51.100.42"))

            auth_store._auth_blocks(con, run_done, auth_lines)
            con.commit()
        finally:
            con.close()

        # Baseline before compaction
        pre_events = list(auth_store.events(ed))
        pre_auth = auth_report.analyse(pre_events)
        pre_kerb = kerberos.analyze_kerberos(ed)
        self.assertEqual(len(pre_events), 46)

        res = sc.compact_mapper_db(ed)
        self.assertGreater(res["kind_ex_dropped"], 30)
        self.assertGreater(res["auth_raw_stripped"], 30)
        self.assertEqual(res["seen_dropped"], 40)
        self.assertTrue(res["vacuumed"])

        # Verify kind_ex kept anomalous hour, PowerShell hour, first & last hour
        con = sqlite3.connect(str(db))
        try:
            kept_hrs = {r[0] for r in con.execute("SELECT hr FROM kind_ex WHERE sig='sig-hb'")}
            self.assertIn(base_hr, kept_hrs)
            self.assertIn(base_hr + 49, kept_hrs)
            self.assertTrue({anom_hr - 1, anom_hr, anom_hr + 1} <= kept_hrs)
            self.assertIn(ps_hr, kept_hrs)
            self.assertLessEqual(len(kept_hrs), sc.MAX_KIND_EX_PER_SIG + 4)
            # Completed run seen cleared; unfinished run seen preserved
            self.assertEqual(con.execute("SELECT count(*) FROM seen WHERE run=?", (run_done,)).fetchone()[0], 0)
            self.assertEqual(con.execute("SELECT count(*) FROM seen WHERE run=?", (run_open,)).fetchone()[0], 1)
            # anom_hit preserved
            self.assertEqual(con.execute("SELECT count(*) FROM anom_hit").fetchone()[0], 1)
        finally:
            con.close()

        # Verify 100% auth event count, auth analysis, and Kerberos stats parity!
        post_events = list(auth_store.events(ed))
        self.assertEqual(len(post_events), len(pre_events))
        post_auth = auth_report.analyse(post_events)
        self.assertEqual(
            [(a["account"], a["attempts"], a["success"], a["invalid credentials"]) for a in post_auth["accounts"]],
            [(a["account"], a["attempts"], a["success"], a["invalid credentials"]) for a in pre_auth["accounts"]],
        )
        post_kerb = kerberos.analyze_kerberos(ed)
        for k in ("logon_4624", "logon_4625", "explicit_4648", "tgs_requests", "rc4_tickets",
                  "kerb_logons", "elevated_logons"):
            self.assertEqual(post_kerb["stats"][k], pre_kerb["stats"][k], f"kerberos stat mismatch on {k}")

        # Verify raw proof kept on EVERY relevant event AND on first 3 + last 1 of routine alice logons
        alice_ok = [e for e in post_events if e["account"] == "alice" and e["kind"] == "logon"]
        self.assertEqual(len(alice_ok), 40)
        self.assertTrue(all(e["raw"] for e in alice_ok[:3]))
        self.assertTrue(alice_ok[-1]["raw"])
        self.assertTrue(any(e["raw"] == "" and e.get("event_id") == "4624" for e in alice_ok[3:-1]))
        for e in post_events:
            if e["account"] in ("bob", "admin_ops", "charlie") or e["kind"] == "kerberos":
                self.assertTrue(e["raw"], f"lost raw proof on relevant event {e}")

    def test_idle_compaction_respects_active_jobs_and_detects_stale_parsers(self):
        from app.services import workbench as wb
        saved_root = wb.INV_ROOT
        self.addCleanup(lambda: setattr(wb, "INV_ROOT", saved_root))
        wb.INV_ROOT = self.root / "investigations"
        inv = wb.INV_ROOT / "case-idle"
        nd = inv / "network" / "net-01"
        (nd / "findings").mkdir(parents=True)
        (inv / "investigation.json").write_text(json.dumps({"slug": "case-idle", "name": "Idle Test"}), encoding="utf-8")
        _make_attack_db(nd / "attack.db")
        (nd / "analysis.view.json").write_text('{"ok": true}', encoding="utf-8")
        (nd / "findings" / "summary.json").write_text('{"counts": {}}', encoding="utf-8")
        (nd / "requests.jsonl").write_text("x" * 20000, encoding="utf-8")

        # Mark an active job -> app is NOT idle -> idle compactor must do nothing!
        jd = inv / "jobs" / "job-active"
        jd.mkdir(parents=True)
        (jd / "job.json").write_text(json.dumps({"id": "job-active", "kind": "entities", "status": "queued"}),
                                     encoding="utf-8")
        self.assertFalse(wb.is_app_idle())
        self.assertEqual(wb.compact_idle_tick(), [])
        self.assertTrue((nd / "requests.jsonl").is_file())

        # Finish the job -> app IS idle -> idle compactor runs and reclaims space!
        (jd / "job.json").write_text(json.dumps({"id": "job-active", "kind": "entities", "status": "done"}),
                                     encoding="utf-8")
        self.assertTrue(wb.is_app_idle())
        done = wb.compact_idle_tick()
        self.assertEqual(len(done), 1)
        self.assertFalse((nd / "requests.jsonl").exists())

        # Verify parser-version staleness flag on mapper_meta
        ed = inv / "entities"
        ed.mkdir(parents=True, exist_ok=True)
        con = sqlite3.connect(str(ed / "mapper.db"))
        try:
            con.execute("CREATE TABLE mapper_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            con.execute("INSERT INTO mapper_meta VALUES ('parser_versions', '{\"app\": 1}')")
            con.commit()
        finally:
            con.close()
        self.assertTrue(sc.inspect_investigation(inv)["parsers_stale"])


if __name__ == "__main__":
    unittest.main()
