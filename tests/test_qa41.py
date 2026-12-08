"""Stage 4.1 QA fix pass: export scale and correctness, grouping keys, missed caps, report usability."""
import csv
import io
import json
import re
import sqlite3
import sys
import tempfile
import unittest
import unittest.mock
from collections import Counter
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import attack_store  # noqa: E402
import auth_analysis as aa  # noqa: E402
import bf_check  # noqa: E402
from app.services import attack_map as am  # noqa: E402
from export_data import read_export  # noqa: E402


def make_store(nd, grps, ips=2, payloads=1):
    """attack.db: address i alone in source set i; grps = [(payload, srcset, t, requests, statuses)]."""
    nd.mkdir(parents=True)
    db = sqlite3.connect(nd / "attack.db")
    db.executescript(attack_store.SCHEMA + attack_store.AGG_SCHEMA
                     + "CREATE TABLE res(id INTEGER PRIMARY KEY, kind TEXT, value TEXT);"
                       "CREATE TABLE res_pay(res INTEGER, payload INTEGER);")
    for i in range(1, ips + 1):
        db.execute("INSERT INTO ip VALUES (?, ?)", (i, f"10.0.0.{i}"))
        db.execute("INSERT INTO srcset VALUES (?, 1)", (i,))
        db.execute("INSERT INTO srcset_ip VALUES (?, ?)", (i, i))
    for pid in range(1, payloads + 1):
        db.execute("INSERT INTO target VALUES (?, 's.example', ?)", (pid, f"/p{pid}"))
        db.execute("INSERT INTO payload (id, uid, cat, attack, phase, target, param, value, requests) "
                   "VALUES (?, ?, 'sqli', 1, 'probing', ?, 'q', ?, 1)", (pid, f"u{pid}", pid, f"' or {pid}=1"))
    for pid, sid, t, n, st in grps:
        db.execute("INSERT INTO grp (payload, target, t, requests, srcset, statuses) VALUES (?, ?, ?, ?, ?, ?)",
                   (pid, pid, t, n, sid, st))
    attack_store.aggregates(db, log=lambda m: None)
    db.commit()
    db.close()
    attack_store.update(nd / "attack.db", log=lambda m: None)


def write_auth_csv(nd, rows):
    ed = nd.parent.parent / "entities"
    ed.mkdir(exist_ok=True)
    cols = ["time_utc", "kind", "result", "meaning", "account", "target", "target_host", "src_ip", "src_host",
            "os_user", "program", "privilege", "auth", "via", "sourcetype"]
    with open(ed / "auth_events.csv", "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(cols)
        for r in rows:
            w.writerow([r.get(c, "") for c in cols])


class ExportScaleTest(unittest.TestCase):
    """F1: the export's work grows with the nodes, not nodes x payload pages x payload rows."""

    def statements(self, heavy):
        stmts = [0]
        real = am._db

        def counted(p):
            db = real(p)
            db.set_trace_callback(lambda s: stmts.__setitem__(0, stmts[0] + 1))
            return db
        with tempfile.TemporaryDirectory() as t:
            nd = Path(t) / "inv" / "network" / "j1"
            make_store(nd, [(p, 1, 1000 + p, 1, "200") for p in range(1, heavy + 1)], ips=1, payloads=heavy)
            write_auth_csv(nd, [{"time_utc": "2026-11-26 00:00:00", "result": "failure", "account": "A",
                                 "target_host": f"db{i}", "src_ip": "10.9.0.1"} for i in range(4)])
            reads = Counter()
            real_ev = am._auth_events
            with unittest.mock.patch.object(am, "_db", counted), \
                    unittest.mock.patch.object(am, "_auth_events", lambda nd_: (reads.update(["r"]), real_ev(nd_))[1]):
                am.export(nd)
        return stmts[0], reads["r"]

    def test_statements_do_not_grow_with_payloads(self):
        small, _ = self.statements(20)
        big, _ = self.statements(700)
        self.assertEqual(small, big)

    def test_auth_events_read_once_by_the_export(self):
        _, reads = self.statements(5)
        self.assertLessEqual(reads, 2)          # summary2 once, the database details once (not once per server)


class ExportRowsTest(unittest.TestCase):
    """F3, F4: a payload's figures are those of the node opened; every address of every source set is reachable."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.nd = Path(self.tmp.name) / "inv" / "network" / "j1"
        make_store(self.nd, [(1, 1, 1000, 10, "403"), (1, 2, 2000, 500, "200")])

    def test_export_keeps_figures_per_node(self):
        _html, data_js = am.export(self.nd)
        x = read_export(data_js)
        a1, a2 = x["details"]["node:10.0.0.1"]["list"], x["details"]["node:10.0.0.2"]["list"]
        self.assertEqual(a1, [[1, 1000, 10, ["403"], [1]]])
        self.assertEqual(a2, [[1, 2000, 500, ["200"], [2]]])
        pay = x["pays"]["1"]
        for k in ("t", "n", "statuses", "srcs", "srcset"):
            self.assertNotIn(k, pay)
        self.assertEqual(x["srcsets"], {"1": ["10.0.0.1"], "2": ["10.0.0.2"]})

    def test_row_lists_addresses_of_every_source_set(self):
        row = am.detail2(self.nd, {"sites": ["s.example"]})["list"][0]
        self.assertEqual(row["srcs"], ["10.0.0.1", "10.0.0.2"])
        self.assertEqual(row["nsrcs"], 2)
        self.assertEqual(am.srcset(self.nd, row["srcset"], 1)["ips"], ["10.0.0.2"])

    def test_export_part_size_is_bounded(self):
        with unittest.mock.patch.object(am, "EXPORT_PART_BYTES", 2000):
            make_store(Path(self.tmp.name) / "inv2" / "network" / "j1",
                       [(p, 1, 1000 + p, 1, "200") for p in range(1, 120)], ips=1, payloads=119)
            _html, data_js = am.export(Path(self.tmp.name) / "inv2" / "network" / "j1")
        parts = json.loads(re.search(r"= (\[.*\]);", data_js, re.S).group(1))
        self.assertGreater(len(parts), 2)
        x = read_export(data_js)
        self.assertEqual(len(x["pays"]), 119)
        self.assertEqual(len(x["details"]["node:10.0.0.1"]["list"]), 119)


class GroupingKeysTest(unittest.TestCase):
    """F6: events that differ in how or where they logged on are not merged."""

    def test_auth_method_splits_groups(self):
        evs = [dict(result="success", t=1, auth="Kerberos"), dict(result="success", t=2, auth="NTLM")]
        self.assertEqual(len(aa._groups(evs, aa.EVENT_KEY)), 2)

    def test_database_rows_split_by_target_and_privilege(self):
        with tempfile.TemporaryDirectory() as t:
            nd = Path(t) / "inv" / "network" / "j1"
            nd.mkdir(parents=True)
            base = {"time_utc": "2026-11-26 00:00:00", "result": "success", "account": "SYS", "target_host": "dbh"}
            write_auth_csv(nd, [dict(base, target="PDB1"), dict(base, target="PDB2"),
                                dict(base, target="PDB1", privilege="SYSDBA"), dict(base, target="PDB1", os_user="x"),
                                dict(base, target="PDB1", via="link1"), dict(base, target="PDB1", auth="OS")])
            self.assertEqual(len(am.db_detail(nd, "dbh")["list"]), 6)


class WholeTargetHostTest(unittest.TestCase):
    def test_outbound_targets_not_trimmed(self):
        hosts = [f"h{i:03d}.very-long-domain-name.example" for i in range(30)]
        raw = ("Fatal NI connect error 12541, connecting to:\n (DESCRIPTION=(ADDRESS_LIST="
               + "".join(f"(ADDRESS=(PROTOCOL=TCP)(HOST={h})(PORT=1521))" for h in hosts)
               + ")(CONNECT_DATA=(SERVICE_NAME=S)(CID=(PROGRAM=p)(HOST=me)(USER=u))))\n\n")
        out = [e for e in aa.p_alert(raw, {"host": "me", "t": 1}) if e["kind"] == "outbound failure"]
        self.assertEqual(out[0]["target_host"], ", ".join(hosts))


class BfCheckWrapTest(unittest.TestCase):
    """F13: a long account list wraps onto indented lines instead of one unreadable line."""

    def test_accounts_wrap(self):
        x = {"n": Counter({"invalid credentials": 500}), "accounts": Counter({f"ACCOUNT{i:03d}": 1 for i in range(500)}),
             "codes": Counter(), "first": 1000.0, "last": 2000.0, "kinds": Counter()}
        out = bf_check.table([(("src1", "dst1"), x)], None)
        lines = out.splitlines()
        self.assertLessEqual(max(len(l) for l in lines), 200)
        body = "\n".join(lines[1:])
        for i in range(500):
            self.assertIn(f"ACCOUNT{i:03d} 1", body)


class ConfirmDialogTest(unittest.TestCase):
    """F12: the confirmation dialog scrolls its text and keeps its buttons on screen."""

    def test_dialog_scrolls(self):
        js = (ROOT / "app/static/js/main.js").read_text(encoding="utf-8")
        dlg = re.search(r"dialog\.vconfirm \{([^}]*)\}", js).group(1)
        body = re.search(r"dialog\.vconfirm \.vc-b \{([^}]*)\}", js).group(1)
        self.assertIn("max-height", dlg)
        self.assertIn("overflow-y:auto", body.replace(" ", ""))
        self.assertIn("overflow-wrap:anywhere", body.replace(" ", ""))


class TemplatesTest(unittest.TestCase):
    """F2, F5, F8-F11: the pages' own fixes (structure checks; behaviour checked in the browser)."""

    def src(self, f):
        return (ROOT / f).read_text(encoding="utf-8")

    def test_offline_map_reads_parts_and_pages_addresses(self):
        s = self.src("attack_map_app.html")
        self.assertIn("delete window.ATTACK_MAP_DATA_Z", s)
        self.assertNotIn("Uint8Array.from(atob(", s)
        self.assertRegex(s, r"ips\.slice\(o, o \+ \w+\)")
        self.assertNotIn("selList.indexOf(", s)

    def test_network_map_detail_not_cut(self):
        s = self.src("network_map_template.html")
        self.assertNotIn("first 300 of", s)
        self.assertIn('id="nmmore"', s)                 # every payload a page at a time

    def test_auth_report_table(self):
        s = self.src("auth_report_template.html")
        self.assertNotIn("rows.indexOf(", s)
        self.assertNotIn("if(sort){", s)
        self.assertIn("textContent=''", s.replace(" ", "").replace('"', "'"))
        self.assertIn("r.hosts.length>3", s.replace(" ", ""))

    def test_credentials_no_quadratic_index(self):
        s = self.src("credentials.py")
        self.assertNotIn("D.items.indexOf(", s)
        self.assertNotIn(".join('|'), 'g')", s)

    def test_pivot_sample_header_counts_every_connection(self):
        s = self.src("pivot_graph_template.html")
        self.assertNotIn("if(sm.length)tot+=e.count", s)


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(__import__("shutil").which("node"), "needs node")
class SecretMatcherTest(unittest.TestCase):
    """F9: the credentials report finds every secret in one pass (leftmost, longest, not overlapping)."""

    def test_matches_like_the_alternation_did(self):
        import subprocess
        import credentials
        js = credentials._JS
        a = js.index("const find=")
        b = js.index("})();", a) + len("})();")
        words = ["abc", "abcd", "bcd", "xab", "s3cr3t", "é€x"]
        texts = ["zabcdz", "xabcd", "bcd abc", "nothing", "a s3cr3t and s3cr3ts", "é€xé€x", "xxabcabcd"]
        prog = ("const F=" + json.dumps([[w, w] for w in words]) + ";" + js[a:b]
                + "process.stdout.write(JSON.stringify(" + json.dumps(texts) + ".map(t=>find(t).map(([x,y])=>t.slice(x,y)))))")
        got = json.loads(subprocess.run(["node", "-e", prog], capture_output=True, text=True, encoding="utf-8",
                                        check=True).stdout)

        def naive(t):          # leftmost; at one start the longest word
            out, i = [], 0
            while i < len(t):
                ws = [w for w in words if t.startswith(w, i)]
                if ws:
                    w = max(ws, key=len)
                    out.append(w)
                    i += len(w)
                else:
                    i += 1
            return out
        self.assertEqual(got, [naive(t) for t in texts])
