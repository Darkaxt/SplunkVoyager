"""Module 4, Linux & Unix Execution (docs/modules/linux.md): built-in typed module (4i) reading
multi-record Linux auditd events (via unix_audit.AuditAssembler / coalesce), coalesced audit JSON,
and Unix syslog/daemon execution, privilege-change and session records (sudo, su, cron, sshd).

Drives the real public pipeline (mapper_store.RawSink -> Incident.analyze), with invented fixtures
only (RFC 5737 / RFC 3849 addresses, example.net / example.com hosts and accounts).
"""
import base64
import json
import shutil
import sqlite3
import tempfile
import unittest
from unittest import mock
import zipfile
from pathlib import Path
from urllib.parse import quote

from voyager import analyzers, common, mapper_store
from voyager.analyzers import incident
from voyager.analyzers.anomalies import semantic
from voyager.analyzers.incident import temporal

T0 = common.to_epoch("2026-03-05T07:02:00Z")
FIXTURE = Path(__file__).parent / "fixtures" / "linux"
RECORDS = json.loads((FIXTURE / "records.json").read_text(encoding="utf-8"))
FORMS = ("plain", "base64", "url")
EXECUTION = ("syscall", "argv", "cwd", "exe-path", "title", "eoe")


def wire(raw, form):
    if form == "base64":
        return "base64:" + base64.b64encode(raw.encode("utf-8")).decode("ascii")
    return quote(raw, safe="") if form == "url" else raw


def ev(raw, dt=0, *, form="plain", st="corp:audit", host="exec.example.net", idx="main"):
    return {"_time": T0 + dt, "host": host, "sourcetype": st, "index": idx, "_raw": wire(raw, form)}


class _LinuxCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        self.ed = Path(tmp) / "entities"
        self.ed.mkdir(parents=True)
        self.mod = analyzers.installed()["linux"]

    def pull(self, events, folder="a", st="corp:audit"):
        d = self.ed / "seeds" / "01_k" / "raw" / folder
        d.mkdir(parents=True, exist_ok=True)
        sink = mapper_store.RawSink(self.ed, d, {"index": "main", "sourcetype": st})
        w = {"n": 1, "earliest": int(min(e["_time"] for e in events) - 60),
             "latest": int(max(e["_time"] for e in events) + 60)}
        try:
            sink.begin(w)
            sink.rows(events)
            sink.commit(w, len(events))
        finally:
            sink.close()

    def report_out(self):
        out = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, out, True)
        an = analyzers.discover(None)["incident"]
        an.analyze(an.events(self.ed), out, {"entities_dir": str(self.ed)})
        return out, (out / "incident_report.md").read_text(encoding="utf-8")

    def report(self):
        return self.report_out()[1]

    def q(self, sql, *args):
        con = sqlite3.connect(self.ed / "mapper.db")
        try:
            return con.execute(sql, args).fetchall()
        finally:
            con.close()

    @staticmethod
    def cov_line(md):
        return next(x for x in md.splitlines() if x.startswith("- **Coverage: linux**"))


class LinuxModuleTests(_LinuxCase):

    def test_report_version_and_discovery(self):
        self.assertGreaterEqual(incident.REPORT_VERSION, 89)
        self.assertEqual(self.mod.name, "linux")
        self.assertTrue(self.mod.module)
        self.assertEqual(self.mod.consumes, {"unix": None})

    def test_auditd_execve_plain_base64_and_url_parity_and_secret_masking(self):
        for form in FORMS:
            with self.subTest(form=form):
                self.setUp()
                rows = []
                for i, name in enumerate(EXECUTION):
                    raw = RECORDS[name]
                    if name == "syscall" and form == "plain":
                        # Relay host must NOT overwrite native audit node=exec.example.net
                        raw = f"<85>1 2026-03-05T07:02:00Z relay.example.net auditd 1 - - {raw}"
                    rows.append(ev(raw, dt=i, form=form, host="relay.example.net"))
                self.pull(rows)
                md = self.report()
                findings = self.mod.findings(self.ed)
                exec_f = [f for f in findings if f["rule"] == "linux.exec"]
                self.assertEqual(len(exec_f), 1)
                f = exec_f[0]
                self.assertIn("alice", f["title"])
                self.assertIn("/usr/bin/example-reader", f["title"])
                self.assertIn("exec.example.net", f["title"])
                self.assertEqual(f["hosts"], ["exec.example.net"])
                self.assertIn("alice", f["accounts"])
                self.assertIn("euid 0", f["detail"])
                self.assertIn("auid 1001", f["detail"])
                self.assertIn("/home/alice", f["detail"])
                self.assertIn("example-reader --password ****", f["detail"])
                self.assertIn("succeeded", f["detail"])
                self.assertTrue(f["proof"] and f["proof"][0]["records"])
                # Secret value must NEVER appear in report, an_obs, or an_evidence
                self.assertNotIn("fixture marker", md)
                obs_bodies = [r[0] for r in self.q("SELECT body FROM an_obs WHERE analyzer='linux'")]
                self.assertTrue(all("fixture marker" not in b for b in obs_bodies))
                self.assertEqual(self.q("SELECT count(*) FROM an_evidence")[0][0], 0)
                # Report renders the finding and complete coverage
                self.assertIn("alice ran /usr/bin/example-reader", md)
                self.assertIn("complete", self.cov_line(md))

    def test_plain_and_decoded_copies_of_one_audit_group_count_once_with_all_proof_refs(self):
        plain_rows = [ev(RECORDS[name], dt=i, form="plain") for i, name in enumerate(EXECUTION)]
        b64_rows = [ev(RECORDS[name], dt=i, form="base64") for i, name in enumerate(EXECUTION)]
        self.pull(plain_rows + b64_rows)
        exec_f = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.exec"]
        self.assertEqual(len(exec_f), 1, "plain and base64 copies of one audit group must produce one finding")
        self.assertGreaterEqual(len(exec_f[0]["proof"][0]["records"]), 2)

    def test_late_duplicate_parts_and_incomplete_audit_groups_honest_coverage(self):
        # 1) Late duplicate CWD after EOE must NOT emit a second finding
        rows = [ev(RECORDS[name], dt=i) for i, name in enumerate(EXECUTION)]
        rows.append(ev(RECORDS["cwd"], dt=10))
        self.pull(rows)
        exec_f = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.exec"]
        self.assertEqual(len(exec_f), 1)
        self.assertNotIn("incomplete", exec_f[0]["detail"].lower())

        # 2) Missing EOE (closed on end) -> finding says incomplete AND coverage is incomplete (never complete)
        self.setUp()
        no_eoe = [ev(RECORDS[name], dt=i) for i, name in enumerate(EXECUTION[:-1])]
        self.pull(no_eoe)
        md = self.report()
        exec_f = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.exec"]
        self.assertEqual(len(exec_f), 1)
        self.assertIn("incomplete", exec_f[0]["detail"].lower())
        self.assertIn("incomplete", self.cov_line(md))

        # 3) Malformed auditd record alone -> coverage is incomplete, NEVER verified_zero
        self.setUp()
        self.pull([ev("node=exec.example.net type=SYSCALL msg=audit(bad:81): arch=c000003e", dt=0)])
        md_bad = self.report()
        self.assertEqual(self.mod.findings(self.ed), [])
        self.assertIn("incomplete", self.cov_line(md_bad))

    def test_stream_node_time_serial_isolation_and_order_independence(self):
        # Same serial=81 on different hosts and timestamps must never mix CWD/argv
        rows = [
            ev(RECORDS["syscall"], dt=0, host="relay.example.net"),
            ev(RECORDS["cwd"].replace("exec.example.net", "other.example.net"), dt=1, host="relay.example.net"),
            ev(RECORDS["cwd"].replace("1772694100.012", "1772694101.012"), dt=2, host="relay.example.net"),
            ev(RECORDS["title"], dt=3, host="relay.example.net"),
            ev(RECORDS["eoe"], dt=4, host="relay.example.net"),
        ]
        self.pull(rows)
        exec_f = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.exec"]
        self.assertEqual(len(exec_f), 1)
        self.assertNotIn("/home/alice", exec_f[0]["detail"])
        self.assertIn("example-reader --quiet", exec_f[0]["detail"])

    def test_coalesced_json_and_explicit_session_origin_never_by_pid_or_time(self):
        # 1) Coalesced JSON parity across plain / base64 / url
        for form in FORMS:
            with self.subTest(form=form):
                self.setUp()
                self.pull([ev(RECORDS["coalesced"], dt=0, form=form)])
                exec_f = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.exec"]
                self.assertEqual(len(exec_f), 1)
                self.assertIn("alice", exec_f[0]["title"])
                self.assertIn("euid 0", exec_f[0]["detail"])
                self.assertIn("/home/alice", exec_f[0]["detail"])

        # 2) Explicit audit USER_LOGIN strictly before SYSCALL with SAME (host, ses=7) links session origin
        self.setUp()
        login_line = ('node=exec.example.net type=USER_LOGIN msg=audit(1772694090.000:79): '
                      'pid=410 uid=0 auid=1001 ses=7 msg=\'op=login acct="alice" exe="/usr/sbin/sshd" '
                      'addr=203.0.113.17 terminal=/dev/pts/2 res=success\'')
        rows = [ev(login_line, dt=0)] + [ev(RECORDS[n], dt=10 + i) for i, n in enumerate(EXECUTION)]
        self.pull(rows)
        exec_f = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.exec"]
        self.assertEqual(len(exec_f), 1)
        self.assertIn("203.0.113.17", exec_f[0]["addresses"])
        self.assertIn("203.0.113.17", exec_f[0]["detail"])

        # 3) Same-instant USER_LOGIN does NOT claim "after", says same instant
        self.setUp()
        same_login = login_line.replace("1772694090.000:79", "1772694100.012:79")
        rows_same = [ev(same_login, dt=0)] + [ev(RECORDS[n], dt=i) for i, n in enumerate(EXECUTION)]
        self.pull(rows_same)
        exec_same = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.exec"]
        self.assertEqual(len(exec_same), 1)
        self.assertIn("same instant", exec_same[0]["detail"].lower())

        # 4) sshd Accepted login + audit SYSCALL sharing ppid=410 and close time WITHOUT shared audit ses
        #    MUST NOT fabricate a session link!
        self.setUp()
        rows_no_link = [ev(RECORDS["sshd"], dt=0, st="corp:auth")] + [
            ev(RECORDS[n], dt=2 + i) for i, n in enumerate(EXECUTION)
        ]
        self.pull(rows_no_link)
        exec_nl = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.exec"]
        self.assertEqual(len(exec_nl), 1)
        self.assertNotIn("203.0.113.17", exec_nl[0]["addresses"])
        self.assertNotIn("203.0.113.17", exec_nl[0]["detail"])

    def test_privilege_changes_sudo_su_setuid_and_history_not_execution(self):
        # 1) sudo with secret flag + su + setuid + history across all 3 encodings
        sudo_secret = RECORDS["sudo"].replace("/usr/bin/id", "/usr/bin/id --token=topsecret99")
        setuid_eoe = "node=exec.example.net type=EOE msg=audit(1772694103.300:84):"
        for form in FORMS:
            with self.subTest(form=form):
                self.setUp()
                rows = [
                    ev(sudo_secret, dt=0, form=form, st="corp:auth"),
                    ev(RECORDS["su"], dt=1, form=form, st="corp:auth"),
                    ev(RECORDS["setuid"], dt=2, form=form, st="corp:audit"),
                    ev(setuid_eoe, dt=2, form=form, st="corp:audit"),
                    ev(RECORDS["history"], dt=3, form=form, st="corp:history"),
                ]
                self.pull(rows)
                md = self.report()
                findings = self.mod.findings(self.ed)
                priv = [f for f in findings if f["rule"] == "linux.privilege"]
                self.assertEqual(len(priv), 3)
                # sudo: invoker alice -> target root, tty/cwd preserved, secret masked, exit not claimed
                sudo_f = next(f for f in priv if "sudo" in f["title"].lower())
                self.assertIn("alice", sudo_f["title"])
                self.assertIn("root", sudo_f["title"])
                self.assertIn("pts/2", sudo_f["detail"])
                self.assertIn("/home/alice", sudo_f["detail"])
                self.assertIn("sudo allowed (command run not confirmed)", sudo_f["detail"])
                self.assertNotIn("topsecret99", sudo_f["detail"])
                self.assertIn("--token=****", sudo_f["detail"])
                self.assertNotIn("topsecret99", md.split("## Credentials found")[0])
                for o in self.mod.observations(self.ed):
                    self.assertNotIn("topsecret99", json.dumps(o["body"]))
                # su: actor alice -> target root
                su_f = next(f for f in priv if "via su" in f["title"].lower())
                self.assertIn("alice", su_f["title"])
                self.assertIn("root", su_f["title"])
                self.assertIn("alice", su_f["accounts"])
                self.assertIn("root", su_f["accounts"])
                # setuid: explicit syscall
                setuid_f = next(f for f in priv if "setuid" in f["title"].lower())
                self.assertIn("succeeded", setuid_f["detail"])
                self.assertNotIn("explicit set-ID syscall observed", setuid_f["detail"])
                # history MUST NEVER produce an execution finding
                self.assertEqual([f for f in findings if f["rule"] == "linux.exec"], [])

        # 2) sudo error line counts as a failed privilege attempt, never execution
        self.setUp()
        sudo_err = ("<85>1 2026-03-05T07:02:05Z exec.example.net sudo 415 - - alice : "
                    "user NOT in sudoers ; TTY=pts/2 ; PWD=/home/alice ; USER=root ; TSID=0B ; COMMAND=/usr/bin/id")
        self.pull([ev(sudo_err, dt=5, st="corp:auth")])
        findings = self.mod.findings(self.ed)
        priv_err = [f for f in findings if f["rule"] == "linux.privilege"]
        self.assertEqual(len(priv_err), 1)
        self.assertIn("failed sudo", priv_err[0]["title"].lower())
        self.assertIn("alice", priv_err[0]["title"])
        self.assertIn("root", priv_err[0]["title"])
        self.assertIn("0B", priv_err[0]["detail"])
        self.assertIn("sudo denied (command did not run)", priv_err[0]["detail"])
        self.assertEqual([f for f in findings if f["rule"] == "linux.exec"], [])

        # 3) True identical repeats of a sudo command in the same session fold into one finding with full count & proof
        self.setUp()
        self.pull([
            ev(RECORDS["sudo"].replace("07:02:02Z", f"07:02:0{2 + i}Z"), dt=i, st="corp:auth")
            for i in range(3)
        ])
        priv_grp = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.privilege"]
        self.assertEqual(len(priv_grp), 1)
        self.assertEqual(priv_grp[0]["count"], 3)
        self.assertEqual(len(priv_grp[0]["proof"][0]["records"]), 3)

    def test_persistence_touches_require_create_or_delete_not_normal_path(self):
        write_eoe = "node=exec.example.net type=EOE msg=audit(1772694102.230:83):"
        # 1) openat CREATE on all 4 persistence categories
        rows = [
            ev(RECORDS["write"].replace("items=0", "items=4") + " items=4", dt=0),
            ev(RECORDS["cron-path"], dt=0),
            ev(RECORDS["unit-path"], dt=0),
            ev(RECORDS["keys-path"], dt=0),
            ev(RECORDS["profile-path"], dt=0),
            ev(write_eoe, dt=0),
        ]
        self.pull(rows)
        pers = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.persistence"]
        self.assertEqual(len(pers), 1)
        self.assertEqual(pers[0]["severity"], "high")
        for needle in ("cron", "systemd", "authorized_keys", "shell profile"):
            self.assertIn(needle, pers[0]["detail"].lower())
        self.assertIn("file created (content not seen)", pers[0]["detail"])

        # 2) openat with nametype=NORMAL on /etc/profile (read only!) MUST NOT trigger persistence
        self.setUp()
        normal_path = RECORDS["profile-path"].replace("/home/alice/.profile", "/etc/profile").replace("CREATE", "NORMAL").replace("item=3", "item=0")
        rows_norm = [
            ev(RECORDS["write"] + " items=1", dt=0),
            ev(normal_path, dt=0),
            ev(write_eoe, dt=0),
        ]
        self.pull(rows_norm)
        self.assertEqual([f for f in self.mod.findings(self.ed) if f["rule"] == "linux.persistence"], [])

        # 3) Relative persistence path resolves ONLY with trusted CWD from same group
        self.setUp()
        rel_path = 'node=exec.example.net type=PATH msg=audit(1772694102.230:83): item=0 name="authorized_keys" nametype=CREATE'
        rel_cwd = 'node=exec.example.net type=CWD msg=audit(1772694102.230:83): cwd="/home/alice/.ssh"'
        self.pull([ev(RECORDS["write"] + " items=1", dt=0), ev(rel_cwd, dt=0), ev(rel_path, dt=0), ev(write_eoe, dt=0)])
        pers_rel = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.persistence"]
        self.assertEqual(len(pers_rel), 1)
        self.assertIn("/home/alice/.ssh/authorized_keys", pers_rel[0]["detail"])

        # Without CWD, relative authorized_keys is NOT guessed as persistence
        self.setUp()
        self.pull([ev(RECORDS["write"] + " items=1", dt=0), ev(rel_path, dt=0), ev(write_eoe, dt=0)])
        self.assertEqual([f for f in self.mod.findings(self.ed) if f["rule"] == "linux.persistence"], [])

    def test_socket_connect_attempt_is_never_called_traffic(self):
        net_eoe = "node=exec.example.net type=EOE msg=audit(1772694101.122:82):"
        for form in FORMS:
            with self.subTest(form=form):
                self.setUp()
                rows = [
                    ev(RECORDS["network"], dt=0, form=form),
                    ev(RECORDS["sockaddr"], dt=0, form=form),
                    ev(net_eoe, dt=0, form=form),
                ]
                self.pull(rows)
                sock = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.socket_attempt"]
                self.assertEqual(len(sock), 1)
                self.assertIn("198.51.100.25:443", sock[0]["title"])
                self.assertIn("198.51.100.25", sock[0]["addresses"])
                self.assertIn("failed", sock[0]["detail"].lower())
                self.assertIn("-111", sock[0]["detail"])
                self.assertIn("connect attempt only (no traffic seen)", sock[0]["detail"])

    def test_sshd_forced_command_and_cron_command(self):
        ssh_cmd = "<85>1 2026-03-05T07:02:01Z exec.example.net sshd 411 - - Starting session: command '/usr/bin/uname -a' for alice from 203.0.113.17 port 51008"
        self.pull([
            ev(ssh_cmd, dt=0, st="corp:auth"),
            ev(RECORDS["cron"], dt=4, st="corp:cron"),
        ])
        exec_f = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.exec"]
        self.assertEqual(len(exec_f), 2)
        ssh_f = next(f for f in exec_f if "SSH command" in f["title"])
        self.assertIn("203.0.113.17", ssh_f["title"])
        self.assertEqual(ssh_f["addresses"], ["203.0.113.17"])
        cron_f = next(f for f in exec_f if "Cron" in f["title"])
        self.assertIn("alice", cron_f["title"])
        self.assertIn("cron started it (exit not logged)", cron_f["detail"])

    def test_persistence_techniques_and_no_web_roots_advice(self):
        write_eoe = "node=exec.example.net type=EOE msg=audit(1772694102.230:83):"
        cases = (
            ("cron-path", "T1053.003", ("T1543.002", "T1098.004", "T1546.004")),
            ("unit-path", "T1543.002", ("T1053.003", "T1098.004", "T1546.004")),
            ("keys-path", "T1098.004", ("T1053.003", "T1543.002", "T1546.004")),
            ("profile-path", "T1546.004", ("T1053.003", "T1543.002", "T1098.004")),
        )
        for key, want_tech, other_techs in cases:
            with self.subTest(path=key):
                self.setUp()
                path_line = RECORDS[key].replace("item=1", "item=0").replace("item=2", "item=0").replace("item=3", "item=0")
                self.pull([ev(RECORDS["write"] + " items=1", dt=0), ev(path_line, dt=0), ev(write_eoe, dt=0)])
                md = self.report()
                self.assertIn(want_tech, md)
                for ot in other_techs:
                    self.assertNotIn(ot, md)
                self.assertNotIn("T1505.003", md)
                self.assertNotIn("web roots", md.lower())
                self.assertIn("file created (content not seen)", md)

        # Multi-class persistence touch lists every touched class's technique and never web roots
        self.setUp()
        self.pull([
            ev(RECORDS["write"] + " items=4", dt=0),
            ev(RECORDS["cron-path"], dt=0),
            ev(RECORDS["unit-path"], dt=0),
            ev(RECORDS["keys-path"], dt=0),
            ev(RECORDS["profile-path"], dt=0),
            ev(write_eoe, dt=0),
        ])
        md_all = self.report()
        self.assertIn("T1053.003, T1543.002, T1098.004, T1546.004", md_all)
        self.assertNotIn("T1505.003", md_all)
        self.assertNotIn("web roots", md_all.lower())

    def test_prefilter_ignores_unrelated_prose(self):
        prose = [
            "GET /docs/sudo-and-execve-authorized_keys HTTP/1.1 200",
            '{"level":"INFO","message":"reviewed cron and auditd guidelines for user alice"}',
        ]
        for line in prose:
            self.assertFalse(self.mod.may_keep(line), f"prefilter should reject unrelated prose: {line}")

    def test_a1_shared_masking_argv_boundaries_adjacent_options_and_workbook_xml(self):
        cron_adj = ("<85>1 2026-03-05T07:02:04Z exec.example.net CRON 414 - - "
                    "(alice) CMD (example --token --password MarkerD)")
        coal_obj = json.loads(RECORDS["coalesced"])
        coal_obj["EXECVE"]["ARGV"] = ["example", "--password=multi MarkerE", "ok"]
        coal_raw = json.dumps(coal_obj, separators=(",", ":"))
        cron_port = ("<85>1 2026-03-05T07:02:06Z exec.example.net CRON 415 - - "
                     "(alice) CMD (curl -p 8080 https://app.example.net)")
        for form in FORMS:
            with self.subTest(form=form):
                self.setUp()
                self.pull([
                    ev(cron_adj, dt=0, form=form, st="corp:cron"),
                    ev(coal_raw, dt=1, form=form, st="corp:audit"),
                    ev(cron_port, dt=2, form=form, st="corp:cron"),
                ])
                out, md = self.report_out()
                findings = self.mod.findings(self.ed)
                body_before_k = md.split("## Credentials found")[0]
                for marker in ("MarkerD", "MarkerE"):
                    self.assertNotIn(marker, json.dumps(findings))
                    self.assertNotIn(marker, json.dumps([o["body"] for o in self.mod.observations(self.ed)]))
                    self.assertNotIn(marker, body_before_k)
                    xlsx = out / "incident_events.xlsx"
                    if xlsx.exists():
                        with zipfile.ZipFile(xlsx) as zf:
                            for member in zf.namelist():
                                if member.endswith(".xml"):
                                    self.assertNotIn(marker, zf.read(member).decode("utf-8", "replace"),
                                                     f"{marker} leaked in workbook {member} ({form})")
                port_f = [f for f in findings if "8080" in f["detail"]]
                self.assertEqual(len(port_f), 1, f"-p 8080 was overmasked ({form}): {findings}")

    def test_a2_session_origin_user_end_actor_scoping_and_tied_ips(self):
        # 1) Successful USER_END addr=? clears session 7 so later execve gets no session origin
        login_alice = ('node=exec.example.net type=USER_LOGIN msg=audit(1772694090.000:71): pid=400 uid=0 auid=1001 '
                       'ses=7 msg=\'op=login acct="alice" exe="/usr/sbin/sshd" addr=203.0.113.17 terminal=ssh res=success\'')
        end_alice = ('node=exec.example.net type=USER_END msg=audit(1772694095.000:72): pid=400 uid=0 auid=1001 '
                     'ses=7 msg=\'op=PAM:session_close acct="alice" exe="/usr/sbin/sshd" addr=? terminal=ssh res=success\'')
        self.pull([ev(login_alice, dt=-10), ev(end_alice, dt=-5), *(ev(RECORDS[n], dt=0) for n in EXECUTION)])
        exec_f = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.exec"]
        self.assertEqual(len(exec_f), 1)
        self.assertNotIn("203.0.113.17", exec_f[0]["addresses"])
        self.assertNotIn("203.0.113.17", exec_f[0]["detail"])

        # 2) bob (auid=1002) login on ses=7 MUST NOT be attributed to alice (auid=1001)
        self.setUp()
        login_bob = ('node=exec.example.net type=USER_LOGIN msg=audit(1772694090.000:73): pid=401 uid=0 auid=1002 '
                     'ses=7 msg=\'op=login acct="bob" exe="/usr/sbin/sshd" addr=203.0.113.18 terminal=ssh res=success\'')
        self.pull([ev(login_bob, dt=-10), *(ev(RECORDS[n], dt=0) for n in EXECUTION)])
        exec_bob = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.exec"]
        self.assertEqual(len(exec_bob), 1)
        self.assertNotIn("203.0.113.18", exec_bob[0]["addresses"])
        self.assertNotIn("203.0.113.18", exec_bob[0]["detail"])

        # 3) Tied earlier different IPs at the same timestamp give NO origin (never pick arbitrarily)
        self.setUp()
        login_a = ('node=exec.example.net type=USER_LOGIN msg=audit(1772694090.000:74): pid=402 uid=0 auid=1001 '
                   'ses=7 msg=\'op=login acct="alice" exe="/usr/sbin/sshd" addr=203.0.113.17 terminal=ssh res=success\'')
        login_b = ('node=exec.example.net type=USER_LOGIN msg=audit(1772694090.000:75): pid=403 uid=0 auid=1001 '
                   'ses=7 msg=\'op=login acct="alice" exe="/usr/sbin/sshd" addr=203.0.113.19 terminal=ssh res=success\'')
        self.pull([ev(login_a, dt=-10), ev(login_b, dt=-10), *(ev(RECORDS[n], dt=0) for n in EXECUTION)])
        exec_tie = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.exec"]
        self.assertEqual(len(exec_tie), 1)
        self.assertEqual(exec_tie[0]["addresses"], [])
        self.assertNotIn("203.0.113.17", exec_tie[0]["detail"])
        self.assertNotIn("203.0.113.19", exec_tie[0]["detail"])

    def test_a3_unknown_exec_and_failed_persistence_distinguish_attempt_from_result(self):
        # 1) execve without success= must not claim "ran"
        sc_unk = RECORDS["syscall"].replace(" success=yes", "").replace(" exit=0", "")
        self.pull([
            ev(sc_unk, dt=0),
            *(ev(RECORDS[n], dt=0) for n in EXECUTION[1:]),
        ])
        exec_f = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.exec"]
        self.assertEqual(len(exec_f), 1)
        self.assertNotIn(" ran ", f" {exec_f[0]['title']} ")
        self.assertIn("attempted to run", exec_f[0]["title"].lower())
        md_unk = self.report()
        self.assertNotIn("ran as a process", md_unk)

        # 2) Failed openat exit=-13 with PATH CREATE must not say "file created" or count as confirmed system change
        self.setUp()
        write_fail = RECORDS["write"].replace("success=yes exit=4", "success=no exit=-13") + " items=1"
        write_eoe = "node=exec.example.net type=EOE msg=audit(1772694102.230:83):"
        self.pull([ev(write_fail, dt=0), ev(RECORDS["cron-path"], dt=0), ev(write_eoe, dt=0)])
        pers = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.persistence"]
        self.assertEqual(len(pers), 1)
        self.assertIn("failed", pers[0]["title"].lower())
        self.assertNotIn("file created", pers[0]["detail"].lower())
        md_fail = self.report()
        self.assertNotIn("file created", md_fail.lower())
        self.assertNotIn("System / directory changes", md_fail)

    def test_a4_sudo_approval_never_counts_as_execution_in_legacy_graph_temporal_or_prose(self):
        self.assertNotEqual(semantic.BY_ID["unix.sudo"].title, "Command run with sudo")
        self.pull([ev(RECORDS["sudo"], dt=0, st="corp:auth")])
        md = self.report()
        self.assertNotIn("Command run with sudo", md)
        self.assertNotIn("ran as a process", md)
        self.assertNotIn("ran as processes", md)
        # Temporal must not classify a bare unix.sudo step as process execution
        sudo_step = {
            "f": {"rule": "unix.sudo", "cat": "exec", "title": semantic.BY_ID["unix.sudo"].title,
                  "t0": T0 + 60, "t1": T0 + 60, "sev": "low", "accounts": ["alice"], "hosts": ["exec.example.net"]},
            "phase": "execution", "hits": {2}, "hosts": ["exec.example.net"],
            "ents": {("account", "alice"): "alice", ("host", "exec.example.net"): "exec.example.net"},
            "patterns": [{"where": "requested via sudo", "count": 1, "pattern": "/usr/bin/id", "items": [("/usr/bin/id", 1, T0 + 60)]}],
        }
        obs = temporal.observations_from_step(sudo_step)
        self.assertFalse(any(o.get("outcome") == temporal.OUTCOME_EFFECT for o in obs), obs)
        self.assertFalse(any(o.get("seen") == "ran" for o in obs), obs)

    def test_a5_keep_each_command_and_session_no_top_n_and_distinct_ssh_ports(self):
        # 1) Five different sudo commands in five TSID sessions: all 5 preserved (no top-3 truncation)
        sudo_rows = [
            ev(RECORDS["sudo"].replace("TSID=0A", f"TSID=S{i}").replace("/usr/bin/id", f"/usr/bin/cmd-{i}"),
               dt=i, st="corp:auth")
            for i in range(1, 6)
        ]
        self.pull(sudo_rows)
        priv = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.privilege"]
        self.assertEqual(len(priv), 5)
        joined = "\n".join(f["detail"] for f in priv)
        for i in range(1, 6):
            self.assertIn(f"/usr/bin/cmd-{i}", joined)
            self.assertIn(f"tsid S{i}", joined)

        # 2) Five different cron commands: all 5 preserved
        self.setUp()
        cron_rows = [
            ev(RECORDS["cron"].replace("--daily", f"--job-{i}"), dt=i, st="corp:cron")
            for i in range(1, 6)
        ]
        self.pull(cron_rows)
        cron_f = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.exec"]
        self.assertEqual(len(cron_f), 5)
        joined_cron = "\n".join(f["detail"] for f in cron_f)
        for i in range(1, 6):
            self.assertIn(f"--job-{i}", joined_cron)

        # 3) Two SSH commands from ports 51008 and 51009 preserve both ports distinctly
        self.setUp()
        ssh1 = "<85>1 2026-03-05T07:02:01Z exec.example.net sshd 411 - - Starting session: command '/usr/bin/id' for alice from 203.0.113.17 port 51008"
        ssh2 = "<85>1 2026-03-05T07:02:02Z exec.example.net sshd 412 - - Starting session: command '/usr/bin/id' for alice from 203.0.113.17 port 51009"
        self.pull([ev(ssh1, dt=1, st="corp:auth"), ev(ssh2, dt=2, st="corp:auth")])
        ssh_f = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.exec"]
        self.assertEqual(len(ssh_f), 2)
        details = "\n".join(f["detail"] for f in ssh_f)
        self.assertIn("203.0.113.17:51008", details)
        self.assertIn("203.0.113.17:51009", details)

    def test_a6_release_completed_rows_no_raw_row_retention_before_commit(self):
        # Feed 16, 48, 192 EOE-closed groups without calling commit(); pending & retained raw rows must stay 0
        con = sqlite3.connect(":memory:")
        con.execute("CREATE TABLE an_obs (analyzer TEXT, kind TEXT, run TEXT, t REAL, eid BLOB, ref BLOB, "
                    "view TEXT, principal TEXT, session TEXT, request TEXT, object TEXT, cites INT, body TEXT)")
        con.execute("CREATE TABLE an_cov (analyzer TEXT, run TEXT, family TEXT, event_type TEXT, view TEXT, n INT, "
                    "PRIMARY KEY (analyzer, run, family, event_type, view))")
        con.execute("CREATE TABLE an_key (id INT PRIMARY KEY, k BLOB)")
        con.execute("INSERT INTO an_key VALUES (1, ?)", (b"k" * 32,))
        try:
            for count in (16, 48, 192):
                self.mod.begin(con, f"r{count}")
                for i in range(count):
                    serial = 1000 + i
                    sc = RECORDS["syscall"].replace(":81)", f":{serial})").replace("items=1", "items=0")
                    eoe = f"node=exec.example.net type=EOE msg=audit(1772694100.012:{serial}):"
                    for j, (at, raw_line) in enumerate((("SYSCALL", sc), ("EOE", eoe))):
                        r = {
                            "eid": f"e{i}_{j}".encode(), "ref": f"r{i}_{j}".encode(),
                            "t": float(T0 + i), "idx": "main", "st": "corp:audit",
                            "host": "exec.example.net", "view": "raw",
                            "raw": raw_line, "decoded": raw_line,
                            "fields": {"audit_type": at, "host": "exec.example.net"},
                        }
                        self.mod.observe(con, f"r{count}", r)
                self.assertEqual(len(self.mod._asm._pending), 0)
                self.assertEqual(len(getattr(self.mod, "_ev_meta", {})), 0)
                self.assertEqual(len(getattr(self.mod, "_pending_meta", {})), 0)
                self.assertEqual(len(getattr(self.mod, "_pending_refs", {})), 0)
                self.mod.close(con, f"r{count}")
        finally:
            con.close()

    def test_a7_wrong_program_and_bare_logger_rejected_in_pipeline(self):
        bad_ssh = "sudo: Accepted password for alice from 192.0.2.1 port 50000 ssh2"
        bad_logger = "logger: COMMAND=example"
        self.pull([ev(bad_ssh, dt=0, st="corp:auth"), ev(bad_logger, dt=1, st="corp:auth")])
        self.assertEqual(self.mod.findings(self.ed), [])
        self.assertEqual(list(self.mod.observations(self.ed)), [])

    def test_a8_conflicting_execve_records_not_resurrected(self):
        argv1 = RECORDS["argv"]
        argv2 = RECORDS["argv"].replace('a0="example-reader"', 'a0="other-bin"')
        # Without PROCTITLE: conflicting EXECVE records must leave command None (never resurrect argv1)
        self.pull([
            ev(RECORDS["syscall"].replace("items=1", "items=0"), dt=0),
            ev(argv1, dt=0),
            ev(argv2, dt=0),
            ev(RECORDS["eoe"], dt=0),
        ])
        exec_f = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.exec"]
        self.assertEqual(len(exec_f), 1)
        self.assertNotIn("command:", exec_f[0]["detail"])
        self.assertNotIn("example-reader --password", exec_f[0]["detail"])
        self.assertIn("incomplete", exec_f[0]["detail"])

        # With unambiguous PROCTITLE: falls back to PROCTITLE, never argv1/argv2
        self.setUp()
        self.pull([
            ev(RECORDS["syscall"].replace("items=1", "items=0"), dt=0),
            ev(argv1, dt=0),
            ev(argv2, dt=0),
            ev(RECORDS["title"], dt=0),
            ev(RECORDS["eoe"], dt=0),
        ])
        exec_fb = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.exec"]
        self.assertEqual(len(exec_fb), 1)
        self.assertIn("command: example-reader --quiet", exec_fb[0]["detail"])
        self.assertNotIn("--password", exec_fb[0]["detail"])

    def test_a9_plain_url_base64_same_audit_group_keeps_all_15_proof_refs(self):
        rows = [
            ev(RECORDS[n], dt=i, form=form)
            for form in FORMS
            for i, n in enumerate(EXECUTION)
        ]
        self.pull(rows)
        exec_f = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.exec"]
        self.assertEqual(len(exec_f), 1)
        recs = exec_f[0]["proof"][0]["records"]
        self.assertEqual(len(recs), 15)
        self.assertEqual(len({(r["eid"], r["ref"]) for r in recs}), 15)
        self.assertEqual(self.q("SELECT COUNT(*) FROM an_evidence WHERE eid IN (SELECT eid FROM an_obs WHERE analyzer='linux')")[0][0], 0)

    def test_a10_reversed_key_order_coalesced_audit_json(self):
        obj = json.loads(RECORDS["coalesced"])
        reversed_raw = json.dumps(dict(reversed(list(obj.items()))), separators=(",", ":"))
        self.assertFalse(reversed_raw.startswith('{"ID"'))
        rows = [ev(reversed_raw, dt=i, form=form) for i, form in enumerate(FORMS)]
        self.pull(rows)
        exec_f = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.exec"]
        self.assertEqual(len(exec_f), 1)
        self.assertEqual(exec_f[0]["accounts"], ["alice"])
        self.assertIn("/home/alice", exec_f[0]["detail"])
        md = self.report()
        self.assertIn("complete (eligible 3, scanned 3", self.cov_line(md))

    def test_a1_round2_user_secret_across_argv_boundaries_and_workbook_xml(self):
        coal_obj = json.loads(RECORDS["coalesced"])
        coal_obj["EXECVE"]["ARGV"] = ["example", "-u", "alice:MarkerF"]
        coal_raw = json.dumps(coal_obj, separators=(",", ":"))
        uid_obj = json.loads(RECORDS["coalesced"])
        uid_obj["ID"] = "1772694101.012:82"
        uid_obj["EXECVE"]["ARGV"] = ["chown", "-u", "1000:1000", "/tmp/file"]
        uid_raw = json.dumps(uid_obj, separators=(",", ":"))
        for form in FORMS:
            with self.subTest(form=form):
                self.setUp()
                self.pull([ev(coal_raw, dt=0, form=form), ev(uid_raw, dt=1, form=form)])
                out, md = self.report_out()
                findings = self.mod.findings(self.ed)
                self.assertNotIn("MarkerF", json.dumps(findings))
                self.assertNotIn("MarkerF", json.dumps([o["body"] for o in self.mod.observations(self.ed)]))
                self.assertNotIn("MarkerF", md.split("## Credentials found")[0])
                xlsx = out / "incident_events.xlsx"
                if xlsx.exists():
                    with zipfile.ZipFile(xlsx) as zf:
                        for member in zf.namelist():
                            if member.endswith(".xml"):
                                self.assertNotIn("MarkerF", zf.read(member).decode("utf-8", "replace"),
                                                 f"MarkerF leaked in workbook {member} ({form})")
                self.assertTrue(any("1000:1000" in f["detail"] for f in findings), findings)

    def test_a2_round2_user_end_with_hostname_and_tied_auid_missing_acct(self):
        # (a) Successful USER_END with a hostname addr=client.example.net must still clear session 7
        login_alice = ('node=exec.example.net type=USER_LOGIN msg=audit(1772694090.000:71): pid=400 uid=0 auid=1001 '
                       'ses=7 msg=\'op=login acct="alice" exe="/usr/sbin/sshd" addr=203.0.113.17 terminal=ssh res=success\'')
        end_host = ('node=exec.example.net type=USER_END msg=audit(1772694095.000:72): pid=400 uid=0 auid=1001 '
                    'ses=7 msg=\'op=PAM:session_close acct="alice" exe="/usr/sbin/sshd" addr=client.example.net terminal=ssh res=success\'')
        self.pull([ev(login_alice, dt=-10), ev(end_host, dt=-5), *(ev(RECORDS[n], dt=0) for n in EXECUTION)])
        exec_f = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.exec"]
        self.assertEqual(len(exec_f), 1)
        self.assertNotIn("203.0.113.17", exec_f[0]["addresses"])
        self.assertNotIn("203.0.113.17", exec_f[0]["detail"])

        # (b) Tied USER_LOGINs with same auid where one lacks acct must give NO origin (and replace older cohort)
        self.setUp()
        login_old = ('node=exec.example.net type=USER_LOGIN msg=audit(1772694080.000:70): pid=399 uid=0 auid=1001 '
                     'ses=7 msg=\'op=login acct="alice" exe="/usr/sbin/sshd" addr=203.0.113.10 terminal=ssh res=success\'')
        login_named = ('node=exec.example.net type=USER_LOGIN msg=audit(1772694090.000:74): pid=402 uid=0 auid=1001 '
                       'ses=7 msg=\'op=login acct="alice" exe="/usr/sbin/sshd" addr=203.0.113.17 terminal=ssh res=success\'')
        login_no_acct = ('node=exec.example.net type=USER_LOGIN msg=audit(1772694090.000:75): pid=403 uid=0 auid=1001 '
                         'ses=7 msg=\'op=login acct=? exe="/usr/sbin/sshd" addr=203.0.113.19 terminal=ssh res=success\'')
        self.pull([ev(login_old, dt=-20), ev(login_named, dt=-10), ev(login_no_acct, dt=-10),
                   *(ev(RECORDS[n], dt=0) for n in EXECUTION)])
        exec_tie = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.exec"]
        self.assertEqual(len(exec_tie), 1)
        self.assertEqual(exec_tie[0]["addresses"], [])
        for ip in ("203.0.113.10", "203.0.113.17", "203.0.113.19"):
            self.assertNotIn(ip, exec_tie[0]["detail"])

    def test_a3_a4_round2_structured_outcome_for_failed_setuid_and_sudo_alone(self):
        from voyager.analyzers.incident.workspace import answers as ws_answers

        # 1) Failed setuid (exit=-1) must NOT be headlined under "System / directory changes"
        setuid_fail = RECORDS["setuid"].replace("success=yes exit=0", "success=no exit=-1")
        setuid_eoe = "node=exec.example.net type=EOE msg=audit(1772694103.300:84):"
        self.pull([ev(setuid_fail, dt=0), ev(setuid_eoe, dt=0)])
        priv = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.privilege"]
        self.assertEqual(len(priv), 1)
        self.assertEqual(priv[0].get("outcome"), "failure")
        md = self.report()
        self.assertNotIn("System / directory changes", md)
        res, model, _, _ = incident.prepare(self.ed)
        ep = incident.episodes_of(res, model)
        ws = ws_answers._structured_answers(res, model, ep)
        self.assertFalse(any(c.get("label") == "System / directory changes" for c in ws))

        # 2) Sudo request alone must NOT be headlined under "System / directory changes"
        self.setUp()
        self.pull([ev(RECORDS["sudo"], dt=0, st="corp:auth")])
        priv_s = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.privilege"]
        self.assertEqual(len(priv_s), 1)
        self.assertEqual(priv_s[0].get("outcome"), "attempt")
        md_s = self.report()
        self.assertNotIn("System / directory changes", md_s)
        res_s, model_s, _, _ = incident.prepare(self.ed)
        ep_s = incident.episodes_of(res_s, model_s)
        ws_s = ws_answers._structured_answers(res_s, model_s, ep_s)
        self.assertFalse(any(c.get("label") == "System / directory changes" for c in ws_s))

    def test_a6_round2_session_index_linear_not_quadratic_in_distinct_actors(self):
        def count_nodes(obj):
            if isinstance(obj, dict):
                if "kind" in obj and "body" in obj:
                    return 1
                return len(obj) + sum(count_nodes(v) for v in obj.values())
            if isinstance(obj, (list, tuple, set, frozenset)):
                return sum(count_nodes(x) for x in obj)
            return 1

        for mode in ("distinct_auids", "shared_auid"):
            sizes = {}
            for n in (16, 64, 256):
                others = [
                    {
                        "kind": "session_auth",
                        "body": {
                            "source_kind": "audit_session", "audit_type": "USER_LOGIN",
                            "host": "exec.example.net", "t": float(T0 + i),
                            "user": f"user{i}", "auid": (1000 + i) if mode == "distinct_auids" else 0,
                            "audit_ses": 7, "process": "/usr/sbin/sshd",
                            "src_ip": f"198.51.100.{(i % 250) + 1}", "outcome": "success",
                            "idx": "main", "st": "corp:audit", "rec": f"rec{i}",
                        },
                        "refs": ((f"e{i}", f"r{i}"),),
                    }
                    for i in range(n)
                ]
                ix = self.mod._build_session_index(others)
                # Linear in n (never quadratic n*(n+1)/2 = 32896 for n=256)
                entry = ix[("exec.example.net", 7)]
                total_slots = count_nodes(entry)
                sizes[n] = total_slots
                self.assertLess(total_slots, n * 24, f"{mode} session index blew up for n={n}: {total_slots}")
                # Spot check lookup accuracy for first and last actor
                a0 = 1000 if mode == "distinct_auids" else 0
                a_last = (1000 + n - 1) if mode == "distinct_auids" else 0
                first = self.mod._lookup_session_origin(ix, "exec.example.net", 7, float(T0 + n + 10), e_auid=a0, e_user="user0")
                last = self.mod._lookup_session_origin(ix, "exec.example.net", 7, float(T0 + n + 10), e_auid=a_last, e_user=f"user{n - 1}")
                self.assertEqual(first[0], "198.51.100.1")
                self.assertEqual(last[0], f"198.51.100.{((n - 1) % 250) + 1}")
            # Strictly linear scaling: 16x input -> <= 18x nodes (quadratic would be 256x)
            self.assertLess(sizes[256] / sizes[16], 18.0, f"{mode} scaling not linear: {sizes}")

    def test_a9_round2_late_proof_refs_flushed_before_closed_eoe_eviction(self):
        import voyager.analyzers.linux as linux_mod

        def group_rows(serial, dt_off, form="plain"):
            return [
                ev(RECORDS["syscall"].replace(":81)", f":{serial})").replace("items=1", "items=0"), dt=dt_off, form=form),
                ev(f"node=exec.example.net type=EOE msg=audit(1772694100.012:{serial}):", dt=dt_off, form=form),
            ]

        with mock.patch.object(linux_mod, "_CLOSED_CAP", 2):
            rows = [
                *group_rows(81, 0, "plain"),
                ev(RECORDS["syscall"].replace("items=1", "items=0"), dt=1, form="base64"),  # late dup for serial 81
                *group_rows(82, 2, "plain"),
                *group_rows(83, 3, "plain"),  # evicts serial 81 from _closed_eoe before commit()!
            ]
            self.pull(rows)
        exec_f = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.exec"]
        self.assertEqual(len(exec_f), 3)
        f81 = min(exec_f, key=lambda f: f["t0"])
        self.assertEqual(len(f81["proof"][0]["records"]), 2)

    def test_a1_round3_sudo_user_secret_backslash_and_quoted_space_all_forms(self):
        import re
        from voyager.analyzers.incident import creds as cr

        # Verify creds.py group contract and numeric uid:gid exemption directly
        c_bs = cr.collect(r'sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=example -u alice:part\MarkerJ')
        self.assertTrue(any(r["value"] == r"part\MarkerJ" and r["account"] == "alice" and r["field"] == "-u option" for r in c_bs), c_bs)
        c_qs = cr.collect('sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=example -u "alice:part MarkerK"')
        self.assertTrue(any(r["value"] == "part MarkerK" and r["account"] == "alice" and r["field"] == "-u option" for r in c_qs), c_qs)
        self.assertEqual(cr.collect("example -u 1000:1000"), [])
        self.assertEqual(cr.collect('example -u "1000:1000"'), [])

        uid_line = "2026-12-10T10:00:06Z exec.example.net sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=chown -u 1000:1000 /tmp/file"
        cases = (
            ("MarkerJ", r"2026-12-10T10:00:05Z exec.example.net sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=example -u alice:part\MarkerJ"),
            ("MarkerK", '2026-12-10T10:00:05Z exec.example.net sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=example -u "alice:part MarkerK"'),
        )
        for marker, line in cases:
            for form in FORMS:
                with self.subTest(marker=marker, form=form):
                    self.setUp()
                    self.pull([ev(line, dt=0, st="corp:auth", form=form), ev(uid_line, dt=1, st="corp:auth", form=form)])
                    out, md = self.report_out()
                    # 1) Stored observations must not contain clear marker
                    obs_dump = json.dumps([o["body"] for o in self.mod.observations(self.ed)])
                    self.assertNotIn(marker, obs_dump)
                    # 2) Findings must not contain clear marker, while numeric uid:gid stays unmasked
                    fs = self.mod.findings(self.ed)
                    self.assertTrue(fs)
                    self.assertNotIn(marker, json.dumps(fs))
                    self.assertTrue(any("1000:1000" in f["detail"] for f in fs), fs)
                    # 3) Markdown outside K rows must not contain clear marker
                    non_k = "\n".join(ln for ln in md.splitlines() if not re.match(r"^\|\s*K\d+\b", ln))
                    self.assertNotIn(marker, non_k)
                    # 4) Workbook XML must not contain clear marker
                    xlsx = out / "incident_events.xlsx"
                    self.assertTrue(xlsx.exists(), f"workbook missing for {marker}/{form}")
                    with zipfile.ZipFile(xlsx) as zf:
                        xml_all = "\n".join(zf.read(n).decode("utf-8", errors="replace") for n in zf.namelist() if n.endswith(".xml"))
                    self.assertNotIn(marker, xml_all)

    def test_a2_round3_ambiguous_session_boundaries_and_addr_unknown_invalidation(self):
        def exec_rows(serial, ts_str, dt_off):
            return [
                ev(RECORDS["syscall"].replace("1772694100.012:81", f"{ts_str}:{serial}").replace("items=1", "items=0"), dt=dt_off),
                ev(f"node=exec.example.net type=EOE msg=audit({ts_str}:{serial}):", dt=dt_off),
            ]

        # (a) Login (:71) and successful USER_END (:72) at the SAME timestamp -> later exec (:81) gets NO origin;
        #     only a strictly later clean reopening (:73) restores an origin for a later exec (:82)
        login_71 = ('node=exec.example.net type=USER_LOGIN msg=audit(1772694090.000:71): pid=400 uid=0 auid=1001 '
                    'ses=7 msg=\'op=login acct="alice" exe="/usr/sbin/sshd" addr=203.0.113.17 terminal=ssh res=success\'')
        end_72 = ('node=exec.example.net type=USER_END msg=audit(1772694090.000:72): pid=400 uid=0 auid=1001 '
                  'ses=7 msg=\'op=PAM:session_close acct="alice" exe="/usr/sbin/sshd" addr=? terminal=ssh res=success\'')
        reopen_73 = ('node=exec.example.net type=USER_LOGIN msg=audit(1772694110.000:73): pid=405 uid=0 auid=1001 '
                     'ses=7 msg=\'op=login acct="alice" exe="/usr/sbin/sshd" addr=203.0.113.29 terminal=ssh res=success\'')
        self.pull([
            ev(login_71, dt=-10), ev(end_72, dt=-10),
            *exec_rows(81, "1772694100.012", 0),
            ev(reopen_73, dt=10),
            *exec_rows(82, "1772694120.012", 20),
        ])
        fs = sorted((f for f in self.mod.findings(self.ed) if f["rule"] == "linux.exec"), key=lambda f: f["t0"])
        self.assertEqual(len(fs), 2)
        self.assertEqual(fs[0]["addresses"], [])
        self.assertNotIn("203.0.113.17", fs[0]["detail"])
        self.assertEqual(fs[1]["addresses"], ["203.0.113.29"])

        # (b) USER_END at the exec's exact timestamp -> NO origin
        self.setUp()
        end_same = ('node=exec.example.net type=USER_END msg=audit(1772694100.012:74): pid=400 uid=0 auid=1001 '
                    'ses=7 msg=\'op=PAM:session_close acct="alice" exe="/usr/sbin/sshd" addr=? terminal=ssh res=success\'')
        self.pull([ev(login_71, dt=-10), ev(end_same, dt=0), *exec_rows(81, "1772694100.012", 0)])
        f_end_same = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.exec"]
        self.assertEqual(len(f_end_same), 1)
        self.assertEqual(f_end_same[0]["addresses"], [])

        # (c) Different login at the exec's exact timestamp -> NO origin
        self.setUp()
        login_diff = ('node=exec.example.net type=USER_LOGIN msg=audit(1772694100.012:75): pid=406 uid=0 auid=1001 '
                      'ses=7 msg=\'op=login acct="alice" exe="/usr/sbin/sshd" addr=203.0.113.44 terminal=ssh res=success\'')
        self.pull([ev(login_71, dt=-10), ev(login_diff, dt=0), *exec_rows(81, "1772694100.012", 0)])
        f_diff_same = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.exec"]
        self.assertEqual(len(f_diff_same), 1)
        self.assertEqual(f_diff_same[0]["addresses"], [])

        # (d) New successful USER_LOGIN with addr=? invalidates old origin without inventing an IP
        self.setUp()
        login_unk = ('node=exec.example.net type=USER_LOGIN msg=audit(1772694095.000:76): pid=407 uid=0 auid=1001 '
                     'ses=7 msg=\'op=login acct="alice" exe="/usr/sbin/sshd" addr=? terminal=ssh res=success\'')
        self.pull([ev(login_71, dt=-10), ev(login_unk, dt=-5), *exec_rows(81, "1772694100.012", 0)])
        f_unk = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.exec"]
        self.assertEqual(len(f_unk), 1)
        self.assertEqual(f_unk[0]["addresses"], [])
        self.assertNotIn("203.0.113.17", f_unk[0]["detail"])

    def test_a6_round3_tied_ips_do_not_copy_cohorts_or_scale_quadratically(self):
        def count_nodes(obj):
            if isinstance(obj, dict):
                if "kind" in obj and "body" in obj:
                    return 1
                return len(obj) + sum(count_nodes(v) for v in obj.values())
            if isinstance(obj, (list, tuple, set, frozenset)):
                return sum(count_nodes(x) for x in obj)
            return 1

        def max_set_len(obj):
            if isinstance(obj, dict):
                if "kind" in obj and "body" in obj:
                    return 0
                return max((max_set_len(v) for v in obj.values()), default=0)
            if isinstance(obj, (set, frozenset)):
                return len(obj)
            if isinstance(obj, (list, tuple)):
                return max((max_set_len(x) for x in obj), default=0)
            return 0

        stored_nodes = {}
        for k in (16, 64, 192):
            others = [
                {
                    "kind": "session_auth",
                    "body": {
                        "source_kind": "audit_session", "audit_type": "USER_LOGIN",
                        "host": "exec.example.net", "t": float(T0),
                        "user": "alice", "auid": 1001, "audit_ses": 7, "process": "/usr/sbin/sshd",
                        "src_ip": f"198.51.100.{i + 1}", "outcome": "success",
                        "idx": "main", "st": "corp:audit", "rec": f"rec{i}",
                    },
                    "refs": ((f"e{i}", f"r{i}"),),
                }
                for i in range(k)
            ]
            ix = self.mod._build_session_index(others)
            bucket = ix[("exec.example.net", 7)]
            stored_nodes[k] = count_nodes(bucket)
            self.assertEqual(max_set_len(bucket), 0, f"tied cohort stored an IP set of size {max_set_len(bucket)} for k={k}")
            for j in range(k):
                got = self.mod._lookup_session_origin(ix, "exec.example.net", 7, float(T0 + 1 + j), e_auid=1001, e_user="alice")
                self.assertIsNone(got)
        # Constant stored nodes across k=16, 64, 192 (proves O(1) cohort & O(N) total lookup work, never O(N*k))
        self.assertEqual(stored_nodes[16], stored_nodes[64], stored_nodes)
        self.assertEqual(stored_nodes[64], stored_nodes[192], stored_nodes)

    def test_a1_round4_shlex_user_option_all_markers_and_creds_collect(self):
        import re
        from voyager import pivot_graph
        from voyager.analyzers.incident import creds as cr

        # Single shared span function; old regex wrapper deleted
        self.assertTrue(callable(getattr(pivot_graph, "user_option_spans", None)))
        self.assertFalse(hasattr(pivot_graph, "RE_USEROPT"))

        # Direct creds.collect verification for all -u/--user markers + uid:gid & full-placeholder exemptions
        sudo_pfx = "2026-12-10T10:00:05Z exec.example.net sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND="
        useropt_cases = (
            ("MarkerJ", r'example -u alice:part\MarkerJ', r"part\MarkerJ", "-u option"),
            ("MarkerK", 'example -u "alice:part MarkerK"', "part MarkerK", "-u option"),
            ("MarkerM", 'example -u alice:"part MarkerM"', "part MarkerM", "-u option"),
            ("MarkerN", "example --user=alice:'part MarkerN'", "part MarkerN", "--user option"),
            ("MarkerP", "example -u alice:part,MarkerP", "part,MarkerP", "-u option"),
            ("MarkerQ", "example -u alice:****MarkerQ", "****MarkerQ", "-u option"),
        )
        for marker, cmd, want_val, want_field in useropt_cases:
            got = cr.collect(sudo_pfx + cmd)
            self.assertTrue(
                any(r["value"] == want_val and r["account"] == "alice" and r["field"] == want_field for r in got),
                f"{marker} missing from creds.collect: {got}",
            )
        # Coalesced JSON ARGV MarkerF also collected by creds.collect
        coal_f = json.loads(RECORDS["coalesced"])
        coal_f["ID"] = "1772694102.012:83"
        coal_f["EXECVE"]["ARGV"] = ["example", "-u", "alice:MarkerF"]
        coal_f_raw = json.dumps(coal_f, separators=(",", ":"))
        got_f = cr.collect(coal_f_raw)
        self.assertTrue(
            any(r["value"] == "MarkerF" and r["account"] == "alice" and r["field"] == "-u option" for r in got_f),
            f"MarkerF missing from creds.collect: {got_f}",
        )
        # Numeric uid:gid and full placeholders stay exempt
        for exempt in ("example -u 1000:1000", 'example -u "1000:1000"', "example -u alice:****", "example -u alice:REDACTED"):
            self.assertEqual(cr.collect(exempt), [], exempt)
            self.assertEqual(pivot_graph.mask_user_options(exempt, "****"), exempt, exempt)

        # Build all 9 marker events (D, E, F, J, K, M, N, P, Q) + uid:gid control across plain, url, base64
        cron_d = "2026-12-10T10:00:01Z exec.example.net CRON[901]: (alice) CMD (example --token --password MarkerD)"
        coal_e = json.loads(RECORDS["coalesced"])
        coal_e["ID"] = "1772694101.012:82"
        coal_e["EXECVE"]["ARGV"] = ["example", "--password=multi MarkerE", "ok"]
        coal_e_raw = json.dumps(coal_e, separators=(",", ":"))
        uid_line = sudo_pfx + "chown -u 1000:1000 /tmp/file"
        all_markers = ("MarkerD", "MarkerE", "MarkerF", "MarkerJ", "MarkerK", "MarkerM", "MarkerN", "MarkerP", "MarkerQ")

        for form in FORMS:
            with self.subTest(form=form):
                self.setUp()
                rows = [
                    ev(cron_d, dt=0, st="corp:auth", form=form),
                    ev(coal_e_raw, dt=1, st="corp:audit", form=form),
                    ev(coal_f_raw, dt=2, st="corp:audit", form=form),
                    ev(uid_line, dt=3, st="corp:auth", form=form),
                ] + [
                    ev(sudo_pfx + cmd, dt=4 + i, st="corp:auth", form=form)
                    for i, (_, cmd, _, _) in enumerate(useropt_cases)
                ]
                self.pull(rows)
                out, md = self.report_out()
                obs_dump = json.dumps([o["body"] for o in self.mod.observations(self.ed)])
                fs = self.mod.findings(self.ed)
                fs_dump = json.dumps(fs)
                non_k = "\n".join(ln for ln in md.splitlines() if not re.match(r"^\|\s*K\d+\b", ln))
                xlsx = out / "incident_events.xlsx"
                self.assertTrue(xlsx.exists(), f"workbook missing for {form}")
                with zipfile.ZipFile(xlsx) as zf:
                    xml_all = "\n".join(zf.read(n).decode("utf-8", "replace") for n in zf.namelist() if n.endswith(".xml"))
                for marker in all_markers:
                    self.assertNotIn(marker, obs_dump, f"{marker} leaked in observations ({form})")
                    self.assertNotIn(marker, fs_dump, f"{marker} leaked in findings ({form})")
                    self.assertNotIn(marker, non_k, f"{marker} leaked in Markdown outside K ({form})")
                    self.assertNotIn(marker, xml_all, f"{marker} leaked in XLSX XML ({form})")
                self.assertTrue(any("1000:1000" in f["detail"] for f in fs), fs)

    def test_a2_round4_sudo_and_cron_user_start_end_never_open_or_close_login_session(self):
        def exec_rows(serial, ts_str, dt_off):
            return [
                ev(RECORDS["syscall"].replace("1772694100.012:81", f"{ts_str}:{serial}").replace("items=1", "items=0"), dt=dt_off),
                ev(f"node=exec.example.net type=EOE msg=audit({ts_str}:{serial}):", dt=dt_off),
            ]

        ssh_login = ('node=exec.example.net type=USER_LOGIN msg=audit(1772694080.000:70): pid=400 uid=0 auid=1001 '
                     'ses=7 msg=\'op=login acct="alice" exe="/usr/sbin/sshd" addr=203.0.113.17 terminal=ssh res=success\' '
                     'AUID="alice"')
        sudo_start = ('node=exec.example.net type=USER_START msg=audit(1772694090.000:71): pid=410 uid=0 auid=1001 '
                      'ses=7 msg=\'op=PAM:session_open acct="root" exe="/usr/bin/sudo" addr=192.0.2.5 terminal=pts/0 res=success\' '
                      'AUID="alice"')
        sudo_end = ('node=exec.example.net type=USER_END msg=audit(1772694095.000:72): pid=410 uid=0 auid=1001 '
                    'ses=7 msg=\'op=PAM:session_close acct="root" exe="/usr/bin/sudo" addr=? terminal=pts/0 res=success\' '
                    'AUID="alice"')
        cron_start = ('node=exec.example.net type=USER_START msg=audit(1772694091.000:73): pid=411 uid=0 auid=1001 '
                      'ses=7 msg=\'op=PAM:session_open acct="alice" exe="/usr/sbin/cron" addr=192.0.2.9 terminal=cron res=success\' '
                      'AUID="alice"')
        cron_end = ('node=exec.example.net type=USER_END msg=audit(1772694096.000:74): pid=411 uid=0 auid=1001 '
                    'ses=7 msg=\'op=PAM:session_close acct="alice" exe="/usr/sbin/cron" addr=? terminal=cron res=success\' '
                    'AUID="alice"')

        # (a) sudo USER_START alone with addr=192.0.2.5 must NOT become execution origin
        self.pull([ev(sudo_start, dt=-10), *exec_rows(81, "1772694100.012", 0)])
        f_solo = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.exec"]
        self.assertEqual(len(f_solo), 1)
        self.assertEqual(f_solo[0]["addresses"], [])
        self.assertNotIn("192.0.2.5", f_solo[0]["detail"])

        # (b) sudo USER_START (addr=192.0.2.5) + sudo USER_END (addr=?) + cron USER_START/END must neither
        #     overwrite nor remove the real SSH USER_LOGIN origin (203.0.113.17)
        self.setUp()
        self.pull([
            ev(ssh_login, dt=-20), ev(sudo_start, dt=-10), ev(cron_start, dt=-9),
            ev(sudo_end, dt=-5), ev(cron_end, dt=-4),
            *exec_rows(81, "1772694100.012", 0),
        ])
        f_keep = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.exec"]
        self.assertEqual(len(f_keep), 1)
        self.assertEqual(f_keep[0]["addresses"], ["203.0.113.17"])
        self.assertNotIn("192.0.2.5", f_keep[0]["detail"])
        self.assertNotIn("192.0.2.9", f_keep[0]["detail"])

        # (c) Real SSH USER_END still closes the SSH origin
        self.setUp()
        ssh_end = ('node=exec.example.net type=USER_END msg=audit(1772694095.000:75): pid=400 uid=0 auid=1001 '
                   'ses=7 msg=\'op=PAM:session_close acct="alice" exe="/usr/sbin/sshd" addr=? terminal=ssh res=success\' '
                   'AUID="alice"')
        self.pull([ev(ssh_login, dt=-20), ev(ssh_end, dt=-5), *exec_rows(81, "1772694100.012", 0)])
        f_closed = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.exec"]
        self.assertEqual(len(f_closed), 1)
        self.assertEqual(f_closed[0]["addresses"], [])

    def test_a1_round5_recursive_quoted_commandline_shell_ops_and_no_regression(self):
        import re
        from voyager import pivot_graph
        from voyager.analyzers.incident import creds as cr, evidence as ev_mask

        # 1) Non-Linux CommandLine, sh -c '...', and unquoted shell operators (; | & && ||)
        non_linux_cases = (
            ("MarkerW", "/bin/sh -c 'example -u alice:MarkerW'", "MarkerW", "alice", "-u option"),
            ("MarkerA", 'EventID=4688 CommandLine="example -u alice:MarkerA" Image=C:\\tools\\app.exe',
             "MarkerA", "alice", "-u option"),
            ("MarkerX", "example -u alice:MarkerX;date", "MarkerX", "alice", "-u option"),
            ("MarkerX2", "example -u alice:MarkerX2|cat", "MarkerX2", "alice", "-u option"),
            ("MarkerX3", "example -u alice:MarkerX3&&id", "MarkerX3", "alice", "-u option"),
            ("MarkerX4", "example -u alice:MarkerX4||true", "MarkerX4", "alice", "-u option"),
            ("MarkerX5", "example -u alice:MarkerX5&bg", "MarkerX5", "alice", "-u option"),
            ("MarkerM", 'CommandLine="example -u alice:\\"part MarkerM\\""', "part MarkerM", "alice", "-u option"),
            ("MarkerN", 'CommandLine="sh -c \\"example --user=alice:\'part MarkerN\'\\""',
             "part MarkerN", "alice", "--user option"),
            ("MarkerP", "example -u alice:part,MarkerP;id", "part,MarkerP", "alice", "-u option"),
            ("MarkerQ", "example -u alice:****MarkerQ", "****MarkerQ", "alice", "-u option"),
            ("MarkerJ", r"example -u alice:part\MarkerJ", r"part\MarkerJ", "alice", "-u option"),
            ("MarkerK", 'example -u "alice:part MarkerK"', "part MarkerK", "alice", "-u option"),
        )
        for marker, text, want_val, want_acct, want_field in non_linux_cases:
            with self.subTest(case=marker):
                self.assertNotIn(marker, pivot_graph.redact(text), f"redact leaked {marker}")
                self.assertNotIn(marker, ev_mask.mask(text), f"evidence.mask leaked {marker}")
                got = cr.collect(text)
                self.assertTrue(
                    any(r["value"] == want_val and r["account"] == want_acct and r["field"] == want_field for r in got),
                    f"{marker}: expected value={want_val!r} acct={want_acct!r} field={want_field!r}, got {got}",
                )
        # Shell operator ;date must NOT be eaten into the masked secret or collected value
        self.assertIn(";date", ev_mask.mask("example -u alice:MarkerX;date"))
        self.assertIn(";date", pivot_graph.redact("example -u alice:MarkerX;date"))
        # Quoted secret preserves spaces, commas, and semicolons inside quotes
        q_keep = 'example -u "alice:part, ;MarkerZ"'
        self.assertNotIn("MarkerZ", ev_mask.mask(q_keep))
        self.assertTrue(any(r["value"] == "part, ;MarkerZ" for r in cr.collect(q_keep)), cr.collect(q_keep))

        # 2) No-regression guarantee against main (3a47dbe) RE_USEROPT: every shape main's regex masked stays masked
        main_re_useropt = re.compile(
            r"""((?<![\w-])(?:-u|--user)(?:\s+|=|,\s*)['"]?(?!\d+:\d+(?![^\s'",]))[^\s:'"]+:)"""
            r"""(?!\*{3}|REDACTED)([^\s'",]+)"""
        )
        regression_corpus = (
            ("Reg1", "curl -s -u alice:Reg1 https://example.org/"),
            ("Reg2", "curl --user alice:Reg2 https://example.org/"),
            ("Reg3", "curl --user=alice:Reg3 https://example.org/"),
            ("Reg4", "curl -u=alice:Reg4 https://example.org/"),
            ("Reg5", "curl -u 'alice:Reg5' https://example.org/"),
            ("Reg6", 'curl -u "alice:Reg6" https://example.org/'),
            ("Reg7", r"curl -s --ntlm -u CORP\jdoe:Reg7 -H Host: example.org"),
            ("Reg8", '{"m":"curl, -u, corp\\\\jdoe:Reg8, https://example.org/"}'),
            ("Reg9", "sudo: alice : COMMAND=/bin/sh -c 'example -u alice:Reg9'"),
            ("Reg10", 'CommandLine="example -u alice:Reg10"'),
            ("Reg11", "curl -u alice:Reg11;date"),
            ("Reg12", "(alice) CMD (example -u alice:Reg12)"),
        )
        for marker, sample in regression_corpus:
            with self.subTest(regression=marker):
                self.assertNotIn(marker, main_re_useropt.sub(r"\1REDACTED", sample))
                self.assertNotIn(marker, pivot_graph.redact(sample))
                self.assertNotIn(marker, ev_mask.mask(sample))
                self.assertTrue(any(marker in r["value"] for r in cr.collect(sample)), cr.collect(sample))

        # 3) End-to-end Linux pipeline: /bin/sh -c 'example -u alice:MarkerW' + all earlier markers across all 3 forms
        sudo_pfx = "2026-12-10T10:00:05Z exec.example.net sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND="
        cron_d = "2026-12-10T10:00:01Z exec.example.net CRON[901]: (alice) CMD (example --token --password MarkerD)"
        coal_e = json.loads(RECORDS["coalesced"])
        coal_e["ID"] = "1772694101.012:82"
        coal_e["EXECVE"]["ARGV"] = ["example", "--password=multi MarkerE", "ok"]
        coal_f = json.loads(RECORDS["coalesced"])
        coal_f["ID"] = "1772694102.012:83"
        coal_f["EXECVE"]["ARGV"] = ["example", "-u", "alice:MarkerF"]
        sudo_lines = (
            "/bin/sh -c 'example -u alice:MarkerW'",
            "example -u alice:MarkerX;date",
            r"example -u alice:part\MarkerJ",
            'example -u "alice:part MarkerK"',
            'example -u alice:"part MarkerM"',
            "example --user=alice:'part MarkerN'",
            "example -u alice:part,MarkerP",
            "example -u alice:****MarkerQ",
        )
        all_markers = ("MarkerD", "MarkerE", "MarkerF", "MarkerJ", "MarkerK",
                       "MarkerM", "MarkerN", "MarkerP", "MarkerQ", "MarkerW", "MarkerX")
        for form in FORMS:
            with self.subTest(form=form):
                self.setUp()
                rows = [
                    ev(cron_d, dt=0, st="corp:auth", form=form),
                    ev(json.dumps(coal_e, separators=(",", ":")), dt=1, st="corp:audit", form=form),
                    ev(json.dumps(coal_f, separators=(",", ":")), dt=2, st="corp:audit", form=form),
                ] + [ev(sudo_pfx + cmd, dt=3 + i, st="corp:auth", form=form) for i, cmd in enumerate(sudo_lines)]
                self.pull(rows)
                out, md = self.report_out()
                obs_dump = json.dumps([o["body"] for o in self.mod.observations(self.ed)])
                fs_dump = json.dumps(self.mod.findings(self.ed))
                non_k = "\n".join(ln for ln in md.splitlines() if not re.match(r"^\|\s*K\d+\b", ln))
                xlsx = out / "incident_events.xlsx"
                self.assertTrue(xlsx.exists())
                with zipfile.ZipFile(xlsx) as zf:
                    xml_all = "\n".join(zf.read(n).decode("utf-8", "replace") for n in zf.namelist() if n.endswith(".xml"))
                for marker in all_markers:
                    self.assertNotIn(marker, obs_dump, f"{marker} leaked in observations ({form})")
                    self.assertNotIn(marker, fs_dump, f"{marker} leaked in findings ({form})")
                    self.assertNotIn(marker, non_k, f"{marker} leaked in Markdown outside K ({form})")
                    self.assertNotIn(marker, xml_all, f"{marker} leaked in XLSX XML ({form})")

    def test_a2_round5_positive_login_allowlist_rejects_su_runuser_pkexec_and_unknown(self):
        from voyager.families import unix as unix_fam

        def exec_rows(serial, ts_str, dt_off):
            return [
                ev(RECORDS["syscall"].replace("1772694100.012:81", f"{ts_str}:{serial}").replace("items=1", "items=0"), dt=dt_off),
                ev(f"node=exec.example.net type=EOE msg=audit({ts_str}:{serial}):", dt=dt_off),
            ]

        # Positive allowlist unit check
        for allowed in ("/usr/sbin/sshd", "/bin/login", "/usr/sbin/telnetd", "/usr/sbin/in.rlogind",
                        "/usr/libexec/gdm-session-worker", "/usr/sbin/lightdm", "/usr/bin/sddm", "/usr/bin/xdm"):
            self.assertTrue(unix_fam.is_login_session_actor(process=allowed), allowed)
        for denied in ("/usr/bin/su", "/usr/bin/sudo", "/usr/sbin/cron", "/usr/sbin/runuser",
                       "/usr/bin/pkexec", "/usr/local/bin/custom", "", None):
            self.assertFalse(unix_fam.is_login_session_actor(process=denied), denied)

        ssh_login = ('node=exec.example.net type=USER_LOGIN msg=audit(1772694080.000:70): pid=400 uid=0 auid=1001 '
                     'ses=7 msg=\'op=login acct="alice" exe="/usr/sbin/sshd" addr=203.0.113.17 terminal=ssh res=success\' '
                     'AUID="alice"')
        su_start = ('node=exec.example.net type=USER_START msg=audit(1772694090.000:71): pid=410 uid=0 auid=1001 '
                    'ses=7 msg=\'op=PAM:session_open acct="root" exe="/usr/bin/su" addr=192.0.2.5 terminal=pts/0 res=success\' '
                    'AUID="alice"')
        su_end = ('node=exec.example.net type=USER_END msg=audit(1772694095.000:72): pid=410 uid=0 auid=1001 '
                  'ses=7 msg=\'op=PAM:session_close acct="root" exe="/usr/bin/su" addr=? terminal=pts/0 res=success\' '
                  'AUID="alice"')
        runuser_start = su_start.replace("/usr/bin/su", "/usr/sbin/runuser").replace(":71)", ":73)").replace("192.0.2.5", "192.0.2.6")
        pkexec_start = su_start.replace("/usr/bin/su", "/usr/bin/pkexec").replace(":71)", ":74)").replace("192.0.2.5", "192.0.2.7")
        unknown_end = su_end.replace("/usr/bin/su", "/usr/local/bin/unknown").replace(":72)", ":75)")

        # (a) su USER_START alone must NOT become execution origin
        self.pull([ev(su_start, dt=-10), *exec_rows(81, "1772694100.012", 0)])
        f_solo = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.exec"]
        self.assertEqual(len(f_solo), 1)
        self.assertEqual(f_solo[0]["addresses"], [])
        self.assertNotIn("192.0.2.5", f_solo[0]["detail"])

        # (b) su / runuser / pkexec / unknown USER_START & USER_END neither overwrite nor remove SSH origin
        self.setUp()
        self.pull([
            ev(ssh_login, dt=-20), ev(su_start, dt=-10), ev(runuser_start, dt=-9), ev(pkexec_start, dt=-8),
            ev(su_end, dt=-5), ev(unknown_end, dt=-4),
            *exec_rows(81, "1772694100.012", 0),
        ])
        f_keep = [f for f in self.mod.findings(self.ed) if f["rule"] == "linux.exec"]
        self.assertEqual(len(f_keep), 1)
        self.assertEqual(f_keep[0]["addresses"], ["203.0.113.17"])
        for bogus in ("192.0.2.5", "192.0.2.6", "192.0.2.7"):
            self.assertNotIn(bogus, f_keep[0]["detail"])

    def test_a3_round5_span_merge_linear_operation_count(self):
        from voyager import pivot_graph

        self.assertTrue(callable(getattr(pivot_graph, "_merge_user_option_spans", None)))

        ops = [0]

        class _CountedInt(int):
            def __lt__(self, other):
                ops[0] += 1
                return int.__lt__(self, other)

            def __le__(self, other):
                ops[0] += 1
                return int.__le__(self, other)

            def __gt__(self, other):
                ops[0] += 1
                return int.__gt__(self, other)

            def __ge__(self, other):
                ops[0] += 1
                return int.__ge__(self, other)

        # JSON spans take precedence over overlapping token spans
        j = [(_CountedInt(10), _CountedInt(20), "alice", "jsec", "-u")]
        t = [
            (_CountedInt(12), _CountedInt(18), "alice", "tsec_overlap", "-u"),
            (_CountedInt(30), _CountedInt(40), "bob", "tsec_keep", "-u"),
        ]
        merged = pivot_graph._merge_user_option_spans(j, t)
        self.assertEqual([(int(x[0]), int(x[1]), x[3]) for x in merged], [(10, 20, "jsec"), (30, 40, "tsec_keep")])

        # Prove O(N log N) / linear sweep (never N*(N-1)/2) by operation count across N = 64, 256, 1024
        for n in (64, 256, 1024):
            json_spans = [(_CountedInt(i * 20), _CountedInt(i * 20 + 8), "alice", f"j{i}", "-u") for i in range(n)]
            tok_spans = [(_CountedInt(i * 20 + 10), _CountedInt(i * 20 + 18), "bob", f"t{i}", "-u") for i in range(n)]
            ops[0] = 0
            out = pivot_graph._merge_user_option_spans(json_spans, tok_spans)
            self.assertEqual(len(out), 2 * n)
            # Linear merge + Python Timsort on pre-sorted inputs does O(N) comparisons (quadratic would be >= n^2)
            self.assertLess(ops[0], 20 * n, f"span merge scaled quadratically for n={n}: {ops[0]} ops")

    def test_a1_round6_union_legacy_and_tokenizer_cron_commandline_comma_and_xlsx_events(self):
        import re
        from voyager import pivot_graph
        from voyager.analyzers.incident import creds as cr, evidence as ev_mask

        # Verbatim legacy regex must exist as private _LEGACY_USEROPT and only fill unrecognised gaps
        self.assertTrue(hasattr(pivot_graph, "_LEGACY_USEROPT"))

        # 0) Required corrected-ruling controls (exact values, preserved suffixes, exemptions, idempotency)
        ctrl_cases = (
            ("example -u alice:MarkerX;date", "MarkerX", "alice", ";date"),
            ("example -u alice:MarkerY&&other", "MarkerY", "alice", "&&other"),
            ("example -u alice:MarkerN|other", "MarkerN", "alice", "|other"),
            ("example -u alice:part,MarkerP", "part,MarkerP", "alice", ""),
        )
        for line, want_val, want_acct, suffix in ctrl_cases:
            with self.subTest(control=line):
                r_once = pivot_graph.redact(line)
                m_once = ev_mask.mask(line)
                self.assertNotIn(want_val, r_once)
                self.assertNotIn(want_val, m_once)
                if suffix:
                    self.assertTrue(r_once.endswith(suffix), r_once)
                    self.assertTrue(m_once.endswith(suffix), m_once)
                # Idempotent on second pass
                self.assertEqual(pivot_graph.redact(r_once), r_once)
                self.assertEqual(ev_mask.mask(m_once), m_once)
                got = cr.collect(line)
                self.assertEqual([(r["account"], r["value"]) for r in got], [(want_acct, want_val)])

        # Numeric uid:gid before shell operator MUST stay completely exempt (no credential, no masking)
        uid_semi = "example -u 1000:1000;date"
        self.assertEqual(cr.collect(uid_semi), [])
        self.assertEqual(pivot_graph.redact(uid_semi), uid_semi)
        self.assertEqual(ev_mask.mask(uid_semi), uid_semi)

        # Two chained commands: exactly two K values, both commands preserved, idempotent on second mask
        chained = "example -u alice:MarkerX;other -u bob:MarkerY"
        self.assertEqual([(r["account"], r["value"]) for r in cr.collect(chained)],
                         [("alice", "MarkerX"), ("bob", "MarkerY")])
        r_ch = pivot_graph.redact(chained)
        m_ch = ev_mask.mask(chained)
        self.assertEqual(r_ch, "example -u alice:REDACTED;other -u bob:REDACTED")
        self.assertEqual(m_ch, "example -u alice:****;other -u bob:****")
        self.assertEqual(pivot_graph.redact(r_ch), r_ch)
        self.assertEqual(ev_mask.mask(m_ch), m_ch)

        # 1) All Round 6 failing shapes across redact, evidence.mask, creds.collect, and collect_event(decoded=True)
        cron_line = "2026-12-10T10:00:05Z exec.example.net CRON[901]: (alice) CMD (/bin/sh -c 'example -u alice:ExampleMarker')"
        direct_cases = (
            ("cron_quoted_paren", cron_line, "ExampleMarker", "ExampleMarker", "alice"),
            ("cmdline_comma", 'CommandLine="example -u alice:ExampleMarker", Image=example',
             "ExampleMarker", "ExampleMarker", "alice"),
            ("compact_comma_all", "example,-u,alice:ExampleMarker",
             "ExampleMarker", "ExampleMarker", "alice"),
            ("compact_comma_opt", "example -u,alice:ExampleMarker",
             "ExampleMarker", "ExampleMarker", "alice"),
            ("compact_comma_pw_keeps_comma", "example,-u,alice:part,ExampleMarker",
             "ExampleMarker", "part,ExampleMarker", "alice"),
            ("compact_long_pw_keeps_comma", "example --user,alice:part,ExampleMarker",
             "ExampleMarker", "part,ExampleMarker", "alice"),
        )
        for name, line, marker, want_val, want_acct in direct_cases:
            with self.subTest(direct=name):
                self.assertNotIn(marker, pivot_graph.redact(line), f"redact leaked {name}")
                self.assertNotIn(marker, ev_mask.mask(line), f"evidence.mask leaked {name}")
                for form in FORMS:
                    wired = wire(line, form)
                    got = list(cr.collect_event(wired, decoded=True))
                    self.assertTrue(
                        any(r["value"] == want_val and r["account"] == want_acct for r in got),
                        f"{name}/{form}: expected {want_val!r} for {want_acct!r}, got {got}",
                    )

        # 2) Existing cron fixture ALONE: verify BOTH Findings AND Events sheet (every cell of XLSX XML) in all 3 forms
        for form in FORMS:
            with self.subTest(cron_alone=form):
                self.setUp()
                self.pull([ev(cron_line, dt=0, st="corp:auth", form=form)])
                out, md = self.report_out()
                obs_dump = json.dumps([o["body"] for o in self.mod.observations(self.ed)])
                fs_dump = json.dumps(self.mod.findings(self.ed))
                non_k = "\n".join(ln for ln in md.splitlines() if not re.match(r"^\|\s*K\d+\b", ln))
                self.assertNotIn("ExampleMarker", obs_dump, f"obs leaked ({form})")
                self.assertNotIn("ExampleMarker", fs_dump, f"findings leaked ({form})")
                self.assertNotIn("ExampleMarker", non_k, f"md outside K leaked ({form})")
                xlsx = out / "incident_events.xlsx"
                self.assertTrue(xlsx.exists(), f"workbook missing ({form})")
                with zipfile.ZipFile(xlsx) as zf:
                    wb_xml = zf.read("xl/workbook.xml").decode("utf-8", "replace")
                    self.assertIn('name="Events"', wb_xml)
                    for member in zf.namelist():
                        if member.endswith(".xml"):
                            xml_txt = zf.read(member).decode("utf-8", "replace")
                            self.assertNotIn("ExampleMarker", xml_txt,
                                             f"ExampleMarker leaked in workbook {member} ({form})")

        # 3) Full corpus including compact-comma + CommandLine + all earlier markers (D,E,F,J,K,M,N,P,Q,W,A,X)
        sudo_pfx = "2026-12-10T10:00:05Z exec.example.net sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND="
        corpus_cmds = (
            ("MarkerC1", "example,-u,alice:MarkerC1"),
            ("MarkerC2", "example -u,alice:MarkerC2"),
            ("MarkerC3", "example,-u,alice:part,MarkerC3"),
            ("MarkerA2", 'CommandLine="example -u alice:MarkerA2", Image=example'),
            ("MarkerW", "/bin/sh -c 'example -u alice:MarkerW'"),
            ("MarkerX", "example -u alice:MarkerX;date"),
            ("MarkerJ", r"example -u alice:part\MarkerJ"),
            ("MarkerK", 'example -u "alice:part MarkerK"'),
            ("MarkerM", 'example -u alice:"part MarkerM"'),
            ("MarkerN", "example --user=alice:'part MarkerN'"),
            ("MarkerP", "example -u alice:part,MarkerP"),
            ("MarkerQ", "example -u alice:****MarkerQ"),
        )
        for form in FORMS:
            with self.subTest(full_corpus=form):
                self.setUp()
                rows = [ev(cron_line, dt=0, st="corp:auth", form=form)] + [
                    ev(sudo_pfx + cmd, dt=1 + i, st="corp:auth", form=form)
                    for i, (_, cmd) in enumerate(corpus_cmds)
                ]
                self.pull(rows)
                out, md = self.report_out()
                obs_dump = json.dumps([o["body"] for o in self.mod.observations(self.ed)])
                fs_dump = json.dumps(self.mod.findings(self.ed))
                non_k = "\n".join(ln for ln in md.splitlines() if not re.match(r"^\|\s*K\d+\b", ln))
                xlsx = out / "incident_events.xlsx"
                self.assertTrue(xlsx.exists())
                with zipfile.ZipFile(xlsx) as zf:
                    xml_all = "\n".join(zf.read(n).decode("utf-8", "replace") for n in zf.namelist() if n.endswith(".xml"))
                for marker in ("ExampleMarker", *(m for m, _ in corpus_cmds)):
                    self.assertNotIn(marker, obs_dump, f"{marker} leaked in obs ({form})")
                    self.assertNotIn(marker, fs_dump, f"{marker} leaked in findings ({form})")
                    self.assertNotIn(marker, non_k, f"{marker} leaked in md ({form})")
                    self.assertNotIn(marker, xml_all, f"{marker} leaked in XLSX XML ({form})")

    def test_issue_94_json_argv_exempt_values_spaced_and_compact_unchanged_and_idempotent(self):
        from voyager import pivot_graph
        from voyager.analyzers.incident import creds as cr, evidence as ev_mask

        exempt_arrays = (
            (["example", "-u", "1000:1000"], True),
            (["example", "-u", "alice:****"], True),
            (["example", "-u", "alice:REDACTED"], True),
            (["example", "--user=1000:1000"], False),
            (["example", "--user=alice:****"], True),
        )
        for arr, check_ev_mask in exempt_arrays:
            for seps in ((", ", ": "), (",", ":")):
                raw = json.dumps(arr, separators=seps)
                with self.subTest(raw=raw):
                    self.assertEqual(cr.collect(raw), [], f"spurious candidate for {raw}")
                    self.assertEqual(pivot_graph.user_option_spans(raw), [], f"spurious spans for {raw}")
                    r1 = pivot_graph.redact(raw)
                    self.assertEqual(r1, raw)
                    self.assertEqual(json.loads(r1), arr)
                    self.assertEqual(pivot_graph.redact(r1), r1)
                    if check_ev_mask:
                        m1 = ev_mask.mask(raw)
                        self.assertEqual(m1, raw)
                        self.assertEqual(json.loads(m1), arr)
                        self.assertEqual(ev_mask.mask(m1), m1)

        # Masking a real secret in default-spaced and compact JSON argv stays valid JSON and is idempotent on pass 2
        for seps in ((", ", ": "), (",", ":")):
            raw_sec = json.dumps(["example", "-u", "alice:MarkerF"], separators=seps)
            with self.subTest(idempotent_secret=raw_sec):
                m1 = ev_mask.mask(raw_sec)
                self.assertNotIn("MarkerF", m1)
                self.assertEqual(json.loads(m1), ["example", "-u", "alice:****"])
                self.assertEqual(ev_mask.mask(m1), m1)
                self.assertEqual(cr.collect(m1), [])
                r1 = pivot_graph.redact(raw_sec)
                self.assertNotIn("MarkerF", r1)
                self.assertEqual(json.loads(r1), ["example", "-u", "alice:REDACTED"])
                self.assertEqual(pivot_graph.redact(r1), r1)
                self.assertEqual(cr.collect(r1), [])

    def test_streaming_spool_bounds_peak_memory(self):
        """Spooling observations to temp SQLite and streaming per session/group keeps peak Python memory bounded."""
        import sqlite3
        import tracemalloc

        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            con = sqlite3.connect(str(p / "mapper.db"))
            try:
                self.mod.open(con)
                rows = []
                for i in range(3000):
                    eid = (i + 1).to_bytes(12, "big")
                    ref = (i + 100001).to_bytes(12, "big")
                    rows.append((
                        "linux", "audit_group", "r1", T0 + i, eid, ref, "plain", "alice",
                        None, None, None, 0,
                        json.dumps({
                            "key": ["os", "corp:audit", f"{T0 + i:.3f}", i + 1],
                            "action": "stat", "host": "srv0.corp", "t": T0 + i, "outcome": "success",
                            "actor": {"auid": 1000, "uid": 1000, "euid": 1000, "login_user": "alice"},
                            "process": {"exe": "/usr/bin/stat", "pid": 2000 + i, "ppid": 1000, "cwd": "/tmp"},
                            "session": {"id": 100, "tty": "pts0"}, "parts": [],
                            "idx": "os", "st": "corp:audit", "rec": f"ag{i}",
                        }, sort_keys=True),
                    ))
                con.executemany(
                    "INSERT INTO an_obs (analyzer, kind, run, t, eid, ref, view, principal, session, request, object, cites, body) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", rows,
                )
                con.commit()
            finally:
                con.close()
            tracemalloc.start()
            out = self.mod.findings(p)
            _, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            self.assertEqual(out, [])
            self.assertLess(peak, 3 * 1024 * 1024, f"peak {peak} bytes")


if __name__ == "__main__":
    unittest.main()
