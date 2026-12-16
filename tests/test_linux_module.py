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
from pathlib import Path
from urllib.parse import quote

from voyager import analyzers, common, mapper_store
from voyager.analyzers import incident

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

    def report(self):
        out = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, out, True)
        an = analyzers.discover(None)["incident"]
        an.analyze(an.events(self.ed), out, {"entities_dir": str(self.ed)})
        return (out / "incident_report.md").read_text(encoding="utf-8")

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

        # 3) Repeated sudo commands from the same user/host/target fold into one finding with full count & proof
        self.setUp()
        self.pull([
            ev(RECORDS["sudo"].replace("/usr/bin/id", f"/usr/bin/example-tool {i}"), dt=i, st="corp:auth")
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


if __name__ == "__main__":
    unittest.main()
