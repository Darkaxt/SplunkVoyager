"""V4: host event fields, selection, and separation from other families."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_families import FIX, events, families, profile  # noqa: E402
from voyager.sources.shape import detect_format, fields  # noqa: E402

UNIX = families.get("unix")


def read(raw):
    fmt = detect_format(raw)
    return UNIX.parse(raw, fmt, fields(raw, fmt))[0]


class UnixTest(unittest.TestCase):
    def check_fixture(self, name, expected):
        rows = events(name)
        self.assertEqual(len(rows), len(expected))
        for i, (row, want) in enumerate(zip(rows, expected)):
            with self.subTest(event=i):
                got = read(row["_raw"])
                self.assertEqual({k: got.get(k) for k in want}, want)
                self.assertTrue(UNIX.recognised(got))
        self.assertEqual(profile(name)[0]["family"]["name"], "unix")

    def test_authentication_and_commands(self):
        self.check_fixture("unix_auth.log", [
            dict(time="Dec  9 10:00:00", host="node.example.org", program="sshd", pid="321",
                 action="accepted", user="jdoe", src_ip="192.0.2.10", src_port="42000"),
            dict(action="failed", user="asmith", src_ip="2001:db8::23", src_port="42001"),
            dict(action="opened", user="jdoe", uid="1001"),
            dict(action="closed", user="svc_web", program="su"),
            dict(action="command", user="jdoe", command="/usr/bin/id -u"),
            dict(action="command", user="svc_web", command="/usr/bin/date"),
            dict(action="opened", user="jdoe", program="systemd-logind"),
            dict(user="asmith", program="sssd", pid="327"),
            dict(action="command", user="jdoe", src_ip="192.0.2.10", src_port="42000"),
            dict(action="closed", user="jdoe", src_ip="192.0.2.10", src_port="42000"),
            dict(action="opened", user="jdoe", command="sftp", src_ip="192.0.2.10", src_port="42000"),
        ])

    def test_audit_records(self):
        self.check_fixture("unix_audit.log", [
            dict(audit_type="SYSCALL", time="1796810400.125", host="node.example.org", pid="642",
                 uid="0", process="/usr/bin/id"),
            dict(audit_type="USER_LOGIN", uid="0", user="jdoe", action="accepted",
                 src_ip="198.51.100.24", process="/usr/sbin/sshd"),
        ])

    def test_audit_records_as_json(self):
        # One JSON object per audit event (SYSCALL, EXECVE, CWD, PATH[], PROCTITLE), names already resolved.
        self.check_fixture("unix_audit_json.log", [
            dict(audit_type="SYSCALL", time="1796810400.125", pid="642", uid="0", user="jdoe",
                 process="/usr/bin/id", command="id", action="accepted"),
            dict(audit_type="SYSCALL", time="1796810460.500", pid="705", uid="33", user="www-data",
                 process="/usr/bin/curl", command="curl http://203.0.113.80/x"),
        ])

    def test_enriched_audit_text_names_the_login_user_and_command(self):
        # Text records as auditd writes them with log_format=ENRICHED: the login user (AUID) is the actor; the
        # command comes from EXECVE's arguments, PROCTITLE's or USER_CMD's hex.
        self.check_fixture("unix_audit_enriched.log", [
            dict(audit_type="SYSCALL", host="node.example.org", pid="642", uid="0", user="jdoe",
                 process="/usr/bin/cat", action="accepted"),
            dict(audit_type="EXECVE", command="cat /etc/hosts"),
            dict(audit_type="PROCTITLE", command="cat /etc/hosts"),
            dict(audit_type="USER_CMD", user="jdoe", command="/usr/bin/id -u", process="/usr/bin/sudo",
                 action="accepted"),
        ])
        rows = events("unix_audit_enriched.log")
        row4_facts = UNIX.facts(read(rows[3]["_raw"]))
        self.assertIn(("account", "jdoe", "requested-sudo-on", "host", "node.example.org"), row4_facts)
        self.assertNotIn(("account", "jdoe", "ran-command-on", "host", "node.example.org"), row4_facts)
        self.assertNotIn(("account", "jdoe", "logged-on-to", "host", "node.example.org"), row4_facts)

    def test_audit_text_without_names_keeps_the_numeric_ids(self):
        f = read('type=SYSCALL msg=audit(1796810400.125:421): pid=642 auid=4294967295 uid=0 exe="/usr/bin/id" '
                 'proctitle="not hex"')
        self.assertEqual((f.get("uid"), f.get("user")), ("0", None))
        f = read("type=PROCTITLE msg=audit(1796810400.125:421): proctitle=6E6F7420")
        self.assertEqual(f.get("command"), "not")

    def test_json_with_an_id_key_is_not_audit(self):
        for raw in ('{"ID":"abc","PATH":[{"item":0,"name":"/x"}]}',
                    '{"ID":"1796810400.125:421","name":"/x","user":"jdoe"}'):
            self.assertFalse(UNIX.recognised(read(raw)), raw)

    def test_agent_and_relay(self):
        self.check_fixture("unix_agent.log", [
            dict(time="2026-12-09T10:00:10Z", host="node.example.org", program="hostd", pid="800",
                 user="asmith", action="changed"),
            dict(program="nodeagent", action="accepted", user="svc_web", src_ip="198.51.100.8"),
        ])

    def test_other_families_not_recognised(self):
        for pattern, expected in (("http_*.log", "http"), ("win_*.log", "windows"),
                                  ("firewall.log", "network"), ("unrelated.log", None)):
            for fixture in FIX.glob(pattern):
                with self.subTest(fixture=fixture.name):
                    for row in events(fixture.name):
                        self.assertFalse(UNIX.recognised(read(row["_raw"])))
                    self.assertEqual(profile(fixture.name)[0]["family"]["name"], expected)
        for raw in ('2026-12-09T10:00:00Z INFO example.worker: user=jdoe action=accepted',
                    '<15>1 2026-12-09T10:00:00Z node.example.org hostd 800 - - INFO worker user=jdoe',
                    '{"program":"sshd","level":"INFO","logger":"example.worker","user":"jdoe"}',
                    'program=proxy type=LOGIN user=jdoe action=accepted'):
            self.assertFalse(UNIX.recognised(read(raw)))

    def test_graph_facts(self):
        rows = events("unix_auth.log")
        login = UNIX.facts(read(rows[0]["_raw"]))
        self.assertIn(("account", "jdoe", "logged-on-to", "host", "node.example.org"), login)
        self.assertIn(("ip", "192.0.2.10", "logged-on-as", "account", "jdoe"), login)
        self.assertEqual(UNIX.facts(read(rows[1]["_raw"])), [])
        self.assertIn(("account", "jdoe", "requested-sudo-on", "host", "node.example.org"),
                      UNIX.facts(read(rows[4]["_raw"])))
        self.assertNotIn(("account", "jdoe", "ran-command-on", "host", "node.example.org"),
                         UNIX.facts(read(rows[4]["_raw"])))

    def test_sudo_columns_and_error_lines(self):
        self.assertEqual(UNIX.version, 5)
        ok = read("Oct 20 08:09:00 admin.example.net sudo[721]: alice : TTY=pts/1 ; PWD=/home/alice ; "
                  "USER=root ; GROUP=operators ; TSID=42 ; COMMAND=/usr/bin/id")
        self.assertEqual(
            {k: ok.get(k) for k in ("program", "user", "target_account", "tty", "cwd", "session", "action", "command")},
            dict(program="sudo", user="alice", target_account="root", tty="pts/1", cwd="/home/alice",
                 session="42", action="command", command="/usr/bin/id"),
        )
        # Sudo error lines (elastic/integrations 3b8ed43 system/auth message.yml) count as action="failed"
        for line, want_cmd in (
            ("Oct 20 08:09:05 admin.example.net sudo[725]: alice : user NOT in sudoers ; TTY=pts/1 ; "
             "PWD=/home/alice ; USER=root ; TSID=42 ; COMMAND=/usr/bin/id", "/usr/bin/id"),
            ("<85>1 2026-03-05T07:02:05Z exec.example.net sudo 415 - - alice : 3 incorrect password attempts ; "
             "TTY=pts/2 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id", "/usr/bin/id"),
            ("Oct 20 08:09:06 admin.example.net sudo[726]: alice : user NOT in sudoers ; TTY=pts/1 ; "
             "PWD=/home/alice ; USER=root", None),
        ):
            with self.subTest(line=line):
                got = read(line)
                self.assertTrue(UNIX.recognised(got))
                self.assertEqual(got.get("program"), "sudo")
                self.assertEqual(got.get("user"), "alice")
                self.assertEqual(got.get("target_account"), "root")
                self.assertEqual(got.get("action"), "failed")
                self.assertEqual(got.get("command"), want_cmd)
                self.assertEqual(UNIX.facts(got), [])

        # Bare program-prefixed sudo and sshd lines without syslog timestamp/host
        bare_sudo = read("sudo: jdoe : TTY=pts/0 ; COMMAND=/usr/bin/id -u")
        self.assertEqual(
            {k: bare_sudo.get(k) for k in ("program", "user", "tty", "action", "command")},
            dict(program="sudo", user="jdoe", tty="pts/0", action="command", command="/usr/bin/id -u"),
        )
        bare_ssh = read("sshd[811]: Accepted password for jdoe from 198.51.100.77 port 50211 ssh2")
        self.assertEqual(
            {k: bare_ssh.get(k) for k in ("program", "pid", "action", "user", "src_ip", "src_port")},
            dict(program="sshd", pid="811", action="accepted", user="jdoe", src_ip="198.51.100.77", src_port="50211"),
        )

    def test_pam_su_by_clause_actor(self):
        opened = read("Oct 20 08:10:00 admin.example.net su[722]: pam_unix(su:session): "
                      "session opened for user root(uid=0) by alice(uid=1001)")
        self.assertEqual(
            {k: opened.get(k) for k in ("program", "action", "user", "uid", "actor")},
            dict(program="su", action="opened", user="root", uid="0", actor="alice"),
        )
        # Bare UID in by-clause must not fabricate a username
        uid_only = read("Oct 20 08:10:01 admin.example.net su[723]: pam_unix(su:session): "
                        "session opened for user root(uid=0) by (uid=1001)")
        self.assertEqual(uid_only.get("user"), "root")
        self.assertIsNone(uid_only.get("actor"))

    def test_a7_wrong_program_and_bare_logger_rejected(self):
        # sudo program carrying sshd text must not yield an accepted logon
        wrong_ssh = read("sudo: Accepted password for alice from 192.0.2.1 port 50000 ssh2")
        self.assertNotEqual(wrong_ssh.get("action"), "accepted")
        self.assertIsNone(wrong_ssh.get("src_ip"))
        # Bare logger: COMMAND=example has no sudo columns and no sudo program -> not sudo/unix
        bare_logger = read("logger: COMMAND=example")
        self.assertFalse(UNIX.recognised(bare_logger), bare_logger)
        # Explicit non-sudo syslog program with sudo-shaped body must not be read as sudo
        syslog_logger = read("<85>1 2026-03-05T07:02:02Z exec.example.net logger 412 - - "
                             "alice : TTY=pts/2 ; USER=root ; COMMAND=/usr/bin/id")
        self.assertFalse(UNIX.recognised(syslog_logger), syslog_logger)

    def test_a10_reversed_key_order_audit_json(self):
        raw = ('{"CWD":{"cwd":"/home/alice"},"EXECVE":{"ARGV":["example-reader","--quiet"]},'
               '"SYSCALL":{"pid":511,"uid":1001,"AUID":"alice","exe":"/usr/bin/example-reader","success":"yes"},'
               '"ID":"1772694100.012:81"}')
        got = read(raw)
        self.assertTrue(UNIX.recognised(got), got)
        self.assertEqual(got.get("audit_type"), "SYSCALL")
        self.assertEqual(got.get("user"), "alice")
        self.assertEqual(got.get("command"), "example-reader --quiet")

    def test_a3_a4_round2_coalesced_execve_facts(self):
        # Coalesced execve WITHOUT success field must not emit ran-command-on or logged-on-to
        no_suc = ('{"ID":"1772694100.012:81","SYSCALL":{"pid":511,"uid":1001,"AUID":"alice",'
                  '"exe":"/usr/bin/example-reader"},"EXECVE":{"ARGV":["example-reader","--quiet"]}}')
        f_no = read(no_suc)
        f_no["host"] = "exec.example.net"
        self.assertEqual(UNIX.facts(f_no), [])

        # Coalesced execve WITH success=yes emits ran-command-on, NEVER a spurious logged-on-to edge
        with_suc = ('{"ID":"1772694100.012:81","SYSCALL":{"pid":511,"uid":1001,"AUID":"alice",'
                    '"exe":"/usr/bin/example-reader","success":"yes"},"EXECVE":{"ARGV":["example-reader","--quiet"]}}')
        f_ok = read(with_suc)
        f_ok["host"] = "exec.example.net"
        edges = UNIX.facts(f_ok)
        self.assertIn(("account", "alice", "ran-command-on", "host", "exec.example.net"), edges)
        self.assertNotIn(("account", "alice", "logged-on-to", "host", "exec.example.net"), edges)

    def test_a3_round3_sudo_audit_user_cmd_and_user_auth_facts(self):
        # Audit USER_CMD from sudo is a request, NEVER execution or logon
        sudo_cmd = (
            'node=exec.example.net type=USER_CMD msg=audit(1796810460.500:430): pid=700 uid=1001 auid=1001 ses=3 '
            'msg=\'cwd="/home/alice" cmd=2F7573722F62696E2F6964 exe="/usr/bin/sudo" terminal=pts/0 res=success\' '
            'UID="alice" AUID="alice"'
        )
        cmd_edges = UNIX.facts(read(sudo_cmd))
        self.assertIn(("account", "alice", "requested-sudo-on", "host", "exec.example.net"), cmd_edges)
        self.assertNotIn(("account", "alice", "ran-command-on", "host", "exec.example.net"), cmd_edges)
        self.assertNotIn(("account", "alice", "logged-on-to", "host", "exec.example.net"), cmd_edges)

        # Audit USER_AUTH / USER_START from sudo is privilege auth, NEVER a host logon
        sudo_auth = (
            'node=exec.example.net type=USER_AUTH msg=audit(1796810459.500:429): pid=700 uid=1001 auid=1001 ses=3 '
            'msg=\'op=PAM:authentication acct="alice" exe="/usr/bin/sudo" addr=198.51.100.5 terminal=pts/0 res=success\' '
            'AUID="alice"'
        )
        self.assertEqual(UNIX.facts(read(sudo_auth)), [])
        sudo_start = (
            'node=exec.example.net type=USER_START msg=audit(1796810460.000:431): pid=700 uid=0 auid=1001 ses=3 '
            'msg=\'op=PAM:session_open acct="root" exe="/usr/bin/sudo" terminal=pts/0 res=success\' AUID="alice"'
        )
        self.assertEqual(UNIX.facts(read(sudo_start)), [])

        # Audit USER_AUTH from sshd IS a real logon
        sshd_auth = (
            'node=exec.example.net type=USER_AUTH msg=audit(1796810450.000:420): pid=500 uid=0 auid=1001 ses=3 '
            'msg=\'op=PAM:authentication acct="alice" exe="/usr/sbin/sshd" addr=198.51.100.5 terminal=ssh res=success\' '
            'AUID="alice"'
        )
        sshd_edges = UNIX.facts(read(sshd_auth))
        self.assertIn(("account", "alice", "logged-on-to", "host", "exec.example.net"), sshd_edges)
        self.assertIn(("ip", "198.51.100.5", "logged-on-as", "account", "alice"), sshd_edges)

    def test_a3_round4_coalesced_openat_and_connect_with_proctitle_no_ran_command_edge(self):
        # Successful coalesced openat with PROCTITLE.ARGV proves an existing process, NOT a launch at that time
        openat_raw = (
            '{"ID":"1772694101.000:90","SYSCALL":{"arch":"0xc000003e","syscall":257,"SYSCALL":"openat",'
            '"success":"yes","pid":511,"uid":1001,"AUID":"alice","exe":"/usr/bin/example-reader"},'
            '"PROCTITLE":{"ARGV":["example-reader","/etc/hosts"]}}'
        )
        f_open = read(openat_raw)
        f_open["host"] = "exec.example.net"
        self.assertEqual(f_open.get("syscall"), "openat")
        self.assertEqual(f_open.get("command"), "example-reader /etc/hosts")
        self.assertEqual(UNIX.facts(f_open), [])

        # Successful coalesced connect with PROCTITLE.ARGV (numeric syscall 42 only) must NOT emit ran-command-on
        connect_raw = (
            '{"ID":"1772694102.000:91","SYSCALL":{"arch":"0xc000003e","syscall":42,"success":"yes",'
            '"pid":511,"uid":1001,"AUID":"alice","exe":"/usr/bin/example-net"},'
            '"PROCTITLE":{"ARGV":["example-net","203.0.113.5"]}}'
        )
        f_conn = read(connect_raw)
        f_conn["host"] = "exec.example.net"
        self.assertEqual(f_conn.get("syscall"), "connect")
        self.assertEqual(UNIX.facts(f_conn), [])

        # Control: coalesced EXECVE (and execve syscall) still emits ran-command-on
        execve_raw = (
            '{"ID":"1772694103.000:92","SYSCALL":{"arch":"0xc000003e","syscall":59,"SYSCALL":"execve",'
            '"success":"yes","pid":512,"uid":1001,"AUID":"alice","exe":"/usr/bin/example-reader"},'
            '"EXECVE":{"ARGV":["example-reader","--quiet"]}}'
        )
        f_exec = read(execve_raw)
        f_exec["host"] = "exec.example.net"
        self.assertEqual(f_exec.get("syscall"), "execve")
        self.assertIn(("account", "alice", "ran-command-on", "host", "exec.example.net"), UNIX.facts(f_exec))

    def test_a2_round5_positive_login_allowlist_in_unix_facts(self):
        # su / sudo / cron / runuser / pkexec / unknown processes must NEVER emit logged-on-to / logged-on-as
        for exe in ("/usr/bin/su", "/usr/bin/sudo", "/usr/sbin/cron", "/usr/sbin/runuser",
                    "/usr/bin/pkexec", "/usr/local/bin/unknown"):
            raw = (
                'node=exec.example.net type=USER_START msg=audit(1796810460.000:431): pid=700 uid=0 auid=1001 ses=3 '
                f'msg=\'op=PAM:session_open acct="root" exe="{exe}" addr=192.0.2.5 terminal=pts/0 res=success\' AUID="alice"'
            )
            self.assertEqual(UNIX.facts(read(raw)), [], exe)

        # Positive login contexts (sshd, login, telnetd, gdm, lightdm, sddm, xdm) emit login edges
        for exe in ("/usr/sbin/sshd", "/bin/login", "/usr/sbin/telnetd", "/usr/libexec/gdm-session-worker",
                    "/usr/sbin/lightdm", "/usr/bin/sddm", "/usr/bin/xdm"):
            raw = (
                'node=exec.example.net type=USER_START msg=audit(1796810460.000:432): pid=500 uid=0 auid=1001 ses=3 '
                f'msg=\'op=PAM:session_open acct="alice" exe="{exe}" addr=198.51.100.5 terminal=ssh res=success\' AUID="alice"'
            )
            edges = UNIX.facts(read(raw))
            self.assertIn(("account", "alice", "logged-on-to", "host", "exec.example.net"), edges, exe)
            self.assertIn(("ip", "198.51.100.5", "logged-on-as", "account", "alice"), edges, exe)
