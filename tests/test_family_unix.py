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
        self.assertIn(("account", "jdoe", "ran-command-on", "host", "node.example.org"),
                      UNIX.facts(read(rows[3]["_raw"])))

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
        self.assertIn(("account", "jdoe", "ran-command-on", "host", "node.example.org"),
                      UNIX.facts(read(rows[4]["_raw"])))
