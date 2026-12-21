"""V5: directory access logs and keyed AD search diagnostics; all data is invented."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_families import FIX, events, profile  # noqa: E402
from voyager import families  # noqa: E402
from voyager.sources.shape import detect_format, fields  # noqa: E402


class DirectoryTest(unittest.TestCase):
    fam = families.get("directory")

    def parse(self, raw):
        fmt = detect_format(raw)
        return self.fam.parse(raw, fmt, fields(raw, fmt))[0]

    def check_fixture(self, name, expected):
        self.assertEqual(len(events(name)), len(expected))
        for event, want in zip(events(name), expected):
            with self.subTest(raw=event["_raw"]):
                f = self.parse(event["_raw"])
                self.assertTrue(self.fam.recognised(f))
                self.assertEqual({k: f.get(k) for k in want}, want)
        d, _ = profile(name)
        self.assertEqual(families.choose(d["families"])["name"], "directory")

    def test_389_access(self):
        self.check_fixture("directory_389.log", [
            dict(conn="41", operation="connection", client_ip="192.0.2.10", server_ip="198.51.100.11",
                 time="2026-12-08T10:00:01Z"),
            dict(conn="41", op="0", operation="BIND", dn="uid=jdoe,dc=example,dc=org"),
            dict(conn="41", op="1", operation="SRCH", base="ou=People,dc=example,dc=org", scope="2",
                 filter="(uid=jdoe)", attrs="uid mail"),
            dict(conn="41", op="1", operation="RESULT", result="0", entries="3", elapsed="0.001"),
            dict(conn="41", op="2", operation="SRCH", attrs="uid mail displayName"),
            dict(conn="41", operation="connection"),
            dict(conn="42", operation="connection"),
            dict(conn="42", op="0", operation="BIND", dn="uid=asmith,dc=example,dc=org",
                 time="08/Dec/2026:10:00:08.001 +0000"),
        ])

    def test_openldap_access(self):
        self.check_fixture("directory_openldap.log", [
            dict(conn="54", operation="connection", client_ip="2001:db8::10", server_ip="2001:db8::11"),
            dict(conn="54", operation="connection", client_ip="192.0.2.10", server_ip="198.51.100.11"),
            dict(conn="54", op="0", operation="BIND", dn="uid=asmith,dc=example,dc=org"),
            dict(conn="54", op="1", operation="RESULT", result="0", entries="0", elapsed="0.005"),
            dict(conn="54", op="2", operation="SRCH", base="dc=example,dc=org", scope="2",
                 filter="(uid=*)", attrs="uid mail"),
            dict(conn="54", op="3", operation="MOD", dn="uid=asmith,dc=example,dc=org"),
            dict(conn="54", op="4", operation="UNBIND"),
            dict(conn="54", op="5", result="49"),
        ])

    def test_1644_aliases(self):
        self.check_fixture("directory_1644.log", [
            dict(conn="203.0.113.15:51523", operation="SRCH", client_ip="203.0.113.15",
                 base="dc=example,dc=org", scope="2", filter="(uid=*)", attrs="uid mail", entries="3",
                 elapsed="12", time="2026-12-08T10:00:08Z"),
            dict(conn="9", operation="SRCH", client_ip="2001:db8::12", base="dc=example,dc=org",
                 scope="2", filter="(uid=jdoe)", attrs="uid mail", entries="1", elapsed="5"),
            dict(conn="192.0.2.18:41200", operation="SRCH", client_ip="192.0.2.18", base="dc=example,dc=org",
                 filter="(uid=asmith)", entries="1", time="2026-12-08T10:00:09Z"),
        ])

    def test_existing_fixtures_keep_their_family(self):
        expect = {"http_*.log": "http", "win_*.log": "windows", "firewall.log": "network", "unrelated.log": None}
        for pattern, family in expect.items():
            for path in FIX.glob(pattern):
                with self.subTest(fixture=path.name):
                    for event in events(path.name):
                        self.assertFalse(self.fam.recognised(self.parse(event["_raw"])))
                    d, _ = profile(path.name)
                    self.assertEqual(d["family"]["name"], family)

    def test_object_change_records(self):
        # Multi-line object records from a directory change monitor: whole-line key=value values (a DN holds
        # spaces, commas and "="), the change type, the object's category, account name and SID.
        self.check_fixture("directory_objects.log", [
            dict(operation="object update", dn="CN=John Doe,OU=Staff,DC=example,DC=org", account="jdoe",
                 sid="S-1-5-21-1000000000-2000000000-3000000000-1105", object_class="Person",
                 server="dc01.example.org"),
            dict(operation="object sync", dn="CN=Web Admins,OU=Groups,DC=example,DC=org", account="web-admins",
                 object_class="Group"),
        ])

    def test_requires_directory_evidence(self):
        for raw in ('conn=9 op=1 operation=GET result=200', 'conn=9 op=1',
                    'EventCode=4624 Client=192.0.2.1 Filter="(uid=*)"', 'EventCode=1644 Computer=ldap.example.org',
                    'when=1\nstate=Update\n\tdistinguishedName=CN=x,DC=example,DC=org\n\tname=x'):
            with self.subTest(raw=raw):
                self.assertFalse(self.fam.recognised(self.parse(raw)))

    def test_facts_use_only_evidence_in_the_event(self):
        self.assertEqual(self.fam.facts({"operation": "BIND", "dn": "uid=jdoe", "client_ip": "192.0.2.10"}),
                         [("ip", "192.0.2.10", "bound-as", "account", "uid=jdoe")])
        self.assertEqual(self.fam.facts({"operation": "SRCH", "dn": "uid=jdoe", "base": "dc=example,dc=org",
                                         "entries": "3"}),
                         [("account", "uid=jdoe", "searched", "object", "dc=example,dc=org")])
        self.assertEqual(self.fam.facts({"operation": "SRCH", "base": "dc=example,dc=org"}), [])

    def test_v3_bind_method_transport_state_and_anonymous_distinction(self):
        # Explicit empty DN sets anonymous="true"; missing DN does not
        f_anon = self.parse('[2026-12-21T10:00:01Z] conn=10 op=0 BIND dn="" method=128')
        self.assertEqual((f_anon.get("anonymous"), f_anon.get("method"), f_anon.get("dn")), ("true", "128", None))
        f_sasl = self.parse("[2026-12-21T10:00:01Z] conn=10 op=0 BIND method=sasl mech=GSSAPI")
        self.assertIsNone(f_sasl.get("anonymous"))
        self.assertEqual(f_sasl.get("method"), "sasl")
        # Connection open/close and TLS transport cues (port 636 and TLS handshake)
        f_ldaps = self.parse("[2026-12-21T10:00:00Z] conn=10 fd=12 ACCEPT from IP=198.51.100.1:40000 to IP=192.0.2.10:636")
        self.assertEqual((f_ldaps.get("conn_state"), f_ldaps.get("transport")), ("open", "tls"))
        f_plain = self.parse("[2026-12-21T10:00:00Z] conn=11 fd=13 ACCEPT from IP=198.51.100.2:40001 to IP=192.0.2.10:389")
        self.assertEqual((f_plain.get("conn_state"), f_plain.get("transport")), ("open", None))
        f_tls = self.parse("[2026-12-21T10:00:01Z] conn=11 fd=13 TLS established tls_ssf=256")
        self.assertEqual(f_tls.get("transport"), "tls")
        f_closed = self.parse("[2026-12-21T10:00:05Z] conn=11 fd=13 closed - B1")
        self.assertEqual(f_closed.get("conn_state"), "closed")


class DirectoryBeforeWindowsTest(unittest.TestCase):
    """V5 ruling: a 1644 search event that the windows family also reads goes to directory (listed first)."""

    RAW = ('EventCode=1644 Computer=dc1.corp.example Data[Client]=192.0.2.5:50123 '
           'Data[StartingNode]="DC=corp,DC=example" Data[Filter]="(objectClass=user)" Data[EntriesReturned]=500')

    def test_both_recognise_directory_reads_it(self):
        fmt = detect_format(self.RAW)
        win = families.get("windows")
        self.assertTrue(win.recognised(win.parse(self.RAW, fmt, fields(self.RAW, fmt))[0]))
        fam, f = families.read({"_raw": self.RAW})
        self.assertEqual(fam.name, "directory")
        self.assertEqual((f["operation"], f["base"]), ("SRCH", "DC=corp,DC=example"))

    def test_tie_chooses_directory(self):
        fams = {"windows": {"events": 4, "recognised": 4}, "directory": {"events": 4, "recognised": 4}}
        self.assertEqual(families.choose(fams)["name"], "directory")
