"""V6: application log fields, selection, and false-positive regressions."""
import unittest

from test_families import FIX, events, families, profile
from voyager.sources.shape import detect_format, fields


class AppTest(unittest.TestCase):
    def parse(self, raw):
        fmt = detect_format(raw)
        return families.get("app").parse(raw, fmt, fields(raw, fmt))[0]

    def check_fixture(self, name, expected):
        rows = events(name)
        self.assertEqual(len(rows), len(expected))
        for i, (row, want) in enumerate(zip(rows, expected)):
            with self.subTest(fixture=name, event=i):
                got = self.parse(row["_raw"])
                self.assertTrue(families.get("app").recognised(got), got)
                self.assertEqual({key: got.get(key) for key in want}, want)
        result, _ = profile(name)
        self.assertEqual(families.choose(result["families"])["name"], "app")

    def test_text_headers_and_embedded_context(self):
        self.check_fixture("app_text.log", [
            dict(time="2026-12-09 10:00:00,123", level="INFO", thread="worker-7", component="com.example.Cache",
                 message="Ready user=jdoe IP=192.0.2.9 session=s42", user="jdoe", client_ip="192.0.2.9", session="s42"),
            dict(time="2026-12-09 10:00:01,234", level="WARNING", component="example.jobs", message="Waiting for work"),
            dict(time="2026-12-09 10:00:02.345 +00:00", level="ERROR", message="Could not update https://example.org/items",
                 url="https://example.org/items"),
            dict(time="2026-12-09 10:00:03,456", level="INFO", thread="worker-8", component="com.example.Queue",
                 user="svc_web@example.org", message='received <item status="ok"/>'),
            dict(time="2026-12-09 10:00:04", level="INFO", component="Queue", thread="main", message="Processing batch"),
            dict(time="2026-12-09 10:00:05", level="INFO", thread="http-worker", message="Remote call"),
            dict(time="2026-12-09 10:00:06,123", level="INFO", thread="queue worker 9", component="com.example.Remote",
                 message="fetch completed"),
            dict(time="2026-12-09 10:00:07,123", level="INFO", user="jdoe", client_ip="192.0.2.11",
                 message='action "Signed in", user uid "jdoe", IP=192.0.2.11'),
            dict(time="2026-12-09 10:00:08,123", level="INFO", thread="129", client_ip="192.0.2.30",
                 url="https://example.org/signin", message="Service request\t192.0.2.30\thttps://example.org/signin"),
        ])

    def test_structured_json_xml_and_serilog(self):
        self.check_fixture("app_structured.log", [
            dict(time="2026-12-09T10:00:00Z", level="INFO", component="example.jobs", thread="worker-1",
                 message="Started User: asmith", user="asmith", client_ip="198.51.100.8"),
            dict(time="2026-12-09T10:00:01Z", level="ERROR", component="Example.Server", message="Could not save",
                 error="System.InvalidOperationException"),
            dict(time="2026-12-09T10:00:02Z", level="WARNING", thread="41", message="Storage low"),
        ])

    def test_logback_style_json_keys(self):
        # field shapes, 2026-12-11: time, message, component and user under other common key names went unread
        got = self.parse('{"timestamp_iso":"2026-12-09T10:00:00Z","formattedMessage":"Order 7 saved","level":"INFO",'
                         '"threadName":"http-nio-1","loggerName":"example.orders.Service",'
                         '"mdc":{"requestIdentifier":"r-1","userIdentifier":"asmith"}}')
        self.assertEqual((got.get("time"), got.get("message"), got.get("component"), got.get("user")),
                         ("2026-12-09T10:00:00Z", "Order 7 saved", "example.orders.Service", "asmith"))
        got = self.parse('{"ts":"2026-12-09T10:00:01Z","level":"WARN","logger_name":"example.jobs","message":"Slow"}')
        self.assertEqual(got.get("time"), "2026-12-09T10:00:01Z")

    def test_stack_trace_keeps_message_and_class(self):
        self.check_fixture("app_stack.log", [
            dict(time="2026-12-09 10:00:00,123", level="ERROR", thread="worker-7", component="com.example.Cache",
                 message="Refresh failed", error="java.lang.IllegalStateException"),
            dict(level="ERROR", component="example.jobs", message="Job failed", error="ValueError"),
        ])

    def test_tab_separated_trace_with_named_levels(self):
        # Trace service rows: time, process (id), thread, area, category, event id, level, message, correlation.
        self.check_fixture("app_uls.log", [
            dict(time="12/09/2026 10:00:01.23", level="INFO", thread="0x0F10", component="SharePoint Foundation",
                 message="Lookup of configuration item completed for site collection"),
            dict(level="NOTICE", component="SharePoint Server Search"),
            dict(level="ERROR", thread="0x1D20", message="Unknown SQL Exception 53 occurred on server db01.example.org"),
        ])

    def test_api_audit_records(self):
        # Request and response records of a secrets service's audit device: who did what to which path, from where.
        self.check_fixture("app_vault_audit.log", [
            dict(time="2026-12-09T10:00:01.123Z", action="read", user="approle-web", client_ip="192.0.2.44",
                 url="/v1/secret/data/web/db"),
            dict(action="read", user="approle-web", client_ip="192.0.2.44"),
            dict(action="update", user="userpass-jdoe", client_ip="198.51.100.7", url="secret/data/admin",
                 error="permission denied"),
        ])
        app = families.get("app")
        rows = events("app_vault_audit.log")
        self.assertIn(("ip", "192.0.2.44", "logged-on-as", "account", "approle-web"),
                      app.facts(self.parse(rows[0]["_raw"])))
        self.assertEqual(app.facts(self.parse(rows[2]["_raw"])), [])

    def test_length_prefixed_audit_records(self):
        # Multi-line audit records, NAME:[length] 'value'; an OS-authenticated user ('/') is the client user.
        self.check_fixture("app_audit_records.log", [
            dict(time="Wed Dec  9 10:00:01 2026 +00:00", action="CONNECT", user="jdoe"),
            dict(action="CONNECT", user="APP_RPT", client_ip="198.51.100.23", error="status 1017"),
            dict(action="SELECT", user="APP_RPT"),
        ])
        app = families.get("app")
        rows = events("app_audit_records.log")
        self.assertEqual(app.facts(self.parse(rows[1]["_raw"])), [])

    def test_keyed_audit_trail_records(self):
        # The same audit records as key="value" columns: the action name, the database user (an OS-authenticated
        # "/" gives the OS user), the client address in the comment, the session, and a non-zero return code.
        self.check_fixture("app_audit_trail.log", [
            dict(action="LOGON", user="APP_RPT", client_ip="198.51.100.23", session="123456789", error=None),
            dict(action="LOGOFF", user="svc_batch", client_ip=None),
            dict(action="LOGON", user="APP_RPT", client_ip="203.0.113.9", error="status 1017"),
        ])
        app = families.get("app")
        rows = events("app_audit_trail.log")
        self.assertEqual(app.facts(self.parse(rows[0]["_raw"])), [("ip", "198.51.100.23", "logged-on-as", "account",
                                                                   "APP_RPT")])
        self.assertEqual(app.facts(self.parse(rows[2]["_raw"])), [])

    def test_relayed_headers_with_thread_pipe_and_process_levels(self):
        # A relay's 5424 envelope (relay address, no relay time) around: time thread LEVEL logger; time | LEVEL |
        # thread | logger | context | message; time level prog[pid] [context]; time,millis LEVEL thread.
        self.check_fixture("app_relayed.log", [
            dict(time="2026-12-09T10:00:00.120Z", level="INFO", thread="worker-pool-1", component="com.example.Store",
                 message="Data was moved to cache."),
            dict(time="2026-12-09T10:00:01.120Z", level="ERROR", thread="worker-pool-2", component="com.example.Store",
                 message="Request failed for user=jdoe", user="jdoe"),
            dict(time="2026-12-09T10:00:02.120Z", level="INFO", component="svc-mgr", thread="04321"),
            dict(time="2026-12-09T10:00:03.120Z,123", level="WARN"),
        ])

    def test_host_agent_levels_and_bracketed_context(self):
        # level prog[pid] [context key=value ...] message, the level a word or a two-letter code with its syslog
        # priority; the time may come from the envelope only. A key=value inside the bracket ends before "]".
        self.check_fixture("app_host_agent.log", [
            dict(time="2026-12-09T10:00:00.123Z", level="INFO", component="hostd", thread="2099", user="svc-admin"),
            dict(time="2026-12-09T10:00:01.123Z", level="WARNING", component="hostd", thread="2099"),
            dict(time="2026-12-09T10:00:02.123Z", level="INFO", component="hostd", user="root"),
            # A 3164 time and host before the level: the envelope gives the time, the payload keeps the level.
            dict(time="Dec  9 10:00:03", level="INFO", component="hostd", thread="2099", user="root"),
        ])

    def test_server_thread_state_and_token_service_context(self):
        # [[STATE] thread name] LEVEL logger[ctx]: the thread is the name after the state; uid "x" / uid="x" and
        # IP=x in the message are the user and the client.
        thread = "ExecuteThread: '{}' for queue: 'app.kernel.Default (self-tuning)'"
        self.check_fixture("app_token_service.log", [
            dict(level="INFO", thread=thread.format(12), component="auth.LoginService", user="jdoe",
                 client_ip="192.0.2.50"),
            dict(level="INFO", thread=thread.format(3), component="oauth.TokenEndpoint", user="asmith",
                 client_ip="203.0.113.5", url="https://api.example.org"),
            dict(level="INFO", thread=thread.format(3), component="oauth.TokenEndpoint", user="asmith"),
            # Diagnostic context before the server thread: the first plain context is the thread, the address
            # the user.
            dict(level="INFO", thread="req-7f3a", user="jdoe@example.org", component="svc.FormHandler",
                 url="https://example.org/x"),
        ])

    def test_angle_bracket_server_log(self):
        # <time> <Level> <subsystem> ... <message>, one line or with a stack below; the long form adds the host,
        # server, thread, user and ids between them.
        self.check_fixture("app_angle.log", [
            dict(time="Dec 9, 2026 10:00:00,123 AM UTC", level="ERROR", component="AppKernel"),
            dict(time="Dec 9, 2026 10:00:01,456 AM UTC", level="WARNING", component="Security"),
        ])
        for raw in ("<root><a>1</a></root>", "<Dec 9> <Something> <x> <y>"):
            with self.subTest(raw=raw):
                self.assertFalse(families.get("app").recognised(self.parse(raw)))

    def test_bracketed_time_audit_and_letter_level_headers(self):
        # [time] app - pid [thread] .... LEVEL --- message, its principal= and remoteAddress= the user and the
        # client; and `I, [time #pid] [tags] LEVEL -- progname: message`.
        self.check_fixture("app_platform.log", [
            dict(time="2026-12-09T10:00:00.123456Z", level="INFO", thread="http-nio-8080-exec-5", user="cf",
                 client_ip="192.0.2.30"),
            dict(level="WARN", thread="http-nio-8080-exec-6", client_ip="203.0.113.8"),
            dict(time="2026-12-09T10:00:02.123456", level="INFO", thread="12", component="runner"),
        ])

    def test_record_change_audit(self):
        # A record-change audit exported as key="value" columns: the table and field changed, and the user. The old
        # and new values are not fields (they can hold anything).
        self.check_fixture("app_record_changes.log", [
            dict(action="changed ticket.state", user="jdoe", message=None),
            dict(action="changed ticket.assigned_to", user="svc_sync"),
            dict(action="changed account.active", user="admin.ops"),
        ])
        no_user = self.parse('fieldname="state",newvalue="closed",tablename="ticket",oldvalue="open"')
        self.assertFalse(families.get("app").recognised(no_user))

    def test_cloud_api_activity_records(self):
        # A cloud control plane's audit trail in the OCSF schema (API activity): the operation and service, the
        # actor's user (its name, else its id), the source address when it is one, the response error, time_dt.
        self.check_fixture("app_cloud_api_activity.log", [
            dict(action="GetObject", component="storage.example.org", user="jdoe", client_ip="192.0.2.60",
                 time="2026-12-09T10:00:01.000Z", error=None, level=None),
            dict(action="DeleteBucket", user="role-backup-0002", client_ip="198.51.100.12", error="AccessDenied"),
            dict(action="AssumeRole", user="svc-sync", client_ip=None),
        ])
        app = families.get("app")
        self.assertEqual(app.version, 26)
        rows = events("app_cloud_api_activity.log")
        self.assertEqual(app.facts(self.parse(rows[0]["_raw"])), [])          # GetObject is a read, not a logon
        self.assertEqual(app.facts(self.parse(rows[1]["_raw"])), [])
        signin = ('{"class_uid": 6003, "status": "Success", "api": {"operation": "ConsoleSignIn"}, '
                  '"actor": {"user": {"name": "jdoe"}}, "src_endpoint": {"ip": "192.0.2.60"}}')
        self.assertEqual(app.facts(self.parse(signin)), [("ip", "192.0.2.60", "logged-on-as", "account", "jdoe")])
        for raw in ('{"class_uid": 6003, "api": {"operation": "GetObject"}}',
                    '{"class_uid": 3002, "actor": {"user": {"name": "jdoe"}}}'):
            with self.subTest(raw=raw):
                self.assertFalse(app.recognised(self.parse(raw)))

    def test_security_findings_in_the_ocsf_schema(self):
        # shapes report 2026-12-11: a findings export in the OCSF schema (class_uid, severity_id, finding_info) read
        # 0% by every family: its severity words (Informational, Low, Medium, High, Critical) are no log levels
        import json
        app = families.get("app")

        def finding(sev, sid, title="Storage allows public read", message=""):
            return json.dumps({"time": 1765274400000, "time_dt": "2026-12-09T10:00:00.000Z", "class_uid": 2003,
                               "class_name": "Compliance Finding", "category_name": "Findings",
                               "activity_name": "Create", "activity_id": 1, "severity": sev, "severity_id": sid,
                               "status": "New", "message": message,
                               "finding_info": {"title": title, "uid": "finding-0001", "desc": "A check failed."},
                               "compliance": {"status": "FAILED", "control": "CTL.1"},
                               "resources": [{"type": "Storage", "uid": "store-0001", "region": "region-1"}]})
        for sev, sid, level in (("Informational", 1, "INFO"), ("Low", 2, "NOTICE"), ("Medium", 3, "WARNING"),
                                ("High", 4, "ERROR"), ("Critical", 5, "CRITICAL")):
            with self.subTest(severity=sev):
                got = self.parse(finding(sev, sid))
                self.assertTrue(app.recognised(got), got)
                self.assertEqual({k: got.get(k) for k in ("level", "component", "message")},
                                 {"level": level, "component": "Compliance Finding",
                                  "message": "Storage allows public read"})
        got = self.parse(finding("High", 4, message="Public read granted"))
        self.assertEqual(got.get("message"), "Public read granted")           # its own message stays
        self.assertEqual(families.recognises({"_raw": finding("Medium", 3)}), "app")
        # outside the OCSF schema, a severity word is still no log level
        self.assertFalse(app.recognised(self.parse('{"severity": "High", "message": "x", "logger": "y"}')))

    def test_file_access_audit_records(self):
        # A file server's access audit as flat JSON: the event word, the Windows path, the client address and the
        # user (its SID or name), whatever the key names; the path is the object reached.
        self.check_fixture("app_file_access_audit.log", [
            dict(action="FILE_OPEN_READ", object="C:\\shares\\finance\\report.xlsx", client_ip="192.0.2.41",
                 user="S-1-5-21-1000-2000-3000-1104", level=None),
            dict(action="FILE_RENAME", object="\\\\nas1\\shares\\hr\\old.docx", client_ip="192.0.2.42",
                 user="S-1-5-21-1000-2000-3000-1105"),
            dict(action="DIR_CREATE", object="D:\\data\\projects\\new", client_ip="203.0.113.17", user="jdoe"),
        ])
        app = families.get("app")
        self.assertEqual(app.facts(self.parse(events("app_file_access_audit.log")[2]["_raw"])),
                         [("ip", "203.0.113.17", "logged-on-as", "account", "jdoe")])
        for raw in ('{"auditEvent": "FILE_OPEN", "clientAddr": "192.0.2.41"}',          # no path, no user
                    '{"fullPath": "C:\\\\x\\\\y", "clientAddr": "192.0.2.41", "ownerSid": "S-1-5-21-1"}',   # no event
                    '{"auditEvent": "FILE_OPEN", "fullPath": "C:\\\\x", "clientAddr": "nas1", "ownerSid": "S-1"}'):
            with self.subTest(raw=raw):
                self.assertFalse(app.recognised(self.parse(raw)))

    def test_sign_in_audit_records(self):
        # A sign-in service's audit as flat JSON (shapes source, 2026-12-10): the event word under a key ending in
        # event, operation, action or category, the address under a remote, client or source key (not a proxy's), the
        # user under a user, e-mail, login or account key (not a user agent), whatever the key names.
        self.check_fixture("app_sign_in_audit.log", [
            dict(action="LOGIN", client_ip="203.0.113.7", user="jdoe@example.org", message="Login succeeded",
                 url="https://sso.example.org/app", error=None, level=None),
            dict(action="PASSWORD_RESET", client_ip="2001:db8::5", user="asmith",
                 message="Reset requested by the account owner"),
            dict(action="LOGIN_FAILED", client_ip="192.0.2.77", user="guess@example.org", error="LOGIN_FAILED"),
            dict(action="LOGIN", client_ip="203.0.113.8", user=None, message="Login started"),   # a request id, no user
            dict(action="LOGOUT", client_ip="203.0.113.9", user="u2002"),                        # a user id key
        ])
        app = families.get("app")
        rows = events("app_sign_in_audit.log")
        self.assertEqual(app.facts(self.parse(rows[0]["_raw"])),
                         [("ip", "203.0.113.7", "logged-on-as", "account", "jdoe@example.org")])
        self.assertEqual(app.facts(self.parse(rows[2]["_raw"])), [])          # a failed attempt is not a log-on
        for raw in ('{"EventCategory": "LOGIN", "RemoteAddr": "203.0.113.7"}',           # no user, no description
                    '{"RemoteAddr": "203.0.113.7", "Email": "a@example.org"}',                   # no event word
                    '{"EventCategory": "LOGIN", "ProxyAddr": "198.51.100.2", "Email": "a@example.org"}',  # proxy only
                    '{"EventCategory": "LOGIN", "RemoteAddr": "host-1", "Email": "a@example.org"}',  # not an address
                    '{"EventCategory": "LOGIN", "RemoteAddr": "203.0.113.7", "UserAgent": "curl/8.0"}'):  # agent
            with self.subTest(raw=raw):
                self.assertFalse(app.recognised(self.parse(raw)))

    def test_audit_lookalikes_are_not_read(self):
        for raw in ('{"type":"request","request":{"path":"x"}}', '{"type":"response","auth":{"display_name":"x"}}',
                    "ACTION :[3] 'abc'", "x\ty\tz\tw\tv\tu\tMedium\tmsg\tid"):
            with self.subTest(raw=raw):
                self.assertFalse(families.get("app").recognised(self.parse(raw)))

    def test_monolog_psr3_json_and_top_level_level_precedence(self):
        import json
        app = families.get("app")
        rec = json.dumps({
            "message": "Deprecated call in handler: RuntimeException",
            "context": {
                "error_number": 8192,
                "user": "jdoe",
                "server_addr": "192.0.2.10",
                "host_name": "web01",
                "request_uri": "/api/items",
                "severity": "E_DEPRECATED",
                "file": "/var/www/app/handler.php",
                "line": 42,
                "trace": [{"file": "/var/www/app/index.php", "line": 10, "function": "run"}],
            },
            "level": 300,
            "level_name": "WARNING",
            "channel": "app",
            "datetime": "2026-12-14T22:00:00+00:00",
            "extra": {},
        })
        got = self.parse(rec)
        self.assertTrue(app.recognised(got), got)
        self.assertEqual(got["level"], "WARNING")
        self.assertEqual(got["component"], "app")
        self.assertEqual(got["time"], "2026-12-14T22:00:00+00:00")
        self.assertEqual(got["user"], "jdoe")
        self.assertEqual(got["url"], "/api/items")
        self.assertEqual(got["error"], "RuntimeException")
        self.assertEqual(families.recognises({"_raw": rec}), "app")

        # Top-level level_name beats a nested valid-looking context.severity
        override = json.dumps({
            "message": "Unhandled backend failure",
            "context": {"severity": "Notice", "user": ""},
            "level": 400,
            "level_name": "ERROR",
            "channel": "request",
            "datetime": "2026-12-14T22:01:00Z",
        })
        got2 = self.parse(override)
        self.assertTrue(app.recognised(got2), got2)
        self.assertEqual(got2["level"], "ERROR")
        self.assertNotIn("user", got2)

        # Numeric level followed by level_name with PSR-3 ALERT / EMERGENCY
        for lvl_num, lvl_name, expected in ((550, "ALERT", "CRITICAL"), (600, "EMERGENCY", "FATAL")):
            with self.subTest(level_name=lvl_name):
                ev = json.dumps({"message": "Disk threshold exceeded", "level": lvl_num, "level_name": lvl_name,
                                 "channel": "storage", "datetime": "2026-12-14T22:02:00Z"})
                parsed = self.parse(ev)
                self.assertTrue(app.recognised(parsed), parsed)
                self.assertEqual(parsed["level"], expected)

        # Nested log.level without a top-level level stays recognised; prose ALERT is not a header level
        ecs = json.dumps({"message": "Worker started", "log": {"level": "INFO", "logger": "worker"}})
        self.assertEqual(self.parse(ecs).get("level"), "INFO")
        self.assertFalse(app.recognised(self.parse("ALERT disk check finished")))

        # Static host reachability / inventory JSON snapshot stays unrecognised
        inv = json.dumps({"ts": "2026-12-14 22:00:00", "node": "srv01.example.test",
                          "tier": "prod", "os_major": 9, "up": "yes"})
        self.assertFalse(app.recognised(self.parse(inv)))

    def test_bsd_syslog_wrapped_id_code_level_kv_events(self):
        app = families.get("app")
        line1 = (
            "Dec 15 10:20:30 nac01.example.test NAC_Auth 0000123456 1 0 "
            "2026-12-15 10:20:30.123 +01:00 0000123456 5200 NOTICE "
            "Auth-Passed: Access granted, Protocol=RADIUS, User-Name=alice@example.test, "
            "Device IP Address=198.51.100.14, DestinationIPAddress=192.0.2.5, DestinationPort=1812"
        )
        line2 = (
            "Dec 15 10:21:05 nac01.example.test NAC_Auth 0000123457 1 0 "
            "2026-12-15 10:21:05.456 +00:00 1700000001 5400 WARNING "
            "Auth-Failed: Access denied, Protocol=RADIUS, User-Name=bob@example.test, "
            "Device IP Address=203.0.113.22, Status=Failed"
        )
        for raw, lvl, comp, usr, ip in (
            (line1, "NOTICE", "Auth-Passed", "alice@example.test", "198.51.100.14"),
            (line2, "WARNING", "Auth-Failed", "bob@example.test", "203.0.113.22"),
        ):
            with self.subTest(component=comp):
                got = self.parse(raw)
                self.assertTrue(app.recognised(got), got)
                self.assertEqual(got["level"], lvl)
                self.assertEqual(got["component"], comp)
                self.assertEqual(got["user"], usr)
                self.assertEqual(got["client_ip"], ip)
                self.assertEqual(families.recognises({"_raw": raw}), "app")

    def test_adjacent_bracket_headers_and_userid_remoteaddr_aliases(self):
        import json
        app = families.get("app")
        line1 = "[INFO ][2026-12-14 10:15:22][AuthSvc][Session created for user=alice]"
        line2 = "[WARN ][2026-12-14 10:16:05][Portal][[req-9] Redirect to /dashboard]"
        for raw, lvl, ts in (
            (line1, "INFO", "2026-12-14 10:15:22"),
            (line2, "WARN", "2026-12-14 10:16:05"),
        ):
            with self.subTest(level=lvl):
                got = self.parse(raw)
                self.assertTrue(app.recognised(got), got)
                self.assertEqual(got["level"], lvl)
                self.assertEqual(got["time"], ts)
                self.assertEqual(families.recognises({"_raw": raw}), "app")
        self.assertEqual(self.parse(line1).get("user"), "alice")

        rec = json.dumps({
            "level": "INFO", "logger": "api", "message": "request handled",
            "userId": "u42", "env": {"RemoteAddr": "198.51.100.33"},
        })
        got_j = self.parse(rec)
        self.assertTrue(app.recognised(got_j), got_j)
        self.assertEqual(got_j["user"], "u42")
        self.assertEqual(got_j["client_ip"], "198.51.100.33")

    def test_ansi_colored_status_pipe_and_angle_user(self):
        app = families.get("app")
        ansi_line = (
            "\x1b[32m2026-12-15 10:20:30,123\x1b[0;39m \x1b[34mINFO \x1b[0;39m "
            "[\x1b[36mworker-1\x1b[0;39m] \x1b[35mcom.example.App\x1b[0;39m: Resource created"
        )
        got_ansi = self.parse(ansi_line)
        self.assertTrue(app.recognised(got_ansi), got_ansi)
        self.assertEqual(got_ansi["time"], "2026-12-15 10:20:30,123")
        self.assertEqual(got_ansi["level"], "INFO")
        self.assertEqual(got_ansi["thread"], "worker-1")
        self.assertEqual(got_ansi["component"], "com.example.App")
        self.assertEqual(got_ansi["message"], "Resource created")

        pipe1 = "10:20:30,123 |-INFO in com.example.Context[default] - Configuration loaded"
        pipe2 = "10:20:30,456 |-WARN in com.example.Loader class was loaded as fallback."
        for raw, lvl, comp in (
            (pipe1, "INFO", "com.example.Context[default]"),
            (pipe2, "WARN", "com.example.Loader"),
        ):
            with self.subTest(raw=raw):
                got_p = self.parse(raw)
                self.assertTrue(app.recognised(got_p), got_p)
                self.assertEqual(got_p["level"], lvl)
                self.assertEqual(got_p["component"], comp)

        angle_line = (
            "####<Dec 15, 2026 10:20:30,123 AM UTC> <Info> <Security> <app01.example.test> <Server1> "
            "<[ACTIVE] ExecuteThread: '0' for queue: 'default'> <<alice>> <> <ctx-1> <1765794030123> "
            "<MSG-0001> <Session opened>"
        )
        got_angle = self.parse(angle_line)
        self.assertTrue(app.recognised(got_angle), got_angle)
        self.assertEqual(got_angle["level"], "INFO")
        self.assertEqual(got_angle["component"], "Security")
        self.assertEqual(got_angle["user"], "alice")
        self.assertIn("ExecuteThread", got_angle["thread"])

        angle_empty_user = (
            "####<Dec 15, 2026 10:20:30,123 AM UTC> <Notice> <System> <app01.example.test> <Server1> "
            "<main> <<>> <> <ctx-2> <1765794030124> <MSG-0002> <Started>"
        )
        got_empty = self.parse(angle_empty_user)
        self.assertTrue(app.recognised(got_empty), got_empty)
        self.assertNotIn("user", got_empty)

    def test_level_must_be_valid_and_in_header(self):
        for raw in ('{"level":2,"message":"Some record"}', 'level=INFO',
                    '2026-12-09 10:00:00 words about ERROR here', '2026-12-09 10:00:00 job ERROR here', '2026-12-09 10:00:00 error opening file', '2026-12-09 10:00:00 note: INFO is a word'):
            with self.subTest(raw=raw):
                self.assertFalse(families.get("app").recognised(self.parse(raw)))

    def test_other_fixture_family_is_unchanged(self):
        for pattern, expected in (("http_*.log", "http"), ("win_*.log", "windows"),
                                  ("firewall.log", "network"), ("unrelated.log", None)):
            for path in FIX.glob(pattern):
                with self.subTest(fixture=path.name):
                    for row in events(path.name):
                        self.assertFalse(families.get("app").recognised(self.parse(row["_raw"])))
                    result, _ = profile(path.name)
                    self.assertEqual(result["family"]["name"], expected)

    def test_phase1a_gap_a_explicit_json_aliases_and_encoding_parity(self):
        import base64
        import json
        import re
        from urllib.parse import quote

        app = families.get("app")
        rec = json.dumps({
            "@timestamp": "2026-12-21T10:00:00Z",
            "logLevel": "warn",
            "service": {"name": "corp.billing"},
            "log": {"message": "Quota threshold reached"},
            "actor": {"user": {"name": "alice@example.net"}},
            "source": {"ip": "198.51.100.41"},
            "error": {"message": "TimeoutError: backend stalled"},
        })
        for form, raw in (
            ("plain", rec),
            ("base64", "base64:" + base64.b64encode(rec.encode("utf-8")).decode("ascii")),
            ("url", quote(rec, safe="")),
        ):
            with self.subTest(form=form):
                fam, got, _, _, status = families.read_view({"_raw": raw})
                self.assertEqual((fam.name if fam else None, status), ("app", "read"))
                self.assertEqual(got["level"], "WARN")
                self.assertEqual(got["component"], "corp.billing")
                self.assertEqual(got["message"], "Quota threshold reached")
                self.assertEqual(got["user"], "alice@example.net")
                self.assertEqual(got["client_ip"], "198.51.100.41")
                self.assertEqual(got["error"], "TimeoutError")
        self.assertTrue(any(re.search(rx, rec) for rx in app.signature))

        # Arbitrary nested level/user paths not explicitly listed stay unread (explicit_json_paths invariant)
        nested = json.dumps({"wrapper": {"nested": {"logLevel": "ERROR", "message": "x"}}})
        self.assertFalse(app.recognised(self.parse(nested)))

    def test_phase1a_gap_b_numeric_structured_levels_with_guards(self):
        import base64
        import json
        import re
        from urllib.parse import quote

        app = families.get("app")
        pino = json.dumps({
            "level": 50,
            "time": 1766311200000,
            "pid": 412,
            "hostname": "app01.example.net",
            "name": "corp-worker",
            "msg": "Job failed with ConnectionError",
        })
        otel = json.dumps({
            "timeUnixNano": "1766311200000000000",
            "severityNumber": 17,
            "severityText": "ERROR2",
            "body": "Upstream RPC timeout",
            "traceId": "0123456789abcdef0123456789abcdef",
            "resource": {"service": {"name": "corp.gateway"}},
        })
        otel_num_only = json.dumps({
            "timeUnixNano": "1766311200000000000",
            "severityNumber": 13,
            "body": "High latency on worker pool",
            "traceId": "0123456789abcdef0123456789abcdef",
            "service": {"name": "corp.gateway"},
        })
        for name, rec, want_level in (
            ("pino", pino, "ERROR"),
            ("otel-text", otel, "ERROR"),
            ("otel-num", otel_num_only, "WARNING"),
        ):
            self.assertTrue(any(re.search(rx, rec) for rx in app.signature), name)
            for form, raw in (
                ("plain", rec),
                ("base64", "base64:" + base64.b64encode(rec.encode("utf-8")).decode("ascii")),
                ("url", quote(rec, safe="")),
            ):
                with self.subTest(kind=name, form=form):
                    fam, got, _, _, status = families.read_view({"_raw": raw})
                    self.assertEqual((fam.name if fam else None, status), ("app", "read"))
                    self.assertEqual(got["level"], want_level)

        # Negative controls: bare numeric level/severityNumber without structural cues must stay unread
        for raw in (
            json.dumps({"level": 30, "status": "ok"}),
            json.dumps({"level": 30, "msg": "no meta"}),
            json.dumps({"level": 99, "msg": "out of range", "pid": 1}),
            json.dumps({"severityNumber": 9, "count": 5}),
            json.dumps({"severityNumber": 9, "body": "no otel cue"}),
        ):
            with self.subTest(negative=raw):
                self.assertFalse(app.recognised(self.parse(raw)))

    def test_phase1a_gap_c_logfmt_kv_variants(self):
        import base64
        import re
        from urllib.parse import quote

        app = families.get("app")
        line1 = 'time=2026-12-21T10:00:00Z lvl=info caller=pkg/svc.go:42 msg="request served" src_ip=192.0.2.15'
        line2 = 'ts=2026-12-21T10:00:01Z level=INFO event="policy updated" user=alice@example.net'
        line3 = 'ts=2026-12-21T10:00:02Z log_level=error service=corp.billing err="RuntimeError: bad token"'
        for raw, want in (
            (line1, {"level": "INFO", "component": "pkg/svc.go:42", "message": "request served", "client_ip": "192.0.2.15"}),
            (line2, {"level": "INFO", "message": "policy updated", "user": "alice@example.net"}),
            (line3, {"level": "ERROR", "component": "corp.billing", "error": "RuntimeError"}),
        ):
            self.assertTrue(any(re.search(rx, raw) for rx in app.signature), raw)
            for form, wire in (
                ("plain", raw),
                ("base64", "base64:" + base64.b64encode(raw.encode("utf-8")).decode("ascii")),
                ("url", quote(raw, safe="")),
            ):
                with self.subTest(raw=raw[:30], form=form):
                    fam, got, _, _, status = families.read_view({"_raw": wire})
                    self.assertEqual((fam.name if fam else None, status), ("app", "read"))
                    for k, v in want.items():
                        self.assertEqual(got.get(k), v)

    def test_phase1a_gap_d_container_message_envelope_without_double_unwrap(self):
        import json

        # 1) Container metadata + inner HTTP access log in "message" -> unwrapped & read as http
        http_wrapped = json.dumps({
            "@timestamp": "2026-12-21T10:00:00Z",
            "kubernetes": {"pod_name": "web-1", "container_name": "frontend", "host": "node01.example.net"},
            "message": '192.0.2.10 - alice [21/Dec/2026:10:00:00 +0000] "GET /admin HTTP/1.1" 200 512',
        })
        fam, got, _, _, status = families.read_view({"_raw": http_wrapped})
        self.assertEqual((fam.name if fam else None, status), ("http", "read"))
        self.assertEqual(got["client_ip"], "192.0.2.10")
        self.assertEqual(got["uri"], "/admin")

        # 2) Container metadata + inner timestamped app header in "message" -> unwrapped & read as app
        app_wrapped = json.dumps({
            "time": "2026-12-21T10:00:01Z",
            "container": {"name": "worker", "image": "corp/worker:1"},
            "message": "2026-12-21 10:00:01,123 ERROR [worker-1] com.example.Job: Failed for user=bob",
        })
        fam2, got2, _, _, status2 = families.read_view({"_raw": app_wrapped})
        self.assertEqual((fam2.name if fam2 else None, status2), ("app", "read"))
        self.assertEqual(got2["level"], "ERROR")
        self.assertEqual(got2["component"], "com.example.Job")
        self.assertEqual(got2["user"], "bob")

        # 3) Ordinary structured JSON app log carrying kubernetes metadata + level MUST NOT unwrap "message"
        structured_app = json.dumps({
            "@timestamp": "2026-12-21T10:00:02Z",
            "level": "ERROR",
            "service": {"name": "corp.orders"},
            "kubernetes": {"pod_name": "orders-1"},
            "message": "Order 42 failed for alice",
        })
        fam3, got3, _, _, status3 = families.read_view({"_raw": structured_app})
        self.assertEqual((fam3.name if fam3 else None, status3), ("app", "read"))
        self.assertEqual(got3["level"], "ERROR")
        self.assertEqual(got3["component"], "corp.orders")
        self.assertEqual(got3["message"], "Order 42 failed for alice")

        # 4) Plain prose inside container metadata with no level and no inner header stays unread
        prose = json.dumps({
            "kubernetes": {"pod_name": "web-1"},
            "message": "just a plain status line with no header",
        })
        fam4, _, _, _, status4 = families.read_view({"_raw": prose})
        self.assertIsNone(fam4)
        self.assertEqual(status4, "not_read")

    def test_phase1a_gap_e_ecs_app_audit_json_and_negative_controls(self):
        import base64
        import json
        import re
        from urllib.parse import quote

        app = families.get("app")
        # 1) IP-less internal config change audit record (ECS shape)
        cfg_change = json.dumps({
            "@timestamp": "2026-12-21T10:00:00Z",
            "event": {"kind": "event", "category": ["configuration"], "action": "config.update", "outcome": "success"},
            "user": {"name": "alice@example.net"},
            "service": {"name": "corp.billing"},
            "resource": {"name": "rate-limits"},
        })
        # 2) Authz denial with source IP + error
        authz_deny = json.dumps({
            "@timestamp": "2026-12-21T10:01:00Z",
            "event": {"kind": "event", "category": ["iam"], "action": "role.assign", "outcome": "failure",
                      "reason": "forbidden"},
            "user": {"name": "bob@example.net"},
            "target": {"user": {"name": "carol@example.net"}},
            "source": {"ip": "198.51.100.20"},
            "service": {"name": "corp.admin"},
            "error": {"message": "permission denied"},
        })
        for name, rec, want in (
            ("cfg-change", cfg_change, {
                "action": "config.update", "outcome": "success", "user": "alice@example.net",
                "component": "corp.billing", "object": "rate-limits",
            }),
            ("authz-deny", authz_deny, {
                "action": "role.assign", "outcome": "failure", "user": "bob@example.net",
                "target_account": "carol@example.net", "client_ip": "198.51.100.20",
                "component": "corp.admin", "error": "permission denied",
            }),
        ):
            self.assertTrue(any(re.search(rx, rec) for rx in app.signature), name)
            for form, raw in (
                ("plain", rec),
                ("base64", "base64:" + base64.b64encode(rec.encode("utf-8")).decode("ascii")),
                ("url", quote(rec, safe="")),
            ):
                with self.subTest(kind=name, form=form):
                    fam, got, _, _, status = families.read_view({"_raw": raw})
                    self.assertEqual((fam.name if fam else None, status), ("app", "read"))
                    self.assertIsNone(got.get("level"))
                    for k, v in want.items():
                        self.assertEqual(got.get(k), v)
            # Non-logon audit changes and failures must NOT emit logged-on-as facts
            self.assertEqual(app.facts(self.parse(rec)), [])

        # Negative controls: ticket/CMDB snapshots and bare heartbeats/metrics MUST stay unread
        for neg in (
            json.dumps({"@timestamp": "2026-12-21T10:00:00Z", "ticket_id": "INC-100",
                        "event": {"action": "assigned"}, "user": {"name": "alice@example.net"}}),
            json.dumps({"@timestamp": "2026-12-21T10:00:00Z",
                        "event": {"category": ["metric"], "action": "heartbeat"}, "user": {"name": "svc"}}),
            json.dumps({"@timestamp": "2026-12-21T10:00:00Z",
                        "event": {"category": ["configuration"], "action": "config.update", "outcome": "success"}}),
        ):
            with self.subTest(negative=neg):
                self.assertFalse(app.recognised(self.parse(neg)))
