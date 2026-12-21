"""Module 3, Secrets & Privileged Access (docs/modules/secrets.md): the built-in typed module reads a secrets store's
audit records (the App family), role grants and Windows special-privilege and group-member events the pull already
reads, keeps what its findings read (proof by the pull's own record, no raw copy) and reaches the real report through
Incident.analyze. Records are invented, shaped as the pinned upstream samples (the store audit's request/response
JSON, the system security pipeline's 4672/4728/4732 fields)."""
import base64
import json
import shutil
import tempfile
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

from voyager import analyzers, common, mapper_store

T0 = common.to_epoch("2026-10-20T08:00:00Z")
FORMS = ("plain", "base64", "url")
AUDIT, WIN, IDP = "corp:audit", "corp:win", "corp:idp"
SECRET_TEXT = ("entry-01", "entry-02", "fixture-request", "fixture-accessor", "fixture-lease", "fixture-body")


def _iso(dt):
    return datetime.fromtimestamp(T0 + dt, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def store(dt, phase, op, path, actor="alice@example.net", rid=None, client="192.0.2.11", error=None, accessor=None,
          mount_type=None, lease=None, native=True, uri=None):
    """A secrets store audit record (the pinned audit pipeline's sample shape: time, type, auth, request, error)."""
    d = {"type": phase, "auth": {"display_name": actor}, "request": {"operation": op, "path": path}}
    if native:
        d["time"] = _iso(dt)
    if rid:
        d["request"]["id"] = rid
    if client is not None:
        d["request"]["remote_address"] = client
    if accessor:
        d["auth"]["accessor"] = accessor
    if mount_type:
        d["request"]["mount_type"] = mount_type
    if uri:
        d["request"]["request_uri"] = uri
    if lease:
        d["response"] = {"secret": {"lease_id": lease}}
    if op in ("create", "update"):
        d["request"]["data"] = {"value": "fixture-body-marker"}
    if error:
        d["error"] = error
    return dt, AUDIT, json.dumps(d, separators=(",", ":"))


def pair(dt, op, path, rid, **kw):
    """A request and its response one second later."""
    return [store(dt, "request", op, path, rid=rid, **kw), store(dt + 1, "response", op, path, rid=rid, **kw)]


def grant(dt, actor="alice@example.net", role="example-operator", to="svc-ops@example.net"):
    return dt, IDP, json.dumps({"time": _iso(dt), "eventType": "role.grant", "username": actor,
                                "client_ip": "198.51.100.11", "role": role, "target_account": to},
                               separators=(",", ":"))


def special(dt, account="alice", host="dc.example.net", privs="SeBackupPrivilege SeRestorePrivilege"):
    return dt, WIN, json.dumps({"winlog": {"event_id": 4672, "computer_name": host, "event_data": {
        "SubjectUserName": account, "SubjectDomainName": "EXAMPLE", "SubjectLogonId": "0x1234",
        "PrivilegeList": privs}}}, separators=(",", ":"))


def member(dt, eid=4728, group="example-operators", member_name="CN=bob,OU=Test,DC=example,DC=net"):
    data = {"SubjectUserName": "alice", "SubjectLogonId": "0x1234", "TargetUserName": group,
            "MemberSid": "S-1-5-21-1-2-3-1001"}
    if member_name is not None:
        data["MemberName"] = member_name
    return dt, WIN, json.dumps({"winlog": {"event_id": eid, "computer_name": "dc.example.net", "event_data": data}},
                               separators=(",", ":"))


def wire(raw, form):
    if form == "base64":
        return "base64:" + base64.b64encode(raw.encode()).decode("ascii")
    return quote(raw, safe="") if form == "url" else raw


def ev(r, form="plain", host="store.example.net"):
    dt, st, raw = r
    return {"_time": T0 + dt, "host": host, "sourcetype": st, "index": "main", "_raw": wire(raw, form)}


STORY = [store(0, "request", "update", "auth/member/login", rid="fixture-request-00", mount_type="oidc"),
         store(1, "response", "update", "auth/member/login", rid="fixture-request-00", mount_type="oidc",
               accessor="fixture-accessor-02"),
         *pair(10, "read", "example/entry-01", "fixture-request-01", accessor="fixture-accessor-02"),
         *pair(12, "list", "example/", "fixture-request-02", accessor="fixture-accessor-02"),
         *pair(20, "create", "example/entry-02", "fixture-request-03"),
         *pair(30, "delete", "example/entry-02", "fixture-request-05"),
         *pair(40, "rotate", "example/entry-02", "fixture-request-04", actor="svc-rotation@example.net",
               client="198.51.100.10", error="permission denied"),
         grant(50), special(60), member(70)]


class _Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        self.ed = Path(tmp) / "entities"
        self.ed.mkdir(parents=True)

    def pull(self, events):
        d = self.ed / "seeds" / "01_k" / "raw" / "a"
        d.mkdir(parents=True, exist_ok=True)
        sink = mapper_store.RawSink(self.ed, d, {"index": "main", "sourcetype": AUDIT})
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

    def md_of(self, records, form="plain"):
        return self.md_events([ev(r, form) for r in records])

    def md_events(self, events):
        self.setUp()
        self.pull(events)
        return self.report()

    def each_form(self, records, check):
        for form in FORMS:
            with self.subTest(form=form):
                check(self.md_of(records, form))

    def findings(self, records, form="plain"):
        self.setUp()
        self.pull([ev(r, form) for r in records])
        return analyzers.installed()["secrets"].findings(self.ed)

    @staticmethod
    def cov_line(md):
        return next(x for x in md.splitlines() if x.startswith("- **Coverage: secrets**"))

    @staticmethod
    def blocks(md):
        """The module's finding blocks (from a heading naming one of its sources to the next heading)."""
        out, keep = [], False
        for x in md.splitlines():
            if x.startswith("#"):
                keep = x.startswith("### E") and x.endswith((f" in main · {AUDIT}", f" in main · {WIN}",
                                                             f" in main · {IDP}"))
            if keep:
                out.append(x)
        return "\n".join(out)


class StoryTest(_Case):
    def test_who_read_and_changed_which_secret_was_denied_and_granted(self):
        def check(md):
            got = self.blocks(md)
            self.assertRegex(got, rf"### E\d+: alice@example.net accessed 2 secrets under example/ in main · {AUDIT}\n")
            self.assertIn("read 1; listed 1; from 192.0.2.11; signed in with oidc from 192.0.2.11", got)
            self.assertRegex(got, rf"### E\d+: alice@example.net changed 1 secret under example/ in main · {AUDIT}\n")
            self.assertIn("created 1; deleted 1; from 192.0.2.11", got)
            self.assertRegex(got, rf"### E\d+: svc-rotation@example.net was denied on 1 secret under example/ in "
                                  rf"main · {AUDIT}\n")
            self.assertIn("rotate denied 1 time; from 198.51.100.10", got)
            self.assertRegex(got, rf"### E\d+: alice@example.net granted role example-operator to "
                                  rf"svc-ops@example.net in main · {IDP}\n")
            # the Windows rules' own hit of the same record and the module's finding are one episode
            self.assertIn("   - alice added bob to group example-operators on dc.example.net (", got)
            self.assertIn("   - alice logged on with special privileges on dc.example.net (", got)
            self.assertIn("detail: SeBackupPrivilege, SeRestorePrivilege", got)
            # a shared record's payload is shown once (under the rule's hit) and counted once
            self.assertEqual(got.count("- evidence: 1 distinct payload."), 2)
            self.assertNotIn("; 2 events; ", got.split("logged on with special")[0].rsplit("### ", 1)[1])
            self.assertIn("alice@example.net changed 1 secret under example/ (Credential access (T1552);", got)
            # a role or group membership granted is account manipulation, never a web shell's persistence
            self.assertIn("granted role example-operator to svc-ops@example.net (Account manipulation (T1098);", got)
            self.assertIn("alice added bob to group example-operators on dc.example.net (Account manipulation "
                          "(T1098);", got)
            self.assertNotIn("T1505.003", md)
            self.assertNotIn("web roots", md)
            self.assertIn("- **Coverage: secrets**: complete (eligible 15, scanned 15, skipped 0, failed 0).", md)
            for text in SECRET_TEXT:                        # no path, id, accessor, lease or body is ever shown
                self.assertNotIn(text, md)
        self.each_form(STORY, check)


class PairingTest(_Case):
    def titles(self, records):
        return [(f["rule"], f["title"], f["detail"], f["count"]) for f in self.findings(records)]

    def test_a_request_and_its_response_are_one_operation_whatever_their_order(self):
        req, resp = pair(10, "read", "example/entry-01", "fixture-request-01")
        for rows in ([req, resp], [resp, req]):
            self.assertEqual(self.titles(rows), [("secrets.read", "alice@example.net read 1 secret under example/",
                                                  "read 1; from 192.0.2.11", 1)])

    def test_a_request_without_a_response_is_not_told_as_done(self):
        self.assertEqual(self.titles([store(10, "request", "delete", "example/entry-02", rid="fixture-request-05")]),
                         [("secrets.change", "alice@example.net asked to change 1 secret under example/, no response",
                           "1 request with no response logged; from 192.0.2.11", 1)])

    def test_two_identical_rows_are_two_and_encoded_copies_of_one_are_one(self):
        row = store(10, "response", "read", "example/entry-01")      # no request id: each row its own operation
        self.assertEqual(self.findings([row, row])[0]["count"], 2)
        self.setUp()
        self.pull([ev(row), ev(row, "base64"), ev(row, "url")])
        self.assertEqual(analyzers.installed()["secrets"].findings(self.ed)[0]["count"], 1)

    def test_the_wrapped_record_is_read_never_the_wrapper(self):
        inner = json.loads(store(10, "response", "revoke", "example/leases", actor="svc-rotation@example.net",
                                 rid="fixture-request-08")[2])
        wrapped = json.dumps({"metadata": {"operation": "read", "actor": "collector@example.net",
                                           "path": "wrapper-only"}, "event": {"original": json.dumps(inner)}})
        self.assertEqual(self.titles([(10, AUDIT, wrapped)]),
                         [("secrets.change", "svc-rotation@example.net changed 1 secret",
                           "revoked 1; from 192.0.2.11", 1)])

    def test_a_lease_renewal_is_of_the_secret_it_was_taken_on(self):
        rows = [store(10, "response", "lease", "example/entry-01", rid="fixture-request-06", lease="fixture-lease-01"),
                store(20, "response", "renew", "sys/leases/renew", rid="fixture-request-07", lease="fixture-lease-01")]
        self.assertEqual(self.titles(rows), [("secrets.read", "alice@example.net accessed 1 secret under example/",
                                              "leased 1; renewed 1; from 192.0.2.11", 2)])

    def test_a_sign_in_at_the_same_instant_or_after_is_no_link(self):
        login = store(10, "response", "update", "auth/member/login", rid="r-login", mount_type="oidc",
                      accessor="fixture-accessor-02")
        for dt in (10, 5):
            with self.subTest(dt=dt):
                read = store(dt, "response", "read", "example/entry-01", rid="r-read", accessor="fixture-accessor-02")
                self.assertNotIn("signed in", self.titles([login, read])[0][2])

    def test_only_a_valid_address_is_told(self):
        got = self.titles([store(10, "response", "read", "example/entry-01", client="192.0.2.300")])
        self.assertEqual(got[0][2], "read 1")
        self.assertEqual(self.findings([store(10, "response", "read", "example/entry-01",
                                              client="2001:DB8:0:0:0:0:0:1")])[0]["addresses"], ["2001:db8::1"])

    def test_episodes_split_after_an_hour_apart_never_by_a_count(self):
        rows = [store(10 + i, "response", "read", f"example/entry-{i:02d}") for i in range(50)]
        self.assertEqual([f["count"] for f in self.findings(rows + [store(5000, "response", "read", "example/x")])],
                         [50, 1])


class CoverageTest(_Case):
    def test_a_record_of_its_shape_it_cannot_tell_is_incomplete_never_zero(self):
        md = self.md_of([store(10, "response", "read", "example/entry-01", actor="")])
        self.assertIn("- **Coverage: secrets**: incomplete (eligible 1, scanned 0,", md)
        md = self.md_of([member(10, member_name=None)])           # the SID alone still names the member
        self.assertIn("- **Coverage: secrets**: complete (eligible 1, scanned 1,", md)

    def test_unrelated_records_are_not_its_own(self):
        md = self.md_of([(10, AUDIT, json.dumps({"type": "request", "message": "a type word, no operation"})),
                         (11, AUDIT, "2026-10-20 08:00:11 INFO worker granted a lease to the queue")])
        self.assertNotIn("**Coverage: secrets**: incomplete", md)
        self.assertEqual(self.blocks(md), "")

    def test_the_systems_own_principal_is_no_person_using_rights(self):
        self.assertEqual(self.findings([special(10, account="SYSTEM"), special(11, account="HOST01$")]), [])

    def test_an_elevated_logon_is_told_with_its_privileges(self):
        logon = (20, WIN, "EventCode=4624 ComputerName=dc.example.net SubjectUserName=svc-logon TargetUserName=alice "
                          "TargetLogonId=0x2345 ElevatedToken=Yes IpAddress=203.0.113.10")
        self.assertEqual([(f["rule"], f["detail"]) for f in self.findings([special(10), logon])],
                         [("secrets.special", "SeBackupPrivilege, SeRestorePrivilege; an elevated token; 2 logons")])


class PhaseTest(_Case):
    def test_an_account_created_is_persistence_by_a_new_account_never_a_web_shell(self):
        created = (10, WIN, json.dumps({"winlog": {"event_id": 4720, "computer_name": "dc.example.net", "event_data": {
            "SubjectUserName": "alice", "SubjectLogonId": "0x1234", "TargetUserName": "backup2"}}}))
        md = self.md_of([created])
        self.assertIn("Account created (Persistence (T1136);", md)
        self.assertIn("Check who created the account", md)
        self.assertNotIn("T1505.003", md)
        self.assertNotIn("web roots", md)


class AuditRoundTest(_Case):
    """The audit of 7f74fc0 (#69-#75): each break as the issue reproduced it."""

    def titles(self, records, form="plain"):
        return [(f["rule"], f["title"], f["detail"], f["count"]) for f in self.findings(records, form)]

    def sinks(self, records, form="plain"):
        """The Markdown report and the workbook's text, as written."""
        self.setUp()
        self.pull([ev(r, form) for r in records])
        out = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, out, True)
        an = analyzers.discover(None)["incident"]
        an.analyze(an.events(self.ed), out, {"entities_dir": str(self.ed)})
        text = [(out / "incident_report.md").read_text(encoding="utf-8")]
        for x in out.rglob("*.xlsx"):
            with zipfile.ZipFile(x) as z:
                text += [z.read(n).decode("utf-8", "replace") for n in z.namelist() if n.endswith(".xml")]
        return "\n".join(text)

    # -- #69 ---------------------------------------------------------------------------------------------------------
    def test_69_a_path_is_told_by_its_decoded_mount_never_an_escaped_fragment_or_the_uri(self):
        for form in FORMS:
            with self.subTest(form=form):
                rows = [store(10, "response", "read", "example%2Fentry-01")]
                self.assertEqual(self.titles(rows, form)[0][1], "alice@example.net read 1 secret under example/")
                self.assertNotIn("%2F", self.sinks(rows, form))
                rows = [store(10, "response", "read", "example/entry-01", uri="/v1/example/entry-01?version=2")]
                self.assertEqual(self.titles(rows, form)[0][1], "alice@example.net read 1 secret under example/")
                for bad in ("bad%ZZ/entry-01", "example%252Fentry-01", "entry-01"):
                    got = self.titles([store(10, "response", "read", bad)], form)[0][1]
                    self.assertEqual(got, "alice@example.net read 1 secret")      # withheld, never a fragment

    # -- #70 ---------------------------------------------------------------------------------------------------------
    def test_70_a_request_with_no_response_is_kept_apart_from_what_completed(self):
        rows = [*pair(10, "read", "example/entry-01", "fixture-request-01"),
                store(20, "request", "read", "pending/entry-02", rid="fixture-request-02")]
        self.assertEqual(self.titles(rows), [("secrets.read", "alice@example.net read 1 secret under example/",
                                              "read 1; 1 request with no response logged under pending/; "
                                              "from 192.0.2.11", 2)])
        rows = [*pair(10, "delete", "example/entry-01", "fixture-request-03"),
                store(20, "request", "update", "pending/entry-02", rid="fixture-request-04")]
        self.assertEqual(self.titles(rows)[0][1:3], ("alice@example.net changed 1 secret under example/",
                                                     "deleted 1; 1 request with no response logged under pending/; "
                                                     "from 192.0.2.11"))
        rows = [*pair(10, "read", "example/entry-01", "fixture-request-01"),
                *pair(12, "list", "example/", "fixture-request-02")]
        self.assertEqual(self.titles(rows)[0][1], "alice@example.net accessed 2 secrets under example/")

    # -- #71 ---------------------------------------------------------------------------------------------------------
    def test_71_a_sign_in_links_only_from_its_success_strictly_before(self):
        login = [store(0, "request", "update", "auth/member/login", rid="r-login", mount_type="oidc"),
                 store(10, "response", "update", "auth/member/login", rid="r-login", mount_type="oidc",
                       accessor="fixture-accessor-02")]
        for rows in ([*login, store(10, "response", "read", "example/entry-01", rid="r-read",
                                    accessor="fixture-accessor-02")],
                     [store(10, "response", "read", "example/entry-01", rid="r-read", accessor="fixture-accessor-02"),
                      *reversed(login)]):
            self.assertNotIn("signed in", self.titles(rows)[0][2])
        later = store(11, "response", "read", "example/entry-01", rid="r-read", accessor="fixture-accessor-02")
        self.assertIn("signed in with oidc", self.titles([*login, later])[0][2])

    def test_71_a_renewal_or_revoke_is_of_a_lease_taken_strictly_before(self):
        lease = store(20, "response", "lease", "example/entry-01", rid="r-lease", lease="fixture-lease-01")
        for dt in (1, 20):                                  # before the lease, or at its instant: not of it
            with self.subTest(dt=dt):
                renew = store(dt, "response", "renew", "sys/leases/renew", rid="r-renew", lease="fixture-lease-01")
                self.assertEqual(self.titles([renew, lease])[0][1], "alice@example.net accessed 2 secrets, 1 under "
                                                                    "example/")
        revoke = store(30, "response", "revoke", "sys/leases/revoke", rid="r-revoke", lease="fixture-lease-01")
        got = self.findings([lease, revoke])
        self.assertEqual([f["title"] for f in got], ["alice@example.net changed 1 secret under example/",
                                                     "alice@example.net accessed 1 secret under example/"])
        self.assertEqual(sum(g["count"] for g in got[0]["proof"]), 2)      # the revoke and the lease it is of

    # -- #72 ---------------------------------------------------------------------------------------------------------
    def test_72_a_wrapper_shaped_like_an_audit_record_never_stands_for_the_one_inside(self):
        inner = json.loads(store(10, "response", "read", "example/entry-01", actor="svc-reader@example.net")[2])
        outer = {"type": "response", "auth": {"display_name": "collector@example.net"},
                 "request": {"operation": "delete", "path": "outer/value"}, "event": {"original": json.dumps(inner)}}
        for form in FORMS:
            with self.subTest(form=form):
                self.assertEqual(self.titles([(10, AUDIT, json.dumps(outer))], form),
                                 [("secrets.read", "svc-reader@example.net read 1 secret under example/",
                                   "read 1; from 192.0.2.11", 1)])
                broken = dict(outer, event={"original": '{"type": "response", "request": '})
                self.assertEqual(self.titles([(10, AUDIT, json.dumps(broken))], form), [])
                self.assertIn("- **Coverage: secrets**: incomplete", self.md_of([(10, AUDIT, json.dumps(broken))],
                                                                                 form))

    # -- #73 ---------------------------------------------------------------------------------------------------------
    def test_73_a_refused_grant_is_no_grant_and_no_actor_is_never_the_grantee(self):
        def idp(**kw):
            d = {"time": _iso(10), "eventType": "role.grant", "username": "alice@example.net",
                 "client_ip": "198.51.100.11", "role": "example-operator", "target_account": "svc-ops@example.net"}
            d.update(kw)
            return 10, IDP, json.dumps({k: v for k, v in d.items() if v is not None})
        for kw in ({"eventType": "role.grant.denied"}, {"eventType": "role.grant", "outcome": {"result": "FAILURE"}}):
            with self.subTest(kw=kw):
                got = self.findings([idp(**kw)])
                self.assertEqual([(f["title"], f["severity"]) for f in got],
                                 [("alice@example.net was refused granting role example-operator to "
                                   "svc-ops@example.net", "medium")])
        self.assertEqual([f["title"] for f in self.findings([idp(username=None)])],
                         ["an unknown actor granted role example-operator to svc-ops@example.net"])
        uid = member(10, member_name="UID=bob,OU=Test,DC=example,DC=net")
        self.assertEqual(self.findings([uid])[0]["title"],
                         "alice added S-1-5-21-1-2-3-1001 to group example-operators on dc.example.net")

    # -- #74 ---------------------------------------------------------------------------------------------------------
    def test_74_an_elevated_logon_is_read_however_its_json_is_spaced_and_one_session_is_one_logon(self):
        def elevated(dt, logon="0x1234", indent=None):
            return dt, WIN, json.dumps({"winlog": {"event_id": 4624, "computer_name": "dc.example.net", "event_data": {
                "TargetUserName": "alice", "TargetLogonId": logon, "ElevatedToken": "Yes"}}}, indent=indent)
        for form in FORMS:
            with self.subTest(form=form):
                md = self.md_of([elevated(10, indent=2)], form)
                self.assertIn("- **Coverage: secrets**: complete (eligible 1, scanned 1,", md)
        same = self.findings([special(10), elevated(10)])
        self.assertEqual([(f["detail"], f["count"], sum(g["count"] for g in f["proof"])) for f in same],
                         [("SeBackupPrivilege, SeRestorePrivilege; an elevated token", 2, 2)])
        apart = self.findings([special(10), elevated(10, logon="0x2345")])
        self.assertEqual([f["detail"] for f in apart],
                         ["SeBackupPrivilege, SeRestorePrivilege; an elevated token; 2 logons"])

    # -- #75 ---------------------------------------------------------------------------------------------------------
    def test_75_grants_are_directory_changes_never_commands(self):
        for md in (self.md_of([grant(10)]), self.md_of(STORY)):
            cmds = [x for x in md.splitlines() if x.startswith("- **Commands**")]
            self.assertEqual(cmds, [])
        md = self.md_of([member(10)])
        changes = next(x for x in md.splitlines() if x.startswith("- **System / directory changes**"))
        self.assertEqual(changes.count("×"), 1, changes)       # one record, said once

    def test_75_an_episode_counts_each_distinct_record_once(self):
        logon = (10, WIN, json.dumps({"winlog": {"event_id": 4624, "computer_name": "dc.example.net", "event_data": {
            "TargetUserName": "alice", "TargetLogonId": "0x2345", "ElevatedToken": "Yes"}}}))
        got = self.blocks(self.md_of([special(10), logon]))
        self.assertIn("; 2 events; ", got)
        got = self.blocks(self.md_of([special(10)]))
        self.assertIn("; 1 event; ", got)


class AuditRound2Test(_Case):
    """The audit of c494238 (#69, #71, #72, second round): each residual as the Auditor reproduced it."""

    def test_69_the_mount_comes_from_the_store_path_alone_else_the_record_is_lacking(self):
        for path in (None, ""):
            d = {"time": _iso(10), "type": "response", "auth": {"display_name": "alice@example.net"},
                 "request": {"operation": "read", "request_uri": "/entry-01/transport", "remote_address": "192.0.2.11"}}
            if path is not None:
                d["request"]["path"] = path
            rec = (10, AUDIT, json.dumps(d))
            for form in FORMS:
                with self.subTest(path=path, form=form):
                    self.assertEqual(self.findings([rec], form), [])
                    self.assertIn("- **Coverage: secrets**: incomplete", self.md_of([rec], form))

    def test_71_a_renewal_or_revoke_without_a_lease_id_is_of_an_unknown_secret(self):
        rows = [store(10, "response", "renew", "sys/leases/renew", rid="r-1"),
                store(11, "response", "renew", "sys/leases/renew", rid="r-2"),
                store(12, "response", "revoke", "sys/leases/revoke", rid="r-3")]
        for form in FORMS:
            with self.subTest(form=form):
                self.assertEqual([f["title"] for f in self.findings(rows, form)],
                                 ["alice@example.net changed 1 secret", "alice@example.net accessed 2 secrets"])

    def test_71_sign_ins_conflicting_at_the_latest_instant_give_no_method(self):
        rows = [store(1, "response", "update", "auth/ldap/login", rid="r-a", mount_type="ldap",
                      accessor="fixture-accessor-03"),
                store(1, "response", "update", "auth/oidc/login", rid="r-b", mount_type="oidc",
                      accessor="fixture-accessor-03"),
                store(5, "response", "read", "example/entry-01", rid="r-c", accessor="fixture-accessor-03")]
        for form in FORMS:
            with self.subTest(form=form):
                self.assertNotIn("signed in", self.findings(rows, form)[0]["detail"])
                self.assertIn("signed in with oidc", self.findings(rows[1:], form)[0]["detail"])

    def test_72_a_wrapped_record_has_its_own_time_else_the_event_time_never_the_collector_clock(self):
        for native, want in ((False, 30), (True, 1)):
            inner = json.loads(store(1, "response", "read", "example/entry-01", native=native)[2])
            outer = {"time": _iso(12), "user": "collector@example.net", "event": {"original": json.dumps(inner)}}
            for form in FORMS:
                with self.subTest(native=native, form=form):
                    got = self.findings([(30, AUDIT, json.dumps(outer))], form)
                    self.assertEqual([(f["title"], f["t0"]) for f in got],
                                     [("alice@example.net read 1 secret under example/", T0 + want)])


class AuditRound3Test(_Case):
    """The audit of 9dcb4c9 (#76): a tie of sign-ins is summarized once, its proof grows with the records."""

    def test_76_the_proof_of_reads_after_tied_sign_ins_grows_linearly(self):
        from unittest import mock

        from voyager.analyzers import secrets
        for form in FORMS:
            for n in (64, 256):
                with self.subTest(form=form, n=n):
                    rows = [store(1, "response", "update", "auth/member/login", rid=f"r-login-{i}", mount_type="oidc",
                                  accessor="fixture-accessor-04") for i in range(n)]
                    rows += [store(5, "response", "read", f"example/entry-{i}", rid=f"r-read-{i}",
                                   accessor="fixture-accessor-04") for i in range(n)]
                    sizes = []

                    def counted(what, recs, real=secrets._proof):
                        recs = list(recs)
                        sizes.append(len(recs))
                        return real(what, recs)
                    with mock.patch.object(secrets, "_proof", counted):
                        got = self.findings(rows, form)
                    self.assertEqual([f["detail"] for f in got], [f"read {n:,}; from 192.0.2.11; signed in with oidc from 192.0.2.11"])
                    self.assertEqual(sum(sizes), 2 * n)       # each read once, the tie's sign-ins once
                    self.assertEqual(sum(g["count"] for g in got[0]["proof"]), 2 * n)

    def test_streaming_spool_bounds_peak_memory(self):
        """Spooling observations to temp SQLite and streaming by group keeps peak Python memory bounded."""
        import sqlite3
        import tracemalloc
        from voyager.analyzers import secrets

        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            con = sqlite3.connect(str(p / "mapper.db"))
            try:
                secrets.ANALYZER.open(con)
                rows = []
                for i in range(3000):
                    eid = (i + 1).to_bytes(12, "big")
                    ref = (i + 100001).to_bytes(12, "big")
                    rows.append((
                        "secrets", "store_op", "r1", T0 + i, eid, ref, "plain", f"u{i % 10}", f"s{i % 10}",
                        f"rq{i}", f"obj{i}", 0,
                        json.dumps({"step": "login", "phase": "response", "op": "update", "outcome": "success",
                                    "denied": False, "method": "ldap", "mount": "auth/", "client": "192.0.2.11",
                                    "actor": f"u{i % 10}", "t": T0 + i, "lease": None, "idx": "app",
                                    "st": "corp:vault", "rec": f"lg{i}"}, sort_keys=True),
                    ))
                con.executemany(
                    "INSERT INTO an_obs (analyzer, kind, run, t, eid, ref, view, principal, session, request, object, cites, body) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", rows,
                )
                con.commit()
            finally:
                con.close()
            tracemalloc.start()
            out = secrets.ANALYZER.findings(p)
            _, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            self.assertEqual(out, [])
            self.assertLess(peak, 4 * 1024 * 1024, f"peak {peak} bytes")


if __name__ == "__main__":
    unittest.main()
