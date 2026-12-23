"""A report-format bump regenerates only the investigations it applies to (owner): those holding records a family
the bump changed reads (mapper.db kind_fam), or network runs when it changed their analysis. A case out of scope
keeps its report, opens as current and is marked checked; the mark lapses when its evidence or parser state
changes. Unknown facts or a version with no declared scope regenerate as before. Invented data only."""
import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import ExitStack, closing
from pathlib import Path
from unittest import mock

from voyager import families, report_scope
from voyager.analyzers import incident

# the shipped table and version, before a test patches them
SCOPE, VERSION = incident.REPORT_SCOPE, incident.REPORT_VERSION


def _report(version):
    head = f'<!doctype html><html><head><meta name="voyager-report" content="{version}"></head><body>'
    return head + "<p>example report</p>" * 40 + "</body></html>"


def make_case(root, slug, fams, stored=88, unread=False, kind_fam=True, network=False):
    d = root / slug
    ed = d / "entities"
    ed.mkdir(parents=True)
    (d / "investigation.json").write_text(json.dumps({"slug": slug, "name": slug}), encoding="utf-8")
    (ed / "case.json").write_text(json.dumps({"seeds": [{"value": "user@example.com", "slug": "u1"}]}),
                                  encoding="utf-8")
    (ed / "incident_report.html").write_text(_report(stored), encoding="utf-8")
    with closing(sqlite3.connect(ed / "mapper.db")) as con, con:
        con.execute("CREATE TABLE kind (run TEXT, tag TEXT, sig TEXT, n INTEGER, tmin REAL, tmax REAL, ev INTEGER)")
        con.execute("CREATE TABLE window_parsers (run TEXT, n INTEGER, versions TEXT, recorded_at REAL)")
        if kind_fam:
            con.execute("CREATE TABLE kind_fam (run TEXT, tag TEXT, sig TEXT, fam TEXT, role TEXT, action TEXT, "
                        "fields TEXT)")
        for i, fam in enumerate(fams):
            con.execute("INSERT INTO kind VALUES ('r1', 't', ?, 5, 0, 1, 0)", (f"s{i}",))
            if kind_fam:
                con.execute("INSERT INTO kind_fam VALUES ('r1', 't', ?, ?, '', '', '{}')", (f"s{i}", fam))
        if unread:
            con.execute("INSERT INTO kind VALUES ('r1', 't', 'unread', 3, 0, 1, 0)")
        con.execute("INSERT INTO window_parsers VALUES ('r1', 1, '{}', 1730000000)")
    if network:
        nd = d / "network" / "network-20261201-000000"
        nd.mkdir(parents=True)
        (nd / "stream.db").write_bytes(b"example")
    return d


def add_pull(d, fam=None):
    """A new pull or extension: one more window, and a kind of the given family."""
    with closing(sqlite3.connect(d / "entities" / "mapper.db")) as con, con:
        con.execute("INSERT INTO window_parsers VALUES ('r2', 1, '{}', 1730100000)")
        if fam:
            con.execute("INSERT INTO kind VALUES ('r2', 't', 'new', 2, 0, 1, 0)")
            con.execute("INSERT INTO kind_fam VALUES ('r2', 't', 'new', ?, '', '', '{}')", (fam,))


class ScopedRegeneration(unittest.TestCase):
    def setUp(self):
        from app.services import workbench as wb
        self.wb = wb
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.jobs = []
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(mock.patch.object(wb.core, "INV_ROOT", self.root))
        stack.enter_context(mock.patch.object(wb.entities, "_report_job", side_effect=self._job))
        self.version(89, {89: {"families": {"unix"}}})

    def _job(self, d, meta=None, include_creds=True):
        self.jobs.append(Path(d).name)
        return f"incident-{len(self.jobs)}"

    def version(self, current, scope):
        for name, value in (("REPORT_VERSION", current), ("REPORT_SCOPE", scope)):
            p = mock.patch.object(incident, name, value)
            p.start()
            self.addCleanup(p.stop)

    def background(self):
        self.jobs.clear()
        self.wb.refresh_stale_reports(wait=False)
        return sorted(self.jobs)

    def opened(self, slug):
        """What opening a case does: the same check, then its status."""
        self.jobs.clear()
        self.wb.refresh_report(slug)
        return self.jobs, self.wb.report_status(slug)["current"]

    def test_only_the_case_holding_records_of_the_changed_family_is_regenerated(self):
        make_case(self.root, "case-unix", ["unix"])
        make_case(self.root, "case-windows", ["windows"])
        self.assertEqual(self.background(), ["case-unix"])
        mark = json.loads((self.root / "case-windows" / "entities" / report_scope.MARKER).read_text(encoding="utf-8"))
        self.assertEqual(mark["checked"], 89)
        self.assertEqual(self.opened("case-windows"), ([], True))

    def test_the_open_time_check_is_the_same_rule(self):
        make_case(self.root, "case-unix", ["unix"])
        make_case(self.root, "case-windows", ["windows"])
        self.assertEqual(self.opened("case-windows"), ([], True))
        jobs, _ = self.opened("case-unix")
        self.assertEqual(jobs, ["case-unix"])

    def test_records_matter_not_earlier_findings(self):
        """Unix records with no unix finding before: the new analyzer may find what the old one missed."""
        make_case(self.root, "case-mixed", ["windows", "unix"])
        self.assertEqual(self.background(), ["case-mixed"])

    def test_unknown_facts_are_regenerated(self):
        make_case(self.root, "case-old-mapping", ["windows"], kind_fam=False)
        d = make_case(self.root, "case-no-db", ["windows"])
        (d / "entities" / "mapper.db").unlink()
        (d / "network").mkdir()
        (d / "network" / "network-20261201-000000").mkdir()
        self.assertEqual(self.background(), ["case-no-db", "case-old-mapping"])

    def test_a_span_holding_a_version_without_a_scope_regenerates_every_case(self):
        make_case(self.root, "case-windows", ["windows"])
        self.version(91, {89: {"families": {"unix"}}, 91: {"families": {"unix"}}})
        self.assertEqual(self.background(), ["case-windows"])
        self.version(91, {89: {"families": {"unix"}}, 90: "all", 91: {"families": {"unix"}}})
        self.assertEqual(self.background(), ["case-windows"])

    def test_several_intervening_versions_take_the_union_of_their_scopes(self):
        make_case(self.root, "case-unix", ["unix"])
        make_case(self.root, "case-windows", ["windows"])
        make_case(self.root, "case-mail", ["mail"])
        make_case(self.root, "case-network", [], network=True)
        self.version(91, {89: {"families": {"unix"}}, 90: {"families": {"unix"}, "network": True},
                          91: {"families": {"windows"}}})
        self.assertEqual(self.background(), ["case-network", "case-unix", "case-windows"])
        self.assertEqual(self.opened("case-mail"), ([], True))

    def test_records_no_family_read_count_only_for_a_bump_that_reads_new_records(self):
        make_case(self.root, "case-windows", ["windows"], unread=True)
        self.assertEqual(self.background(), [])
        self.version(90, {89: {"families": {"unix"}}, 90: {"families": {"unix"}, "unread": True}})
        self.assertEqual(self.background(), ["case-windows"])

    EXPLICIT = ('EventCode=4648 Computer="ws01.example" SubjectUserName="alice" TargetUserName="bob" '
                'TargetServerName="app02.example" ProcessName="C:\\Windows\\System32\\runas.exe"')

    @staticmethod
    def sql(d, *qs):
        with closing(sqlite3.connect(d / "entities" / "mapper.db")) as con, con:
            for q in qs:
                con.execute(*q) if isinstance(q, tuple) else con.execute(q)

    def sampled(self, d, *raws, ver=None):
        """auth_sample rows as the auth store keeps them (any record, before a parser is chosen), and the actions
        module's measurement of the case's window (None: never measured)."""
        self.sql(d, "CREATE TABLE IF NOT EXISTS auth_sample (run TEXT, st TEXT, kind TEXT, shape TEXT, host TEXT, "
                    "t TEXT, raw TEXT)",
                 "CREATE TABLE IF NOT EXISTS an_win (analyzer TEXT, run TEXT, n INTEGER, ver INTEGER)",
                 *[("INSERT INTO auth_sample VALUES ('r1', 'corp:sec', 'other', ?, 'h1.example', '0', ?)",
                    (f"s{i}", raw)) for i, raw in enumerate(raws)],
                 *([("INSERT INTO an_win VALUES ('actions', 'r1', 1, ?)", (ver,))] if ver is not None else []))
        return d

    def test_version_97_wording_alone_keeps_a_windows_case_current(self):
        """Manager (fix-report-repeat): v96 to v97 changes wording only for a Windows case with no legacy pull and no
        retained explicit-credential sample: its report stays current, nothing regenerates."""
        make_case(self.root, "case-windows", ["windows"], stored=96)
        self.version(97, {97: SCOPE[97]})
        self.assertEqual(self.background(), [])
        self.assertEqual(self.opened("case-windows"), ([], True))

    def test_version_97_regenerates_legacy_pulls_and_retained_explicit_events_only(self):
        """R8 (#160, A7): only a real evidence change regenerates: a retained explicit-credential (4648) sample the
        families never tagged, while the actions module has not measured a committed window under its current
        selection, and an earlier version's pulls (run_parsers with no window records). A Windows case, or a
        Unix/HTTP case whose samples hold other records, keeps its report."""
        import base64
        make_case(self.root, "case-windows", ["windows"], stored=96)
        make_case(self.root, "case-plain", ["mail"], stored=96)
        self.sampled(make_case(self.root, "case-explicit", ["mail"], stored=96), self.EXPLICIT, ver=1)
        self.sampled(make_case(self.root, "case-explicit-unmeasured", ["mail"], stored=96), self.EXPLICIT)
        self.sampled(make_case(self.root, "case-explicit-encoded", ["mail"], stored=96),
                     "base64:" + base64.b64encode(self.EXPLICIT.encode()).decode("ascii"), ver=1)
        self.sampled(make_case(self.root, "case-explicit-measured", ["mail"], stored=96), self.EXPLICIT, ver=2)
        self.sampled(make_case(self.root, "case-unix-http", ["unix", "http"], stored=96),
                     "Failed password for invalid user admin from 192.0.2.10 port 22 ssh2",
                     '192.0.2.11 - - [01/Dec/2026:00:00:00 +0000] "GET /login HTTP/1.1" 401 12')
        self.sql(make_case(self.root, "case-legacy", ["mail"], stored=96),
                 "CREATE TABLE run_parsers (run TEXT, versions TEXT, recorded_at REAL)",
                 "INSERT INTO run_parsers VALUES ('r0', '{}', 0)")
        self.sql(make_case(self.root, "case-measured", ["mail"], stored=96),
                 "CREATE TABLE run_parsers (run TEXT, versions TEXT, recorded_at REAL)",
                 "INSERT INTO run_parsers VALUES ('r1', '{}', 0)")                  # its windows are recorded
        self.version(97, {97: SCOPE[97]})
        self.assertEqual(self.background(), ["case-explicit", "case-explicit-encoded", "case-explicit-unmeasured",
                                             "case-legacy"])
        for slug in ("case-windows", "case-plain", "case-unix-http", "case-explicit-measured", "case-measured"):
            self.assertEqual(self.opened(slug), ([], True), slug)

    def test_the_explicit_fallback_is_read_only_when_needed_and_unknown_refreshes(self):
        """R8: the sample is read only when a committed window lacks the current actions measurement; a sample
        that cannot be read refreshes locally (it never authorizes a search: no rebuild key)."""
        d = self.sampled(make_case(self.root, "case-x", ["mail"], stored=96), "plain text", ver=2)
        with mock.patch("voyager.analyzers.incident.kerberos.explicit_target") as seen:
            self.assertFalse(report_scope._explicit(d))
        self.assertFalse(seen.called)
        self.sql(d, "UPDATE an_win SET ver = 1")
        with mock.patch("voyager.analyzers.incident.kerberos.explicit_target", side_effect=ValueError("bad")):
            self.assertIsNone(report_scope._explicit(d))
        self.assertFalse(report_scope._explicit(d))
        self.assertNotIn("rebuild", SCOPE[97])

    def test_launch_proof_scope_refreshes_measured_targets_not_family_alone(self):
        make_case(self.root, "case-other", ["windows"], stored=97)
        self.sampled(make_case(self.root, "case-target", ["windows"], stored=97), self.EXPLICIT, ver=2)
        self.version(98, {98: SCOPE[98]})
        self.assertEqual(self.background(), ["case-target"])

    def test_command_binding_only_refreshes_explicit_targets(self):
        make_case(self.root, "case-other", ["windows"], stored=107)
        self.sampled(make_case(self.root, "case-target", ["windows"], stored=107), self.EXPLICIT, ver=2)
        self.assertEqual(SCOPE[108], SCOPE[100])
        self.version(108, {108: SCOPE[108]})
        self.assertEqual(self.background(), ["case-target"])

    def test_account_scope_does_not_need_a_server_or_missing_launch_measurement(self):
        make_case(self.root, "case-other", ["windows"], stored=98)
        self.sampled(make_case(self.root, "case-target", ["windows"], stored=98),
                     'EventCode=4648 SubjectUserName="alice" TargetUserName="bob"', ver=2)
        self.version(99, {99: SCOPE[99]})
        self.assertEqual(self.background(), ["case-target"])

    def published(self, d, *groups, credential=False, change=False):
        """The saved model of the case's last report: linked groups of episodes, each a list of the key entities
        named in it; credential: a password searched as a credential seed; change: a change episode in no group."""
        snap = {"episodes": [{"id": f"E{g}{i}", "key": f"k{g}{i}", "group": g, "key_entities": keys}
                             for g, eps in enumerate(groups) for i, keys in enumerate(eps)]
                + ([{"id": "C1", "key": "c1", "group": None, "kind": "change", "key_entities": []}] if change else [])}
        self.sql(d, "CREATE TABLE ws_snapshot (k TEXT PRIMARY KEY, v TEXT)",
                 ("INSERT INTO ws_snapshot VALUES ('snapshot', ?)", (json.dumps(snap),)))
        if credential:
            case = d / "entities" / "case.json"
            seeds = json.loads(case.read_text(encoding="utf-8"))["seeds"]
            seeds.append({"value": "Example-Pass 1", "slug": "c1", "kind": "credential"})
            case.write_text(json.dumps({"seeds": seeds}), encoding="utf-8")
        return d

    def told(self, d, *groups):
        """The saved model of the case's last report: linked groups of episodes, each (kind, what, detections)
        or (kind, what, detections, t, t1)."""
        eps = []
        for g, geps in enumerate(groups):
            for i, item in enumerate(geps):
                kind, what, dets = item[0], item[1], item[2]
                ep = {"id": f"E{g}{i}", "key": f"k{g}{i}", "group": g, "kind": kind, "what": what,
                      "detections": dets, "key_entities": []}
                if len(item) >= 5:
                    ep["t"], ep["t1"] = item[3], item[4]
                eps.append(ep)
        eps.append({"id": "U1", "key": "u1", "group": None, "kind": "change", "what": "a change", "detections": [],
                    "key_entities": []})
        snap = {"episodes": eps}
        self.sql(d, "CREATE TABLE ws_snapshot (k TEXT PRIMARY KEY, v TEXT)",
                 ("INSERT INTO ws_snapshot VALUES ('snapshot', ?)", (json.dumps(snap),)))
        return d

    def test_linked_wording_scope_rewrites_only_reports_whose_linked_groups_read_otherwise(self):
        """v113: a linked group's changes are told without their source, repeats once with their count, a rhythm once
        with its occurrences: only a report whose saved linked groups hold a change, or the primary group repeats the
        same step in adjacent or overlapping windows, is written again; a change outside every linked group, a
        detection-only secondary group repeat, and a nonadjacent primary repeat are not folded."""
        sqli = ("detection", "SQL injection", ["SQL injection"])
        cmdi = ("detection", "Command injection", ["Command injection"])
        self.told(make_case(self.root, "case-plain", ["windows"], stored=112), [sqli, cmdi])
        self.told(make_case(self.root, "case-none", ["windows"], stored=112))
        self.told(make_case(self.root, "case-change", ["windows"], stored=112),
                  [sqli, ("change", "first events of alice.example in this source", [])])
        self.told(make_case(self.root, "case-repeat", ["windows"], stored=112), [sqli, sqli])
        self.told(make_case(self.root, "case-secondary-repeat", ["windows"], stored=112),
                  [cmdi], [sqli, sqli])
        self.told(make_case(self.root, "case-nonadjacent-repeat", ["windows"], stored=112),
                  [(*sqli, 10.0, 20.0), (*cmdi, 30.0, 40.0), (*sqli, 50.0, 60.0)])
        self.told(make_case(self.root, "case-overlapping-repeat", ["windows"], stored=112),
                  [(*sqli, 10.0, 50.0), (*cmdi, 20.0, 30.0), (*sqli, 40.0, 60.0)])
        make_case(self.root, "case-unknown", ["windows"], stored=112)          # no saved model: unknown
        self.version(113, {113: SCOPE[113]})
        self.assertEqual(self.background(), ["case-change", "case-overlapping-repeat", "case-repeat", "case-unknown"])

    def test_scenario_keys_scope_rewrites_only_reports_whose_linked_groups_it_retells(self):
        """v101: a password seed is a key entity of its chain, and a chain no key entity takes part in is context:
        only a report whose linked groups could be told otherwise is written again; wording never makes it due."""
        self.published(make_case(self.root, "case-plain", ["windows"], stored=100), [["jdoe"], []], [["jdoe"]])
        self.published(make_case(self.root, "case-none", ["windows"], stored=100))
        self.published(make_case(self.root, "case-alone", ["windows"], stored=100), [[]])
        self.published(make_case(self.root, "case-password", ["windows"], stored=100), [["jdoe"]], credential=True)
        self.published(make_case(self.root, "case-context", ["windows"], stored=100), [["jdoe"]], [[], []])
        make_case(self.root, "case-unknown", ["windows"], stored=100)          # no saved model: unknown
        # a password seed and a change episode: the change window may hold the password's credential rows
        self.published(make_case(self.root, "case-window", ["windows"], stored=100), credential=True, change=True)
        self.published(make_case(self.root, "case-nowindow", ["windows"], stored=100), change=True)
        self.version(101, {101: SCOPE[101]})
        self.assertEqual(self.background(), ["case-context", "case-password", "case-unknown", "case-window"])

    def test_the_legacy_and_explicit_facts_and_their_span(self):
        self.assertEqual(VERSION, 123)
        self.assertEqual((SCOPE[121], SCOPE[122], SCOPE[123]), ("all", "all", "all"))
        self.assertEqual(SCOPE[120], "all")                 # any case may list a kind of event more than once
        self.assertEqual(SCOPE[119], {"selected": True})    # a case with a selected value is told again
        self.assertEqual(SCOPE[118]["families"], {"network"})
        self.assertEqual((SCOPE[118]["rebuild"], SCOPE[118]["analyzer"]), (True, "firewall"))
        self.assertEqual(SCOPE[117]["families"], {"mail"})
        self.assertEqual((SCOPE[117]["rebuild"], SCOPE[117]["analyzer"]), (True, "mail"))
        self.assertEqual(SCOPE[116]["families"], {"directory"})
        self.assertEqual((SCOPE[116]["rebuild"], SCOPE[116]["analyzer"]), (True, "directory"))
        self.assertEqual(SCOPE[115]["families"], {"app"})
        self.assertEqual((SCOPE[115]["rebuild"], SCOPE[115]["analyzer"]), (True, "app_audit"))
        self.assertEqual(SCOPE[114], SCOPE[112])
        self.assertEqual(SCOPE[112], SCOPE[111])
        self.assertEqual(SCOPE[111], SCOPE[110])
        self.assertEqual(SCOPE[110], SCOPE[109])
        self.assertEqual(report_scope.span(96, 97, SCOPE),
                         {"families": set(), "network": False, "unread": False, "legacy": True, "explicit": True})
        self.assertTrue(report_scope.valid({"legacy": True}))
        self.assertTrue(report_scope.valid({"explicit": True}))
        self.assertFalse(report_scope.valid({"legacy": "yes"}))
        self.assertFalse(report_scope.valid({"gaps": True}))
        self.assertFalse(report_scope.facts(make_case(self.root, "case-none", ["mail"]))["legacy"])

    def test_a_skipped_case_is_not_evaluated_again_on_the_next_start_or_open(self):
        make_case(self.root, "case-windows", ["windows"])
        self.assertEqual(self.background(), [])
        with mock.patch.object(report_scope, "facts", side_effect=AssertionError("evaluated again")):
            self.assertEqual(self.background(), [])
            self.assertEqual(self.opened("case-windows"), ([], True))

    def test_a_new_pull_or_reparse_makes_the_next_start_check_again(self):
        d = make_case(self.root, "case-windows", ["windows"])
        self.assertEqual(self.background(), [])
        add_pull(d)                                     # new windows only: checked again, still out of scope
        with mock.patch.object(report_scope, "facts", wraps=report_scope.facts) as facts:
            self.assertEqual(self.background(), [])
        self.assertEqual(facts.call_count, 1)
        add_pull(d, "unix")                             # an extension brought unix records: regenerated
        self.assertEqual(self.opened("case-windows")[0], ["case-windows"])

    def test_a_family_version_change_makes_the_next_open_check_again(self):
        make_case(self.root, "case-windows", ["windows"])
        self.assertEqual(self.background(), [])
        changed = {**families.versions(), "windows": 999}
        with mock.patch.object(report_scope.families, "versions", return_value=changed), \
                mock.patch.object(report_scope, "facts", wraps=report_scope.facts) as facts:
            self.assertEqual(self.opened("case-windows"), ([], True))
        self.assertEqual(facts.call_count, 1)

    def test_a_stale_or_damaged_mark_is_never_trusted(self):
        d = make_case(self.root, "case-unix", ["unix"])
        (d / "entities" / report_scope.MARKER).write_text(json.dumps({"checked": 89, "from": 88, "state": "x"}),
                                                           encoding="utf-8")
        self.assertEqual(self.background(), ["case-unix"])
        (d / "entities" / report_scope.MARKER).write_text("{", encoding="utf-8")
        self.assertEqual(self.background(), ["case-unix"])

    def test_a_valid_mark_is_checked_from_file_stats_without_reading_the_database(self):
        """The status path (storage summary, report_status) checks the mark on every call: no table scan."""
        make_case(self.root, "case-windows", ["windows"])
        self.assertEqual(self.background(), [])
        with mock.patch.object(report_scope.sqlite3, "connect", side_effect=AssertionError("database read")):
            self.assertEqual(self.background(), [])
            self.assertEqual(self.opened("case-windows"), ([], True))

    def test_seeds_added_to_a_marked_case_without_a_mapping_check_it_again(self):
        d = make_case(self.root, "case-net", [], network=True)
        (d / "entities" / "mapper.db").unlink()
        (d / "entities" / "case.json").write_text(json.dumps({"seeds": []}), encoding="utf-8")
        self.assertEqual(self.background(), [])
        (d / "entities" / "case.json").write_text(json.dumps({"seeds": [{"value": "user@example.com"}]}),
                                                  encoding="utf-8")
        self.assertEqual(self.background(), ["case-net"])

    def test_the_status_path_never_evaluates_the_facts(self):
        """Only the refresh (start, open) evaluates; the status read trusts a valid mark or says not current."""
        make_case(self.root, "case-windows", ["windows"])
        with mock.patch.object(report_scope, "facts", side_effect=AssertionError("evaluated on status")):
            self.assertFalse(self.wb.report_status("case-windows")["current"])
        self.assertEqual(self.background(), [])
        with mock.patch.object(report_scope, "facts", side_effect=AssertionError("evaluated on status")):
            self.assertTrue(self.wb.report_status("case-windows")["current"])

    def test_a_family_change_of_equal_count_checks_again(self):
        d = make_case(self.root, "case-windows", ["windows"])
        self.assertEqual(self.background(), [])
        with closing(sqlite3.connect(d / "entities" / "mapper.db")) as con, con:
            con.execute("UPDATE kind_fam SET fam = 'unix'")
        self.assertEqual(self.background(), ["case-windows"])

    def test_a_blank_or_unknown_stored_family_proves_no_skip(self):
        make_case(self.root, "case-blank", [""])
        make_case(self.root, "case-unknown", ["no-such-family"])
        self.assertEqual(self.background(), ["case-blank", "case-unknown"])

    def test_an_entry_with_no_positive_selector_regenerates_every_case(self):
        make_case(self.root, "case-windows", ["windows"])
        for scope in ({"families": set()}, {"network": False}, {"unread": False, "families": []}):
            self.version(89, {89: scope})
            self.assertEqual(self.background(), ["case-windows"], scope)

    def test_a_later_bump_in_scope_regenerates_a_case_skipped_before(self):
        make_case(self.root, "case-windows", ["windows"])
        self.assertEqual(self.background(), [])
        self.version(90, {89: {"families": {"unix"}}, 90: {"families": {"windows"}}})
        self.assertEqual(self.background(), ["case-windows"])

    def test_an_entry_the_rule_cannot_read_regenerates_every_case(self):
        make_case(self.root, "case-windows", ["windows"])
        self.version(89, {89: {"families": {"no-such-family"}}})
        self.assertEqual(self.background(), ["case-windows"])
        self.version(89, {89: {"families": {"unix"}, "surprise": True}})
        self.assertEqual(self.background(), ["case-windows"])


KERBEROS = {89: {"families": {"unix"}}, 90: "all",
            91: {"families": {"windows"}, "unread": True, "rebuild": True, "module": "Kerberos commands"}}


class RebuildForNewModules(unittest.TestCase):
    """A version adding a module that needs records discarded at ingest sets "rebuild": True (owner: "just rebuild
    the investigation ... Just for new modules"). Only cases its own scope applies to need one (unknown facts count
    as affected); nothing is queued automatically: the case shows it, and the owner starts the existing confirmed
    rebuild. The last published report stays until the rebuild replaces it."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_the_flag_is_part_of_a_valid_scope(self):
        self.assertTrue(report_scope.valid({"families": {"windows"}, "rebuild": True, "module": "Example module"}))
        self.assertFalse(report_scope.valid({"families": {"windows"}, "rebuild": "yes"}))
        self.assertFalse(report_scope.valid({"families": {"windows"}, "module": 3}))
        self.assertFalse(report_scope.valid({"rebuild": True}))          # a rebuild must say what it applies to

    def test_only_cases_the_rebuilding_version_applies_to_need_it(self):
        win = make_case(self.root, "case-windows", ["windows"])
        mail = make_case(self.root, "case-mail", ["mail"])
        unread = make_case(self.root, "case-unread", ["mail"], unread=True)
        old = make_case(self.root, "case-old-mapping", ["mail"], kind_fam=False)
        self.assertEqual(report_scope.rebuild_due(win, 88, 91, KERBEROS), 91)
        self.assertIsNone(report_scope.rebuild_due(mail, 88, 91, KERBEROS))
        self.assertEqual(report_scope.rebuild_due(unread, 88, 91, KERBEROS), 91)
        self.assertEqual(report_scope.rebuild_due(old, 88, 91, KERBEROS), 91)     # unknown facts: affected
        self.assertIsNone(report_scope.rebuild_due(win, 88, 90, KERBEROS))        # no rebuilding version in the span
        self.assertIsNone(report_scope.rebuild_due(win, 91, 91, KERBEROS))

    def test_each_version_pairs_its_scope_with_its_own_rebuild(self):
        """A report-only unix bump plus a windows rebuild must not flag a unix-only case for a rebuild."""
        unix = make_case(self.root, "case-unix", ["unix"])
        table = {89: {"families": {"unix"}}, 90: {"families": {"windows"}, "rebuild": True}}
        self.assertIsNone(report_scope.rebuild_due(unix, 88, 90, table))


class RebuildBadge(unittest.TestCase):
    """The same harness as ScopedRegeneration (its helpers, not its tests)."""
    _job, version = ScopedRegeneration._job, ScopedRegeneration.version
    background, opened = ScopedRegeneration.background, ScopedRegeneration.opened

    def setUp(self):
        ScopedRegeneration.setUp(self)
        self.version(91, KERBEROS)
        p = mock.patch.object(self.wb.jobs, "_queue_job", side_effect=lambda d, jd, jid: jid)
        p.start()
        self.addCleanup(p.stop)

    def status(self, slug):
        return self.wb.report_status(slug)["rebuild"]

    def test_an_affected_case_is_flagged_its_report_still_regenerated_and_nothing_queued(self):
        d = make_case(self.root, "case-windows", ["windows"])
        make_case(self.root, "case-unix", ["unix"])
        with mock.patch.object(self.wb.jobs, "start_rebuild", side_effect=AssertionError("queued by itself")):
            self.assertEqual(self.background(), ["case-unix", "case-windows"])    # 90 is "all"
            self.opened("case-windows")
        want = {"version": 91, "module": "Kerberos commands", "job": None, "state": None, "error": None}
        self.assertEqual(self.status("case-windows"), want)
        self.assertIsNone(self.status("case-unix"))
        self.assertFalse(any(p.name.startswith("rebuild") for p in (d / "jobs").iterdir()) if (d / "jobs").is_dir()
                         else False)
        # the regenerated report does not hide the need: it is recorded, not read from the report's version
        (d / "entities" / "incident_report.html").write_text(_report(91), encoding="utf-8")
        self.assertEqual(self.status("case-windows"), want)

    def test_a_missing_or_partial_report_does_not_hide_the_need(self):
        """#111: an old case whose report is gone or cut short is still flagged before its report is written."""
        gone = make_case(self.root, "case-gone", ["windows"])
        (gone / "entities" / "incident_report.html").unlink()
        cut = make_case(self.root, "case-cut", ["windows"])
        (cut / "entities" / "incident_report.html").write_text(_report(88)[:120], encoding="utf-8")
        self.assertEqual(self.background(), ["case-cut", "case-gone"])
        want = {"version": 91, "module": "Kerberos commands", "job": None, "state": None, "error": None}
        for slug in ("case-gone", "case-cut"):
            (self.root / slug / "entities" / "incident_report.html").write_text(_report(91), encoding="utf-8")
            self.assertEqual(self.status(slug), want, slug)

    def test_a_case_mapped_once_the_module_existed_is_never_flagged(self):
        d = make_case(self.root, "case-fresh", ["windows"])
        (d / "entities" / "incident_report.html").unlink()
        with closing(sqlite3.connect(d / "entities" / "mapper.db")) as con, con:
            con.execute("CREATE TABLE mapper_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            con.execute("INSERT INTO mapper_meta VALUES ('mapped_by_report', '91')")
        self.assertEqual(self.background(), ["case-fresh"])
        self.assertIsNone(self.status("case-fresh"))
        self.assertFalse((d / "entities" / report_scope.REBUILDS).exists())

    def test_the_owner_started_rebuild_is_recorded_a_failure_shows_and_completion_clears_it(self):
        d = make_case(self.root, "case-windows", ["windows"])
        self.background()
        (d / "jobs").mkdir(exist_ok=True)
        jid = self.wb.start_rebuild("case-windows")
        rec = json.loads((d / "entities" / report_scope.REBUILDS).read_text(encoding="utf-8"))
        self.assertEqual(rec, {"91": {"version": 91, "job": jid, "state": "queued"}})

        def finish(status, error=None):
            job = json.loads((d / "jobs" / jid / "job.json").read_text(encoding="utf-8"))
            job.update(status=status, error=error)
            (d / "jobs" / jid / "job.json").write_text(json.dumps(job), encoding="utf-8")

        finish("failed", "Cannot rebuild; kept all results. example reason")
        got = self.status("case-windows")
        self.assertEqual((got["job"], got["state"]), (jid, "failed"))
        self.assertIn("example reason", got["error"])
        with mock.patch.object(self.wb.jobs, "start_rebuild", side_effect=AssertionError("retried by itself")):
            self.background()
            self.opened("case-windows")
        finish("done")
        self.assertIsNone(self.status("case-windows"))
        rec = json.loads((d / "entities" / report_scope.REBUILDS).read_text(encoding="utf-8"))
        self.assertEqual(rec["91"]["state"], "done")
        self.background()
        self.assertIsNone(self.status("case-windows"))


class RebuildKeepsThePublishedReport(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.inv = make_case(Path(tmp.name), "case-windows", ["windows"])
        self.ed = self.inv / "entities"
        for name in ("incident_report.md", "incident_events.xlsx", "incident_facts.json", "credentials_found.json"):
            (self.ed / name).write_text("old", encoding="utf-8")
        for name in os.listdir(self.ed):
            os.utime(self.ed / name, ns=(1_700_000_000_000_000_000, 1_700_000_000_000_000_000))

    def test_the_discard_keeps_the_published_report(self):
        from voyager import rebuild
        (self.inv / "jobs").mkdir()
        (self.ed / report_scope.MARKER).write_text("{}", encoding="utf-8")
        with mock.patch.object(rebuild, "_entity_plan", return_value=(None, [["g01", {}]], [], [])), \
                mock.patch.object(rebuild, "_unbound_mapper_runs", return_value=[]):
            files = {rel for rel, _ in rebuild.prepare(self.inv)["files"]}
        self.assertIn("entities/mapper.db", files)
        self.assertIn("entities/" + report_scope.MARKER, files)
        self.assertFalse(files & {"entities/" + n for n in rebuild.PUBLISHED})



class MappingRecordsItsReportVersion(unittest.TestCase):
    """#111: the store says which report version's code mapped its oldest records."""

    def test_the_oldest_mapping_version_is_kept(self):
        from voyager import mapper_store
        with tempfile.TemporaryDirectory() as tmp:
            ed = Path(tmp) / "entities"
            ed.mkdir()

            def pull(name):
                folder = ed / "seeds" / "01_k" / "raw" / name
                folder.mkdir(parents=True)
                sink = mapper_store.RawSink(ed, folder, {"index": "main", "sourcetype": "corp:sec"})
                w = {"n": 1, "earliest": 1_772_690_000, "latest": 1_772_700_000}
                try:
                    sink.begin(w)
                    sink.rows([{"_time": 1_772_694_000.0, "host": "collector01.example", "sourcetype": "corp:sec",
                                "index": "main", "_raw": "user=alice action=login src=192.0.2.10"}])
                    sink.commit(w, 1)
                finally:
                    sink.close()

            with mock.patch.object(incident, "REPORT_VERSION", 90):
                pull("one")
            with mock.patch.object(incident, "REPORT_VERSION", 91):
                pull("two")
            with closing(sqlite3.connect(ed / "mapper.db")) as con:
                got = con.execute("SELECT value FROM mapper_meta WHERE key = 'mapped_by_report'").fetchall()
            self.assertEqual(got, [("90",)])
            self.assertEqual(report_scope.mapped_by(ed.parent), 90)

    def test_a_store_from_before_the_record_keeps_its_unmeasured_windows(self):
        """A3: a pre-stamp store gets one pull by the new code: its earlier windows were still mapped before it."""
        from voyager import mapper_store
        with tempfile.TemporaryDirectory() as tmp:
            ed = Path(tmp) / "entities"
            ed.mkdir()

            def pull(name):
                folder = ed / "seeds" / "01_k" / "raw" / name
                folder.mkdir(parents=True)
                sink = mapper_store.RawSink(ed, folder, {"index": "main", "sourcetype": "corp:sec"})
                w = {"n": 1, "earliest": 1_772_690_000, "latest": 1_772_700_000}
                try:
                    sink.begin(w)
                    sink.rows([{"_time": 1_772_694_000.0, "host": "collector01.example", "sourcetype": "corp:sec",
                                "index": "main", "_raw": "user=alice action=login src=192.0.2.10"}])
                    sink.commit(w, 1)
                finally:
                    sink.close()

            with mock.patch.object(incident, "REPORT_VERSION", 91):
                pull("one")
                with closing(sqlite3.connect(ed / "mapper.db")) as con, con:
                    con.execute("DELETE FROM mapper_meta WHERE key = 'mapped_by_report'")     # mapped before it
                pull("two")
            self.assertEqual(report_scope.mapped_by(ed.parent), 90)


class RebuildFromAnalyzerEvidence(unittest.TestCase):
    """A3 (#111): a version whose module is a typed analyzer decides from that analyzer's own window record
    (an_win, with its selection version) before the store's stamp; an unchanged case is not read again."""

    def setUp(self):
        from voyager import analyzers
        from voyager.analyzers import base
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

        class Typed(base.Analyzer):
            name = "kerb_example"
            consumes = {"windows": None}
            calls = 0

            def coverage(self, entities_dir, found=0):
                type(self).calls += 1
                return super().coverage(entities_dir, found)

        self.typed = Typed
        p = mock.patch.object(analyzers, "installed", return_value={"kerb_example": Typed()})
        p.start()
        self.addCleanup(p.stop)
        self.table = dict(KERBEROS)
        self.table[91] = dict(KERBEROS[91], analyzer="kerb_example")

    def case(self, slug, stamp=None, measured=False):
        d = make_case(self.root, slug, ["windows"])
        with closing(sqlite3.connect(d / "entities" / "mapper.db")) as con, con:
            if stamp is not None:
                con.execute("CREATE TABLE mapper_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
                con.execute("INSERT INTO mapper_meta VALUES ('mapped_by_report', ?)", (str(stamp),))
            con.execute("CREATE TABLE an_win (analyzer TEXT, run TEXT, n INTEGER, ver INTEGER)")
            if measured:
                con.execute("INSERT INTO an_win VALUES ('kerb_example', 'r1', 1, 1)")
        return d

    def flagged(self, d):
        report_scope.flag_rebuild(d, 91, self.table)
        return sorted(report_scope.rebuilds(d))

    def test_the_scope_may_name_its_analyzer(self):
        self.assertTrue(report_scope.valid(self.table[91]))

    def due(self, d):
        """The need as the analyzer's own window record decides it (round 4: a typed version is the top-up's, never
        a rebuild record)."""
        return report_scope.rebuild_due(d, 91, 91, self.table)

    def test_windows_the_analyzer_never_measured_need_it_whatever_the_stamp(self):
        d = self.case("case-a", stamp=91)
        self.assertEqual((self.flagged(d), self.due(d)), ([], 91))

    def test_windows_it_measured_do_not_need_it_even_in_a_store_from_before_the_stamp(self):
        self.assertEqual(self.flagged(self.case("case-b", measured=True)), [])

    def test_an_unchanged_case_is_not_read_again_on_each_open(self):
        d = self.case("case-c", measured=True)
        self.assertEqual(self.flagged(d), [])
        self.assertGreater(self.typed.calls, 0)
        self.typed.calls = 0
        with mock.patch.object(report_scope, "facts", side_effect=AssertionError("read the facts again")):
            self.assertEqual(self.flagged(d), [])
        self.assertEqual(self.typed.calls, 0)
        add_pull(d, "windows")                     # a new window, never measured: checked again, and due
        self.assertEqual(self.flagged(d), [])
        self.assertGreater(self.typed.calls, 0)
        self.assertEqual(self.due(d), 91)

    def test_a_failed_coverage_read_is_not_taken_for_no_need(self):
        """A2 (#111): a read that failed proves nothing; the check is not recorded, the next ordinary pass reads it
        again (and only flags; nothing is rebuilt)."""
        d = self.case("case-d", stamp=91)
        with mock.patch.object(self.typed, "coverage", side_effect=sqlite3.OperationalError("locked (example)")):
            self.assertEqual(self.flagged(d), [])
        self.assertFalse((d / "entities" / report_scope.REBUILD_MARK).exists())
        self.assertEqual((self.flagged(d), self.due(d)), ([], 91))
        self.assertTrue((d / "entities" / report_scope.REBUILD_MARK).exists())


class ActionsTopUpRegistration(unittest.TestCase):
    """The actions module's v2 selection (#152, Auditor 7806584206): registered at 91 for an external top-up of
    compatible cases only, Windows process-launch evidence, decided from the windows' own selection versions (its
    coverage() says nothing: None) and never from the report or mapper stamp. Local regeneration is unchanged."""

    def setUp(self):
        from voyager import analyzers
        from voyager.analyzers import actions
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.actions = actions.ANALYZER
        p = mock.patch.object(analyzers, "installed", return_value={"actions": actions.ANALYZER})
        p.start()
        self.addCleanup(p.stop)

    def case(self, slug, ver, action="4688", fields="{}", fam="windows", kind_fam=True):
        d = make_case(self.root, slug, [], stored=91, kind_fam=kind_fam)
        with closing(sqlite3.connect(d / "entities" / "mapper.db")) as con, con:
            con.execute("CREATE TABLE mapper_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            con.execute("INSERT INTO mapper_meta VALUES ('mapped_by_report', '91')")
            con.execute("INSERT INTO kind VALUES ('r1', 't', 'k1', 5, 0, 1, 0)")
            if kind_fam:
                con.execute("INSERT INTO kind_fam VALUES ('r1', 't', 'k1', ?, '', ?, ?)", (fam, action, fields))
            con.execute("CREATE TABLE an_win (analyzer TEXT, run TEXT, n INTEGER, ver INTEGER)")
            if ver is not None:
                con.execute("INSERT INTO an_win VALUES ('actions', 'r1', 1, ?)", (ver,))
        return d

    def due(self, d):
        return report_scope.rebuild_due(d, 91, 91, incident.REPORT_SCOPE)

    def test_the_registration_is_a_valid_scope_naming_the_module(self):
        s = incident.REPORT_SCOPE[91]
        self.assertTrue(report_scope.valid(s))
        self.assertEqual((s["rebuild"], s["analyzer"]), (True, "actions"))
        self.assertIs(self.actions.coverage(self.root), None)       # hidden: no report row of its own

    def test_a_stale_or_absent_selection_is_due_and_a_current_one_is_not(self):
        self.assertEqual(self.due(self.case("stale", 1)), 91)       # mapped at 91 with v1: the stamp says nothing
        self.assertEqual(self.due(self.case("absent", None)), 91)
        self.assertIsNone(self.due(self.case("current", 2)))

    def test_only_cases_holding_process_launch_evidence(self):
        self.assertEqual(self.due(self.case("sysmon", 1, action="1", fields='{"channel": "sysmon"}')), 91)
        self.assertIsNone(self.due(self.case("logons", 1, action="4624")))
        self.assertIsNone(self.due(self.case("other-1", 1, action="1", fields='{"channel": "system"}')))
        # A3 (#152): the provider word only in another field (a host, a command) is not the provider
        self.assertIsNone(self.due(self.case("sysmon-host", 1, action="1",
                                             fields='{"computer": "sysmon01.example", "channel": "system"}')))
        self.assertEqual(self.due(self.case("sysmon-provider", 1, action="1",
                                            fields='{"provider": "Microsoft-Windows-Sysmon"}')), 91)
        self.assertIsNone(self.due(self.case("mail", 1, fam="mail")))
        self.assertIsNone(self.due(self.case("unknown", 1, kind_fam=False)))     # unknown facts authorize nothing
        unread = self.case("unread-only", 1, fam="mail")
        with closing(sqlite3.connect(unread / "entities" / "mapper.db")) as con, con:
            con.execute("INSERT INTO kind VALUES ('r1', 't', 'unread', 3, 0, 1, 0)")
        self.assertIsNone(self.due(unread))

    def test_local_regeneration_is_unchanged(self):
        d = self.case("logons", 1, action="4624")
        self.assertEqual(report_scope.span(90, 91, incident.REPORT_SCOPE),
                         {"families": {"windows"}, "network": False, "unread": True, "legacy": False,
                          "explicit": False})
        self.assertTrue(report_scope._applies(report_scope.facts(d), incident.REPORT_SCOPE[91]))


class RebuildPublishesOneSet(unittest.TestCase):
    """#109, #113: each report is written whole into a generation folder of its own (entities/report/<gen>) and
    published by one replace of a small pointer file (entities/report/current.json); readers resolve through it, so
    the set they read is always one generation. A late failure or a Stop leaves the published set as it was. The real
    analyzer entry point runs in-process; only the analysis itself is stubbed."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.inv = make_case(Path(tmp.name), "case-windows", ["windows"])
        self.ed = self.inv / "entities"
        self.old = {"incident_report.html": _report(88)}
        for name in ("incident_report.md", "incident_events.xlsx", "incident_facts.json", "credentials_found.json"):
            self.old[name] = f"old {name}"
            (self.ed / name).write_text(self.old[name], encoding="utf-8")

    def folder(self):
        """Where a reader finds the published set: the pointer's generation, else the flat files of an older case."""
        ptr = self.ed / "report" / "current.json"
        if ptr.is_file():
            return self.ed / "report" / json.loads(ptr.read_text(encoding="utf-8"))["gen"]
        return self.ed

    def published(self):
        from voyager import rebuild
        f = self.folder()
        return {n: (f / n).read_text(encoding="utf-8") for n in rebuild.PUBLISHED if (f / n).exists()}

    def generations(self):
        r = self.ed / "report"
        return sorted(p.name for p in r.iterdir() if p.is_dir()) if r.is_dir() else []

    def analysis(self, workbook_fails=False):
        """The analyzer's stages stubbed, its own writing real; run through `python -m voyager.analyzers.run`."""
        from voyager import rebuild
        from voyager.analyzers import run as arun
        from voyager.analyzers.incident import workspace
        res = {"logons": {"analysis": {"logons": 0}}}
        model = {"steps": [], "indicators": [], "episodes": {"all": [], "start": None},
                 "creds": [{"n": "K1", "value": "Example-Pass-1", "verdict": "clear", "shape": "mixed",
                            "account": "jdoe", "fields": []}],
                 "cred_seeds": ["Example-Pass-1"]}

        def workbook(path, *a, **kw):
            if workbook_fails:
                raise OSError(28, "no space left on device (example)")
            Path(path).write_text("new workbook", encoding="utf-8")

        def facts(out, *a):
            (Path(out) / "incident_facts.json").write_text("new facts", encoding="utf-8")

        def save(ed, res, model, render, **kw):
            render()
            return 7, {}

        def run_step(argv, check=True):
            arun.main(argv[argv.index("voyager.analyzers.run") + 1:])

        stack = ExitStack()
        self.addCleanup(stack.close)
        for target, name, value in (
                (incident, "prepare", lambda ed, **kw: (res, model, [], ([], []))),
                (incident, "render_html", lambda title, res, model: _report(91).replace(
                    "<body>", "<body><p>Example-Pass-1</p>").replace("</body>", "<script></script></body>")),
                (incident, "markdown", lambda title, res, model: "new markdown Example-Pass-1"),
                (incident, "write_workbook", workbook), (incident, "write_facts", facts),
                (workspace, "save", save), (workspace, "mark_workbook", lambda *a: None),
                (workspace, "read", lambda ed: {"episodes": [{"key": "e1"}]}),
                (rebuild.subprocess, "run", run_step)):
            stack.enter_context(mock.patch.object(target, name, value))

    def test_a_late_failure_keeps_the_whole_published_set(self):
        from voyager import rebuild
        self.analysis(workbook_fails=True)
        with self.assertRaises(OSError):
            rebuild.replace_report(self.inv)
        self.assertEqual(self.published(), self.old)

    def test_a_finished_report_replaces_the_whole_set_at_once(self):
        from voyager import rebuild
        self.analysis()
        self.assertEqual(rebuild.replace_report(self.inv), {"e1"})
        got = self.published()
        self.assertEqual(sorted(got), sorted(rebuild.PUBLISHED))
        self.assertTrue(all(got[n] != self.old[n] for n in self.old))
        self.assertEqual(json.loads(got["explicit_accounts.json"]), [])
        self.assertEqual(json.loads(got["credentials_found.json"])[0]["ref"], "K1")
        # its labels come from the set it publishes, never the old one
        self.assertIn("password of jdoe (K1)", got["incident_report.html"])
        self.assertNotIn("Example-Pass-1", got["incident_report.md"])
        self.assertEqual(sorted(p.name for p in self.ed.iterdir() if p.name.startswith(".")), [])
        # published through the pointer: the older flat files are gone, one generation is left
        self.assertNotEqual(self.folder(), self.ed)
        self.assertFalse([n for n in rebuild.PUBLISHED if (self.ed / n).exists()])
        self.assertEqual(self.generations(), [self.folder().name])

    def test_the_switch_is_one_pointer_replace_and_a_failed_one_keeps_the_old_set(self):
        """A1: the new set fully written, the switch itself failing: the old set is still read whole, never a mix."""
        import os
        from voyager import rebuild
        self.analysis()
        real = os.replace

        def pointer_fails(src, dst):
            if Path(dst).name == "current.json":
                raise OSError(28, "no space left on device (example)")
            return real(src, dst)

        with mock.patch.object(os, "replace", pointer_fails), self.assertRaises(OSError):
            rebuild.replace_report(self.inv)
        self.assertEqual(self.published(), self.old)
        # the retry publishes; the failed attempt's generation is cleared, only the published one is left
        self.assertEqual(rebuild.replace_report(self.inv), {"e1"})
        self.assertEqual(sorted(self.published()), sorted(rebuild.PUBLISHED))
        self.assertEqual(self.generations(), [self.folder().name])

    def publish(self, text):
        from voyager import published
        g = published.begin(self.ed)
        for n in published.NAMES:
            (g / n).write_text(f"{text} {n}", encoding="utf-8")
        published.commit(self.ed, g)
        return g

    def whole(self, g):
        from voyager import published
        return all((g / n).is_file() for n in published.NAMES)

    def test_a_pointer_that_cannot_be_read_never_clears_a_generation(self):
        """A1 (#109): a reader holding current.json (or any read failure) makes the published generation unknown,
        not absent: nothing is cleared, before a run or after its commit; the generation just published is kept."""
        from voyager import published
        g = self.publish("one")
        real = Path.read_text

        def held(p, *a, **kw):
            if p.name == published.POINTER:
                raise PermissionError(13, "in use by another process (example)")
            return real(p, *a, **kw)
        with mock.patch.object(Path, "read_text", held):
            g2 = published.begin(self.ed)          # the next run starts while the pointer is held
        self.assertTrue(self.whole(g))
        self.assertEqual(published.current(self.ed), g)
        for n in published.NAMES:
            (g2 / n).write_text(f"two {n}", encoding="utf-8")
        with mock.patch.object(Path, "read_text", held):
            published.commit(self.ed, g2)          # published; its cleanup cannot read the pointer back
        self.assertEqual(published.current(self.ed), g2)
        self.assertTrue(self.whole(g2) and self.whole(g))
        published.sweep(self.ed)                   # readable again: the older generation goes
        self.assertTrue(self.whole(g2))
        self.assertFalse(g.exists())

    def test_a_pointer_held_open_exclusively_keeps_the_published_set(self):
        """A1 (#109), the Auditor's probe: current.json open with share mode 0 while the next run begins."""
        try:
            import _winapi
        except ImportError:
            self.skipTest("Windows share modes")
        from voyager import published
        g = self.publish("one")
        h = _winapi.CreateFile(str(self.ed / published.DIR / published.POINTER), _winapi.GENERIC_READ, 0, 0,
                               _winapi.OPEN_EXISTING, 0, 0)
        try:
            published.begin(self.ed)
        finally:
            _winapi.CloseHandle(h)
        self.assertTrue(self.whole(g))
        self.assertEqual(published.current(self.ed), g)

    def test_an_unknown_file_in_an_old_generation_is_kept(self):
        """A4 (#113): only the report's own files are cleared from a generation that is not published."""
        orphan = self.ed / "report" / "g20200101000000-0badc0de"
        orphan.mkdir(parents=True)
        (orphan / "incident_report.html").write_text("cut short", encoding="utf-8")
        (orphan / "unknown.txt").write_text("not ours", encoding="utf-8")
        from voyager import rebuild
        self.analysis()
        rebuild.replace_report(self.inv)
        self.assertFalse((orphan / "incident_report.html").exists())
        self.assertEqual((orphan / "unknown.txt").read_text(encoding="utf-8"), "not ours")

    def test_a_folder_not_made_for_this_report_is_refused_before_anything_changes(self):
        """A4 (#113): a generation name already taken, or a report folder that is not a plain folder, stops the
        report before it writes or removes anything."""
        from voyager import rebuild
        self.analysis()
        taken = self.ed / "report" / "g20200101000000-0badc0de"
        taken.mkdir(parents=True)
        (taken / "incident_report.html").write_text("theirs", encoding="utf-8")
        (taken / "unknown.txt").write_text("not ours", encoding="utf-8")
        with mock.patch("voyager.published.new_name", return_value=taken.name), self.assertRaises(FileExistsError):
            rebuild.replace_report(self.inv)
        self.assertEqual((taken / "incident_report.html").read_text(encoding="utf-8"), "theirs")
        self.assertEqual((taken / "unknown.txt").read_text(encoding="utf-8"), "not ours")
        self.assertEqual(self.published(), self.old)

    def test_a_report_path_that_is_a_file_or_a_link_is_refused(self):
        from voyager import rebuild
        self.analysis()
        (self.ed / "report").write_text("not a folder", encoding="utf-8")
        with self.assertRaises(RuntimeError):
            rebuild.replace_report(self.inv)
        self.assertEqual((self.ed / "report").read_text(encoding="utf-8"), "not a folder")
        self.assertEqual(self.published(), self.old)
        (self.ed / "report").unlink()
        try:
            import _winapi
        except ImportError:
            return
        elsewhere = self.inv / "elsewhere"
        elsewhere.mkdir()
        _winapi.CreateJunction(str(elsewhere), str(self.ed / "report"))
        with self.assertRaises(RuntimeError):
            rebuild.replace_report(self.inv)
        self.assertEqual(list(elsewhere.iterdir()), [])
        self.assertEqual(self.published(), self.old)
        os.rmdir(self.ed / "report")



class PublishedReportWhileRebuilding(unittest.TestCase):
    """#110: while a rebuild holds the case (running, stopped or failed part-way), the last published report and
    the status with its badge stay readable; nothing else of the case is."""

    def setUp(self):
        from flask import Flask
        from app.routes.workbench import workbench_bp
        from app.services import workbench as wb
        from voyager import jobrun, rebuild
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.inv = make_case(self.root, "case-windows", ["windows"])
        self.ed = self.inv / "entities"
        (self.ed / "incident_report.md").write_text("published markdown", encoding="utf-8")
        (self.ed / "incident_events.xlsx").write_text("workbook", encoding="utf-8")
        jd = self.inv / "jobs" / "rebuild-example"
        jd.mkdir(parents=True)
        jobrun.write(jd / "job.json", {"id": "rebuild-example", "kind": "rebuild", "status": "stopped",
                                       "error": "Stopped by the owner"})
        jobrun.write(self.inv / rebuild.MARK, {"job": "rebuild-example", "phase": "search"})
        report_scope.record_rebuild(self.inv, 91, "rebuild-example", "queued")
        p = mock.patch.object(wb.core, "INV_ROOT", self.root)
        p.start()
        self.addCleanup(p.stop)
        for name, value in (("REPORT_VERSION", 91), ("REPORT_SCOPE", KERBEROS)):
            p = mock.patch.object(incident, name, value)
            p.start()
            self.addCleanup(p.stop)
        app = Flask(__name__)
        app.register_blueprint(workbench_bp)
        self.client = app.test_client()

    def test_the_published_report_is_served(self):
        r = self.client.get("/inv/case-windows/files/entities/incident_report.html")
        self.assertEqual((r.status_code, r.get_data(as_text=True)), (200, _report(88)))
        r = self.client.get("/inv/case-windows/files/entities/incident_report.md")
        self.assertEqual((r.status_code, r.get_data(as_text=True)), (200, "published markdown"))
        self.assertEqual(self.client.get("/inv/case-windows/files/entities/incident_events.xlsx").status_code, 409)
        self.assertEqual(self.client.get("/inv/case-windows/files/entities/case.json").status_code, 409)

    def test_the_published_generation_is_served_never_an_older_flat_file(self):
        gen = self.ed / "report" / "g20261201000000-0000abcd"
        gen.mkdir(parents=True)
        (gen / "incident_report.html").write_text(_report(91), encoding="utf-8")
        (self.ed / "report" / "current.json").write_text(json.dumps({"gen": gen.name}), encoding="utf-8")
        r = self.client.get("/inv/case-windows/files/entities/incident_report.html")
        self.assertEqual((r.status_code, r.get_data(as_text=True)), (200, _report(91)))
        # the generation has no Markdown: the flat one of the set before is not served as this one's
        self.assertEqual(self.client.get("/inv/case-windows/files/entities/incident_report.md").status_code, 404)

    def test_the_overview_keeps_the_report_link_and_never_the_workbook(self):
        r = self.client.get("/api/inv/case-windows")
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.json["rebuilding"])
        self.assertEqual(r.json["report"], "entities/incident_report.html")
        self.assertFalse(r.json.get("workbook"))

    def test_the_status_and_its_badge_are_served_without_the_stores(self):
        from voyager import storage_compact
        with mock.patch.object(storage_compact, "inspect_investigation", side_effect=AssertionError("measured")), \
                mock.patch.object(report_scope, "facts", side_effect=AssertionError("read the mapper")):
            r = self.client.get("/api/inv/case-windows/storage?summary=1")
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.json["busy"])
        badge = r.json["report_status"]["rebuild"]
        self.assertEqual((badge["version"], badge["job"], badge["state"]), (91, "rebuild-example", "stopped"))
        self.assertEqual(self.client.get("/api/inv/case-windows/storage").status_code, 409)


def test_a_wrapped_record_is_stored_under_the_family_it_wraps_unless_bare_base64():
    """Why a bump reading wrapped records declares its families plus "unread": a data: or URL-wrapped record is
    stored under the family of the record it wraps; a bare-Base64 one gets no family, so only "unread" reaches it."""
    import base64
    from urllib.parse import quote

    from voyager import mapper_store
    plain = ("Dec 16 10:00:00 host1 sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; "
             "COMMAND=/bin/ls /root")
    b64 = base64.b64encode(plain.encode()).decode()
    terms = [("user", "alice")]
    fam = mapper_store.kind_family(plain, terms)[0]
    assert fam == "unix"
    assert mapper_store.kind_family("data:text/plain;base64," + b64, terms)[0] == fam
    assert mapper_store.kind_family(quote(plain, safe=""), terms)[0] == fam
    assert mapper_store.kind_family(b64, terms) is None


def test_report_finishing_across_a_display_update_is_not_queued_again(tmp_path):
    from app.services import workbench as wb
    from voyager import jobrun

    d = make_case(tmp_path, "case-upgrade", ["windows"], stored=90, unread=True)
    html = d / "entities" / "incident_report.html"
    with mock.patch.object(wb.core, "INV_ROOT", tmp_path), mock.patch.object(wb.jobs, "_spawn"), \
            mock.patch.object(incident, "REPORT_VERSION", 96):
        jid = wb.entities._report_job(d, meta={"report": 95})
        job = d / "jobs" / jid / "job.json"
        active = wb.report_status(d.name)
        html.write_text(_report(95), encoding="utf-8")
        jobrun.write(job, dict(jobrun.read(job), status="done"))
        for _ in range(2):
            assert wb.refresh_report(d.name, include_creds=False) is None
            assert wb.report_status(d.name)["current"]
        assert active["refresh_state"] == "active"
        assert wb.report_status(d.name)["auto_failed"] == 0
        html.write_text(_report(95)[:-10], encoding="utf-8")
        assert wb.refresh_report(d.name, include_creds=False)
        assert not wb.reports._report_current(make_case(tmp_path, "case-older", ["windows"], stored=94))


def test_case_counts_saved_command_gaps_without_a_new_report_header(tmp_path):
    from app.services import workbench as wb

    d = make_case(tmp_path, "case-saved", ["windows"], stored=95)
    rows = [{"command_gaps": [{"reason": "command evidence needs a rebuild of this investigation", "count": 17}]},
            {"commands": [{"how": "process launch; not confirmed: the data between the launch and this event "
                                  "needs a rebuild of this investigation"}]},
            {"command_gaps": [{"reason": "no process id", "count": 4}]}]
    path = d / "entities" / "workspace.json"
    path.write_text(json.dumps({"kerberos_analysis": {"explicit_targets": rows}}), encoding="utf-8")
    with mock.patch.object(wb.core, "INV_ROOT", tmp_path):
        wb.suggested_entities(d)
        assert wb.get_investigation(d.name)["entities"]["command_gap_groups"] == 3
        path.write_text("{}", encoding="utf-8")
        wb.suggested_entities(d)
        assert not wb.get_investigation(d.name)["entities"]["command_gap_groups"]


def test_command_refresh_is_local_and_skips_unrelated_evidence(tmp_path):
    import contextlib
    from voyager import mapper_store
    from voyager.analyzers.base import OBS_TABLES
    ed = tmp_path / "entities"
    ed.mkdir()
    with contextlib.closing(sqlite3.connect(ed / "mapper.db")) as con:
        con.executescript(mapper_store.SCHEMA)
        for ddl in OBS_TABLES:
            con.execute(ddl)
        def skip():
            con.commit()
            return report_scope.skips(tmp_path, 108, 109, incident.REPORT_SCOPE)
        assert skip()
        for analyzer, kind, body, expected in (
                ("actions", "action", {"action": "4689"}, True),
                ("actions", "action", {"action": "4688", "fields": {"command_line": "example.exe"}}, False),
                ("linux", "audit_group", {"action": "openat"}, True),
                ("linux", "audit_group", {"action": "execve", "outcome": "success"}, False)):
            con.execute("DELETE FROM an_obs")
            con.execute("INSERT INTO an_obs(analyzer, kind, run, t, eid, ref, view, body) VALUES(?,?,?,?,?,?,?,?)",
                        (analyzer, kind, "run", 1, b"e", b"r", "raw", json.dumps(body)))
            assert skip() is expected, body
        assert not incident.REPORT_SCOPE[109].get("rebuild")


def test_every_shipped_bump_declares_a_valid_scope():
    """Each later bump adds its own entry; a missing one would silently rewrite every case."""
    assert incident.REPORT_VERSION in incident.REPORT_SCOPE
    assert incident.REPORT_SCOPE[89] == "all"       # 89 also changed the shared command masking
    assert incident.REPORT_SCOPE[90] == "all"       # wrapped records of any family
    for v, scope in incident.REPORT_SCOPE.items():
        assert scope == "all" or report_scope.valid(scope), v


def test_a_fresh_analysis_and_a_saved_one_read_the_same_command_gap_words():
    """A report written now and a saved v95/v96 row shown through the display-time translation (fix-report-repeat)
    say the same words, and neither tells the owner to rebuild."""
    from app.services.workbench import summaries
    from voyager.analyzers.incident import kerberos
    saved = {"kerberos_analysis": {"explicit_targets": [{
        "command_gaps": [{"reason": "command evidence needs a rebuild of this investigation", "count": 1}],
        "commands": [{"how": "process launch; not confirmed: the data between the launch and this event needs a "
                             "rebuild of this investigation"}]}]}}
    assert summaries.command_history(saved) == 1
    row = saved["kerberos_analysis"]["explicit_targets"][0]
    assert row["command_gaps"][0]["reason"] == kerberos.REBUILD
    assert row["commands"][0]["how"] == "process launch; not confirmed: " + kerberos.Q_REBUILD
    assert "rebuild" not in (kerberos.REBUILD + kerberos.Q_REBUILD).lower()


class AppAuditAndDirectoryTopUpScope(unittest.TestCase):
    """#201: v115 (app_audit) and v116 (directory) wire pre-module compatible pulls to additive scoped
    top-up without destructive rebuilds and without regenerating reports that cannot gain local inputs."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def _pre_module_case(self, slug, *, fam=None, action="", fields="{}", unread_raw=None, measured_for=()):
        d = make_case(self.root, slug, [], stored=114)
        with closing(sqlite3.connect(d / "entities" / "mapper.db")) as con, con:
            con.execute("CREATE TABLE sample_ev (id INTEGER PRIMARY KEY, h BLOB UNIQUE, t REAL, raw TEXT)")
            con.execute("CREATE TABLE pull_window (run TEXT, n INTEGER, earliest REAL, latest REAL, rows INTEGER)")
            con.execute("CREATE TABLE an_win (analyzer TEXT, run TEXT, n INTEGER, ver INTEGER)")
            con.execute("CREATE TABLE an_obs (analyzer TEXT, kind TEXT, run TEXT, t REAL, eid BLOB, ref BLOB, "
                        "view TEXT, principal TEXT, session TEXT, request TEXT, object TEXT, cites INTEGER, body TEXT)")
            con.execute("DELETE FROM window_parsers")
            run = "groups/g1/raw/p1"
            con.execute("INSERT INTO window_parsers VALUES (?, 1, '{}', 1730000000)", (run,))
            con.execute("INSERT INTO pull_window VALUES (?, 1, 1730000000, 1730003600, 10)", (run,))
            if fam:
                con.execute("INSERT INTO kind VALUES (?, 't', 'k1', 5, 1730000000, 1730000100, 1)", (run,))
                con.execute("INSERT INTO kind_fam VALUES (?, 't', 'k1', ?, '', ?, ?)", (run, fam, action, fields))
            if unread_raw is not None:
                con.execute("INSERT INTO sample_ev VALUES (2, X'01', 1730000000, ?)", (unread_raw,))
                con.execute("INSERT INTO kind VALUES (?, 't', 'u1', 5, 1730000000, 1730000100, 2)", (run,))
            for mod_name in measured_for:
                con.execute("INSERT INTO an_win VALUES (?, ?, 1, 1)", (mod_name, run))
        return d

    def test_issue_201_scopes_registered_for_additive_topup_no_destructive_rebuild(self):
        from app.services.workbench import topups
        from voyager import topup

        for ver, name in ((115, "app_audit"), (116, "directory"), (117, "mail"), (118, "firewall")):
            s = incident.REPORT_SCOPE[ver]
            self.assertTrue(report_scope.valid(s), (ver, s))
            self.assertEqual((s.get("rebuild"), s.get("analyzer")), (True, name))
            self.assertIn(name, topups._typed())

        # Compatible pre-module app case (already-parsed app audit) & newly-readable unread ECS case
        c_app = self._pre_module_case(
            "app-old", fam="app", action="config.update",
            fields=json.dumps({"action": "config.update", "user": "alice@example.net", "outcome": "success"}),
        )
        c_unread_ecs = self._pre_module_case(
            "app-unread-ecs",
            unread_raw=json.dumps({
                "@timestamp": "2026-12-21T09:00:00Z",
                "event": {"action": "config.update", "category": ["configuration"], "outcome": "success"},
                "user": {"name": "alice@example.net"},
                "resource": {"name": "policy-one"},
            }),
        )
        # Compatible pre-module directory case
        c_dir = self._pre_module_case("dir-old", fam="directory", action="SRCH")
        # Already measured cases -> MUST NOT top up
        c_app_done = self._pre_module_case(
            "app-done", fam="app", action="config.update",
            fields=json.dumps({"action": "config.update", "user": "alice@example.net", "outcome": "success"}),
            measured_for=("app_audit",),
        )
        c_dir_done = self._pre_module_case("dir-done", fam="directory", action="SRCH", measured_for=("directory",))
        # Unrelated cases -> MUST NOT top up (mail, unrelated unread, passive directory snapshot)
        c_mail = self._pre_module_case("mail-only", fam="mail", action="SEND")
        c_unread_other = self._pre_module_case("unread-other", unread_raw="proprietary-heartbeat status=ok")
        c_dir_sync = self._pre_module_case("dir-sync", fam="directory", action="object sync")

        self.assertEqual(topup.applicability(c_app, "app_audit"), (True, True))
        self.assertEqual(topup.applicability(c_unread_ecs, "app_audit"), (True, True))
        self.assertEqual(topup.applicability(c_dir, "directory"), (True, True))
        self.assertTrue(topup.plan(c_app / "entities", ["app_audit"]))
        self.assertTrue(topup.plan(c_unread_ecs / "entities", ["app_audit"]))
        self.assertTrue(topup.plan(c_dir / "entities", ["directory"]))

        self.assertEqual(topup.applicability(c_app_done, "app_audit"), (True, False))
        self.assertEqual(topup.applicability(c_dir_done, "directory"), (True, False))
        self.assertEqual(topup.plan(c_app_done / "entities", ["app_audit"]), {})
        self.assertEqual(topup.plan(c_dir_done / "entities", ["directory"]), {})

        # Compatible pre-module firewall case vs DNS-only network case vs measured firewall case
        c_fw = self._pre_module_case(
            "fw-old", fam="network",
            fields=json.dumps({"src_ip": "10.0.0.5", "dest_ip": "198.51.100.10", "action": "deny", "dest_port": "443"}),
        )
        c_fw_done = self._pre_module_case(
            "fw-done", fam="network",
            fields=json.dumps({"src_ip": "10.0.0.5", "dest_ip": "198.51.100.10", "action": "deny", "dest_port": "443"}),
            measured_for=("firewall",),
        )
        c_dns_only = self._pre_module_case(
            "dns-only", fam="network",
            fields=json.dumps({"src_ip": "10.0.0.5", "dest_ip": "10.0.0.53", "dns_type": "A", "domain": "example.org"}),
        )
        self.assertEqual(topup.applicability(c_fw, "firewall"), (True, True))
        self.assertTrue(topup.plan(c_fw / "entities", ["firewall"]))
        self.assertEqual(topup.applicability(c_fw_done, "firewall"), (True, False))
        self.assertEqual(topup.plan(c_fw_done / "entities", ["firewall"]), {})
        self.assertEqual(topup.applicability(c_dns_only, "firewall"), (False, False))
        self.assertEqual(topup.applicability(c_mail, "firewall"), (False, False))

        self.assertEqual(topup.applicability(c_mail, "app_audit"), (False, False))
        self.assertEqual(topup.applicability(c_mail, "directory"), (False, False))
        self.assertEqual(topup.applicability(c_mail, "mail"), (True, True))
        self.assertTrue(topup.plan(c_mail / "entities", ["mail"]))
        self.assertEqual(topup.applicability(c_dir, "mail"), (False, False))
        c_mail_done = self._pre_module_case("mail-done", fam="mail", action="SEND", measured_for=("mail",))
        self.assertEqual(topup.applicability(c_mail_done, "mail"), (True, False))
        self.assertEqual(topup.plan(c_mail_done / "entities", ["mail"]), {})
        self.assertEqual(topup.applicability(c_unread_other, "app_audit"), (False, False))
        self.assertEqual(topup.applicability(c_dir_sync, "directory"), (False, False))

        # No destructive rebuild is ever flagged for typed top-up modules
        for c in (c_app, c_unread_ecs, c_dir, c_mail, c_fw):
            report_scope.flag_rebuild(c, 118, incident.REPORT_SCOPE)
            self.assertEqual(report_scope.rebuilds(c), {}, c.name)
            # Without stored an_obs inputs yet, local regeneration must NOT run for nothing
            self.assertTrue(report_scope.skips(c, 114, 118, incident.REPORT_SCOPE), c.name)

        # Once stored an_obs rows exist (e.g. after top-up or fresh pull), regeneration applies
        with closing(sqlite3.connect(c_dir / "entities" / "mapper.db")) as con, con:
            con.execute(
                "INSERT INTO an_obs VALUES ('directory','dir_search','groups/g1/raw/p1',1,X'01',X'02','raw',NULL,NULL,NULL,NULL,0,'{}')"
            )
        (c_dir / "entities" / report_scope.MARKER).unlink(missing_ok=True)
        self.assertFalse(report_scope.skips(c_dir, 114, 118, incident.REPORT_SCOPE))
        with closing(sqlite3.connect(c_mail / "entities" / "mapper.db")) as con, con:
            con.execute(
                "INSERT INTO an_obs VALUES ('mail','mail_delivery','groups/g1/raw/p1',1,X'01',X'02','raw',NULL,NULL,NULL,NULL,0,'{}')"
            )
        (c_mail / "entities" / report_scope.MARKER).unlink(missing_ok=True)
        self.assertFalse(report_scope.skips(c_mail, 116, 118, incident.REPORT_SCOPE))
        with closing(sqlite3.connect(c_fw / "entities" / "mapper.db")) as con, con:
            con.execute(
                "INSERT INTO an_obs VALUES ('firewall','fw_alert','groups/g1/raw/p1',1,X'01',X'02','raw',NULL,NULL,NULL,NULL,0,'{}')"
            )
        (c_fw / "entities" / report_scope.MARKER).unlink(missing_ok=True)
        self.assertFalse(report_scope.skips(c_fw, 117, 118, incident.REPORT_SCOPE))

        # #229: complete v117 mail-only report with stored mail an_obs MUST regenerate at 117->118 without refetching mail
        # or broadening firewall selection, while an unrelated v117 store stays current!
        c_mail_v117 = self._pre_module_case("mail-v117", fam="mail", action="SEND", measured_for=("mail",))
        with closing(sqlite3.connect(c_mail_v117 / "entities" / "mapper.db")) as con, con:
            con.execute(
                "INSERT INTO an_obs VALUES ('mail','mail_delivery','groups/g1/raw/p1',1,X'01',X'02','raw',NULL,NULL,NULL,NULL,0,'{}')"
            )
        self.assertFalse(report_scope.skips(c_mail_v117, 117, 118, incident.REPORT_SCOPE))
        self.assertEqual(topup.applicability(c_mail_v117, "mail"), (True, False))
        self.assertEqual(topup.applicability(c_mail_v117, "firewall"), (False, False))
        c_unrel_v117 = self._pre_module_case("unrel-v117", fam="directory", action="SRCH", measured_for=("directory",))
        with closing(sqlite3.connect(c_unrel_v117 / "entities" / "mapper.db")) as con, con:
            con.execute(
                "INSERT INTO an_obs VALUES ('directory','dir_search','groups/g1/raw/p1',1,X'01',X'02','raw',NULL,NULL,NULL,NULL,0,'{}')"
            )
        self.assertTrue(report_scope.skips(c_unrel_v117, 117, 118, incident.REPORT_SCOPE))

    def test_r2_issue_216_topup_state_skips_measured_and_caches_compatibility(self):
        from app.services.workbench import topups
        from voyager import topup
        from voyager.analyzers.app_audit import ANALYZER as app_audit_mod

        # 1) Fully measured app case: topup_state must short-circuit via cheap window/gap check with ZERO
        #    compatible_in_store calls!
        c_done = self._pre_module_case(
            "app-measured-r2", fam="app", action="config.update",
            fields=json.dumps({"action": "config.update", "user": "alice@example.net", "outcome": "success"}),
            measured_for=("app_audit",),
        )
        with mock.patch.object(app_audit_mod, "compatible_in_store", wraps=app_audit_mod.compatible_in_store) as spy:
            st = topups.topup_state(c_done)
        self.assertEqual([s for s in st if s["analyzer"] == "app_audit"], [])
        self.assertEqual(spy.call_count, 0, f"measured case called compatible_in_store {spy.call_count} times")

        # 2) Unmeasured app case: repeated applicability checks on unchanged store reuse cached result (only 1 call)
        c_old = self._pre_module_case(
            "app-unmeasured-r2", fam="app", action="config.update",
            fields=json.dumps({"action": "config.update", "user": "alice@example.net", "outcome": "success"}),
        )
        with mock.patch.object(app_audit_mod, "compatible_in_store", wraps=app_audit_mod.compatible_in_store) as spy:
            self.assertEqual(topup.applicability(c_old, "app_audit"), (True, True))
            self.assertEqual(topup.applicability(c_old, "app_audit"), (True, True))
            self.assertEqual(topup.applicability(c_old, "app_audit"), (True, True))
        self.assertEqual(spy.call_count, 1, f"expected 1 cached compatible_in_store call, got {spy.call_count}")
