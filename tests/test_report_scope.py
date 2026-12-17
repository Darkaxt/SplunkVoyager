"""A report-format bump regenerates only the investigations it applies to (owner): those holding records a family
the bump changed reads (mapper.db kind_fam), or network runs when it changed their analysis. A case out of scope
keeps its report, opens as current and is marked checked; the mark lapses when its evidence or parser state
changes. Unknown facts or a version with no declared scope regenerate as before. Invented data only."""
import json
import sqlite3
import tempfile
import unittest
from contextlib import ExitStack, closing
from pathlib import Path
from unittest import mock

from voyager import families, report_scope
from voyager.analyzers import incident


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


def test_every_shipped_bump_declares_a_valid_scope():
    """Each later bump adds its own entry; a missing one would silently rewrite every case."""
    assert incident.REPORT_VERSION in incident.REPORT_SCOPE
    for v, scope in incident.REPORT_SCOPE.items():
        assert scope == "all" or report_scope.valid(scope), v
