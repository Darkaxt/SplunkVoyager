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


class RebuildPublishesOneSet(unittest.TestCase):
    """#109: the rebuilt report is written beside the published one and swapped in as one set once all of it is
    written; a late failure or a Stop leaves the published set as it was. The real analyzer entry point runs
    in-process; only the analysis itself is stubbed."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.inv = make_case(Path(tmp.name), "case-windows", ["windows"])
        self.ed = self.inv / "entities"
        self.old = {"incident_report.html": _report(88)}
        for name in ("incident_report.md", "incident_events.xlsx", "incident_facts.json", "credentials_found.json"):
            self.old[name] = f"old {name}"
            (self.ed / name).write_text(self.old[name], encoding="utf-8")

    def published(self):
        from voyager import rebuild
        return {n: (self.ed / n).read_text(encoding="utf-8") for n in rebuild.PUBLISHED if (self.ed / n).exists()}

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
        self.assertTrue(all(got[n] != self.old[n] for n in got))
        self.assertEqual(json.loads(got["credentials_found.json"])[0]["ref"], "K1")
        # its labels come from the set it publishes, never the old one
        self.assertIn("password of jdoe (K1)", got["incident_report.html"])
        self.assertNotIn("Example-Pass-1", got["incident_report.md"])
        self.assertEqual(sorted(p.name for p in self.ed.iterdir() if p.name.startswith(".")), [])

    def test_a_swap_interrupted_between_files_is_finished_by_the_retry(self):
        from voyager import rebuild
        self.analysis()
        names, keys = rebuild.stage_report(self.inv)
        self.assertEqual(keys, {"e1"})
        self.assertEqual(self.published(), self.old)                    # staged, nothing published yet
        real, calls = rebuild._swap, []

        def stopped(src, dst):
            calls.append(dst.name)
            if len(calls) == 2:
                raise KeyboardInterrupt
            real(src, dst)

        with mock.patch.object(rebuild, "_swap", stopped), self.assertRaises(KeyboardInterrupt):
            rebuild.publish(self.inv, names)
        rebuild.publish(self.inv, names)
        got = self.published()
        self.assertEqual(sorted(got), sorted(rebuild.PUBLISHED))
        self.assertTrue(all(got[n] != self.old[n] for n in got))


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


def test_every_shipped_bump_declares_a_valid_scope():
    """Each later bump adds its own entry; a missing one would silently rewrite every case."""
    assert incident.REPORT_VERSION in incident.REPORT_SCOPE
    assert incident.REPORT_SCOPE[89] == "all"       # 89 also changed the shared command masking
    assert incident.REPORT_SCOPE[90] == "all"       # wrapped records of any family
    for v, scope in incident.REPORT_SCOPE.items():
        assert scope == "all" or report_scope.valid(scope), v
