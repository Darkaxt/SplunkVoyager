"""Auto top-up, round 3 (the Auditor's ruling): one unit is a pull and a module, read again all or nothing.

The pull's committed windows are exported once into a replay of their own (outside SQLite), then read locally in ONE
transaction per module through the ordinary window hooks; the module's rows of that pull are replaced only when the
replay holds every record and every observation the pull held and no input held unread is left unconfirmed.
Anything else rolls back and the pull is "not updated" (an_gap), never a verified zero. Invented events only
(example hosts, 192.0.2.x)."""
import base64
import json
import shutil
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))
from test_analyzer_interface import T0, Typed  # noqa: E402

from voyager import analyzers, mapper_store  # noqa: E402

W1 = {"n": 1, "earliest": int(T0 - 3600), "latest": int(T0 + 3600)}
W2 = {"n": 2, "earliest": int(T0 + 3600), "latest": int(T0 + 7200)}
META = {"index": "main", "sourcetype": "corp:sec"}
HELD = {"an_obs": "SELECT rowid, * FROM an_obs ORDER BY rowid",
        "an_evidence": "SELECT * FROM an_evidence ORDER BY eid",
        "an_cov": "SELECT * FROM an_cov ORDER BY analyzer, run, family, event_type, view",
        "an_win": "SELECT * FROM an_win ORDER BY analyzer, run, n"}
GRAPH = ("pt", "pt_bin", "seen", "kind", "kind_bin", "ent", "window_parsers", "pull_window", "run_parsers",
         "mapper_meta")
OBS = "SELECT kind, t, eid, ref, view, principal, session, request, object, cites, body FROM an_obs ORDER BY t, body"


def logon(user, t):
    raw = json.dumps({"winlog": {"event_id": 4624, "computer_name": "dc.example.net",
                                 "event_data": {"TargetUserName": user, "IpAddress": "192.0.2.10", "LogonType": "3"}}})
    return {"_time": t, "host": "collector01.example", "sourcetype": "corp:sec", "index": "main", "_raw": raw}


class _Store(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        self.ed = Path(tmp) / "entities"
        self.folder = self.ed / "seeds" / "01_k" / "raw" / "a"
        self.folder.mkdir(parents=True, exist_ok=True)
        self.typed = Typed()

    @property
    def rid(self):
        return mapper_store.run_of(self.ed, self.folder)

    def install(self, *plugins):
        return mock.patch.object(analyzers, "installed", return_value={a.name: a for a in plugins})

    def window(self, w, events, records=None, meta=META):
        sink = mapper_store.RawSink(self.ed, self.folder, meta)
        try:
            sink.begin(w)
            sink.rows(events)
            sink.commit(w, len(events) if records is None else records)
        finally:
            sink.close()

    def unit(self, name, *windows, still=None, meta=META):
        return mapper_store.topup_unit(self.ed, self.folder, meta, name,
                                       [(w, [list(evs)]) for w, evs in windows], still=still)

    def q(self, sql, *args):
        con = sqlite3.connect(self.ed / "mapper.db")
        try:
            return con.execute(sql, args).fetchall()
        finally:
            con.close()

    def x(self, *sql):
        con = sqlite3.connect(self.ed / "mapper.db")
        with con:
            for s in sql:
                con.execute(s)
        con.close()

    def held(self):
        return {t: self.q(s) for t, s in HELD.items()}

    def graph(self):
        return {t: sorted(map(repr, self.q(f"SELECT * FROM {t}"))) for t in GRAPH}

    def gaps(self):
        return self.q("SELECT analyzer, run, reason FROM an_gap ORDER BY analyzer, run")

    def seen(self):
        return self.typed.coverage(self.ed)["eligible"]

    def kept(self, a=None):
        return sorted(o["body"]["fields"].get("target_account") for o in (a or self.typed).observations(self.ed))


class TopUpUnit(_Store):
    """R1/R2/R3: the unit through the ordinary hooks, in one transaction, swapped or rolled back whole."""

    def test_a_unit_reads_the_pull_for_its_module_only_and_stamps_every_window(self):
        """R1: graph, manifest records, parser history and every other module's rows stay as they are."""
        other = Typed("other_t")
        a, b, c = logon("alice", T0), logon("bob", T0 + 60), logon("carol", T0 + 4000)
        with self.install(self.typed, other):
            self.window(W1, [a, b])
            self.window(W2, [c])
        before, others = self.graph(), self.q("SELECT rowid, * FROM an_obs WHERE analyzer = 'other_t' ORDER BY rowid")
        with self.install(self.typed, other), mock.patch.object(Typed, "selection_version", 2):
            self.assertEqual(self.unit("typed_t", (W1, [a, b]), (W2, [c])), ("committed", None))
        self.assertEqual(self.graph(), before)
        self.assertEqual(self.q("SELECT rowid, * FROM an_obs WHERE analyzer = 'other_t' ORDER BY rowid"), others)
        self.assertEqual(self.q("SELECT analyzer, n, ver FROM an_win ORDER BY analyzer, n"),
                         [("other_t", 1, 1), ("other_t", 2, 1), ("typed_t", 1, 2), ("typed_t", 2, 2)])
        self.assertEqual((self.seen(), self.kept()), (3, ["alice", "bob", "carol"]))
        self.assertEqual(self.q("SELECT count(*) FROM an_obs WHERE analyzer = 'typed_t'"), [(3,)])   # never doubled
        self.assertEqual(self.q("SELECT count(*) FROM an_evidence"), [(3,)])
        self.assertEqual(self.gaps(), [])

    def test_a_held_observation_not_found_again_rolls_the_unit_back(self):
        """R2: another set of the same size is not what was held; nothing of the replay is kept (Risk 2)."""
        with self.install(self.typed):
            self.window(W1, [logon("alice", T0), logon("bob", T0 + 60)])
        held = self.held()
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            got = self.unit("typed_t", (W1, [logon("bob", T0 + 60), logon("carol", T0 + 120)]))
        self.assertEqual(got, ("not updated", "1 observation(s) held were not found again"))
        self.assertEqual(self.held(), held)
        self.assertEqual(self.gaps(), [("typed_t", self.rid, "1 observation(s) held were not found again")])

    def test_fewer_records_than_held_or_an_unknown_held_count_roll_back(self):
        a, b = logon("alice", T0), logon("bob", T0 + 60)
        with self.install(self.typed):
            self.window(W1, [a, b])
        held = self.held()
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            self.assertEqual(self.unit("typed_t", (W1, [b])),
                             ("not updated", "1 window(s) returned fewer records than they held"))
            self.assertEqual(self.held(), held)
            self.x("UPDATE pull_window SET records = NULL")              # missing is not zero
            self.assertEqual(self.unit("typed_t", (W1, [a, b])),
                             ("not updated", "a window's held record count is not known"))
        self.assertEqual(self.held(), held)

    def test_each_held_occurrence_needs_its_own_occurrence_again(self):
        a, b = logon("alice", T0), logon("bob", T0 + 60)
        with self.install(self.typed):
            self.window(W1, [a, a, b])
        held = self.held()
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            self.assertEqual(self.unit("typed_t", (W1, [a, b, b])),
                             ("not updated", "1 observation(s) held were not found again"))
        self.assertEqual(self.held(), held)

    def identical(self, same):
        a, b = logon("alice", T0), logon("bob", T0 + 60)
        twice = Twice(same=same)
        with self.install(twice):
            self.window(W1, [a, a, b])
        obs = self.q(OBS)
        with self.install(twice), mock.patch.object(Typed, "selection_version", 2):
            self.assertEqual(self.unit("typed_t", (W1, [a, a, b])), ("committed", None))
        self.assertEqual(len(obs), 6)
        self.assertEqual(self.q(OBS), obs)
        self.assertEqual(self.q("SELECT count(*) FROM an_evidence"), [(2,)])

    def test_an_identical_reading_commits_and_doubles_nothing(self):
        self.identical(False)

    def test_identical_children_of_one_event_commit_too(self):
        self.identical(True)

    def test_an_event_seen_only_now_is_kept_with_its_proof(self):
        a, d = logon("alice", T0), logon("dave", T0 + 300)
        with self.install(self.typed):
            self.window(W1, [a])
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            self.assertEqual(self.unit("typed_t", (W1, [a, d])), ("committed", None))
        self.assertEqual(self.kept(), ["alice", "dave"])
        self.assertEqual(self.q("SELECT count(*) FROM an_evidence WHERE t = ?", T0 + 300), [(1,)])

    def test_an_unread_input_not_confirmed_again_rolls_back(self):
        """A4: W1 held an event a family failed on (no observation), W2 carol. W1 read again returns an unrelated
        record of the same count and W2 matches: counts and identities pass, but the old error would vanish."""
        real = analyzers.base.reading_status

        def reading(e):
            if "BROKEN" in str(e.get("_raw")):
                raise RuntimeError("invented family failure")
            return real(e)
        broken, carol = logon("BROKEN", T0), logon("carol", T0 + 4000)
        with self.install(self.typed), mock.patch.object(analyzers.base, "reading_status", reading):
            self.window(W1, [broken])
            self.window(W2, [carol])
            held = self.held()
            with mock.patch.object(Typed, "selection_version", 2):
                self.assertEqual(self.unit("typed_t", (W1, [logon("dave", T0)]), (W2, [carol])),
                                 ("not updated", "previous unread inputs not confirmed"))
                self.assertEqual(self.held(), held)
                self.assertEqual(self.unit("typed_t", (W1, [broken]), (W2, [carol])), ("committed", None))
        self.assertEqual(self.q("SELECT view, n FROM an_cov WHERE view = 'error'"), [("error", 1)])
        self.assertEqual(self.gaps(), [])                       # a later swap clears the pull's gap

    def test_a_prior_failure_marker_is_kept_and_the_unit_refused(self):
        with self.install(Typed(fail_at=1)):
            self.window(W1, [logon("alice", T0)])
        held = self.held()
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            status, why = self.unit("typed_t", (W1, [logon("alice", T0)]))
        self.assertEqual((status, why), ("not updated", "it failed in this pull when it was made"))
        self.assertEqual(self.held(), held)
        self.assertIn(("typed_t", "", "", "failed", 1), [r[:1] + r[2:] for r in self.q("SELECT * FROM an_cov")])

    def test_a_hook_failure_rolls_back_only_its_own_module(self):
        """R1/R4: one module's failure never undoes another's unit."""
        a, b, c = logon("alice", T0), logon("bob", T0 + 60), logon("carol", T0 + 4000)
        with self.install(self.typed, Typed("other_t")):
            self.window(W1, [a, b])
            self.window(W2, [c])
        held = self.held()
        failing, other = Typed(fail_at=2), Typed("other_t")
        with self.install(failing, other), mock.patch.object(Typed, "selection_version", 2):
            self.assertEqual(self.unit("typed_t", (W1, [a, b]), (W2, [c])),
                             ("not updated", "it failed while reading them again"))
            self.assertEqual(self.held(), held)
            self.assertEqual(self.unit("other_t", (W1, [a, b]), (W2, [c])), ("committed", None))
        self.assertEqual(self.q("SELECT analyzer, ver FROM an_win WHERE n = 1 ORDER BY analyzer"),
                         [("other_t", 2), ("typed_t", 1)])
        self.assertEqual(self.gaps(), [("typed_t", self.rid, "it failed while reading them again")])
        self.assertFalse(self.q("SELECT 1 FROM an_cov WHERE view = 'failed'"))     # no failure marker either

    def test_a_crash_inside_the_unit_changes_nothing_and_writes_no_gap(self):
        a, b = logon("alice", T0), logon("bob", T0 + 60)
        with self.install(self.typed):
            self.window(W1, [a, b])
        held = self.held()

        def batches():
            yield [a]
            raise KeyboardInterrupt
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2), \
                self.assertRaises(KeyboardInterrupt):
            mapper_store.topup_unit(self.ed, self.folder, META, "typed_t", [(W1, batches())])
        self.assertEqual(self.held(), held)
        self.assertFalse(self.q("SELECT name FROM sqlite_master WHERE name = 'an_gap'") and self.gaps())

    def test_changed_windows_or_search_are_not_read(self):
        a, c = logon("alice", T0), logon("carol", T0 + 4000)
        with self.install(self.typed):
            self.window(W1, [a])
            self.window(W2, [c])
        held = self.held()
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            self.assertEqual(self.unit("typed_t", (W1, [a])),
                             ("not updated", "not read: the pull's windows changed"))
            self.assertEqual(self.unit("typed_t", (W1, [a]), (dict(W2, latest=W2["latest"] + 60), [c])),
                             ("not updated", "not read: the pull's windows changed"))
            self.assertEqual(self.unit("typed_t", (W1, [a]), (W2, [c]), still=lambda: False),
                             ("not updated", "not read: the pull's search changed"))
        self.assertEqual(self.held(), held)
        self.assertEqual(self.gaps(), [("typed_t", self.rid, "not read: the pull's search changed")])

    def test_an_unclosed_group_is_the_modules_own_coverage_as_in_a_first_pull(self):
        """A6 (#159): the replay runs the module's commit hook: the same finding, said incomplete, and incomplete
        coverage; no veto for an unclosed group alone."""
        from test_linux_module import EXECUTION, RECORDS, ev
        linux = analyzers.installed()["linux"]
        rows = [ev(RECORDS[name], dt=i) for i, name in enumerate(EXECUTION[:-1])]
        w = {"n": 1, "earliest": int(min(e["_time"] for e in rows) - 60),
             "latest": int(max(e["_time"] for e in rows) + 60)}
        meta = {"index": "main", "sourcetype": "corp:audit"}
        with self.install():
            self.window(w, rows, meta=meta)                         # held without the module
        with self.install(linux):
            self.assertEqual(self.unit("linux", (w, rows), meta=meta), ("committed", None))
            found = [f for f in linux.findings(self.ed) if f["rule"] == "linux.exec"]
            cov = linux.coverage(self.ed)
        self.assertEqual(len(found), 1)
        self.assertIn("incomplete", found[0]["detail"].lower())
        self.assertEqual(cov["status"], "incomplete")


class Twice(Typed):
    """Two observations of one kind from one event (one envelope, two children, the same event id)."""
    def __init__(self, same=False, **kw):
        super().__init__(**kw)
        self.same = same

    def observe(self, con, run, r):
        for child in (0, 1):
            self.keep(con, run, r, "seen", {"child": 0 if self.same else child,
                                            "user": r["fields"].get("target_account")}, cite=True)
        return True


class NotUpdatedCoverage(_Store):
    """R4: a pull not updated is incomplete with its reason, never a verified zero, whatever its stamps say."""

    def test_a_gap_is_incomplete_with_its_reason_and_keeps_the_old_stamps(self):
        with self.install(self.typed):
            self.window(W1, [logon("alice", T0)])
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            self.unit("typed_t", (W1, [logon("bob", T0)]))
            cov = self.typed.coverage(self.ed)
        self.assertEqual(cov["status"], "incomplete")
        self.assertIn("not updated in 1 pull(s): 1 observation(s) held were not found again; what they held is "
                      "kept", cov["reason"])
        self.assertEqual(self.q("SELECT ver FROM an_win"), [(1,)])
        self.assertEqual(self.kept(), ["alice"])

    def test_a_gap_beside_current_stamps_is_still_never_a_verified_zero(self):
        with self.install(self.typed):
            self.window(W1, [])
            self.x(f"INSERT INTO an_gap VALUES ('typed_t', '{self.rid}', 'not read: the pull''s search changed', "
                   "'2026-01-01T00:00:00')")
            cov = self.typed.coverage(self.ed)
        self.assertEqual(cov["status"], "incomplete")
        self.assertIn("not updated in 1 pull(s): not read: the pull's search changed", cov["reason"])


class ActionsV1(__import__("voyager.analyzers.actions", fromlist=["Actions"]).Actions):
    """The actions module as 81adf53 shipped it (selection 1): launches only, no command fingerprint."""
    selection_version = 1
    prefilter = r"4688|sysmon"
    consumes = {"windows": {"4688", "1"}}

    def observe(self, con, run, r):
        from voyager.analyzers.actions import FIELDS, MASKED
        from voyager.analyzers.incident import evidence
        f, act = r["fields"], r["event_type"]
        word = {"4688": "", "1": "sysmon"}.get(act) if r["family"] == "windows" else None
        if word is None or r["t"] is None:
            return False
        if word and word not in f"{f.get('channel') or ''} {f.get('provider') or ''}".lower():
            return False
        kept = {k: evidence.mask(str(f[k])) if k in MASKED else str(f[k])
                for k in FIELDS.get((r["family"], act), ()) if f.get(k) not in (None, "")}
        body = {"family": r["family"], "action": act, "fields": kept,
                "source": " · ".join(x for x in (r["idx"], r["st"]) if x)}
        if "computer" not in kept and r["host"]:
            body["host"] = r["host"]
        self.keep(con, run, r, "action", body)
        return True


def win(rec, encoded=False):
    _, t, host, raw, _ = rec
    if encoded:
        raw = "base64:" + base64.b64encode(raw.encode()).decode("ascii")
    return {"_time": T0 + t, "host": host, "sourcetype": "corp:win", "index": "main", "_raw": raw}


class ActionsV1ToV2(_Store):
    """Risk 1: genuine v1 launch bodies (no command_fp) are found again under v2, which adds only the fingerprint;
    the exact match goes first and no row is used twice. Any other rewrite stays "not updated"."""
    META = {"index": "main", "sourcetype": "corp:win"}

    def setUp(self):
        super().setUp()
        from test_kerberos import ExplicitTargetCommandTest as E
        self.E = E

    def held_v1(self, events):
        with self.install(ActionsV1()):
            self.window(W1, events, meta=self.META)

    def bodies(self):
        return [json.loads(b) for (b,) in self.q("SELECT body FROM an_obs WHERE analyzer = 'actions' ORDER BY t, "
                                                 "body")]

    def test_v1_launches_plain_encoded_blank_and_repeated_are_found_again_with_their_fingerprint(self):
        from voyager.analyzers.actions import Actions
        E = self.E
        launches = [win(E.launch(10, "runas /user:bob cmd.exe")), win(E.launch(10, "runas /user:bob cmd.exe")),
                    win(E.sysmon(20, "tool.exe --sync")), win(E.launch(30, "copy.exe a b"), encoded=True),
                    win(E.launch(40, ""))]
        self.held_v1(launches)
        v1 = self.bodies()
        self.assertEqual(len(v1), 5)
        self.assertFalse(any("command_fp" in b for b in v1))
        ends = [win(E.ended(50)), win(E.ended(55, sysmon=True))]
        with self.install(Actions()):
            self.assertEqual(self.unit("actions", (W1, launches + ends), meta=self.META), ("committed", None))
        v2 = [b for b in self.bodies() if b["action"] in ("4688", "1")]
        self.assertEqual([{k: v for k, v in b.items() if k != "command_fp"} for b in v2], v1)   # every v1 field
        self.assertEqual([bool(b.get("command_fp")) for b in v2], [True, True, True, True, False])  # blank: none
        self.assertEqual(len(self.bodies()), 7)                                         # the new ends kept
        self.assertEqual(self.q("SELECT ver FROM an_win WHERE analyzer = 'actions'"), [(2,)])

    def test_a_masked_equal_command_with_another_secret_is_not_the_one_held(self):
        from voyager.analyzers.actions import Actions
        E = self.E
        self.held_v1([win(E.launch(10, "tool.exe --password=alpha1"))])
        held = self.held()
        with self.install(Actions()):
            self.assertEqual(self.unit("actions", (W1, [win(E.launch(10, "tool.exe --password=bravo2"))]),
                                       meta=self.META),
                             ("not updated", "1 observation(s) held were not found again"))
        self.assertEqual(self.held(), held)

    def test_a_held_fingerprint_that_differs_is_never_relaxed(self):
        from voyager.analyzers.actions import Actions
        E = self.E
        ev = [win(E.launch(10, "runas /user:bob cmd.exe"))]
        with self.install(Actions()):
            self.window(W1, ev, meta=self.META)
        self.x("UPDATE an_key SET k = randomblob(32)", "UPDATE an_win SET ver = 1")
        held = self.held()
        with self.install(Actions()):
            self.assertEqual(self.unit("actions", (W1, ev), meta=self.META),
                             ("not updated", "1 observation(s) held were not found again"))
        self.assertEqual(self.held(), held)


class _Group(_Store):
    """A pull of a group search (groups/<gid>/raw/<pull>): what a top-up reads again."""
    def setUp(self):
        super().setUp()
        self.folder = self.ed / "groups" / "g1" / "raw" / "a"
        self.folder.mkdir(parents=True, exist_ok=True)


class TopUpPlanTest(_Group):
    def test_the_plan_names_each_pull_with_the_modules_it_lacks(self):
        from voyager import topup
        other = Typed("other_t")
        with self.install():
            self.window(W1, [logon("alice", T0)])           # read while the modules were not installed
        with self.install(self.typed, other):
            self.window(W2, [logon("carol", T0 + 4000)])
            self.assertEqual(topup.plan(self.ed, ["typed_t", "other_t"]), {self.rid: ["other_t", "typed_t"]})
            self.assertEqual(topup.windows(self.ed, [self.rid]), {self.rid: [1, 2]})

    def test_a_pull_not_updated_failed_or_of_a_single_value_search_is_not_planned(self):
        from voyager import topup
        with self.install():
            self.window(W1, [logon("alice", T0)])
        with self.install(self.typed):
            self.x(*analyzers.base.OBS_TABLES, f"INSERT INTO an_gap VALUES ('typed_t', '{self.rid}', 'why', NULL)")
            self.assertEqual(topup.plan(self.ed, ["typed_t"]), {})
            self.x("DELETE FROM an_gap", f"INSERT INTO an_cov VALUES ('typed_t', '{self.rid}', '', '', 'failed', 1)")
            self.assertEqual(topup.plan(self.ed, ["typed_t"]), {})
        self.folder = self.ed / "seeds" / "01_k" / "raw" / "a"
        self.folder.mkdir(parents=True, exist_ok=True)
        with self.install():
            self.window(W1, [logon("bob", T0)])
        with self.install(self.typed):
            self.assertEqual(topup.plan(self.ed, ["typed_t"]), {})


class TopUpLeftTest(_Group):
    """R7: what is left, each kind in its own unit: windows, earlier-version pulls, pulls not updated (with their
    reasons), records it could not read, pulls it failed in."""

    def test_nothing_is_left_once_every_window_is_measured(self):
        from voyager import topup
        with self.install(self.typed):
            self.window(W1, [logon("alice", T0)])
            self.assertEqual(topup.left(self.ed, ["typed_t"]),
                             {"windows": 0, "pulls": 0, "not_updated": 0, "unread": 0, "failed": 0})
        self.assertEqual(topup.left(self.ed / "missing", ["typed_t"])["windows"], 0)

    def test_what_is_left_is_counted_by_kind(self):
        from voyager import topup
        with self.install():
            self.window(W1, [logon("alice", T0)])
        g = self.rid
        self.folder = self.ed / "seeds" / "01_k" / "raw" / "a"
        self.folder.mkdir(parents=True, exist_ok=True)
        with self.install(self.typed):
            self.window(W1, [logon("bob", T0)])
            self.window(W2, [logon("carol", T0 + 4000)])
            self.x("INSERT INTO run_parsers VALUES ('groups/g1/raw/old', '{}', 0)",
                   f"INSERT INTO an_gap VALUES ('typed_t', '{g}', 'not read: the pull''s search changed', NULL)",
                   "INSERT INTO an_gap VALUES ('typed_t', 'groups/g1/raw/b', 'not read: the pull''s search changed', "
                   "NULL)",
                   "INSERT INTO an_cov VALUES ('typed_t', 'groups/g1/raw/c', '', '', 'failed', 1)",
                   f"INSERT INTO an_cov VALUES ('typed_t', '{self.rid}', '', '', 'error', 2)",
                   f"INSERT INTO an_cov VALUES ('typed_t', '{self.rid}', '', '', 'lacking', 1)")
            got = topup.left(self.ed, ["typed_t"])
            reasons = topup.reasons(self.ed, ["typed_t"])
        self.assertEqual(got, {"windows": 0, "pulls": 1, "not_updated": 2, "unread": 3, "failed": 1})
        self.assertEqual(reasons, {"not read: the pull's search changed": 2})
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            self.assertEqual(topup.left(self.ed, ["typed_t"])["windows"], 2)     # the gap pull's window: its own


class ReplayFilesTest(unittest.TestCase):
    """R1/Risk 3: the export writes each window to its own file, outside SQLite; only a whole window is ever
    done, by its own bounds."""

    def test_a_window_is_done_only_once_its_file_is_whole(self):
        from voyager import topup
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        s = topup.ReplayFiles(tmp, {(W1["earliest"], W1["latest"]): 7})
        w = {"n": 1, "earliest": W1["earliest"], "latest": W1["latest"]}
        s.begin(w)
        s.rows([{"_raw": "a"}, {"_raw": "b"}])
        self.assertFalse(s.done(1))
        s.abort(w)
        self.assertEqual(list(tmp.iterdir()), [])
        s.begin(w)
        s.rows([{"_raw": "a"}])
        s.rows([{"_raw": "b"}])
        s.commit(w, 2)
        self.assertTrue(s.done(1))
        self.assertEqual([sum(map(len, topup.batches(p))) for p in [s.file(7)]], [2])
        with self.assertRaises(ValueError):
            s.begin({"n": 2, "earliest": 1, "latest": 2})               # none of the pull's windows


class TopUpPullTest(_Group):
    """#150/R1/R5: the pull's windows are exported once into a replay of their own (<pull>/.topup/<key>) and read
    locally once per module; the pull's manifest, window records, export coverage, enumerations and resume state
    are the same whatever happened; the replay is removed after its last unit."""
    Q = 'index=main sourcetype="corp:sec" ("alice") | eval voyager_seeds=if(searchmatch("alice"),"1",null())'

    def manifest(self, query, w2="done"):
        from voyager import splunk_export
        w = [{"n": n, "earliest": x["earliest"], "latest": x["latest"], "state": st, "sid": "s%d" % n,
              "attempts": 1, "records": 1, "file": None, "notes": [], "outcome": "complete"}
             for n, x, st in ((1, W1, "done"), (2, W2, w2))]
        (self.folder / "manifest.json").write_text(json.dumps(
            {"version": 1, "query": query, "query_sha256": splunk_export.query_hash(query), "windows": w}))
        (self.folder / "node.json").write_text(json.dumps({"index": "main", "sourcetype": "corp:sec"}))

    def state(self):
        """Everything of the pull a top-up must leave as it was."""
        from voyager import exportfiles
        from voyager import pivot_graph as pg
        from voyager.analyzers.incident import coverage
        swept = []
        with mock.patch.object(exportfiles, "pack_done", side_effect=lambda f, log=None: swept.append(str(f)) or 0):
            exportfiles.sweep(self.ed)
        return {"manifest": (self.folder / "manifest.json").read_bytes(),
                "pull_window": self.q("SELECT * FROM pull_window ORDER BY run, n"),
                "window_parsers": self.q("SELECT run, n, versions FROM window_parsers ORDER BY run, n"),
                "coverage": coverage.splunk_export_coverage(self.ed),
                "manifests": sorted(str(m) for m in exportfiles.manifests(self.ed)),
                "swept": swept,
                "resume": pg._manifest_state(self.folder, self.Q)}

    def record(self):
        from voyager import topup
        if not hasattr(self, "_rec"):
            self._rec = topup.Record(self.ed.parent / "topup.json")
        return self._rec

    def pull(self, names, events=None, mode="ok"):
        """_topup_pull with an exporter that plans and keeps its manifest as splunk_export does, giving each window
        the events of its bounds: "reject" (Splunk refuses the search before any window), "stop" (killed in the
        first window), "full" (the disk fills while writing)."""
        import argparse
        from voyager import pivot_graph as pg
        from voyager import pull as _pull
        from voyager import splunk_export as se
        events = events if events is not None else {}
        args = argparse.Namespace(case=str(self.ed), dry_run=False, max_jobs=1, app="search", poll=1)
        top = {"names": sorted(names), "plan": {self.rid: sorted(names)}, "record": self.record()}
        self.record().plan(top["plan"], {self.rid: [1, 2]})
        seen = []

        def run_pull(se_sp, query, out_dir, earliest, latest, sink, *, windows=None, **kw):
            man = se.Manifest(out_dir)
            if man.exists():
                man.load()
            else:
                man.data = se.plan(argparse.Namespace(query=query, earliest=earliest, latest=latest, chunk=None,
                                                      windows=windows, format="jsonl", app="search", mask=None,
                                                      search_level="fast"), None)
                man.save()
            seen.append({"dir": Path(out_dir), "windows": [(w["earliest"], w["latest"]) for w in man.windows],
                         "sink": type(sink).__name__})
            if mode == "reject":
                return 1
            for w in man.windows:
                if w["state"] == "done" or sink.done(w["n"]):
                    w["state"] = "done"
                    continue
                w.update(state="running", sid=f"replay-{w['n']}")
                man.save()
                sink.begin(w)
                got = events.get((w["earliest"], w["latest"]), [])
                if mode == "full":                  # as splunk_export: the window is aborted, the error goes up
                    sink.abort(w)
                    raise OSError(28, "No space left on device")
                sink.rows(got)
                if mode == "stop":
                    sink.abort(w)
                    return 1
                sink.commit(w, len(got))
                w["state"] = "done"
                man.save()
            return 0
        with mock.patch.object(pg, "exporter", return_value=(se, None)), \
                mock.patch.object(_pull, "run_pull", side_effect=run_pull), \
                mock.patch.object(pg, "run_export") as old, \
                mock.patch.object(pg, "_reset_export_dir") as reset:
            rc = pg._topup_pull(args, top, self.Q, self.folder, str(W1["earliest"]), str(W2["latest"]), [], [],
                                {"index": "main", "sourcetype": "corp:sec"})
        self.assertFalse(reset.called)
        self.assertFalse(old.called)
        return rc, seen

    EV = {(W1["earliest"], W1["latest"]): [logon("alice", T0)], (W2["earliest"], W2["latest"]): [logon("carol",
                                                                                                    T0 + 4000)]}

    def held(self):
        with self.install(self.typed, Typed("other_t")):
            self.window(W1, [logon("alice", T0)])
            self.window(W2, [logon("carol", T0 + 4000)])
        self.manifest(self.Q)

    def test_one_export_serves_every_module_and_the_replay_goes_after_its_last_unit(self):
        self.held()
        before = self.state()
        with self.install(self.typed, Typed("other_t")), mock.patch.object(Typed, "selection_version", 2):
            rc, seen = self.pull(["typed_t", "other_t"], self.EV)
        self.assertEqual(rc, 0)
        (call,) = seen                                                          # exported once
        self.assertEqual(call["sink"], "ReplayFiles")
        self.assertEqual(sorted(call["windows"]), sorted([(W1["earliest"], W1["latest"]),
                                                          (W2["earliest"], W2["latest"])]))
        self.assertEqual(call["dir"].parent, self.folder / ".topup")
        self.assertFalse(call["dir"].exists())                                  # cleaned after the last unit
        self.assertEqual(self.state(), before)
        self.assertEqual(self.q("SELECT DISTINCT ver FROM an_win"), [(2,)])
        p = self.record().data["pulls"][self.rid]
        self.assertEqual((p["exported"], p["units"]), (True, {"other_t": "committed", "typed_t": "committed"}))

    def test_a_rejected_or_stopped_export_leaves_the_pull_and_resumes_its_own_replay(self):
        self.held()
        before = self.state()
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            rc, first = self.pull(["typed_t"], self.EV, mode="reject")
            self.assertEqual((rc, self.state()), (1, before))
            rc, second = self.pull(["typed_t"], self.EV, mode="stop")
            self.assertEqual((rc, self.state()), (1, before))
            self.assertEqual(self.q("SELECT DISTINCT ver FROM an_win WHERE analyzer = 'typed_t'"), [(1,)])
            self.assertEqual(self.record().data["pulls"][self.rid]["units"], {})
            rc, again = self.pull(["typed_t"], self.EV)
        self.assertEqual(rc, 0)
        self.assertEqual({x[0]["dir"] for x in (first, second, again)}, {first[0]["dir"]})   # the same replay
        self.assertEqual(self.state(), before)
        self.assertEqual(self.q("SELECT DISTINCT ver FROM an_win WHERE analyzer = 'typed_t'"), [(2,)])

    def test_a_full_disk_keeps_what_was_held(self):
        self.held()
        before, held = self.state(), self.held_rows()
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            rc, _ = self.pull(["typed_t"], self.EV, mode="full")
        self.assertEqual(rc, 1)
        self.assertEqual((self.state(), self.held_rows()), (before, held))

    def held_rows(self):
        return {t: self.q(s) for t, s in HELD.items()}

    def test_an_old_replay_is_removed_and_never_resumed(self):
        from voyager import exportfiles
        self.held()
        old = self.folder / exportfiles.REPLAY_DIR / "0123456789abcdef"
        old.mkdir(parents=True)
        (old / "r1-w1.jsonl").write_text("{}\n")
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            rc, seen = self.pull(["typed_t"], self.EV)
        self.assertEqual(rc, 0)
        self.assertFalse(old.exists())
        self.assertNotEqual(seen[0]["dir"], old)

    def test_windows_that_disagree_with_their_records_are_not_read(self):
        self.held()
        self.x("UPDATE pull_window SET latest = latest + 60 WHERE n = 2")
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            rc, seen = self.pull(["typed_t"], self.EV)
        self.assertEqual((rc, seen), (0, []))
        self.assertEqual(self.gaps(), [("typed_t", self.rid, "not read: the pull's windows and its records "
                                                             "disagree")])
        self.assertEqual(self.record().data["pulls"][self.rid]["units"],
                         {"typed_t": "not updated: not read: the pull's windows and its records disagree"})

    def test_a_pull_whose_search_changed_is_never_reset_nor_read(self):
        self.held()
        self.manifest(self.Q + " bob")
        before = (self.folder / "manifest.json").read_text()
        with self.install(self.typed), mock.patch.object(Typed, "selection_version", 2):
            rc, seen = self.pull(["typed_t"])
        self.assertEqual((rc, seen), (0, []))
        self.assertEqual((self.folder / "manifest.json").read_text(), before)
        self.assertEqual(self.gaps(), [("typed_t", self.rid, "not read: the pull's search changed since it was "
                                                             "made")])
        self.assertEqual(self.kept(), ["alice", "carol"])

    def test_a_replay_is_never_counted_as_the_pulls(self):
        """R5: replay files are out of the ordinary enumeration, export coverage and sync."""
        from voyager import exportfiles
        from voyager.analyzers.incident import coverage
        self.held()
        before = (coverage.splunk_export_coverage(self.ed), sorted(map(str, exportfiles.manifests(self.ed))))
        rd = self.folder / exportfiles.REPLAY_DIR / "k1"
        rd.mkdir(parents=True)
        (rd / "manifest.json").write_text(json.dumps({"windows": [{"n": 1, "state": "pending"}]}))
        (rd / "part-0001.jsonl").write_text("{}")
        (rd / "r1-w1.jsonl").write_text("{}")
        self.assertEqual((coverage.splunk_export_coverage(self.ed), sorted(map(str, exportfiles.manifests(self.ed)))),
                         before)
        with mock.patch.object(exportfiles, "pack_done", return_value=0) as packed:
            exportfiles.sweep(self.ed)
        self.assertFalse(packed.called)


class RecordTest(_Group):
    """R3: the job's own record reconciles units an interruption left open from the store, never marking a
    committed unit failed."""

    def test_open_units_are_settled_from_the_store(self):
        from voyager import topup
        with self.install():
            self.window(W1, [logon("alice", T0)])
        rec = topup.Record(self.ed.parent / "topup.json")
        rec.plan({self.rid: ["other_t", "typed_t"]}, {self.rid: [1]})
        with self.install(self.typed, Typed("other_t")):
            self.unit("typed_t", (W1, [logon("alice", T0)]))                 # committed, never recorded
            self.x(f"INSERT INTO an_gap VALUES ('other_t', '{self.rid}', 'why', NULL)")
            rec.reconcile(self.ed, {})
        self.assertEqual(topup.Record(rec.path).data["pulls"][self.rid]["units"],
                         {"other_t": "not updated: why", "typed_t": "committed"})


if __name__ == "__main__":
    unittest.main()
