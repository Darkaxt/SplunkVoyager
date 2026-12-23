"""Compaction never needs free space proportional to the whole database (owner: "the solution to a problem can
never be making it twice the worse"): pruning runs in bounded rounds with a small undo file instead of a full
backup copy, a failed report check undoes the round automatically, freed pages stay reusable when the disk has
no room to rewrite the file, and databases in incremental auto-vacuum mode give space back without any copy."""
import hashlib
import shutil
import sqlite3
import sys
import tempfile
import unittest
from collections import namedtuple
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from voyager import mapper_store as ms  # noqa: E402
from voyager import storage_compact as sc  # noqa: E402
from voyager.analyzers.anomalies import SCHEMA as ANOM_SCHEMA  # noqa: E402
from voyager.analyzers.auth import store as auth_store  # noqa: E402

_Usage = namedtuple("_Usage", "total used free")


def _make_inv(root: Path, name: str, sigs=("sig-r",), incremental=False) -> Path:
    inv = root / name
    ed = inv / "entities"
    run = "seeds/01_alice/raw/app__log"
    (ed / run).mkdir(parents=True)
    (ed / run / "node.json").write_text('{"index": "app", "sourcetype": "app:log"}', encoding="utf-8")
    base_hr = (1765000800 // 3600) * 3600
    con = sqlite3.connect(str(ed / "mapper.db"))
    try:
        if incremental:
            con.execute("PRAGMA auto_vacuum=INCREMENTAL")
        con.executescript(ms.SCHEMA + auth_store.SCHEMA + ANOM_SCHEMA)
        for sig in sigs:
            for i in range(40):
                hr = base_hr + i * 3600
                raw = f"2026-12-10 00:00:00 routine {sig} seq={i} " + ("r" * 2000)
                h = hashlib.sha1(raw.encode()).digest()
                con.execute("INSERT INTO sample_ev (h, t, raw) VALUES (?,?,?)", (h, hr + 10, raw))
                ev_id = con.execute("SELECT id FROM sample_ev WHERE h = ?", (h,)).fetchone()[0]
                if i == 0:
                    con.execute("INSERT INTO kind VALUES (?,?,?,?,?,?,?)", (run, "", sig, 40, hr, hr + 40 * 3600, ev_id))
                con.execute("INSERT INTO kind_ex VALUES (?,?,?,?,?)", (run, "", sig, hr, ev_id))
        con.commit()
    finally:
        con.close()
    return inv


def _q(inv: Path, sql: str):
    con = sqlite3.connect(str(inv / "entities" / "mapper.db"))
    try:
        return con.execute(sql).fetchone()[0]
    finally:
        con.close()


def _leftovers(inv: Path) -> list[str]:
    ed = inv / "entities"
    return sorted(p.name for p in ed.iterdir()
                  if p.is_file() and (p.name.startswith(".mapper") or "backup" in p.name or "undo" in p.name))


class BoundedCompactionTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        # The fixture stores are tiny: a small round minimum lets "room for a round, no room to rewrite" exist.
        patcher = mock.patch.object(sc.prune, "ROUND_MIN", 4096)
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        self._tmp.cleanup()

    def _usage(self, free):
        real = shutil.disk_usage

        def fake(path):
            u = real(path)
            return _Usage(u.total, u.used, free)
        return fake

    def test_prunes_with_far_less_free_space_than_the_database_and_keeps_freed_pages_for_reuse(self):
        inv = _make_inv(self.root, "case-low")
        db = inv / "entities" / "mapper.db"
        size_before = db.stat().st_size
        # Room for one bounded round but not for a rewrite of the file.
        free = sc.FREE_RESERVE + sc.prune.ROUND_MIN + 1024
        with mock.patch("shutil.disk_usage", side_effect=self._usage(free)):
            res = sc.compact_investigation(inv)
        self.assertFalse(res["failed"], res["reason"])
        self.assertLess(_q(inv, "SELECT count(*) FROM kind_ex"), 40)
        m = res["mapper"]
        self.assertFalse(m["shrunk"])
        self.assertGreater(m["reusable_bytes"], 0)
        # at most the one page of the table that keeps a stopped run's pending candidates
        self.assertLessEqual(db.stat().st_size, size_before + _q(inv, "PRAGMA page_size"))
        self.assertEqual(_leftovers(inv), [])

    def test_room_for_the_compacted_size_rewrites_once_into_incremental_mode(self):
        inv = _make_inv(self.root, "case-room")
        db = inv / "entities" / "mapper.db"
        size_before = db.stat().st_size
        res = sc.compact_investigation(inv)
        self.assertFalse(res["failed"], res["reason"])
        self.assertTrue(res["mapper"]["shrunk"])
        self.assertEqual(res["mapper"]["method"], "rewrite")
        self.assertLess(db.stat().st_size, size_before)
        self.assertEqual(_q(inv, "PRAGMA auto_vacuum"), 2)
        self.assertEqual(_q(inv, "PRAGMA journal_mode"), "wal")
        self.assertEqual(_q(inv, "PRAGMA quick_check"), "ok")
        self.assertEqual(_leftovers(inv), [])

    def test_incremental_database_gives_space_back_without_any_copy(self):
        inv = _make_inv(self.root, "case-inc", incremental=True)
        db = inv / "entities" / "mapper.db"
        size_before = db.stat().st_size
        made = []
        real_connect = sqlite3.connect

        def spy(target, *a, **kw):
            made.append(str(target))
            return real_connect(target, *a, **kw)
        with mock.patch("shutil.disk_usage", side_effect=self._usage(sc.FREE_RESERVE + sc.prune.ROUND_MIN + 1024)), \
                mock.patch.object(sqlite3, "connect", side_effect=spy):
            res = sc.compact_investigation(inv)
        self.assertFalse(res["failed"], res["reason"])
        self.assertTrue(res["mapper"]["shrunk"])
        self.assertEqual(res["mapper"]["method"], "incremental")
        self.assertLess(db.stat().st_size, size_before)
        self.assertFalse([t for t in made if ".mapper.convert" in t], "an incremental database must not be copied")
        self.assertEqual(_leftovers(inv), [])

    def test_incremental_return_frees_a_whole_chunk_per_step_not_one_page(self):
        # Python's execute() steps PRAGMA incremental_vacuum once, which frees a single page per call: on a real
        # store that is one transaction per freed page (measured 45 s for 40 MB instead of 0.2 s).
        inv = _make_inv(self.root, "case-inc-steps", incremental=True)
        db = inv / "entities" / "mapper.db"
        con = sqlite3.connect(str(db))
        try:
            con.execute("DELETE FROM kind_ex")
            con.execute("DELETE FROM sample_ev")
            con.commit()
            page = con.execute("PRAGMA page_size").fetchone()[0]
            freed = con.execute("PRAGMA freelist_count").fetchone()[0]
        finally:
            con.close()
        self.assertGreater(freed, 20)
        real_cp = sc._checkpoint
        calls = []

        def spy(c):
            calls.append(1)
            return real_cp(c)
        with mock.patch.object(sc.reclaim, "_checkpoint", side_effect=spy):
            out = sc._return_space(db, 10 * page)
        self.assertEqual(out["method"], "incremental")
        self.assertEqual(out["reusable_bytes"], 0)
        self.assertLessEqual(len(calls), -(-freed // 10) + 1, f"{len(calls)} steps for {freed} freed pages")

    def test_pruning_opens_no_database_file_but_the_store_and_its_small_undo(self):
        inv = _make_inv(self.root, "case-nocopy")
        made = []
        real_connect = sqlite3.connect

        def spy(target, *a, **kw):
            made.append(str(target))
            return real_connect(target, *a, **kw)
        with mock.patch("shutil.disk_usage", side_effect=self._usage(sc.FREE_RESERVE + sc.prune.ROUND_MIN + 1024)), \
                mock.patch.object(sqlite3, "connect", side_effect=spy):
            res = sc.compact_investigation(inv)
        self.assertFalse(res["failed"], res["reason"])
        # "" is SQLite's own private temporary database (the report's coverage scratch), never a copy of a file; a
        # module's own scratch database is outside the investigation
        names = {p.name for p in (Path(t.split("?")[0].replace("file:", "")) for t in made if t)
                 if p.is_relative_to(inv)}
        self.assertIn("mapper.db", names)
        self.assertLessEqual(names, {"mapper.db", "mapper.undo.db"}, made)
        self.assertGreater(res["mapper"]["peak_extra_bytes"], 0)
        self.assertLessEqual(res["mapper"]["peak_extra_bytes"], res["mapper"]["budget_bytes"])

    def test_rewrite_of_an_old_store_survives_a_crash_and_lets_a_waiting_writer_commit(self):
        import subprocess
        inv = _make_inv(self.root, "case-crash")
        ed = inv / "entities"
        with mock.patch("shutil.disk_usage", side_effect=self._usage(sc.FREE_RESERVE + sc.prune.ROUND_MIN + 1024)):
            sc.compact_investigation(inv)              # pruned, freed pages kept (no room to rewrite)
        rows = _q(inv, "SELECT count(*) FROM kind_ex")
        script = (
            "import sys, os\n"
            f"sys.path.insert(0, {str(ROOT)!r})\n"
            "from pathlib import Path\n"
            "from voyager import storage_compact as sc\n"
            "def hook(src, dst):\n"   # die after the first pages of the copy were written over the store
            "    src.backup(dst, pages=1, progress=lambda *a: os._exit(9))\n"
            "sc.reclaim._copy_back = hook\n"
            f"sc._return_space(Path({str(ed / 'mapper.db')!r}), budget=1 << 30)\n"
        )
        p = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=120)
        self.assertEqual(p.returncode, 9, p.stderr)
        self.assertEqual(_q(inv, "PRAGMA quick_check"), "ok")
        self.assertEqual(_q(inv, "SELECT count(*) FROM kind_ex"), rows)
        # The next attempt cleans the leftover copy and rewrites; a writer waiting on the lock commits afterwards.
        writer = (
            "import sqlite3, sys\n"
            f"c = sqlite3.connect({str(ed / 'mapper.db')!r}, timeout=60)\n"
            "c.execute(\"INSERT INTO mapper_meta (key, value) VALUES ('peer', 'kept')\")\n"
            "c.commit()\n"
        )
        real_copy = sc._copy_back
        started = []

        def copy_with_waiting_writer(src, dst):
            started.append(subprocess.Popen([sys.executable, "-c", writer]))
            import time
            time.sleep(1.0)
            self.assertIsNone(started[0].poll(), "the writer must wait for the rewrite")
            return real_copy(src, dst)
        with mock.patch.object(sc.reclaim, "_copy_back", side_effect=copy_with_waiting_writer):
            out = sc._return_space(ed / "mapper.db", budget=1 << 30)
        self.assertEqual(out["method"], "rewrite")
        self.assertEqual(started[0].wait(timeout=60), 0)
        self.assertEqual(_q(inv, "SELECT value FROM mapper_meta WHERE key = 'peer'"), "kept")
        self.assertEqual(_q(inv, "PRAGMA auto_vacuum"), 2)
        self.assertEqual(_leftovers(inv), [])

    def test_undo_of_a_round_another_writer_touched_applies_nothing(self):
        inv = _make_inv(self.root, "case-conflict")
        ed = inv / "entities"

        calls = []

        def mismatch_after_peer(*_a, **_kw):
            calls.append(1)
            if len(calls) == 1:
                return ("a", [])
            con = sqlite3.connect(str(ed / "mapper.db"))
            try:   # a later writer re-adds one of the pruned rows before the undo runs
                hrs = {r[0] for r in con.execute("SELECT hr FROM kind_ex")}
                base = (1765000800 // 3600) * 3600
                gone = next(base + i * 3600 for i in range(40) if base + i * 3600 not in hrs)
                con.execute("INSERT INTO kind_ex VALUES (?,?,?,?,?)",
                            ("seeds/01_alice/raw/app__log", "", "sig-r", gone, 1))
                con.commit()
            finally:
                con.close()
            return ("b", [])
        with mock.patch.object(sc.parity, "_report_parity_digest", side_effect=mismatch_after_peer):
            res = sc.compact_investigation(inv)
        self.assertTrue(res["recovery_pending"])
        self.assertIn("changed since", res["reason"])
        self.assertTrue((ed / "mapper.undo.db").is_file())
        with self.assertRaises(RuntimeError):
            sc.resolve_recovery(inv, "restore")
        self.assertTrue((ed / "mapper.undo.db").is_file())
        sc.resolve_recovery(inv, "keep")
        self.assertEqual(_leftovers(inv), [])

    def test_undo_of_an_uncommitted_round_or_another_database_is_told_apart(self):
        inv = self._failed_undo("case-ident")
        ed = inv / "entities"
        undo = ed / "mapper.undo.db"
        keep = undo.read_bytes()
        con = sqlite3.connect(str(ed / "mapper.db"))
        con.execute("UPDATE mapper_meta SET value = 'other' WHERE key = 'db_id'")
        con.commit()
        con.close()
        with self.assertRaises(RuntimeError):
            sc.resolve_recovery(inv, "restore")       # belongs to another database: kept, nothing applied
        self.assertEqual(undo.read_bytes(), keep)
        self.assertLess(_q(inv, "SELECT count(*) FROM kind_ex"), 40)

    def test_rounds_stay_within_the_budget_and_reach_the_same_result(self):
        one = _make_inv(self.root, "case-one", sigs=("s1", "s2", "s3"))
        sc.compact_investigation(one)
        many = _make_inv(self.root, "case-many", sigs=("s1", "s2", "s3"))
        with mock.patch.object(sc.prune, "_round_budget", return_value=1):
            res = sc.compact_investigation(many)
        self.assertFalse(res["failed"], res["reason"])
        self.assertGreaterEqual(res["mapper"]["rounds"], 3)
        self.assertEqual(_q(many, "SELECT count(*) FROM kind_ex"), _q(one, "SELECT count(*) FROM kind_ex"))
        self.assertEqual(_leftovers(many), [])

    def test_one_oversized_group_is_pruned_across_several_bounded_rounds(self):
        one = _make_inv(self.root, "case-big1", sigs=("big",))
        sc.compact_investigation(one)
        many = _make_inv(self.root, "case-bigN", sigs=("big",))
        with mock.patch.object(sc.prune, "_round_budget", return_value=1):
            res = sc.compact_investigation(many)
        self.assertFalse(res["failed"], res["reason"])
        self.assertGreaterEqual(res["mapper"]["rounds"], 2)
        self.assertEqual(_q(many, "SELECT count(*) FROM kind_ex"), _q(one, "SELECT count(*) FROM kind_ex"))
        self.assertEqual(_q(many, "SELECT count(*) FROM sample_ev"), _q(one, "SELECT count(*) FROM sample_ev"))
        self.assertEqual(_leftovers(many), [])

    def test_a_busy_checkpoint_stops_before_anything_is_changed(self):
        inv = _make_inv(self.root, "case-busy")
        with mock.patch.object(sc.reclaim, "_checkpoint", return_value=(1, 5, 3)):
            res = sc.compact_investigation(inv)
        self.assertTrue(res["aborted"])
        self.assertFalse(res["failed"])
        self.assertIn("busy", res["reason"])
        self.assertEqual(_q(inv, "SELECT count(*) FROM kind_ex"), 40)
        self.assertEqual(_leftovers(inv), [])

    def test_too_little_free_space_for_one_round_refuses_without_changes(self):
        inv = _make_inv(self.root, "case-full")
        with mock.patch("shutil.disk_usage", side_effect=self._usage(sc.FREE_RESERVE)):
            res = sc.compact_investigation(inv)
        self.assertTrue(res["failed"])
        self.assertEqual(_q(inv, "SELECT count(*) FROM kind_ex"), 40)
        self.assertEqual(_leftovers(inv), [])

    def test_round_budget_is_a_small_share_of_free_space_never_the_database_size(self):
        g = 1024 ** 3
        self.assertLessEqual(sc._round_budget(96 * g), 4 * g)
        self.assertLessEqual(sc._round_budget(16 * g), g)
        self.assertGreater(sc._round_budget(16 * g), 0)

    def test_report_mismatch_after_a_round_undoes_it_automatically(self):
        inv = _make_inv(self.root, "case-mis")
        with mock.patch.object(sc.parity, "_report_parity_digest", side_effect=[("a", []), ("b", [])]):
            res = sc.compact_investigation(inv)
        self.assertTrue(res["failed"])
        self.assertFalse(res["recovery_pending"])
        self.assertIn("undone", res["reason"])
        self.assertIn("mismatch", res["reason"])
        self.assertEqual(_q(inv, "SELECT count(*) FROM kind_ex"), 40)
        self.assertEqual(_q(inv, "SELECT count(*) FROM sample_ev"), 40)
        self.assertEqual(_leftovers(inv), [])

    def test_uncertain_report_after_a_round_undoes_it_automatically(self):
        inv = _make_inv(self.root, "case-unc")
        with mock.patch.object(sc.parity, "_report_parity_digest", side_effect=[("a", []), None]):
            res = sc.compact_investigation(inv)
        self.assertTrue(res["failed"])
        self.assertIn("could not be checked", res["reason"])
        self.assertIn("undone", res["reason"])
        self.assertEqual(_q(inv, "SELECT count(*) FROM kind_ex"), 40)
        self.assertEqual(_leftovers(inv), [])

    def _failed_undo(self, name):
        inv = _make_inv(self.root, name)
        with mock.patch.object(sc.parity, "_report_parity_digest", side_effect=[("a", []), ("b", [])]), \
                mock.patch.object(sc.recovery, "_apply_undo", side_effect=sqlite3.OperationalError("disk I/O error")):
            res = sc.compact_investigation(inv)
        self.assertTrue(res["recovery_pending"])
        self.assertTrue((inv / "entities" / "mapper.undo.db").is_file())
        self.assertLess(_q(inv, "SELECT count(*) FROM kind_ex"), 40)
        return inv

    def test_failed_undo_keeps_the_small_undo_file_and_restore_puts_rows_back(self):
        inv = self._failed_undo("case-fu")
        self.assertTrue(sc._recovery_status(inv / "entities")[0])
        again = sc.compact_investigation(inv)
        self.assertTrue(again["recovery_pending"])
        res = sc.resolve_recovery(inv, "restore")
        self.assertEqual(res["action"], "restore")
        self.assertEqual(_q(inv, "SELECT count(*) FROM kind_ex"), 40)
        self.assertEqual(_q(inv, "SELECT count(*) FROM sample_ev"), 40)
        self.assertEqual(_leftovers(inv), [])
        self.assertFalse(sc._recovery_status(inv / "entities")[0])

    def test_failed_undo_keep_deletes_the_undo_file(self):
        inv = self._failed_undo("case-fk")
        pruned = _q(inv, "SELECT count(*) FROM kind_ex")
        sc.resolve_recovery(inv, "keep")
        self.assertEqual(_q(inv, "SELECT count(*) FROM kind_ex"), pruned)
        self.assertEqual(_leftovers(inv), [])

    def test_restore_is_safe_when_the_main_commit_never_happened(self):
        inv = self._failed_undo("case-twice")
        ed = inv / "entities"
        # Apply the undo once by hand (as if the crash came before the main commit), then resolve: idempotent.
        con = sqlite3.connect(str(ed / "mapper.db"), isolation_level=None)
        try:
            sc._apply_undo(con, ed / "mapper.undo.db")
        finally:
            con.close()
        sc.resolve_recovery(inv, "restore")
        self.assertEqual(_q(inv, "SELECT count(*) FROM kind_ex"), 40)
        self.assertEqual(_q(inv, "PRAGMA quick_check"), "ok")

    def test_legacy_backup_copy_is_still_resolvable(self):
        inv = _make_inv(self.root, "case-legacy")
        ed = inv / "entities"
        src = sqlite3.connect(str(ed / "mapper.db"))
        dst = sqlite3.connect(str(ed / "mapper.backup.db"))
        src.backup(dst)
        dst.close()
        src.execute("DELETE FROM kind_ex WHERE hr % 7200 = 0")
        src.commit()
        src.close()
        self.assertTrue(sc._recovery_status(ed)[0])
        sc.resolve_recovery(inv, "restore")
        self.assertEqual(_q(inv, "SELECT count(*) FROM kind_ex"), 40)
        self.assertEqual(_leftovers(inv), [])

    def test_new_stores_are_created_in_incremental_mode(self):
        cdir = self.root / "case-new" / "entities"
        cdir.mkdir(parents=True)
        from voyager.pull import WindowSink
        sink = WindowSink(ms.path(cdir), "run")
        try:
            self.assertEqual(sink.con.execute("PRAGMA auto_vacuum").fetchone()[0], 2)
        finally:
            sink.con.close()

    def test_freed_pages_without_room_to_rewrite_do_not_ask_for_compaction_again(self):
        inv = _make_inv(self.root, "case-again")
        with mock.patch("shutil.disk_usage", side_effect=self._usage(sc.FREE_RESERVE + sc.prune.ROUND_MIN + 1024)):
            sc.compact_investigation(inv)
            info = sc.inspect_investigation(inv)
        self.assertGreater(info["mapper"]["freelist_bytes"], 0)
        self.assertFalse(info["mapper"]["needs_compaction"])


class InterruptedAndConcurrentPruningTests(unittest.TestCase):
    """A writer committing between two rounds, and a stop right after a round, never leave the store wrong: a
    reference written meanwhile keeps its event, and the events a stopped run had planned to drop are dropped by
    the next run (Auditor repro on 18.98)."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)        # last: after a test's own connections are closed
        self.root = Path(self._tmp.name)
        for p in (mock.patch.object(sc.prune, "ROUND_MIN", 4096),
                  # one round holds the examples' phase, the stored events then go in separate small slices
                  mock.patch.object(sc.prune, "_round_budget", lambda _free: sc.CACHE_BYTES + 1024)):
            p.start()
            self.addCleanup(p.stop)

    def _hook_first_removal(self, then):
        real, fired = sc._Undo.remove, []

        def remove(undo):
            real(undo)
            if not fired:
                fired.append(1)
                then()
        return mock.patch.object(sc._Undo, "remove", remove)

    def test_a_reference_committed_between_rounds_keeps_its_event(self):
        inv = _make_inv(self.root, "case-peer")
        db = inv / "entities" / "mapper.db"
        peer = sqlite3.connect(str(db), isolation_level=None)
        self.addCleanup(peer.close)

        def peer_commit():
            ev = peer.execute("SELECT max(id) FROM sample_ev WHERE id NOT IN (SELECT ev FROM kind_ex)").fetchone()[0]
            peer.execute("INSERT INTO ent_sample VALUES ('peer','','host','sample.example',0,?)", (ev,))
        with self._hook_first_removal(peer_commit):
            sc.compact_investigation(inv)
        self.assertEqual(_q(inv, "SELECT count(*) FROM ent_sample WHERE ev NOT IN (SELECT id FROM sample_ev)"), 0)
        self.assertEqual(_q(inv, "SELECT count(*) FROM ent_sample"), 1)

    def test_events_planned_by_a_stopped_run_are_dropped_by_the_next_run(self):
        inv = _make_inv(self.root, "case-stop")

        def stop():
            raise RuntimeError("stopped")
        with self._hook_first_removal(stop):
            try:
                sc.compact_investigation(inv)
            except RuntimeError:
                pass
        sc.compact_investigation(inv)
        unref = ("SELECT count(*) FROM sample_ev WHERE id NOT IN (SELECT ev FROM kind_ex) "
                 "AND id NOT IN (SELECT ev FROM kind WHERE ev IS NOT NULL) AND id NOT IN (SELECT ev FROM ent_sample)")
        self.assertEqual(_q(inv, unref), 0)
        self.assertEqual(_q(inv, "SELECT count(*) FROM sample_ev"), _q(inv, "SELECT count(*) FROM kind_ex"))
        self.assertEqual(_leftovers(inv), [])


if __name__ == "__main__":
    unittest.main()
