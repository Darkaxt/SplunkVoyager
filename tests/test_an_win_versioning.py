"""Focused tests for shared `an_win.ver` selection versioning (Analyzer.selection_version,
Analyzer.open() migration, mapper_store an_win writes, and Analyzer.coverage() stale-window handling)."""
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from voyager import analyzers, common, mapper_store

T0 = common.to_epoch("2026-03-05T07:00:00Z")


class AnWinSelectionVersioningTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        self.ed = Path(tmp) / "entities"
        self.ed.mkdir(parents=True)
        self.mod = analyzers.installed()["linux"]

    def _pull_one(self, folder="a", win_n=1):
        d = self.ed / "seeds" / "01_k" / "raw" / folder
        d.mkdir(parents=True, exist_ok=True)
        sink = mapper_store.RawSink(self.ed, d, {"index": "main", "sourcetype": "syslog"})
        w = {"n": win_n, "earliest": int(T0 - 60), "latest": int(T0 + 60)}
        ev = {
            "_time": T0,
            "host": "exec01.example.net",
            "sourcetype": "syslog",
            "index": "main",
            "_raw": "Mar  5 07:00:00 exec01.example.net sudo: alice : TTY=pts/0 ; PWD=/home/alice ; "
                    "USER=root ; COMMAND=/usr/bin/id",
        }
        try:
            sink.begin(w)
            sink.rows([ev])
            sink.commit(w, 1)
        finally:
            sink.close()

    def test_pull_records_selection_version_and_bump_marks_old_windows_incomplete(self):
        self.assertGreaterEqual(getattr(self.mod, "selection_version", 0), 1)
        self._pull_one(folder="a", win_n=1)

        con = sqlite3.connect(str(self.ed / "mapper.db"))
        try:
            vers = con.execute("SELECT ver FROM an_win WHERE analyzer = ?", (self.mod.name,)).fetchall()
        finally:
            con.close()
        self.assertEqual(vers, [(self.mod.selection_version,)])

        cov_cur = self.mod.coverage(self.ed, found=1)
        self.assertEqual(cov_cur["skipped"], 0)
        self.assertEqual(cov_cur["status"], "complete")

        # Bumping selection_version MUST mark previously committed windows as uncovered (incomplete), never covered
        bumped = self.mod.selection_version + 1
        with mock.patch.object(type(self.mod), "selection_version", bumped):
            cov_bumped = self.mod.coverage(self.ed, found=1)
        self.assertEqual(cov_bumped["skipped"], 1)
        self.assertEqual(cov_bumped["status"], "incomplete")
        self.assertIn(f"v{bumped}", cov_bumped["reason"])
        self.assertNotIn("rebuild", cov_bumped["reason"].lower())

        # Re-committing the window under the bumped selection_version updates an_win.ver and restores complete coverage
        with mock.patch.object(type(self.mod), "selection_version", bumped):
            self._pull_one(folder="a", win_n=1)
            cov_after = self.mod.coverage(self.ed, found=1)
        self.assertEqual(cov_after["skipped"], 0)
        self.assertEqual(cov_after["status"], "complete")
        con = sqlite3.connect(str(self.ed / "mapper.db"))
        try:
            vers2 = con.execute("SELECT ver FROM an_win WHERE analyzer = ?", (self.mod.name,)).fetchall()
        finally:
            con.close()
        self.assertEqual(vers2, [(bumped,)])

    def test_legacy_an_win_without_ver_column_reads_as_v1_and_migrates_idempotently(self):
        db = self.ed / "mapper.db"
        con = sqlite3.connect(str(db))
        try:
            con.executescript(
                "CREATE TABLE run_parsers(run TEXT PRIMARY KEY, versions TEXT);"
                "CREATE TABLE window_parsers(run TEXT, n INTEGER, versions TEXT, PRIMARY KEY (run, n));"
                "CREATE TABLE an_win(analyzer TEXT NOT NULL, run TEXT NOT NULL, n INTEGER NOT NULL, "
                "PRIMARY KEY (analyzer, run, n)) WITHOUT ROWID;"
                "CREATE TABLE an_cov(analyzer TEXT NOT NULL, run TEXT NOT NULL, family TEXT NOT NULL, "
                "event_type TEXT NOT NULL, view TEXT NOT NULL, n INTEGER NOT NULL, "
                "PRIMARY KEY (analyzer, run, family, event_type, view)) WITHOUT ROWID;"
            )
            con.execute("INSERT INTO run_parsers VALUES ('seeds/01_k/raw/a', '{}')")
            con.execute("INSERT INTO window_parsers VALUES ('seeds/01_k/raw/a', 1, '{}')")
            con.execute("INSERT INTO an_win VALUES (?, 'seeds/01_k/raw/a', 1)", (self.mod.name,))
            con.execute("INSERT INTO an_cov VALUES (?, 'seeds/01_k/raw/a', '', '', 'seen', 1)", (self.mod.name,))
            con.commit()
        finally:
            con.close()

        # Read-only coverage() treats legacy rows without `ver` as v1
        cov_v1 = self.mod.coverage(self.ed, found=1)
        self.assertEqual(cov_v1["skipped"], 0)
        self.assertEqual(cov_v1["status"], "complete")

        with mock.patch.object(type(self.mod), "selection_version", 2):
            cov_v2 = self.mod.coverage(self.ed, found=1)
        self.assertEqual(cov_v2["skipped"], 1)
        self.assertEqual(cov_v2["status"], "incomplete")
        self.assertIn("v2", cov_v2["reason"])
        self.assertNotIn("rebuild", cov_v2["reason"].lower())

        # Analyzer.open() adds the `ver` column idempotently while keeping existing rows at ver=1
        con = sqlite3.connect(str(db))
        try:
            self.mod.open(con)
            self.mod.open(con)
            con.commit()
            cols = {r[1] for r in con.execute("PRAGMA table_info(an_win)")}
            rows = con.execute("SELECT analyzer, run, n, ver FROM an_win").fetchall()
        finally:
            con.close()
        self.assertIn("ver", cols)
        self.assertEqual(rows, [(self.mod.name, "seeds/01_k/raw/a", 1, 1)])


if __name__ == "__main__":
    unittest.main()
