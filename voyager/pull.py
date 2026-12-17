"""Splunk pulls analysed window by window in the same process (Stage 4.3, W0-W1).

The exporter (`splunk_export._run(..., sink=...)`) hands each window's pages to a sink instead of a part file; no
raw result is written to disk. A sink keeps what matters in SQLite and records the window as done in the same
transaction, so the database, not the exporter's JSON manifest, decides what is done: a run killed after a commit
does not fetch or count that window again, and one killed mid-window rolls the window back and fetches it again.

Subclasses implement `on_rows(rows)` (inside the window's transaction, on `self.con`) and may implement
`on_begin(w)`, `on_commit(w)` (still inside the transaction), `on_committed(w)` (after it) and `on_abort(w)`.
"""
import argparse
import sqlite3
import sys
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent


BUSY_TIMEOUT_S = 300


class WindowSink:
    def __init__(self, path, run=""):
        self.path, self.run, self.window = Path(path), str(run), None
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.con = sqlite3.connect(self.path, isolation_level=None, check_same_thread=False, timeout=BUSY_TIMEOUT_S)
        self.con.execute(f"PRAGMA busy_timeout={BUSY_TIMEOUT_S * 1000}")
        self.con.execute("PRAGMA auto_vacuum=INCREMENTAL")       # a new store gives freed space back without a copy
        self.con.execute("PRAGMA journal_mode=WAL")
        self.con.execute("CREATE TABLE IF NOT EXISTS pull_window (run TEXT NOT NULL, n INTEGER NOT NULL, "
                         "earliest REAL, latest REAL, records INTEGER, finished TEXT, PRIMARY KEY (run, n))")

    # ------------------------------------------------------------------ the exporter's side
    def done(self, n):
        return self.con.execute("SELECT 1 FROM pull_window WHERE run = ? AND n = ?", (self.run, int(n))).fetchone() \
            is not None

    def begin(self, w):
        self.window = w
        self.con.execute("BEGIN IMMEDIATE")
        self.on_begin(w)

    def rows(self, rows):
        if rows:
            self.on_rows(rows)

    def commit(self, w, records):
        self.records = int(records)
        self.on_commit(w)
        self.con.execute("INSERT OR REPLACE INTO pull_window VALUES (?, ?, ?, ?, ?, ?)",
                         (self.run, int(w["n"]), w["earliest"], w["latest"], self.kept_records(w, int(records)),
                          datetime.now().isoformat(timespec="seconds")))
        self.con.execute("COMMIT")
        self.window = None
        self.on_committed(w)

    def abort(self, w):
        if self.con.in_transaction:
            self.con.execute("ROLLBACK")
        self.window = None
        self.on_abort(w)

    def kept_records(self, w, records):
        """The window's record count as recorded (in its transaction)."""
        return records

    # ------------------------------------------------------------------ readers
    def covered(self):
        """(earliest, latest) of every window done, newest first."""
        return [tuple(r) for r in self.con.execute(
            "SELECT earliest, latest FROM pull_window WHERE run = ? ORDER BY latest DESC", (self.run,))]

    def close(self):
        if self.con.in_transaction:
            self.con.execute("ROLLBACK")
        self.con.close()

    # ------------------------------------------------------------------ hooks
    def on_begin(self, w):
        pass

    def on_rows(self, rows):
        raise NotImplementedError

    def on_commit(self, w):
        pass

    def on_committed(self, w):
        pass

    def on_abort(self, w):
        pass


_SESSIONS = {}


def session(base=None, locale=None, cookies=None, db=None):
    """The exporter module and an authenticated Splunk session, made once per process and Splunk."""
    from voyager import splunk_export as se
    base = base or se.DEFAULT_BASE
    if not base:
        sys.exit("No Splunk URL: set it in Voyager's Settings page, SPLUNK_BASE, or --base https://splunk.example.com")
    key = (base, locale, cookies, db)
    if key in _SESSIONS:
        return _SESSIONS[key]
    host = urlparse(base).hostname
    sp = se.Splunk(base, locale or se.DEFAULT_LOCALE, lambda quiet: se.find_cookies(cookies, db, host, quiet))
    while True:
        try:
            user, _ = sp.whoami()
            break
        except se.AuthError as e:
            sp.reauth_wait(str(e))
    se.log(f"Authenticated as {user}")
    _SESSIONS[key] = (se, sp)
    return _SESSIONS[key]


def run_pull(se_sp, query, out_dir, earliest, latest, sink, *, chunk=None, max_chunk=None, grow=True, windows=None,
             quota_mb=0, max_jobs=2, app=None, poll=15, masks=(), search_level=None, retry_failed=False):
    """Run one pull newest first with `sink`; `out_dir` holds only the exporter's manifest. Returns an exit code."""
    se, sp = se_sp
    ns = argparse.Namespace(query=query, out_dir=str(out_dir), earliest=earliest, latest=latest, chunk=chunk,
                            format="jsonl", app=app, max_jobs=max_jobs, max_attempts=4, accept_incomplete=False,
                            retry_failed=retry_failed, keep_jobs=False, merge=False, page_size=se.PAGE_SIZE, poll=poll,
                            job_ttl=3 * 86400, search_level=search_level, mask=list(masks) or None, windows=windows,
                            grow=grow and not windows, max_chunk=max_chunk, quota_mb=quota_mb, no_pack=True)
    try:
        se.run(ns, sp, sink=sink)
        return 0
    except SystemExit as e:
        if isinstance(e.code, int) or e.code is None:
            return e.code or 0
        se.log(f"pull stopped: {e.code}")
        return 1
