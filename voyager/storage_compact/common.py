"""What every part of storage compaction shares: limits, sizes, and the mapper_meta key/value table."""
from __future__ import annotations

import os
import shutil
import sqlite3
from pathlib import Path


COMPACT_VERSION = 2


BUSY_TIMEOUT_S = 300             # 5 min SQLite busy wait so writers serialize cleanly across large VACUUMs
MAX_KIND_EX_PER_SIG = 8          # compacted routine hourly examples per (run, tag, sig)


FREE_RESERVE = 512 * 2**20       # free disk compaction never eats into


LAST_FILE = "compact.last.json"


# Bytes of the rows compaction would delete, kept in mapper_meta as they become removable (the writer adds each
# routine hourly example past MAX_KIND_EX_PER_SIG and the event only it stored; pruning sets what remains). Counted
# with the same measures pruning budgets its rounds by. Absent (a store from before it) or unreadable: unknown.
REMOVABLE_KEY = "removable_bytes"


def kind_ex_bytes(row) -> int:
    """One kind_ex row (run, tag, sig, hr, ev) as pruning measures it."""
    return 64 + sum(len(str(v)) for v in row)


def sample_ev_bytes(raw) -> int:
    """One stored event as pruning measures it."""
    return 64 + len(raw or "")


def add_removable(con: sqlite3.Connection, n: int) -> None:
    """Add n bytes to the counter, in the caller's transaction; an absent or unreadable counter stays as it is."""
    if n:
        con.execute("UPDATE mapper_meta SET value = CAST(CAST(value AS INTEGER) + ? AS TEXT) "
                    "WHERE key = ? AND value = CAST(CAST(value AS INTEGER) AS TEXT)", (int(n), REMOVABLE_KEY))


def read_removable(con: sqlite3.Connection) -> int | None:
    """The counter, or None when it is unknown (absent, unreadable or negative)."""
    try:
        r = con.execute("SELECT value FROM mapper_meta WHERE key = ?", (REMOVABLE_KEY,)).fetchone()
    except sqlite3.OperationalError:
        return None
    try:
        v = int(str(r[0]).strip()) if r is not None else None
    except ValueError:
        return None
    return v if v is not None and v >= 0 and str(v) == str(r[0]).strip() else None


def _dir_size(path: Path, *, skip_jobs=False) -> int:
    if not path.exists():
        return 0
    if path.is_file():
        try:
            return path.stat().st_size
        except OSError:
            return 0
    total = 0
    for root, dirs, files in os.walk(path):
        if skip_jobs and Path(root) == path and "jobs" in dirs:
            dirs.remove("jobs")
        for fn in files:
            try:
                total += os.path.getsize(os.path.join(root, fn))
            except OSError:
                pass
    return total


def _mapper_meta_get(con: sqlite3.Connection, key: str) -> str | None:
    try:
        row = con.execute("SELECT value FROM mapper_meta WHERE key = ?", (key,)).fetchone()
        return row[0] if row else None
    except sqlite3.OperationalError:
        return None


def _mapper_meta_set(con: sqlite3.Connection, key: str, value: str) -> None:
    con.execute("CREATE TABLE IF NOT EXISTS mapper_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    con.execute("INSERT OR REPLACE INTO mapper_meta (key, value) VALUES (?, ?)", (key, str(value)))


def _free_bytes(p: Path) -> int:
    try:
        return int(shutil.disk_usage(str(p)).free)
    except OSError:
        return 0


def _fsize(p: Path) -> int:
    try:
        return Path(p).stat().st_size
    except OSError:
        return 0
