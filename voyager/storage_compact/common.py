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
