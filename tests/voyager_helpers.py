"""Helpers shared by the Voyager test files that were split out of tests/test_voyager.py (Stage 8 T1)."""
import contextlib
import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _count_rows(db_path, table):
    """Rows of a table, with the connection closed at once (an open one keeps the file locked on Windows)."""
    with contextlib.closing(sqlite3.connect(db_path)) as db:
        return db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
