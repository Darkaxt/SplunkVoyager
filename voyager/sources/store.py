"""Source reporting store: `data/sources/sources.db` (schema_version 1, U1).

meta      key/value: schema_version, the pseudonym key (DPAPI-protected, created once)
names     pseudonym -> (kind, real name): the local-only map shown on the Sources page, never posted
profiles  last shape profile per pseudonym
outbox    every body before it may leave: pending | posted | failed | blocked | discarded
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import sqlite3
from pathlib import Path

import cookie_crypt

SCHEMA_VERSION = 1
PREFIX = {"index": "ix", "sourcetype": "st", "source": "src", "host": "h"}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS names (pseudonym TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS profiles (pseudonym TEXT PRIMARY KEY, kind TEXT NOT NULL, profiled_at REAL NOT NULL,
    source TEXT NOT NULL, shape_hash TEXT NOT NULL, profile_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, pseudonym TEXT NOT NULL,
    action TEXT NOT NULL, body TEXT NOT NULL, status TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '',
    created REAL NOT NULL, posted_at REAL, issue INTEGER);
"""


class SourcesStore:
    def __init__(self, path: Path):
        self.path = path
        self.db = sqlite3.connect(str(path))
        self.db.executescript(_SCHEMA)
        row = self.db.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
        if row is None:
            self.db.execute("INSERT INTO meta VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))
        elif int(row[0]) > SCHEMA_VERSION:
            self.db.close()
            raise RuntimeError(f"sources.db schema {row[0]} is newer than this version understands")
        row = self.db.execute("SELECT value FROM meta WHERE key='pseudonym_key'").fetchone()
        if row is None:
            secret = base64.b64encode(os.urandom(32)).decode("ascii")
            self.db.execute("INSERT INTO meta VALUES ('pseudonym_key', ?)", (cookie_crypt.protect(secret),))
            self._key = base64.b64decode(secret)
        else:
            self._key = base64.b64decode(cookie_crypt.unprotect(row[0]))
        self.db.commit()

    def close(self):
        self.db.close()

    def pseudonym(self, kind: str, name: str) -> str:
        digest = hmac.new(self._key, f"{kind}\0{name}".encode("utf-8"), hashlib.sha256).hexdigest()
        p = f"{PREFIX[kind]}-{digest[:10]}"
        self.db.execute("INSERT OR IGNORE INTO names VALUES (?, ?, ?)", (p, kind, name))
        self.db.commit()
        return p

    def name_of(self, pseudonym: str):
        row = self.db.execute("SELECT kind, name FROM names WHERE pseudonym=?", (pseudonym,)).fetchone()
        return tuple(row) if row else None


def open_sources(data_dir) -> SourcesStore:
    d = Path(data_dir) / "sources"
    d.mkdir(parents=True, exist_ok=True)
    return SourcesStore(d / "sources.db")
