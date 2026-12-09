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
import json
import os
import sqlite3
import time
from pathlib import Path

from voyager import cookie_crypt
from voyager.sources.shape import Profile

PROFILE_VERSION = Profile.VERSION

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


    # -- profiles and the outbox ------------------------------------------------------------------------------
    OPEN = ("pending", "blocked", "failed")

    def queue(self, pseudonym: str, kind: str, body: str, shape_hash: str, status: str, reason: str,
              profile: dict, source: str):
        """Record a profile and the body it gives. An entry not yet posted is refreshed in place; after a posted or
        discarded one, an unchanged shape adds nothing and a changed one adds a comment. Returns the entry id or
        None."""
        prev = self.db.execute("SELECT shape_hash FROM profiles WHERE pseudonym=?", (pseudonym,)).fetchone()
        now = time.time()
        row = self.db.execute("SELECT id FROM outbox WHERE pseudonym=? AND status IN (?,?,?) ORDER BY id DESC "
                              "LIMIT 1", (pseudonym, *self.OPEN)).fetchone()
        if row:
            self.db.execute("UPDATE outbox SET body=?, status=?, reason=?, created=? WHERE id=?",
                            (body, status, reason, now, row[0]))
            eid = row[0]
        elif prev is not None and prev[0] == shape_hash and self.db.execute(
                "SELECT 1 FROM outbox WHERE pseudonym=?", (pseudonym,)).fetchone():
            eid = None
        else:
            posted = self.db.execute("SELECT 1 FROM outbox WHERE pseudonym=? AND status='posted'",
                                     (pseudonym,)).fetchone()
            cur = self.db.execute("INSERT INTO outbox (pseudonym, action, body, status, reason, created) "
                                  "VALUES (?, ?, ?, ?, ?, ?)",
                                  (pseudonym, "comment" if posted else "issue", body, status, reason, now))
            eid = cur.lastrowid
        self.db.execute("INSERT OR REPLACE INTO profiles VALUES (?, ?, ?, ?, ?, ?)",
                        (pseudonym, kind, now, source, shape_hash, json.dumps(profile)))
        self.db.commit()
        return eid

    _COLS = "id, pseudonym, action, status, reason, created, posted_at, issue, length(body)"

    @staticmethod
    def _row(r, body=None):
        d = dict(zip(("id", "pseudonym", "action", "status", "reason", "created", "posted_at", "issue", "size"), r))
        if body is not None:
            d["body"] = body
        return d

    def outbox(self, statuses=None) -> list:
        q, args = f"SELECT {self._COLS} FROM outbox", ()
        if statuses:
            q += " WHERE status IN (%s)" % ",".join("?" * len(statuses))
            args = tuple(statuses)
        return [self._row(r) for r in self.db.execute(q + " ORDER BY id DESC", args)]

    def entry(self, eid: int):
        r = self.db.execute(f"SELECT {self._COLS}, body FROM outbox WHERE id=?", (eid,)).fetchone()
        return self._row(r[:-1], r[-1]) if r else None

    def set_status(self, eid: int, status: str, reason: str = "", issue=None):
        self.db.execute("UPDATE outbox SET status=?, reason=?, issue=COALESCE(?, issue), "
                        "posted_at=CASE WHEN ?='posted' THEN ? ELSE posted_at END WHERE id=?",
                        (status, reason, issue, status, time.time(), eid))
        self.db.commit()

    def issue_of(self, pseudonym: str):
        """The GitHub issue of this source, or None: the newest one recorded, posted or not (an issue made by a
        post that failed halfway is still the source's issue; GitHub's search may not show it for hours)."""
        r = self.db.execute("SELECT issue FROM outbox WHERE pseudonym=? AND issue IS NOT NULL "
                            "ORDER BY id DESC LIMIT 1", (pseudonym,)).fetchone()
        return int(r[0]) if r else None

    def forget_issue(self, pseudonym: str, number: int):
        """The issue is gone from GitHub (deleted or transferred): stop pointing at it."""
        self.db.execute("UPDATE outbox SET issue=NULL WHERE pseudonym=? AND issue=?", (pseudonym, int(number)))
        self.db.commit()

    def set_issue(self, eid: int, number: int):
        self.db.execute("UPDATE outbox SET issue=? WHERE id=?", (int(number), eid))
        self.db.commit()

    def mark_posted(self, eid: int, body: str, number: int) -> bool:
        """Mark the entry posted only if its body is still the one that was sent; a job that refreshed it in the
        meantime left a newer shape, which stays pending for the next run. Returns whether it was marked."""
        cur = self.db.execute("UPDATE outbox SET status='posted', reason='', issue=?, posted_at=? "
                              "WHERE id=? AND body=?", (int(number), time.time(), eid, body))
        self.db.commit()
        return cur.rowcount == 1

    def get_meta(self, key: str):
        row = self.db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row[0] if row else None

    def set_meta(self, key: str, value: str):
        self.db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (key, str(value)))
        self.db.commit()

    def profiled_since(self, since: float, versions: dict | None = None) -> set:
        """Pseudonyms profiled (from any source) at or after `since` by the current profile version: one made
        before K7 is profiled again whatever its age, so its issue gets the new body; so is one whose report the
        leak check blocked, so a fixed renderer gets to send it. With `versions` (the family parsers', L4), one
        whose family parser changed, or with no family when any parser changed, or made before families, is
        profiled again too."""
        rows = self.db.execute(
            "SELECT pseudonym, json_extract(profile_json, '$.family') FROM profiles WHERE profiled_at >= ? "
            "AND json_extract(profile_json, '$.v') = ? "
            "AND pseudonym NOT IN (SELECT pseudonym FROM outbox WHERE status='blocked')",
            (since, PROFILE_VERSION))
        if versions is None:
            return {r[0] for r in rows}
        out = set()
        for ps, fam in rows:
            try:
                fam = json.loads(fam) if fam else None
            except ValueError:
                fam = None
            if not isinstance(fam, dict):
                continue
            name = fam.get("name")
            if (versions.get(name) == fam.get("version")) if name else fam.get("versions") == versions:
                out.add(ps)
        return out

    def family_of(self, pseudonym: str):
        """M3: the stored profile's family: its name (None when no family read the source), or False when the
        profile has no family (made before families, or none stored)."""
        row = self.db.execute("SELECT json_extract(profile_json, '$.family') FROM profiles WHERE pseudonym=?",
                              (pseudonym,)).fetchone()
        try:
            fam = json.loads(row[0]) if row and row[0] else None
        except ValueError:
            fam = None
        return fam.get("name") if isinstance(fam, dict) else False

    def names(self) -> list:
        """The local-only pseudonym map, for the Sources page."""
        return [dict(zip(("pseudonym", "kind", "name"), r))
                for r in self.db.execute("SELECT pseudonym, kind, name FROM names ORDER BY kind, name")]


def shape_hash(profile: dict) -> str:
    """What a shape is, without its counts: formats, keys and their token kinds, the profile version and the line
    templates of at least 5% of the sample. Samples are not part of it (K7): other events, same shape."""
    events = profile.get("events", 0) or 0
    core = {"formats": sorted(profile.get("formats", {})),
            "keys": {k: sorted(v.get("tokens", {})) for k, v in profile.get("keys", {}).items()},
            "v": profile.get("v"),
            "templates": sorted(json.dumps(t) for t, n in profile.get("templates", []) if n * 20 >= events)}
    fam = profile.get("family")
    if fam:                                       # L4: a new family or parser version is a new report
        core["family"] = [fam.get("name"), fam.get("version")]
    return hashlib.sha256(json.dumps(core, sort_keys=True).encode("utf-8")).hexdigest()


def open_sources(data_dir) -> SourcesStore:
    d = Path(data_dir) / "sources"
    d.mkdir(parents=True, exist_ok=True)
    return SourcesStore(d / "sources.db")
