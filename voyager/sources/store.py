"""Source reporting store: `data/sources/sources.db` (schema_version 2, U1).

meta      key/value: schema_version, the pseudonym key (DPAPI-protected, created once)
names     pseudonym -> (kind, real name): the local-only map shown on the Sources page, never posted
profiles  last shape profile per pseudonym
outbox    the queue: every body that has not left yet (pending | failed | blocked). A posted or discarded entry
          leaves it (Release 8.1: a queue, not a ledger).
reports   per source, what has already left or been turned down: its GitHub issue, when it was last posted, and
          whether its last shape was discarded. Version 1 kept this in finished outbox rows; opening such a
          database moves it here and drops those rows.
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

SCHEMA_VERSION = 2
PREFIX = {"index": "ix", "sourcetype": "st", "source": "src", "host": "h", "investigation": "inv", "status": "status"}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS names (pseudonym TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS profiles (pseudonym TEXT PRIMARY KEY, kind TEXT NOT NULL, profiled_at REAL NOT NULL,
    source TEXT NOT NULL, shape_hash TEXT NOT NULL, profile_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, pseudonym TEXT NOT NULL,
    action TEXT NOT NULL, body TEXT NOT NULL, status TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '',
    created REAL NOT NULL, posted_at REAL, issue INTEGER);
CREATE TABLE IF NOT EXISTS reports (pseudonym TEXT PRIMARY KEY, issue INTEGER, posted_at REAL, discarded_at REAL);
"""


class SourcesStore:
    def __init__(self, path: Path):
        self.path = path
        self.db = sqlite3.connect(str(path), timeout=30)
        try:
            mode = self.db.execute("PRAGMA journal_mode").fetchone()
            if not mode or str(mode[0]).lower() != "wal":
                self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=NORMAL")
        except sqlite3.OperationalError:
            pass
        tables = {r[0] for r in self.db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        need_init = not {"meta", "names", "profiles", "outbox", "reports"} <= tables
        if need_init:
            self.db.executescript(_SCHEMA)
        row = self.db.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
        changed = False
        if row is None:
            self.db.execute("INSERT INTO meta VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))
            changed = True
        elif int(row[0]) > SCHEMA_VERSION:
            self.db.close()
            raise RuntimeError(f"sources.db schema {row[0]} is newer than this version understands")
        elif int(row[0]) < 2:
            self._migrate_v1()
            changed = True
        row = self.db.execute("SELECT value FROM meta WHERE key='pseudonym_key'").fetchone()
        if row is None:
            secret = base64.b64encode(os.urandom(32)).decode("ascii")
            self.db.execute("INSERT INTO meta VALUES ('pseudonym_key', ?)", (cookie_crypt.protect(secret),))
            self._key = base64.b64decode(secret)
            changed = True
        else:
            self._key = base64.b64decode(cookie_crypt.unprotect(row[0]))
        if changed or need_init:
            self.db.commit()

    def close(self):
        self.db.close()

    def _migrate_v1(self):
        """Version 1 kept finished entries in the outbox: move each source's issue and dates to `reports`, then
        drop the finished rows. One transaction: a failure leaves version 1 as it was."""
        with self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO reports (pseudonym, issue, posted_at, discarded_at) "
                "SELECT pseudonym, (SELECT o2.issue FROM outbox o2 WHERE o2.pseudonym=o.pseudonym "
                "AND o2.issue IS NOT NULL ORDER BY o2.id DESC LIMIT 1), "
                "MAX(CASE WHEN status='posted' THEN COALESCE(posted_at, created) END), "
                "MAX(CASE WHEN status='discarded' THEN created END) "
                "FROM outbox o WHERE status IN ('posted', 'discarded') OR issue IS NOT NULL GROUP BY pseudonym")
            self.db.execute("DELETE FROM outbox WHERE status NOT IN (?,?,?)", self.OPEN)
            self.db.execute("UPDATE meta SET value=? WHERE key='schema_version'", (str(SCHEMA_VERSION),))

    def _report(self, pseudonym: str, **cols):
        self.db.execute("INSERT OR IGNORE INTO reports (pseudonym) VALUES (?)", (pseudonym,))
        for k, v in cols.items():
            self.db.execute(f"UPDATE reports SET {k}=? WHERE pseudonym=?", (v, pseudonym))

    def _pseudonym_of(self, eid: int):
        r = self.db.execute("SELECT pseudonym FROM outbox WHERE id=?", (eid,)).fetchone()
        return r[0] if r else None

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
        """Record a profile and the body it gives. An entry not yet posted is refreshed in place; once the source's
        last shape was posted or discarded, an unchanged shape adds nothing and a changed one adds an entry: a
        comment when the source was posted before, else an issue. Returns the entry id or None."""
        prev = self.db.execute("SELECT shape_hash FROM profiles WHERE pseudonym=?", (pseudonym,)).fetchone()
        now = time.time()
        row = self.db.execute("SELECT id FROM outbox WHERE pseudonym=? AND status IN (?,?,?) ORDER BY id DESC "
                              "LIMIT 1", (pseudonym, *self.OPEN)).fetchone()
        if row:
            self.db.execute("UPDATE outbox SET body=?, status=?, reason=?, created=? WHERE id=?",
                            (body, status, reason, now, row[0]))
            eid = row[0]
        elif prev is not None and prev[0] == shape_hash and self.db.execute(
                "SELECT 1 FROM reports WHERE pseudonym=? AND (posted_at IS NOT NULL OR discarded_at IS NOT NULL)",
                (pseudonym,)).fetchone():
            eid = None
        else:
            posted = self.db.execute("SELECT 1 FROM reports WHERE pseudonym=? AND posted_at IS NOT NULL",
                                     (pseudonym,)).fetchone()
            cur = self.db.execute("INSERT INTO outbox (pseudonym, action, body, status, reason, created) "
                                  "VALUES (?, ?, ?, ?, ?, ?)",
                                  (pseudonym, "comment" if posted else "issue", body, status, reason, now))
            eid = cur.lastrowid
        self.db.execute("INSERT OR REPLACE INTO profiles VALUES (?, ?, ?, ?, ?, ?)",
                        (pseudonym, kind, now, source, shape_hash, json.dumps(profile)))
        self.db.commit()
        return eid

    def stale(self, pseudonym: str, versions: dict) -> bool:
        """A profiler shape made by another profile version or other family parsers than `versions`: the running
        re-profile refreshes it in place, so it waits rather than going out without the current metrics. Shapes
        from saved searches are never stale here (no profiler run would refresh them)."""
        r = self.db.execute("SELECT source, json_extract(profile_json, '$.v'), "
                            "json_extract(profile_json, '$.family.versions') FROM profiles WHERE pseudonym=?",
                            (pseudonym,)).fetchone()
        if not r or r[0] != "splunk":
            return False
        if r[1] != PROFILE_VERSION:
            return True
        return r[2] is not None and json.loads(r[2]) != versions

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
        """An open status updates the entry; `posted` or `discarded` finishes it: the source's report records it
        and the entry leaves the queue."""
        ps = self._pseudonym_of(eid)
        if ps is None:
            return
        if issue is not None:
            self._report(ps, issue=int(issue))
        if status == "posted":
            self._report(ps, posted_at=time.time(), discarded_at=None)
        elif status == "discarded":
            self._report(ps, discarded_at=time.time())
        if status in self.OPEN:
            self.db.execute("UPDATE outbox SET status=?, reason=?, issue=COALESCE(?, issue) WHERE id=?",
                            (status, reason, issue, eid))
        else:
            self.db.execute("DELETE FROM outbox WHERE id=?", (eid,))
        self.db.commit()

    def issue_of(self, pseudonym: str):
        """The GitHub issue of this source, or None. An issue made by a post that failed halfway is the source's
        issue too (GitHub's search may not show it for hours)."""
        r = self.db.execute("SELECT issue FROM reports WHERE pseudonym=? AND issue IS NOT NULL",
                            (pseudonym,)).fetchone()
        return int(r[0]) if r else None

    def forget_issue(self, pseudonym: str, number: int):
        """The issue is gone from GitHub (deleted or transferred): stop pointing at it."""
        self.db.execute("UPDATE reports SET issue=NULL WHERE pseudonym=? AND issue=?", (pseudonym, int(number)))
        self.db.execute("UPDATE outbox SET issue=NULL WHERE pseudonym=? AND issue=?", (pseudonym, int(number)))
        self.db.commit()

    def set_issue(self, eid: int, number: int):
        ps = self._pseudonym_of(eid)
        if ps is not None:
            self._report(ps, issue=int(number))
            self.db.execute("UPDATE outbox SET issue=? WHERE id=?", (int(number), eid))
            self.db.commit()

    def mark_posted(self, eid: int, body: str, number: int) -> bool:
        """Finish the entry only if its body is still the one that was sent; a job that refreshed it in the
        meantime left a newer shape, which stays pending for the next run. Returns whether it was finished."""
        r = self.db.execute("SELECT pseudonym FROM outbox WHERE id=? AND body=?", (eid, body)).fetchone()
        if r is None:
            return False
        self._report(r[0], issue=int(number), posted_at=time.time(), discarded_at=None)
        self.db.execute("DELETE FROM outbox WHERE id=?", (eid,))
        self.db.commit()
        return True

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

    def coverage_of(self, pseudonym: str):
        """The share of events the stored profile's family reads (the best family's when none was chosen), or None
        when the profile has no family scores."""
        row = self.db.execute("SELECT json_extract(profile_json, '$.family') FROM profiles WHERE pseudonym=?",
                              (pseudonym,)).fetchone()
        try:
            fam = json.loads(row[0]) if row and row[0] else None
            scores = {str(n): float(r) for n, r in fam.get("scores") or []}
        except (ValueError, TypeError, AttributeError):
            return None
        if not scores:
            return None
        name = fam.get("name")
        return scores.get(name, 0.0) if name else max(scores.values())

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
