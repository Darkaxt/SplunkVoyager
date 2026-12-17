"""The analyzer interface (P1, 4i).

Three modes (docs/components/incident.md, "Common analyzer interface"):
- legacy: declares which events it wants (sourcetype substrings and/or regexes over _raw and its shared decoded
  views), keeps them while the entity mapper pulls (raw events are not kept after a pull), and later analyses what
  it kept, streaming;
- consumes: a typed analyzer. It names the families and event types it reads; the pull gives it each such event's one
  reading (`reading`) and it keeps only the observations its findings, facts or joins read (`keep`), with the raw
  text only of the ones a finding cites;
- joins: a joins-only analyzer. It receives no events and reads the typed analyzers' observations by their scoped keys.
Typed and joins-only analyzers ("modules") reach the incident report through findings(), facts() and coverage().
"""
import hashlib
import hmac
import json
import os
import re
import sqlite3
from pathlib import Path

from voyager import common

EVENT_TABLE = """CREATE TABLE IF NOT EXISTS an_event(
    analyzer TEXT NOT NULL, run TEXT, t REAL, st TEXT, host TEXT, raw TEXT)"""
EVENT_INDEX = "CREATE INDEX IF NOT EXISTS an_event_by_time ON an_event(analyzer, t)"
# 4i: the modules' tables, created by their open() only (older stores open unchanged). an_obs: one row per kept
# observation and occurrence; eid: the event's origin-scoped identity (source, host, time, raw); ref: the anomaly
# hits' hash (time, raw), kept for joining with them; cites: the row cites the event as evidence (an_evidence).
OBS_TABLES = ("""CREATE TABLE IF NOT EXISTS an_obs(
    analyzer TEXT NOT NULL, kind TEXT NOT NULL, run TEXT, t REAL, eid BLOB NOT NULL, ref BLOB, view TEXT,
    principal TEXT, session TEXT, request TEXT, object TEXT, cites INTEGER NOT NULL DEFAULT 0, body TEXT)""",
              "CREATE INDEX IF NOT EXISTS an_obs_by_run ON an_obs(analyzer, run)",
              "CREATE INDEX IF NOT EXISTS an_obs_by_principal ON an_obs(kind, principal, t)",
              "CREATE INDEX IF NOT EXISTS an_obs_by_session ON an_obs(session) WHERE session IS NOT NULL",
              "CREATE INDEX IF NOT EXISTS an_obs_by_request ON an_obs(request) WHERE request IS NOT NULL",
              "CREATE INDEX IF NOT EXISTS an_obs_cited ON an_obs(eid) WHERE cites = 1",
              """CREATE TABLE IF NOT EXISTS an_evidence(
    eid BLOB PRIMARY KEY, ref BLOB, t REAL, st TEXT, host TEXT, raw TEXT)""",
              # per analyzer and run: events seen ("seen" row), observed per family/event type/view, events it
              # could not get read ("error": a family failed on it; "oversized": too large to decode), or "failed"
              """CREATE TABLE IF NOT EXISTS an_cov(
    analyzer TEXT NOT NULL, run TEXT NOT NULL, family TEXT NOT NULL, event_type TEXT NOT NULL, view TEXT NOT NULL,
    n INTEGER NOT NULL, PRIMARY KEY (analyzer, run, family, event_type, view))""",
              # the committed windows a typed analyzer measured, empty ones included: a window of window_parsers
              # with no row here was read without it (not measured)
              """CREATE TABLE IF NOT EXISTS an_win(
    analyzer TEXT NOT NULL, run TEXT NOT NULL, n INTEGER NOT NULL, ver INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (analyzer, run, n)) WITHOUT ROWID""",
              # each committed window's own share of an_cov (a row with no family, event type or view marks a window
              # whose share is recorded, empty or not): what a window read again replaces. A window measured with no
              # row here (a store from before it) has its share in the pull's unsplit remainder
              """CREATE TABLE IF NOT EXISTS an_wcov(
    analyzer TEXT NOT NULL, run TEXT NOT NULL, n INTEGER NOT NULL, family TEXT NOT NULL, event_type TEXT NOT NULL,
    view TEXT NOT NULL, cnt INTEGER NOT NULL, PRIMARY KEY (analyzer, run, n, family, event_type, view)) WITHOUT ROWID""",
              # a window read again with fewer records than it held, as stores before an_gap recorded it (read as
              # a "short" gap; no longer written)
              """CREATE TABLE IF NOT EXISTS an_short(
    analyzer TEXT NOT NULL, run TEXT NOT NULL, n INTEGER NOT NULL, held INTEGER NOT NULL, got INTEGER NOT NULL,
    PRIMARY KEY (analyzer, run, n)) WITHOUT ROWID""",
              # what a window read again (a top-up) could not confirm of what it held (#148, #149): "short" (fewer
              # records than it held), "multiplicity" (held observations not found again: other records, not
              # always fewer), "failed" (the module failed in the top-up; n = 0: the whole run). held/got: the
              # counts compared, when there are counts. What was held is always kept; these say so in coverage
              """CREATE TABLE IF NOT EXISTS an_gap(
    analyzer TEXT NOT NULL, run TEXT NOT NULL, n INTEGER NOT NULL, kind TEXT NOT NULL, held INTEGER, got INTEGER,
    PRIMARY KEY (analyzer, run, n, kind)) WITHOUT ROWID""",
              # the investigation's key for scoped references (scoped()): random, made once, never leaves mapper.db
              "CREATE TABLE IF NOT EXISTS an_key(id INTEGER PRIMARY KEY CHECK (id = 1), k BLOB NOT NULL)")
MODULE_TABLES = ("an_obs", "an_cov", "an_win", "an_wcov", "an_short", "an_gap")       # rows per run; an_evidence goes with the last citation
UNREAD = {"error": "a family failed on it", "oversized": "too large to decode",
          "not_read": "in a format no family reads",     # not_read: only for a module whose unread_hint it matched
          # observe() said so of its own record
          "lacking": "without the account, outcome, session or address the module needs"}
UNKNOWN_TYPE = ""           # a reading whose family names no event type


def _raw_text(event):
    raw = event.get("_raw")
    return raw if isinstance(raw, str) else json.dumps(raw) if raw else ""


def reading(event):
    """The event's one reading for typed analyzers, or None when no family reads it: {t, idx, st, host, raw, eid,
    ref, family, event_type, fields, src, view} (idx, st: where it was logged, for a finding's source). event_type: the family's event_type(fields) as text, UNKNOWN_TYPE when
    it names none. eid scopes the event by its origin (source, host, time, raw); ref is the anomaly hits' hash."""
    return reading_status(event)[0]


def reading_status(event):
    """(reading or None, read_view status): `oversized` says the event could not be read, unlike `not_read`."""
    from voyager import families
    fam, got, src, view, status = families.read_view(event)
    if fam is None:
        return None, status
    raw, t = _raw_text(event), common.to_epoch(event.get("_time"))
    st, host = event.get("sourcetype") or "", event.get("host") or ""
    et = fam.event_type(got)
    return {"t": t, "idx": event.get("index") or "", "st": st, "host": host, "raw": raw,
            "eid": hashlib.sha1(f"{st}\x1f{host}\x1f{t}\x1f{raw}".encode("utf-8", "replace")).digest()[:12],
            "ref": hashlib.sha1(f"{t}|{raw}".encode("utf-8", "replace")).digest()[:12],
            "family": fam.name, "event_type": UNKNOWN_TYPE if et is None else str(et), "fields": got, "src": src,
            "view": view}, status


def record_text(r):
    """The text a reading was read from: the record as written, the shared decoder's view it was read in, or (a
    family's own decoding) its fields as JSON, since they stand for the text."""
    view, text = r["view"], r["raw"]
    if view.startswith("decoded:") and view[8:].isdigit():
        from voyager.families import base as fbase
        views = list(fbase.shared_views(text))
        n = int(view[8:])
        return views[n - 1] if n <= len(views) else text
    if view == "decoded:family":
        return json.dumps(r["fields"], sort_keys=True, default=str)
    return text


def record_key(r):
    """The record's identity: a hash of the text that was read, so a plain and a decoded copy of one record are one
    record and two records are two. This is the stored key format (Identity, report version 85): stored cases mix pulls
    keyed this way with new ones, so it never changes (#65); a module that needs the origin keys its records itself."""
    return hashlib.sha1(record_text(r).encode("utf-8", "replace")).hexdigest()[:16]


_SEQ = (tuple, list, set, frozenset)


def _names(v):
    return isinstance(v, _SEQ) and all(isinstance(x, str) for x in v)


def _no_tables(e):
    """A missing module table (nothing was kept), not a database error."""
    return isinstance(e, sqlite3.OperationalError) and "no such table" in str(e)


def consumes_error(a):
    """Why a plugin's 4i declaration is wrong, or "" (discovery lists it as broken)."""
    from voyager import families
    consumes, joins, keeps = a.consumes, a.joins, a.keeps
    if not isinstance(consumes, dict):
        return "consumes must be {family name: event types, or None for every event the family reads}"
    if not isinstance(joins, _SEQ) or not all(x in ("session", "request", "object", "principal") for x in joins):
        return "joins must name scoped keys: session, request, object, principal"
    if not _names(keeps):
        return "keeps must be a tuple of observation kinds"
    if consumes and joins:
        return "an analyzer either consumes events or joins observations, not both"
    if consumes:
        unknown = sorted(str(k) for k in consumes if not isinstance(k, str) or families.get(k) is None)
        if unknown:
            return f"consumes names unknown families: {', '.join(unknown)}"
        for k, v in consumes.items():
            if v is not None and not _names(v):
                return f"consumes[{k!r}] must be a set of event type names or None"
        if type(a).observe is Analyzer.observe or not callable(a.observe):
            return "an analyzer that consumes events must define observe()"
    for hook in ("findings", "facts", "coverage", "open", "drop"):
        if not callable(getattr(a, hook, None)):
            return f"{hook} must be a method"
    for attr in ("prefilter", "unread_hint"):            # #56: compiled once here, so a bad one is rejected here
        v = getattr(a, attr, None)
        if v is None:
            continue
        if not isinstance(v, str):
            return f"{attr} must be a regular expression (text) or None"
        try:
            re.compile(v)
        except re.error as e:
            return f"{attr} is not a valid regular expression ({e})"
    return ""


# one row per observation (kind, event, body, scoped keys): cited when any pull cited it, the run of the first pull
# that kept it so (cited first), read as often as the most any pull kept it
_OBS_KEY = "kind, eid, body, principal, session, request, object"
_OBSERVATIONS = (
    f"WITH g AS (SELECT {_OBS_KEY}, run, min(t) AS t, min(ref) AS ref, min(view) AS view, max(cites) AS c, "
    "count(*) AS n, min(rowid) AS r FROM an_obs WHERE analyzer = ? AND (? IS NULL OR kind = ?) "
    f"GROUP BY run, {_OBS_KEY}), "
    "w AS (SELECT *, row_number() OVER (p ORDER BY c DESC, run) AS rn, max(n) OVER p AS m, min(r) OVER p AS first "
    f"FROM g WINDOW p AS (PARTITION BY {_OBS_KEY})) "
    "SELECT kind, t, eid, ref, view, principal, session, request, object, c, body, run, m, first FROM w "
    "WHERE rn = 1 ORDER BY t, first")


class Analyzer:
    name = ""
    title = ""
    sourcetypes = ()        # lower-case substrings of the sourcetype
    patterns = ()           # regexes searched in _raw (only for sourcetypes the list above does not select)
    outputs = ()            # the file names analyze() writes in out_dir
    description = ""        # one line for the entity mapper's button
    labels = {}             # {output file: its link text}; "<title>: <file>" otherwise
    listed = True           # offered in the entity mapper; False: collects at pull time for another analyzer
    automatic = False       # K1: written by every job that changes what it tells (no button; its files are linked);
                            # it runs on an investigation with no mapped values too (K5)
    consumes = {}           # 4i: {family: event type names, or None for all}; set: a typed analyzer (no ingest)
    joins = ()              # 4i: scoped keys a joins-only analyzer links observations by; set: it receives no events
    keeps = ()              # 4i: the observation kinds its findings, facts or joins read: the only ones kept
    legacy_consumes = {}    # ledger metadata for legacy/composite readers (never 4i dispatch): {family: (fields...)}
    reads_fields = {}       # optional ledger metadata for 4i modules: {family: (fields...)}
    selection_version = 1   # bumped when a typed module changes its selection/prefilter or kept fields (an_win.ver)
    prefilter = None        # #49: text every record it could keep holds as written (regex, case-insensitive); None: any
    lacking = UNREAD["lacking"]  # coverage: what its own records observe() returned "lacking" for were without
    unread_hint = None      # #49: text of its own records' format (regex): one no family reads is "not measured"

    broken = False

    def _st_selected(self, st):
        """Whether the sourcetype alone selects the event; cached per sourcetype."""
        cache = self.__dict__.setdefault("_st_cache", {})
        hit = cache.get(st)
        if hit is None:
            low = (st or "").lower()
            hit = cache[st] = any(s and s.lower() in low for s in self.sourcetypes)
        return hit

    def _regexes(self):
        rx = self.__dict__.get("_rx")
        if rx is None:
            rx = self.__dict__["_rx"] = [re.compile(p, re.I) for p in self.patterns]
        return rx

    def parses(self, event):
        """Whether one of this analyzer's parsers understands the event (the coverage page's "parsed"). An analyzer
        that only keeps events has no parser: False."""
        return False

    @property
    def module(self):
        """A typed or joins-only analyzer (4i)."""
        return bool(self.consumes or self.joins)

    def may_keep(self, raw):
        """Whether the event could be this module's (#49): its prefilter, a regular expression (case-insensitive)
        that every record the module could keep matches as written or in one of the shared decoder's views (the only
        decoding any family does; cached, so the reading that follows decodes nothing again), or a JSON escape could
        hide it. A record too large to decode passes, so the module's coverage says it was not read. No prefilter:
        every event. The sink reads an event only when some module may keep it."""
        if self.prefilter is None:
            return True
        pat = self.__dict__.get("_prefilter")
        if pat is None:
            pat = self.__dict__["_prefilter"] = re.compile(self.prefilter, re.I)
        if pat.search(raw) or "\\u" in raw:
            return True
        from voyager.families import base as fbase
        if not fbase.may_decode(raw):
            return False
        from voyager.analyzers.anomalies import encoded
        return len(raw) > encoded.MAX_TEXT or any(pat.search(v) or "\\u" in v for v in fbase.shared_views(raw))

    def unread_is_mine(self, raw):
        """Whether an event no family reads is in this module's own records' format (`unread_hint`, as written or in
        a shared decoder view), so its coverage says it was not measured; any other unread event is not its own."""
        if self.unread_hint is None:
            return False
        pat = self.__dict__.get("_unread_hint")
        if pat is None:
            pat = self.__dict__["_unread_hint"] = re.compile(self.unread_hint)
        from voyager.families import base as fbase
        return bool(pat.search(raw)) or any(pat.search(v) for v in fbase.shared_views(raw))

    def wants(self, r):
        """Whether this typed analyzer consumes the reading `r`."""
        if r is None or r["family"] not in self.consumes:
            return False
        types = self.consumes[r["family"]]
        return types is None or r["event_type"] in types

    def selects(self, event):
        if self.joins:
            return False
        if self.consumes:
            return self.may_keep(str(event.get("_raw") or "")) and self.wants(reading(event))
        if self._st_selected(event.get("sourcetype") or ""):
            return True
        if not self.patterns:
            return False
        raw = _raw_text(event)
        if not raw:
            return False
        rx = self._regexes()
        if any(r.search(raw) for r in rx):
            return True
        from voyager.families.base import decoded_records    # the shared bounded views, decoded once per record
        return any(r.search(v) for v in decoded_records(raw) for r in rx)

    # pull-time hooks: the entity mapper calls open() once per mapper.db and ingest() (legacy) or observe() (typed)
    def open(self, con):
        if self.module:
            for q in OBS_TABLES:
                con.execute(q)
            cols = {r[1] for r in con.execute("PRAGMA table_info(an_win)")}
            if cols and "ver" not in cols:
                con.execute("ALTER TABLE an_win ADD COLUMN ver INTEGER NOT NULL DEFAULT 1")
            return
        con.execute(EVENT_TABLE)
        con.execute(EVENT_INDEX)

    def observe(self, con, run, r):
        """A typed analyzer: one event it consumes, as its reading `r` (see reading()). Keep what its findings, facts
        or joins read with keep(); return whether it kept something."""
        raise NotImplementedError

    def keep(self, con, run, r, kind, body, keys=None, cite=False):
        """Keep one observation of the reading `r`: `kind` (one of self.keeps), `body` (JSON-able, the module's
        vocabulary; never a credential or bearer value), `keys` {principal, session, request, object} (investigation-
        scoped keyed references), `cite`: a finding cites this event, so its raw text is kept once in an_evidence."""
        if kind not in self.keeps:
            raise ValueError(f"{self.name} keeps no {kind!r} observations (keeps = {self.keeps!r})")
        k = keys or {}
        con.execute("INSERT INTO an_obs (analyzer, kind, run, t, eid, ref, view, principal, session, request, object, "
                    "cites, body) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (self.name, kind, run, r["t"], r["eid"], r["ref"], r["view"], k.get("principal"),
                     k.get("session"), k.get("request"), k.get("object"), int(bool(cite)),
                     json.dumps(body, sort_keys=True, default=str)))
        if cite:
            con.execute("INSERT OR IGNORE INTO an_evidence (eid, ref, t, st, host, raw) VALUES (?,?,?,?,?,?)",
                        (r["eid"], r["ref"], r["t"], r["st"], r["host"], r["raw"]))

    def scoped(self, con, kind, value):
        """An investigation-scoped keyed reference for `value` (a session or token identifier, a secret's path): the
        same value gives the same reference in this investigation and an unrelated one elsewhere; the value itself
        is never kept. HMAC-SHA256 under the investigation's random key (an_key), 16 hex characters. The key is read
        in the caller's transaction every time, never cached (#50): one made in a window that rolls back goes with
        the observations that used it, and the next window makes the key every kept reference is under."""
        row = con.execute("SELECT k FROM an_key WHERE id = 1").fetchone()
        if row is None:
            con.execute("INSERT INTO an_key VALUES (1, ?)", (os.urandom(32),))
            row = con.execute("SELECT k FROM an_key WHERE id = 1").fetchone()
        return hmac.new(row[0], f"{kind}\0{value}".encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:16]

    def ingest(self, con, run, event):
        """Keep a selected event whole (N1). Returns whether it was kept. Modules never get the raw copy."""
        if self.module or not self.selects(event):
            return False
        con.execute("INSERT INTO an_event(analyzer, run, t, st, host, raw) VALUES (?,?,?,?,?,?)",
                    (self.name, run, common.to_epoch(event.get("_time")), event.get("sourcetype") or "",
                     event.get("host") or "", event.get("_raw") or ""))
        return True

    def begin(self, con, run):
        """A window of the pull `run` starts (its transaction is open)."""

    def commit(self, con, run):
        """The window commits: write what was buffered, in the same transaction."""

    def close(self, con, run):
        """The pull's sink closes."""

    def drop(self, con, prefix):
        """Forget what the runs at or under `prefix` kept (that pull folder is removed): this analyzer's rows only
        (the store removes every module's rows of a dropped pull itself, installed or not: mapper_store.drop). A
        module's evidence another run or module still cites stays. A database error goes up."""
        under = "(run = ? OR substr(run, 1, ?) = ?)"
        args = (self.name, prefix, len(prefix) + 1, prefix + "/")
        try:
            if not self.module:
                con.execute("DELETE FROM an_event WHERE analyzer = ? AND " + under, args)
                return
            cited = [e for (e,) in con.execute("SELECT DISTINCT eid FROM an_obs WHERE analyzer = ? AND cites = 1 AND "
                                               + under, args)]
            for t in MODULE_TABLES:
                con.execute(f"DELETE FROM {t} WHERE analyzer = ? AND " + under, args)
            con.executemany("DELETE FROM an_evidence WHERE eid = ? AND NOT EXISTS (SELECT 1 FROM an_obs WHERE eid = ? "
                            "AND cites = 1)", [(e, e) for e in cited])
        except sqlite3.OperationalError as e:
            if not _no_tables(e):
                raise

    def failed(self, con, run):
        """A module failed in this pull and what it kept of it was dropped: say so, so the pull never reads as a
        clean negative (coverage "failed"). Idempotent: the sink writes it again in every later commit of the pull,
        so a window rolled back with it does not take it away."""
        con.execute("INSERT OR IGNORE INTO an_cov VALUES (?,?,'','','failed',1)", (self.name, run))

    def events(self, entities_dir):
        """The kept events in time order, one at a time. An event several pulls kept (two values found in the same
        lines) is read once; one a pull logged more than once is read as often as the most any pull logged it."""
        db = Path(entities_dir) / "mapper.db"
        if not db.is_file():
            return
        con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
        try:
            try:
                cur = con.execute("SELECT t, st, host, raw, min(run), max(n), min(r) FROM ("
                                  " SELECT t, st, host, raw, run, count(*) AS n, min(rowid) AS r FROM an_event"
                                  " WHERE analyzer = ? GROUP BY run, t, st, host, raw)"
                                  " GROUP BY t, st, host, raw ORDER BY t, 7", (self.name,))
            except sqlite3.OperationalError:          # a mapper.db written before this table existed
                return
            for t, st, host, raw, run, n, _ in cur:
                for _ in range(n):
                    yield {"_time": t, "sourcetype": st, "host": host, "_raw": raw, "run": run}
        finally:
            con.close()

    def observations(self, entities_dir, kind=None, analyzer=None):
        """Kept observations (this analyzer's, or `analyzer`'s: a joins-only analyzer reads the others') in time
        order, one at a time, as base events() reads events: one kept by several pulls is read once, one a pull
        kept more than once is read as often as the most any pull kept it. One observation is its kind, event,
        body and scoped keys (principal, session, request, object): two keys of one event are two observations.
        It is cited when any pull cited it, and its run is the first pull that kept it so (a cited one first).
        A store without the modules' tables has none; any other database error goes up (failed coverage)."""
        db = Path(entities_dir) / "mapper.db"
        if not db.is_file():
            return
        con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
        try:
            try:
                cur = con.execute(_OBSERVATIONS, (analyzer or self.name, kind, kind))
            except sqlite3.OperationalError as e:
                if _no_tables(e):                     # a mapper.db without the modules' tables
                    return
                raise
            for kd, t, eid, ref, view, pr, se, rq, ob, cites, body, run, n, _ in cur:
                o = {"kind": kd, "t": t, "eid": eid, "ref": ref, "view": view, "run": run, "cites": bool(cites),
                     "keys": {"principal": pr, "session": se, "request": rq, "object": ob}, "body": json.loads(body)}
                for _ in range(n):
                    yield o
        finally:
            con.close()

    def evidence(self, entities_dir, eid):
        """(t, sourcetype, host, raw) of a cited event, or None."""
        db = Path(entities_dir) / "mapper.db"
        if not db.is_file():
            return None
        con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
        try:
            return con.execute("SELECT t, st, host, raw FROM an_evidence WHERE eid = ?", (eid,)).fetchone()
        except sqlite3.OperationalError as e:
            if _no_tables(e):
                return None
            raise
        finally:
            con.close()

    def findings(self, entities_dir):
        """A module's findings, as the incident report merges them (the network runs' finding dicts)."""
        return []

    def facts(self, entities_dir):
        """A module's (entities, relations) for incident_facts.json, in the shapes of voyager/analyzers/facts.py."""
        return [], []

    def coverage(self, entities_dir, found=0):
        """A module's coverage record (incident coverage.make), from the store's compact metadata, never a rescan:
        events seen, events it could not get read (a family error, too large to decode: never a clean zero),
        pulls it failed in, and committed windows read without it (not measured; never searched again for it).
        Joins-only modules: None (their inputs say it)."""
        from voyager.analyzers.incident import coverage as cv
        if not self.consumes:
            return None
        db = Path(entities_dir) / "mapper.db"
        rows, windows, measured, stale, pulled, gap_rows = [], set(), set(), set(), set(), []
        cur_ver = int(getattr(self, "selection_version", 1))
        if db.is_file():
            con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
            try:
                # each table on its own: a store from before window_parsers (or an_win) has run_parsers only
                for q, out in (("SELECT run, n FROM window_parsers", windows), ("SELECT run FROM run_parsers", pulled)):
                    try:
                        out.update(tuple(r) if len(r) > 1 else r[0] for r in con.execute(q))
                    except sqlite3.OperationalError as e:
                        if not _no_tables(e):
                            raise
                try:
                    aw_cols = {r[1] for r in con.execute("PRAGMA table_info(an_win)")}
                    if aw_cols:
                        if "ver" in aw_cols:
                            wrows = con.execute("SELECT run, n, ver FROM an_win WHERE analyzer = ?", (self.name,))
                        else:
                            wrows = ((r[0], r[1], 1) for r in con.execute(
                                "SELECT run, n FROM an_win WHERE analyzer = ?", (self.name,)))
                        for run_id, wn, wver in wrows:
                            if int(wver) == cur_ver:
                                measured.add((run_id, wn))
                            else:
                                stale.add((run_id, wn))
                except sqlite3.OperationalError as e:
                    if not _no_tables(e):
                        raise
                try:
                    rows = con.execute("SELECT run, view, sum(n) FROM an_cov WHERE analyzer = ? GROUP BY run, view",
                                       (self.name,)).fetchall()
                except sqlite3.OperationalError as e:
                    if not _no_tables(e):
                        raise
                for q in ("SELECT run, n, kind, held, got FROM an_gap WHERE analyzer = ?",
                          "SELECT run, n, 'short', held, got FROM an_short WHERE analyzer = ?"):
                    try:
                        gap_rows += con.execute(q, (self.name,)).fetchall()
                    except sqlite3.OperationalError as e:
                        if not _no_tables(e):
                            raise
            finally:
                con.close()
        seen = sum(n for _, v, n in rows if v == "seen")
        unread = {k: sum(n for _, v, n in rows if v == k) for k in UNREAD}
        failed_runs = {r for r, v, _ in rows if v == "failed"}
        legacy_runs = pulled - {r for r, _ in windows}             # pulls with no window rows (older stores)
        stale_active = {w for w in stale & windows if w[0] not in failed_runs}
        missing = {w for w in windows - measured - stale_active if w[0] not in failed_runs}
        stale_runs = {r for r, _ in stale_active}
        legacy_left = legacy_runs - failed_runs - {r for r, _ in measured}
        skipped = len(missing) + len(stale_active) + len(legacy_left)
        # what a top-up read again without confirming what was held (#148, #149): by window, a failure by pull
        by_kind = {"short": {(r, n) for r, n, k, _, _ in gap_rows if k == "short"},
                   "multiplicity": {(r, n) for r, n, k, _, _ in gap_rows if k == "multiplicity"},
                   "failed": {r for r, _, k, _, _ in gap_rows if k == "failed"}}
        gaps = {k: len(v) for k, v in by_kind.items() if v}
        parts = [f"failed in {len(failed_runs):,} pull(s)"] if failed_runs else []
        parts += [f"{n:,} event(s) could not be read ({self.lacking if k == 'lacking' else UNREAD[k]})"
                  for k, n in unread.items() if n]
        if stale_active:
            parts.append(f"not measured under current selection (v{cur_ver}) in {len(stale_active):,} window(s) "
                         f"of {len(stale_runs):,} pull(s)")
        if gaps.get("short"):
            parts.append(f"{gaps['short']:,} window(s) returned fewer records when read again than they held; what "
                         "was held is kept")
        if gaps.get("multiplicity"):
            lost = sum(h - g for _, _, k, h, g in gap_rows if k == "multiplicity" and h is not None and g is not None)
            parts.append(f"{gaps['multiplicity']:,} window(s) read again did not return {lost:,} observation(s) they "
                         "held (other records, not always fewer); what was held is kept")
        if gaps.get("failed"):
            parts.append(f"failed while reading {gaps['failed']:,} pull(s) again; what they held is kept")
        if missing:
            parts.append(f"not measured in {len(missing):,} window(s) of {len({r for r, _ in missing}):,} pull(s) "
                         f"read while {self.name} was not installed")
        if legacy_left:
            parts.append(f"not measured in {len(legacy_left):,} pull(s) from an earlier version (no window records)")
        cov = cv.make(self.name, eligible=seen, scanned=seen - sum(unread.values()), skipped=skipped,
                      failed=len(failed_runs), found=found, reason="; ".join(parts),
                      status="incomplete" if gaps and not failed_runs else None)    # never a verified zero (#149)
        if gaps:
            cov["gaps"] = gaps
        return cov

    def analyze(self, events, out_dir, options):
        """Write this analyzer's outputs into out_dir; return a short summary for the command line."""
        raise NotImplementedError

    def __repr__(self):
        return f"<analyzer {self.name}>"
