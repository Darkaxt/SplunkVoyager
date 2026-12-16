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
import json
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
              # per analyzer and run: events seen ("seen" row), observed per family/event type/view, or "failed"
              """CREATE TABLE IF NOT EXISTS an_cov(
    analyzer TEXT NOT NULL, run TEXT NOT NULL, family TEXT NOT NULL, event_type TEXT NOT NULL, view TEXT NOT NULL,
    n INTEGER NOT NULL, PRIMARY KEY (analyzer, run, family, event_type, view))""")
UNKNOWN_TYPE = ""           # a reading whose family names no event type


def _raw_text(event):
    raw = event.get("_raw")
    return raw if isinstance(raw, str) else json.dumps(raw) if raw else ""


def reading(event):
    """The event's one reading for typed analyzers, or None when no family reads it: {t, st, host, raw, eid, ref,
    family, event_type, fields, src, view}. event_type: the family's event_type(fields) as text, UNKNOWN_TYPE when
    it names none. eid scopes the event by its origin (source, host, time, raw); ref is the anomaly hits' hash."""
    from voyager import families
    fam, got, src, view, _status = families.read_view(event)
    if fam is None:
        return None
    raw, t = _raw_text(event), common.to_epoch(event.get("_time"))
    st, host = event.get("sourcetype") or "", event.get("host") or ""
    et = fam.event_type(got)
    return {"t": t, "st": st, "host": host, "raw": raw,
            "eid": hashlib.sha1(f"{st}\x1f{host}\x1f{t}\x1f{raw}".encode("utf-8", "replace")).digest()[:12],
            "ref": hashlib.sha1(f"{t}|{raw}".encode("utf-8", "replace")).digest()[:12],
            "family": fam.name, "event_type": UNKNOWN_TYPE if et is None else str(et), "fields": got, "src": src,
            "view": view}


def consumes_error(a):
    """Why a plugin's 4i declaration is wrong, or "" (discovery lists it as broken)."""
    from voyager import families
    if a.consumes and a.joins:
        return "an analyzer either consumes events or joins observations, not both"
    if a.consumes:
        if not isinstance(a.consumes, dict):
            return "consumes must be {family name: event types, or None for every event the family reads}"
        unknown = sorted(str(k) for k in a.consumes if families.get(k) is None)
        if unknown:
            return f"consumes names unknown families: {', '.join(unknown)}"
        for k, v in a.consumes.items():
            if v is not None and (isinstance(v, str) or not all(isinstance(x, str) for x in v)):
                return f"consumes[{k!r}] must be a set of event type names or None"
        if type(a).observe is Analyzer.observe:
            return "an analyzer that consumes events must define observe()"
    if a.joins and (isinstance(a.joins, str) or not all(x in ("session", "request", "object", "principal")
                                                         for x in a.joins)):
        return "joins must name scoped keys: session, request, object, principal"
    if isinstance(a.keeps, str) or not all(isinstance(k, str) for k in a.keeps):
        return "keeps must be a tuple of observation kinds"
    return ""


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
            return self.wants(reading(event))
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
        """Forget what the runs at or under `prefix` kept (that pull folder is removed). A module's evidence another
        run or module still cites stays."""
        under = "(run = ? OR substr(run, 1, ?) = ?)"
        args = (self.name, prefix, len(prefix) + 1, prefix + "/")
        for q in (("DELETE FROM an_obs WHERE analyzer = ? AND " + under, "DELETE FROM an_cov WHERE analyzer = ? AND "
                   + under, "DELETE FROM an_evidence WHERE eid NOT IN (SELECT eid FROM an_obs WHERE cites = 1)")
                  if self.module else ("DELETE FROM an_event WHERE analyzer = ? AND " + under,)):
            try:
                con.execute(q, args if "?" in q else ())
            except sqlite3.OperationalError:          # no table: nothing was kept
                pass

    def failed(self, con, run):
        """A module failed in this pull and what it kept of it was dropped: say so, so the pull never reads as a
        clean negative (coverage "failed")."""
        con.execute("INSERT INTO an_cov VALUES (?,?,'','','failed',1) ON CONFLICT (analyzer, run, family, "
                    "event_type, view) DO UPDATE SET n = n + 1", (self.name, run))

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
        kept more than once is read as often as the most any pull kept it."""
        db = Path(entities_dir) / "mapper.db"
        if not db.is_file():
            return
        con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
        try:
            try:
                cur = con.execute(
                    "SELECT kind, t, eid, ref, view, principal, session, request, object, cites, body, min(run), max(n), "
                    "min(r) FROM (SELECT kind, t, eid, ref, view, principal, session, request, object, cites, body, "
                    "run, count(*) AS n, min(rowid) AS r FROM an_obs WHERE analyzer = ? AND (? IS NULL OR kind = ?) "
                    "GROUP BY run, kind, eid, body) GROUP BY kind, eid, body ORDER BY t, 14",
                    (analyzer or self.name, kind, kind))
            except sqlite3.OperationalError:          # a mapper.db without the modules' tables
                return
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
        except sqlite3.OperationalError:
            return None
        finally:
            con.close()

    def findings(self, entities_dir):
        """A module's findings, as the incident report merges them (the network runs' finding dicts)."""
        return []

    def facts(self, entities_dir):
        """A module's (entities, relations) for incident_facts.json, in the shapes of voyager/analyzers/facts.py."""
        return [], []

    def coverage(self, entities_dir, found=0):
        """A module's coverage record (incident coverage.make): pulls it read, pulls it failed in, pulls made before
        it existed (not measured; never searched again for it). Joins-only modules: None (their inputs say it)."""
        from voyager.analyzers.incident import coverage as cv
        if not self.consumes:
            return None
        db = Path(entities_dir) / "mapper.db"
        runs, seen, failed = set(), 0, 0
        if db.is_file():
            con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
            try:
                try:
                    runs = {r for (r,) in con.execute("SELECT DISTINCT run FROM run_parsers")}
                except sqlite3.OperationalError:
                    runs = set()
                try:
                    rows = con.execute("SELECT run, view, sum(n) FROM an_cov WHERE analyzer = ? GROUP BY run, view",
                                       (self.name,)).fetchall()
                except sqlite3.OperationalError:
                    rows = []
            finally:
                con.close()
            mine = {r for r, _, _ in rows}
            seen = sum(n for _, v, n in rows if v == "seen")
            failed = len({r for r, v, _ in rows if v == "failed"})
            runs -= mine
        reason = (f"failed in {failed:,} pull(s)" if failed else "") + ("; " if failed and runs else "") + (
            f"not measured in {len(runs):,} pull(s) made before {self.name} existed" if runs else "")
        return cv.make(self.name, eligible=seen, scanned=seen, skipped=len(runs), failed=failed, found=found,
                       reason=reason)

    def analyze(self, events, out_dir, options):
        """Write this analyzer's outputs into out_dir; return a short summary for the command line."""
        raise NotImplementedError

    def __repr__(self):
        return f"<analyzer {self.name}>"
