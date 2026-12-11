"""The analyzer interface (P1).

An analyzer declares which events it wants (sourcetype substrings and/or regexes over _raw), keeps them while the
entity mapper pulls (raw events are not kept after a pull), and later analyses what it kept, streaming.
"""
import re
import sqlite3
from pathlib import Path

from voyager import common

EVENT_TABLE = """CREATE TABLE IF NOT EXISTS an_event(
    analyzer TEXT NOT NULL, run TEXT, t REAL, st TEXT, host TEXT, raw TEXT)"""
EVENT_INDEX = "CREATE INDEX IF NOT EXISTS an_event_by_time ON an_event(analyzer, t)"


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

    def selects(self, event):
        if self._st_selected(event.get("sourcetype") or ""):
            return True
        if not self.patterns:
            return False
        raw = event.get("_raw") or ""
        return bool(raw) and any(r.search(raw) for r in self._regexes())

    # pull-time hooks: the entity mapper calls open() once per mapper.db and ingest() for every event
    def open(self, con):
        con.execute(EVENT_TABLE)
        con.execute(EVENT_INDEX)

    def ingest(self, con, run, event):
        """Keep a selected event whole (N1). Returns whether it was kept."""
        if not self.selects(event):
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
        """Forget what the runs at or under `prefix` kept (that pull folder is removed)."""
        try:
            con.execute("DELETE FROM an_event WHERE analyzer = ? AND (run = ? OR substr(run, 1, ?) = ?)",
                        (self.name, prefix, len(prefix) + 1, prefix + "/"))
        except sqlite3.OperationalError:              # no table: nothing was kept
            pass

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

    def analyze(self, events, out_dir, options):
        """Write this analyzer's outputs into out_dir; return a short summary for the command line."""
        raise NotImplementedError

    def __repr__(self):
        return f"<analyzer {self.name}>"
