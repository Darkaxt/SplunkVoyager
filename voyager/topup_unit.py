"""One top-up unit (round 4): one pull read again for one typed module, from its replay, all or nothing.

TopUpSink reads the replay through the ordinary window hooks (begin, observe, commit and their own coverage writes)
in ONE transaction, opening its own module only. Before it commits it reads the pull's windows (pull_window) and
the pull's search (`still`) again inside that transaction (D5): a pull changed while it was read rolls back. A
module that cannot be opened is that unit's gap and nothing else. Every committed unit, and every new or changed
gap, is one more top-up revision of the store (topup.bump), in the same transaction (ADD-1)."""
import re
import sqlite3
import sys
from collections import Counter
from contextlib import nullcontext

from voyager import analyzers as _analyzers
from voyager import topup
from voyager.mapper_store import RawSink, path, run_of

CHANGED = "not read: the pull changed while it was read"
FAILED_BEFORE = "it failed in this pull when it was made"       # its failure marker says so already: no gap


class TopUpSink(RawSink):
    """The unit's sink: no graph facts, no parser record, no other module, no window record. unit() swaps the
    module's rows of the pull for what the replay kept, or rolls everything back."""
    record_parsers = False

    def __init__(self, cdir, folder, meta, name, case=None):
        self.name, self.open_error = name, None
        super().__init__(cdir, folder, meta, case)
        self.con.execute("PRAGMA temp_store = FILE")
        self.failed_before = any(a.name == name for a in self.dead)       # its marker stays; never read again
        self.analyzers = [a for a in self.analyzers if a.name == name]
        self.dead = []
        self._dispatch()
        self.tags, self.alone = {}, False
        self.hook_failed = None

    def _opened(self):
        """The unit's own module only, opened here; why it could not be (open_error)."""
        a = _analyzers.installed().get(self.name)
        if a is None or getattr(a, "broken", False) or not getattr(a, "consumes", None):
            self.open_error = "the module is not available here"
            return []
        try:
            a.open(self.con)
        except Exception as e:                   # a plugin's bug: this unit's gap, the others go on
            self.open_error = f"{type(e).__name__}: {e}"
            return []
        return [a]

    def _fail(self, a, hook, e):
        """A hook failing in a top-up: the module stops reading; the unit rolls back (no marker, nothing kept)."""
        sys.stderr.write(f"analyzer {a.name}: {hook} failed in a top-up ({type(e).__name__}: {e}); this pull keeps "
                         f"what it held\n")
        self.analyzers = []
        self._dispatch()
        self.hook_failed = hook

    def unit(self, windows, still=None, pin=None, boundary=nullcontext, legacy=None):
        """("committed", None) or ("not updated", why). `windows`: [(window {n, earliest, latest}, row batches)],
        every committed window of the pull. A rollback writes the pull's gap (an_gap) in a transaction of its own;
        an exception (a crash, a Stop) rolls back and writes nothing."""
        if self.failed_before:
            return "not updated", FAILED_BEFORE
        if self.open_error or not self.typed:
            return "not updated", f"could not be opened: {self.open_error or 'the module is not available here'}"
        a, con = self.typed[0], self.con
        con.execute("BEGIN IMMEDIATE")
        try:
            why = self._read(a, list(windows), still, pin, legacy)
            if why is None:
                topup.bump(con)
                with boundary():
                    con.execute("COMMIT")
                return "committed", None
            con.execute("ROLLBACK")
        except BaseException:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        return "not updated", why

    def _read(self, a, windows, still, pin, legacy):
        con, run = self.con, self.run
        held = _held(con, run)
        if pin is not None and held != pin:
            return CHANGED
        ledger = held
        if legacy:
            from voyager.topup_legacy import imported
            proof, held = legacy
            if imported(con, run) != proof:
                return CHANGED
        got = {int(w["n"]): (float(w["earliest"]), float(w["latest"])) for w, _ in windows}
        if len(got) != len(windows) or set(got) != set(held) or any(
                None in held[n][:2] or (float(held[n][0]), float(held[n][1])) != b for n, b in got.items()):
            return "not read: the pull's windows changed"
        if still is not None and not still():
            return "not read: the pull's search changed"
        mark = con.execute("SELECT coalesce(max(rowid), 0) FROM an_obs").fetchone()[0]
        before = self._cov(a)
        short = unknown = 0
        for w, batches in windows:
            self.on_begin(w)
            count = 0
            for rows in batches:
                count += len(rows)
                self.rows(rows)
            self.on_commit(w)
            records = held[int(w["n"])][2]
            if records is None:
                unknown += 1
            elif count < int(records):
                short += 1
        if _held(con, run) != ledger or (still is not None and not still()):      # D5: at the swap, in the transaction
            return CHANGED
        if self.hook_failed:
            return "it failed while reading them again"
        if unknown:
            return "a window's held record count is not known"
        if short:
            return f"{short:,} window(s) returned fewer records than they held"
        new = self._cov(a) - before                 # additive writes: what this reading counted
        for v in _analyzers.base.UNREAD:            # an input held unread, not read again as unread (A4)
            # New Actions readers no longer write the historical size marker.
            # Replace its count only together with the verified complete run.
            if a.name == 'actions' and v == 'oversized':
                continue
            if sum(n for k, n in new.items() if k[2] == v) < sum(n for k, n in before.items() if k[2] == v):
                return "previous unread inputs not confirmed"
        lost = self._unmatched(a, mark)
        if lost:
            return f"{lost:,} observation(s) held were not found again"
        if still is not None and not still():
            return CHANGED
        con.execute("DELETE FROM an_obs WHERE analyzer = ? AND run = ? AND rowid <= ?", (a.name, run, mark))
        con.execute("DELETE FROM an_cov WHERE analyzer = ? AND run = ? AND view != 'failed'", (a.name, run))
        con.executemany("INSERT INTO an_cov VALUES (?,?,?,?,?,?)",
                        [(a.name, run, *k, n) for k, n in sorted(new.items()) if n > 0])
        if legacy:
            # The complete replay covers all imported chunks. Never leave manifest IDs in the store's stamps.
            con.execute("DELETE FROM an_win WHERE analyzer=? AND run=?", (a.name, run))
            con.executemany("INSERT INTO an_win(analyzer, run, n, ver) VALUES (?,?,?,?)",
                            [(a.name, run, n, int(getattr(a, 'selection_version', 1))) for n in ledger])
        con.execute("DELETE FROM an_gap WHERE analyzer = ? AND run = ?", (a.name, run))
        return None

    def _cov(self, a):
        return Counter({(f, et, v): n for f, et, v, n in self.con.execute(
            "SELECT family, event_type, view, n FROM an_cov WHERE analyzer = ? AND run = ? AND view != 'failed'",
            (a.name, self.run))})

    _COLS = ("kind", "t", "eid", "ref", "view", "principal", "session", "request", "object", "cites")

    def _unmatched(self, a, mark):
        """How many of the module's held observations of the pull (rowid <= mark) the replay did not keep again,
        each held occurrence needing one occurrence of its own (time, event, references, citation and body
        alike, NULL as NULL), compared on disk. The module's `topup_added` fields (a field its current selection
        adds, absent from what it held) are left out of a second pass only, for held rows without them."""
        con, cols = self.con, ", ".join(self._COLS)
        on = " AND ".join(f"h.{c} IS g.{c}" for c in self._COLS)
        for t in ("tu_h", "tu_g", "tu_m"):
            con.execute(f"DROP TABLE IF EXISTS temp.{t}")
        con.execute(f"CREATE TEMP TABLE tu_h AS SELECT rowid AS rid, {cols}, body FROM an_obs WHERE analyzer = ? AND "
                    f"run = ? AND rowid <= ?", (a.name, self.run, mark))
        con.execute(f"CREATE TEMP TABLE tu_g AS SELECT rowid AS rid, {cols}, body FROM an_obs WHERE rowid > ? AND "
                    f"+analyzer = ? AND +run = ?", (mark, a.name, self.run))
        passes = [("body", "body", "")] + [
            ("json(body)", f"CASE WHEN json_valid(body) THEN json_remove(body, '$.{f}') END",
             f"WHERE json_valid(body) AND json_type(body, '$.{f}') IS NULL")
            for f in getattr(a, "topup_added", ()) if re.fullmatch(r"[a-z_]+", f)]
        try:
            for hb, gb, where in passes:
                con.execute(
                    f"CREATE TEMP TABLE tu_m AS SELECT h.rid AS hr, g.rid AS gr FROM "
                    f"(SELECT rid, {cols}, {hb} AS b, row_number() OVER (PARTITION BY {cols}, {hb} ORDER BY rid) AS k "
                    f"FROM temp.tu_h {where}) h JOIN "
                    f"(SELECT rid, {cols}, {gb} AS b, row_number() OVER (PARTITION BY {cols}, {gb} ORDER BY rid) AS k "
                    f"FROM temp.tu_g) g ON {on} AND h.b IS g.b AND h.k = g.k")
                con.execute("DELETE FROM temp.tu_h WHERE rid IN (SELECT hr FROM temp.tu_m)")
                con.execute("DELETE FROM temp.tu_g WHERE rid IN (SELECT gr FROM temp.tu_m)")
                con.execute("DROP TABLE temp.tu_m")
            return con.execute("SELECT count(*) FROM temp.tu_h").fetchone()[0]
        finally:
            for t in ("tu_h", "tu_g", "tu_m"):
                con.execute(f"DROP TABLE IF EXISTS temp.{t}")


def write_gap(con, names, run, reason, boundary=nullcontext):
    """The pull `run` is not updated for the modules `names`, and why (an_gap), in a transaction of its own; a new
    gap, or one whose reason changed, is one more top-up revision (an identical one is not)."""
    from datetime import datetime
    at = datetime.now().isoformat(timespec="seconds")
    con.execute("BEGIN IMMEDIATE")
    try:
        con.execute(_analyzers.base.GAP_TABLE)
        old = dict(con.execute(f"SELECT analyzer, reason FROM an_gap WHERE run = ? AND analyzer IN "
                               f"({','.join('?' * len(names))})", (run, *names)))
        con.executemany("INSERT OR REPLACE INTO an_gap (analyzer, run, reason, at) VALUES (?,?,?,?)",
                        [(n, run, str(reason), at) for n in names])
        if any(old.get(n) != str(reason) for n in names):
            topup.bump(con)
        with boundary():
            con.execute("COMMIT")
    except BaseException:
        if con.in_transaction:
            con.execute("ROLLBACK")
        raise


def _connect(cdir):
    con = sqlite3.connect(path(cdir), isolation_level=None, timeout=300)
    con.execute("PRAGMA busy_timeout=300000")
    return con


def topup_gap(cdir, folder, names, reason, boundary=nullcontext):
    """write_gap for a pull no unit could read (its search or windows changed): nothing else is written. A store
    that cannot record it fails the attempt (StoreFailed): it is never a success."""
    try:
        con = _connect(cdir)
        try:
            write_gap(con, names, run_of(cdir, folder), reason, boundary)
        finally:
            con.close()
    except sqlite3.Error as e:
        raise topup.StoreFailed(f"the store could not record a gap ({e})") from e


def _held(con, run):
    return {int(n): (e, lt, r) for n, e, lt, r in con.execute(
        "SELECT n, earliest, latest, records FROM pull_window WHERE run = ?", (run,))}


def pull_windows(cdir, run):
    """Pin the committed bounds AND counts before starting a replay."""
    db = path(cdir)
    if not db.is_file():
        return {}
    con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True, timeout=300)
    try:
        return _held(con, run)
    except sqlite3.OperationalError:
        return {}
    finally:
        con.close()


def topup_unit(cdir, folder, meta, name, windows, still=None, pin=None, boundary=nullcontext, legacy=None):
    """One top-up unit: the pull `folder` read again for the module `name` (TopUpSink.unit). A unit that cannot be
    opened, or rolls back, is its pull's gap (an_gap) with why; the held data stays."""
    try:
        s = TopUpSink(cdir, folder, meta, name)
    except Exception as e:                       # the store or the sink could not be opened
        status, why = "not updated", f"could not be opened: {type(e).__name__}: {e}"
    else:
        try:
            status, why = s.unit(windows, still, pin, boundary, legacy)
        finally:
            s.close()
    if why is not None and why != FAILED_BEFORE:
        topup_gap(cdir, folder, [name], why, boundary)
    return status, why
