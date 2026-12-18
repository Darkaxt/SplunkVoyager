"""Read-only SQLite connection and case-digest Reader for voyager.mapper_store."""
from collections import defaultdict
from pathlib import Path
import sqlite3


def connect(cdir, readonly=True, timeout=5.0):
    """A connection to the case's store, None when there is none yet (nothing is created).

    Read-only by default (no DDL, never takes a SQLite write lock while a pull holds BEGIN IMMEDIATE)."""
    from . import mapper_store as _ms
    p = _ms.path(cdir)
    if not p.is_file():
        return None
    if readonly:
        return sqlite3.connect(f"file:{p.resolve().as_posix()}?mode=ro", uri=True, timeout=timeout)
    con = sqlite3.connect(p, timeout=max(300, timeout))
    con.execute(f"PRAGMA busy_timeout={max(300, timeout) * 1000}")
    try:
        con.execute("PRAGMA journal_mode=WAL")
    except sqlite3.OperationalError:
        pass
    con.executescript(_ms.SCHEMA)
    _ms._open_analyzers(con)
    return con


def stage1(cdir, run, col="count"):
    """pivot_graph.stage1_nodes from the store."""
    nodes = {}
    con = connect(cdir)
    if con is None:
        return nodes
    try:
        try:
            rows = con.execute("SELECT idx, st, t, n FROM s1 WHERE run = ? AND col = ? ORDER BY idx, st, t",
                               (run, col))
        except sqlite3.OperationalError as e:
            if "no such table" in str(e).lower():
                return nodes
            raise
        for idx, st, t, n in rows:
            d = nodes.setdefault((idx, st), {"count": 0, "bins": defaultdict(int)})
            d["count"] += n
            d["bins"][t] += n
    finally:
        con.close()
    return nodes


class Reader:
    """What the digest reads of one case's pulls."""
    def __init__(self, cdir):
        self.cdir = Path(cdir)
        self.con = connect(cdir)
        self._tables = (
            {r[0] for r in self.con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if self.con is not None else set()
        )

    def close(self):
        if self.con is not None:
            self.con.close()

    def pull(self, run, tag):
        if self.con is None or "pt" not in self._tables:
            return None
        row = self.con.execute("SELECT nev, tmin, tmax FROM pt WHERE run = ? AND tag = ?", (run, tag)).fetchone()
        if row is None:
            return None
        bins = dict(self.con.execute("SELECT b, n FROM pt_bin WHERE run = ? AND tag = ?", (run, tag))) if "pt_bin" in self._tables else {}
        var = dict(self.con.execute("SELECT label, n FROM pt_var WHERE run = ? AND tag = ?", (run, tag))) if "pt_var" in self._tables else {}
        return {"nev": row[0], "tmin": row[1], "tmax": row[2], "bins": bins, "variants": var}

    def events(self, run):
        if self.con is None or "pull_window" not in self._tables:
            return 0
        return self.con.execute("SELECT coalesce(sum(records), 0) FROM pull_window WHERE run = ?", (run,)).fetchone()[0]

    def entities(self, run, tag):
        """[(typ, low, val, n, tmin, tmax, {60-s bin: n})] of one value in one pull."""
        if self.con is None or "ent" not in self._tables:
            return []
        bins = defaultdict(dict)
        if "ent_bin" in self._tables:
            for typ, low, b, n in self.con.execute("SELECT typ, low, b, n FROM ent_bin WHERE run = ? AND tag = ?", (run, tag)):
                bins[(typ, low)][b] = n
        return [(typ, low, val, n, tmin, tmax, bins.get((typ, low), {})) for typ, low, val, n, tmin, tmax in
                self.con.execute("SELECT typ, low, val, n, tmin, tmax FROM ent WHERE run = ? AND tag = ? ORDER BY typ, low",
                                 (run, tag))]

    def samples(self, run, tag):
        """{(typ, low): [(sample event id, t)]} of one value in one pull."""
        out = defaultdict(list)
        if self.con is None or not {"ent_sample", "sample_ev"} <= self._tables:
            return out
        for typ, low, ev, t in self.con.execute(
                "SELECT s.typ, s.low, s.ev, e.t FROM ent_sample s JOIN sample_ev e ON e.id = s.ev WHERE s.run = ? "
                "AND s.tag = ? ORDER BY s.typ, s.low, s.i", (run, tag)):
            out[(typ, low)].append((ev, t))
        return out

    def co(self, run, tag):
        if self.con is None or "co" not in self._tables:
            return []
        out = []
        has_bin = "co_bin" in self._tables
        for a, b, n, tmin, tmax in self.con.execute("SELECT a, b, n, tmin, tmax FROM co WHERE run = ? AND tag = ? "
                                                    "ORDER BY a, b", (run, tag)).fetchall():
            bins = dict(self.con.execute("SELECT bin, n FROM co_bin WHERE a = ? AND b = ? AND run = ? AND tag = ?",
                                         (a, b, run, tag))) if has_bin else {}
            out.append((a, b, n, tmin, tmax, bins))
        return out

    def co_samples(self, a, b):
        if self.con is None or not {"co_sample", "sample_ev"} <= self._tables:
            return []
        return self.con.execute("SELECT s.t, e.raw, s.idx, s.st FROM co_sample s JOIN sample_ev e ON e.id = s.ev "
                                "WHERE s.a = ? AND s.b = ? ORDER BY s.i", (a, b)).fetchall()

    def texts(self, ids):
        out = {}
        if self.con is None or "sample_ev" not in self._tables:
            return out
        ids = list(ids)
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            out.update(self.con.execute(f"SELECT id, raw FROM sample_ev WHERE id IN ({','.join('?' * len(chunk))})",
                                        chunk))
        return out


def has_auth(cdir):
    con = connect(cdir)
    if con is None:
        return False
    try:
        return con.execute("SELECT 1 FROM pull_window WHERE run IN (SELECT run FROM pt UNION SELECT run FROM auth_stat) "
                           "LIMIT 1").fetchone() is not None
    except sqlite3.OperationalError:
        return False
    finally:
        con.close()
