"""
graph.db: one SQLite file per investigation (and, later, the shared knowledge graph), schema below.

Relation totals are never stored: they are aggregated from provenance rows. A search is one (run, SPL hash):
its windows don't overlap, so its count is the sum over its windows. Searches can overlap (the same transform run
again, over a wider range, or a machine's next step finding the same events), so a relation's count is the most
events any one search saw it in, never the sum across searches; first = min and last = max over all rows. Each
provenance row belongs to one (run, window), and ingesting a window replaces that window's rows, so ingest is
idempotent per window and the result doesn't depend on the order windows arrive in (newest first or oldest
first give the same graph). `seen-with` is symmetric: found from the other side, it adds to the existing
relation instead of drawing a second one.

Every write bumps a change version; entities and relations remember the version that last touched them, so a
page can ask for the changes since the version it has.
"""
import json
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path

SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS entities (
    id INTEGER PRIMARY KEY, kind TEXT NOT NULL, key TEXT NOT NULL, attrs TEXT NOT NULL DEFAULT '{}',
    version INTEGER NOT NULL, UNIQUE (kind, key));
CREATE TABLE IF NOT EXISTS relations (
    id INTEGER PRIMARY KEY, src INTEGER NOT NULL, dst INTEGER NOT NULL, rel TEXT NOT NULL,
    version INTEGER NOT NULL, UNIQUE (src, dst, rel));
CREATE INDEX IF NOT EXISTS relations_dst ON relations (dst);
CREATE INDEX IF NOT EXISTS relations_version ON relations (version);
CREATE INDEX IF NOT EXISTS entities_version ON entities (version);
CREATE TABLE IF NOT EXISTS runs (id TEXT PRIMARY KEY, created REAL NOT NULL, meta TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS windows (
    run TEXT NOT NULL, n INTEGER NOT NULL, earliest REAL, latest REAL, spl_hash TEXT, summary TEXT,
    version INTEGER NOT NULL, PRIMARY KEY (run, n));
CREATE TABLE IF NOT EXISTS provenance (
    id INTEGER PRIMARY KEY, relation INTEGER NOT NULL, run TEXT NOT NULL, n INTEGER NOT NULL,
    idx TEXT, sourcetype TEXT, parser TEXT, parser_version TEXT,
    count INTEGER NOT NULL, first REAL, last REAL, excerpt TEXT);
CREATE INDEX IF NOT EXISTS provenance_relation ON provenance (relation);
CREATE INDEX IF NOT EXISTS provenance_window ON provenance (run, n);
"""


def totals(rid="r.id"):
    """The SELECT columns count, first, last of the relation whose id is the SQL expression `rid`."""
    return (f"COALESCE((SELECT MAX(c) FROM (SELECT SUM(p.count) c FROM provenance p LEFT JOIN windows w "
            f"ON w.run=p.run AND w.n=p.n WHERE p.relation={rid} GROUP BY p.run, w.spl_hash)), 0) count, "
            f"(SELECT MIN(first) FROM provenance WHERE relation={rid}) first, "
            f"(SELECT MAX(last) FROM provenance WHERE relation={rid}) last")


class StoreVersionError(Exception):
    """graph.db was written by a newer Voyager."""


@dataclass(frozen=True)
class Fact:
    src: tuple
    dst: tuple
    rel: str
    count: int
    first: float
    last: float
    index: str
    sourcetype: str
    parser: str
    parser_version: str
    excerpt: str


def open_store(path):
    return Store(Path(path))


class Store:
    def __init__(self, path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path), timeout=30, isolation_level=None, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA busy_timeout=30000")
        self.db.execute("PRAGMA foreign_keys=OFF")
        row = None
        try:
            row = self.db.execute("SELECT v FROM meta WHERE k='schema_version'").fetchone()
        except sqlite3.OperationalError:
            pass                                    # new file
        if row is not None and int(row[0]) > SCHEMA_VERSION:
            self.db.close()
            raise StoreVersionError(f"{path} has schema {row[0]}; this Voyager reads up to {SCHEMA_VERSION}. Update Voyager.")
        if row is None:
            self.db.execute("BEGIN IMMEDIATE")
            for stmt in SCHEMA.split(";"):          # executescript would commit the open transaction
                if stmt.strip():
                    self.db.execute(stmt)
            self.db.execute("INSERT OR IGNORE INTO meta VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))
            self.db.execute("INSERT OR IGNORE INTO meta VALUES ('version', '0')")
            self.db.execute("COMMIT")

    def close(self):
        self.db.close()

    # ------------------------------------------------------------------ writes
    def _entity(self, kind, key, v):
        cur = self.db.execute("INSERT INTO entities (kind, key, version) VALUES (?, ?, ?) "
                              "ON CONFLICT (kind, key) DO NOTHING RETURNING id", (kind, key, v)).fetchone()
        if cur:
            return cur[0]
        return self.db.execute("SELECT id FROM entities WHERE kind=? AND key=?", (kind, key)).fetchone()[0]

    def ingest_window(self, run_id, window, spl_hash, facts, summary):
        """Replace the facts of one window of a run, in one transaction. Returns the new change version."""
        # fold the window's facts first (one row per relation and source), so the transaction is short
        rows = {}
        for f in facts:
            k = (f.src, f.dst, f.rel, f.index, f.sourcetype, f.parser, f.parser_version)
            r = rows.get(k)
            if r is None:
                rows[k] = [f.count, f.first, f.last, f.excerpt]
            else:
                r[0] += f.count
                r[1] = min(r[1], f.first)
                r[2] = max(r[2], f.last)
        n = int(window["n"])
        db = self.db
        db.execute("BEGIN IMMEDIATE")
        try:
            v = int(db.execute("SELECT v FROM meta WHERE k='version'").fetchone()[0]) + 1
            db.execute("INSERT OR IGNORE INTO runs (id, created) VALUES (?, ?)", (run_id, time.time()))
            # relations that lose rows of an earlier ingest of this window change too
            db.execute("UPDATE relations SET version=? WHERE id IN (SELECT relation FROM provenance WHERE run=? AND n=?)",
                       (v, run_id, n))
            db.execute("DELETE FROM provenance WHERE run=? AND n=?", (run_id, n))
            for (src, dst, rel, idx, st, parser, pv), (count, first, last, excerpt) in rows.items():
                s, d = self._entity(src[0], src[1], v), self._entity(dst[0], dst[1], v)
                if rel == "seen-with" and db.execute("SELECT 1 FROM relations WHERE src=? AND dst=? AND rel=?",
                                                     (d, s, rel)).fetchone():
                    s, d = d, s                         # symmetric: add to the relation found from the other side
                rid = db.execute("INSERT INTO relations (src, dst, rel, version) VALUES (?, ?, ?, ?) "
                                 "ON CONFLICT (src, dst, rel) DO UPDATE SET version=excluded.version RETURNING id",
                                 (s, d, rel, v)).fetchone()[0]
                db.execute("INSERT INTO provenance (relation, run, n, idx, sourcetype, parser, parser_version, count, "
                           "first, last, excerpt) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                           (rid, run_id, n, idx, st, parser, pv, count, first, last, excerpt))
            db.execute("INSERT INTO windows (run, n, earliest, latest, spl_hash, summary, version) "
                       "VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (run, n) DO UPDATE SET earliest=excluded.earliest, "
                       "latest=excluded.latest, spl_hash=excluded.spl_hash, summary=excluded.summary, "
                       "version=excluded.version",
                       (run_id, n, window.get("earliest"), window.get("latest"), spl_hash, json.dumps(summary), v))
            db.execute("UPDATE meta SET v=? WHERE k='version'", (str(v),))
            db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise
        return v

    def set_run_meta(self, run_id, meta):
        self.db.execute("INSERT INTO runs (id, created, meta) VALUES (?, ?, ?) ON CONFLICT (id) DO UPDATE SET "
                        "meta=excluded.meta", (run_id, time.time(), json.dumps(meta)))

    # ------------------------------------------------------------------ reads
    def version(self):
        return int(self.db.execute("SELECT v FROM meta WHERE k='version'").fetchone()[0])

    def window_done(self, run_id, n):
        return self.db.execute("SELECT 1 FROM windows WHERE run=? AND n=?", (run_id, int(n))).fetchone() is not None

    _REL = ("SELECT r.id, r.src sid, r.dst did, se.kind sk, se.key skey, de.kind dk, de.key dkey, r.rel, "
            + totals() + " FROM relations r JOIN entities se ON se.id=r.src JOIN entities de ON de.id=r.dst ")

    @staticmethod
    def _rel_row(r):
        return {"id": r["id"], "sid": r["sid"], "did": r["did"], "src": [r["sk"], r["skey"]], "dst": [r["dk"], r["dkey"]], "rel": r["rel"],
                "count": r["count"], "first": r["first"], "last": r["last"]}

    def changes_since(self, since):
        """Entities and relations touched after version `since`, read in one snapshot. A relation with count 0 lost
        all its rows (a window re-ingested without it): the page drops it."""
        db = self.db
        db.execute("BEGIN")
        try:
            v = self.version()
            ents = [{"kind": r["kind"], "key": r["key"], "attrs": json.loads(r["attrs"])} for r in
                    db.execute("SELECT kind, key, attrs FROM entities WHERE version>? ORDER BY id", (since,))]
            rels = [self._rel_row(r) for r in
                    db.execute(self._REL + "WHERE r.version>? ORDER BY r.id", (since,))]
        finally:
            db.execute("COMMIT")
        return {"version": v, "entities": ents, "relations": rels}

    def node(self, kind, key):
        r = self.db.execute("SELECT id, kind, key, attrs FROM entities WHERE kind=? AND key=?", (kind, key)).fetchone()
        if r is None:
            return None
        degree = self.db.execute("SELECT COUNT(*) FROM relations WHERE src=? OR dst=?", (r["id"], r["id"])).fetchone()[0]
        return {"kind": r["kind"], "key": r["key"], "attrs": json.loads(r["attrs"]), "degree": degree}

    def neighbours(self, kind, key, nkind=None, offset=0, limit=50):
        """The node's relations with the entity at the other end, most events first, one page at a time."""
        me = self.db.execute("SELECT id FROM entities WHERE kind=? AND key=?", (kind, key)).fetchone()
        if me is None:
            return []
        q = ("SELECT r.id, r.rel, o.kind, o.key, CASE WHEN r.src=? THEN 'out' ELSE 'in' END dir, "
             + totals() + " FROM relations r JOIN entities o ON o.id = CASE WHEN r.src=? THEN r.dst ELSE r.src END "
             "WHERE (r.src=? OR r.dst=?)")
        args = [me[0]] * 4
        if nkind:
            q += " AND o.kind=?"
            args.append(nkind)
        q += " ORDER BY count DESC, o.kind, o.key LIMIT ? OFFSET ?"
        args += [int(limit), int(offset)]
        return [dict(r) for r in self.db.execute(q, args)]

    def provenance(self, rel_id):
        q = ("SELECT p.run, p.n, p.idx, p.sourcetype, p.parser, p.parser_version, p.count, p.first, p.last, "
             "p.excerpt, w.earliest, w.latest, w.spl_hash FROM provenance p "
             "LEFT JOIN windows w ON w.run=p.run AND w.n=p.n WHERE p.relation=? ORDER BY p.last DESC")
        return [dict(r) for r in self.db.execute(q, (int(rel_id),))]

    def run_entities(self, run_id):
        """Entities at either end of a relation that run `run_id` gave evidence for (a machine's next frontier)."""
        q = ("SELECT DISTINCT e.kind, e.key FROM provenance p JOIN relations r ON r.id=p.relation "
             "JOIN entities e ON e.id=r.src OR e.id=r.dst WHERE p.run=? ORDER BY e.kind, e.key")
        return [(r[0], r[1]) for r in self.db.execute(q, (run_id,))]

    def runs(self):
        out = []
        for r in self.db.execute("SELECT id, created, meta FROM runs ORDER BY created"):
            ws = [{"n": w["n"], "earliest": w["earliest"], "latest": w["latest"], "summary": json.loads(w["summary"] or "{}")}
                  for w in self.db.execute("SELECT n, earliest, latest, summary FROM windows WHERE run=? ORDER BY n",
                                           (r["id"],))]
            out.append({"id": r["id"], "created": r["created"], "meta": json.loads(r["meta"]), "windows": ws})
        return out
