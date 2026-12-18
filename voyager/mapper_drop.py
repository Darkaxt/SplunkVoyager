"""Batched run-removal (drop) and sample/evidence garbage collection for voyager.mapper_store."""
import sqlite3

from . import analyzers as _analyzers


class DropBusy(RuntimeError):
    """A reader kept the log from being emptied: the drop stopped where it was, and is finished when run again."""


# examples (sample_ev ids) the dropped rows pointed to: kept in the database, so a stopped drop finishes them
_SAMPLE_REFS = (("ent_sample", "ev"), ("co_sample", "ev"), ("kind", "ev"), ("kind_ex", "ev"))


def _drop_tables(con):
    """(table, key columns) for every table holding rows per run."""
    from . import mapper_store as _ms, process_linkage as _pl
    from voyager.analyzers.anomalies import TABLES as an_tables
    from voyager.analyzers.auth.store import TABLES as auth_tables
    out = []
    for t in (_ms.RUN_TABLES + tuple(an_tables) + tuple(auth_tables) + ("an_event",)
              + _analyzers.base.MODULE_TABLES + _pl.TABLES):
        info = con.execute(f"PRAGMA table_info({t})").fetchall()
        cols = [r[1] for r in info]
        if "run" not in cols:
            continue
        rowid = not con.execute("SELECT 1 FROM sqlite_master WHERE name = ? AND sql LIKE '%WITHOUT ROWID%'",
                                (t,)).fetchone()
        key = ["rowid"] if rowid else [r[1] for r in sorted((r for r in info if r[5]), key=lambda r: r[5])]
        out.append((t, key))
    return out


def _batches(con, db):
    """Commit, let tests look at the log, and empty it so the next batch starts from nothing. When a reader keeps
    it from being emptied, stop (DropBusy) rather than let the log grow batch after batch; what was committed stays
    removed and the next run goes on from there."""
    from . import mapper_store as _ms
    con.execute("COMMIT")
    if _ms._DROP_HOOK:
        _ms._DROP_HOOK(db)
    con.execute(f"PRAGMA busy_timeout={int(_ms.CHECKPOINT_WAIT_MS)}")
    try:
        busy, log, _ = con.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
    except sqlite3.OperationalError as e:
        raise DropBusy(f"the database log could not be emptied ({e}); run the removal again") from e
    finally:
        con.execute("PRAGMA busy_timeout=300000")
    if busy or log > 0:                     # TRUNCATE leaves an empty log (-1: not in WAL mode)
        raise DropBusy("another program is reading the database, so its log could not be emptied; the removal "
                       "stopped and goes on when run again")


def _sweep_seq(con, db):
    """Remove the entity and kind names no seq_bin row uses any more, after a removal took seq_bin rows (marked in
    the same commit, so a removal stopped before this finishes it next time). One read of seq_bin, in the same write
    transaction as the deletes so no pull can start using a name between them; the names are few."""
    if not con.execute("SELECT 1 FROM mapper_meta WHERE key = 'seq_sweep'").fetchone():
        return
    con.execute("BEGIN IMMEDIATE")
    lows, sigs = set(), set()
    for lo, sg in con.execute("SELECT low, sig FROM seq_bin"):
        lows.add(lo)
        sigs.add(sg)
    for t, used in (("seq_low", lows), ("seq_sig", sigs)):
        con.executemany(f"DELETE FROM {t} WHERE id = ?",
                        [(i,) for (i,) in con.execute(f"SELECT id FROM {t}").fetchall() if i not in used])
    con.execute("DELETE FROM mapper_meta WHERE key = 'seq_sweep'")
    _batches(con, db)


def drop(cdir, prefix, batch=None):
    """Forget what the runs at or under `prefix` (a folder relative to the case) kept: called when that folder is
    removed (pulled again, new range, value removed, search discarded).

    Rows go in small committed batches (DROP_BATCH), so throwing a large search away never needs a log the size
    of the search; a drop stopped half way is finished by the next one. The examples the removed rows pointed to
    are removed last, each batch checked again against every row that may point to it."""
    from . import mapper_store as _ms
    p = _ms.path(cdir)
    if not p.is_file():
        return
    batch = batch or _ms.DROP_BATCH
    pre = prefix.rstrip("/")
    con = sqlite3.connect(p, timeout=300, isolation_level=None)
    con.execute("PRAGMA busy_timeout=300000")
    try:
        try:
            con.execute("PRAGMA journal_mode=WAL")
        except sqlite3.OperationalError:
            pass
        con.executescript(_ms.SCHEMA)
        con.execute("CREATE TABLE IF NOT EXISTS pull_window (run TEXT NOT NULL, n INTEGER NOT NULL, earliest REAL, "
                    "latest REAL, records INTEGER, finished TEXT, PRIMARY KEY (run, n))")
        con.execute("CREATE TABLE IF NOT EXISTS drop_cand (ev INTEGER PRIMARY KEY)")
        modules = bool(con.execute("SELECT 1 FROM sqlite_master WHERE name = 'an_obs'").fetchone())
        if modules:                                     # the evidence the removed observations cited, checked last
            con.execute("CREATE TABLE IF NOT EXISTS an_drop_cand (eid BLOB PRIMARY KEY)")
        found = _ms._open_analyzers(con)
        if con.execute("SELECT 1 FROM sqlite_master WHERE name = 'auth_seen'").fetchone():
            from voyager.analyzers.auth.store import _rehome_auth
            while True:                                 # the events another, staying run also read move to it first
                con.execute("BEGIN IMMEDIATE")
                moved = _rehome_auth(con, pre, limit=batch)
                _batches(con, p)
                if not moved:
                    break
        cond = "run >= ? AND run < ? AND (run = ? OR substr(run, 1, ?) = ?)"
        cargs = [pre, pre + "0", pre, len(pre) + 1, pre + "/"]
        # seq_bin names its pull through seq_pair: emptied first, so a drop stopped between them leaves no row
        # without its pull
        seq = [("seq_bin", ["pair", "low", "b", "sig"], f"pair IN (SELECT id FROM seq_pair WHERE {cond})")]
        for t, key, where in seq + [(t, key, cond) for t, key in _drop_tables(con) if t != "seq_pair"]:
            args = list(cargs)
            ref = dict(_SAMPLE_REFS).get(t)
            cand = "drop_cand"
            if t == "an_obs":                           # 4i: the module evidence these rows cite
                ref, cand = "CASE WHEN cites = 1 THEN eid END", "an_drop_cand"
            kc = ", ".join(key)
            cur = None
            while True:
                con.execute("BEGIN IMMEDIATE")
                after = f" AND ({kc}) > ({', '.join('?' * len(key))})" if cur else ""
                rows = con.execute(f"SELECT {kc}{', ' + ref if ref else ''} FROM {t} WHERE {where}{after} "
                                   f"ORDER BY {kc} LIMIT ?", args + list(cur or ()) + [batch]).fetchall()
                if not rows:
                    con.execute("COMMIT")
                    break
                n = len(key)
                if ref:
                    con.executemany(f"INSERT OR IGNORE INTO {cand} VALUES (?)", [(r[n],) for r in rows
                                                                                if r[n] is not None])
                con.executemany(f"DELETE FROM {t} WHERE {' AND '.join(k + ' = ?' for k in key)}",
                                [r[:n] for r in rows])
                if t == "seq_bin":                      # its entity and kind names may now be used by nothing
                    con.execute("INSERT OR REPLACE INTO mapper_meta VALUES ('seq_sweep', '1')")
                cur = rows[-1][:n]
                _batches(con, p)
        while True:     # a pull's name goes only when none of its bins is left (one written meanwhile stops it)
            con.execute("BEGIN IMMEDIATE")
            ids = [i for (i,) in con.execute(f"SELECT id FROM seq_pair WHERE {cond} ORDER BY id LIMIT ?",
                                             cargs + [batch])]
            if not ids:
                con.execute("COMMIT")
                break
            if any(con.execute("SELECT 1 FROM seq_bin WHERE pair = ? LIMIT 1", (i,)).fetchone() for i in ids):
                con.execute("ROLLBACK")
                raise DropBusy("a pull wrote to a search while it was being removed; run the removal again")
            con.executemany("DELETE FROM seq_pair WHERE id = ?", [(i,) for i in ids])
            _batches(con, p)
        _sweep_seq(con, p)
        con.execute("BEGIN IMMEDIATE")
        for a in found:                                  # what each analyzer keeps elsewhere (normally nothing left)
            try:
                a.drop(con, pre)
            except Exception as e:
                con.execute("ROLLBACK")
                raise RuntimeError(f"analyzer {a.name}: drop failed ({type(e).__name__}: {e}); run the removal "
                                   f"again once it is fixed") from e
        _batches(con, p)
        _drop_samples(con, p, batch)
        if modules:
            _drop_evidence(con, p, batch)
    finally:
        con.close()


def _drop_evidence(con, db, batch):
    """Remove the module evidence (an_evidence) the dropped observations cited and no observation of another pull
    or module still cites, in committed batches (a stopped drop finishes them next time)."""
    while True:
        con.execute("BEGIN IMMEDIATE")
        ids = [e for (e,) in con.execute("SELECT eid FROM an_drop_cand ORDER BY eid LIMIT ?", (batch,))]
        if not ids:
            con.execute("COMMIT")
            return
        con.executemany("DELETE FROM an_evidence WHERE eid = ? AND NOT EXISTS (SELECT 1 FROM an_obs WHERE eid = ? AND "
                        "cites = 1)", [(e, e) for e in ids])
        con.executemany("DELETE FROM an_drop_cand WHERE eid = ?", [(e,) for e in ids])
        _batches(con, db)


def _drop_samples(con, db, batch):
    """Remove the examples no row points to any more, from the candidates the drop collected. Each batch runs
    while holding the write lock; when another connection has written since the last check (data_version), every
    candidate is checked again first, so an example someone just pointed to stays."""
    from . import mapper_store as _ms
    last = None
    while True:
        con.execute("BEGIN IMMEDIATE")
        con.execute("SELECT count(*) FROM drop_cand WHERE ev < 0").fetchone()
        dv = con.execute("PRAGMA data_version").fetchone()[0]
        if dv != last:
            for t, col in _SAMPLE_REFS:
                con.execute(f"DELETE FROM drop_cand WHERE ev IN (SELECT {col} FROM {t} WHERE {col} IS NOT NULL)")
            last = dv
        ids, size = [], 0
        for ev, n in con.execute("SELECT c.ev, length(s.raw) FROM drop_cand c LEFT JOIN sample_ev s ON s.id = c.ev "
                                 "ORDER BY c.ev LIMIT ?", (batch,)):
            if ids and size + (n or 0) > _ms.DROP_BYTES:
                break
            ids.append((ev,))
            size += n or 0
        if not ids:
            con.execute("COMMIT")
            return
        con.executemany("DELETE FROM sample_ev WHERE id = ?", ids)
        con.executemany("DELETE FROM drop_cand WHERE ev = ?", ids)
        _batches(con, db)
