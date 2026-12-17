"""Auto top-up: which windows of a case's group searches the named typed modules read again (a module added, or its
selection changed since), from the store's compact metadata only. The pivot's `topup` command reads them through the
same saved searches (pivot_graph._topup_pull); nothing held is dropped."""
import sqlite3
from pathlib import Path


def _rows(con, q, args=()):
    try:
        return con.execute(q, args).fetchall()
    except sqlite3.OperationalError as e:
        if "no such table" in str(e):
            return []
        raise


def _versions(con, name):
    try:
        return {(r, int(n)): int(v) for r, n, v in con.execute(
            "SELECT run, n, ver FROM an_win WHERE analyzer = ?", (name,))}
    except sqlite3.OperationalError as e:
        if "no such table" in str(e):
            return {}
        if "no such column" not in str(e):
            raise
        return {(r, int(n)): 1 for r, n in con.execute("SELECT run, n FROM an_win WHERE analyzer = ?", (name,))}


def plan(ed, names):
    """{run: [window n, ...]}: per pull of a group search (groups/<gid>/raw/<pull>), its committed windows a named
    module did not measure under its current selection, in pulls it did not fail in. A pull with such a window also
    gets its windows whose own share of the module's counts is not recorded (a store from before it): the first
    window read again takes that unsplit remainder, so those are read again too. Single-value searches (seeds/) and
    pulls without window records are not planned: they stay to be rebuilt."""
    from voyager import analyzers
    db = Path(ed) / "mapper.db"
    if not db.is_file():
        return {}
    installed = analyzers.installed()
    out = {}
    con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
    try:
        windows = [(r, int(n)) for r, n in _rows(con, "SELECT run, n FROM window_parsers WHERE run LIKE 'groups/%'")]
        for name in names:
            a = installed.get(name)
            if a is None or getattr(a, "broken", False) or not getattr(a, "consumes", None):
                continue
            cur = int(getattr(a, "selection_version", 1))
            ver = _versions(con, name)
            shared = {(r, int(n)) for r, n in _rows(
                con, "SELECT run, n FROM an_wcov WHERE analyzer = ? AND family = '' AND event_type = '' AND view = ''",
                (name,))}
            failed = {r for (r,) in _rows(con, "SELECT DISTINCT run FROM an_cov WHERE analyzer = ? AND view = 'failed'",
                                          (name,))}
            need = {w for w in windows if w[0] not in failed and ver.get(w) != cur}
            runs = {r for r, _ in need}
            need |= {w for w in windows if w[0] in runs and w not in shared}
            for r, n in need:
                out.setdefault(r, set()).add(n)
    finally:
        con.close()
    return {r: sorted(ns) for r, ns in sorted(out.items())}


def unread(ed, names):
    """The windows the named modules still have not measured under their current selection, wherever they are
    (group or single-value searches, an earlier version's pulls, a changed search): what is left after a top-up,
    which only a rebuild reads. 0 when none."""
    from voyager import analyzers
    db = Path(ed) / "mapper.db"
    if not db.is_file():
        return 0
    installed = analyzers.installed()
    left = set()
    con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
    try:
        windows = [(r, int(n)) for r, n in _rows(con, "SELECT run, n FROM window_parsers")]
        for name in names:
            a = installed.get(name)
            if a is None or getattr(a, "broken", False) or not getattr(a, "consumes", None):
                continue
            cur = int(getattr(a, "selection_version", 1))
            ver = _versions(con, name)
            left |= {w for w in windows if ver.get(w) != cur}
    finally:
        con.close()
    return len(left)
