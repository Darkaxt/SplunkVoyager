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


KINDS = ("windows", "pulls", "short", "multiplicity", "failed")


def left(ed, names):
    """What the named modules still lack after a top-up, by kind (#149), each counted in its own unit:
    - "windows": windows not measured under their current selection, wherever they are (group or single-value
      searches, a changed search);
    - "pulls": an earlier version's pulls, with no window records, none of whose windows they measured;
    - "short", "multiplicity": windows read again that returned fewer records than they held, or did not return
      every observation they held (an_gap; an_short of an older store);
    - "failed": pulls a module failed in while reading them again.
    All zero when nothing is left."""
    from voyager import analyzers
    out = dict.fromkeys(KINDS, 0)
    db = Path(ed) / "mapper.db"
    if not db.is_file():
        return out
    installed = analyzers.installed()
    windows, pulls, gaps = set(), set(), {"short": set(), "multiplicity": set(), "failed": set()}
    con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
    try:
        every = [(r, int(n)) for r, n in _rows(con, "SELECT run, n FROM window_parsers")]
        legacy = {r for (r,) in _rows(con, "SELECT run FROM run_parsers")} - {r for r, _ in every}
        for name in names:
            a = installed.get(name)
            if a is None or getattr(a, "broken", False) or not getattr(a, "consumes", None):
                continue
            cur = int(getattr(a, "selection_version", 1))
            ver = _versions(con, name)
            windows |= {w for w in every if ver.get(w) != cur}
            pulls |= {r for r in legacy if not any(v == cur for (vr, _), v in ver.items() if vr == r)}
            for r, n, k in _rows(con, "SELECT run, n, kind FROM an_gap WHERE analyzer = ?", (name,)) \
                    + _rows(con, "SELECT run, n, 'short' FROM an_short WHERE analyzer = ?", (name,)):
                if k in gaps:
                    gaps[k].add(r if k == "failed" else (r, int(n)))
    finally:
        con.close()
    out.update(windows=len(windows), pulls=len(pulls), **{k: len(v) for k, v in gaps.items()})
    return out


def unread(ed, names):
    """The windows and earlier version's pulls the named modules still have not measured (left()): 0 when none."""
    got = left(ed, names)
    return got["windows"] + got["pulls"]
