"""One fixed vocabulary for current Actions coverage in the case digest and status bridge."""
import re

WORDS = {'oversized': 'old-limit', 'invalid_encoding': 'invalid-encoding', 'error': 'error',
         'not_read': 'not-read', 'lacking': 'lacking'}
UNKNOWN = '- Unread: actions unknown'
LINE = re.compile(re.escape(UNKNOWN) + r'|- Unread: actions [0-9]+' +
                  ''.join(f'; {word} [0-9]+' for word in WORDS.values()))


def line(ed):
    """Current Actions coverage, independent of job history and report publication. Never emit stored labels."""
    import sqlite3
    from contextlib import closing
    from voyager.analyzers.incident.workspace.store import _connect_ro
    counts = dict.fromkeys(WORDS, 0)
    try:
        db = _connect_ro(ed, timeout=0.1)
        if db is None:
            return UNKNOWN
        with closing(db):
            db.execute('BEGIN')
            for view, n in db.execute("SELECT view, n FROM an_cov WHERE analyzer='actions' AND view IN (?,?,?,?,?)",
                                      tuple(WORDS)):
                if type(n) is not int or n < 0:
                    return UNKNOWN
                counts[view] += n
            if not any(counts.values()) and not db.execute(
                    "SELECT 1 FROM an_win WHERE analyzer='actions' LIMIT 1").fetchone():
                return UNKNOWN  # no measurement is not a measured zero
    except (OSError, sqlite3.Error):
        return UNKNOWN
    return f'- Unread: actions {sum(counts.values())}' + ''.join(f'; {WORDS[k]} {n}' for k, n in counts.items())
