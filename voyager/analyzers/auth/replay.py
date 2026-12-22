"""Private bounded storage for logon failure witnesses, not the whole auth stream."""
from itertools import groupby
import json
import sqlite3


class FailureReplay:
    def __init__(self):
        self.con = sqlite3.connect("")
        self.con.execute("PRAGMA journal_mode=OFF")
        self.con.execute("PRAGMA temp_store=FILE")
        self.con.execute("PRAGMA cache_size=-4096")
        self.con.execute("CREATE TABLE failures (seq INTEGER PRIMARY KEY, acct TEXT, host TEXT, "
                         "src TEXT, unnamed TEXT, t REAL, refused INTEGER, own INTEGER, data TEXT)")
        self.pending = []
        self.bytes = self.seq = 0

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.con.close()

    def add(self, e, acct, host, src, refused=False, own=False):
        data = json.dumps(e, separators=(",", ":"))
        self.seq += 1
        self.pending.append((self.seq, acct, host, src, acct if src == "(unknown)" else "", e["t"],
                             int(refused), int(own), data))
        self.bytes += len(data)
        if self.bytes >= 512 * 1024 or len(self.pending) >= 1024:
            self.flush()
        return self.seq

    def flush(self):
        if self.pending:
            self.con.executemany("INSERT INTO failures VALUES (?,?,?,?,?,?,?,?,?)", self.pending)
            self.pending.clear()
            self.bytes = 0

    def index(self):
        self.flush()
        self.con.execute("CREATE INDEX fail_account ON failures(acct, host, seq)")
        self.con.execute("CREATE INDEX fail_source ON failures(src, unnamed, seq, t)")

    def guessing(self):
        rows = self.con.execute("SELECT src, unnamed, seq, t, acct, refused, own FROM failures "
                                "ORDER BY src, unnamed, seq")
        return groupby(rows, key=lambda row: row[:2])

    def account_range(self, acct, host, first, last):
        rows = self.con.execute("SELECT data FROM failures WHERE acct=? AND host=? "
                                "AND seq BETWEEN ? AND ? ORDER BY seq", (acct, host, first, last))
        return (json.loads(data) for (data,) in rows)

    def guess_range(self, src, unnamed, first, last):
        rows = self.con.execute("SELECT data FROM failures WHERE src=? AND unnamed=? "
                                "AND seq BETWEEN ? AND ? ORDER BY seq", (src, unnamed, first, last))
        return (json.loads(data) for (data,) in rows)
