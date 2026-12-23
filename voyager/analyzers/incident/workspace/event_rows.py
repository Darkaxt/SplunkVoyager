"""The events behind the episodes, kept on disk while the report is made.

An episode of a busy server holds tens of thousands of events, each with its whole text and what it says. Every reader
goes through them once, in order, so they wait in a private temporary database (deleted when closed) and are read one
at a time, instead of all being in memory from the first reader to the last."""
import json
import sqlite3


class EventStore:
    """The rows of every episode of one analysis."""

    def __init__(self):
        self.con = sqlite3.connect("", isolation_level=None)
        for pragma in ("journal_mode=OFF", "synchronous=OFF", "temp_store=FILE", "cache_size=-8192"):
            self.con.execute(f"PRAGMA {pragma}")
        self.con.execute("CREATE TABLE ev (ep INTEGER, untimed INTEGER, t REAL, seq INTEGER, row TEXT, "
                         "PRIMARY KEY (ep, untimed, t, seq)) WITHOUT ROWID")
        self.con.execute("BEGIN")
        self.n = 0

    def add(self, rows):
        """One episode's events ([time, host, raw text, what it says, its fields]), once each, in time order."""
        self.n += 1
        ep, seen = self.n, set()

        def lines():
            for row in rows:
                line = json.dumps(row)
                key = hash(line)
                if key not in seen:
                    seen.add(key)
                    yield ep, row[0] is None, row[0] or 0, len(seen), line
        self.con.executemany("INSERT INTO ev VALUES (?,?,?,?,?)", lines())
        return EventRows(self, ep, len(seen))


class EventRows:
    """One episode's events, read from the store each time they are gone through. `masked` gives them as they may
    leave the analysis."""

    def __init__(self, store, ep, n, masks=()):
        self._store, self._ep, self._n, self._masks = store, ep, n, masks

    def __len__(self):
        return self._n

    def _rows(self):
        for untimed, t, seq, line in self._store.con.execute(
                "SELECT untimed, t, seq, row FROM ev WHERE ep = ? ORDER BY untimed, t, seq", (self._ep,)):
            yield (self._ep, untimed, t, seq), json.loads(line)

    def __iter__(self):
        from voyager import cred_seeds
        for _, row in self._rows():
            for mask in self._masks:
                row = cred_seeds.mask_data_in_place(row, mask)
            yield row

    def __getitem__(self, i):
        return list(self)[i]

    def __eq__(self, other):
        return list(self) == list(other)

    def editable(self):
        """Each row for a reader that may change it; the change is kept once the reader asks for the next, or stops."""
        for key, row in self._rows():
            before = json.dumps(row)
            try:
                yield row
            finally:
                after = json.dumps(row)
                if after != before:
                    self._store.con.execute(
                        "UPDATE ev SET row = ? WHERE ep = ? AND untimed = ? AND t = ? AND seq = ?", (after, *key))

    def masked(self, mask):
        return EventRows(self._store, self._ep, self._n, (*self._masks, mask))


def as_json(o):
    """For a JSON encoder: an episode's events, one episode at a time."""
    if isinstance(o, EventRows):
        return list(o)
    raise TypeError(f"{type(o).__name__} is not JSON serializable")
