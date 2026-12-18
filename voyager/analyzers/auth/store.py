"""The auth plugin's tables in <entities>/mapper.db (Stage 4.3; unchanged, so a Release 4 store is read as it is, U1):

  auth_block   every authentication event parsed, raw kept whole (N1), deduplicated across pulls (auth_seen), in
               zlib blocks of up to AUTH_BLOCK events sorted by time (read back merged, events())
  auth_dup     the other pulls that read an event (it moves to one of them when its first pull goes)
  auth_stat / auth_cov    the analysis' counters and its parsed/unparsed events per sourcetype
  auth_kind / auth_sample samples.py's kinds and a few events of each shape
"""
import hashlib
import heapq
import json
import sqlite3
import zlib
from collections import Counter, defaultdict

from voyager import common
from voyager.analyzers.auth import samples as asm
from voyager.analyzers.auth.parsers import parser_for
from voyager.analyzers.auth.parsers.windows import p_windows

AUTH_SAMPLES = 10           # samples.py: events per pull, sourcetype, kind and shape at most
AUTH_BLOCK = 5000           # authentication events per compressed block (bounds the sink's and reader's memory)
TABLES = ("auth_seen", "auth_dup", "auth_block", "auth_stat", "auth_cov", "auth_kind", "auth_sample")

SCHEMA = """
CREATE TABLE IF NOT EXISTS auth_seen (key BLOB PRIMARY KEY, run TEXT) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS auth_dup (key BLOB, run TEXT, PRIMARY KEY (key, run)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS auth_block (id INTEGER PRIMARY KEY, run TEXT, tmin REAL, tmax REAL, n INTEGER, data BLOB);
CREATE TABLE IF NOT EXISTS auth_stat (run TEXT, k TEXT, n INTEGER, PRIMARY KEY (run, k)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS auth_cov (run TEXT, st TEXT, ok INTEGER, no INTEGER, PRIMARY KEY (run, st)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS auth_kind (run TEXT, st TEXT, kind TEXT, n INTEGER, PRIMARY KEY (run, st, kind)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS auth_sample (id INTEGER PRIMARY KEY, run TEXT, st TEXT, kind TEXT, shape TEXT, host TEXT,
                                        t TEXT, raw TEXT, UNIQUE (run, st, kind, shape));
"""


def create(con):
    con.executescript(SCHEMA)


class Pull:
    """What one pull's sink keeps of the authentication events between its windows."""
    def __init__(self, con, run):
        self.con, self.run = con, run
        self.name = run.rsplit("/", 1)[-1]
        self.shapes = set()                      # (sourcetype, kind, shape) offered to auth_sample by this pull
        self.begin()

    def begin(self):
        self.astat, self.acov, self.akind, self.asamp = Counter(), defaultdict(lambda: [0, 0]), Counter(), {}
        self.ablock = []

    def ingest(self, r):
        """One event: kinds and samples for every event, parsed when a parser knows its sourcetype; returns whether one did."""
        raw = str(r.get("_raw") or "")
        if raw:                                   # auth_samples.py: kinds by keyword, a few events per shape
            sst = r.get("sourcetype") or self.name
            k = asm.kind_of(raw)
            self.akind[(sst, k)] += 1
            have = self.asamp.get((sst, k))
            if have is None:
                have = self.asamp[(sst, k)] = self.con.execute(
                    "SELECT count(*) FROM auth_sample WHERE run = ? AND st = ? AND kind = ?", (self.run, sst, k)).fetchone()[0]
            if have < AUTH_SAMPLES:
                sh = asm.shape(raw)
                if (sst, k, sh) not in self.shapes:
                    self.shapes.add((sst, k, sh))
                    if self.con.execute(
                            "INSERT OR IGNORE INTO auth_sample (run, st, kind, shape, host, t, raw) VALUES (?,?,?,?,?,?,?)",
                            (self.run, sst, k, sh, str(r.get("host", "")), str(r.get("_time", "")), raw)).rowcount == 1:
                        self.asamp[(sst, k)] = have + 1
        st = r.get("sourcetype") or ""
        p = parser_for(st)
        self.astat["read"] += 1
        if not p or not raw:
            self.acov[st or "(no sourcetype)"][1] += 1
            return False
        key = hashlib.blake2b(f"{st}\x00{r.get('host', '')}\x00{r.get('_time', '')}\x00{raw}".encode(
            "utf-8", "surrogatepass"), digest_size=12).digest()
        if self.con.execute("INSERT OR IGNORE INTO auth_seen VALUES (?, ?)", (key, self.run)).rowcount != 1:
            self.astat["duplicates"] += 1        # kept by the run that read it first; noted for when that run goes
            self.con.execute("INSERT OR IGNORE INTO auth_dup VALUES (?, ?)", (key, self.run))
            return False
        self.acov[st][0] += 1
        t = common.to_epoch(r.get("_time"), naive="local")
        # Windows event times use the same UTC default as the typed launch store. Never reinterpret saved epochs.
        prior = t
        if p is p_windows and isinstance(r.get("_time"), str):
            t = common.to_epoch(r["_time"])
        base = {"t": t, "sourcetype": st, "host": r.get("host", ""), "raw": raw}
        try:
            evs = p(raw, base)
        except Exception:                         # one odd event never stops the analysis
            self.astat[f"unparsed {st}"] += 1
            return False
        kh = key.hex()
        for e in evs:
            if prior != t:
                e["_prior_clock"] = prior
            self.ablock.append((t, json.dumps([t, kh, e], default=str)))
            self.astat[f"{st}: {e['kind']}"] += 1
        if len(self.ablock) >= AUTH_BLOCK:
            self.flush()
        return True

    def flush(self):
        _auth_blocks(self.con, self.run, self.ablock)
        self.ablock = []

    def commit(self):
        """The window's events and counters, in the sink's transaction."""
        self.flush()
        self.con.executemany("INSERT INTO auth_stat VALUES (?,?,?) ON CONFLICT (run, k) DO UPDATE SET n = n + excluded.n",
                        [(self.run, k, n) for k, n in self.astat.items()])
        self.con.executemany("INSERT INTO auth_cov VALUES (?,?,?,?) ON CONFLICT (run, st) DO UPDATE SET "
                        "ok = ok + excluded.ok, no = no + excluded.no", [(self.run, st, a, b) for st, (a, b) in self.acov.items()])
        self.con.executemany("INSERT INTO auth_kind VALUES (?,?,?,?) ON CONFLICT (run, st, kind) DO UPDATE SET n = n + excluded.n",
                        [(self.run, st, k, n) for (st, k), n in self.akind.items()])


def _auth_blocks(con, run, lines):
    """Buffered authentication events [(t, json line)] as compressed blocks: one with a time, sorted by it
    (insertion order kept for equal times), and one of those without."""
    timed = sorted((x for x in lines if x[0] is not None), key=lambda x: x[0])
    untimed = [x for x in lines if x[0] is None]
    for blk, lo, hi in ((timed, timed[0][0] if timed else None, timed[-1][0] if timed else None),
                        (untimed, None, None)):
        if blk:
            con.execute("INSERT INTO auth_block (run, tmin, tmax, n, data) VALUES (?,?,?,?,?)",
                        (run, lo, hi, len(blk), zlib.compress("\n".join(d for _, d in blk).encode(), 6)))


def _rehome_auth(con, pre, limit=None):
    """Authentication events are kept once, by the run that read them first; the others only count them as
    duplicates (auth_dup). Before the runs at or under `pre` go, the events another, staying run also read move
    to that run, with its counts, so removing one value never loses another value's events. With `limit`, at most
    that many events move (call again until it returns 0: each call is one small transaction). Returns how many
    moved."""
    gone = "(run = :p OR substr(run, 1, :n) = :q)"
    arg = {"p": pre, "n": len(pre) + 1, "q": pre + "/", "lim": -1 if limit is None else int(limit)}
    moves = {}
    for key, owner, to in con.execute(
            f"SELECT s.key, s.run, min(d.run) FROM auth_seen s JOIN auth_dup d ON d.key = s.key "
            f"WHERE (s.run = :p OR substr(s.run, 1, :n) = :q) AND NOT (d.run = :p OR substr(d.run, 1, :n) = :q) "
            f"GROUP BY s.key ORDER BY s.key LIMIT :lim", arg):
        moves[key.hex()] = to
    if not moves:
        return 0
    out, kinds, cov = defaultdict(list), Counter(), Counter()
    for (data,) in con.execute(f"SELECT data FROM auth_block WHERE {gone} ORDER BY id", arg):
        for line in zlib.decompress(data).split(b"\n"):
            x = json.loads(line)
            to = moves.get(x[1]) if len(x) == 3 else None
            if to is None:
                continue
            t, kh, e = x
            out[to].append((t, line.decode()))
            kinds[(to, f"{e.get('sourcetype', '')}: {e.get('kind')}")] += 1
            if kh not in cov:
                cov[kh] = 1
                cov[(to, e.get("sourcetype", ""))] += 1
    for to, lines in out.items():
        for i in range(0, len(lines), AUTH_BLOCK):
            _auth_blocks(con, to, lines[i:i + AUTH_BLOCK])
    for kh, to in moves.items():
        key = bytes.fromhex(kh)
        con.execute("UPDATE auth_seen SET run = ? WHERE key = ?", (to, key))
        con.execute("DELETE FROM auth_dup WHERE key = ? AND run = ?", (key, to))
    dup = Counter(moves.values())
    con.executemany("INSERT INTO auth_stat VALUES (?, 'duplicates', ?) ON CONFLICT (run, k) DO UPDATE SET n = n + excluded.n",
                    [(to, -n) for to, n in dup.items()])
    con.executemany("INSERT INTO auth_stat VALUES (?,?,?) ON CONFLICT (run, k) DO UPDATE SET n = n + excluded.n",
                    [(to, k, n) for (to, k), n in kinds.items()])
    con.executemany("INSERT INTO auth_cov VALUES (?,?,?,0) ON CONFLICT (run, st) DO UPDATE SET ok = ok + excluded.ok",
                    [(k[0], k[1], n) for k, n in cov.items() if isinstance(k, tuple)])
    return len(moves)


def drop(con, pre):
    """Forget what the runs at or under `pre` kept, once the events another, staying run also read moved to it."""
    _rehome_auth(con, pre)
    for t in TABLES:
        con.execute(f"DELETE FROM {t} WHERE run = ? OR substr(run, 1, ?) = ?", (pre, len(pre) + 1, pre + "/"))


def _connect(cdir):
    from voyager import mapper_store as ms
    return ms.connect(cdir)


def events(cdir, *, observe=None, intern=True, with_run=False, fingerprint=None):
    """Every authentication event kept, in time order (events without a readable time last; equal times in the
    order they were kept). Blocks are sorted within; they are merged as the sweep reaches each one's first time,
    so only the blocks that overlap in time are open at once. Keys and short repeated values (sourcetype, kind,
    host, account...) are shared by default for callers holding all rows. Streaming consumers can skip interning.
    `observe`, when given, receives each decoded row and its original block and line order before the merge."""
    con = _connect(cdir)
    if con is None:
        return
    memo = {}

    def lines(bid, rank):
        columns = "data, run" if with_run else "data, NULL"
        data, run, start = con.execute(f"SELECT {columns}, tmin FROM auth_block WHERE id = ?", (bid,)).fetchone()
        if fingerprint is not None:  # bind content, block order and merge boundaries in the existing read
            fingerprint.update(f'{rank}:{bid}:{start}:{len(data)}:'.encode())
            fingerprint.update(data)
        for seq, line in enumerate(zlib.decompress(data).split(b"\n")):
            x = json.loads(line)
            if observe is not None:
                observe(rank, bid, seq, x)
            t, e = x[0], x[-1]                    # [t, key, event]; [t, event] in blocks kept before the key was
            if not isinstance(e, dict):
                raise AttributeError("auth event is not a mapping")
            if intern:
                e = {memo.setdefault(k, k): memo.setdefault(v, v) if type(v) is str and len(v) <= 64 else v
                     for k, v in e.items()}
            if with_run:
                e["_run"] = run
            yield t, bid, seq, e

    try:
        try:
            blocks = con.execute("SELECT id, tmin FROM auth_block WHERE tmin IS NOT NULL ORDER BY tmin, id").fetchall()
        except sqlite3.OperationalError as e:
            if "no such table" in str(e).lower():
                return
            raise
        heap, i = [], 0
        while True:
            while i < len(blocks) and (not heap or blocks[i][1] <= heap[0][0]):
                it = lines(blocks[i][0], i)
                heapq.heappush(heap, (*next(it), it))
                i += 1
            if not heap:
                break
            *_, e, it = heapq.heappop(heap)
            yield e
            nxt = next(it, None)
            if nxt is not None:
                heapq.heappush(heap, (*nxt, it))
        for rank, (bid,) in enumerate(con.execute("SELECT id FROM auth_block WHERE tmin IS NULL ORDER BY id"),
                                      start=-con.execute("SELECT count(*) FROM auth_block WHERE tmin IS NULL").fetchone()[0]):
            for *_, e in lines(bid, rank):
                yield e
    finally:
        con.close()


def stats(cdir):
    stats, cov = Counter(), defaultdict(lambda: [0, 0])
    con = _connect(cdir)
    if con is not None:
        try:
            try:
                for k, n in con.execute("SELECT k, sum(n) FROM auth_stat GROUP BY k"):
                    if n:
                        stats[k] = n
            except sqlite3.OperationalError as e:
                if "no such table" not in str(e).lower():
                    raise
            try:
                for st, ok, no in con.execute("SELECT st, sum(ok), sum(no) FROM auth_cov GROUP BY st"):
                    cov[st] = [ok, no]
            except sqlite3.OperationalError as e:
                if "no such table" not in str(e).lower():
                    raise
        finally:
            con.close()
    stats["coverage"] = {k: v for k, v in sorted(cov.items())}
    return stats


def samples(cdir):
    """([(pull name, sourcetype, kind, host, time, raw)] in pull order, [(pull name, sourcetype, kind, n)])."""
    con = _connect(cdir)
    if con is None:
        return [], []
    try:
        name = lambda run: run.rsplit("/", 1)[-1]
        try:
            samples = [(name(r), st, k, sh, host, t, raw) for r, st, k, sh, host, t, raw in con.execute(
                "SELECT run, st, kind, shape, host, t, raw FROM auth_sample ORDER BY run, id")]
        except sqlite3.OperationalError as e:
            if "no such table" not in str(e).lower():
                raise
            samples = []
        try:
            kinds = [(name(r), st, k, n) for r, st, k, n in con.execute("SELECT run, st, kind, n FROM auth_kind ORDER BY run")]
        except sqlite3.OperationalError as e:
            if "no such table" not in str(e).lower():
                raise
            kinds = []
        return samples, kinds
    finally:
        con.close()
