"""What the entity mapper keeps of each Splunk window (Stage 4.3, W3-W4): <entities>/mapper.db.

Every pull of the case (stage 1 and the raw pulls of seeds/<slug>/ and groups/<id>/) is a run named by its folder
relative to the case (`seeds/01_x/stage1`, `groups/g01_ab/raw/net__fw`). The folder keeps only the exporter's
manifest.json and, once finished, node.json; the events go through a sink in this process, window by window, and
what the pivot graph and the authentication analysis need is committed with the window (voyager.pull.WindowSink):

  stage 1      s1: event counts per index, sourcetype, hour and count column (count, s0, s1... of a group)
  raw pulls    per value of the pull (tag "" when searched alone, else its place in the group):
               pt / pt_bin / pt_var: events, exact span, 60-s bins and the searched forms seen, before dedup
               seen: sha1(t|raw) per index/sourcetype, so an event pulled for several values counts once
               ent / ent_bin: entities (pivot_graph.extract of the redacted event) with counts, span, 60-s bins
               ent_sample: up to 3 sample events per entity and value, sample_ev: those events whole (N4)
               co / co_bin / co_seen / co_sample: two values in one event (each event once per pair)
  auth         auth_block: every authentication event parsed (auth_analysis parsers), raw kept whole (N1),
               deduplicated across pulls (auth_seen), in zlib blocks of up to AUTH_BLOCK events sorted by time
               (read back merged, auth_events); auth_stat / auth_cov: the analysis' counters;
               auth_kind / auth_sample: auth_samples.py's kinds and a few events of each shape

Bins are stored at 60 s, so the graph sums them exactly to the 1, 5, 15 or 60 minutes asked at build time. A run
is dropped with its folder (stale pull, new range, value removed). Pre-4.3 pull folders (part files) are read
once through the same sinks (ingest_legacy) and never changed (U1, W8).
"""
import hashlib
import heapq
import json
import re
import sqlite3
import sys
import zlib
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import auth_analysis as aa  # noqa: E402
import auth_samples as asm  # noqa: E402
import exportfiles  # noqa: E402
import pivot_graph as pg  # noqa: E402
from voyager.pull import WindowSink  # noqa: E402

DB = "mapper.db"
SAMPLES = 3                 # sample events per entity (as the graph always kept)
CO_SAMPLES = 5              # per pair of values
SAMPLE_ENTS = 20000         # entities of a pull that keep samples (the graph's default --table-limit)
AUTH_SAMPLES = 10           # auth_samples.py: events per pull, sourcetype, kind and shape at most
LEGACY_CHUNK = 50000        # events of an earlier version's pull per window as it is read (bounds the memory)
AUTH_BLOCK = 5000           # authentication events per compressed block (bounds the sink's and reader's memory)
BIN = 60

SCHEMA = """
CREATE TABLE IF NOT EXISTS s1 (run TEXT, idx TEXT, st TEXT, t INTEGER, col TEXT, n INTEGER,
                               PRIMARY KEY (run, idx, st, t, col)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS pt (run TEXT, tag TEXT, nev INTEGER, tmin REAL, tmax REAL, PRIMARY KEY (run, tag));
CREATE TABLE IF NOT EXISTS pt_bin (run TEXT, tag TEXT, b INTEGER, n INTEGER, PRIMARY KEY (run, tag, b)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS pt_var (run TEXT, tag TEXT, label TEXT, n INTEGER, PRIMARY KEY (run, tag, label)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS seen (idx TEXT, st TEXT, h BLOB, run TEXT, PRIMARY KEY (idx, st, h)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS ent (run TEXT, tag TEXT, typ TEXT, low TEXT, val TEXT, n INTEGER, tmin REAL, tmax REAL,
                                UNIQUE (run, tag, typ, low));
CREATE TABLE IF NOT EXISTS ent_bin (run TEXT, tag TEXT, typ TEXT, low TEXT, b INTEGER, n INTEGER,
                                    PRIMARY KEY (run, tag, typ, low, b)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS ent_sample (run TEXT, tag TEXT, typ TEXT, low TEXT, i INTEGER, ev INTEGER,
                                       PRIMARY KEY (run, tag, typ, low, i)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sample_ev (id INTEGER PRIMARY KEY, h BLOB UNIQUE, t REAL, raw TEXT);
CREATE TABLE IF NOT EXISTS co (a TEXT, b TEXT, run TEXT, tag TEXT, n INTEGER, tmin REAL, tmax REAL,
                               UNIQUE (a, b, run, tag));
CREATE TABLE IF NOT EXISTS co_bin (a TEXT, b TEXT, run TEXT, tag TEXT, bin INTEGER, n INTEGER,
                                   PRIMARY KEY (a, b, run, tag, bin)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS co_seen (a TEXT, b TEXT, h BLOB, run TEXT, PRIMARY KEY (a, b, h)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS co_sample (a TEXT, b TEXT, i INTEGER, run TEXT, t REAL, ev INTEGER, idx TEXT, st TEXT,
                                      PRIMARY KEY (a, b, i)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS auth_seen (key BLOB PRIMARY KEY, run TEXT) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS auth_dup (key BLOB, run TEXT, PRIMARY KEY (key, run)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS auth_block (id INTEGER PRIMARY KEY, run TEXT, tmin REAL, tmax REAL, n INTEGER, data BLOB);
CREATE TABLE IF NOT EXISTS auth_stat (run TEXT, k TEXT, n INTEGER, PRIMARY KEY (run, k)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS auth_cov (run TEXT, st TEXT, ok INTEGER, no INTEGER, PRIMARY KEY (run, st)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS auth_kind (run TEXT, st TEXT, kind TEXT, n INTEGER, PRIMARY KEY (run, st, kind)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS auth_sample (id INTEGER PRIMARY KEY, run TEXT, st TEXT, kind TEXT, shape TEXT, host TEXT,
                                        t TEXT, raw TEXT, UNIQUE (run, st, kind, shape));
"""
RUN_TABLES = ("s1", "pt", "pt_bin", "pt_var", "seen", "ent", "ent_bin", "ent_sample", "co", "co_bin", "co_seen",
              "co_sample", "auth_seen", "auth_dup", "auth_block", "auth_stat", "auth_cov", "auth_kind", "auth_sample", "pull_window")


def path(cdir):
    return Path(cdir) / DB


def run_of(cdir, folder):
    return Path(folder).resolve().relative_to(Path(cdir).resolve()).as_posix()


def _unwrap(r):
    if not isinstance(r, dict):
        return {}
    return r["result"] if isinstance(r.get("result"), dict) else r


def legacy_parts(folder):
    """A pre-4.3 pull folder: the events are in part files (loose or zipped, JSONL or an older version's CSV)."""
    return bool(exportfiles.parts(folder, "jsonl") or exportfiles.parts(folder, "csv"))


def legacy_done(folder):
    """A pre-4.3 pull that finished (node.json, or every window of its manifest done)."""
    folder = Path(folder)
    if (folder / "node.json").is_file():
        return True
    try:
        m = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    ws = m.get("windows") or []
    return bool(ws) and all(w.get("state") == "done" for w in ws)


class _Sink(WindowSink):
    def __init__(self, cdir, folder):
        super().__init__(path(cdir), run_of(cdir, folder))
        self.con.execute("PRAGMA cache_size = -32768")     # 32 MB of pages at most: the dedupe lookups stay in memory
        self.con.executescript(SCHEMA)


class Stage1Sink(_Sink):
    """Stage-1 rows (index, sourcetype, _time, count and s<i> columns) summed per hour."""
    def on_begin(self, w):
        self.acc = Counter()

    def on_rows(self, rows):
        for r in rows:
            r = _unwrap(r)
            t = pg.to_epoch(r.get("_time"))
            if t is None:
                continue
            b, idx, st = int(t // pg.BIN * pg.BIN), r.get("index", ""), r.get("sourcetype", "")
            for col, v in r.items():
                if col == "count" or re.fullmatch(r"s\d+", col):
                    try:
                        n = int(float(v or 0))
                    except (TypeError, ValueError):
                        continue
                    if n > 0:
                        self.acc[(idx, st, b, col)] += n

    def on_commit(self, w):
        self.con.executemany("INSERT INTO s1 VALUES (?,?,?,?,?,?) ON CONFLICT (run, idx, st, t, col) "
                             "DO UPDATE SET n = n + excluded.n", [(self.run, *k, n) for k, n in self.acc.items()])


def stage1_sink(cdir, folder):
    return Stage1Sink(cdir, folder)


def pull_tags(cdir, folder, meta, case=None):
    """{tag: value} of a raw pull: {"": value} for a value searched alone (seeds/<slug>/raw/*), the group members
    the pull was made for otherwise (groups/<id>/raw/*, node.json "seeds")."""
    parts = run_of(cdir, folder).split("/")
    if case is None:
        case = pg.case_load(cdir) if (Path(cdir) / "case.json").is_file() else {"seeds": []}
    seeds = [s for s in case.get("seeds", []) if isinstance(s, dict) and s.get("value")]
    if len(parts) == 4 and parts[0] == "groups":
        members = {str(s.get("gi")): s["value"] for s in seeds if s.get("group") == parts[1]}
        return {str(t): members[str(t)] for t in sorted(meta.get("seeds") or [], key=lambda x: int(x))
                if str(t) in members}
    if len(parts) == 4 and parts[0] == "seeds":
        v = next((s["value"] for s in seeds if s.get("slug") == parts[1]), None)
        return {"": v} if v else {}
    return {}


class RawSink(_Sink):
    """A raw pull (_time, _raw, index, sourcetype, host[, voyager_seeds]): graph facts for the pull's values and
    the authentication events, per window."""
    def __init__(self, cdir, folder, meta, case=None):
        super().__init__(cdir, folder)
        if case is None:
            case = pg.case_load(cdir) if (Path(cdir) / "case.json").is_file() else {"seeds": []}
        self.idx, self.st = meta.get("index", ""), meta.get("sourcetype", "")
        self.name = Path(folder).name
        self.tags = pull_tags(cdir, folder, meta, case) if meta else {}
        self.alone = list(self.tags) == [""]
        values = [s["value"] for s in case.get("seeds", []) if isinstance(s, dict) and s.get("value")]
        self.key = {v: pg.ent_key_for_seed(v) for v in values}
        self.terms = {v: [(lbl, var.lower()) for lbl, var in pg.variants(v)] for v in values}
        self.nsampled = self.con.execute("SELECT count(*) FROM (SELECT DISTINCT tag, typ, low FROM ent_sample "
                                         "WHERE run = ?)", (self.run,)).fetchone()[0]
        self.shapes = set()                      # (sourcetype, kind, shape) offered to auth_sample by this sink

    def on_begin(self, w):
        self.pt, self.ent, self.cand, self.co, self.co_cand, self.texts = {}, {}, {}, {}, {}, {}
        self.astat, self.acov, self.akind, self.asamp = Counter(), defaultdict(lambda: [0, 0]), Counter(), {}
        self.ablock = []

    def on_rows(self, rows):
        for r in rows:
            r = _unwrap(r)
            self._auth(r)
            if self.tags:
                self._graph(r)

    # ------------------------------------------------------------------ graph
    def _graph(self, r):
        t = pg.to_epoch(r.get("_time"))
        raw = r.get("_raw")
        if t is None or not raw:
            return
        raw = raw if isinstance(raw, str) else json.dumps(raw)
        tags = [""] if self.alone else [tg for tg in self.tags if tg in pg.ev_tags(r)]
        if not tags:
            return
        low = raw.lower()
        h = hashlib.sha1(f"{t}|{raw}".encode("utf-8", "replace")).digest()[:12]
        b = int(t // BIN * BIN)
        red = None
        for tg in tags:
            v = self.tags[tg]
            sk = self.key.get(v) or pg.ent_key_for_seed(v)
            p = self.pt.get(tg)
            if p is None:
                p = self.pt[tg] = [Counter(), t, t, Counter(), 0]
            p[0][b] += 1
            p[1], p[2] = min(p[1], t), max(p[2], t)
            for lbl, var in self.terms.get(v) or [(lbl, x.lower()) for lbl, x in pg.variants(v)]:
                if var in low:
                    p[3][lbl] += 1
            for ov, oterms in self.terms.items():
                if ov == v or not any(var in low for _, var in oterms):
                    continue
                a, c = sorted((sk, self.key[ov]))
                if self.con.execute("INSERT OR IGNORE INTO co_seen VALUES (?,?,?,?)", (a, c, h, self.run)).rowcount != 1:
                    continue
                x = self.co.get((a, c, tg))
                if x is None:
                    x = self.co[(a, c, tg)] = [0, t, t, Counter()]
                x[0] += 1
                x[1], x[2] = min(x[1], t), max(x[2], t)
                x[3][b] += 1
                cl = self.co_cand.setdefault((a, c), [])
                if len(cl) < CO_SAMPLES:
                    cl.append((h, t))
                    self.texts[h] = (t, raw)
            if self.con.execute("INSERT OR IGNORE INTO seen VALUES (?,?,?,?)",
                                (self.idx, self.st, h, self.run)).rowcount != 1:
                continue                         # pulled before (another value, another pull): counted there
            p[4] += 1
            red = red or pg.redact(raw)
            for typ, val in sorted(pg.extract(red, r.get("host"))):
                lv = val.lower()
                e = self.ent.get((tg, typ, lv))
                if e is None:
                    e = self.ent[(tg, typ, lv)] = [val, 0, t, t, Counter()]
                e[1] += 1
                e[2], e[3] = min(e[2], t), max(e[3], t)
                e[4][b] += 1
                cl = self.cand.setdefault((tg, typ, lv), [])
                if len(cl) < SAMPLES and h not in cl:
                    cl.append(h)
                    self.texts[h] = (t, raw)

    def _ev(self, h):
        t, raw = self.texts[h]
        self.con.execute("INSERT OR IGNORE INTO sample_ev (h, t, raw) VALUES (?,?,?)", (h, t, raw))
        return self.con.execute("SELECT id FROM sample_ev WHERE h = ?", (h,)).fetchone()[0]

    # ------------------------------------------------------------------ authentication
    def _auth(self, r):
        raw = str(r.get("_raw") or "")
        if raw:                                   # auth_samples.py: kinds by keyword, a few events per shape
            sst = r.get("sourcetype") or self.st or self.name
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
        st = r.get("sourcetype") or self.st or ""
        p = aa.parser_for(st)
        self.astat["read"] += 1
        if not p or not raw:
            self.acov[st or "(no sourcetype)"][1] += 1
            return
        key = hashlib.blake2b(f"{st}\x00{r.get('host', '')}\x00{r.get('_time', '')}\x00{raw}".encode(
            "utf-8", "surrogatepass"), digest_size=12).digest()
        if self.con.execute("INSERT OR IGNORE INTO auth_seen VALUES (?, ?)", (key, self.run)).rowcount != 1:
            self.astat["duplicates"] += 1        # kept by the run that read it first; noted for when that run goes
            self.con.execute("INSERT OR IGNORE INTO auth_dup VALUES (?, ?)", (key, self.run))
            return
        self.acov[st][0] += 1
        t = aa._epoch(r.get("_time"))
        base = {"t": t, "sourcetype": st, "host": r.get("host", ""), "raw": raw}
        try:
            evs = p(raw, base)
        except Exception:                         # one odd event never stops the analysis
            self.astat[f"unparsed {st}"] += 1
            return
        kh = key.hex()
        for e in evs:
            self.ablock.append((t, json.dumps([t, kh, e], default=str)))
            self.astat[f"{st}: {e['kind']}"] += 1
        if len(self.ablock) >= AUTH_BLOCK:
            self._flush_auth()

    def _flush_auth(self):
        _auth_blocks(self.con, self.run, self.ablock)
        self.ablock = []

    # ------------------------------------------------------------------ commit
    def on_commit(self, w):
        con, run = self.con, self.run
        self._flush_auth()
        for tg, (bins, tmin, tmax, var, nev) in self.pt.items():
            con.execute("INSERT INTO pt VALUES (?,?,?,?,?) ON CONFLICT (run, tag) DO UPDATE SET nev = nev + excluded.nev, "
                        "tmin = min(tmin, excluded.tmin), tmax = max(tmax, excluded.tmax)", (run, tg, nev, tmin, tmax))
            con.executemany("INSERT INTO pt_bin VALUES (?,?,?,?) ON CONFLICT (run, tag, b) DO UPDATE SET n = n + excluded.n",
                            [(run, tg, b, n) for b, n in bins.items()])
            con.executemany("INSERT INTO pt_var VALUES (?,?,?,?) ON CONFLICT (run, tag, label) "
                            "DO UPDATE SET n = n + excluded.n", [(run, tg, lbl, n) for lbl, n in var.items()])
        con.executemany("INSERT INTO ent (run, tag, typ, low, val, n, tmin, tmax) VALUES (?,?,?,?,?,?,?,?) "
                        "ON CONFLICT (run, tag, typ, low) DO UPDATE SET n = n + excluded.n, "
                        "tmin = min(tmin, excluded.tmin), tmax = max(tmax, excluded.tmax)",
                        [(run, tg, typ, lv, e[0], e[1], e[2], e[3]) for (tg, typ, lv), e in self.ent.items()])
        con.executemany("INSERT INTO ent_bin VALUES (?,?,?,?,?,?) ON CONFLICT (run, tag, typ, low, b) "
                        "DO UPDATE SET n = n + excluded.n",
                        [(run, tg, typ, lv, b, n) for (tg, typ, lv), e in self.ent.items() for b, n in e[4].items()])
        for (tg, typ, lv), hs in self.cand.items():
            have = con.execute("SELECT count(*) FROM ent_sample WHERE run = ? AND tag = ? AND typ = ? AND low = ?",
                               (run, tg, typ, lv)).fetchone()[0]
            if have >= SAMPLES:
                continue
            if not have:
                self.nsampled += 1
            for i, h in enumerate(hs[:SAMPLES - have]):
                con.execute("INSERT INTO ent_sample VALUES (?,?,?,?,?,?)", (run, tg, typ, lv, have + i, self._ev(h)))
        for (a, c, tg), (n, tmin, tmax, bins) in self.co.items():
            con.execute("INSERT INTO co VALUES (?,?,?,?,?,?,?) ON CONFLICT (a, b, run, tag) DO UPDATE SET "
                        "n = n + excluded.n, tmin = min(tmin, excluded.tmin), tmax = max(tmax, excluded.tmax)",
                        (a, c, run, tg, n, tmin, tmax))
            con.executemany("INSERT INTO co_bin VALUES (?,?,?,?,?,?) ON CONFLICT (a, b, run, tag, bin) "
                            "DO UPDATE SET n = n + excluded.n", [(a, c, run, tg, b, x) for b, x in bins.items()])
        for (a, c), lst in self.co_cand.items():
            # numbered after the highest kept: a removed pull leaves gaps, so the count is not the next number
            have, nxt = con.execute("SELECT count(*), coalesce(max(i) + 1, 0) FROM co_sample WHERE a = ? AND b = ?",
                                    (a, c)).fetchone()
            for i, (h, t) in enumerate(lst[:max(0, CO_SAMPLES - have)]):
                con.execute("INSERT INTO co_sample VALUES (?,?,?,?,?,?,?,?)",
                            (a, c, nxt + i, run, t, self._ev(h), self.idx, self.st))
        con.executemany("INSERT INTO auth_stat VALUES (?,?,?) ON CONFLICT (run, k) DO UPDATE SET n = n + excluded.n",
                        [(run, k, n) for k, n in self.astat.items()])
        con.executemany("INSERT INTO auth_cov VALUES (?,?,?,?) ON CONFLICT (run, st) DO UPDATE SET "
                        "ok = ok + excluded.ok, no = no + excluded.no", [(run, st, a, b) for st, (a, b) in self.acov.items()])
        con.executemany("INSERT INTO auth_kind VALUES (?,?,?,?) ON CONFLICT (run, st, kind) DO UPDATE SET n = n + excluded.n",
                        [(run, st, k, n) for (st, k), n in self.akind.items()])
        if self.nsampled > 2 * SAMPLE_ENTS:
            self._prune()
        self.texts = {}

    def _prune(self):
        """Keep the sample events of the pull's SAMPLE_ENTS busiest entities only (the others never reach the
        graph's page); disk stays bounded however many distinct entities a pull has."""
        con, run = self.con, self.run
        con.execute("CREATE TEMP TABLE IF NOT EXISTS keep_ent (tag TEXT, typ TEXT, low TEXT, PRIMARY KEY (tag, typ, low)) "
                    "WITHOUT ROWID")
        con.execute("DELETE FROM temp.keep_ent")
        con.execute("INSERT INTO temp.keep_ent SELECT tag, typ, low FROM ent WHERE run = ? ORDER BY n DESC LIMIT ?",
                    (run, SAMPLE_ENTS))
        con.execute("DELETE FROM ent_sample WHERE run = ? AND (tag, typ, low) NOT IN "
                    "(SELECT tag, typ, low FROM temp.keep_ent)", (run,))
        _orphans(con)
        self.nsampled = SAMPLE_ENTS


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


def _rehome_auth(con, pre):
    """Authentication events are kept once, by the run that read them first; the others only count them as
    duplicates (auth_dup). Before the runs at or under `pre` go, the events another, staying run also read move
    to that run, with its counts, so removing one value never loses another value's events."""
    gone = "(run = :p OR substr(run, 1, :n) = :q)"
    arg = {"p": pre, "n": len(pre) + 1, "q": pre + "/"}
    moves = {}
    for key, owner, to in con.execute(
            f"SELECT s.key, s.run, min(d.run) FROM auth_seen s JOIN auth_dup d ON d.key = s.key "
            f"WHERE (s.run = :p OR substr(s.run, 1, :n) = :q) AND NOT (d.run = :p OR substr(d.run, 1, :n) = :q) "
            f"GROUP BY s.key", arg):
        moves[key.hex()] = to
    if not moves:
        return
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


def _orphans(con):
    con.execute("DELETE FROM sample_ev WHERE id NOT IN (SELECT ev FROM ent_sample UNION SELECT ev FROM co_sample)")


def raw_sink(cdir, folder, meta, case=None):
    return RawSink(cdir, folder, meta, case)


# ---------------------------------------------------------------------- runs
def drop(cdir, prefix):
    """Forget what the runs at or under `prefix` (a folder relative to the case) kept: called when that folder is
    removed (pulled again, new range, value removed)."""
    p = path(cdir)
    if not p.is_file():
        return
    pre = prefix.rstrip("/")
    con = sqlite3.connect(p, timeout=60)
    try:
        con.executescript(SCHEMA)
        con.execute("CREATE TABLE IF NOT EXISTS pull_window (run TEXT NOT NULL, n INTEGER NOT NULL, earliest REAL, "
                    "latest REAL, records INTEGER, finished TEXT, PRIMARY KEY (run, n))")
        with con:
            _rehome_auth(con, pre)
            for t in RUN_TABLES:
                con.execute(f"DELETE FROM {t} WHERE run = ? OR substr(run, 1, ?) = ?", (pre, len(pre) + 1, pre + "/"))
            _orphans(con)
    finally:
        con.close()


def raw_folders(cdir):
    cdir = Path(cdir)
    return sorted(p for sub in ("seeds", "groups") for p in (cdir / sub).glob("*/raw/*") if p.is_dir())


def has_pulls(cdir):
    return path(cdir).is_file() or bool(raw_folders(cdir))


def _part_rows(folder):
    for part in exportfiles.parts(folder, "jsonl"):
        with part.open() as fh:
            for line in fh:
                if not line.strip():
                    continue
                try:
                    yield json.loads(line)
                except ValueError:
                    continue


def ingest_legacy(cdir, log=None):
    """Pre-4.3 raw pulls (part files) go through the same sink once, in windows of LEGACY_CHUNK events (n -1, -2,
    ... in part order, so a read stopped part way resumes after the windows it committed), then an empty window 0
    that marks the folder read. Their files are read where they are and never changed. Returns the number of
    folders read now."""
    cdir = Path(cdir)
    todo = [f for f in raw_folders(cdir) if legacy_parts(f)]
    if not todo:
        return 0
    case = pg.case_load(cdir) if (cdir / "case.json").is_file() else {"seeds": []}
    n = 0
    for f in todo:
        meta = {}
        if (f / "node.json").is_file():
            try:
                meta = json.loads((f / "node.json").read_text(encoding="utf-8"))
            except (OSError, ValueError):
                meta = {}
        sink = RawSink(cdir, f, meta, case)
        try:
            if sink.done(0):
                continue
            if log:
                log(f"Reading the earlier version's pull {sink.run}")
            w, rec, batch, k = None, 0, [], 0
            try:
                for i, r in enumerate(_part_rows(f)):
                    if i % LEGACY_CHUNK == 0:
                        if w is not None:
                            sink.rows(batch)
                            sink.commit(w, rec + len(batch))
                        k, w, rec, batch = k + 1, None, 0, []
                        if not sink.done(-k):
                            w = {"n": -k, "earliest": None, "latest": None}
                            sink.begin(w)
                    if w is None:
                        continue                  # committed by a read that stopped later
                    batch.append(r)
                    if len(batch) >= 5000:
                        sink.rows(batch)
                        rec, batch = rec + len(batch), []
                if w is not None:
                    sink.rows(batch)
                    sink.commit(w, rec + len(batch))
                w = {"n": 0, "earliest": None, "latest": None}
                sink.begin(w)
                sink.commit(w, 0)
            except BaseException:
                if w is not None:
                    sink.abort(w)
                raise
            n += 1
        finally:
            sink.close()
    return n


# ---------------------------------------------------------------------- readers
def connect(cdir):
    """A connection to the case's store, None when there is none yet (nothing is created)."""
    p = path(cdir)
    if not p.is_file():
        return None
    con = sqlite3.connect(p, timeout=60)
    con.executescript(SCHEMA)
    return con


def stage1(cdir, run, col="count"):
    """pivot_graph.stage1_nodes from the store."""
    nodes = {}
    con = connect(cdir)
    if con is None:
        return nodes
    try:
        for idx, st, t, n in con.execute("SELECT idx, st, t, n FROM s1 WHERE run = ? AND col = ? ORDER BY idx, st, t",
                                         (run, col)):
            d = nodes.setdefault((idx, st), {"count": 0, "bins": defaultdict(int)})
            d["count"] += n
            d["bins"][t] += n
    finally:
        con.close()
    return nodes


class Reader:
    """What cmd_build reads of one case."""
    def __init__(self, cdir):
        self.cdir = Path(cdir)
        self.con = connect(cdir)

    def close(self):
        if self.con is not None:
            self.con.close()

    def pull(self, run, tag):
        if self.con is None:
            return None
        row = self.con.execute("SELECT nev, tmin, tmax FROM pt WHERE run = ? AND tag = ?", (run, tag)).fetchone()
        if row is None:
            return None
        bins = dict(self.con.execute("SELECT b, n FROM pt_bin WHERE run = ? AND tag = ?", (run, tag)))
        var = dict(self.con.execute("SELECT label, n FROM pt_var WHERE run = ? AND tag = ?", (run, tag)))
        return {"nev": row[0], "tmin": row[1], "tmax": row[2], "bins": bins, "variants": var}

    def events(self, run):
        if self.con is None:
            return 0
        return self.con.execute("SELECT coalesce(sum(records), 0) FROM pull_window WHERE run = ?", (run,)).fetchone()[0]

    def entities(self, run, tag):
        """[(typ, low, val, n, tmin, tmax, {60-s bin: n})] of one value in one pull."""
        if self.con is None:
            return []
        bins = defaultdict(dict)
        for typ, low, b, n in self.con.execute("SELECT typ, low, b, n FROM ent_bin WHERE run = ? AND tag = ?", (run, tag)):
            bins[(typ, low)][b] = n
        return [(typ, low, val, n, tmin, tmax, bins.get((typ, low), {})) for typ, low, val, n, tmin, tmax in
                self.con.execute("SELECT typ, low, val, n, tmin, tmax FROM ent WHERE run = ? AND tag = ? ORDER BY typ, low",
                                 (run, tag))]

    def samples(self, run, tag):
        """{(typ, low): [(sample event id, t)]} of one value in one pull."""
        out = defaultdict(list)
        if self.con is None:
            return out
        for typ, low, ev, t in self.con.execute(
                "SELECT s.typ, s.low, s.ev, e.t FROM ent_sample s JOIN sample_ev e ON e.id = s.ev WHERE s.run = ? "
                "AND s.tag = ? ORDER BY s.typ, s.low, s.i", (run, tag)):
            out[(typ, low)].append((ev, t))
        return out

    def co(self, run, tag):
        if self.con is None:
            return []
        out = []
        for a, b, n, tmin, tmax in self.con.execute("SELECT a, b, n, tmin, tmax FROM co WHERE run = ? AND tag = ? "
                                                    "ORDER BY a, b", (run, tag)).fetchall():
            bins = dict(self.con.execute("SELECT bin, n FROM co_bin WHERE a = ? AND b = ? AND run = ? AND tag = ?",
                                         (a, b, run, tag)))
            out.append((a, b, n, tmin, tmax, bins))
        return out

    def co_samples(self, a, b):
        if self.con is None:
            return []
        return self.con.execute("SELECT s.t, e.raw, s.idx, s.st FROM co_sample s JOIN sample_ev e ON e.id = s.ev "
                                "WHERE s.a = ? AND s.b = ? ORDER BY s.i", (a, b)).fetchall()

    def texts(self, ids):
        out = {}
        ids = list(ids)
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            out.update(self.con.execute(f"SELECT id, raw FROM sample_ev WHERE id IN ({','.join('?' * len(chunk))})",
                                        chunk))
        return out


def auth_events(cdir):
    """Every authentication event kept, in time order (events without a readable time last; equal times in the
    order they were kept). Blocks are sorted within; they are merged as the sweep reaches each one's first time,
    so only the blocks that overlap in time are open at once. Keys and short repeated values (sourcetype, kind,
    host, account...) are shared between events: the analysis holds them all, and a fresh copy of each in every
    event took over twice the memory."""
    con = connect(cdir)
    if con is None:
        return
    memo = {}

    def lines(bid):
        data = con.execute("SELECT data FROM auth_block WHERE id = ?", (bid,)).fetchone()[0]
        for seq, line in enumerate(zlib.decompress(data).split(b"\n")):
            x = json.loads(line)
            t, e = x[0], x[-1]                    # [t, key, event]; [t, event] in blocks kept before the key was
            yield t, bid, seq, {memo.setdefault(k, k): memo.setdefault(v, v) if type(v) is str and len(v) <= 64 else v
                                for k, v in e.items()}

    try:
        blocks = con.execute("SELECT id, tmin FROM auth_block WHERE tmin IS NOT NULL ORDER BY tmin, id").fetchall()
        heap, i = [], 0
        while True:
            while i < len(blocks) and (not heap or blocks[i][1] <= heap[0][0]):
                it = lines(blocks[i][0])
                heapq.heappush(heap, (*next(it), it))
                i += 1
            if not heap:
                break
            *_, e, it = heapq.heappop(heap)
            yield e
            nxt = next(it, None)
            if nxt is not None:
                heapq.heappush(heap, (*nxt, it))
        for (bid,) in con.execute("SELECT id FROM auth_block WHERE tmin IS NULL ORDER BY id").fetchall():
            for *_, e in lines(bid):
                yield e
    finally:
        con.close()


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


def auth_stats(cdir):
    stats, cov = Counter(), defaultdict(lambda: [0, 0])
    con = connect(cdir)
    if con is not None:
        try:
            for k, n in con.execute("SELECT k, sum(n) FROM auth_stat GROUP BY k"):
                if n:
                    stats[k] = n
            for st, ok, no in con.execute("SELECT st, sum(ok), sum(no) FROM auth_cov GROUP BY st"):
                cov[st] = [ok, no]
        finally:
            con.close()
    stats["coverage"] = {k: v for k, v in sorted(cov.items())}
    return stats


def auth_samples(cdir):
    """([(pull name, sourcetype, kind, host, time, raw)] in pull order, [(pull name, sourcetype, kind, n)])."""
    con = connect(cdir)
    if con is None:
        return [], []
    try:
        name = lambda run: run.rsplit("/", 1)[-1]
        samples = [(name(r), st, k, sh, host, t, raw) for r, st, k, sh, host, t, raw in con.execute(
            "SELECT run, st, kind, shape, host, t, raw FROM auth_sample ORDER BY run, id")]
        kinds = [(name(r), st, k, n) for r, st, k, n in con.execute("SELECT run, st, kind, n FROM auth_kind ORDER BY run")]
        return samples, kinds
    finally:
        con.close()
