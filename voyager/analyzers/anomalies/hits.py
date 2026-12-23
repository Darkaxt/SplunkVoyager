"""The events the rules matched, read back when they are looked at, and the other events around an IDS alert."""
import bisect
import json
import re
import sqlite3
from array import array
from collections import defaultdict
from pathlib import Path

CROSS = 900                     # seconds around an IDS alert for the cross-check


def _label(idx, st):
    return f"{idx} · {st}"


def _tables(con):
    return {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}


class _RawHitReader:
    """The text of the matched events, read from mapper.db as it is asked for. A miss reads the events that follow it in
    `order` (time, which is how every reader walks them), not in the file's order, and what was read stays while it fits
    CACHE_CHARS. Each batch closes its connection, so nothing keeps the file open."""

    __slots__ = ("_db_path", "_batch_size", "_cache", "_size", "_order", "_at")
    CACHE_CHARS = 16_000_000

    def __init__(self, db_path: Path, batch_size: int = 128):
        self._db_path = Path(db_path)
        self._batch_size = max(1, int(batch_size))
        self._cache: dict[int, str] = {}
        self._size = 0
        self.follow(())

    def follow(self, order):
        """The rows the next readers will walk, in their order."""
        self._order = array("q", order)
        self._at = {}

    def _batch(self, rowid):
        if len(self._at) != len(self._order):
            self._at = {r: i for i, r in enumerate(self._order)}
        i = self._at.get(rowid)
        if i is None:
            return [rowid]
        return [r for r in self._order[i:i + self._batch_size] if r not in self._cache]

    def get(self, rowid: int) -> str:
        val = self._cache.pop(rowid, None)
        if val is not None:
            self._cache[rowid] = val             # the last read is the last dropped
            return val
        want = self._batch(rowid)
        con = sqlite3.connect(f"file:{self._db_path.as_posix()}?mode=ro", uri=True)
        try:
            rows = dict(con.execute(f"SELECT id, raw FROM anom_hit WHERE id IN ({','.join('?' * len(want))})", want))
        finally:
            con.close()
        val = rows.pop(rowid, None) or ""
        for r, raw in [*((r, rows[r] or "") for r in want if r in rows), (rowid, val)]:
            self._cache[r] = raw
            self._size += len(raw)
        while self._size > self.CACHE_CHARS and len(self._cache) > 1:
            self._size -= len(self._cache.pop(next(iter(self._cache))))
        return val


class _LazyHit(dict):
    """Hit dict whose 'raw' text is fetched on demand from mapper.db rather than retained in RAM."""

    __slots__ = ("_reader", "_rowid")

    def __init__(self, reader: _RawHitReader, rowid: int, **meta):
        super().__init__(meta)
        self._reader = reader
        self._rowid = rowid

    def __getitem__(self, key):
        if key == "raw" and not super().__contains__("raw"):
            return self._reader.get(self._rowid)
        return super().__getitem__(key)

    def get(self, key, default=None):
        if key == "raw" and not super().__contains__("raw"):
            return self._reader.get(self._rowid)
        return super().get(key, default)

    def __contains__(self, key):
        return key == "raw" or super().__contains__(key)

    def __deepcopy__(self, memo):
        import copy
        return _LazyHit(self._reader, self._rowid, **{k: copy.deepcopy(v, memo) for k, v in super().items()})


def _cross_check(ed, findings, hits):
    """E6: for each IDS group, the other recorded events of its addresses within CROSS seconds of one of its alerts:
    per source from the mapper's entity bins, and the other detections that name an address."""
    ids = [f for f in findings if f["cat"] == "ids"]
    if not ids:
        return
    addrs = sorted({a for f in ids for a in f["addresses"]})
    rows = defaultdict(list)                         # address -> [(60-s bin, run, n)]
    db = Path(ed) / "mapper.db"
    src = {}
    if db.is_file() and addrs:
        con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
        try:
            have = _tables(con)
            if "anom_run" in have:
                src = {run: (i, s) for run, i, s in con.execute("SELECT run, idx, st FROM anom_run")}
            if "ent_bin" in have:
                for k in range(0, len(addrs), 500):
                    chunk = addrs[k:k + 500]
                    for run, low, b, n in con.execute(
                            f"SELECT run, low, b, n FROM ent_bin WHERE typ = 'ip' AND low IN ({','.join('?' * len(chunk))})",
                            chunk):
                        rows[low].append((b, run, n))
        finally:
            con.close()

    def source(run):
        s = src.get(run)
        if s is None:
            m = Path(ed) / run / "node.json"
            try:
                j = json.loads(m.read_text(encoding="utf-8")) if m.is_file() else {}
            except ValueError:
                j = {}
            s = src[run] = (j.get("index", ""), j.get("sourcetype", ""))
        return s

    seen = _by_address(findings, hits, ids)
    others = {(o["rule"], o["idx"], o["st"]): o["title"] for o in reversed(findings)}
    bins = {}                                        # address -> source -> its bins in time order, and running counts
    for a, found in rows.items():
        by = bins[a] = {}
        for b, run, n in sorted(found):
            times, total = by.setdefault(source(run), ([], [0]))
            times.append(b + 30)
            total.append(total[-1] + n)
    rows.clear()
    for f in ids:
        spans = _spans(sorted(hits[i]["t"] for i in f["hits"] if hits[i]["t"] is not None))
        if not spans:
            continue
        own = (f["idx"], f["st"])
        rel = {}
        for a in f["addresses"]:
            for s, (times, total) in bins.get(a, {}).items():
                if s == own:
                    continue
                for lo, hi in _within(times, spans):
                    r = rel.setdefault(s, {"source": _label(*s), "count": 0, "first": times[lo] - 30, "last": 0})
                    r["count"] += total[hi] - total[lo]
                    r["first"], r["last"] = min(r["first"], times[lo] - 30), max(r["last"], times[hi - 1] - 30)
        f["related"] = sorted(rel.values(), key=lambda r: (-r["count"], r["source"]))
        det = {}
        pair = tuple(sorted(set(f["addresses"])))
        # an event naming both addresses is one event
        for who, sign in [((a,), 1) for a in pair] + ([(pair, -1)] if len(pair) == 2 else []):
            for k, times in seen.get(who, {}).items():
                n = sum(hi - lo for lo, hi in _within(times, spans))
                if n:
                    det[k] = det.get(k, 0) + sign * n
        f["detections"] = sorted(({"rule": k[0], "title": others[k], "id": None, "source": _label(*k[1:]), "count": n}
                                  for k, n in det.items()), key=lambda d: (-d["count"], d["rule"]))


def _spans(times):
    """The stretches of time within CROSS seconds of one of these (sorted) times."""
    out = []
    for t in times:
        if out and t - CROSS <= out[-1][1]:
            out[-1][1] = t + CROSS
        else:
            out.append([t - CROSS, t + CROSS])
    return out


def _within(times, spans):
    """[start, end) of the (sorted) times inside each span that holds any."""
    for t0, t1 in spans:
        lo, hi = bisect.bisect_left(times, t0), bisect.bisect_right(times, t1)
        if hi > lo:
            yield lo, hi


_IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?!\.?\d)")


def _by_address(findings, hits, ids):
    """{(address,) or an alert group's two addresses: {(rule, index, sourcetype): times}} of the other detections'
    events that name them, from one read of each event."""
    where = defaultdict(list)                        # hit -> the rules that caught it
    for o in findings:
        if o["cat"] not in ("ids", "new", "spike", "volume", "back", "busy", "offhours", "http", "size", "secret"):
            for i in o.get("hits") or ():
                if hits[i]["t"] is not None:
                    where[i].append((o["rule"], o["idx"], o["st"]))
    pairs = {tuple(sorted(set(f["addresses"]))) for f in ids}
    addrs = {a for p in pairs for a in p}
    plain = {a for a in addrs if _IPV4.fullmatch(a)}
    rest = sorted(addrs - plain)
    of = defaultdict(set)                            # address -> the pairs it is in
    for p in pairs:
        if len(p) == 2:
            of[p[0]].add(p)
    out = defaultdict(lambda: defaultdict(list))
    for i in sorted(where):
        raw = hits[i]["raw"]
        named = set(_IPV4.findall(raw)) & plain if plain else set()
        named.update(a for a in rest if a in raw)
        for a in named:
            for who in [(a,), *(p for p in of.get(a, ()) if p[1] in named)]:
                for k in where[i]:
                    out[who][k].append(hits[i]["t"])
    for by in out.values():
        for times in by.values():
            times.sort()
    return out
