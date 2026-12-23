"""Stage 11 (E5, E6, E9): the anomalies of an entity-mapper investigation, from what <entities>/mapper.db holds.

  new source     per key entity: the source's first event of that entity comes at least max(24 h, 10% of the
                 entity's period) after the entity's first event anywhere (spec R1: per key entity, not merged)
  back, busy     per key entity and known source (back_after_silence(), busy_window())
  event spike    per key entity and source, hourly stage-1 counts; a source seen for less than a day in 15- or
                 5-minute bins of its raw pull (short_step()); a sparse source against its active bins (spikes())
  off hours      per key entity and source, hours of the day it never used on its earlier days (off_hours())
  first seen     each change lists the hosts, addresses, domains and mail addresses first seen with its key entity
                 inside it, in that source
  volume spike   per pull, hourly bytes the events state (spikes() with MIN_BYTES)
  web, leak, ids the events the rules matched at pull time (anom_hit), matched again with the current rules (a
                 fixed rule reaches earlier pulls), grouped by rule (or IDS signature and
                 addresses) and source; each IDS group cross-checked with the other events of its addresses

Nothing is capped: every finding and every matched event is returned (N).
"""
import bisect
from array import array
import json
import re
import sqlite3
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from statistics import median
from urllib.parse import quote

from voyager.analyzers.anomalies import rules

HOUR = 3600
MIN_EVENTS = 10
MIN_BYTES = 1_000_000
RATIO = 3
ZMIN = 5
MIN_HIST = 24
MIN_ACTIVE = 0.5
NEW_LEAD = 86400
NEW_SHARE = 0.10
CROSS = 900                     # seconds around an IDS alert for the cross-check
EPISODE_GAP = 6 * 3600          # hits of a rule (or events of a change) more than 6 hours apart are separate episodes
SEV_ORDER = {"high": 0, "medium": 1, "low": 2}
OFF_DAYS = 3                    # earlier days with events an entity needs before an hour of the day is unusual for it
SHORT = ((MIN_HIST * 900, 900), (MIN_HIST * 300, 300))     # a span under a day: 15-minute bins, under 6 h 5-minute
FIRST_TYPES = ("ip", "host", "domain", "email")
FIRST_WORD = {"ip": "address", "host": "host", "domain": "domain", "email": "mail address"}

SPIKE_CRITERION = (f"an hour (adjacent hours merged) with at least {{min_n}}, at least {RATIO} times the median hour "
                   f"and a robust z-score (median, MAD) of at least {ZMIN}, on a source with events in at least half "
                   f"of its hours over at least {MIN_HIST} hours")
NEW_CRITERION = ("the source's first event of the key entity comes at least max(24 hours, 10% of the entity's "
                 "period) after the key entity was first seen in other sources; when the investigation spans less "
                 "than two days, at least max(1 hour, 10% of the entity's period)")
SIZE_X = 100                    # an HTTP response this many times its source's median response is an outlier
SIZE_CRITERION = (f"an HTTP response of at least 1 MB and at least {SIZE_X} times the source's median response "
                  f"(the median read from power-of-two size classes); responses less than {EPISODE_GAP // 3600} "
                  f"hours apart are one finding")
SEM_SPIKES = (("4", "http", "timeline.http", "Client error burst", "client errors (4xx)"),
              ("5", "http", "timeline.http", "Server error burst", "server errors (5xx)"),
              ("secret", "secret", "timeline.secret", "Secret read spike", "reads of a secret"))
OFF_CRITERION = (f"at least {MIN_EVENTS} events of a key entity in a source within an hour of the day (UTC) in which "
                 f"it had no event in that source on any earlier day, after at least {OFF_DAYS} earlier days with "
                 f"events there; adjacent hours merged")
NEW_SPIKE_CRITERION = (NEW_CRITERION + ", and its busiest hour in the opening window (up to 24 hours) has at least "
                       f"{MIN_EVENTS} events and either {RATIO} times its median active hour or the source has fewer "
                       f"than {MIN_HIST} active hours")


def utc(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if t is not None else ""


def _zs(z):
    """A z-score for people: over a flat series (no spread) it is huge, and only its bound says anything."""
    return "z ≥ 1,000" if z >= 1000 else f"z {z:g}"


def spike_criterion(min_n, step=HOUR, sparse=False):
    """SPIKE_CRITERION as it applied: the bin it read and, for a sparse source, the bins it compared with."""
    if step == HOUR and not sparse:
        return SPIKE_CRITERION.format(min_n=min_n)
    unit = "hour" if step == HOUR else f"{step // 60}-minute bin"
    text = (f"a {unit} (adjacent ones merged) with at least {min_n}, at least {RATIO} times the median "
            f"{'active ' if sparse else ''}{unit} and a robust z-score (median, MAD) of at least {ZMIN}, over at least "
            f"{MIN_HIST} {unit}s")
    if step != HOUR:
        text += (" (a source seen for less than a day is read in 15-minute bins, under 6 hours in 5-minute bins, "
                 "from its raw events)")
    if sparse:
        text += "; the source has events in fewer than half of them, so only its active ones are compared"
    return text


def short_step(span):
    """The bin for a series spanning fewer than MIN_HIST hours: 15 minutes when that gives MIN_HIST bins, else 5
    minutes, else None (too short to tell a peak)."""
    return next((step for need, step in SHORT if span >= need), None)


def _step_of(bins):
    """The bin for a pull's 60-second bins: an hour when they span at least MIN_HIST hours, else short_step()'s
    15 or 5 minutes (an investigation of less than a day), else an hour (too short: spikes() finds none)."""
    if not bins:
        return HOUR
    span = max(bins) - min(bins) + 60
    return HOUR if span >= MIN_HIST * HOUR else (short_step(span) or HOUR)


def _rebin(bins, step):
    out = defaultdict(int)
    for b, n in bins.items():
        out[int(b // step * step)] += n
    return dict(out)


def spikes(series, min_n=MIN_EVENTS, step=HOUR, active=None):
    """The spikes of a series {bin epoch: n} of step-second bins: [{t0, t1, peak, total, median, z, sparse, step}]
    (see spike_criterion). A sparse series (events in fewer than half its bins: a business-hours application) is
    judged against its active bins rather than skipped. `active`: the bins the source had events in, when the series
    counts only some of them (its errors), so a bin with none of them is a quiet bin, not an inactive one."""
    if not series:
        return []
    h0, h1 = min(series), max(series)
    n_bins = int((h1 - h0) // step) + 1
    if n_bins < MIN_HIST:
        return []
    vals = [series.get(h0 + i * step, 0) for i in range(n_bins)]
    active = [v for i, v in enumerate(vals) if v or (active is not None and h0 + i * step in active)]
    sparse = len(active) < MIN_ACTIVE * n_bins
    base = active if sparse else vals
    med = median(base)
    scale = 1.4826 * max(median(abs(v - med) for v in base), 1)
    out, cur = [], None
    for i, v in enumerate(vals):
        z = (v - med) / scale
        if v >= min_n and v >= RATIO * med and z >= ZMIN:
            if cur is None:
                cur = {"t0": h0 + i * step, "peak": 0, "total": 0, "median": med, "z": 0, "sparse": sparse,
                       "step": step}
                out.append(cur)
            cur["t1"] = h0 + (i + 1) * step - 1
            cur["peak"] = max(cur["peak"], v)
            cur["total"] += v
            cur["z"] = round(max(cur["z"], z), 1)
        else:
            cur = None
    return out


BACK_CRITERION = ("a source already seen at the period's start falls silent between two active hours for at least "
                  "max(24 hours, 10% of the period) and at least 3 times its median gap (its longest silence), then "
                  "comes back")
BUSY_CRITERION = (f"a source already seen at the period's start has events in at least half the hours of every "
                  f"{MIN_HIST} hours across a window of at least {MIN_HIST} hours, while the rest of the period (at "
                  f"least {MIN_HIST} hours) has a share of active hours at most a third of the window's")


def episodes(timed):
    """[(t, i)] -> [[i]]: the hits of one rule split where EPISODE_GAP passes without one, in time order. Hits with no
    time go with the first episode. A rule seen weeks apart is two things that happened, not one."""
    when = sorted((t, i) for t, i in timed if t is not None)
    out, last = [], None
    for t, i in when:
        if out and t - last <= EPISODE_GAP:
            out[-1].append(i)
        else:
            out.append([i])
        last = t
    loose = [i for t, i in timed if t is None]
    if loose:
        if out:
            out[0] = sorted(out[0] + loose)
        else:
            out.append(loose)
    return out


def run_end(series, t0):
    """The last second of the burst that starts at hour t0: its active hours until EPISODE_GAP passes without one
    (a change ends when its burst ends, not at the source's last event)."""
    end = t0
    for h in sorted(h for h, n in series.items() if n and h >= t0):
        if h - end > EPISODE_GAP:
            break
        end = h
    return end + HOUR - 1


def back_after_silence(series, lead):
    """A known source's return after its longest silence {t0, silent hours, active hours, count from t0}, when that
    silence lasts at least lead and RATIO times its median gap (a regular schedule's gaps are no return); else None.
    Owner, shapes #1: a source that went quiet for days came back with the attack."""
    hs = sorted(h for h, n in series.items() if n)
    if len(hs) < 3:
        return None
    gaps = [(b - a, b) for a, b in zip(hs, hs[1:])]
    g, t0 = max(gaps)
    if g - HOUR < lead or g < RATIO * median(x for x, _ in gaps):
        return None
    after = [n for h, n in series.items() if h >= t0 and n]
    return {"t0": t0, "silent": int((g - HOUR) // HOUR), "active": len(after), "count": sum(after)}


def busy_window(series, p0, p1):
    """A known source's busiest stretch {t0, t1, active, hours, count, out_active, out_hours}: the hours covered by
    24-hour windows with events in at least half their hours, trimmed to its first and last active hour, when the
    rest of the period is at least 24 hours and a third as active or less; else None (always busy is no change, a
    burst of a few hours is a spike's matter). Owner, shapes #1: "very active windows"."""
    if p0 is None or p1 is None:
        return None
    n = int((p1 - p0) // HOUR) + 1
    if n < 2 * MIN_HIST:
        return None
    act = [1 if series.get(p0 + i * HOUR) else 0 for i in range(n)]
    pre = [0]
    for a in act:
        pre.append(pre[-1] + a)
    cover = [0] * (n + 1)                            # windows covering each hour (difference array)
    for i in range(n - MIN_HIST + 1):
        if pre[i + MIN_HIST] - pre[i] >= MIN_ACTIVE * MIN_HIST:
            cover[i] += 1
            cover[i + MIN_HIST] -= 1
    best, run, start = None, 0, None
    for i in range(n + 1):
        run += cover[i] if i < n else 0
        if i < n and run > 0:
            start = i if start is None else start
            continue
        if start is not None:
            a = next(j for j in range(start, i) if act[j])
            b = next(j for j in range(i - 1, start - 1, -1) if act[j])
            if best is None or pre[b + 1] - pre[a] > pre[best[1] + 1] - pre[best[0]]:
                best = (a, b)
            start = None
    if best is None:
        return None
    a, b = best
    active, hours = pre[b + 1] - pre[a], b - a + 1
    out_active, out_hours = pre[n] - active, n - hours
    if hours < MIN_HIST or out_hours < MIN_HIST or out_active * hours * RATIO > active * out_hours:
        return None
    return {"t0": p0 + a * HOUR, "t1": p0 + (b + 1) * HOUR - 1, "active": active, "hours": hours,
            "count": sum(series.get(p0 + i * HOUR, 0) for i in range(a, b + 1)),
            "out_active": out_active, "out_hours": out_hours}


def off_hours(series):
    """[{t0, t1, count, days}]: the hours of an hourly series {hour epoch: n} with at least MIN_EVENTS events at an
    hour of the day (UTC) the series had no event at on any earlier day, once it has OFF_DAYS earlier days with
    events; adjacent hours merged (see OFF_CRITERION). A shift to unusual hours, judged on the entity's own past."""
    by_day = defaultdict(dict)
    for h, n in series.items():
        if n:
            by_day[int(h // 86400)][h] = n
    used, out, cur = set(), [], None
    for k, day in enumerate(sorted(by_day)):
        hours = by_day[day]
        for h in sorted(hours):
            n = hours[h]
            if k >= OFF_DAYS and (h % 86400) // HOUR not in used and n >= MIN_EVENTS:
                if cur is not None and cur["t1"] + 1 == h:
                    cur["t1"] = h + HOUR - 1
                    cur["count"] += n
                else:
                    cur = {"t0": h, "t1": h + HOUR - 1, "count": n, "days": k}
                    out.append(cur)
        used |= {(h % 86400) // HOUR for h in hours}
    return out


def _case(ed):
    p = Path(ed) / "case.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {"seeds": []}


def _value_of(run, case):
    """The mapped value(s) a pull searched, from its folder name."""
    parts = run.split("/")
    if len(parts) > 1 and parts[0] == "seeds":
        return next((s["value"] for s in case.get("seeds", []) if s.get("slug") == parts[1]), "")
    if len(parts) > 1 and parts[0] == "groups":
        vals = (case.get("groups", {}).get(parts[1]) or {}).get("values") or \
            [s["value"] for s in case.get("seeds", []) if s.get("group") == parts[1]]
        return " + ".join(vals)
    return ""


def _held(raws, values):
    """The mapped values the events contain (as given or url-encoded, any case), so a finding reads the same whether
    its values were searched alone or together."""
    low = [r.lower() for r in raws]
    out = []
    for v in values:
        forms = {v.lower(), quote(v, safe="").lower()} - {""}
        if any(f in r for f in forms for r in low):
            out.append(v)
    return sorted(out)


def _name(ed, sd):
    """How a key entity is named in a finding: a password by whose it is (never its value), others as they are."""
    if sd.get("kind") == "credential":
        from voyager import cred_seeds
        return cred_seeds.label(sd["value"], ed)
    return sd["value"]


def _pulls(ed, case):
    """{seed value: [(run, tag, (idx, st))]}: the raw pulls holding each key entity's events."""
    from voyager import pivot_graph as pg
    out = {}
    for sd in case.get("seeds", []):
        if not sd.get("value"):
            continue
        try:
            metas = pg.seed_raw(ed, sd)
        except Exception:                            # a seed with no raw pull folder
            metas = []
        for meta, tag in metas:
            try:
                m = json.loads(Path(meta).read_text(encoding="utf-8"))
            except (OSError, ValueError):
                m = {}
            run = Path(meta).parent.resolve().relative_to(Path(ed).resolve()).as_posix()
            out.setdefault(sd["value"], []).append((run, tag or "", (m.get("index", ""), m.get("sourcetype", ""))))
    return out


def _fine(con, have, runs, src, step):
    """{bin epoch: n} of one key entity in one source, in step-second bins, from its raw pulls' 60-second bins."""
    out = defaultdict(int)
    if con is None or "pt_bin" not in have:
        return out
    for run, tag, s in runs:
        if s != src:
            continue
        for b, n in con.execute("SELECT b, n FROM pt_bin WHERE run = ? AND tag = ?", (run, tag)):
            out[int(b // step * step)] += n
    return out


def _first_seen(con, runs, own, keys):
    """Each change of one key entity gets first_seen: the hosts, addresses, domains and mail addresses first seen
    with that entity (in any of its pulls) inside the change, in the change's source."""
    first = {}                                       # (typ, low) -> (tmin, val, source)
    for run, tag, src in runs:
        for typ, low, val, tmin in con.execute(
                f"SELECT typ, low, val, tmin FROM ent WHERE run = ? AND tag = ? AND typ IN "
                f"({','.join('?' * len(FIRST_TYPES))})", (run, tag, *FIRST_TYPES)):
            if low in keys or tmin is None:
                continue
            k = (typ, low)
            if k not in first or tmin < first[k][0]:
                first[k] = (tmin, val, src)
    for f in own:
        got = sorted(({"typ": typ, "value": val, "t": int(t)} for (typ, _), (t, val, src) in first.items()
                      if src == (f["idx"], f["st"]) and f["t0"] <= t <= f["t1"]), key=lambda e: (e["t"], e["value"]))
        f["first_seen"] = got
        if got:
            by = defaultdict(int)
            for e in got:
                by[e["typ"]] += 1
            f["detail"] += "; first seen with it here: " + ", ".join(count(n, FIRST_WORD[t]) for t, n in sorted(by.items()))
    acts = {}                                        # (action, source) -> its first time with the key entity
    if {"kind", "kind_fam"} <= _tables(con):
        for run, tag, src in runs:
            for tmin, action in con.execute(
                    "SELECT k.tmin, f.action FROM kind k JOIN kind_fam f ON f.run = k.run AND f.tag = k.tag "
                    "AND f.sig = k.sig WHERE k.run = ? AND k.tag = ? AND f.action != ''", (run, tag)):
                if tmin is not None and ((action, src) not in acts or tmin < acts[(action, src)]):
                    acts[(action, src)] = tmin
    for f in own:                                    # spec R1: the actions first seen with the key entity in it
        fa = sorted(({"action": a, "t": int(t)} for (a, src), t in acts.items()
                     if src == (f["idx"], f["st"]) and f["t0"] <= t <= f["t1"]), key=lambda e: (e["t"], e["action"]))
        f["first_actions"] = fa
        if fa:
            f["detail"] += "; first actions with it here: " + ", ".join(sorted({e["action"] for e in fa}))


def _merge(drift):
    """One change several key entities share (same rule, source and start) is one finding naming them all."""
    out, at = [], {}
    for f in drift:
        f.setdefault("first_seen", [])
        f.setdefault("first_actions", [])
        k = (f["rule"], f["idx"], f["st"], f["t0"])
        g = at.get(k)
        if g is None:
            at[k] = f
            f["_values"] = {f["value"]}
            out.append(f)
            continue
        g["_values"].add(f["value"])
        g["t1"] = max(g["t1"], f["t1"])
        g["count"] = max(g["count"], f["count"])
        seen = {(e["typ"], e["value"]) for e in g["first_seen"]}
        g["first_seen"] += [e for e in f["first_seen"] if (e["typ"], e["value"]) not in seen]
        acts = {e["action"] for e in g["first_actions"]}
        g["first_actions"] += [e for e in f["first_actions"] if e["action"] not in acts]
    for f in out:
        f["value"] = " | ".join(sorted(f.pop("_values")))
    return out


def _median_size(hist):
    """The median HTTP response size from its power-of-two classes {bit length: n}: the lower bound of the class
    holding the middle response (0 for none)."""
    total, seen = sum(hist.values()), 0
    for lb in sorted(hist):
        seen += hist[lb]
        if 2 * seen >= total:
            return 1 << (lb - 1) if lb else 0
    return 0


def _label(idx, st):
    return f"{idx} · {st}"


def _scope(base):
    """What a base search reaches: {} every source, {index|sourcetype: [pattern]} when it is only such terms, None
    when it holds anything else (then what it reached is not known)."""
    if base is None:                                 # a search that did not record its base search: reach unknown
        return None
    base = str(base).strip()
    if base in ("index=*", "*"):
        return {}
    out = {}
    for tok in base.split():
        m = re.fullmatch(r'(index|sourcetype)=("?)([^"\s]+)\2', tok, re.I)
        if not m:
            return None
        out.setdefault(m.group(1).lower(), []).append(m.group(3).lower())
    return out


def _finished(d):
    """Every window of an export folder's run is done (a slice recorded before it ran, or cut off, covers nothing)."""
    try:
        ws = json.loads((Path(d) / "manifest.json").read_text(encoding="utf-8")).get("windows") or []
    except (OSError, ValueError, AttributeError):
        return False
    return bool(ws) and all(isinstance(w, dict) and w.get("state") == "done" for w in ws)


def _slices(ed, case, sd):
    """E(g): what one key entity's searches covered, one finished search or backfill slice at a time: {value, range
    (its own original bounds), hours (each source's stage-1 hours there), pulled (the sources it pulled), scope}."""
    from voyager import pivot_graph as pg
    ed, groups = Path(ed), case.get("groups") or {}
    refs = []
    if sd.get("group") and sd.get("gi") is not None:
        refs.append((ed / "groups" / sd["group"], f"s{sd['gi']}", str(sd["gi"]), pg._seed_base_bounds(ed, case, sd),
                     (groups.get(sd["group"]) or {}).get("search") or sd.get("search") or {}))
    elif sd.get("slug"):
        refs.append((ed / "seeds" / sd["slug"], "count", None, pg._seed_base_bounds(ed, case, sd), sd.get("search") or {}))
    for eg in sd.get("extra_groups") or ():
        if isinstance(eg, dict) and eg.get("group") and eg.get("gi") is not None and None not in (
                eg.get("earliest"), eg.get("latest")):
            refs.append((ed / "groups" / eg["group"], f"s{eg['gi']}", str(eg["gi"]), (eg["earliest"], eg["latest"]),
                         (groups.get(eg["group"]) or {}).get("search") or {}))
    out = []
    for gdir, col, gi, rng, sdef in refs:
        if rng is None or not _finished(gdir / "stage1"):
            continue
        try:
            nodes = pg.stage1_nodes(gdir / "stage1", col)
            pulled = set()
            for meta in sorted((gdir / "raw").glob("*/node.json")):
                m = json.loads(meta.read_text(encoding="utf-8"))
                if gi is None or gi in [str(x) for x in m.get("seeds") or ()]:
                    pulled.add(_label(m.get("index", ""), m.get("sourcetype", "")))
        except Exception:                            # counts or pulls that can't be read: the slice tells nothing
            continue
        out.append({"value": sd["value"], "range": [int(rng[0]), int(rng[1])],
                    "hours": {_label(*k): sorted(h for h, n in d["bins"].items() if n) for k, d in nodes.items()
                              if any(d["bins"].values())},
                    "pulled": sorted(pulled), "scope": _scope(sdef.get("base_search"))})
    return out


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


def count(n, word):
    """n and its word, singular for one: "1 active hour", "1,200 events"."""
    return f"{n:,} {word}{'' if n == 1 else 's'}"


def analyse(ed):
    """{findings, hits, notes, series, period} of the investigation whose entities folder is ed."""
    from voyager import pivot_graph as pg
    ed = Path(ed)
    case = _case(ed)
    values = sorted({s["value"] for s in case.get("seeds", []) if s.get("value")})
    findings, hits, notes = [], [], []

    # ---------------------------------------------------------------- timeline, per key entity (spec R1)
    per_seed = []                                    # (seed, its name, {(idx, st): {hour: n}})
    read = {"timelines": 0, "unread_timelines": 0, "raw": 0, "unchecked_raw": 0}    # what the checks rest on
    for sd in case.get("seeds", []):
        if not sd.get("value"):
            continue
        try:
            s1 = pg.seed_stage1(ed, sd)
            read["timelines"] += 1
        except Exception:                            # stage-1 counts that can't be read: no timeline for it
            s1 = None
            read["unread_timelines"] += 1
        per_seed.append((sd, _name(ed, sd), {k: {h: n for h, n in d["bins"].items() if n} for k, d in (s1 or {}).items()}))
    series = defaultdict(lambda: defaultdict(int))   # (idx, st) -> hour -> events, every value together (the lanes)
    for _, _, srcs in per_seed:
        for k, bins in srcs.items():
            for h, n in bins.items():
                series[k][h] += n
    hours = [h for s in series.values() for h in s]
    period = [min(hours), max(hours) + HOUR - 1] if hours else [None, None]
    pulls = _pulls(ed, case)
    # E(g): what each finished search slice covered; a password is not an identity, so its searches settle no gap
    searched = [s for sd, _, _ in per_seed if sd.get("kind") != "credential" for s in _slices(ed, case, sd)]
    # an investigation of less than two days: a source first seen an hour after the others is already a change
    new_lead = NEW_LEAD if period[0] is None or period[1] - period[0] >= 2 * NEW_LEAD else HOUR
    db = ed / "mapper.db"
    con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True) if db.is_file() else None
    drift = []
    try:
        have = _tables(con) if con is not None else set()
        keys = {v.lower() for v in values}
        for sd, name, srcs in per_seed:
            mine = [h for s in srcs.values() for h in s]
            if not mine:
                continue
            q0, q1 = min(mine), max(mine) + HOUR - 1
            lead = max(new_lead, NEW_SHARE * (q1 - q0))
            # a key entity that shows up late in the investigation (a leaked password found on day two): its
            # appearance is itself a change, so its sources are judged from the investigation's start
            late = q0 - period[0] >= max(new_lead, NEW_SHARE * (q1 - period[0]))
            runs = pulls.get(sd["value"], [])
            own = []
            for (idx, st), s in sorted(srcs.items()):
                if not s:
                    continue
                base = {"idx": idx, "st": st, "value": name}
                first = min(s)
                told_peak = None       # only a peak actually represented by the new-source finding
                if first - q0 < lead and not late:   # a known source: did it come back, or turn busy?
                    back = back_after_silence(s, lead)
                    if back:
                        own.append(dict(base, cat="back", sev="medium", rule="timeline.back",
                                        title="Back after a silence", criterion=BACK_CRITERION, t0=back["t0"],
                                        t1=run_end(s, back["t0"]), count=back["count"], active=back["active"],
                                        detail=f"silent {back['silent']:,} h before; "
                                               f"{count(back['active'], 'active hour')} after"))
                    busy = busy_window(s, q0, q1)
                    if busy:
                        own.append(dict(base, cat="busy", sev="medium", rule="timeline.busy", title="Busy window",
                                        criterion=BUSY_CRITERION, t0=busy["t0"], t1=busy["t1"], count=busy["count"],
                                        active=busy["active"],
                                        detail=f"events in {busy['active']:,} of its {busy['hours']:,} hours; in "
                                               f"{busy['out_active']:,} of the other {busy['out_hours']:,} hours"))
                else:
                    active = list(s.values())
                    med = median(active)
                    end = run_end(s, first)
                    peak_hour, peak = max(((h, n) for h, n in s.items() if h <= end and h < first + 86400),
                                          key=lambda item: (item[1], -item[0]))
                    burst = peak >= MIN_EVENTS and (peak >= RATIO * med or len(active) < MIN_HIST)
                    if burst:
                        told_peak = peak_hour
                    own.append(dict(base, cat="new", sev="high" if burst else "medium", rule="timeline.new",
                                    title="New source with a spike" if burst else "New source",
                                    criterion=NEW_SPIKE_CRITERION if burst else NEW_CRITERION, t0=first,
                                    t1=end, count=sum(active), active=len(active),
                                    detail=f"first event {utc(first)}, "
                                           + (f"{(first - period[0]) / 3600:.0f} h after the investigation's first "
                                              f"event, where the key entity first shows up" if late and first == q0
                                              else f"{(first - q0) / 3600:.0f} h after the key entity's first event")
                                           + f"; busiest hour in its opening window (up to 24 h) "
                                           f"{count(peak, 'event')}; {count(len(active), 'active hour')}"))
                span = max(s) - first + HOUR
                step = HOUR if span >= MIN_HIST * HOUR else short_step(span)
                bins = s if step == HOUR else _fine(con, have, runs, (idx, st), step) if step else {}
                for sp in spikes(bins, step=step or HOUR):
                    if (told_peak is not None and sp["step"] == HOUR and sp["t0"] == told_peak
                            and sp["t1"] == told_peak + HOUR - 1):
                        continue
                    per = "an hour" if sp["step"] == HOUR else f"{sp['step'] // 60} minutes"
                    own.append(dict(base, cat="spike", sev="medium", rule="timeline.spike", title="Event spike",
                                    criterion=spike_criterion(f"{MIN_EVENTS} events", sp["step"], sp["sparse"]),
                                    t0=sp["t0"], t1=sp["t1"], count=sp["total"],
                                    detail=f"peak {sp['peak']:,} events in {per}; median "
                                           f"{'active ' if sp['sparse'] else ''}bin {sp['median']:g}; {_zs(sp['z'])}"))
                for o in off_hours(s):
                    own.append(dict(base, cat="offhours", sev="medium", rule="timeline.offhours",
                                    title="Active at unusual hours", criterion=OFF_CRITERION, t0=o["t0"], t1=o["t1"],
                                    count=o["count"],
                                    detail=f"{count(o['count'], 'event')} at hours of the day it never used on its "
                                           f"{count(o['days'], 'earlier day')} with events here"))
            if own and "ent" in have:
                _first_seen(con, runs, own, keys)
            drift += own
    finally:
        if con is not None:
            con.close()
    findings += _merge(drift)

    # ---------------------------------------------------------------- what the pulls caught
    db = ed / "mapper.db"
    con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True) if db.is_file() else None
    try:
        have = _tables(con) if con is not None else set()
        raw_runs = {r[0] for r in con.execute("SELECT DISTINCT run FROM pt")} if "pt" in have else set()
        if "anom_run" in have:
            src_of = {run: (idx, st) for run, idx, st in con.execute("SELECT run, idx, st FROM anom_run")}
        else:
            src_of = {}
        old = sorted(raw_runs - set(src_of))
        read["raw"], read["unchecked_raw"] = len(raw_runs), len(old)
        if old:
            notes.append(f"Pattern, IDS and volume detections need pulls made by Release 9 or later: {len(old)} of "
                         f"the {len(raw_runs)} raw pulls here were made earlier and are not checked (pull the value "
                         f"again to check them).")

        def source(run):
            s = src_of.get(run)
            if s is None:
                m = ed / run / "node.json"
                try:
                    j = json.loads(m.read_text(encoding="utf-8")) if m.is_file() else {}
                except ValueError:
                    j = {}
                s = src_of[run] = (j.get("index", ""), j.get("sourcetype", ""))
            return s

        if "anom_vol" in have:
            vol = defaultdict(dict)                  # run -> its 60-second bins
            for run, b, nb in con.execute("SELECT run, b, bytes FROM anom_vol WHERE bytes > 0"):
                vol[run][int(b)] = vol[run].get(int(b), 0) + nb
            for run in sorted(vol):
                idx, st = source(run)
                step = _step_of(vol[run])
                for sp in spikes(_rebin(vol[run], step), MIN_BYTES, step=step):
                    per = "an hour" if step == HOUR else f"{step // 60} minutes"
                    findings.append({"cat": "volume", "sev": "medium", "rule": "timeline.volume",
                                     "title": "Volume spike",
                                     "criterion": spike_criterion("1 MB", step, sp["sparse"]),
                                     "idx": idx, "st": st, "value": _value_of(run, case), "t0": sp["t0"],
                                     "t1": sp["t1"], "count": sp["total"],
                                     "detail": f"peak {sp['peak'] / 1e6:,.1f} MB in {per}; median bin "
                                               f"{sp['median'] / 1e6:,.3f} MB; {_zs(sp['z'])}"})

        active = defaultdict(set)                    # run -> its 60-second bins with events
        if "anom_vol" in have and "anom_sem" in have:
            for run, b in con.execute("SELECT run, b FROM anom_vol"):
                active[run].add(int(b))
        if "anom_sem" in have:                       # spec R3: HTTP error bursts and secret-read spikes
            sem = defaultdict(lambda: defaultdict(dict))
            for run, b, k, n in con.execute("SELECT run, b, k, n FROM anom_sem"):
                sem[run][k][int(b)] = sem[run][k].get(int(b), 0) + n
            for run in sorted(sem):
                idx, st = source(run)
                for k, cat, rule, title, what in SEM_SPIKES:
                    s = sem[run].get(k)
                    if not s:
                        continue
                    step = _step_of({**dict.fromkeys(active[run], 0), **s})
                    act = {int(b // step * step) for b in active[run]}
                    per = "an hour" if step == HOUR else f"{step // 60} minutes"
                    for sp in spikes({**dict.fromkeys(act, 0), **_rebin(s, step)}, step=step, active=act):
                        findings.append({"cat": cat, "sev": "medium", "rule": rule, "title": title,
                                         "criterion": spike_criterion(f"{MIN_EVENTS} {what}", step, sp["sparse"]),
                                         "idx": idx, "st": st, "value": _value_of(run, case), "t0": sp["t0"],
                                         "t1": sp["t1"], "count": sp["total"],
                                         "detail": f"peak {sp['peak']:,} {what} in {per}; "
                                                   f"median bin {sp['median']:g}; {_zs(sp['z'])}"})
        if "anom_size" in have and "anom_big" in have:   # spec R3: responses far larger than the source's usual
            hist = defaultdict(dict)
            for run, lb, n in con.execute("SELECT run, lb, n FROM anom_size"):
                hist[run][lb] = n
            big = defaultdict(list)
            for run, t, nb in con.execute("SELECT run, t, bytes FROM anom_big ORDER BY t"):
                big[run].append((t, nb))
            for run in sorted(big):
                med = _median_size(hist[run])
                out = [(t, nb) for t, nb in big[run] if nb >= max(MIN_BYTES, SIZE_X * med)]
                idx, st = source(run)
                for ep in episodes([(t, i) for i, (t, _) in enumerate(out)]):
                    ts, nbs = [out[i][0] for i in ep], [out[i][1] for i in ep]
                    findings.append({"cat": "size", "sev": "medium", "rule": "timeline.size", "title": "Large response",
                                     "criterion": SIZE_CRITERION, "idx": idx, "st": st, "value": _value_of(run, case),
                                     "t0": min(ts), "t1": max(ts), "count": len(ep),
                                     "detail": f"{count(len(ep), 'response')}, the largest {max(nbs):,} bytes; the "
                                               f"source's median response about {med:,} bytes"})

        groups, alerts, ids_sevs, hit_held = {}, {}, {}, []
        val_forms = [(1 << bit, {v.lower(), quote(v, safe="").lower()} - {""}) for bit, v in enumerate(values)]
        raw_reader = _RawHitReader(db) if db.is_file() else None
        if "anom_hit" in have:
            for rowid, h, t, idx, st, host, rl, raw, run_list in con.execute(
                    "SELECT id, h, min(t), idx, st, host, rules, raw, group_concat(DISTINCT run) "
                    "FROM anom_hit GROUP BY h ORDER BY 3, h"):
                runs_h = [r for r in (run_list or "").split(",") if r]
                run = runs_h[0] if runs_h else ""
                ids, alert, _ = rules.scan(raw)        # the current rules judge what an earlier pull kept
                if alert is not None:
                    ids = ids + [rules.IDS_RULE.id]
                if not ids:
                    continue
                if not (idx or st):
                    idx, st = source(run)
                hit_idx = len(hits)
                meta = {"t": t, "idx": idx, "st": st, "host": host, "run": run, "runs": runs_h,
                        "rules": ids, "ref": h.hex() if isinstance(h, bytes) else ""}
                hits.append(_LazyHit(raw_reader, rowid, **meta) if raw_reader is not None else dict(meta, raw=raw))
                for rid in ids:
                    if rid == rules.IDS_RULE.id:
                        a = alert or {"signature": "(unreadable)", "sid": "", "category": "",
                                      "sev": "low", "src": "", "dst": ""}
                        key = ("ids", a["signature"], a["src"], a["dst"], idx, st)
                        alerts.setdefault(key, a)
                        ids_sevs[hit_idx] = a.get("sev", "low")
                    else:
                        key = (rid, idx, st)
                    g = groups.get(key)
                    if g is None:
                        g = groups[key] = []
                    g.append(hit_idx)
                mask_bits = 0
                if val_forms and raw:
                    low_raw = raw.lower()
                    for bit_flag, forms in val_forms:
                        if any(fm in low_raw for fm in forms):
                            mask_bits |= bit_flag
                hit_held.append(mask_bits)
    finally:
        if con is not None:
            con.close()
    if raw_reader is not None:
        raw_reader.follow(h._rowid for h in hits)

    split = []                                      # (key, episode hits, the whole rule's [first, last] hit)
    for k, g in groups.items():
        allt = [hits[i]["t"] for i in g if hits[i]["t"] is not None]
        span = [min(allt), max(allt)] if allt else [None, None]
        split += [(k, ep, span) for ep in episodes([(hits[i]["t"], i) for i in g])]
    for key, idxs, span in split:
        ts = [hits[i]["t"] for i in idxs if hits[i]["t"] is not None]
        if key[0] == "ids":
            a = alerts[key]
            _, sig, src, dst, idx, st = key
            sev = min((ids_sevs.get(i, "low") for i in idxs), key=lambda s: SEV_ORDER.get(s, 2))
            r = rules.IDS_RULE
            f = {"cat": "ids", "sev": sev, "rule": r.id, "title": r.title, "criterion": r.criterion,
                 "detail": f"{sig}{' (' + a['category'] + ')' if a['category'] else ''}: {src or '?'} -> {dst or '?'}",
                 "addresses": [x for x in (src, dst) if x], "signature": sig}
        else:
            r = rules.BY_ID[key[0]]
            idx, st = key[1], key[2]
            f = {"cat": r.cat, "sev": r.sev, "rule": r.id, "title": r.title, "criterion": r.criterion,
                 "detail": "hosts: " + ", ".join(sorted({hits[i]["host"] for i in idxs if hits[i]["host"]}))}
        runs = sorted({r for i in idxs for r in (hits[i].get("runs") or [hits[i]["run"]]) if r})
        combined = 0
        for i in idxs:
            combined |= hit_held[i]
        held = [v for bit, v in enumerate(values) if combined & (1 << bit)]
        value = " | ".join(held) if held else " | ".join(sorted({_value_of(x, case) for x in runs} - {""}))
        f.update({"idx": idx, "st": st, "value": value,
                  "t0": min(ts) if ts else None, "t1": max(ts) if ts else None, "count": len(idxs), "hits": idxs,
                  "span": span})                    # the episodes of one rule share it: a background pattern
        findings.append(f)
    _cross_check(ed, findings, hits)

    for f in findings:
        f.setdefault("hits", [])
        f.setdefault("related", [])
        f.setdefault("detections", [])
        f["source"] = _label(f["idx"], f["st"])
    findings.sort(key=lambda f: (f["t0"] if f["t0"] is not None else float("inf"), SEV_ORDER.get(f["sev"], 2),
                                 f["cat"], f["source"]))
    for i, f in enumerate(findings):
        f["id"] = f"d{i + 1}"
    from voyager.analyzers.incident import coverage
    n_all = read["timelines"] + read["unread_timelines"] + read["raw"]
    det_cov = coverage.make(
        "detections", eligible=n_all, scanned=read["timelines"] + read["raw"] - read["unchecked_raw"],
        skipped=read["unchecked_raw"], failed=read["unread_timelines"], found=len(findings) + len(hits),
        reason=", ".join(p for p in (
            f"{read['unread_timelines']:,} timeline(s) could not be read" if read["unread_timelines"] else "",
            f"{read['unchecked_raw']:,} raw pull(s) made before Release 9 not checked" if read["unchecked_raw"] else "")
            if p))
    return {"findings": findings, "hits": hits, "notes": notes, "period": period, "coverage": {"detections": det_cov},
            "series": {_label(*k): sorted(v.items()) for k, v in sorted(series.items())},
            # spec R7: the sources holding pulled events, and the key entities as the report names them
            "pulled": sorted({_label(*src) for v in pulls.values() for _, _, src in v}),
            "searched": searched,
            "keys": [_name(ed, sd) for sd in case.get("seeds", [])]}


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
