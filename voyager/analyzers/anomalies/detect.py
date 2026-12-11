"""Stage 11 (E5, E6, E9): the anomalies of an entity-mapper investigation, from what <entities>/mapper.db holds.

  new source     its first event comes at least max(24 h, 10% of the period) after the period starts
  event spike    per value and source, hourly stage-1 counts (spikes())
  volume spike   per pull, hourly bytes the events state (spikes() with MIN_BYTES)
  web, leak, ids the events the rules matched at pull time (anom_hit), matched again with the current rules (a
                 fixed rule reaches earlier pulls), grouped by rule (or IDS signature and
                 addresses) and source; each IDS group cross-checked with the other events of its addresses

Nothing is capped: every finding and every matched event is returned (N).
"""
import bisect
import json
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

SPIKE_CRITERION = (f"an hour (adjacent hours merged) with at least {{min_n}}, at least {RATIO} times the median hour "
                   f"and a robust z-score (median, MAD) of at least {ZMIN}, on a source with events in at least half "
                   f"of its hours over at least {MIN_HIST} hours")
NEW_CRITERION = ("the source's first event comes at least max(24 hours, 10% of the period) after the mapped values "
                 "were first seen in other sources")
NEW_SPIKE_CRITERION = (NEW_CRITERION + ", and its busiest hour within 24 hours of that first event has at least "
                       f"{MIN_EVENTS} events and either {RATIO} times its median active hour or the source has fewer "
                       f"than {MIN_HIST} active hours")


def utc(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if t is not None else ""


def _zs(z):
    """A z-score for people: over a flat series (no spread) it is huge, and only its bound says anything."""
    return "z ≥ 1,000" if z >= 1000 else f"z {z:g}"


def spikes(series, min_n=MIN_EVENTS):
    """The spikes of an hourly series {hour epoch: n}: [{t0, t1, peak, total, median, z}] (see SPIKE_CRITERION)."""
    if not series:
        return []
    h0, h1 = min(series), max(series)
    n_hours = int((h1 - h0) // HOUR) + 1
    if n_hours < MIN_HIST:
        return []
    vals = [series.get(h0 + i * HOUR, 0) for i in range(n_hours)]
    if sum(1 for v in vals if v) < MIN_ACTIVE * n_hours:
        return []
    med = median(vals)
    scale = 1.4826 * max(median(abs(v - med) for v in vals), 1)
    out, cur = [], None
    for i, v in enumerate(vals):
        z = (v - med) / scale
        if v >= min_n and v >= RATIO * med and z >= ZMIN:
            if cur is None:
                cur = {"t0": h0 + i * HOUR, "peak": 0, "total": 0, "median": med, "z": 0}
                out.append(cur)
            cur["t1"] = h0 + (i + 1) * HOUR - 1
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


def _label(idx, st):
    return f"{idx} · {st}"


def _tables(con):
    return {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}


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

    # ---------------------------------------------------------------- timeline (stage-1 hourly counts)
    per_seed = []                                    # (value, {(idx, st): {hour: n}})
    for sd in case.get("seeds", []):
        try:
            s1 = pg.seed_stage1(ed, sd)
        except Exception:                            # a seed whose stage 1 never ran
            s1 = {}
        per_seed.append((sd.get("value", ""), {k: dict(d["bins"]) for k, d in s1.items()}))
    series = defaultdict(lambda: defaultdict(int))   # (idx, st) -> hour -> events, every value together
    for _, srcs in per_seed:
        for k, bins in srcs.items():
            for h, n in bins.items():
                series[k][h] += n
    hours = [h for s in series.values() for h in s]
    period = [min(hours), max(hours) + HOUR - 1] if hours else [None, None]
    if hours:
        p0, p1 = period
        lead = max(NEW_LEAD, NEW_SHARE * (p1 - p0))
        for (idx, st), s in sorted(series.items()):
            first = min(s)
            if first - p0 < lead:                    # a known source: did it come back, or turn busy?
                back = back_after_silence(s, lead)
                if back:
                    findings.append({"cat": "back", "sev": "medium", "rule": "timeline.back",
                                     "title": "Back after a silence", "criterion": BACK_CRITERION,
                                     "idx": idx, "st": st, "value": "", "t0": back["t0"], "t1": run_end(s, back["t0"]),
                                     "count": back["count"], "active": back["active"],
                                     "detail": f"silent {back['silent']:,} h before; "
                                               f"{count(back['active'], 'active hour')} after"})
                busy = busy_window(s, p0, p1)
                if busy:
                    findings.append({"cat": "busy", "sev": "medium", "rule": "timeline.busy", "title": "Busy window",
                                     "criterion": BUSY_CRITERION, "idx": idx, "st": st, "value": "",
                                     "t0": busy["t0"], "t1": busy["t1"], "count": busy["count"],
                                     "active": busy["active"],
                                     "detail": f"events in {busy['active']:,} of its {busy['hours']:,} hours; in "
                                               f"{busy['out_active']:,} of the other {busy['out_hours']:,} hours"})
                continue
            active = [n for n in s.values() if n]
            med = median(active)
            first_day = [n for h, n in s.items() if h < first + 86400]
            peak = max(first_day)
            burst = peak >= MIN_EVENTS and (peak >= RATIO * med or len(active) < MIN_HIST)
            findings.append({"cat": "new", "sev": "high" if burst else "medium", "rule": "timeline.new",
                             "title": "New source with a spike" if burst else "New source",
                             "criterion": NEW_SPIKE_CRITERION if burst else NEW_CRITERION,
                             "idx": idx, "st": st, "value": "", "t0": first, "t1": run_end(s, first),
                             "count": sum(active), "active": len(active),
                             "detail": f"first event {utc(first)}, {(first - p0) / 3600:.0f} h after the period starts; "
                                       f"busiest hour of its first day {count(peak, 'event')}; "
                                       f"{count(len(active), 'active hour')}"})
        for value, srcs in per_seed:
            for (idx, st), bins in sorted(srcs.items()):
                for sp in spikes(bins):
                    findings.append({"cat": "spike", "sev": "medium", "rule": "timeline.spike", "title": "Event spike",
                                     "criterion": SPIKE_CRITERION.format(min_n=f"{MIN_EVENTS} events"),
                                     "idx": idx, "st": st, "value": value, "t0": sp["t0"], "t1": sp["t1"],
                                     "count": sp["total"],
                                     "detail": f"peak {sp['peak']:,} events in an hour; median hour {sp['median']:g}; "
                                               f"{_zs(sp['z'])}"})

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
            vol = defaultdict(lambda: defaultdict(int))
            for run, b, nb in con.execute("SELECT run, b, bytes FROM anom_vol WHERE bytes > 0"):
                vol[run][int(b // HOUR * HOUR)] += nb
            for run in sorted(vol):
                idx, st = source(run)
                for sp in spikes(vol[run], MIN_BYTES):
                    findings.append({"cat": "volume", "sev": "medium", "rule": "timeline.volume",
                                     "title": "Volume spike",
                                     "criterion": SPIKE_CRITERION.format(min_n="1 MB"),
                                     "idx": idx, "st": st, "value": _value_of(run, case), "t0": sp["t0"],
                                     "t1": sp["t1"], "count": sp["total"],
                                     "detail": f"peak {sp['peak'] / 1e6:,.1f} MB in an hour; median hour "
                                               f"{sp['median'] / 1e6:,.3f} MB; {_zs(sp['z'])}"})

        if "anom_hit" in have:
            for h, t, idx, st, host, rl, raw, run in con.execute(
                    "SELECT h, min(t), idx, st, host, rules, raw, min(run) FROM anom_hit GROUP BY h ORDER BY 2, h"):
                ids, alert, _ = rules.scan(raw)        # the current rules judge what an earlier pull kept
                if alert is not None:
                    ids = ids + [rules.IDS_RULE.id]
                if not ids:
                    continue
                if not (idx or st):
                    idx, st = source(run)
                hits.append({"t": t, "idx": idx, "st": st, "host": host, "run": run, "rules": ids,
                             "raw": raw})
    finally:
        if con is not None:
            con.close()

    groups, alerts = {}, {}
    for i, hit in enumerate(hits):
        for rid in hit["rules"]:
            if rid == rules.IDS_RULE.id:
                a = rules.ids_alert(hit["raw"]) or {"signature": "(unreadable)", "sid": "", "category": "",
                                                    "sev": "low", "src": "", "dst": ""}
                key = ("ids", a["signature"], a["src"], a["dst"], hit["idx"], hit["st"])
                alerts.setdefault(key, a)
            else:
                key = (rid, hit["idx"], hit["st"])
            g = groups.get(key)
            if g is None:
                g = groups[key] = []
            g.append(i)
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
            sevs = [(rules.ids_alert(hits[i]["raw"]) or {}).get("sev", "low") for i in idxs]
            sev = min(sevs, key=lambda s: SEV_ORDER.get(s, 2))
            r = rules.IDS_RULE
            f = {"cat": "ids", "sev": sev, "rule": r.id, "title": r.title, "criterion": r.criterion,
                 "detail": f"{sig}{' (' + a['category'] + ')' if a['category'] else ''}: {src or '?'} -> {dst or '?'}",
                 "addresses": [x for x in (src, dst) if x], "signature": sig}
        else:
            r = rules.BY_ID[key[0]]
            idx, st = key[1], key[2]
            f = {"cat": r.cat, "sev": r.sev, "rule": r.id, "title": r.title, "criterion": r.criterion,
                 "detail": "hosts: " + ", ".join(sorted({hits[i]["host"] for i in idxs if hits[i]["host"]}))}
        runs = sorted({hits[i]["run"] for i in idxs})
        held = _held([hits[i]["raw"] for i in idxs], values)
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
    return {"findings": findings, "hits": hits, "notes": notes, "period": period,
            "series": {_label(*k): sorted(v.items()) for k, v in sorted(series.items())}}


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

    for f in ids:
        times = sorted(hits[i]["t"] for i in f["hits"] if hits[i]["t"] is not None)
        if not times:
            continue

        def near(t):
            j = bisect.bisect_left(times, t - CROSS)
            return j < len(times) and times[j] <= t + CROSS

        own = (f["idx"], f["st"])
        rel = {}
        for a in f["addresses"]:
            for b, run, n in rows.get(a, ()):
                s = source(run)
                if s == own or not near(b + 30):
                    continue
                r = rel.get(s)
                if r is None:
                    r = rel[s] = {"source": _label(*s), "count": 0, "first": b, "last": b}
                r["count"] += n
                r["first"], r["last"] = min(r["first"], b), max(r["last"], b)
        f["related"] = sorted(rel.values(), key=lambda r: (-r["count"], r["source"]))
        det = {}
        for o in findings:
            if o["cat"] in ("ids", "new", "spike", "volume", "back", "busy"):
                continue
            for i in o["hits"]:
                h = hits[i]
                if h["t"] is None or not near(h["t"]) or not any(a in h["raw"] for a in f["addresses"]):
                    continue
                d = det.get((o["rule"], o["idx"], o["st"]))
                if d is None:
                    d = det[(o["rule"], o["idx"], o["st"])] = {"rule": o["rule"], "title": o["title"], "id": None,
                                                               "source": _label(o["idx"], o["st"]), "count": 0}
                d["count"] += 1
        f["detections"] = sorted(det.values(), key=lambda d: (-d["count"], d["rule"]))
