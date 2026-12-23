"""What an anomalous window holds (J4): every value the pulls of its source caught in it, from the entity mapper's
60-second bins (ent_bin), with its events in and outside the window. A driver is a value with at least DRIVER_MIN
events in the window at an hourly rate at least DRIVER_RATIO times its rate per active hour outside it in the same
source; a value never seen outside counts at any rate. The investigated values are never drivers: every event of a
pull holds them. Each source is read once, value by value: nothing per event is held in memory."""
import bisect
import itertools
import json
import sqlite3
from pathlib import Path

from voyager import kinds as kinds_of

DRIVER_MIN = 10
DRIVER_RATIO = 3
HOUR = 3600

CRITERION = (f"a driver of an anomalous window has at least {DRIVER_MIN} events in it at an hourly rate at least "
             f"{DRIVER_RATIO} times its rate per active hour outside it, in the same source; a value never seen "
             f"outside it counts at any rate; the investigated values are never drivers. Every value of every window "
             f"is in the workbook.")


def _sources(con, ed):
    """run -> (index, sourcetype) of every pull with entity bins."""
    have = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    src = {}
    if "anom_run" in have:
        src = {run: (i, s) for run, i, s in con.execute("SELECT run, idx, st FROM anom_run")}
    for (run,) in con.execute("SELECT DISTINCT run FROM ent"):
        if run not in src:
            m = Path(ed) / run / "node.json"
            try:
                j = json.loads(m.read_text(encoding="utf-8")) if m.is_file() else {}
            except ValueError:
                j = {}
            src[run] = (j.get("index", ""), j.get("sourcetype", ""))
    return src


def is_driver(inn, hours, out, out_hours):
    if inn < DRIVER_MIN:
        return False
    if not out:
        return True
    return inn / max(hours, 1) >= DRIVER_RATIO * out / max(out_hours, 1)


def _fetch_raws(con, ev_ids):
    """Fetch sample_ev.raw in bounded chunks for only the winning example event IDs."""
    out = {}
    ids = sorted(ev_ids)
    for i in range(0, len(ids), 500):
        chunk = ids[i:i + 500]
        q = ",".join("?" * len(chunk))
        for eid, raw in con.execute(f"SELECT id, raw FROM sample_ev WHERE id IN ({q})", chunk):
            out[eid] = raw
    return out


def _bulk_examples(con, have, runs, win_specs, win_rows, needed_sigs):
    """Resolve {(wi, sig): (t, raw)} for all windows of one source in at most two linear SQLite passes
    (kind_ex + kind fallback) instead of O(windows * kinds * table_rows) unindexed per-kind scans."""
    if not needed_sigs:
        return {}
    q = ",".join("?" * len(runs))
    min_hr = None
    max_t1 = None
    for wi, (_, _, t1) in enumerate(win_specs):
        rows = win_rows[wi]
        if not rows:
            continue
        if max_t1 is None or t1 > max_t1:
            max_t1 = t1
        for _, _, a, _ in rows:
            hr = int(a // HOUR * HOUR)
            if min_hr is None or hr < min_hr:
                min_hr = hr

    ex_by_sig = {}
    ex_ts = {}
    if "kind_ex" in have and min_hr is not None and max_t1 is not None:
        for s, hr, t, ev in con.execute(
            f"SELECT x.sig, x.hr, e.t, x.ev FROM kind_ex x JOIN sample_ev e ON e.id = x.ev "
            f"WHERE x.run IN ({q}) AND x.hr BETWEEN ? AND ?",
            (*runs, min_hr, max_t1),
        ):
            if s in needed_sigs:
                ex_by_sig.setdefault(s, []).append((t, hr, ev))
        for s, lst in ex_by_sig.items():
            lst.sort(key=lambda r: r[0])
            ex_ts[s] = [r[0] for r in lst]

    chosen = {}
    missing = []
    missing_sigs = set()
    for wi, (_, _, t1) in enumerate(win_specs):
        for s, _, a, _ in win_rows[wi]:
            lst = ex_by_sig.get(s)
            hit = None
            if lst:
                hr_lo = int(a // HOUR * HOUR)
                idx = bisect.bisect_left(ex_ts[s], a)
                n_lst = len(lst)
                while idx < n_lst:
                    t, hr, ev = lst[idx]
                    if t > t1:
                        break
                    if hr_lo <= hr <= t1:
                        hit = (t, ev)
                        break
                    idx += 1
            if hit is not None:
                chosen[(wi, s)] = hit
            else:
                missing.append((wi, s))
                missing_sigs.add(s)

    if missing_sigs:
        fb_by_sig = {}
        for s, t, ev in con.execute(
            f"SELECT k.sig, e.t, k.ev FROM kind k JOIN sample_ev e ON e.id = k.ev WHERE k.run IN ({q})",
            runs,
        ):
            if s not in missing_sigs:
                continue
            prev = fb_by_sig.get(s)
            if prev is None or (t is not None and (prev[0] is None or t < prev[0])):
                fb_by_sig[s] = (t, ev)
        for wi, s in missing:
            if s in fb_by_sig:
                chosen[(wi, s)] = fb_by_sig[s]

    raw_by_ev = _fetch_raws(con, {ev for _, ev in chosen.values() if ev is not None})
    return {k: (t, raw_by_ev.get(ev)) for k, (t, ev) in chosen.items()}


def _folded(con, runs, q, win_specs):
    """Per window, {what the event is: [events, first, last, the kind most of them have, how many, {kinds}]}."""
    # Single linear scan of kind_bin across the source's full window span
    min_t0 = min(t0 for _, t0, _ in win_specs)
    max_t1 = max(t1 for _, _, t1 in win_specs)
    hr_map = {}
    wide_wins = []
    for wi, (_, t0, t1) in enumerate(win_specs):
        if t1 - t0 > HOUR * 24 * 365:
            wide_wins.append(wi)
        else:
            h0, h1 = int(t0 // HOUR), int(t1 // HOUR)
            for h in range(h0, h1 + 1):
                hr_map.setdefault(h, []).append(wi)

    # {what the event is: [events, first, last, the sig most of them have, how many, {sigs}]}: a kind stored
    # with a value that is new at every event is one row per event, so each is folded as it is read
    agg = [{} for _ in win_specs]
    here = {}                                  # window -> events of the sig being read

    def told(sig, key):
        for wi, n in here.items():
            slot = agg[wi][key]
            slot[5].add(hash(sig))
            if n > slot[4] or (n == slot[4] and sig < slot[3]):
                slot[3], slot[4] = sig, n
        here.clear()

    def count(wi, key, b, n):
        here[wi] = here.get(wi, 0) + n
        slot = agg[wi].get(key)
        if slot is None:
            agg[wi][key] = [n, b, b, "", 0, set()]
        else:
            slot[0] += n
            slot[1], slot[2] = min(slot[1], b), max(slot[2], b)

    at = key = None
    for run, tag, sig, b, n in con.execute(
        f"SELECT run, tag, sig, b, n FROM kind_bin WHERE run IN ({q}) AND b BETWEEN ? AND ? "
        "ORDER BY run, tag, sig",
        (*runs, min_t0, max_t1),
    ):
        if (run, tag, sig) != at:
            if at is not None:
                told(at[2], key)
            at, key = (run, tag, sig), kinds_of.same(sig)
        cands = hr_map.get(int(b // HOUR))
        if cands:
            for wi in cands:
                _, t0, t1 = win_specs[wi]
                if t0 <= b <= t1:
                    count(wi, key, b, n)
        if wide_wins:
            for wi in wide_wins:
                _, t0, t1 = win_specs[wi]
                if t0 <= b <= t1:
                    count(wi, key, b, n)
    if at is not None:
        told(at[2], key)
    return agg


def kinds(ed, windows, on_progress=None):
    """Z2: {key: [{sig, n, first, last, t, raw}]} for windows [(key, idx, st, t0, t1)]: the kinds of the key
    entities' events the pulls of the window's source counted in it (in time order), each with its first event as
    the example (t, raw): its first event inside the window (see _example). A window whose investigation was pulled before kinds were counted gets {"old": [(t, raw)]}:
    the sample events the map kept in it, in time order."""
    db = Path(ed) / "mapper.db"
    out = {}
    if not db.is_file() or not windows:
        return out
    con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
    try:
        have = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        src = _sources(con, ed) if "ent" in have else {}
        runs_by_src = {}
        for r, s in src.items():
            runs_by_src.setdefault(s, []).append(r)
        for s in runs_by_src:
            runs_by_src[s].sort()

        total = len(windows)
        done = 0
        grouped = {}
        group_order = []
        for key, idx, st, t0, t1 in windows:
            if t0 is None or t1 is None:
                done += 1
                if on_progress:
                    on_progress(done, total)
                continue
            runs = tuple(runs_by_src.get((idx, st), ()))
            if runs not in grouped:
                grouped[runs] = []
                group_order.append(runs)
            grouped[runs].append((key, t0, t1))

        for runs in group_order:
            win_specs = grouped[runs]
            q = ",".join("?" * len(runs))
            has_kind = bool(
                "kind" in have
                and runs
                and con.execute(f"SELECT 1 FROM kind WHERE run IN ({q}) LIMIT 1", runs).fetchone()
            )
            if not has_kind:
                for key, t0, t1 in win_specs:
                    old = []
                    if runs and {"ent_sample", "sample_ev"} <= have:
                        old = con.execute(
                            f"SELECT DISTINCT e.t, e.raw FROM ent_sample s JOIN sample_ev e ON e.id = s.ev "
                            f"WHERE s.run IN ({q}) AND e.t BETWEEN ? AND ? ORDER BY e.t, e.raw",
                            (*runs, t0, t1 + 1),
                        ).fetchall()
                    out[key] = {"old": old}
                    done += 1
                    if on_progress:
                        on_progress(done, total)
                continue

            agg = _folded(con, runs, q, win_specs)
            win_rows, forms = [], {}
            needed_sigs = set()
            for wi, d_agg in enumerate(agg):
                forms.update({(wi, v[3]): len(v[5]) for v in d_agg.values()})
                rows = sorted(
                    ((v[3], v[0], v[1], v[2]) for v in d_agg.values()),
                    key=lambda r: (r[2], r[0]),
                )
                win_rows.append(rows)
                for s, _, _, _ in rows:
                    needed_sigs.add(s)

            fam = {}
            if needed_sigs and "kind_fam" in have:      # spec R2: family, role and action of each kind
                for s, f, r, act, fl in con.execute(
                    f"SELECT sig, fam, role, action, fields FROM kind_fam WHERE run IN ({q}) ORDER BY run",
                    runs,
                ):
                    if s not in needed_sigs or s in fam:
                        continue
                    try:
                        fl = json.loads(fl) if fl else {}
                    except ValueError:
                        fl = {}
                    fam[s] = {"fam": f, "role": r, "action": act, "fields": fl}

            examples = _bulk_examples(con, have, runs, win_specs, win_rows, needed_sigs)
            for wi, (key, _, _) in enumerate(win_specs):
                out[key] = [
                    {
                        "sig": kinds_of.opaque(s),
                        "forms": forms[wi, s],
                        "n": n,
                        "first": a,
                        "last": z,
                        "t": examples[(wi, s)][0] if (wi, s) in examples else None,
                        "raw": examples[(wi, s)][1] if (wi, s) in examples else None,
                        **fam.get(s, {}),
                    }
                    for s, n, a, z in win_rows[wi]
                ]
                done += 1
                if on_progress:
                    on_progress(done, total)
    finally:
        con.close()
    return out


def _example(con, have, runs, sig, t0, t1):
    """{t, raw}: the kind's first event inside [t0, t1] (kind_ex, its first event of each hour); a map written
    before kind_ex gives the kind's first event, which may come before the window (the report says so)."""
    q = ",".join("?" * len(runs))
    row = None
    if "kind_ex" in have:
        row = con.execute(f"SELECT e.t, e.raw FROM kind_ex x JOIN sample_ev e ON e.id = x.ev WHERE x.run IN ({q}) "
                          f"AND x.sig = ? AND x.hr BETWEEN ? AND ? AND e.t BETWEEN ? AND ? ORDER BY e.t LIMIT 1",
                          (*runs, sig, int(t0 // HOUR * HOUR), t1, t0, t1)).fetchone()
    if row is None:
        row = con.execute(f"SELECT e.t, e.raw FROM kind x JOIN sample_ev e ON e.id = x.ev WHERE x.run IN ({q}) "
                          f"AND x.sig = ? ORDER BY e.t LIMIT 1", (*runs, sig)).fetchone()
    return {"t": row[0], "raw": row[1]} if row else {"t": None, "raw": None}


def _activity(con, runs):
    """Every value the pulls of one source caught, once: (typ, low, as written, its 60-second bins in time order, their
    events). One event under several tags (a group pull's values) is counted once: the most of any tag per bin; pulls
    of the same source keep each event once (the mapper's seen table)."""
    q = ",".join("?" * len(runs))
    written = con.execute(f"SELECT typ, low, max(val) FROM ent WHERE run IN ({q}) GROUP BY typ, low ORDER BY typ, low", runs)
    at = next(written, None)
    rows = con.execute(
        f"SELECT typ, low, b, sum(n) FROM (SELECT typ, low, b, max(n) AS n FROM ent_bin WHERE run IN ({q}) "
        "GROUP BY run, typ, low, b) GROUP BY typ, low, b ORDER BY typ, low, b", runs)
    for (typ, low), group in itertools.groupby(rows, key=lambda r: r[:2]):
        while at is not None and at[:2] < (typ, low):
            at = next(written, None)
        bins, counts = [], []
        for _, _, b, n in group:
            bins.append(b)
            counts.append(n)
        yield typ, low, at[2] if at is not None and at[:2] == (typ, low) else None, bins, counts


def contents(ed, windows, seeds, on_progress=None):
    """{key: {"values": [{typ, value, inn, out, out_hours, first, driver, new}], "drivers": [...], "others": n,
    "new": n}} for windows [(key, idx, st, t0, t1)]. Values in time order of their first event, drivers first. A
    source's activity is read once for all its windows: a read for each took hours with a thousand of them."""
    from voyager import pivot_graph as pg
    db = Path(ed) / "mapper.db"
    if not db.is_file() or not windows:
        return {}
    con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
    try:
        have = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        if not {"ent", "ent_bin"} <= have:
            return {}
        con.execute("PRAGMA temp_store = FILE")
        src, runs_of = _sources(con, ed), {}
        for r, s in src.items():
            runs_of.setdefault(s, []).append(r)
        found, of_source = {}, {}
        for key, idx, st, t0, t1 in windows:
            if (idx, st) in runs_of and t0 is not None and t1 is not None:
                found[key] = []
                of_source.setdefault((idx, st), []).append((found[key], t0, t1))
        done = len(windows) - sum(map(len, of_source.values()))
        for source, wins in of_source.items():
            wins.sort(key=lambda w: w[1])            # by their start: a value asks only those that can hold it
            starts, longest = [w[1] for w in wins], max(w[2] - w[1] for w in wins)
            for n_read, (typ, low, val, bins, counts) in enumerate(_activity(con, sorted(runs_of[source]))):
                if on_progress and not n_read % 5000:
                    on_progress(done, len(windows))
                if low in seeds or not pg.valid_entity(typ, val or low):
                    continue
                events = list(itertools.accumulate(counts, initial=0))
                hours = list(itertools.accumulate(
                    (not i or b // HOUR != bins[i - 1] // HOUR for i, b in enumerate(bins)), initial=0))
                for vals, t0, t1 in wins[bisect.bisect_left(starts, bins[0] - longest):bisect.bisect_right(starts, bins[-1])]:
                    if bins[0] > t1:
                        continue
                    lo, hi = bisect.bisect_left(bins, t0), bisect.bisect_right(bins, t1)
                    inn = events[hi] - events[lo]
                    if inn <= 0:
                        continue
                    outn = events[-1] - inn
                    # the active hours outside: those before and those after, an hour on both sides once
                    outh = hours[lo] + hours[-1] - hours[hi]
                    if hi < len(bins) and bins[hi - 1] // HOUR == bins[hi] // HOUR and not (
                            lo and bins[lo - 1] // HOUR == bins[hi] // HOUR):
                        outh += 1
                    vals.append({"typ": typ, "value": val or low, "inn": inn, "out": outn, "out_hours": outh,
                                 "first": bins[0], "new": bins[0] >= t0,
                                 "driver": is_driver(inn, (t1 - t0 + 1) / HOUR, outn, outh)})
            done += len(wins)
            if on_progress:
                on_progress(done, len(windows))
    finally:
        con.close()
    out = {}
    for key, vals in found.items():
        vals.sort(key=lambda v: (not v["driver"], -v["inn"] if v["driver"] else 0, v["first"], v["typ"], v["value"]))
        drivers = [v for v in vals if v["driver"]]
        out[key] = {"values": vals, "drivers": drivers, "others": len(vals) - len(drivers),
                    "new": sum(1 for v in vals if v["new"] and not v["driver"])}
    return out
