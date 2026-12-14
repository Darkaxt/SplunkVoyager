"""What an anomalous window holds (J4): every value the pulls of its source caught in it, from the entity mapper's
60-second bins (ent_bin), with its events in and outside the window. A driver is a value with at least DRIVER_MIN
events in the window at an hourly rate at least DRIVER_RATIO times its rate per active hour outside it in the same
source; a value never seen outside counts at any rate. The investigated values are never drivers: every event of a
pull holds them. Aggregated in SQL, one query per window: nothing per event is held in memory."""
import json
import sqlite3
from pathlib import Path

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
        total = len(windows)
        for pos, (key, idx, st, t0, t1) in enumerate(windows, 1):
            if on_progress:
                on_progress(pos, total)
            runs = sorted(r for r, s in src.items() if s == (idx, st))
            if t0 is None or t1 is None:
                continue
            q = ",".join("?" * len(runs))
            if "kind" not in have or not runs or not con.execute(
                    f"SELECT 1 FROM kind WHERE run IN ({q}) LIMIT 1", runs).fetchone():
                old = []
                if runs and {"ent_sample", "sample_ev"} <= have:
                    old = con.execute(f"SELECT DISTINCT e.t, e.raw FROM ent_sample s JOIN sample_ev e ON e.id = s.ev "
                                      f"WHERE s.run IN ({q}) AND e.t BETWEEN ? AND ? ORDER BY e.t, e.raw",
                                      (*runs, t0, t1 + 1)).fetchall()
                out[key] = {"old": old}
                continue
            marks = ",".join(f"?{i + 3}" for i in range(len(runs)))
            rows = con.execute(
                f"""SELECT k.sig, sum(k.n), min(k.b), max(k.b)
                    FROM kind_bin k WHERE k.run IN ({marks}) AND k.b BETWEEN ?1 AND ?2
                    GROUP BY k.sig ORDER BY min(k.b), k.sig""", (t0, t1, *runs)).fetchall()
            fam = {}
            if "kind_fam" in have:                  # spec R2: family, role and action of each kind
                for s, f, r, act, fl in con.execute(f"SELECT sig, fam, role, action, fields FROM kind_fam "
                                                    f"WHERE run IN ({q}) ORDER BY run", runs):
                    try:
                        fl = json.loads(fl) if fl else {}
                    except ValueError:
                        fl = {}
                    fam.setdefault(s, {"fam": f, "role": r, "action": act, "fields": fl})
            out[key] = [{"sig": s, "n": n, "first": a, "last": z, **_example(con, have, runs, s, a, t1),
                         **fam.get(s, {})} for s, n, a, z in rows]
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


def contents(ed, windows, seeds, on_progress=None):
    """{key: {"values": [{typ, value, inn, out, out_hours, first, driver, new}], "drivers": [...], "others": n,
    "new": n}} for windows [(key, idx, st, t0, t1)]. Values in time order of their first event, drivers first."""
    db = Path(ed) / "mapper.db"
    out = {}
    if not db.is_file() or not windows:
        return out
    con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
    try:
        have = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        if not {"ent", "ent_bin"} <= have:
            return out
        src = _sources(con, ed)
        total = len(windows)
        for pos, (key, idx, st, t0, t1) in enumerate(windows, 1):
            if on_progress:
                on_progress(pos, total)
            runs = sorted(r for r, s in src.items() if s == (idx, st))
            if not runs or t0 is None or t1 is None:
                continue
            marks = ",".join(f"?{i + 3}" for i in range(len(runs)))     # ?1, ?2: the window's bounds
            # one event under several tags (a group pull's values) is counted once: the most of any tag per bin;
            # pulls of the same source keep each event once (the mapper's seen table)
            # the display value (as written, not lowered) of the window's own values only, through the map's
            # (run, tag, typ, low) key: a source's whole map is never read per window
            rows = con.execute(
                f"""SELECT typ, low, inn, outn, outh, first,
                           (SELECT max(val) FROM ent WHERE run IN ({marks}) AND ent.typ = w.typ AND ent.low = w.low)
                    FROM (SELECT typ, low, sum(CASE WHEN b BETWEEN ?1 AND ?2 THEN n ELSE 0 END) AS inn,
                                 sum(CASE WHEN b BETWEEN ?1 AND ?2 THEN 0 ELSE n END) AS outn,
                                 count(DISTINCT CASE WHEN b BETWEEN ?1 AND ?2 THEN NULL ELSE b / {HOUR} END) AS outh,
                                 min(b) AS first
                          FROM (SELECT typ, low, b, max(n) AS n FROM ent_bin WHERE run IN ({marks})
                                GROUP BY run, typ, low, b)
                          GROUP BY typ, low HAVING inn > 0) AS w""", (t0, t1, *runs)).fetchall()
            from voyager import pivot_graph as _pg
            hours = (t1 - t0 + 1) / HOUR
            vals = []
            for typ, low, inn, outn, outh, first, val in rows:
                if low in seeds or not _pg.valid_entity(typ, val or low):
                    continue
                vals.append({"typ": typ, "value": val or low, "inn": inn, "out": outn,
                             "out_hours": outh, "first": first, "new": first >= t0,
                             "driver": is_driver(inn, hours, outn, outh)})
            vals.sort(key=lambda v: (not v["driver"], -v["inn"] if v["driver"] else 0, v["first"], v["typ"],
                                     v["value"]))
            drivers = [v for v in vals if v["driver"]]
            out[key] = {"values": vals, "drivers": drivers, "others": len(vals) - len(drivers),
                        "new": sum(1 for v in vals if v["new"] and not v["driver"])}
    finally:
        con.close()
    return out
