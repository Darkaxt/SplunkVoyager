"""The `anomalies` analyzer (Stage 11, E4-E9): web attack, data leak and IDS alert events caught as each pull
arrives, and the timeline's anomalies (new sources, event and volume spikes) found from what the store holds.

Its tables in <entities>/mapper.db:
  anom_run   every pull it saw, with its index and sourcetype (a pull missing here was made before Release 9)
  anom_hit   every event a rule matched, whole (N1), once per pull (time and raw hash); read back once per event
  anom_vol   per pull and 60-s bin: the events and the bytes they state
  anom_sem   per pull, 60-s bin and kind: HTTP responses of status class 4 and 5, reads of a secret (spec R3)
  anom_size  per pull: HTTP responses by power-of-two size class (bit length of the size), for the median
  anom_big   every HTTP response of at least MIN_BIG bytes, once per pull
"""
import hashlib
import json
import sqlite3
from pathlib import Path

from voyager import common
from voyager.analyzers.anomalies import rules, semantic
from voyager.analyzers.base import Analyzer

SCHEMA = """
CREATE TABLE IF NOT EXISTS anom_run (run TEXT PRIMARY KEY, idx TEXT, st TEXT);
CREATE TABLE IF NOT EXISTS anom_hit (id INTEGER PRIMARY KEY, h BLOB, run TEXT, t REAL, idx TEXT, st TEXT, host TEXT,
                                     rules TEXT, raw TEXT, UNIQUE (h, run));
CREATE TABLE IF NOT EXISTS anom_vol (run TEXT, b INTEGER, n INTEGER, bytes INTEGER, PRIMARY KEY (run, b)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS anom_sem (run TEXT, b INTEGER, k TEXT, n INTEGER, PRIMARY KEY (run, b, k)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS anom_size (run TEXT, lb INTEGER, n INTEGER, PRIMARY KEY (run, lb)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS anom_big (run TEXT, h BLOB, t REAL, bytes INTEGER, PRIMARY KEY (run, h)) WITHOUT ROWID;
"""
TABLES = ("anom_run", "anom_hit", "anom_vol", "anom_sem", "anom_size", "anom_big")
MIN_BIG = 1_000_000             # an HTTP response this large is kept to be judged against its source's median


class _Pull:
    __slots__ = ("idx", "st", "hits", "vol", "sem", "size", "big")

    def __init__(self):
        self.idx = self.st = None
        self.hits, self.vol, self.sem, self.size, self.big = {}, {}, {}, {}, {}


class Anomalies(Analyzer):
    name = "anomalies"
    title = "Anomalies"
    listed = False          # Release 12: its detections are told in the incident report (J1); it still collects
    outputs = ("anomalies_report.html", "anomalies_events.xlsx", "anomalies_facts.json")
    labels = {"anomalies_report.html": "Open anomalies report", "anomalies_events.xlsx": "Anomalies (Excel)",
              "anomalies_facts.json": "Anomalies facts (JSON)"}
    description = ("New sources, event and volume spikes, web attack and data leak patterns and IDS alerts "
                   "cross-checked with the other events, in the mapped values' events")
    legacy_consumes = semantic.READS_FAMILIES

    def __init__(self):
        self._pulls = {}

    def _p(self, con, run):
        p = self._pulls.get((id(con), run))
        if p is None:
            p = self._pulls[(id(con), run)] = _Pull()
        return p

    def open(self, con):
        con.executescript(SCHEMA)

    def begin(self, con, run):
        self._pulls[(id(con), run)] = _Pull()

    def ingest(self, con, run, event):
        raw = event.get("_raw")
        if not raw:
            return False
        raw = raw if isinstance(raw, str) else json.dumps(raw)
        p = self._p(con, run)
        if p.idx is None:
            p.idx, p.st = event.get("index") or "", event.get("sourcetype") or ""
        t = common.to_epoch(event.get("_time"))
        sem = semantic.read(raw)
        ids, alert, nb = rules.scan(raw, sem)
        if t is not None:
            b = int(t // 60 * 60)
            v = p.vol.get(b)
            if v is None:
                v = p.vol[b] = [0, 0]
            v[0] += 1
            if isinstance(nb, int) and 0 < nb <= rules._SQLITE_INT_MAX and v[1] + nb <= rules._SQLITE_INT_MAX:
                v[1] += nb
            for k in ((str(sem["status"]),) if sem["status"] in (4, 5) else ()) + (("secret",) if sem["secret"] else ()):
                p.sem[(b, k)] = p.sem.get((b, k), 0) + 1
            sb = sem["bytes"]
            if isinstance(sb, int) and 0 <= sb <= rules._SQLITE_INT_MAX:
                lb = sb.bit_length()
                p.size[lb] = p.size.get(lb, 0) + 1
                if sb >= MIN_BIG:
                    p.big[hashlib.sha1(f"{t}|{raw}".encode("utf-8", "replace")).digest()[:12]] = (t, sb)
        if not ids and alert is None:
            return False
        if alert is not None:
            ids = ids + [rules.IDS_RULE.id]
        h = hashlib.sha1(f"{t}|{raw}".encode("utf-8", "replace")).digest()[:12]
        p.hits[h] = (t, event.get("index") or p.idx, event.get("sourcetype") or p.st, event.get("host") or "",
                     ",".join(ids), raw)
        return True

    def commit(self, con, run):
        p = self._p(con, run)
        lim = rules._SQLITE_INT_MAX
        con.execute("INSERT INTO anom_run VALUES (?,?,?) ON CONFLICT (run) DO UPDATE SET "
                    "idx = CASE WHEN idx = '' THEN excluded.idx ELSE idx END, "
                    "st = CASE WHEN st = '' THEN excluded.st ELSE st END", (run, p.idx or "", p.st or ""))
        con.executemany("INSERT OR IGNORE INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?,?,?,?,?,?,?,?)",
                        [(h, run, *row) for h, row in p.hits.items()])
        con.executemany("INSERT INTO anom_vol VALUES (?,?,?,?) ON CONFLICT (run, b) DO UPDATE SET "
                        "n = n + excluded.n, bytes = CASE WHEN bytes + excluded.bytes <= ? THEN bytes + excluded.bytes ELSE bytes END",
                        [(run, b, min(n, lim), min(nb, lim), lim) for b, (n, nb) in p.vol.items()])
        con.executemany("INSERT INTO anom_sem VALUES (?,?,?,?) ON CONFLICT (run, b, k) DO UPDATE SET n = n + excluded.n",
                        [(run, b, k, min(n, lim)) for (b, k), n in p.sem.items()])
        con.executemany("INSERT INTO anom_size VALUES (?,?,?) ON CONFLICT (run, lb) DO UPDATE SET n = n + excluded.n",
                        [(run, lb, min(n, lim)) for lb, n in p.size.items()])
        con.executemany("INSERT OR IGNORE INTO anom_big VALUES (?,?,?,?)",
                        [(run, h, t, n) for h, (t, n) in p.big.items() if isinstance(n, int) and 0 <= n <= lim])
        p.hits, p.vol, p.sem, p.size, p.big = {}, {}, {}, {}, {}

    def close(self, con, run):
        self._pulls.pop((id(con), run), None)

    def drop(self, con, prefix):
        for t in TABLES:
            try:
                con.execute(f"DELETE FROM {t} WHERE run = ? OR substr(run, 1, ?) = ?", (prefix, len(prefix) + 1, prefix + "/"))
            except sqlite3.OperationalError:          # no table: nothing was kept
                pass

    def events(self, entities_dir):
        return iter(())                            # analyze() reads the store itself

    def analyze(self, events, out_dir, options):
        from voyager.analyzers.anomalies import detect, report
        res = detect.analyse(Path(options["entities_dir"]))
        return report.write_all(out_dir, res, options.get("title") or self.title)


ANALYZER = Anomalies()
