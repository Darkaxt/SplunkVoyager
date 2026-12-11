"""The `anomalies` analyzer (Stage 11, E4-E9): web attack, data leak and IDS alert events caught as each pull
arrives, and the timeline's anomalies (new sources, event and volume spikes) found from what the store holds.

Its tables in <entities>/mapper.db:
  anom_run   every pull it saw, with its index and sourcetype (a pull missing here was made before Release 9)
  anom_hit   every event a rule matched, whole (N1), once per pull (time and raw hash); read back once per event
  anom_vol   per pull and 60-s bin: the events and the bytes they state
"""
import hashlib
import json
import sqlite3
from pathlib import Path

from voyager import common
from voyager.analyzers.anomalies import rules
from voyager.analyzers.base import Analyzer

SCHEMA = """
CREATE TABLE IF NOT EXISTS anom_run (run TEXT PRIMARY KEY, idx TEXT, st TEXT);
CREATE TABLE IF NOT EXISTS anom_hit (id INTEGER PRIMARY KEY, h BLOB, run TEXT, t REAL, idx TEXT, st TEXT, host TEXT,
                                     rules TEXT, raw TEXT, UNIQUE (h, run));
CREATE TABLE IF NOT EXISTS anom_vol (run TEXT, b INTEGER, n INTEGER, bytes INTEGER, PRIMARY KEY (run, b)) WITHOUT ROWID;
"""
TABLES = ("anom_run", "anom_hit", "anom_vol")


class _Pull:
    __slots__ = ("idx", "st", "hits", "vol")

    def __init__(self):
        self.idx = self.st = None
        self.hits, self.vol = {}, {}


class Anomalies(Analyzer):
    name = "anomalies"
    title = "Anomalies"
    listed = False          # Release 12: its detections are told in the incident report (J1); it still collects
    outputs = ("anomalies_report.html", "anomalies_events.xlsx", "anomalies_facts.json")
    labels = {"anomalies_report.html": "Open anomalies report", "anomalies_events.xlsx": "Anomalies (Excel)",
              "anomalies_facts.json": "Anomalies facts (JSON)"}
    description = ("New sources, event and volume spikes, web attack and data leak patterns and IDS alerts "
                   "cross-checked with the other events, in the mapped values' events")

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
        ids, alert, nb = rules.scan(raw)
        if t is not None:
            b = int(t // 60 * 60)
            v = p.vol.get(b)
            if v is None:
                v = p.vol[b] = [0, 0]
            v[0] += 1
            if nb:
                v[1] += nb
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
        con.execute("INSERT INTO anom_run VALUES (?,?,?) ON CONFLICT (run) DO UPDATE SET "
                    "idx = CASE WHEN idx = '' THEN excluded.idx ELSE idx END, "
                    "st = CASE WHEN st = '' THEN excluded.st ELSE st END", (run, p.idx or "", p.st or ""))
        con.executemany("INSERT OR IGNORE INTO anom_hit (h, run, t, idx, st, host, rules, raw) VALUES (?,?,?,?,?,?,?,?)",
                        [(h, run, *row) for h, row in p.hits.items()])
        con.executemany("INSERT INTO anom_vol VALUES (?,?,?,?) ON CONFLICT (run, b) DO UPDATE SET "
                        "n = n + excluded.n, bytes = bytes + excluded.bytes",
                        [(run, b, n, nb) for b, (n, nb) in p.vol.items()])
        p.hits, p.vol = {}, {}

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
