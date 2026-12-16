"""Network runs analysed window by window as Splunk answers, newest first (Stage 4.3, W2 and W6).

Each window's request groups (site, path, query) are looked at as they arrive and only what matters is kept, in
`<run>/stream.db`, in the same transaction that records the window as done:

- grp: the groups in which Payload Analyzer's assessor finds a payload (the same groups a matched-only batch
  analysis would analyse), merged across windows like the batch merge does (counts summed, first/last time,
  sources, statuses and actions united, sizes summed);
- target_size: per site + path, a sample of 501 average response sizes, for the median a payload's response is
  compared with (sampled per window row, not per merged group);
- site_count: requests and rows per site, for the progress log;
- cred: credentials in the request URLs, aggregated like the batch scan;
- crawl: the requests of the other groups per hour and source address, for the report's "related crawling" (an
  attacking source's other requests). Under newest first, a source's requests after its attack arrive before the
  attack does, so every source's are counted while the run goes; the report reads the attacking sources' only,
  and once the whole range is done the other sources' are dropped.

Nothing else of a window is written: no part file, no merged requests file. While the pull runs, a worker thread
rebuilds the analysis, the attack store, the report and the findings from stream.db when windows were added (at
most every REFRESH_S seconds), so the findings of the newest windows are there while older ones still run; a
last rebuild follows the pull.
"""
import hashlib
import json
import os
import random
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

from voyager import progress
from voyager import vendored
from voyager.pull import ROOT, WindowSink, run_pull, session

from voyager import credentials  # noqa: E402
from voyager import network_feed as nf  # noqa: E402

REFRESH_S = 30            # least time between two rebuilds while the pull runs
RESERVOIR = 501           # response sizes sampled per site + path (as attack_store does over merged requests)
DEPTH = 4                 # the assessor's decoding depth (its default)
PA = ROOT / "payload_analyzer"

SCHEMA = """
CREATE TABLE IF NOT EXISTS grp(id INTEGER PRIMARY KEY, site TEXT, uri_path TEXT, uri_query TEXT, count INTEGER,
  et REAL, lt REAL, src TEXT, status TEXT, action TEXT, req_bytes REAL, req_n REAL, resp_bytes REAL, resp_n REAL,
  resp_max REAL, UNIQUE(site, uri_path, uri_query));
CREATE TABLE IF NOT EXISTS target_size(site TEXT, path TEXT, n INTEGER, reservoir TEXT, PRIMARY KEY(site, path));
CREATE TABLE IF NOT EXISTS site_count(site TEXT PRIMARY KEY, requests INTEGER, rows INTEGER);
CREATE TABLE IF NOT EXISTS cred(kind TEXT, site TEXT, path TEXT, param TEXT, user TEXT, secret TEXT, requests INTEGER,
  qs TEXT, status TEXT, src TEXT, first TEXT, last TEXT, evidence TEXT, PRIMARY KEY(kind, site, path, param, user, secret));
CREATE TABLE IF NOT EXISTS crawl(hour INTEGER, ip TEXT, n INTEGER, PRIMARY KEY(hour, ip)) WITHOUT ROWID;
"""


def _modules():
    """Payload Analyzer's assessor and analyzer, imported from its folder (not the folder as a package)."""
    return vendored.module("payload_assessor"), vendored.module("payload_analyzer")


def _join(g, h):
    """Merge group h into g (both in network_feed._new_group's shape), as network_feed._add does row by row."""
    g["count"] += h["count"]
    for k, f in (("et", min), ("lt", max)):
        if h[k] is not None:
            g[k] = h[k] if g[k] is None else f(g[k], h[k])
    for k in ("src", "status", "action"):
        g[k].update(h[k])
    for k in nf.SIZE_SUMS:
        g[k] += h[k]
    if h["resp_max"] is not None:
        g["resp_max"] = h["resp_max"] if g["resp_max"] is None else max(g["resp_max"], h["resp_max"])


def _group_of(row):
    """A grp row (without id and key) -> network_feed group."""
    count, et, lt, src, status, action, rb, rn, ob, on, om = row
    return {"count": count, "et": et, "lt": lt, "src": set(json.loads(src)), "status": set(json.loads(status)),
            "action": set(json.loads(action)), "req_bytes": rb, "req_n": rn, "resp_bytes": ob, "resp_n": on,
            "resp_max": om}


GRP_COLS = "count, et, lt, src, status, action, req_bytes, req_n, resp_bytes, resp_n, resp_max"


class NetworkSink(WindowSink):
    def __init__(self, run_dir, log=None):
        super().__init__(Path(run_dir) / "stream.db")
        self.con.executescript(SCHEMA)
        self.log = log or (lambda m: None)
        self.ass, _ = _modules()
        self.rnd = random.Random(7)
        self.changed = threading.Event()
        self._reset()

    def _reset(self):
        self.groups, self.sizes, self.sites, self.creds, self.matched, self.crawl = {}, {}, {}, {}, {}, {}

    def on_begin(self, w):
        self._reset()

    def on_abort(self, w):
        self._reset()

    def _is_payload(self, key):
        m = self.matched.get(key)
        if m is None:
            rec = {"site": key[0], "uri_path": key[1], "uri_query": key[2]}
            m = self.matched[key] = next(self.ass.analyze_record(rec, 0, DEPTH), None) is not None
        return m

    def _size(self, site, path):
        k = (site, path)
        s = self.sizes.get(k)
        if s is None:
            r = self.con.execute("SELECT n, reservoir FROM target_size WHERE site = ? AND path = ?", k).fetchone()
            s = self.sizes[k] = [r[0], json.loads(r[1])] if r else [0, []]
        return s

    def on_rows(self, rows):
        for r in rows:
            key = nf._key(r)
            site, path, query = key
            try:
                n = int(float(r.get("count") or 0))
            except (TypeError, ValueError):
                n = 0
            sc = self.sites.setdefault(site, [0, 0])
            sc[0] += n
            sc[1] += 1
            rn = nf._num(r.get("resp_n"))
            if rn:
                v = (nf._num(r.get("resp_bytes")) or 0) / rn
                s = self._size(site, path)
                s[0] += 1
                if len(s[1]) < RESERVOIR:
                    s[1].append(v)
                else:
                    j = self.rnd.randrange(s[0])
                    if j < RESERVOIR:
                        s[1][j] = v
            low = (site + path + query).lower()
            if any(h in low for h in credentials.HINTS):
                self._creds(r, key, n)
            if self._is_payload(key):
                nf._add(self.groups.setdefault(key, nf._new_group()), r)
            else:
                et = nf._epoch(r.get("et"))
                if et is not None and n:
                    h = int(et // 3600 * 3600)
                    for ip in nf._list(r.get("src")):
                        self.crawl[(h, ip)] = self.crawl.get((h, ip), 0) + n

    def _creds(self, r, key, n):
        hits, ev = credentials.scan_row(r)
        if not hits:
            return
        et, lt = nf._utc(nf._epoch(r.get("et"))), nf._utc(nf._epoch(r.get("lt")))
        qh = hashlib.sha256(key[2].encode("utf-8", "surrogatepass")).hexdigest()[:16]
        for kind, param, user, secret in hits:
            k = (kind, key[0], key[1], param, user, secret)
            a = self.creds.get(k)
            if a is None:
                a = self.creds[k] = {"requests": 0, "qs": set(), "status": set(), "src": set(), "first": None,
                                     "last": None, "evidence": ev}
            a["requests"] += n
            a["qs"].add(qh)
            a["status"].update(nf._list(r.get("status")))
            a["src"].update(nf._list(r.get("src")))
            for f, fn, v in (("first", min, et), ("last", max, lt)):
                if v:
                    a[f] = v if a[f] is None else fn(a[f], v)

    def on_commit(self, w):
        con = self.con
        for key, g in self.groups.items():
            old = con.execute(f"SELECT {GRP_COLS} FROM grp WHERE site = ? AND uri_path = ? AND uri_query = ?",
                              key).fetchone()
            if old:
                h = g
                g = _group_of(old)
                _join(g, h)
            con.execute(f"INSERT INTO grp (site, uri_path, uri_query, {GRP_COLS}) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
                        "ON CONFLICT(site, uri_path, uri_query) DO UPDATE SET count = excluded.count, et = excluded.et, "
                        "lt = excluded.lt, src = excluded.src, status = excluded.status, action = excluded.action, "
                        "req_bytes = excluded.req_bytes, req_n = excluded.req_n, resp_bytes = excluded.resp_bytes, "
                        "resp_n = excluded.resp_n, resp_max = excluded.resp_max",
                        (*key, g["count"], g["et"], g["lt"], json.dumps(sorted(g["src"])),
                         json.dumps(sorted(g["status"])), json.dumps(sorted(g["action"])), g["req_bytes"], g["req_n"],
                         g["resp_bytes"], g["resp_n"], g["resp_max"]))
        con.executemany("INSERT OR REPLACE INTO target_size VALUES (?,?,?,?)",
                        [(s, p, v[0], json.dumps(v[1])) for (s, p), v in self.sizes.items()])
        con.executemany("INSERT INTO site_count VALUES (?,?,?) ON CONFLICT(site) DO UPDATE SET "
                        "requests = requests + excluded.requests, rows = rows + excluded.rows",
                        [(s, v[0], v[1]) for s, v in self.sites.items()])
        for k, a in self.creds.items():
            old = con.execute("SELECT requests, qs, status, src, first, last, evidence FROM cred WHERE kind = ? AND "
                              "site = ? AND path = ? AND param = ? AND user = ? AND secret = ?", k).fetchone()
            if old:
                a["requests"] += old[0]
                for f, i in (("qs", 1), ("status", 2), ("src", 3)):
                    a[f].update(json.loads(old[i]))
                for f, fn, v in (("first", min, old[4]), ("last", max, old[5])):
                    if v:
                        a[f] = v if a[f] is None else fn(a[f], v)
                a["evidence"] = json.loads(old[6])                  # the first seen stays
            con.execute("INSERT OR REPLACE INTO cred VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (*k, a["requests"], json.dumps(sorted(a["qs"])), json.dumps(sorted(a["status"])),
                         json.dumps(sorted(a["src"])), a["first"], a["last"], json.dumps(a["evidence"], ensure_ascii=False)))
        con.executemany("INSERT INTO crawl VALUES (?,?,?) ON CONFLICT(hour, ip) DO UPDATE SET n = n + excluded.n",
                        [(h, ip, n) for (h, ip), n in self.crawl.items()])
        self.kept = len(self.groups)

    def on_committed(self, w):
        progress.stage(f"Splunk stream: window {w['n']} analysed")
        reqs = sum(v[0] for v in self.sites.values())
        self.log(f"[{datetime.now():%H:%M:%S}] Window {w['n']}: {reqs:,} requests in "
                 f"{sum(v[1] for v in self.sites.values()):,} groups, {self.kept:,} with a payload kept")
        self._reset()
        self.changed.set()


def credentials_found(db):
    """The credentials of a stream run, in credentials.scan_requests' shape."""
    con = sqlite3.connect(db)
    try:
        out = [{"kind": k, "site": s, "path": p, "param": pa, "user": u, "secret": sec, "requests": n,
                "groups": len(json.loads(qs)), "status": json.loads(st), "src": json.loads(src), "first": f,
                "last": la, "evidence": json.loads(ev)}
               for k, s, p, pa, u, sec, n, qs, st, src, f, la, ev in con.execute("SELECT * FROM cred")]
        rows = con.execute("SELECT coalesce(sum(rows), 0) FROM site_count").fetchone()[0]
    finally:
        con.close()
    return credentials.finish(out, None, f" in {rows:,} request groups")


def _record(row):
    """A grp row -> the merged request line the batch path would have written for that group."""
    key, g = (row[1], row[2], row[3]), _group_of(row[4:])
    return nf._group_row(key, g)


def _crawl_units(con, report, final):
    """The report's "related crawling": the attacking sources' requests of the groups not kept, per hour and
    address, as one summary unit (like the batch merge's voyager_summary units). final: the whole range is done,
    so the other sources' counts can go."""
    attack = nf._attack_cats(PA)
    ips = {ip for u in report.get("units") or [] if u.get("effective_category") in attack
           for o in u.get("occurrences") or [] for ip in (o.get("activity") or {}).get("source_ips") or ()}
    con.execute("CREATE TEMP TABLE IF NOT EXISTS atk(ip TEXT PRIMARY KEY) WITHOUT ROWID")
    con.execute("DELETE FROM temp.atk")
    con.executemany("INSERT INTO temp.atk VALUES (?)", [(ip,) for ip in ips])
    occ = [{"activity": {"first_seen": nf._utc(h), "request_count": n, "source_ips": [ip]}} for h, ip, n in
           con.execute("SELECT hour, ip, n FROM crawl WHERE ip IN (SELECT ip FROM temp.atk) ORDER BY hour, ip")]
    if final:
        with con:
            con.execute("DELETE FROM crawl WHERE ip NOT IN (SELECT ip FROM temp.atk)")
    if occ:
        report.setdefault("units", []).append({"unit_id": "voyager_summary_not_attack", "effective_category": "not_attack",
                                               "occurrences": occ, "voyager_summary": True})


def refresh(run_dir, log=None, final=False):
    """Analysis, attack store, report view, HTML report and findings from stream.db as it is now (final: the
    whole range is pulled)."""
    progress.stage("Final analysis from the stream" if final else "Analysis from the stream: refreshing")
    log = log or (lambda m: print(m, file=sys.stderr, flush=True))
    nd = Path(run_dir).resolve()
    db = nd / "stream.db"
    if not db.is_file():
        raise SystemExit(f"{db} not found: this run was not made window by window")
    ass, pan = _modules()
    from voyager import attack_store
    t0 = time.time()
    con = sqlite3.connect(db, timeout=60)
    try:
        con.execute("BEGIN")                                     # one snapshot for both passes
        digest = hashlib.sha256()
        for row in con.execute(f"SELECT id, site, uri_path, uri_query, {GRP_COLS} FROM grp ORDER BY id"):
            digest.update(json.dumps(row).encode("utf-8", "surrogatepass"))

        def items():
            for row in con.execute(f"SELECT id, site, uri_path, uri_query, {GRP_COLS} FROM grp ORDER BY id"):
                yield from ass.analyze_record(_record(row), row[0], DEPTH)
        report = pan.build_report(items(), str(db), digest.hexdigest())
        con.execute("COMMIT")
        _crawl_units(con, report, final)
    finally:
        con.close()
    out = nd / "analysis.json"
    tmp = nd / "analysis.json.tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=2, allow_nan=False)
        fh.write("\n")
    os.replace(tmp, out)
    del report
    attack_store.build(out, log=log)
    nf.view(out, log=log)
    rep = nd / "report.html"
    rtmp = nd / "report.html.tmp"
    r = subprocess.run([sys.executable, "-I", str(PA / "report_builder.py"), str(nd / "analysis.view.json"),
                        "-o", str(rtmp)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
                       encoding="utf-8", errors="replace")
    if r.returncode != 0:
        raise RuntimeError(f"HTML report failed: {r.stderr.strip()[-2000:]}")
    os.replace(rtmp, rep)
    nf.iocs(out, nd / "findings")
    (nd / "analysis.mode.json").write_text(json.dumps({"mode": "matched-only", "reason": "stream"}), encoding="utf-8")
    log(f"[{datetime.now():%H:%M:%S}] Analysis refreshed in {time.time() - t0:,.1f} s")


CONVERT_DIR = ".convert"       # an export-era run's store while it is converted (removed once done)
CONVERT_BATCH = 5000           # rows handed to the sink at a time


def export_manifest(nd):
    """The export manifest of an export-era run (export/ part files) whose every window is done, else None."""
    try:
        man = json.loads((Path(nd) / "export" / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    ws = man.get("windows") if isinstance(man, dict) else None
    if not ws or man.get("format", "jsonl") != "jsonl" or any(w.get("state") != "done" for w in ws):
        return None
    return man


def _proven(db, man):
    """Every window of the export is in db's pull_window with the records the export saved."""
    con = sqlite3.connect(f"file:{Path(db).as_posix()}?mode=ro", uri=True)
    try:
        got = dict(con.execute("SELECT n, records FROM pull_window WHERE run = ''"))
    finally:
        con.close()
    return all(got.get(int(w["n"])) == int(w.get("records") or 0) for w in man["windows"])


JOURNAL = ".convert.json"      # the conversion's own record: what it moved aside, installed and will remove
OLD_DIR = ".convert-old"       # the run's earlier results while the converted ones are installed (rollback)
_DB_NAMES = ("stream.db", "stream.db-wal", "stream.db-shm", "stream.db-journal")


def export_run(nd):
    """An export-era run to convert, or one whose conversion is not finished yet."""
    return export_manifest(nd) is not None or (Path(nd) / JOURNAL).is_file()


def _write_json(path, obj):
    tmp = Path(str(path) + ".tmp")
    tmp.write_text(json.dumps(obj, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def _source(nd, man):
    """(fingerprint, {window file name: Part}) of the export, or ValueError naming why its windows and part files
    don't map one to one."""
    from voyager import exportfiles
    parts = {p.name: p for p in exportfiles.parts(nd / "export", "jsonl")}
    ns, files = set(), set()
    for w in man["windows"]:
        try:
            n = int(w["n"])
        except (KeyError, TypeError, ValueError):
            raise ValueError("a window of its export has no number") from None
        if n in ns:
            raise ValueError(f"window {n} is listed twice in its export")
        ns.add(n)
        f = w.get("file")
        if int(w.get("records") or 0) and not f:
            raise ValueError(f"window {n} saved records but names no part file")
        if f:
            if f in files:
                raise ValueError(f"part file {f} is named by two windows")
            files.add(f)
            if f not in parts:
                raise ValueError(f"window {n}'s part file is missing")
    if set(parts) - files:
        raise ValueError("part files that no window of its export names")
    h = hashlib.sha256((nd / "export" / "manifest.json").read_bytes())
    for name in sorted(parts):
        p = parts[name]
        f = p.key.split("::", 1)[0]
        h.update(json.dumps([name, p.size, os.path.basename(f), os.stat(f).st_mtime_ns]).encode())
    return h.hexdigest(), parts


def _identities(d):
    """What a run's results hold, as identities: its attack payloads (category, site, path, parameter, value) and
    every findings record per list. None when it has no results; ValueError when they are there but unreadable."""
    from voyager import findings_store
    d = Path(d)
    got = {}
    db = d / "attack.db"
    if db.is_file():
        try:
            con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
            try:
                got["payloads"] = set(con.execute(
                    "SELECT p.cat, t.site, t.path, p.param, p.value FROM payload p JOIN target t ON t.id = p.target"))
            finally:
                con.close()
        except sqlite3.Error as e:
            raise ValueError(f"its attack store can't be read ({e})") from None
    if findings_store.location(d) is not None:
        try:
            f = findings_store.read_all(d) or {}
        except (OSError, ValueError, AttributeError) as e:
            raise ValueError(f"its findings can't be read ({e})") from None
        for k in findings_store.LISTS:
            got[k] = {json.dumps(r, sort_keys=True, ensure_ascii=False) for r in f.get(k) or []}
        got["categories"] = {k for k, v in (f.get("categories") or {}).items() if v}
    return got or None


def _preserved(old_dir, new_dir):
    """Why the results in new_dir don't hold everything the ones in old_dir did, or '' when they do."""
    try:
        old = _identities(old_dir)
    except ValueError as e:
        return f"the earlier results can't be compared: {e}"
    if old is None:
        return ""                                       # nothing earlier: the record counts are the proof
    try:
        new = _identities(new_dir) or {}
    except ValueError as e:
        return f"the converted results can't be read: {e}"
    for k, v in old.items():
        if not v <= new.get(k, set()):
            return f"the converted {k} miss {len(v - new.get(k, set())):,} the earlier ones held"
    return ""


def _rollback(nd, j, log):
    """Undo an install that did not finish: what it installed goes, the earlier results come back."""
    aside, old = set(j.get("aside") or []), nd / OLD_DIR
    for name in j.get("install") or []:
        p = nd / name
        if name in aside and not (old / name).exists():
            continue                                    # never moved aside: still the run's own
        if p.is_dir():
            shutil.rmtree(p)
        elif p.exists():
            p.unlink()
    if j.get("pull_manifest"):
        for name in ("manifest.json", "manifest.json.tmp"):
            (nd / "pull" / name).unlink(missing_ok=True)
        try:
            (nd / "pull").rmdir()
        except OSError:
            pass
    if old.is_dir():
        for p in sorted(old.iterdir()):
            os.replace(p, nd / p.name)
        old.rmdir()
    shutil.rmtree(nd / CONVERT_DIR, ignore_errors=True)  # its proof went with the install; converted afresh
    (nd / JOURNAL).unlink()
    log(f"Network run {nd.name}: an unfinished conversion was undone; the run is as it was")


def _owned(nd, parts):
    """The export files the conversion may remove: the manifest, the listed part files and their own zips, the
    merged file, export.zip when every member is a listed part. Anything else in export/ stays."""
    import zipfile
    ex = nd / "export"
    own = ["merged.jsonl"]
    for name in parts:
        own.append(name)
        z = ex / (name + ".zip")
        if z.is_file():
            try:
                with zipfile.ZipFile(z) as zf:
                    if zf.namelist() == [name]:
                        own.append(z.name)
            except (zipfile.BadZipFile, OSError):
                pass
    z = ex / "export.zip"
    if z.is_file():
        try:
            with zipfile.ZipFile(z) as zf:
                if set(zf.namelist()) <= set(parts):
                    own.append(z.name)
        except (zipfile.BadZipFile, OSError):
            pass
    return own + ["manifest.json.tmp", "manifest.json"]       # the manifest last: it marks the run as export-era


def _cleanup(nd, j, out, log):
    removed = out["removed"]
    ex = nd / "export"
    for name in j.get("owned") or []:
        p = ex / name
        if p.is_file():
            p.unlink()
            if name == "manifest.json":
                removed.append("export/manifest.json")
    try:
        ex.rmdir()
        removed.append("export/")
    except OSError:
        if ex.is_dir():
            log(f"Network run {nd.name}: files the conversion does not own are kept in export/")
    for name in ("requests.jsonl.gz", "requests.jsonl", "requests.jsonl.info.json", "analysis.json.gz"):
        p = nd / name
        if name == "analysis.json.gz" and not (nd / "analysis.json").is_file():
            continue
        if p.is_file():
            p.unlink()
            removed.append(name)
    sl = nd / ".slices-analysis"
    if (sl / "plan.json").is_file():
        shutil.rmtree(sl)
        removed.append(sl.name + "/")
    for p in (nd / CONVERT_DIR, nd / OLD_DIR):
        if p.is_dir():
            shutil.rmtree(p)
            removed.append(p.name + "/")
    (nd / JOURNAL).unlink()


def convert_export(run_dir, stop=None, log=None):
    """An export-era run (its windows' part files in export/) to what a window-by-window run keeps: each window's
    rows go through the same sink a pull uses, into a store beside the run (bound to the export it was read from);
    the analysis, attack store, report and findings are rebuilt from it. Only when every window was read with
    exactly the records the export saved, and the rebuilt results hold every payload and findings record the old
    ones did, are the results installed: the old ones are moved aside first and a journal records each step, so an
    interrupted install is undone on the next call. Then the export files the conversion owns, the merged requests
    and the slices go. A run that already has a window-by-window store it did not make is refused. stop() between
    windows stops it (the store kept so far is resumed while the export is unchanged).
    Returns {converted, removed, aborted, failed, reason}."""
    from voyager import findings_store
    from voyager.network.merge import _rows
    log = log or (lambda m: None)
    nd = Path(run_dir)
    out = {"converted": False, "removed": [], "aborted": False, "failed": False, "reason": ""}
    jp, stage, old = nd / JOURNAL, nd / CONVERT_DIR, nd / OLD_DIR

    def fail(why, drop_stage=True):
        if drop_stage:
            shutil.rmtree(stage, ignore_errors=True)
        log(f"Network run {nd.name} not converted: {why}; it is kept as it was")
        return {**out, "failed": True, "reason": why}

    j = None
    if jp.is_file():
        try:
            j = json.loads(jp.read_text(encoding="utf-8"))
            if not isinstance(j, dict) or j.get("state") not in ("installing", "installed", "cleaning"):
                raise ValueError("unknown state")
        except (OSError, ValueError) as e:
            return fail(f"its conversion record can't be read ({e})", drop_stage=False)
        if j["state"] == "installing":
            _rollback(nd, j, log)
            j = None
    if j is not None and j["state"] == "cleaning":
        _cleanup(nd, j, out, log)
        log(f"Network run {nd.name} converted ({', '.join(out['removed'])} removed)")
        return out
    man = export_manifest(nd)
    if man is None:
        return out
    if j is None and ((nd / "stream.db").exists() or (nd / "pull" / "manifest.json").exists()):
        return fail("it already has a window-by-window store this conversion did not make (mixed layout)",
                    drop_stage=False)
    try:
        fp, parts = _source(nd, man)
    except (ValueError, OSError) as e:
        return fail(str(e))

    if j is None:
        src = {"source": fp}
        if stage.is_dir():
            try:
                same = json.loads((stage / "source.json").read_text(encoding="utf-8")) == src
            except (OSError, ValueError):
                same = False
            if not same:                                # read from an export that changed since: start over
                shutil.rmtree(stage)
        stage.mkdir(exist_ok=True)
        _write_json(stage / "source.json", src)
        sink = NetworkSink(stage, log)
        try:
            for w in man["windows"]:
                if sink.done(w["n"]):
                    continue
                if stop is not None and stop():
                    return {**out, "aborted": True, "reason": "stopped between windows; resumed next time"}
                want = int(w.get("records") or 0)
                part = parts.get(w.get("file")) if w.get("file") else None
                sink.begin(w)
                n, batch = 0, []
                for r in _rows(part) if part is not None else ():
                    batch.append(r)
                    n += 1
                    if len(batch) >= CONVERT_BATCH:
                        sink.rows(batch)
                        batch = []
                sink.rows(batch)
                if n != want:
                    sink.abort(w)
                    return fail(f"window {w['n']} has {n:,} rows, its export saved {want:,}")
                sink.commit(w, n)
        finally:
            sink.close()
        if not _proven(stage / "stream.db", man):
            return fail("its store does not hold every window")
        refresh(stage, log, final=True)
        why = _preserved(nd, stage)
        if why:
            return fail(why)
        if _source(nd, man)[0] != fp:
            return fail("its export changed while it was converted")
        install = sorted(p.name for p in stage.iterdir() if p.name != "source.json")
        aside = [n for n in install if (nd / n).exists()]
        if (nd / findings_store.LEGACY).is_file() and findings_store.LEGACY not in aside:
            aside.append(findings_store.LEGACY)         # a Release 4 file the converted findings replace
        j = {"state": "installing", "source": fp, "install": install, "aside": aside, "pull_manifest": True,
             "owned": _owned(nd, parts)}
        _write_json(jp, j)
        try:
            old.mkdir(exist_ok=True)
            for name in aside:
                os.replace(nd / name, old / name)
            pull = nd / "pull"
            pull.mkdir(exist_ok=True)
            _write_json(pull / "manifest.json", {**man, "windows": [{**w, "file": None} for w in man["windows"]]})
            for name in install:
                if not name.startswith("stream.db"):
                    os.replace(stage / name, nd / name)
            for name in sorted((n for n in install if n.startswith("stream.db")), reverse=True):
                os.replace(stage / name, nd / name)     # the log before the database
            j["state"] = "installed"
            _write_json(jp, j)
        except Exception as e:
            _rollback(nd, j, log)
            return fail(f"its install failed ({e})")
        out["converted"] = True

    # installed: proven again against the export and the earlier results before anything is removed
    if j.get("source") != fp:
        return fail("its export changed after it was converted", drop_stage=False)
    if not _proven(nd / "stream.db", man):
        return fail("its store does not hold every window", drop_stage=False)
    if old.is_dir():
        why = _preserved(old, nd)
        if why:
            return fail(why, drop_stage=False)
    j["state"] = "cleaning"
    _write_json(jp, j)
    _cleanup(nd, j, out, log)
    log(f"Network run {nd.name} converted: only what matters of each window is kept ({', '.join(out['removed'])} removed)")
    return out


def stream(run_dir, query, earliest, latest, chunk=None, *, base=None, locale=None, app=None, max_jobs=2,
           quota_mb=0, poll=15, log=None):
    """Pull newest first, keep what matters of each window in stream.db, rebuild the results while it runs and
    once at the end. Returns the pull's exit code."""
    log = log or (lambda m: print(m, file=sys.stderr, flush=True))
    nd = Path(run_dir)
    nd.mkdir(parents=True, exist_ok=True)
    sink = NetworkSink(nd, log)
    stop = threading.Event()

    def worker():
        last = 0.0
        while not stop.wait(0.2):
            if sink.changed.is_set() and time.time() - last >= REFRESH_S:
                sink.changed.clear()
                try:
                    refresh(nd, log)
                except Exception as e:                           # the final rebuild reports it for good
                    log(f"Analysis refresh failed (retried later): {e}")
                last = time.time()
    t = threading.Thread(target=worker, name="network-refresh", daemon=True)
    t.start()
    try:
        rc = run_pull(session(base, locale), query, nd / "pull", earliest, latest, sink, chunk=chunk, app=app,
                      max_jobs=max_jobs, quota_mb=quota_mb, poll=poll)
        if rc == 0:
            from voyager import splunk_export
            splunk_export.finalize_backfill(nd / "pull")
    finally:
        stop.set()
        t.join()
        done = sink.covered()
        sink.close()
    if done:
        refresh(nd, log, final=rc == 0)
    else:
        log("No window finished: nothing to analyse yet")
    return rc
