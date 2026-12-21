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
CREATE TABLE IF NOT EXISTS admission_mode(singleton INTEGER PRIMARY KEY CHECK(singleton = 1), same_site_precision INTEGER NOT NULL);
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
    def __init__(self, run_dir, log=None, *, same_site_precision=True):
        store = Path(run_dir) / "stream.db"
        new_store = not store.exists()
        super().__init__(store)
        self.con.executescript(SCHEMA)
        if new_store:
            self.con.execute("INSERT OR IGNORE INTO admission_mode VALUES (1, ?)", (int(same_site_precision),))
        mode = self.con.execute("SELECT same_site_precision FROM admission_mode WHERE singleton = 1").fetchone()
        self.same_site_precision = mode == (1,)  # Unmarked stores retain legacy admission.
        self.log = log or (lambda m: None)
        self.ass, self.analyzer = _modules()
        self.rnd = random.Random(7)
        self.changed = threading.Event()
        self._reset()

    def _reset(self):
        self.groups, self.sizes, self.sites, self.creds, self.matched, self.crawl = {}, {}, {}, {}, {}, {}
        self.ignored_redirects = set()

    def on_begin(self, w):
        self._reset()

    def on_abort(self, w):
        self._reset()

    def _is_payload(self, key):
        m = self.matched.get(key)
        if m is None:
            rec = {"site": key[0], "uri_path": key[1], "uri_query": key[2]}
            m = self.matched[key] = next(self.ass.analyze_record(
                rec, 0, DEPTH, ignore_same_site_url=self._ignore_same_site_url if self.same_site_precision else None,
                ignored_redirects=self.ignored_redirects), None) is not None
        return m

    def _ignore_same_site_url(self, nodes):
        # The assessor extracts components; the analyzer has additional classification rules.
        return self.analyzer.analyze(nodes)["category"] not in self.analyzer.DETERMINED_PRIORITY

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


REFRESH_RECORD = "refresh.json"    # a final rebuild's finished phases, while it is not finished (resumed from)
# each phase of a final rebuild and what it leaves (any one of them) when it is done
_PHASES = (("analysis", ("analysis.json", "analysis.json.gz")), ("attack store", ("attack.db",)),
           ("report view", ("analysis.view.json",)), ("HTML report", ("report.html",)), ("findings", ()))


def _stamps(nd):
    """{output: [mtime_ns, size]} of the phases' outputs as they are now."""
    out = {}
    for name in sorted({o for _p, outs in _PHASES for o in outs}):
        try:
            st = (nd / name).stat()
        except OSError:
            continue
        out[name] = [st.st_mtime_ns, st.st_size]
    return out


def refresh(run_dir, log=None, final=False, after_phase=None, *, blocking_slot=True):
    """Analysis, attack store, report view, HTML report and findings from stream.db as it is now (final: the
    whole range is pulled). A final rebuild records each phase it finishes in refresh.json, keyed by the store's
    windows and groups, with the size and time of each output: called again on the same store it skips those
    phases while their outputs are exactly as recorded (a non-final refresh never touches the record), so
    after_phase() returning False after a phase stops it (returns False) and the next call resumes there. The
    record is removed once every phase is done. Returns True when the rebuild is whole."""
    from contextlib import nullcontext
    from voyager import memguard, workslot
    nd = Path(run_dir).resolve()
    with workslot.heavy_slot(workslot.infer_slot_dir(nd), kind="network", blocking=blocking_slot):
        guard_cm = memguard.MemoryGuard() if memguard.current() is None else nullcontext()
        with guard_cm:
            return _refresh_locked(nd, log=log, final=final, after_phase=after_phase)


def _refresh_locked(nd, log=None, final=False, after_phase=None):
    progress.stage("Final analysis from the stream" if final else "Analysis from the stream: refreshing")
    log = log or (lambda m: print(m, file=sys.stderr, flush=True))
    db = nd / "stream.db"
    if not db.is_file():
        raise SystemExit(f"{db} not found: this run was not made window by window")
    ass, pan = _modules()
    from voyager import attack_store
    t0 = time.time()
    rec_path = nd / REFRESH_RECORD
    con = sqlite3.connect(db, timeout=60)
    try:
        con.execute("BEGIN")                                     # one snapshot for both passes
        digest = hashlib.sha256()
        for row in con.execute(f"SELECT id, site, uri_path, uri_query, {GRP_COLS} FROM grp ORDER BY id"):
            digest.update(json.dumps(row).encode("utf-8", "surrogatepass"))
        key, done = None, []
        if final:                       # only a final rebuild keeps a record (a refresh between never touches it)
            key = hashlib.sha256((digest.hexdigest() + json.dumps(con.execute(
                "SELECT run, n, records, finished FROM pull_window ORDER BY run, n").fetchall())).encode()).hexdigest()
            try:
                rec = json.loads(rec_path.read_text(encoding="utf-8"))
                # trusted only as the record left them: anything rewritten since (a refresh between) is redone
                if rec.get("key") == key and isinstance(rec.get("done"), list) and rec.get("outputs") == _stamps(nd):
                    done = [p for p, outs in _PHASES if p in rec["done"] and any((nd / o).exists() for o in outs)]
            except (OSError, ValueError):
                pass
        report = None
        if "analysis" not in done:
            def items():
                for row in con.execute(f"SELECT id, site, uri_path, uri_query, {GRP_COLS} FROM grp ORDER BY id"):
                    yield from ass.analyze_record(_record(row), row[0], DEPTH)
            report = pan.build_report(items(), str(db), digest.hexdigest())
        con.execute("COMMIT")
        if report is not None:
            _crawl_units(con, report, final)
    finally:
        con.close()
    if done:
        log(f"[{datetime.now():%H:%M:%S}] Final analysis resumed: {', '.join(done)} already done")
    out = nd / "analysis.json"

    def finished(phase):
        """Record a finished phase; False when the caller wants the rebuild stopped here."""
        if not final:
            return True
        done.append(phase)
        _write_json(rec_path, {"key": key, "done": done, "outputs": _stamps(nd)})
        return after_phase is None or bool(after_phase())

    if report is not None:
        tmp = nd / "analysis.json.tmp"
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(report, fh, ensure_ascii=False, indent=2, allow_nan=False)
            fh.write("\n")
        os.replace(tmp, out)
        del report
        if not finished("analysis"):
            return False
    if "attack store" not in done:
        attack_store.build(out, log=log)
        if not finished("attack store"):
            return False
    if "report view" not in done:
        nf.view(out, log=log)
        if not finished("report view"):
            return False
    if "HTML report" not in done:
        rep = nd / "report.html"
        rtmp = nd / "report.html.tmp"
        r = subprocess.run([sys.executable, "-I", str(PA / "report_builder.py"), str(nd / "analysis.view.json"),
                            "-o", str(rtmp)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
                           encoding="utf-8", errors="replace")
        if r.returncode != 0:
            raise RuntimeError(f"HTML report failed: {r.stderr.strip()[-2000:]}")
        os.replace(rtmp, rep)
        if not finished("HTML report"):
            return False
    nf.iocs(out, nd / "findings")
    (nd / "analysis.mode.json").write_text(json.dumps({"mode": "matched-only", "reason": "stream"}), encoding="utf-8")
    if final:
        rec_path.unlink(missing_ok=True)
    log(f"[{datetime.now():%H:%M:%S}] Analysis refreshed in {time.time() - t0:,.1f} s")
    return True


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
COMPARE_DB = "compare.db"      # scratch of the findings comparison, inside the conversion's store folder
# what a conversion may install: the store and what refresh() rebuilds from it
_INSTALLS = {"stream.db", "stream.db-wal", "stream.db-shm", "stream.db-journal", "analysis.json",
             "analysis.json.gz", "analysis.view.json", "analysis.mode.json", "attack.db", "attack.db-wal", "attack.db-shm", "report.html",
             "findings", "credentials.jsonl"}
# also moved aside: a Release 4 findings file, and the other form of the analysis the converted one replaces
_ASIDE = _INSTALLS | {"findings.json"}
_REQUESTS = ("requests.jsonl.gz", "requests.jsonl", "requests.jsonl.gz.info.json", "requests.jsonl.info.json")


_STAGE_OWN = _INSTALLS | {"source.json", REFRESH_RECORD, COMPARE_DB, COMPARE_DB + "-wal", COMPARE_DB + "-shm",
                         COMPARE_DB + "-journal", "attack.db-journal"}


def _stage_owned(name):
    """A file name the conversion writes at the top of its stage, a temporary form of one included."""
    import re
    m = re.fullmatch(r"(.+?)(?:\.update|\.\d+)?\.tmp(?:-wal|-shm|-journal)?", name)
    return name in _STAGE_OWN or (m is not None and m.group(1) in _STAGE_OWN)


def _is_link(p):
    """A symbolic link or a junction (a mount point): never followed or removed through."""
    try:
        st = os.lstat(p)
    except OSError:
        return False
    import stat
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_reparse_tag", 0))


def _stage_files(stage):
    """(owned, unknown) of a conversion stage: owned are the files the conversion writes (inside findings/, only
    the files the findings store owns); unknown is everything else, folders and links included."""
    from voyager import findings_store
    owned, unknown = [], []
    for p in sorted(stage.iterdir()):
        if _is_link(p):
            unknown.append(p)
        elif p.name == findings_store.FOLDER and p.is_dir():
            for q in sorted(p.iterdir()):
                ok = not _is_link(q) and q.is_file() and (
                    q.name == findings_store.SUMMARY or findings_store._OWNED.fullmatch(q.name))
                (owned if ok else unknown).append(q)
        elif p.is_file() and _stage_owned(p.name):
            owned.append(p)
        else:
            unknown.append(p)
    return owned, unknown


def convert_scratch(nd, *, verify_source=True):
    """The scratch of a conversion that never reached its install, as (owned files, unknown entries), read only.
    Raises ValueError (naming only run-relative things) when there is none, when the run holds a conversion
    record or an earlier results folder (recovery owns those), when a link is on the way, or (verify_source) when
    the stage was not read from the run's export as it is now."""
    nd = Path(nd)
    stage = nd / CONVERT_DIR
    if _is_link(nd) or _is_link(nd.parent):
        raise ValueError("the network run folder is a link")
    if (nd / JOURNAL).exists() or (nd / OLD_DIR).exists():
        raise ValueError(f"its conversion reached its install ({JOURNAL} or {OLD_DIR} is there); "
                         "only finishing or undoing that conversion may change it")
    if _is_link(stage):
        raise ValueError(f"{CONVERT_DIR} is a link")
    if not stage.is_dir():
        raise ValueError(f"there is no {CONVERT_DIR} folder")
    if verify_source:
        man = export_manifest(nd)
        if man is None:
            raise ValueError("its export is not whole, so the conversion's source can't be checked")
        try:
            fp = _source(nd, man)[0]
        except (ValueError, OSError) as e:
            raise ValueError(f"its export is not intact ({e})") from None
        try:
            src = json.loads((stage / "source.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise ValueError(f"{CONVERT_DIR}/source.json is missing or unreadable") from None
        if src != {"source": fp}:
            raise ValueError(f"{CONVERT_DIR} was not read from the run's export as it is now")
    return _stage_files(stage)


def _drop_stage(nd):
    """Remove a pre-install stage's own files, the marker last; folders only when empty. Returns the unknown
    entries kept (nothing of them is removed)."""
    stage = Path(nd) / CONVERT_DIR
    if not stage.is_dir() or _is_link(stage):
        return []
    owned, unknown = _stage_files(stage)
    stuck = False
    for p in sorted(owned, key=lambda q: q.name == "source.json"):
        if stuck and p.name == "source.json":
            break                                       # the marker stays while anything of it is left
        try:
            p.unlink(missing_ok=True)
        except OSError:
            stuck = True
    for d in (stage / "findings", stage):
        try:
            d.rmdir()
        except OSError:
            pass
    return unknown


def _free_bytes(p):
    try:
        return int(shutil.disk_usage(str(p)).free)
    except OSError:
        return 0


FREE_RESERVE = 512 * 2**20     # free disk an explicit conversion never eats into (the compactor's own reserve)


def _room_why(nd, need):
    """Why the conversion stops for disk room now ('' when it may go on): what the next step may write plus the
    reserve must be free. Its stage is kept and the next explicit conversion resumes it."""
    free = _free_bytes(nd)
    if free >= FREE_RESERVE + need:
        return ""
    return (f"free disk space ran low ({free / 2**20:,.0f} MB free, about {(FREE_RESERVE + need) / 2**20:,.0f} MB "
            "wanted for its next step); its progress is kept and resumed next time")


def _fsize(p):
    try:
        return Path(p).stat().st_size
    except OSError:
        return 0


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


def _findings(d):
    """(list, record hash) of every findings record of run folder d, read list file by list file; ValueError when a
    list its summary declares is missing or holds another number of records than declared."""
    from voyager import findings_store
    loc = findings_store.location(d)
    if loc is None:
        return
    kind, where = loc

    def h(r):
        return hashlib.blake2b(json.dumps(r, sort_keys=True, ensure_ascii=False).encode("utf-8", "surrogatepass"),
                               digest_size=16).digest()
    if kind == "legacy":                                 # a Release 4 file: small, one document
        data = findings_store._legacy(where)
        for k in findings_store.LISTS:
            for r in data.get(k) or ():
                yield k, h(r)
        return
    s = findings_store.summary(where)
    counts, files = s.get("counts") or {}, s.get("files") or {}
    for k in findings_store.LISTS:
        if k not in counts and k not in files:
            continue
        p = findings_store.list_path(where, s, k)
        if not p.is_file():
            raise ValueError(f"its {k} list is missing")
        n = 0
        for r in findings_store._records(p):
            n += 1
            yield k, h(r)
        if k in counts and n != int(counts[k]):
            raise ValueError(f"its {k} list holds {n:,} records, its summary says {int(counts[k]):,}")


def _results_why(d):
    """Why the results in run folder d can't be read as a whole ('' when they can): the attack store passes its
    integrity check, and every findings list is there with the records its summary declares."""
    db = Path(d) / "attack.db"
    if db.is_file():
        try:
            con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
            try:
                if str(con.execute("PRAGMA quick_check").fetchone()[0]).lower() != "ok":
                    return "its attack store fails its integrity check"
                have = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
                if not {"payload", "target", "grp", "ip", "srcset_ip"} <= have:
                    return "its attack store misses tables"
            finally:
                con.close()
        except sqlite3.Error as e:
            return f"its attack store can't be read ({e})"
    try:
        for _ in _findings(d):
            pass
    except (OSError, ValueError, AttributeError, TypeError) as e:
        return f"its findings can't be read ({e})"
    return ""


# per attack payload (category, site, path, parameter, value): its requests, first and last time, and its sources
_PAYLOADS = "SELECT p.cat, t.site, t.path, p.param, p.value FROM {s}.payload p JOIN {s}.target t ON t.id = p.target"
_EVIDENCE = ("SELECT p.cat, t.site, t.path, p.param, p.value, sum(g.requests), round(min(g.t), 3), "
             "round(max(g.t_last), 3) FROM {s}.payload p JOIN {s}.target t ON t.id = p.target "
             "JOIN {s}.grp g ON g.payload = p.id GROUP BY 1, 2, 3, 4, 5")
_SOURCES = ("SELECT DISTINCT p.cat, t.site, t.path, p.param, p.value, i.ip FROM {s}.payload p "
            "JOIN {s}.target t ON t.id = p.target JOIN {s}.grp g ON g.payload = p.id "
            "JOIN {s}.srcset_ip x ON x.srcset = g.srcset JOIN {s}.ip i ON i.id = x.ip")


def _preserved(old_dir, new_dir, scratch):
    """Why the results in new_dir don't hold everything the ones in old_dir did ('' when they do). The new results
    must be readable as a whole either way. Compared inside SQLite (scratch: a file it may create and removes)."""
    old_dir, new_dir, scratch = Path(old_dir), Path(new_dir), Path(scratch)
    why = _results_why(new_dir)
    if why:
        return f"the converted results are not whole: {why}"
    from voyager import findings_store
    if not (old_dir / "attack.db").is_file() and findings_store.location(old_dir) is None:
        return ""                                       # nothing earlier: the record counts are the proof
    why = _results_why(old_dir)
    if why:
        return f"the earlier results can't be compared: {why}"
    scratch.unlink(missing_ok=True)
    con = sqlite3.connect(f"file:{scratch.as_posix()}", uri=True)
    try:
        if (old_dir / "attack.db").is_file():
            if not (new_dir / "attack.db").is_file():
                return "the converted results have no attack store"
            for s, db in (("o", old_dir / "attack.db"), ("n", new_dir / "attack.db")):
                con.execute(f"ATTACH DATABASE 'file:{db.as_posix()}?mode=ro' AS {s}")
            for what, q in (("payloads", _PAYLOADS), ("request counts and times", _EVIDENCE),
                            ("sources", _SOURCES)):
                n = con.execute(f"SELECT count(*) FROM ({q.format(s='o')} EXCEPT {q.format(s='n')})").fetchone()[0]
                if n:
                    return f"the converted attack store misses {n:,} of the earlier {what}"
            for s in ("o", "n"):
                con.execute(f"DETACH DATABASE {s}")
        con.execute("CREATE TABLE f(k TEXT, h BLOB, PRIMARY KEY (k, h)) WITHOUT ROWID")
        batch = []
        for kh in _findings(new_dir):
            batch.append(kh)
            if len(batch) >= CONVERT_BATCH:
                con.executemany("INSERT OR IGNORE INTO f VALUES (?, ?)", batch)
                batch = []
        con.executemany("INSERT OR IGNORE INTO f VALUES (?, ?)", batch)
        for k, hv in _findings(old_dir):
            if con.execute("SELECT 1 FROM f WHERE k = ? AND h = ?", (k, hv)).fetchone() is None:
                return f"the converted {k} miss a record the earlier ones held"
        return ""
    except sqlite3.Error as e:
        return f"the results can't be compared ({e})"
    finally:
        con.close()
        scratch.unlink(missing_ok=True)


def _name_ok(name, allowed):
    return isinstance(name, str) and name in allowed


def _rollback(nd, j, log):
    """Undo an install that did not finish: what it installed goes, the earlier results come back. Returns why it
    can't be undone safely ('' when it was)."""
    aside, install, old = j.get("aside"), j.get("install"), nd / OLD_DIR
    if not isinstance(aside, list) or not isinstance(install, list) \
            or not all(_name_ok(n, _ASIDE) for n in aside) or not all(_name_ok(n, _INSTALLS) for n in install):
        return "its conversion record names files the conversion does not make"
    if old.is_dir() and not {p.name for p in old.iterdir()} <= set(aside):
        return f"{OLD_DIR} holds files the conversion did not put there"
    for name in install:
        p = nd / name
        if name in aside and not (old / name).exists():
            continue                                    # never moved aside: still the run's own
        if p.is_dir():
            shutil.rmtree(p)
        elif p.exists():
            p.unlink()
    if j.get("pull_manifest") is True:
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
    return ""


def _ident(p):
    st = p.stat()
    return [st.st_size, st.st_mtime_ns]


def _installed(nd, install):
    """{path relative to the run: [size, mtime]} of the installed generation: the pull manifest, every installed
    file (a folder's files one by one) and each store's write-ahead log or journal whenever it holds anything, so a
    write since shows even while its connection is still open; SQLite's shared-memory index is left out (readers
    rewrite it), and so is an empty log."""
    side = ("-wal", "-journal", "-shm")
    names = ["pull/manifest.json"] + [n for n in install if not n.endswith(side)]
    names += [db + s for db in ("stream.db", "attack.db") for s in ("-wal", "-journal")]
    got = {}
    for n in names:
        p = nd / n
        if p.is_dir():
            for q in p.rglob("*"):
                if q.is_file():
                    got[q.relative_to(nd).as_posix()] = _ident(q)
        elif p.is_file() and (not n.endswith(side) or p.stat().st_size):
            got[n] = _ident(p)
    return got


def _owned(nd, parts):
    """{path relative to the run: [size, mtime]} of every file the conversion removes once it is done: the export's
    listed part files and their own zips, export.zip when every member is a listed part, the merged file, the
    manifest; the merged requests; the slices of the analysis. Anything else stays (results are never in it: the
    earlier ones are moved aside at install)."""
    import zipfile
    ex = nd / "export"
    names = ["merged.jsonl"]
    for name in parts:
        names.append(name)
        z = ex / (name + ".zip")
        if z.is_file():
            try:
                with zipfile.ZipFile(z) as zf:
                    if zf.namelist() == [name]:
                        names.append(z.name)
            except (zipfile.BadZipFile, OSError):
                pass
    z = ex / "export.zip"
    if z.is_file():
        try:
            with zipfile.ZipFile(z) as zf:
                if set(zf.namelist()) <= set(parts):
                    names.append(z.name)
        except (zipfile.BadZipFile, OSError):
            pass
    own = {f"export/{n}": _ident(ex / n) for n in names + ["manifest.json.tmp", "manifest.json"] if (ex / n).is_file()}
    for n in _REQUESTS:
        if (nd / n).is_file():
            own[n] = _ident(nd / n)
    sl = nd / ".slices-analysis"
    if (sl / "plan.json").is_file():
        for p in sl.rglob("*"):
            if p.is_file():
                own[p.relative_to(nd).as_posix()] = _ident(p)
    return own


def _cleanup_why(nd, j):
    """Why the files a conversion owns may not be removed now ('' when they may): the installed store still holds
    every window and its results read as a whole, nothing but the conversion's own files is in its folders, and
    every owned file left is the very one it recorded (one already removed is fine)."""
    own, wins, gen, install = j.get("owned"), j.get("windows"), j.get("installed"), j.get("install")
    if not isinstance(own, dict) or not isinstance(wins, list) or not isinstance(gen, dict) \
            or not isinstance(install, list) or not all(_name_ok(n, _INSTALLS) for n in install):
        return "its conversion record is incomplete"
    try:
        if _installed(nd, install) != gen:          # first: before anything here opens the stores
            return "its installed store or results changed or went missing since they were proven"
    except OSError as e:
        return f"its installed results can't be read ({e})"
    for rel, ident in own.items():
        parts = rel.split("/") if isinstance(rel, str) else [".."]
        if ".." in parts or "" in parts or ":" in rel or "\\" in rel \
                or not (rel in _REQUESTS or parts[0] in ("export", ".slices-analysis")) or not isinstance(ident, list):
            return "its conversion record names files the conversion does not own"
    try:
        if not (nd / "pull" / "manifest.json").is_file() or not _proven(nd / "stream.db", {"windows": wins}):
            return "its installed store does not hold every window"
    except (sqlite3.Error, KeyError, TypeError, ValueError):
        return "its installed store can't be read"
    why = _results_why(nd)
    if why:
        return f"its installed results are not whole: {why}"
    stage, old = nd / CONVERT_DIR, nd / OLD_DIR
    if stage.is_dir() and not {p.name for p in stage.iterdir()} <= {"source.json", "source.json.tmp"}:
        return f"{CONVERT_DIR} holds files the conversion did not leave there"
    if old.is_dir() and not {p.name for p in old.iterdir()} <= set(j.get("aside") or ()):
        return f"{OLD_DIR} holds files the conversion did not put there"
    for rel, ident in own.items():
        p = nd / rel
        if p.is_file() and _ident(p) != ident:
            return f"{rel} changed since the conversion checked it"
    return ""


def _cleanup(nd, j, out, log):
    """Remove what the conversion owns, once _cleanup_why allows it; folders only when nothing else is left."""
    for rel in sorted(j["owned"], key=lambda r: r.endswith("manifest.json")):     # the manifest last
        p = nd / rel
        if p.is_file():
            p.unlink()
            if not rel.startswith(".slices-analysis/"):
                out["removed"].append(rel)
    sl = nd / ".slices-analysis"
    if sl.is_dir():
        for p in sorted((q for q in sl.rglob("*") if q.is_dir()), key=lambda q: -len(q.parts)):
            try:
                p.rmdir()
            except OSError:
                pass
        try:
            sl.rmdir()
            out["removed"].append(sl.name + "/")
        except OSError:
            log(f"Network run {nd.name}: files the conversion does not own are kept in {sl.name}/")
    ex = nd / "export"
    try:
        ex.rmdir()
        out["removed"].append("export/")
    except OSError:
        if ex.is_dir():
            log(f"Network run {nd.name}: files the conversion does not own are kept in export/")
    for p in (nd / CONVERT_DIR, nd / OLD_DIR):
        if p.is_dir():
            shutil.rmtree(p)
            out["removed"].append(p.name + "/")
    (nd / JOURNAL).unlink()


def convert_export(run_dir, stop=None, log=None, after_window=None, *, recover_only=False):
    """An export-era run (its windows' part files in export/) to what a window-by-window run keeps: each window's
    rows go through the same sink a pull uses, into a store beside the run (bound to the export it was read from);
    the analysis, attack store, report and findings are rebuilt from it. Only when every window was read with
    exactly the records the export saved, and the rebuilt results are whole and hold every payload (with its
    requests, times and sources) and findings record the old ones did, are they installed: the old ones are moved
    aside first and a journal records each step, so an interrupted install is undone on the next call. Then, the
    export checked unchanged once more, the files the conversion owns and the installed generation it proved are
    recorded, and the owned files removed (a resumed removal requires that generation unchanged and checks each
    owned file again). A run that already has a window-by-window store it did not
    make is refused. stop() between windows stops it (the store kept so far is resumed while the export is
    unchanged); after_window() is called after each newly committed window (never for one committed before) and
    stops it the same way when it returns False, so a job yields after one window, the last one included, before
    the rebuild; it is called again after each phase of the final rebuild, which the next call resumes after the
    phases already done. Before each window and each phase of the final rebuild it checks the disk has room for
    that step (_room_why) and stops, kept, when it has not. recover_only: only what an earlier conversion left
    half done is settled (an unfinished install undone, a proven removal finished); nothing is converted, and an
    installed conversion waits for an explicit one to prove and finish it. Returns {converted, removed, aborted,
    failed, reason}."""
    from voyager import findings_store
    from voyager.network.merge import _rows
    log = log or (lambda m: None)
    nd = Path(run_dir)
    out = {"converted": False, "removed": [], "aborted": False, "failed": False, "reason": ""}
    jp, stage, old = nd / JOURNAL, nd / CONVERT_DIR, nd / OLD_DIR

    def fail(why, drop_stage=True):
        if drop_stage:
            _drop_stage(nd)
        log(f"Network run {nd.name} not converted: {why}; it is kept as it was")
        return {**out, "failed": True, "reason": why}

    def clean(j):
        why = _cleanup_why(nd, j)
        if why:
            return fail(why, drop_stage=False)
        _cleanup(nd, j, out, log)
        log(f"Network run {nd.name} converted: only what matters of each window is kept "
            f"({', '.join(out['removed'])} removed)")
        return out

    j = None
    if jp.is_file():
        try:
            j = json.loads(jp.read_text(encoding="utf-8"))
            if not isinstance(j, dict) or j.get("state") not in ("installing", "installed", "cleaning"):
                raise ValueError("unknown state")
        except (OSError, ValueError) as e:
            return fail(f"its conversion record can't be read ({e})", drop_stage=False)
        if j["state"] == "installing":
            why = _rollback(nd, j, log)
            if why:
                return fail(why, drop_stage=False)
            j = None
            if recover_only:
                return {**out, "recovered": True, "reason": "an unfinished install was undone; the run is as it was"}
    if j is not None and j["state"] == "cleaning":
        return clean(j)
    if recover_only:
        if j is not None:
            return {**out, "waiting": True,
                    "reason": "its conversion is installed and waits for an explicit conversion to prove and finish it"}
        return out
    man = export_manifest(nd)
    if man is None:
        return fail("its conversion record has no export to finish", drop_stage=False) if j is not None else out
    if j is None and ((nd / "stream.db").exists() or (nd / "pull" / "manifest.json").exists()):
        return fail("it already has a window-by-window store this conversion did not make (mixed layout)",
                    drop_stage=False)
    try:
        fp, parts = _source(nd, man)
    except (ValueError, OSError) as e:
        return fail(str(e), drop_stage=False)      # the stage may be the only copy of a window now missing

    if j is None:
        src = {"source": fp}
        # A stage is reused or started over only when it is wholly the conversion's own, and the run holds no earlier
        # results folder without its record (left as it is, for the owner); nothing is written before (#81 audit).
        if old.exists() or _is_link(old):
            return fail(f"{OLD_DIR} is there without its conversion record; it is left as it is", drop_stage=False)
        if _is_link(stage) or (stage.exists() and not stage.is_dir()):
            return fail(f"{CONVERT_DIR} is not a folder of its own; it is left as it is", drop_stage=False)
        if stage.is_dir():
            _own, unknown = _stage_files(stage)
            if unknown:
                return fail(f"{CONVERT_DIR} holds files the conversion did not make "
                            f"({', '.join(p.name for p in unknown)}); they are kept", drop_stage=False)
            try:
                same = json.loads((stage / "source.json").read_text(encoding="utf-8")) == src
            except (OSError, ValueError):
                same = False
            if not same:                                # read from an export that changed since: start over
                _drop_stage(nd)
                if stage.exists():                      # not wholly removed (a file in use): never re-marked
                    return {**out, "aborted": True,
                            "reason": f"its earlier {CONVERT_DIR} could not be removed wholly (a file is in use); "
                                      "tried again next time"}
        stage.mkdir(exist_ok=True)
        _write_json(stage / "source.json", src)
        # The preservation guard covers all earlier evidence, even non-attack units.
        sink = NetworkSink(stage, log, same_site_precision=not any((nd / name).exists() for name in _ASIDE))
        short = ""
        try:
            for w in man["windows"]:
                if sink.done(w["n"]):
                    continue
                if stop is not None and stop():
                    return {**out, "aborted": True, "reason": "stopped between windows; resumed next time"}
                want = int(w.get("records") or 0)
                part = parts.get(w.get("file")) if w.get("file") else None
                why = _room_why(nd, 2 * (part.size if part is not None else 0))
                if why:
                    log(f"Network run {nd.name} conversion stopped: {why}")
                    return {**out, "aborted": True, "reason": why}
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
                    short = f"window {w['n']} has {n:,} rows, its export saved {want:,}"
                    break
                sink.commit(w, n)
                if after_window is not None and not after_window():
                    return {**out, "aborted": True, "reason": "stopped after a window; resumed next time"}
        finally:
            sink.close()
        if short:                                       # dropped once the store is closed
            return fail(short)
        if not _proven(stage / "stream.db", man):
            return fail("its store does not hold every window")
        low = []

        def phase_room():
            why = _room_why(nd, 2 * _fsize(stage / "stream.db"))
            if why:
                low.append(why)
                return False
            return after_window is None or after_window()

        pre = _room_why(nd, 2 * _fsize(stage / "stream.db"))
        if pre:
            low.append(pre)
        if pre or not refresh(stage, log, final=True, after_phase=phase_room):
            why = low[0] if low else "stopped in the final rebuild; resumed next time"
            if low:
                log(f"Network run {nd.name} conversion stopped: {why}")
            return {**out, "aborted": True, "reason": why}
        why = _preserved(nd, stage, stage / COMPARE_DB)
        if why:
            return fail(why)
        install = sorted(p.name for p in stage.iterdir() if p.name not in ("source.json", "source.json.tmp"))
        if not all(n in _INSTALLS for n in install):
            return fail("its rebuilt store holds files the conversion does not know")
        if _source(nd, man)[0] != fp:
            return fail("its export changed while it was converted")
        aside = [n for n in install if (nd / n).exists()]
        other = {"analysis.json": "analysis.json.gz", "analysis.json.gz": "analysis.json"}
        for n in [findings_store.LEGACY] + [other[n] for n in install if n in other]:
            if (nd / n).is_file() and n not in aside:
                aside.append(n)             # replaced by the converted results: never read beside them
        j = {"state": "installing", "source": fp, "install": install, "aside": aside, "pull_manifest": True}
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
            why = _rollback(nd, j, log)
            return fail(f"its install failed ({e})" + (f"; {why}" if why else ""), drop_stage=False)
        out["converted"] = True

    # installed: the export checked again as it is now, and the installed results against the earlier ones
    try:
        fresh = _source(nd, man)[0]
    except (ValueError, OSError) as e:
        return fail(f"its export changed after it was converted ({e})", drop_stage=False)
    if j.get("source") != fresh:
        return fail("its export changed after it was converted", drop_stage=False)
    if not _proven(nd / "stream.db", man):
        return fail("its store does not hold every window", drop_stage=False)
    stage.mkdir(exist_ok=True)
    why = _preserved(old, nd, stage / COMPARE_DB)
    if why:
        return fail(why, drop_stage=False)
    j.update(state="cleaning", owned=_owned(nd, parts), installed=_installed(nd, j["install"]),
             windows=[{"n": int(w["n"]), "records": int(w.get("records") or 0)} for w in man["windows"]])
    _write_json(jp, j)
    return clean(j)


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
        from voyager import workslot
        last = 0.0
        while not stop.wait(0.2):
            if sink.changed.is_set() and time.time() - last >= REFRESH_S:
                sink.changed.clear()
                try:
                    refresh(nd, log, blocking_slot=False)
                except workslot.SlotBusy:
                    pass                                         # another heavy job is running; retry later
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
