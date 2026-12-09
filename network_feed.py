"""Bridge between the Splunk exporter and Payload Analyzer.

  build_query(...)                         SPL: your base search + optional extraction + the request aggregation
  python network_feed.py merge EXPORT_DIR -o requests.jsonl
        merges the per-window results of an export run into one line per (site, uri_path, uri_query):
        counts summed, first/last time kept, sources/statuses/actions united, times written in UTC
  python network_feed.py analyse requests.jsonl -o analysis.json
        Payload Analyzer in two stages (decode to a JSON Lines intermediate, then analyse it as a stream):
        the same result as its `pipeline` command, which loads its whole intermediate into memory at once
        and runs out of memory on large web logs
  python network_feed.py view analysis.json
        analysis.view.json: what the HTML report and the attack map are built from (all of a small analysis; a
        selection of a large one, with the totals of all of it), then analysis.json is compressed to .gz
  python network_feed.py iocs analysis.json -o findings.json
        attack sources, callback hosts/URLs and targets from Payload Analyzer's output, ranked by requests
  python network_feed.py stream RUN_DIR --query @query.spl --earliest -7d [--chunk 1d]
        newest first, each window analysed as it comes; only the groups with a payload, response-size samples
        and credentials are kept (RUN_DIR/stream.db), and the results are rebuilt while it runs (no export kept)
  python network_feed.py refresh RUN_DIR
        rebuild such a run's analysis, attack store, report and findings from its stream.db
  python network_feed.py stats analysis.json
        what an analysis is made of, by category, site, parameter and source
"""
import argparse
import glob
import ipaddress
import json
import math
import os
import re
import time
import shutil
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

FIELDS = ("site", "uri_path", "uri_query", "src", "status", "action")
# Request and response sizes, first field present wins. Names vary by source: IIS/W3C use cs_bytes (client to
# server, the request) and sc_bytes (server to client, the response); some feeds use cs_B/sc_B or bytes_out/bytes_in.
SIZE_FIELDS = {"req_bytes": "cs_bytes,cs_B,bytes_out", "resp_bytes": "sc_bytes,sc_B,bytes_in"}
SIZE_SUMS = ("req_bytes", "req_n", "resp_bytes", "resp_n")
FIELD_RE = re.compile(r"^[A-Za-z_][\w.:\-{}]*$")


def _size_eval(name, spec):
    names = [n.strip() for n in str(spec or "").split(",") if n.strip()]
    for n in names:
        if not FIELD_RE.match(n):
            raise ValueError(f"field name for {name} is not a plain Splunk field name: {n!r}")
    if not names:
        return None
    if len(names) == 1:
        return f"{name}=tonumber('{names[0]}')"
    return f"{name}=coalesce(" + ", ".join(f"tonumber('{n}')" for n in names) + ")"


def build_query(base, extract="", fields=None):
    """SPL that yields one row per request group, in the shape Payload Analyzer reads.

    fields maps Payload Analyzer's names (site, uri_path, uri_query, src, status, action) to the field names in
    your data; leave a name as is when the data already uses it. Nothing is assumed to be parsed: put rex/eval
    lines in `extract` to derive the fields first. req_bytes / resp_bytes take a comma-separated list of size
    fields (first present wins; empty = the defaults, "-" = no sizes); missing size fields only leave the sizes out.
    """
    sizes = {k: str((fields or {}).get(k) or "").strip() or v for k, v in SIZE_FIELDS.items()}
    sizes = {k: "" if v == "-" else v for k, v in sizes.items()}
    base = (base or "").strip()
    if not base:
        raise ValueError("base search is empty")
    lines = [base]
    if extract and extract.strip():
        ex = extract.strip()
        lines.append(ex if ex.startswith("|") else "| " + ex)
    fields = {k: (v or k).strip() for k, v in (fields or {}).items() if k in FIELDS}
    evals = []
    for k in FIELDS:
        src = fields.get(k, k)
        if not FIELD_RE.match(src):
            raise ValueError(f"field name for {k} is not a plain Splunk field name: {src!r}")
        if src != k:
            evals.append(f"{k}='{src}'")
    size_evals = [e for e in (_size_eval(k, v) for k, v in sizes.items()) if e]
    evals += size_evals
    if evals:
        lines.append("| eval " + ", ".join(evals))
    agg = ("| stats count min(_time) as et max(_time) as lt values(src) as src values(status) as status "
           "values(action) as action")
    if any(e.startswith("req_bytes=") for e in size_evals):
        agg += " sum(req_bytes) as req_bytes count(req_bytes) as req_n"
    if any(e.startswith("resp_bytes=") for e in size_evals):
        agg += " sum(resp_bytes) as resp_bytes count(resp_bytes) as resp_n max(resp_bytes) as resp_max"
    lines += [
        '| fillnull value="" uri_query',
        "| where isnotnull(site) AND isnotnull(uri_path)",
        agg + " by site uri_path uri_query",
    ]
    return "\n".join(lines)


def _list(v):
    if v is None or v == "":
        return []
    return [str(x) for x in v] if isinstance(v, list) else [str(v)]


def _num(v):
    if v in (None, ""):
        return None
    try:
        return float(v[0] if isinstance(v, list) else v)
    except (TypeError, ValueError, IndexError):
        return None


def _epoch(v):
    if v in (None, ""):
        return None
    try:
        return float(v)
    except (TypeError, ValueError):
        pass
    s = str(v).strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp()


def _utc(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if t is not None else None


MERGE_BUCKET_ROWS = int(os.environ.get("VOYAGER_MERGE_BUCKET_ROWS", 300_000))       # export rows per on-disk bucket when merging; bounds each worker's memory


def _new_group():
    return {"count": 0, "et": None, "lt": None, "src": set(), "status": set(), "action": set(),
            "req_bytes": 0, "req_n": 0, "resp_bytes": 0, "resp_n": 0, "resp_max": None}


def _key(r):
    return (str(r.get("site", "")), str(r.get("uri_path", "")), str(r.get("uri_query", "") or ""))


def _add(g, r):
    try:
        g["count"] += int(float(r.get("count") or 0))
    except (TypeError, ValueError):
        pass
    et, lt = _epoch(r.get("et")), _epoch(r.get("lt"))
    if et is not None:
        g["et"] = et if g["et"] is None else min(g["et"], et)
    if lt is not None:
        g["lt"] = lt if g["lt"] is None else max(g["lt"], lt)
    for k in ("src", "status", "action"):
        g[k].update(_list(r.get(k)))
    for k in SIZE_SUMS:
        g[k] += _num(r.get(k)) or 0
    mx = _num(r.get("resp_max"))
    if mx is not None:
        g["resp_max"] = mx if g["resp_max"] is None else max(g["resp_max"], mx)


def _group_row(key, g):
    """The merged request line of one group (what Payload Analyzer reads)."""
    site, path, query = key
    row = {"site": site, "uri_path": path, "uri_query": query, "count": g["count"],
           "et": _utc(g["et"]), "lt": _utc(g["lt"]), "src": sorted(g["src"]),
           "status": sorted(g["status"]), "action": sorted(g["action"])}
    if g["req_n"]:
        row.update(req_bytes=int(g["req_bytes"]), req_n=int(g["req_n"]))
    if g["resp_n"]:
        row.update(resp_bytes=int(g["resp_bytes"]), resp_n=int(g["resp_n"]), resp_max=int(g["resp_max"] or 0))
    return row


def _write_groups(fh, groups):
    for key, g in sorted(groups.items()):
        fh.write(json.dumps(_group_row(key, g), ensure_ascii=False) + "\n")


def _rows(part):
    with part.open() as fh:
        for line in fh:
            if line.strip():
                r = json.loads(line)
                yield r.get("result", r) if isinstance(r, dict) else r


def _expected_rows(export_dir, files):
    try:
        man = json.loads((Path(export_dir) / "manifest.json").read_text(encoding="utf-8"))
        n = sum(int(w.get("records") or 0) for w in man.get("windows", []))
        if n:
            return n
    except (OSError, ValueError, TypeError):
        pass
    return sum(f.size for f in files) // 400 or 1          # rough: bytes per exported row


def _bucket_of(k, nb):
    import zlib
    return zlib.crc32("\t".join(k).encode("utf-8", "surrogatepass")) % nb


def _spread_parts(parts, bdir, nb, wid):
    """Pass 1 for one worker: stream its part files into its own bucket files, kept open for the whole pass,
    so memory stays small whatever the size of a part. Rows done so far go to w<id>.n for the progress log."""
    import gzip
    import time
    own = Path(bdir) / f"w{wid:02d}"
    own.mkdir(exist_ok=True)
    prog = Path(bdir) / f"w{wid:02d}.n"
    outs = [gzip.open(own / f"b{b:04d}.jsonl.gz", "wt", encoding="utf-8", compresslevel=1, newline="\n")
            for b in range(nb)]
    n, last = 0, time.time()
    try:
        for part in parts:
            with part.open() as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    r = json.loads(line)
                    outs[_bucket_of(_key(r.get("result", r) if isinstance(r, dict) else r), nb)].write(line + "\n")
                    n += 1
                    if not n & 0x3FFF and time.time() - last > 5:
                        last = time.time()
                        prog.write_text(str(n))
    finally:
        for o in outs:
            o.close()
    prog.write_text(str(n))
    return n


def _aggregate_bucket(bdir, b):
    """Pass 2 for one bucket: every request group is in it whole; written next to it, sorted."""
    import gzip
    groups = {}
    for bf in Path(bdir).glob(f"w*/b{b:04d}.jsonl.gz"):
        with gzip.open(bf, "rt", encoding="utf-8") as fh:
            for line in fh:
                r = json.loads(line)
                r = r.get("result", r) if isinstance(r, dict) else r
                k = _key(r)
                g = groups.get(k)
                if g is None:
                    g = groups[k] = _new_group()
                _add(g, r)
        bf.unlink()
    out = Path(bdir) / f"out-{b:04d}.jsonl"
    with open(out, "w", encoding="utf-8", newline="\n") as fh:
        _write_groups(fh, groups)
    return len(groups)


class _RequestsOut:
    """Writer for the merged requests: gzip when the name ends in .gz; the sha256 and size of the uncompressed
    text are kept (requests_info) so nothing has to read the file again to identify it."""

    def __init__(self, path):
        import gzip
        import hashlib
        self.path = Path(path)
        self.fh = gzip.open(self.path, "wb", compresslevel=3) if str(path).endswith(".gz.tmp") or str(path).endswith(".gz") \
            else open(self.path, "wb")
        self.sha, self.bytes = hashlib.sha256(), 0

    def write(self, data):
        b = data.encode("utf-8") if isinstance(data, str) else data
        self.sha.update(b)
        self.bytes += len(b)
        self.fh.write(b)

    def close(self):
        self.fh.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def _info_path(path):
    return Path(str(path) + ".info.json")


def requests_info(path):
    """{"sha256", "bytes"} of the uncompressed merged requests (plain or .gz), from the note written beside it,
    computed (and noted) when missing or out of date."""
    import hashlib
    path = Path(path)
    st = path.stat()
    try:
        info = json.loads(_info_path(path).read_text(encoding="utf-8"))
        if info.get("file_size") == st.st_size and info.get("sha256"):
            return info
    except (OSError, ValueError):
        pass
    h, n = hashlib.sha256(), 0
    import gzip
    with (gzip.open(path, "rb") if path.name.endswith(".gz") else open(path, "rb")) as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
            n += len(chunk)
    info = {"sha256": h.hexdigest(), "bytes": n, "file_size": st.st_size}
    try:
        _info_path(path).write_text(json.dumps(info), encoding="utf-8")
    except OSError:
        pass
    return info


def find_requests_file(folder):
    """The merged requests in a run folder: requests.jsonl.gz, or requests.jsonl from before (None if neither)."""
    for n in ("requests.jsonl.gz", "requests.jsonl"):
        if (Path(folder) / n).is_file():
            return Path(folder) / n
    return None


def compress_requests(path, log=None):
    """requests.jsonl -> requests.jsonl.gz (same lines; the uncompressed sha256 and size noted beside it)."""
    log = log or (lambda m: print(m, file=sys.stderr, flush=True))
    path = Path(path)
    gz = Path(str(path) + ".gz")
    tmp = Path(str(gz) + ".tmp")
    size, t0, last = path.stat().st_size, time.time(), time.time()
    log(f"[{datetime.now():%H:%M:%S}] Compressing {path.name} ({size / 2**30:,.2f} GB)")
    with open(path, "rb") as fi, _RequestsOut(tmp) as fo:
        for chunk in iter(lambda: fi.read(1 << 24), b""):
            fo.write(chunk)
            if time.time() - last > 30:
                last = time.time()
                log(f"[{datetime.now():%H:%M:%S}] Compressing {path.name}: {fo.bytes / max(size, 1) * 100:.0f}%")
    os.replace(tmp, gz)
    _info_path(gz).write_text(json.dumps({"sha256": fo.sha.hexdigest(), "bytes": fo.bytes,
                                          "file_size": gz.stat().st_size}), encoding="utf-8")
    path.unlink()
    _info_path(path).unlink(missing_ok=True)
    log(f"[{datetime.now():%H:%M:%S}] {gz.name}: {gz.stat().st_size / 2**30:,.2f} GB ({(time.time() - t0) / 60:,.1f} min)")
    return gz


def merge(export_dir, out, log=None, bucket_rows=MERGE_BUCKET_ROWS, workers=None):
    """
    One row per site + path + query string over all export windows.

    Memory stays bounded however large the export: when it has more than bucket_rows rows, pass 1 spreads the
    rows over on-disk buckets (gzip, beside the output) by a hash of site + path + query string, so every
    request group lands whole in one bucket; pass 2 aggregates one bucket at a time. Both passes run in
    `workers` processes (default: cores - 1, at most 4). Progress is logged as it goes.
    """
    import exportfiles
    import shutil
    import time
    from concurrent.futures import ProcessPoolExecutor, as_completed
    log = log or (lambda m: print(m, file=sys.stderr, flush=True))
    files = exportfiles.parts(export_dir, "jsonl")
    if not files:
        raise SystemExit(f"No part files (part-*.jsonl, part-*.jsonl.zip or export.zip) in {export_dir}")
    out = Path(out)
    tmp = Path(str(out) + ".tmp")
    expected = _expected_rows(export_dir, files)
    nb = max(1, -(-expected // bucket_rows))
    workers = workers or max(1, min(4, (os.cpu_count() or 2) - 1))
    t0, rows = time.time(), 0

    def eta(done, total, since):
        el = time.time() - since
        return f", about {el / done * (total - done) / 60:,.0f} min left" if done and el / done * (total - done) >= 60 else ""

    if nb == 1:
        groups, last = {}, 0.0
        for i, f in enumerate(files, 1):
            for r in _rows(f):
                rows += 1
                k = _key(r)
                g = groups.get(k)
                if g is None:
                    g = groups[k] = _new_group()
                _add(g, r)
            if time.time() - last >= 30 or i == len(files):
                last = time.time()
                log(f"Merge: part {i}/{len(files)}, {rows:,} rows{eta(i, len(files), t0)}")
        with _RequestsOut(tmp) as fh:
            _write_groups(fh, groups)
        n_groups = len(groups)
    else:
        bdir = out.with_name(out.name + ".buckets")
        shutil.rmtree(bdir, ignore_errors=True)
        bdir.mkdir(parents=True)
        log(f"Merge: {expected:,} rows expected in {len(files)} parts; {nb} buckets in {bdir}, {workers} processes. "
            f"Pass 1 of 2: spreading the rows")
        try:
            last = time.time()
            import multiprocessing     # spawn everywhere: what runs on Windows is what is tested on Linux
            from concurrent.futures import wait
            # parts shared out by size (largest first, to the least loaded worker), one task per worker
            loads, shares = [0] * workers, [[] for _ in range(workers)]
            for f in sorted(files, key=lambda f: -f.size):
                w = loads.index(min(loads))
                shares[w].append(f)
                loads[w] += f.size
            with ProcessPoolExecutor(max_workers=workers, mp_context=multiprocessing.get_context("spawn")) as ex:
                futs = [ex.submit(_spread_parts, sh, str(bdir), nb, w) for w, sh in enumerate(shares) if sh]
                while True:
                    done, pending = wait(futs, timeout=30)
                    for fu in done:
                        fu.result()                    # a worker's error stops the merge here
                    rows = 0
                    for pf in bdir.glob("w*.n"):
                        try:
                            rows += int(pf.read_text() or 0)
                        except (OSError, ValueError):
                            pass
                    el = time.time() - t0
                    left = el / rows * (expected - rows) if rows else 0
                    log(f"Merge pass 1: {rows:,}/{expected:,} rows ({rows / max(el, 1):,.0f}/s)"
                        + (f", about {left / 60:,.0f} min left" if rows and left >= 60 and pending else ""))
                    if not pending:
                        break
                rows = sum(fu.result() for fu in futs)
                size = sum(p.stat().st_size for p in bdir.rglob("*.gz"))
                log(f"Merge pass 1 done: {rows:,} rows, {size / 1e9:,.1f} GB of buckets. Pass 2 of 2: aggregating")
                n_groups, t1, last = 0, time.time(), time.time()
                with _RequestsOut(tmp) as fh:
                    for b, n in enumerate(ex.map(_aggregate_bucket, [str(bdir)] * nb, range(nb)), 1):
                        part = bdir / f"out-{b - 1:04d}.jsonl"
                        with open(part, "rb") as src:
                            shutil.copyfileobj(src, fh, 1 << 20)
                        part.unlink()
                        n_groups += n
                        if time.time() - last >= 30 or b == nb:
                            last = time.time()
                            log(f"Merge pass 2: {b}/{nb} buckets, {n_groups:,} request groups{eta(b, nb, t1)}")
        finally:
            shutil.rmtree(bdir, ignore_errors=True)
    os.replace(tmp, out)
    _info_path(out).write_text(json.dumps({"sha256": fh.sha.hexdigest(), "bytes": fh.bytes,
                                           "file_size": out.stat().st_size}), encoding="utf-8")
    log(f"{rows:,} rows from the export windows -> {n_groups:,} request groups in {out} "
        f"({out.stat().st_size / 1e9:,.2f} GB" + (f", {fh.bytes / 1e9:,.2f} GB uncompressed" if out.name.endswith(".gz") else "")
        + f", {(time.time() - t0) / 60:,.1f} min)")


PROGRESS = re.compile(r"^\[(\w+)\] (records|analysed|buckets)=([\d,]+)(?:/([\d,]+))?(.*)$")
DONE_PARAMS = re.compile(r"^\[Done\] .*?parameters=([\d,]+)")


class _Progress:
    """Payload Analyzer's counters ("[Analyze] records=N units=M" every 1,000 records, "analysed=x/y",
    "buckets=x/y"): one line every `every` seconds, with the time, the share of the total, the rate and the time
    left. The total of "records" is the parameter count the assessor reported. Other lines pass unchanged."""

    def __init__(self, totals=None, every=30, out=None, clock=None, prefix=""):
        import time
        self.totals, self.every, self.out = dict(totals or {}), every, out or sys.stderr
        self.prefix, self.proc, self.peak = prefix, None, 0
        self.clock = clock or time.time
        self.state, self.held = {}, None

    def _fmt(self, n):
        n = int(n)
        return f"{n // 3600}h{n % 3600 // 60:02d}m" if n >= 3600 else f"{n // 60}m{n % 60:02d}s" if n >= 60 else f"{n}s"

    def line(self, raw):
        from datetime import datetime
        m = PROGRESS.match(raw.rstrip("\n"))
        if not m:
            d = DONE_PARAMS.match(raw)
            if d:
                self.totals["records"] = int(d.group(1).replace(",", ""))
            self.flush()
            self.out.write(self.prefix + raw if self.prefix and raw.strip() else raw)
            return
        stage, field, n, total, rest = m.groups()
        if self.held and self.held[0] != (stage, field):
            self.flush()                          # the previous counter's last value before a new counter starts
        n = int(n.replace(",", ""))
        total = int(total.replace(",", "")) if total else self.totals.get(field)
        key, now = (stage, field), self.clock()
        st = self.state.setdefault(key, {"t0": now, "n0": n, "last": None})
        rate = (n - st["n0"]) / (now - st["t0"]) if now > st["t0"] and n > st["n0"] else 0
        extra = []
        if total:
            extra.append(f"{n / total * 100:.1f}% of {total:,}")
        if rate:
            extra.append(f"{rate:,.0f}/s")
            if total and total > n:
                extra.append(f"about {self._fmt((total - n) / rate)} left")
        text = (f"{self.prefix}[{datetime.now():%H:%M:%S}] [{stage}] {field}={n:,}" + (f"/{total:,}" if total and not m.group(4) else
                (f"/{total:,}" if m.group(4) else "")) + rest + (f"  ({', '.join(extra)})" if extra else "") + "\n")
        if st["last"] is None or now - st["last"] >= self.every:
            st["last"] = now
            self.held = None
            self.out.write(text)
            self.out.flush()
        else:
            self.held = ((stage, field), text)     # written when the stage moves on, so its last count shows

    def flush(self):
        if self.held:
            self.out.write(self.held[1])
            self.held = None
            self.out.flush()


# Payload Analyzer's peak memory per byte of requests.jsonl (measured on a 37 MB file: 2.1 GB with every
# parameter, 458 MB with matched parameters only), with a margin
FULL_FACTOR, MATCHED_FACTOR = 60, 15


def memory_plan():
    """(budget, limit) in bytes: the analysis is planned to fit the budget (25% of RAM, or
    VOYAGER_ANALYSIS_MEMORY_GB); a run that grows past the limit (twice the budget, at most 60% of RAM) is
    stopped before the machine starts paging itself to a standstill (Windows rarely raises MemoryError)."""
    total = None
    try:
        import psutil
        total = psutil.virtual_memory().total
    except Exception:
        pass
    env = os.environ.get("VOYAGER_ANALYSIS_MEMORY_GB")
    budget = int(float(env) * 2**30) if env else int((total or 16 * 2**30) * 0.25)
    limit = min(budget * 2, int((total or budget * 4) * 0.6)) if total else budget * 2
    return budget, max(limit, budget, 2**30)        # never below 1 GB: a Python process alone takes some


def _run_tee(argv, progress=None, limit=None):
    """Run a stage, passing its output through (progress counters condensed). Returns (exit code, out of
    memory): a MemoryError in its output, or its memory (with its children) past `limit` bytes, which stops it."""
    import subprocess
    import threading
    progress = progress or _Progress()
    p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                         errors="replace")
    progress.proc = p                       # for a caller that has to stop it (memory of parallel slices)
    state = {"killed": False, "peak": 0}

    def guard():
        try:
            import psutil
            proc = psutil.Process(p.pid)
        except Exception:
            return
        while p.poll() is None:
            try:
                rss = sum(x.memory_info().rss for x in [proc] + proc.children(recursive=True))
            except Exception:
                rss = 0
            state["peak"] = max(state["peak"], rss)
            progress.peak = max(progress.peak, rss)
            if limit and rss > limit:
                state["killed"] = True
                try:
                    for x in proc.children(recursive=True) + [proc]:
                        x.kill()
                except Exception:
                    pass
                return
            time.sleep(1)

    if limit:
        threading.Thread(target=guard, daemon=True).start()
    oom = False
    for line in p.stdout:
        progress.line(line)
        oom = oom or "MemoryError" in line
    progress.flush()
    p.stdout.close()
    rc = p.wait()
    if state["killed"]:
        print(f"\n{progress.prefix}[{datetime.now():%H:%M:%S}] Stopped: it was using {state['peak'] / 2**30:,.1f} GB, past the limit of "
              f"{limit / 2**30:,.1f} GB for this machine.", file=sys.stderr, flush=True)
        return rc or 1, True
    return rc, oom


def _sha256(path):
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _analyse_once(pa, src, out, mode, limit, prefix="", stats=None, as_src=None):
    """Assessor + analyzer on one requests file; the source fields then point at it. (rc, out of memory)
    stats (a dict), when given, gets the running stage's progress object ("progress": its process) and the
    peak memory ("peak")."""
    stats = stats if stats is not None else {}
    import hashlib
    res = out.with_name(".resolutions-" + out.stem + ".jsonl.pax")      # keyed container, like the pipeline's own
    try:
        assess = [sys.executable, "-I", str(pa / "payload_assessor.py"), str(src), "-o", str(res), "--format", "jsonl"]
        if mode == "full":
            assess.append("--include-unmatched")
        progress = _Progress(prefix=prefix)
        stats["progress"] = progress
        rc, oom = _run_tee(assess, progress, limit)
        stats["peak"] = max(stats.get("peak", 0), progress.peak)
        if rc == 0 and not stats.get("cancel"):
            p2 = _Progress(progress.totals, prefix=prefix)
            stats["progress"] = p2
            rc, oom = _run_tee([sys.executable, "-I", str(pa / "payload_analyzer.py"), str(res), "-o", str(out)],
                               p2, limit)
            stats["peak"] = max(stats.get("peak", 0), p2.peak)
        if rc != 0:
            return rc, oom
        # the analyzer hashes the decoded intermediate; recompute it the same way to find it in the output
        old_sha = hashlib.sha256()
        if str(pa) not in sys.path:
            sys.path.insert(0, str(pa))
        import paxio
        with paxio.open_binary_in(res) as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                old_sha.update(chunk)
        tgt, tgt_sha = as_src or (src, _sha256(src))     # as_src: (the .gz it was decompressed from, its sha256)
        repl = [(json.dumps(str(res)), json.dumps(str(tgt))), (json.dumps(old_sha.hexdigest()), json.dumps(tgt_sha))]
        for f in [out] + sorted(out.parent.glob(out.name.split(".")[0] + ".determined*")):
            _replace_all(f, repl)
        return 0, False
    finally:
        res.unlink(missing_ok=True)


def _determined_path(out):
    stem = out.name.split(".")[0]
    return out.with_name(stem + ".determined" + out.name[len(stem):])


def _remap_lines(obj, lines):
    """source_jsonl_line of a slice -> the line of the whole requests file."""
    if isinstance(obj, dict):
        n = obj.get("source_jsonl_line")
        if isinstance(n, int) and 0 < n <= len(lines):
            obj["source_jsonl_line"] = lines[n - 1]
        for v in obj.values():
            if isinstance(v, (dict, list)):
                _remap_lines(v, lines)
    elif isinstance(obj, list):
        for v in obj:
            if isinstance(v, (dict, list)):
                _remap_lines(v, lines)


def _open_text(path):
    import gzip
    return gzip.open(path, "rt", encoding="utf-8") if str(path).endswith(".gz") else open(path, encoding="utf-8")


def iter_analysis(path):
    """An analysis file, one top-level element at a time, without loading it whole: yields (key, element) for
    each item of the top-level arrays (series, units, unmatched) and (key, value) for the others (meta).
    Payload Analyzer writes with indent=2 (text values never hold a raw line break), so each item of a
    top-level array starts and ends at four spaces of indent. Plain or .gz. Other layouts are read whole."""
    with _open_text(path) as fh:
        first = fh.read(1)
        second = fh.read(1)
        fh.seek(0)
        if not (first == "{" and second in ("\n", "\r")):
            yield from _iter_compact(fh)                  # one-line JSON (merged analyses before 2026-12-01)
            return
        fh.readline()
        key, in_array, buf = None, False, None
        for line in fh:
            if buf is not None:                              # inside an element / the object value
                buf.append(line)
                ind = len(line) - len(line.lstrip(" "))
                closing = line.lstrip(" ")[:1] in ("}", "]")
                if closing and ind == (4 if in_array else 2):
                    text = "".join(buf).rstrip().rstrip(",")
                    buf = None
                    yield key, json.loads(text)
                    if not in_array:
                        key = None
                continue
            stripped = line.strip()
            if not stripped or stripped == "}":
                continue
            ind = len(line) - len(line.lstrip(" "))
            if ind == 2 and stripped.startswith('"'):        # a top-level key
                k, rest = stripped[1:].split('"', 1)
                rest = rest.split(":", 1)[1].strip()
                if rest == "[":
                    key, in_array = k, True
                elif rest in ("[]", "[],"):
                    continue
                elif rest in ("{",):
                    key, in_array, buf = k, False, [line.split(":", 1)[1]]
                else:
                    v = json.loads(rest.rstrip(","))
                    if isinstance(v, list):                  # a whole array on the key's line
                        for x in v:
                            yield k, x
                    else:
                        yield k, v
                continue
            if in_array and ind == 2 and stripped.startswith("]"):
                key, in_array = None, False
                continue
            if in_array and ind == 4:
                if stripped in ("{", "["):
                    buf = [line]
                else:
                    yield key, json.loads(stripped.rstrip(","))


def _iter_compact(fh, chunk=1 << 24):
    """iter_analysis for a JSON object written without line breaks: decoded piece by piece with raw_decode,
    reading more text whenever an element runs past what has been read."""
    dec = json.JSONDecoder()
    buf, pos, eof = "", 0, False

    def need(n=1):
        nonlocal buf, pos, eof
        while len(buf) - pos < n and not eof:
            more = fh.read(chunk)
            if not more:
                eof = True
                break
            buf = buf[pos:] + more
            pos = 0

    def skip():
        nonlocal pos
        while True:
            need()
            while pos < len(buf) and buf[pos] in " \t\r\n,:":
                pos += 1
            if pos < len(buf) or eof:
                return

    def value():
        nonlocal buf, pos, eof
        while True:
            try:
                v, end = dec.raw_decode(buf, pos)
                if end == len(buf) and not eof:          # a number may go on in the next chunk
                    raise ValueError
                pos = end
                return v
            except ValueError:
                if eof:
                    raise
                more = fh.read(chunk)
                if not more:
                    eof = True
                buf = buf[pos:] + more
                pos = 0

    skip()
    if buf[pos:pos + 1] != "{":
        raise ValueError("not a JSON object")
    pos += 1
    while True:
        skip()
        if buf[pos:pos + 1] == "}" or pos >= len(buf):
            return
        key = value()
        skip()
        if buf[pos:pos + 1] == "[":
            pos += 1
            while True:
                skip()
                if buf[pos:pos + 1] == "]":
                    pos += 1
                    break
                yield key, value()
        else:
            yield key, value()


def _attack_cats(pa):
    if str(pa) not in sys.path:
        sys.path.insert(0, str(pa))
    import report_builder
    return set(report_builder.ATTACK)


def _finish_slice(pa, sdir, i, log, peak=None):
    """A slice's analysis done: the IP addresses that sent attack payloads (for the merge), then both outputs
    compressed (.gz, about a tenth of the size)."""
    import gzip
    attack = _attack_cats(pa)
    out = sdir / f"s{i:04d}.analysis.json"
    ips = set()
    for key, u in iter_analysis(out):
        if key == "units" and u.get("effective_category") in attack:
            for o in u.get("occurrences") or []:
                ips.update((o.get("activity") or {}).get("source_ips") or [])
    before = after = 0
    for f in (out, _determined_path(out)):
        if not f.is_file():
            continue
        tmp = Path(str(f) + ".gz.tmp")
        with open(f, "rb") as src, gzip.open(tmp, "wb", compresslevel=3) as dst:
            shutil.copyfileobj(src, dst, 1 << 20)
        before += f.stat().st_size
        after += tmp.stat().st_size
        os.replace(tmp, str(f) + ".gz")
        f.unlink()
    (sdir / f"s{i:04d}.summary.json").write_text(json.dumps({"attack_ips": sorted(ips), "peak": peak,
                                                             "size": (sdir / f"s{i:04d}.map").stat().st_size}),
                                                 encoding="utf-8")
    log(f"[{datetime.now():%H:%M:%S}] Slice {i + 1} compressed: {before / 2**30:,.2f} GB -> {after / 2**30:,.2f} GB")


SUM_META = ("units_total", "units_emitted", "errors_total", "excluded_units", "excluded_requests")


def _merge_slices(pa, parts, dest, src, src_sha, slices, attackers):
    """Analyses of slices (each a whole set of sites + paths) -> one analysis, streamed slice by slice.

    Attack units and the series that hold one are kept whole (line numbers pointing at the whole file).
    Units of other categories are only counted, by category (meta.compacted; the report's "unrelated actions"
    gets that count back afterwards), except what the report's "related crawling" uses: their requests from
    addresses that also sent attack payloads, per hour and set of addresses, and the number of all the others.
    That keeps the merged analysis about the size of the attack findings, however large the traffic."""
    from array import array
    from collections import Counter, defaultdict
    attack = _attack_cats(pa)
    meta, unmatched = None, []
    unrelated, crawl, other = Counter(), defaultdict(int), {"n": 0, "t": None}
    series_kept = series_dropped = 0
    tmp_u, tmp_s = Path(str(dest) + ".units.tmp"), Path(str(dest) + ".series.tmp")
    n_u = 0
    with open(tmp_u, "w", encoding="utf-8") as fu, open(tmp_s, "w", encoding="utf-8") as fs:
        for part, map_file in parts:
            lines = array("I")
            lines.frombytes(Path(map_file).read_bytes())
            sbuf = Path(str(dest) + ".slice-series.tmp")
            attack_ids = set()
            with open(sbuf, "w", encoding="utf-8") as fb:
                for key, el in iter_analysis(part):
                    if key == "series":
                        _remap_lines(el, lines)
                        fb.write(json.dumps(el, ensure_ascii=False) + "\n")
                    elif key == "units":
                        cat = el.get("effective_category")
                        if cat in attack:
                            _remap_lines(el, lines)
                            fu.write((",\n" if n_u else "") + "    " + json.dumps(el, ensure_ascii=False))
                            n_u += 1
                            attack_ids.add(el.get("unit_id"))
                            continue
                        unrelated[str(cat)] += 1
                        for o in el.get("occurrences") or []:
                            act = o.get("activity") or {}
                            ips = tuple(sorted(act.get("source_ips") or ()))
                            ts = act.get("first_seen") or el.get("first_seen")
                            n = int(act.get("request_count") or 1)
                            if attackers.intersection(ips) and ts:
                                crawl[(str(cat), ts[:13] + ":00:00", ips)] += n
                            elif ts:
                                other["n"] += n
                                other["t"] = other["t"] or ts
                    elif key == "unmatched":
                        unmatched.append(el)
                    elif key == "meta":
                        m = el or {}
                        if meta is None:
                            meta = dict(m)
                            for k in ("category_counts", "effective_category_counts"):
                                meta[k] = dict(m.get(k) or {})
                            meta["error_unit_ids"] = list(m.get("error_unit_ids") or [])
                        else:
                            for k in SUM_META:
                                if k in m:
                                    meta[k] = (meta.get(k) or 0) + (m.get(k) or 0)
                            for k in ("category_counts", "effective_category_counts"):
                                for c, v in (m.get(k) or {}).items():
                                    meta[k][c] = meta[k].get(c, 0) + v
                            meta["error_unit_ids"] += m.get("error_unit_ids") or []
            with open(sbuf, encoding="utf-8") as fb:
                for line in fb:                                # series of this slice that hold an attack unit
                    sr = json.loads(line)
                    if any(mb.get("unit_id") in attack_ids for mb in sr.get("members") or []):
                        fs.write((",\n" if series_kept else "") + "    " + line.rstrip("\n"))
                        series_kept += 1
                    else:
                        series_dropped += 1
            sbuf.unlink()
        # what the report's "related crawling" reads from the units that were only counted
        stubs = defaultdict(list)
        for (cat, hour, ips), n in sorted(crawl.items()):
            stubs[cat].append({"activity": {"first_seen": hour, "request_count": n, "source_ips": list(ips)}})
        if other["n"]:
            stubs["not_attack"].append({"activity": {"first_seen": other["t"], "request_count": other["n"], "source_ips": []}})
        for cat, occs in sorted(stubs.items()):
            fu.write((",\n" if n_u else "") + "    " + json.dumps({"unit_id": f"voyager_summary_{cat}", "effective_category": cat,
                                                         "occurrences": occs, "voyager_summary": True}))
            n_u += 1
    meta = meta or {}
    meta.update(source=str(src), source_sha256=src_sha, source_container_sha256=None, slices=slices,
                compacted={"unrelated_units": sum(unrelated.values()), "by_category": dict(unrelated),
                           "series_dropped": series_dropped,
                           "note": "Units of non-attack categories are counted here, not kept; their requests "
                                   "from attacking addresses are summarised per hour (voyager_summary units)."})
    tmp = Path(str(dest) + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        # one element per line: iter_analysis streams this without holding more than one element
        fh.write('{\n  "meta": ' + json.dumps(meta, ensure_ascii=False) + ',\n  "series": [\n')
        with open(tmp_s, encoding="utf-8") as f:
            shutil.copyfileobj(f, fh, 1 << 20)
        fh.write('\n  ],\n  "units": [\n')
        with open(tmp_u, encoding="utf-8") as f:
            shutil.copyfileobj(f, fh, 1 << 20)
        fh.write('\n  ],\n  "unmatched": ' + json.dumps(unmatched) + "\n}\n")
    os.replace(tmp, dest)
    tmp_u.unlink()
    tmp_s.unlink()


def _split_requests(src, sdir, k, log):
    """requests.jsonl -> k slices by site + path (a unit and a series never span two), each with the line
    numbers of its rows in the whole file (.map, uint32)."""
    import zlib
    from array import array
    outs = [open(sdir / f"s{i:04d}.jsonl", "w", encoding="utf-8", newline="\n") for i in range(k)]
    maps = [array("I") for _ in range(k)]
    sizes = [0] * k
    t0 = last = time.time()
    try:
        with _open_text(src) as fh:
            for n, line in enumerate(fh, 1):
                try:
                    r = json.loads(line)
                    key = f"{r.get('site', '')}\t{r.get('uri_path', '')}"
                except ValueError:
                    key = ""
                i = zlib.crc32(key.encode("utf-8", "surrogatepass")) % k
                outs[i].write(line)
                maps[i].append(n)
                sizes[i] += len(line)
                if time.time() - last > 30:
                    last = time.time()
                    log(f"[{datetime.now():%H:%M:%S}] Splitting: {n:,} requests ({n / (last - t0):,.0f}/s)")
    finally:
        for o in outs:
            o.close()
    for i, m in enumerate(maps):
        (sdir / f"s{i:04d}.map").write_bytes(m.tobytes())
    return [len(m) for m in maps], sizes


def _mem():
    """(total, available) bytes of RAM, or None."""
    try:
        import psutil
        v = psutil.virtual_memory()
        return v.total, v.available
    except Exception:
        return None


def _run_slices(pa, sdir, todo, k, budget, limit, log):
    """Analyse slices in parallel, as many as memory allows.

    A slice is assumed to need its planned estimate (MATCHED_FACTOR x its size) until slices have finished:
    then the largest measured peak per byte (x1.25). A slice starts only if the slices running stay within
    twice the budget (50% of RAM by default), the machine has that much free, and fewer than the maximum run
    (VOYAGER_ANALYSIS_WORKERS, default half the cores, at most 6). If free memory falls under 10%, the slice
    started last is stopped and queued again, and one fewer runs from then on."""
    import threading
    gb = lambda b: f"{b / 2**30:,.1f} GB"
    BASE = 120 * 2**20
    cores = os.cpu_count() or 2
    wmax = int(os.environ.get("VOYAGER_ANALYSIS_WORKERS") or max(1, min(6, cores // 2)))
    combined = budget * 2
    sizes = {i: (sdir / f"s{i:04d}.jsonl").stat().st_size for i in todo}
    rate = []                                       # measured peak bytes per byte of requests

    for f in sdir.glob("s*.summary.json"):
        sm = json.loads(f.read_text(encoding="utf-8"))
        if sm.get("peak") and sm.get("jsonl_size"):
            rate.append(max(0, sm["peak"] - BASE) / sm["jsonl_size"])

    def est(i):                                     # a process's own memory, plus so much per byte of requests
        return int(BASE + sizes[i] * (max(rate) * 1.25 if rate else MATCHED_FACTOR))

    queue, running, failed = list(todo), {}, []
    lock = threading.Lock()

    def work(i, st):
        jl, sout = sdir / f"s{i:04d}.jsonl", sdir / f"s{i:04d}.analysis.json"
        try:
            rc, oom = _analyse_once(pa, jl, sout, "matched-only", limit, prefix=f"[slice {i + 1}] ", stats=st)
            if st.get("cancel"):
                return
            if rc != 0:
                with lock:
                    failed.append((i, oom, rc))
                return
            _finish_slice(pa, sdir, i, log, st.get("peak"))
            sm = json.loads((sdir / f"s{i:04d}.summary.json").read_text(encoding="utf-8"))
            sm["jsonl_size"] = sizes[i]
            (sdir / f"s{i:04d}.summary.json").write_text(json.dumps(sm), encoding="utf-8")
            if st.get("peak"):
                with lock:
                    rate.append(max(0, st["peak"] - BASE) / max(sizes[i], 1))
            jl.unlink(missing_ok=True)
        except Exception as e:                           # recorded; the other slices finish first
            with lock:
                failed.append((i, False, repr(e)))

    log(f"\n[{datetime.now():%H:%M:%S}] {len(todo)} slice(s) to analyse, up to {wmax} at once within {gb(combined)}")
    last_note = 0
    while queue or running:
        # start what memory allows
        while queue and len(running) < wmax and not failed:
            i = queue[0]
            need = est(i)
            used = sum(r["est"] for r in running.values())
            m = _mem()
            if running and (used + need > combined or (m and m[1] < need * 1.2)):
                break
            queue.pop(0)
            st = {}
            t = threading.Thread(target=work, args=(i, st), daemon=True, name=f"slice-{i + 1}")
            running[i] = {"thread": t, "est": need, "stats": st, "started": time.time()}
            log(f"\n[{datetime.now():%H:%M:%S}] == Slice {i + 1}/{k}: {(sdir / f's{i:04d}.map').stat().st_size // 4:,} "
                f"requests ({sizes[i] / 2**20:,.0f} MB), about {gb(need)} of memory; {len(running)} running")
            t.start()
        time.sleep(2)
        # free memory too low: stop the slice started last, queue it again, run one fewer
        m = _mem()
        if m and m[1] < m[0] * 0.10 and len(running) > 1:
            i = max(running, key=lambda j: running[j]["started"])
            r = running[i]
            r["stats"]["cancel"] = True
            pr = r["stats"].get("progress")
            try:
                import psutil
                if pr and pr.proc:
                    proc = psutil.Process(pr.proc.pid)
                    for x in proc.children(recursive=True) + [proc]:
                        x.kill()
            except Exception:
                pass
            r["thread"].join()
            del running[i]
            queue.insert(0, i)
            wmax = max(1, len(running))
            log(f"[{datetime.now():%H:%M:%S}] Free memory under 10%: slice {i + 1} stopped and queued again; "
                f"at most {wmax} at once from now on")
            continue
        for i in [j for j, r in running.items() if not r["thread"].is_alive()]:
            del running[i]
        if time.time() - last_note > 600 and running:
            last_note = time.time()
            log(f"[{datetime.now():%H:%M:%S}] Slices running: {', '.join(str(j + 1) for j in sorted(running))}; "
                f"{len(queue)} waiting")
    if failed:
        i, oom, rc = failed[0]
        if oom:
            log(f"Slice {i + 1} ran out of memory: its sites and paths need more than {gb(limit)}. "
                f"Set VOYAGER_ANALYSIS_MEMORY_GB lower for more, smaller slices (one site and path can't be split).")
        raise SystemExit(f"Slice {i + 1} failed ({rc}); the slices finished so far are kept: Resume continues from them")


def analyse(requests_path, out, low_memory=False):
    """
    payload_assessor -> payload_analyzer, then the source fields point at the input.

    Memory is planned before starting (see memory_plan): with every parameter ("full") when the whole file
    fits the budget; otherwise on matched parameters only (the same attack findings, series only over those
    parameters), in as many slices by site + path as the budget needs, analysed one after the other and
    merged (a unit or a series never spans two slices; line numbers point at the whole file). A run that
    grows past the limit is stopped: full mode then continues with matched parameters only.
    The mode used is written to <output>.mode.json.
    """
    import math
    log = lambda m: print(m, file=sys.stderr, flush=True)
    pa = Path(__file__).resolve().parent / "payload_analyzer"
    src, out = Path(requests_path).resolve(), Path(out).resolve()
    if not src.is_file():                                       # merged before / after requests were compressed
        alt = Path(str(src)[:-3]) if src.name.endswith(".gz") else Path(str(src) + ".gz")
        src = alt if alt.is_file() else src
    mode_file = out.with_name(out.stem + ".mode.json")
    for f in out.parent.glob(".resolutions-" + out.stem + "*.pax"):
        f.unlink(missing_ok=True)                               # intermediate of an earlier run that was killed
    for f in (Path(str(out) + ".gz"), _view_name(out), out.with_name("attack.db")):
        f.unlink(missing_ok=True)                               # results of an earlier analysis
    info = requests_info(src)
    size = info["bytes"]                                        # uncompressed: what Payload Analyzer reads
    budget, limit = memory_plan()

    def once(mode):
        """Whole-file analysis; a .gz is decompressed beside the output for it and removed afterwards."""
        if not src.name.endswith(".gz"):
            return _analyse_once(pa, src, out, mode, limit)
        plain = out.with_name(".requests-" + out.stem + ".jsonl")
        try:
            import gzip
            with gzip.open(src, "rb") as fi, open(plain, "wb") as fo:
                shutil.copyfileobj(fi, fo, 1 << 20)
            return _analyse_once(pa, plain, out, mode, limit, as_src=(src, info["sha256"]))
        finally:
            plain.unlink(missing_ok=True)
    gb = lambda b: f"{b / 2**30:,.1f} GB"
    full_fits = size * FULL_FACTOR <= budget
    log(f"Memory plan: {size / 2**20:,.0f} MB of requests; budget {gb(budget)}, stop at {gb(limit)}"
        + ("" if low_memory or full_fits else f"; with every parameter it would need about {gb(size * FULL_FACTOR)}: "
           "matched parameters only"))
    reason = "low-memory option" if low_memory else "" if full_fits else "too large for memory with every parameter"
    if not low_memory and full_fits:
        rc, oom = once("full")
        if rc == 0:
            mode_file.write_text(json.dumps({"mode": "full", "reason": ""}), encoding="utf-8")
            return
        if not oom:
            raise SystemExit(rc)
        log("\nOut of memory with every parameter included: running again on matched parameters only "
            "(same attack findings; series only over those parameters).\n")
        reason = "out of memory in full mode"
    k = max(1, math.ceil(size * MATCHED_FACTOR / budget))
    if k == 1:
        rc, oom = once("matched-only")
        if rc != 0:
            if oom:
                log("Out of memory with matched parameters only too. Set VOYAGER_ANALYSIS_MEMORY_GB lower to analyse "
                    "in more, smaller slices.")
            raise SystemExit(rc)
        mode_file.write_text(json.dumps({"mode": "matched-only", "reason": reason}), encoding="utf-8")
        return
    sdir = out.with_name(".slices-" + out.stem)
    st = src.stat()
    plan = {"source_size": st.st_size, "source_mtime": int(st.st_mtime), "slices": k, "mode": "matched-only"}
    maps = sorted(sdir.glob("s*.map")) if sdir.is_dir() else []
    try:
        old_plan = json.loads((sdir / "plan.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        old_plan = None
    # a run stopped or interrupted part-way: the slices already analysed are kept
    reuse = sdir.is_dir() and len(maps) == k and (old_plan == plan or old_plan is None)
    if reuse:
        log(f"Continuing the {k} slices of an earlier run in {sdir}")
    else:
        shutil.rmtree(sdir, ignore_errors=True)
        sdir.mkdir()
        log(f"Splitting the requests into {k} slices by site and path (about {gb(size / k * MATCHED_FACTOR)} of memory each)")
        counts, sizes = _split_requests(src, sdir, k, log)
        for i in range(k):
            if not counts[i]:
                (sdir / f"s{i:04d}.jsonl").unlink()
        (sdir / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
    parts, dparts, todo = [], [], []
    for i in range(k):
        jl, sout, mp = sdir / f"s{i:04d}.jsonl", sdir / f"s{i:04d}.analysis.json", sdir / f"s{i:04d}.map"
        if mp.stat().st_size == 0:
            continue                                            # no request fell in this slice
        if not (sdir / f"s{i:04d}.summary.json").is_file():
            if jl.is_file():
                todo.append(i)
            elif sout.is_file():
                _finish_slice(pa, sdir, i, log)                 # analysed by an earlier run, not yet compressed
            else:
                raise SystemExit(f"Slice {i + 1} has neither its requests nor its analysis in {sdir}: "
                                 f"delete that folder to start the slices again")
        else:
            log(f"Slice {i + 1}/{k}: analysed earlier")
        parts.append((Path(str(sout) + ".gz"), mp))
        dparts.append((Path(str(_determined_path(sout)) + ".gz"), mp))
    if todo:
        _run_slices(pa, sdir, todo, k, budget, limit, log)
    attackers = set()
    for f in sdir.glob("s*.summary.json"):
        attackers.update(json.loads(f.read_text(encoding="utf-8"))["attack_ips"])
    log(f"\n[{datetime.now():%H:%M:%S}] Merging the {len(parts)} slice analyses ({len(attackers):,} attacking addresses)")
    src_sha = info["sha256"]
    _merge_slices(pa, parts, out, src, src_sha, k, attackers)
    # Payload Analyzer's ".determined" copy is not merged: nothing here reads it, and once the non-attack
    # units are compacted it holds the same units as the analysis (27 GB twice on a large run)
    _determined_path(out).unlink(missing_ok=True)
    mode_file.write_text(json.dumps({"mode": "matched-only", "reason": reason, "slices": k, "compacted": True}),
                         encoding="utf-8")
    log(f"[{datetime.now():%H:%M:%S}] Merged analysis: {out.stat().st_size / 2**30:,.2f} GB")
    shutil.rmtree(sdir, ignore_errors=True)


def _replace_all(path, repl, chunk=1 << 20):
    """Replace every occurrence of each (unique) string, streaming the file; matches across chunk edges included."""
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    keep = max(len(a) for a, _ in repl) - 1
    with open(path, "r", encoding="utf-8", newline="") as fi, open(tmp, "w", encoding="utf-8", newline="") as fo:
        buf = ""
        for part in iter(lambda: fi.read(chunk), ""):
            buf += part
            for a, b in repl:
                buf = buf.replace(a, b)
            fo.write(buf[:-keep] if keep and len(buf) > keep else "" if keep else buf)
            buf = buf[-keep:] if keep and len(buf) > keep else ("" if not keep else buf)
        fo.write(buf)
    os.replace(tmp, path)


NOT_ATTACK = {"not_attack", "undetermined", None}


def _kind(v):
    try:
        ip = ipaddress.ip_address(v)
        return "ip", (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved)
    except ValueError:
        return "host", v.lower() in ("localhost",)


def iocs(analysis_path, out):
    """Findings over the whole analysis, read element by element (plain or .gz, any size). When a report view
    (<analysis>.view.json) is beside it, the HTML report built from that view gets the whole analysis's totals."""
    analysis_path = Path(analysis_path)
    if not analysis_path.is_file() and Path(str(analysis_path) + ".gz").is_file():
        analysis_path = Path(str(analysis_path) + ".gz")
    meta = {}

    def units():
        nonlocal meta
        for key, el in iter_analysis(analysis_path):
            if key == "units":
                yield el
            elif key == "meta":
                meta = el or {}
    src = defaultdict(lambda: {"requests": 0, "categories": set(), "first": None, "last": None, "targets": set()})
    cb = defaultdict(lambda: {"units": 0, "categories": set(), "kind": "", "internal": False})
    tg = defaultdict(lambda: {"requests": 0, "categories": set(), "paths": set()})
    for u in units():
        cat = u.get("effective_category") or (u.get("analysis") or {}).get("category")
        if cat in NOT_ATTACK:
            continue
        for oc in u.get("occurrences", []):
            act, tgt = oc.get("activity") or {}, oc.get("target") or {}
            n = int(act.get("request_count") or 0)
            for ip in act.get("source_ips") or []:
                s = src[ip]
                s["requests"] += n
                s["categories"].add(cat)
                s["targets"].add(tgt.get("site", ""))
                for k, f in (("first", min), ("last", max)):
                    v = act.get("first_seen" if k == "first" else "last_seen")
                    if v:
                        s[k] = v if s[k] is None else f(s[k], v)
            if tgt.get("site"):
                t = tg[tgt["site"]]
                t["requests"] += n
                t["categories"].add(cat)
                t["paths"].add(tgt.get("uri_path", ""))
        art = (u.get("analysis") or {}).get("artifacts") or {}
        for h in art.get("hosts") or []:
            k, internal = _kind(h)
            c = cb[h]
            c["units"] += 1
            c["categories"].add(cat)
            c["kind"], c["internal"] = k, internal
        for url in art.get("urls") or []:
            c = cb[url]
            c["units"] += 1
            c["categories"].add(cat)
            c["kind"] = "url"
    res = {
        "sources": sorted(({"value": k, "requests": v["requests"], "categories": sorted(v["categories"]),
                            "first": v["first"], "last": v["last"], "targets": sorted(v["targets"])}
                           for k, v in src.items()), key=lambda x: (-x["requests"], x["value"])),
        "callbacks": sorted(({"value": k, "kind": v["kind"], "internal": v["internal"], "units": v["units"],
                              "categories": sorted(v["categories"]), **_masked_display(k)} for k, v in cb.items()),
                            key=lambda x: (x["internal"], -x["units"], x["value"])),
        "targets": sorted(({"site": k, "requests": v["requests"], "paths": len(v["paths"]),
                            "categories": sorted(v["categories"])} for k, v in tg.items()),
                          key=lambda x: (-x["requests"], x["site"])),
        "categories": meta.get("effective_category_counts") or meta.get("category_counts"),
    }
    # credentials in the request URLs: full values in credentials.jsonl, masked in findings.json, masked and
    # encoded (decoded on click) in the HTML report
    reqs = _requests_for(analysis_path, {"meta": meta})
    sdb = Path(analysis_path).with_name("stream.db")
    if reqs or sdb.is_file():
        import credentials
        if reqs:
            creds = credentials.scan_requests(reqs)
        else:                                               # a run analysed window by window (no requests file)
            from voyager import network_stream
            creds = network_stream.credentials_found(sdb)
        credentials.write_jsonl(creds, Path(out).with_name("credentials.jsonl"))
        res["credentials"] = credentials.summary(creds, src.keys())
        report = Path(analysis_path).with_name("report.html")
        if report.is_file():
            credentials.inject_report(report, creds, src.keys())
            print(f"Credentials section added to {report}", file=sys.stderr)
    comp = meta.get("compacted")
    report = Path(analysis_path).with_name("report.html")
    vfile = _view_name(analysis_path)
    vmeta = {}
    if vfile.is_file():
        for key, el in iter_analysis(vfile):
            if key == "meta":
                vmeta = (el or {}).get("voyager_view") or {}
    if report.is_file() and (comp or vmeta):
        _report_scope(report, comp["unrelated_units"] if comp else None, vmeta)
    tmp = Path(str(out) + ".tmp")
    tmp.write_text(json.dumps(res, indent=1), encoding="utf-8")
    os.replace(tmp, out)
    print(f"{len(res['sources'])} attack sources, {len(res['callbacks'])} callback artifacts, "
          f"{len(res['targets'])} targeted sites"
          + (f", {len(res['credentials'])} credential(s) in URLs" if "credentials" in res else "") + f" -> {out}",
          file=sys.stderr)


def _masked_display(value):
    """{"display": value with the password of any user:password@ masked} when it has one."""
    import credentials
    out = credentials.USERINFO.sub(lambda m: m.group(0)[:m.start(3) - m.start(0)]
                                   + credentials.mask(credentials.decode(m.group(3), plus=False)) + "@" + m.group(4), value)
    return {"display": out} if out != value else {}


VIEW_START, VIEW_END = "<!--voyager-view-->", "<!--/voyager-view-->"


def _report_scope(report, unrelated=None, vmeta=None):
    """Totals the report could not count itself: the number of 'unrelated actions' of a compacted (merged)
    analysis, and, for a report built from a report view, the whole analysis's payloads, requests, sources,
    sites and time range, with a note on what the tables, timeline and graph cover."""
    import html as _html
    rb = _rb()
    h = Path(report).read_text(encoding="utf-8")
    h = re.sub(re.escape(VIEW_START) + r".*?" + re.escape(VIEW_END), "", h, flags=re.S)
    m = re.search(r'(<script type="application/octet-stream" id="d">)([A-Za-z0-9+/=\s]+)(<)', h)
    if not m:
        return
    model = json.loads(rb.decode_html(h))
    sc = model.setdefault("scope", {})
    if unrelated is not None:
        sc["unrelated"] = unrelated
    note = ""
    if vmeta and not vmeta.get("complete"):
        sc["units"] = {c: vmeta["units"].get(c, 0) for c in rb.ATTACK}
        sc["requests"] = {c: vmeta["requests"].get(c, 0) for c in rb.ATTACK}
        sc["source_ips"] = vmeta["source_ips"]
        sc["source_ip_total"] = len(vmeta["source_ips"])
        sc["sites"] = vmeta["sites"]
        sc["endpoints"], sc["params"] = vmeta["endpoints"], vmeta["params"]
        if vmeta.get("first"):
            sc["first"] = vmeta["first"]
        if vmeta.get("last"):
            sc["last"] = vmeta["last"]
        per = ", ".join(f"{rb.LABELS.get(c, c)} {vmeta['shown_units'].get(c, 0):,} of {n:,}"
                        for c, n in sorted(vmeta["units"].items(), key=lambda x: -x[1]))
        note = (VIEW_START + '<p style="border-left:3px solid #b58900;padding:.4em .8em;margin:.6em 0">'
                f'<b>Payloads described: {vmeta["shown"]:,} of {vmeta["attack_units"]:,}</b> ({_html.escape(per)}). '
                "Payload counts, request counts, source addresses, sites, endpoints, parameters and the time range in "
                "this summary cover all of them. The payload tables, timeline, phases, campaigns and graph cover the "
                "payloads described: for each site, path, parameter and category, payloads spread evenly over the "
                "group plus its longest one, with payloads past probing (enumeration, extraction, exploitation) "
                f"selected first ({vmeta['groups']:,} groups). Every payload is in "
                f"{_html.escape(vmeta.get('full') or 'the full analysis')}.</p>" + VIEW_END)
    h = h[:m.start(2)] + rb.encode(model) + h[m.end(2):]
    if note:
        h = h.replace('<div id="exec"></div>', '<div id="exec"></div>' + note, 1)
    tmp = Path(str(report) + ".tmp")
    tmp.write_text(h, encoding="utf-8")
    os.replace(tmp, report)
    print("Report: " + (f"{unrelated:,} unrelated actions (counted during the merge)" if unrelated is not None else "")
          + ("; " if unrelated is not None and note else "")
          + (f"totals of all {vmeta['attack_units']:,} attack payloads, {vmeta['shown']:,} described" if note else ""),
          file=sys.stderr)


def _requests_for(analysis_path, report):
    """The merged requests an analysis was made from: beside it, or its recorded source."""
    for c in (Path(analysis_path).with_name("requests.jsonl.gz"), Path(analysis_path).with_name("requests.jsonl"),
              Path((report.get("meta") or {}).get("source") or "")):
        if c.name and (c.name.endswith(".jsonl") or c.name.endswith(".jsonl.gz")) and c.is_file():
            return c
    return None


REPORT_UNITS = 20000                 # attack payloads the HTML report and the map describe (VOYAGER_REPORT_UNITS)


def _rb():
    pa = Path(__file__).resolve().parent / "payload_analyzer"
    if str(pa) not in sys.path:
        sys.path.insert(0, str(pa))
    import report_builder
    return report_builder


def _phase_class(item):
    """1 when the report would place the payload past probing (enumeration, extraction, exploitation), else 0."""
    cat, rules, analysis, value = item
    rb = _rb()
    try:
        calls = rb.extract_error_channel(value, expressions=True, include_constants=True) if cat == "sqli" else []
        return 0 if rb.phase_of(cat, rb.lane_of(cat, rules), rules, analysis, value, calls) == "probing" else 1
    except Exception:
        return 1


def _water(ns, budget):
    """Per-group quota q so that sum(min(n, q)) fits the budget; below 1 = the share of groups that keep one."""
    if sum(ns) <= budget:
        return math.inf
    if not ns or budget <= 0:
        return 0.0
    if len(ns) >= budget:
        return budget / len(ns)
    lo, hi = 1, max(ns)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if sum(min(n, mid) for n in ns) <= budget:
            lo = mid
        else:
            hi = mid - 1
    return float(lo)


def _view_name(analysis):
    p = Path(analysis)
    name = p.name[:-3] if p.name.endswith(".gz") else p.name
    stem = name[:-5] if name.endswith(".json") else name
    return p.with_name(stem + ".view.json")


def _full_name(view_path):
    """The full analysis a report view was made from (analysis.json, or analysis.json.gz once compressed)."""
    p = Path(view_path)
    base = p.with_name(p.name.replace(".view.json", ".json"))
    return base if base.is_file() else Path(str(base) + ".gz")


def view(analysis, out=None, budget=None, compress=True, log=None, workers=None):
    """
    The part of an analysis the HTML report and the attack map are built from, so that they fit in memory.

    Analyses up to the budget (VOYAGER_REPORT_UNITS, default 20,000 attack payloads) are kept whole. Larger ones
    keep, for each site + path + parameter + category, payloads spread evenly over the group plus its longest
    one, payloads past probing (enumeration, extraction, exploitation) first: those get up to 60% of the budget.
    When there are more groups than the budget allows, one group in N keeps one payload (chosen by a hash of the
    group). Totals (payloads and requests per category, sources, sites, endpoints, parameters, first/last) are
    counted over the whole analysis and written in the view's meta ("voyager_view"); the findings step puts them
    in the report. The whole analysis is then compressed to <analysis>.gz (compress=False keeps it).
    """
    from array import array
    from collections import Counter
    import gzip
    import zlib
    from concurrent.futures import ProcessPoolExecutor
    log = log or (lambda m: print(m, file=sys.stderr, flush=True))
    src = Path(analysis)
    if not src.is_file() and Path(str(src) + ".gz").is_file():
        src = Path(str(src) + ".gz")
    out = Path(out) if out else _view_name(src)
    budget = int(budget or os.environ.get("VOYAGER_REPORT_UNITS") or REPORT_UNITS)
    attack = set(_rb().ATTACK)
    size = src.stat().st_size
    t0 = time.time()

    # pass 1: totals, groups, and the phase of each attack payload (in worker processes)
    gid_of, gcount, glong, glen, gclass, gkeys = {}, array("I"), array("I"), array("I"), array("b"), []
    unit_gid = array("I")
    cat_units, cat_req, ip_req = Counter(), Counter(), Counter()
    sites, endpoints, params = set(), set(), set()
    first = last = None
    meta = {}
    n_other = 0
    batch, info = [], []
    workers = workers or max(1, min(4, (os.cpu_count() or 2) // 2))
    last_log = time.time()

    def take(classes, info):
        for cls, (key, ln) in zip(classes, info):
            k = key + (cls,)
            g = gid_of.get(k)
            if g is None:
                g = gid_of[k] = len(gkeys)
                gkeys.append(k)
                gcount.append(0)
                glong.append(len(unit_gid))
                glen.append(ln)
                gclass.append(cls)
            if ln > glen[g]:
                glen[g], glong[g] = ln, len(unit_gid)
            gcount[g] += 1
            unit_gid.append(g)

    with ProcessPoolExecutor(workers) as pool:
        pending = None
        for key, el in iter_analysis(src):
            if key == "meta":
                meta = el or {}
                continue
            if key != "units":
                continue
            cat = el.get("effective_category")
            if cat not in attack:
                n_other += 1
                continue
            an = el.get("analysis") or {}
            rules = sorted(an.get("rule_ids") or [])
            value = str(el.get("final_decoded_value") or el.get("url_decoded_value") or "")
            occ = el.get("occurrences") or []
            t = (occ[0].get("target") or {}) if occ else {}
            site, path, param = str(t.get("site") or ""), str(t.get("uri_path") or ""), str(el.get("parameter_name") or "")
            reqs, ips = 0, set()
            for o in occ:
                act = o.get("activity") or {}
                reqs += int(act.get("request_count") or 1)
                ips.update(str(i) for i in act.get("source_ips") or [])
                tg = o.get("target") or {}
                sites.add(str(tg.get("site") or ""))
                endpoints.add((str(tg.get("site") or ""), str(tg.get("uri_path") or "")))
                params.add((str(tg.get("site") or ""), str(tg.get("uri_path") or ""), param))
            for ip in ips:
                ip_req[ip] += reqs
            cat_units[cat] += 1
            cat_req[cat] += reqs
            f, l = el.get("first_seen"), el.get("last_seen")
            if f:
                first = f if first is None else min(first, f)
            if l:
                last = l if last is None else max(last, l)
            batch.append((cat, rules, {"artifacts": an.get("artifacts") or {},
                                       "shell_segments": an.get("shell_segments") or []}, value))
            info.append(((site, path, param, cat), len(value)))
            if len(batch) >= 20000:
                if pending:
                    take(list(pending[0]), pending[1])
                pending = (pool.map(_phase_class, batch, chunksize=500), info)
                batch, info = [], []
            if time.time() - last_log > 30:
                last_log = time.time()
                log(f"[{datetime.now():%H:%M:%S}] Report view, pass 1/2: {len(unit_gid) + len(batch):,} attack payloads read")
        if pending:
            take(list(pending[0]), pending[1])
        if batch:
            take(list(pool.map(_phase_class, batch, chunksize=500)), info)
    total = len(unit_gid)
    ns = {c: [gcount[g] for g in range(len(gkeys)) if gclass[g] == c] for c in (0, 1)}
    q1 = _water(ns[1], int(budget * 0.6))
    used1 = sum(min(n, q1) for n in ns[1]) if q1 >= 1 else q1 * len(ns[1])
    q0 = _water(ns[0], budget - int(used1))
    quota = {0: q0, 1: q1}
    log(f"[{datetime.now():%H:%M:%S}] Report view: {total:,} attack payloads in {len(gkeys):,} groups "
        f"({len(ns[1]):,} past probing); keeping up to {budget:,}")

    # pass 2: write the payloads kept
    seen = array("I", bytes(4 * len(gkeys)))
    pick = lambda g: zlib.crc32("\t".join(map(str, gkeys[g])).encode("utf-8")) / 2**32
    kept = Counter()
    tmp = Path(str(out) + ".tmp")
    i = 0
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write("{\n  \"units\": [\n")
        n_w = 0
        for key, el in iter_analysis(src):
            if key != "units":
                continue
            if el.get("effective_category") in attack:
                g = unit_gid[i]
                j, n, q = seen[g], gcount[g], quota[gclass[g]]
                seen[g] += 1
                longest = glong[g] == i
                i += 1
                if q >= n:
                    keep = True
                elif q >= 1:
                    keep = longest or (j + 1) * q // n > j * q // n
                else:
                    keep = longest and pick(g) < q
                if not keep:
                    continue
                kept[el["effective_category"]] += 1
            fh.write((",\n" if n_w else "") + "    " + json.dumps(el, ensure_ascii=False))
            n_w += 1
            if time.time() - last_log > 30:
                last_log = time.time()
                log(f"[{datetime.now():%H:%M:%S}] Report view, pass 2/2: {i:,} of {total:,} attack payloads, "
                    f"{sum(kept.values()):,} kept")
        vmeta = dict(meta)
        vmeta["voyager_view"] = {
            "full": src.name + ("" if src.name.endswith(".gz") or not compress else ".gz"),
            "budget": budget, "attack_units": total, "shown": sum(kept.values()), "groups": len(gkeys),
            "units": dict(cat_units), "requests": dict(cat_req), "shown_units": dict(kept),
            "source_ips": sorted(([ip, n] for ip, n in ip_req.items()), key=lambda x: (-x[1], x[0])),
            "sites": sorted(sites), "endpoints": len(endpoints), "params": len(params),
            "first": first or "", "last": last or "", "complete": sum(kept.values()) == total,
        }
        fh.write("\n  ],\n  \"series\": [],\n  \"unmatched\": [],\n  \"meta\": " + json.dumps(vmeta, ensure_ascii=False) + "\n}\n")
    os.replace(tmp, out)
    log(f"[{datetime.now():%H:%M:%S}] Report view: {sum(kept.values()):,} of {total:,} attack payloads"
        + (" (all)" if sum(kept.values()) == total else "") + f", {n_other:,} other units -> {out}")
    if compress and not src.name.endswith(".gz"):
        gz = Path(str(src) + ".gz")
        tmpz = Path(str(gz) + ".tmp")
        log(f"[{datetime.now():%H:%M:%S}] Compressing the full analysis ({size / 2**30:,.2f} GB) to {gz.name}")
        with open(src, "rb") as fi, gzip.open(tmpz, "wb", compresslevel=1) as fo:
            done = 0
            for chunk in iter(lambda: fi.read(1 << 24), b""):
                fo.write(chunk)
                done += len(chunk)
                if time.time() - last_log > 30:
                    last_log = time.time()
                    log(f"[{datetime.now():%H:%M:%S}] Compressing: {done / max(size, 1) * 100:.0f}%")
        os.replace(tmpz, gz)
        src.unlink()
        log(f"[{datetime.now():%H:%M:%S}] {gz.name}: {gz.stat().st_size / 2**30:,.2f} GB")
    plain = src.parent / "requests.jsonl"
    if compress and plain.is_file() and not (src.parent / "requests.jsonl.gz").exists():
        compress_requests(plain, log)                           # a run merged before requests were compressed
    log(f"Report view done in {(time.time() - t0) / 60:,.1f} min")
    return out


def _net(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    return str(ipaddress.ip_network(f"{a}/{24 if a.version == 4 else 48}", strict=False))


def stats(analysis, top=15, log=None):
    """What an analysis is made of, read element by element (any size): units by category with their bytes,
    occurrences and requests, how occurrences spread over units, and where the attack units are."""
    from collections import Counter
    log = log or (lambda m: print(m, flush=True))
    pa = Path(__file__).resolve().parent / "payload_analyzer"
    attack = _attack_cats(pa)
    if not Path(analysis).is_file() and Path(str(analysis) + ".gz").is_file():
        analysis = str(analysis) + ".gz"
    size = Path(analysis).stat().st_size
    cat_n, cat_b, cat_occ, cat_req = Counter(), Counter(), Counter(), Counter()
    occ_hist, site, route, ips, payload_len = Counter(), Counter(), Counter(), Counter(), Counter()
    ip_units, net_units, ips_per_occ, na_req = Counter(), Counter(), Counter(), 0
    series_n = series_b = units = 0
    t0 = last = time.time()
    read = 0
    for key, el in iter_analysis(analysis):
        if key == "series":
            series_n += 1
            series_b += len(json.dumps(el))
            continue
        if key != "units":
            continue
        units += 1
        b = len(json.dumps(el))
        read += b
        cat = el.get("effective_category")
        occ = el.get("occurrences") or []
        cat_n[cat] += 1
        cat_b[cat] += b
        cat_occ[cat] += len(occ)
        req = sum(int((o.get("activity") or {}).get("request_count") or 1) for o in occ)
        cat_req[cat] += req
        if cat in attack:
            n = len(occ)
            occ_hist["1" if n <= 1 else "2-10" if n <= 10 else "11-100" if n <= 100 else "101-1000" if n <= 1000 else ">1000"] += 1
            t = (occ[0].get("target") or {}) if occ else {}
            site[t.get("site", "?")] += 1
            route[f"{t.get('site', '?')}{t.get('uri_path', '')}  [{el.get('parameter_name', '')}]"] += 1
            seen, nets = set(), set()
            for o in occ:
                act = o.get("activity") or {}
                src_ips = act.get("source_ips") or []
                n_req = int(act.get("request_count") or 1)
                na_req += n_req
                ips_per_occ["1" if len(src_ips) <= 1 else "2-5" if len(src_ips) <= 5 else "6-20" if len(src_ips) <= 20 else ">20"] += 1
                for ip in src_ips:
                    ips[ip] += n_req / len(src_ips)          # a group's requests shared among its addresses
                    seen.add(ip)
                    nets.add(_net(ip))
            for ip in seen:
                ip_units[ip] += 1
            for nt in nets:
                net_units[nt] += 1
            v = str(el.get("final_decoded_value") or el.get("url_decoded_value") or "")
            payload_len["<20" if len(v) < 20 else "20-99" if len(v) < 100 else "100-999" if len(v) < 1000 else ">=1000"] += 1
        if time.time() - last > 30:
            last = time.time()
            log(f"[{datetime.now():%H:%M:%S}] read {units:,} units, about {read / max(size, 1) * 100:.0f}% of the file")
    gb = lambda b: f"{b / 2**30:,.2f} GB"
    log(f"\n{analysis}: {gb(size)}, {units:,} units, {series_n:,} series ({gb(series_b)}), read in {(time.time() - t0) / 60:,.1f} min\n")
    log(f"{'CATEGORY':<16}{'UNITS':>14}{'SIZE':>12}{'OCCURRENCES':>15}{'REQUESTS':>16}")
    for c, n in cat_n.most_common():
        log(f"{str(c):<16}{n:>14,}{gb(cat_b[c]):>12}{cat_occ[c]:>15,}{cat_req[c]:>16,}{'   attack' if c in attack else ''}")
    na = sum(n for c, n in cat_n.items() if c in attack)
    log(f"\nAttack units by occurrences (request groups holding the payload): "
        + ", ".join(f"{k}: {occ_hist[k]:,}" for k in ("1", "2-10", "11-100", "101-1000", ">1000") if occ_hist[k]))
    log("Attack payload length: " + ", ".join(f"{k}: {payload_len[k]:,}" for k in ("<20", "20-99", "100-999", ">=1000") if payload_len[k]))
    log("Addresses per request group (attack): " + ", ".join(f"{k}: {ips_per_occ[k]:,}" for k in ("1", "2-5", "6-20", ">20") if ips_per_occ[k])
        + "  (Splunk groups requests by site + path + query; a group lists every address that sent it)")
    for title, c in (("sites", site), ("site + path [parameter]", route)):
        log(f"\nTop {top} {title} of the {na:,} attack units:")
        for k, n in c.most_common(top):
            log(f"  {n:>12,}  {k}")
    log(f"\nTop {top} source networks (/24, /48 for IPv6) by attack units, of {len(net_units):,} networks:")
    for k, n in net_units.most_common(top):
        log(f"  {n:>12,}  {n / max(na, 1) * 100:5.1f}%  {k}")
    log(f"\nTop {top} source addresses, of {len(ips):,}  (attack units holding the address; requests = each group's "
        f"{na_req:,} attack requests shared equally among its addresses):")
    log(f"  {'UNITS':>12}  {'REQUESTS':>12}  ADDRESS")
    for k, n in ip_units.most_common(top):
        log(f"  {n:>12,}  {round(ips[k]):>12,}  {k}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("merge")
    m.add_argument("export_dir")
    m.add_argument("-o", "--output", required=True)
    an = sub.add_parser("analyse", help="run Payload Analyzer on merged requests without loading everything at once")
    an.add_argument("requests")
    an.add_argument("-o", "--output", required=True)
    an.add_argument("--low-memory", action="store_true",
                    help="matched parameters only: much less memory, same attack findings, series only over them")
    i = sub.add_parser("iocs")
    i.add_argument("analysis")
    i.add_argument("-o", "--output", required=True)
    v = sub.add_parser("view", help="the part of an analysis the HTML report and the attack map are built from")
    v.add_argument("analysis")
    v.add_argument("-o", "--output")
    v.add_argument("--budget", type=int, help=f"attack payloads kept (default VOYAGER_REPORT_UNITS or {REPORT_UNITS:,})")
    v.add_argument("--keep-plain", action="store_true", help="do not compress the full analysis afterwards")
    cz = sub.add_parser("compress", help="requests.jsonl -> requests.jsonl.gz (what every step reads since 2026-12-01)")
    cz.add_argument("requests")
    st = sub.add_parser("stats", help="what an analysis is made of (reads it element by element, any size)")
    st.add_argument("analysis")
    st.add_argument("--top", type=int, default=15)
    sm = sub.add_parser("stream", help="pull newest first and analyse each window as it comes (no export kept)")
    sm.add_argument("run_dir")
    sm.add_argument("--query", required=True, help="the SPL, or @file")
    sm.add_argument("--earliest", required=True)
    sm.add_argument("--latest", default="now")
    sm.add_argument("--chunk")
    sm.add_argument("--base")
    sm.add_argument("--locale")
    sm.add_argument("--app")
    sm.add_argument("--max-jobs", type=int, default=2)
    sm.add_argument("--quota-mb", type=int, default=0)
    sm.add_argument("--poll", type=float, default=15)
    rf = sub.add_parser("refresh", help="rebuild a window-by-window run's analysis from its stream.db")
    rf.add_argument("run_dir")
    q = sub.add_parser("query", help="print the SPL for a base search")
    q.add_argument("base")
    q.add_argument("--extract", default="")
    for f in FIELDS:
        q.add_argument(f"--{f.replace('_', '-')}", dest=f, default=f)
    for f, dflt in SIZE_FIELDS.items():
        q.add_argument(f"--{f.replace('_', '-')}", dest=f, default=dflt,
                       help=f"size fields, first present wins (default {dflt}; '-' = none)")
    a = ap.parse_args()
    if a.cmd == "merge":
        merge(a.export_dir, a.output)
    elif a.cmd == "analyse":
        analyse(a.requests, a.output, a.low_memory)
    elif a.cmd == "iocs":
        iocs(a.analysis, a.output)
    elif a.cmd == "stats":
        stats(a.analysis, a.top)
    elif a.cmd == "compress":
        compress_requests(a.requests)
    elif a.cmd == "view":
        view(a.analysis, a.output, a.budget, not a.keep_plain)
    elif a.cmd in ("stream", "refresh"):
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from voyager import network_stream
        if a.cmd == "refresh":
            network_stream.refresh(a.run_dir)
            return
        query = Path(a.query[1:]).read_text(encoding="utf-8") if a.query.startswith("@") else a.query
        sys.exit(network_stream.stream(a.run_dir, query, a.earliest, a.latest, a.chunk, base=a.base, locale=a.locale,
                                       app=a.app, max_jobs=a.max_jobs, quota_mb=a.quota_mb, poll=a.poll))
    else:
        print(build_query(a.base, a.extract, {f: getattr(a, f) for f in (*FIELDS, *SIZE_FIELDS)}))


if __name__ == "__main__":
    main()
