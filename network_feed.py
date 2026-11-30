"""Bridge between the Splunk exporter and Payload Analyzer.

  build_query(...)                         SPL: your base search + optional extraction + the request aggregation
  python network_feed.py merge EXPORT_DIR -o requests.jsonl
        merges the per-window results of an export run into one line per (site, uri_path, uri_query):
        counts summed, first/last time kept, sources/statuses/actions united, times written in UTC
  python network_feed.py analyse requests.jsonl -o analysis.json
        Payload Analyzer in two stages (decode to a JSON Lines intermediate, then analyse it as a stream):
        the same result as its `pipeline` command, which loads its whole intermediate into memory at once
        and runs out of memory on large web logs
  python network_feed.py iocs analysis.json -o findings.json
        attack sources, callback hosts/URLs and targets from Payload Analyzer's output, ranked by requests
"""
import argparse
import glob
import ipaddress
import json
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


def _write_groups(fh, groups):
    for (site, path, query), g in sorted(groups.items()):
        row = {"site": site, "uri_path": path, "uri_query": query, "count": g["count"],
               "et": _utc(g["et"]), "lt": _utc(g["lt"]), "src": sorted(g["src"]),
               "status": sorted(g["status"]), "action": sorted(g["action"])}
        if g["req_n"]:
            row.update(req_bytes=int(g["req_bytes"]), req_n=int(g["req_n"]))
        if g["resp_n"]:
            row.update(resp_bytes=int(g["resp_bytes"]), resp_n=int(g["resp_n"]), resp_max=int(g["resp_max"] or 0))
        fh.write(json.dumps(row, ensure_ascii=False) + "\n")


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
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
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
                with open(tmp, "wb") as fh:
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
    log(f"{rows:,} rows from the export windows -> {n_groups:,} request groups in {out} "
        f"({out.stat().st_size / 1e9:,.2f} GB, {(time.time() - t0) / 60:,.1f} min)")


PROGRESS = re.compile(r"^\[(\w+)\] (records|analysed|buckets)=([\d,]+)(?:/([\d,]+))?(.*)$")
DONE_PARAMS = re.compile(r"^\[Done\] .*?parameters=([\d,]+)")


class _Progress:
    """Payload Analyzer's counters ("[Analyze] records=N units=M" every 1,000 records, "analysed=x/y",
    "buckets=x/y"): one line every `every` seconds, with the time, the share of the total, the rate and the time
    left. The total of "records" is the parameter count the assessor reported. Other lines pass unchanged."""

    def __init__(self, totals=None, every=30, out=None, clock=None):
        import time
        self.totals, self.every, self.out = dict(totals or {}), every, out or sys.stderr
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
            self.out.write(raw)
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
        text = (f"[{datetime.now():%H:%M:%S}] [{stage}] {field}={n:,}" + (f"/{total:,}" if total and not m.group(4) else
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
    rc = p.wait()
    if state["killed"]:
        print(f"\n[{datetime.now():%H:%M:%S}] Stopped: it was using {state['peak'] / 2**30:,.1f} GB, past the limit of "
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


def _analyse_once(pa, src, out, mode, limit):
    """Assessor + analyzer on one requests file; the source fields then point at it. (rc, out of memory)"""
    import hashlib
    res = out.with_name(".resolutions-" + out.stem + ".jsonl.pax")      # keyed container, like the pipeline's own
    try:
        assess = [sys.executable, "-I", str(pa / "payload_assessor.py"), str(src), "-o", str(res), "--format", "jsonl"]
        if mode == "full":
            assess.append("--include-unmatched")
        progress = _Progress()
        rc, oom = _run_tee(assess, progress, limit)
        if rc == 0:
            rc, oom = _run_tee([sys.executable, "-I", str(pa / "payload_analyzer.py"), str(res), "-o", str(out)],
                               _Progress(progress.totals), limit)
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
        repl = [(json.dumps(str(res)), json.dumps(str(src))), (json.dumps(old_sha.hexdigest()), json.dumps(_sha256(src)))]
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


SUM_META = ("units_total", "units_emitted", "errors_total", "excluded_units", "excluded_requests")


def _merge_slices(parts, dest, src, src_sha, slices):
    """Analyses of slices (each a whole set of sites + paths) -> one analysis, written without holding it all:
    units and series are copied slice by slice; counts are added; line numbers point at the whole file."""
    from array import array
    meta, unmatched = None, []
    tmp_u, tmp_s = Path(str(dest) + ".units.tmp"), Path(str(dest) + ".series.tmp")
    n_u = n_s = 0
    with open(tmp_u, "w", encoding="utf-8") as fu, open(tmp_s, "w", encoding="utf-8") as fs:
        for part, map_file in parts:
            r = json.loads(Path(part).read_text(encoding="utf-8"))
            lines = array("I")
            lines.frombytes(Path(map_file).read_bytes())
            for key, fh in (("units", fu), ("series", fs)):
                for item in r.get(key) or []:
                    _remap_lines(item, lines)
                    if key == "units":
                        fh.write(("," if n_u else "") + json.dumps(item, ensure_ascii=False))
                        n_u += 1
                    else:
                        fh.write(("," if n_s else "") + json.dumps(item, ensure_ascii=False))
                        n_s += 1
            unmatched += r.get("unmatched") or []
            m = r.get("meta") or {}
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
            del r
    meta = meta or {}
    meta.update(source=str(src), source_sha256=src_sha, source_container_sha256=None, slices=slices)
    tmp = Path(str(dest) + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write('{"meta": ' + json.dumps(meta, ensure_ascii=False) + ', "series": [')
        with open(tmp_s, encoding="utf-8") as f:
            shutil.copyfileobj(f, fh, 1 << 20)
        fh.write('], "units": [')
        with open(tmp_u, encoding="utf-8") as f:
            shutil.copyfileobj(f, fh, 1 << 20)
        fh.write('], "unmatched": ' + json.dumps(unmatched) + "}")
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
        with open(src, encoding="utf-8") as fh:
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
    mode_file = out.with_name(out.stem + ".mode.json")
    size = src.stat().st_size
    budget, limit = memory_plan()
    gb = lambda b: f"{b / 2**30:,.1f} GB"
    full_fits = size * FULL_FACTOR <= budget
    log(f"Memory plan: {size / 2**20:,.0f} MB of requests; budget {gb(budget)}, stop at {gb(limit)}"
        + ("" if low_memory or full_fits else f"; with every parameter it would need about {gb(size * FULL_FACTOR)}: "
           "matched parameters only"))
    reason = "low-memory option" if low_memory else "" if full_fits else "too large for memory with every parameter"
    if not low_memory and full_fits:
        rc, oom = _analyse_once(pa, src, out, "full", limit)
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
        rc, oom = _analyse_once(pa, src, out, "matched-only", limit)
        if rc != 0:
            if oom:
                log("Out of memory with matched parameters only too. Set VOYAGER_ANALYSIS_MEMORY_GB lower to analyse "
                    "in more, smaller slices.")
            raise SystemExit(rc)
        mode_file.write_text(json.dumps({"mode": "matched-only", "reason": reason}), encoding="utf-8")
        return
    sdir = out.with_name(".slices-" + out.stem)
    shutil.rmtree(sdir, ignore_errors=True)
    sdir.mkdir()
    try:
        log(f"Splitting the requests into {k} slices by site and path (about {gb(size / k * MATCHED_FACTOR)} of memory each)")
        counts, sizes = _split_requests(src, sdir, k, log)
        parts, dparts = [], []
        for i in range(k):
            if not counts[i]:
                (sdir / f"s{i:04d}.jsonl").unlink()
                continue
            log(f"\n[{datetime.now():%H:%M:%S}] == Slice {i + 1}/{k}: {counts[i]:,} requests ({sizes[i] / 2**20:,.0f} MB)")
            sout = sdir / f"s{i:04d}.analysis.json"
            rc, oom = _analyse_once(pa, sdir / f"s{i:04d}.jsonl", sout, "matched-only", limit)
            if rc != 0:
                if oom:
                    log(f"Slice {i + 1} ran out of memory: its sites and paths need more than {gb(limit)}. "
                        f"Set VOYAGER_ANALYSIS_MEMORY_GB lower for more, smaller slices (one site and path can't be split).")
                raise SystemExit(rc)
            (sdir / f"s{i:04d}.jsonl").unlink()
            parts.append((sout, sdir / f"s{i:04d}.map"))
            dparts.append((_determined_path(sout), sdir / f"s{i:04d}.map"))
        log(f"\n[{datetime.now():%H:%M:%S}] Merging the {len(parts)} slice analyses")
        src_sha = _sha256(src)
        _merge_slices(parts, out, src, src_sha, k)
        if all(Path(p).is_file() for p, _ in dparts):
            _merge_slices(dparts, _determined_path(out), src, src_sha, k)
        mode_file.write_text(json.dumps({"mode": "matched-only", "reason": reason, "slices": k}), encoding="utf-8")
    finally:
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
    d = json.loads(Path(analysis_path).read_text(encoding="utf-8"))
    src = defaultdict(lambda: {"requests": 0, "categories": set(), "first": None, "last": None, "targets": set()})
    cb = defaultdict(lambda: {"units": 0, "categories": set(), "kind": "", "internal": False})
    tg = defaultdict(lambda: {"requests": 0, "categories": set(), "paths": set()})
    for u in d.get("units", []):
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
        "categories": (d.get("meta") or {}).get("effective_category_counts") or (d.get("meta") or {}).get("category_counts"),
    }
    # credentials in the request URLs: full values in credentials.jsonl, masked in findings.json, masked and
    # encoded (decoded on click) in the HTML report
    reqs = _requests_for(analysis_path, d)
    if reqs:
        import credentials
        creds = credentials.scan_requests(reqs)
        credentials.write_jsonl(creds, Path(out).with_name("credentials.jsonl"))
        res["credentials"] = credentials.summary(creds, src.keys())
        report = Path(analysis_path).with_name("report.html")
        if report.is_file():
            credentials.inject_report(report, creds, src.keys())
            print(f"Credentials section added to {report}", file=sys.stderr)
    Path(out).write_text(json.dumps(res, indent=1), encoding="utf-8")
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


def _requests_for(analysis_path, report):
    """The merged requests an analysis was made from: beside it, or its recorded source."""
    for c in (Path(analysis_path).with_name("requests.jsonl"), Path((report.get("meta") or {}).get("source") or "")):
        if c.name and c.suffix == ".jsonl" and c.is_file():
            return c
    return None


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
    else:
        print(build_query(a.base, a.extract, {f: getattr(a, f) for f in (*FIELDS, *SIZE_FIELDS)}))


if __name__ == "__main__":
    main()
