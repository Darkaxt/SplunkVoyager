"""Merging the per-window results of an export into one line per (site, uri_path, uri_query), in on-disk
buckets so memory stays bounded however large the export is; requests.jsonl and its info."""
import json
import os
import time
import shutil
import sys
from datetime import datetime
from pathlib import Path

from voyager import voyager_settings
from voyager.network.query import SIZE_SUMS, _epoch, _list, _num, _utc


MERGE_BUCKET_ROWS = int(voyager_settings.env("VOYAGER_MERGE_BUCKET_ROWS"))       # export rows per on-disk bucket when merging; bounds each worker's memory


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
    from voyager import exportfiles
    import time
    from concurrent.futures import ProcessPoolExecutor
    log = log or (lambda m: print(m, file=sys.stderr, flush=True))
    files = exportfiles.parts(export_dir, "jsonl")
    owner = os.environ.get("VOYAGER_REBUILD_RUN_OWNER", "")
    if owner:
        if len(owner) != 32 or any(c not in "0123456789abcdef" for c in owner):
            raise ValueError("Invalid rebuild merge owner")
        manifest = json.loads((Path(export_dir) / "manifest.json").read_text(encoding="utf-8"))
        expected_parts = {f"part-{w['n']:04d}.jsonl" for w in manifest["windows"] if w.get("records")}
        files = [f for f in files if f.name in expected_parts]
        if {f.name for f in files} != expected_parts:
            raise RuntimeError("The rebuilt export is missing completed parts")
    if not files and not owner:
        raise SystemExit(f"No part files (part-*.jsonl, part-*.jsonl.zip or export.zip) in {export_dir}")
    out = Path(out)
    tmp = out.with_name(f"{out.stem}.rebuild-{owner}{out.suffix}.tmp") if owner else Path(str(out) + ".tmp")
    expected = _expected_rows(export_dir, files)
    nb = max(1, -(-expected // bucket_rows))
    from voyager import memguard
    workers = memguard.pool_workers(workers, per_worker_mb=512, max_workers=4, cpu_divisor=1)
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
        bdir = out.with_name(out.name + (f".buckets-rebuild-{owner}" if owner else ".buckets"))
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
            with memguard.track_children(), ProcessPoolExecutor(
                max_workers=workers, mp_context=multiprocessing.get_context("spawn")
            ) as ex:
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
