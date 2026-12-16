"""Running Payload Analyzer on requests.jsonl: the memory budget, the analyser child processes and their
progress, and the slices a large file is split into (analyse)."""
import json
import math
import os
import re
import time
import shutil
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

from voyager import progress
from voyager import vendored
from voyager import voyager_settings
from voyager.network.merge import requests_info
from voyager.network.report import (_attack_cats, _open_text, _remap_lines, _replace_all, _view_name, iter_analysis)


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
    env = voyager_settings.env("VOYAGER_ANALYSIS_MEMORY_GB")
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
        paxio = vendored.module("paxio")
        with paxio.open_binary_in(res) as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                old_sha.update(chunk)
        tgt, tgt_sha = as_src or (src, _sha256(src))     # as_src: (the .gz it was decompressed from, its sha256)
        repl = [(json.dumps(str(res)), json.dumps(str(tgt))), (json.dumps(old_sha.hexdigest()), json.dumps(tgt_sha))]
        _replace_all(out, repl)
        determined = _determined_path(out)
        if determined.is_file():
            _replace_all(determined, repl)
        return 0, False
    finally:
        res.unlink(missing_ok=True)


def _determined_path(out):
    stem = out.name.split(".")[0]
    return out.with_name(stem + ".determined" + out.name[len(stem):])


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
    from collections import Counter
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
    wmax = int(voyager_settings.env("VOYAGER_ANALYSIS_WORKERS") or max(1, min(6, cores // 2)))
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
    while running or (queue and not failed):        # a failure starts nothing new; the running ones finish
        progress.stage("Payload analysis: slices", len(todo) - len(queue) - len(running), len(todo))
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
    log = lambda m: print(m, file=sys.stderr, flush=True)
    pa = vendored.PA
    src, out = Path(requests_path).resolve(), Path(out).resolve()
    if not src.is_file():                                       # merged before / after requests were compressed
        alt = Path(str(src)[:-3]) if src.name.endswith(".gz") else Path(str(src) + ".gz")
        src = alt if alt.is_file() else src
    mode_file = out.with_name(out.stem + ".mode.json")
    slice_owner = os.environ.get("VOYAGER_REBUILD_RUN_OWNER", "")
    if slice_owner and not (len(slice_owner) == 32 and all(c in "0123456789abcdef" for c in slice_owner)):
        raise ValueError("Invalid rebuild analysis owner")
    resolution_pattern = f".resolutions-{out.stem}.jsonl.pax" if slice_owner else f".resolutions-{out.stem}*.pax"
    for f in out.parent.glob(resolution_pattern):
        f.unlink(missing_ok=True)                               # intermediate of an earlier run that was killed
    for f in (Path(str(out) + ".gz"), _view_name(out), out.with_name("attack.db")):
        f.unlink(missing_ok=True)                               # results of an earlier analysis
    info = requests_info(src)
    size = info["bytes"]                                        # uncompressed: what Payload Analyzer reads
    budget, limit = memory_plan()
    progress.stage("Payload analysis: planning memory")

    def once(mode):
        """Whole-file analysis; a .gz is decompressed beside the output for it and removed afterwards."""
        progress.stage("Payload analysis: whole file")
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
    sdir = out.with_name(".slices-" + out.stem + (f"-rebuild-{slice_owner}" if slice_owner else ""))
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
        progress.stage("Payload analysis: splitting the requests into slices")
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
    progress.stage("Payload analysis: merging the slices")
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
