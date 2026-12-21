"""Reading an analysis (streamed, whatever its size) and what is built from it: the view the HTML report and
the attack map use, the findings (iocs) and the statistics."""
import ipaddress
import json
import math
import os
import re
import time
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

from voyager import progress
from voyager import vendored
from voyager import voyager_settings
from voyager.network.merge import compress_requests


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
    return set(vendored.module("report_builder").ATTACK)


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
    """Findings over the whole analysis, read element by element (plain or .gz, any size), written to the findings
    folder out (findings_store's layout). An out ending in .json (a Release 4 job's stored command) means the
    findings folder beside it. When a report view (<analysis>.view.json) is beside it, the HTML report built from
    that view gets the whole analysis's totals."""
    progress.stage("Findings and credentials")
    from voyager import findings_store
    analysis_path = Path(analysis_path)
    out = Path(out)
    if out.suffix == ".json":
        out = out.with_name(findings_store.FOLDER)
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
        from voyager import credentials
        if reqs:
            creds = credentials.scan_requests(reqs)
        else:                                               # a run analysed window by window (no requests file)
            from voyager import network_stream
            creds = network_stream.credentials_found(sdb)
        credentials.write_jsonl(creds, out.with_name("credentials.jsonl"))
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
    findings_store.write(out, res)
    stale = out.with_name(findings_store.LEGACY)              # a Release 4 file the re-analysis replaces
    if stale.is_file():
        stale.unlink()
    print(f"{len(res['sources'])} attack sources, {len(res['callbacks'])} callback artifacts, "
          f"{len(res['targets'])} targeted sites"
          + (f", {len(res['credentials'])} credential(s) in URLs" if "credentials" in res else "") + f" -> {out}",
          file=sys.stderr)


def _masked_display(value):
    """{"display": value with the password of any user:password@ masked} when it has one."""
    from voyager import credentials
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
    return vendored.module("report_builder")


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
    progress.stage("Report view")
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
    budget = int(budget or voyager_settings.env("VOYAGER_REPORT_UNITS") or REPORT_UNITS)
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
    from voyager import memguard
    workers = memguard.pool_workers(workers, per_worker_mb=512, max_workers=4, cpu_divisor=2)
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

    with memguard.track_children(), ProcessPoolExecutor(workers) as pool:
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
    pa = vendored.PA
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
