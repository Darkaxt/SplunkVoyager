"""Pure-Python HTTP log matcher: applies Payload Analyzer's network analysis logic directly against HTTP events
stored in an investigation's mapper.db (anom_hit, kind_ex, sample_ev) and merges with any dedicated network/*/attack.db
runs so the Workspace can inspect HTTP attacks, stages, targets, and source IPs in one place.
"""
import hashlib
import json
import re
import sqlite3
from pathlib import Path
from urllib.parse import urlsplit

from voyager import families, vendored

DEPTH = 4
READS_FAMILIES = {
    "http": ("uri", "query", "host", "client_ip", "status", "method"),
}
STAGE_RANK = {"exploitation": 0, "extraction": 1, "enumeration": 2, "probing": 3}
STAGE_SEV = {"exploitation": "high", "extraction": "high", "enumeration": "medium", "probing": "low"}
_REQ_LINE = re.compile(
    r'\b(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|PROPFIND|TRACE)\s+(\S+)\s+HTTP/\d(?:\.\d+)?'
)
_HTTP_HINTS = ("http/", "get ", "post ", "put ", "delete ", "head ", "patch ", "uri=", "url=", "cs_uri",
               "request_uri", "uri_path", "uri_query", "|get|", "|post|", "\tget\t", "\tpost\t")


def _extract_http(raw, host_fallback=""):
    """Extract (site, uri_path, uri_query, client_ip, status, method) from a raw log event, or None."""
    s = str(raw or "")
    if not s:
        return None
    low = s.lower()
    if not any(h in low for h in _HTTP_HINTS):
        return None

    fam, got = families.read({"_raw": s})
    got = got or {}
    uri = ""
    query = ""
    site = ""
    client_ip = ""
    status = ""
    method = ""

    if fam is not None and fam.name == "http":
        uri = str(got.get("uri") or "").strip()
        query = str(got.get("query") or "").strip()
        site = str(got.get("host") or host_fallback or "").strip()
        client_ip = str(got.get("client_ip") or "").strip()
        status = str(got.get("status") or "").strip()
        method = str(got.get("method") or "").strip()
    else:
        m = _REQ_LINE.search(s)
        if not m:
            return None
        method, full_uri = m.group(1), m.group(2)
        uri, _, query = full_uri.partition("?")
        site = str(host_fallback or "").strip()

    if not uri and not query:
        return None

    # Handle full URLs in uri (e.g. proxy logs: http://host/path?q=1)
    if "://" in uri:
        try:
            sp = urlsplit(uri)
            if sp.hostname and not site:
                site = sp.hostname
            uri = sp.path or "/"
            if sp.query and not query:
                query = sp.query
        except ValueError:
            pass
    elif "?" in uri and not query:
        uri, _, query = uri.partition("?")

    if not uri:
        uri = "/"
    if not site:
        site = "(unknown host)"
    return site, uri, query, client_ip, status, method


def _iter_mapper_http_events(ed, errors=None):
    """Stream (source_label, t, host, raw) from mapper.db tables without silent scan caps."""
    from voyager import mapper_store
    from voyager.analyzers.incident import coverage
    p = mapper_store.path(ed)
    if not p.is_file():
        return
    con = None
    try:
        con = sqlite3.connect(f"file:{Path(p).as_posix()}?mode=ro", uri=True)
        have = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        with coverage.DiskBackedDedup() as seen:
            # 1. anom_hit has explicit idx, st, host, t, raw (highest-signal events first)
            if "anom_hit" in have:
                cur = con.execute("SELECT idx, st, min(t), host, raw FROM anom_hit GROUP BY h ORDER BY 3")
                for idx, st, t, host, raw in cur:
                    if not raw:
                        continue
                    if not seen.add_bytes(raw.encode("utf-8", "replace")):
                        continue
                    src = " · ".join(x for x in (idx, st) if x) or "http"
                    yield src, t, host or "", raw

            # 2. kind_ex + kind_fam joined with sample_ev (covers hourly representative HTTP events)
            if {"sample_ev", "kind_ex"}.issubset(have):
                q = "SELECT DISTINCT k.run, e.t, e.raw FROM kind_ex k JOIN sample_ev e ON e.id = k.ev ORDER BY e.t"
                for run, t, raw in con.execute(q):
                    if not raw:
                        continue
                    if not seen.add_bytes(raw.encode("utf-8", "replace")):
                        continue
                    yield _run_source(run), t, "", raw

            # 3. Remaining sample_ev rows
            if "sample_ev" in have:
                for t, raw in con.execute("SELECT t, raw FROM sample_ev ORDER BY t"):
                    if not raw:
                        continue
                    if not seen.add_bytes(raw.encode("utf-8", "replace")):
                        continue
                    yield "mapped logs", t, "", raw
    except sqlite3.Error as exc:
        if errors is not None:
            errors.append(f"mapper.db read failed ({type(exc).__name__})")
        return
    finally:
        if con is not None:
            con.close()


def _run_source(run):
    """Turn a mapper.db run path like groups/g01/raw/web__access into 'web · access'."""
    s = str(run or "").strip()
    if "/raw/" in s:
        tail = s.split("/raw/", 1)[1]
        if "__" in tail:
            a, b = tail.split("__", 1)
            return f"{a} · {b}"
        return tail
    return s or "mapped logs"


def _analyze_http_logs(ed, own=None):
    """Run Payload Analyzer's assessor + analyzer against all HTTP events in mapper.db."""
    cov_meta = {"eligible": 0, "scanned": 0, "skipped": 0, "failed": 0, "skipped_module": False, "reasons": []}
    try:
        ass = vendored.module("payload_assessor")
        pan = vendored.module("payload_analyzer")
        rb = vendored.module("report_builder")
        from voyager import attack_store
    except Exception as exc:
        cov_meta["skipped_module"] = True
        cov_meta["reasons"].append(f"Payload analyzer unavailable ({type(exc).__name__})")
        return [], 0, cov_meta

    groups = {}
    total_http = 0
    read_errors = []
    key_meta = {}
    items = []
    digest = hashlib.sha256()
    rec_idx = 0

    def _merge_key_meta(km_key, g):
        dst = key_meta.get(km_key)
        if dst is None:
            key_meta[km_key] = {
                "count": g["count"], "et": g["et"], "lt": g["lt"],
                "src": set(g["src"]), "status": set(g["status"]),
                "action": set(g["action"]), "log_sources": set(g["log_sources"]),
                "methods": set(g["methods"]),
            }
            return
        dst["count"] += g["count"]
        if g["et"] is not None and (dst["et"] is None or g["et"] < dst["et"]):
            dst["et"] = g["et"]
        if g["lt"] is not None and (dst["lt"] is None or g["lt"] > dst["lt"]):
            dst["lt"] = g["lt"]
        for fld in ("src", "status", "action", "log_sources", "methods"):
            if len(dst[fld]) < 500:
                dst[fld].update(g[fld])

    def _flush_groups():
        nonlocal rec_idx
        if not groups:
            return
        for key, g in groups.items():
            rec_idx += 1
            site, uri, query = key
            rec = {
                "site": site,
                "uri_path": uri,
                "uri_query": query,
                "count": str(g["count"]),
                "et": str(g["et"]) if g["et"] is not None else "",
                "lt": str(g["lt"]) if g["lt"] is not None else "",
                "src": sorted(g["src"]),
                "status": sorted(g["status"]),
                "action": sorted(g["methods"]) or ["allowed"],
            }
            try:
                assessed = list(ass.analyze_record(rec, rec_idx, DEPTH))
            except Exception as exc:
                cov_meta["failed"] += 1
                if len(cov_meta["reasons"]) < 3:
                    cov_meta["reasons"].append(f"HTTP record assessment failed ({type(exc).__name__})")
                continue
            if not assessed:
                continue
            digest.update(f"{site}|{uri}|{query}".encode("utf-8", "replace"))
            _merge_key_meta((site, uri), g)
            items.extend(assessed)
        groups.clear()

    for log_src, t, host, raw in _iter_mapper_http_events(ed, errors=read_errors):
        if own is not None and not own.own(raw, host):
            continue
        try:
            parsed = _extract_http(raw, host_fallback=host)
        except Exception:
            cov_meta["eligible"] += 1
            cov_meta["failed"] += 1
            continue
        if parsed is None:
            continue
        total_http += 1
        cov_meta["eligible"] += 1
        cov_meta["scanned"] += 1
        site, uri, query, cip, status, method = parsed
        key = (site, uri, query)
        g = groups.get(key)
        if g is None:
            g = groups[key] = {
                "count": 0, "et": None, "lt": None, "src": set(), "status": set(),
                "action": set(), "log_sources": set(), "methods": set(),
            }
        g["count"] += 1
        if t is not None:
            g["et"] = t if g["et"] is None or t < g["et"] else g["et"]
            g["lt"] = t if g["lt"] is None or t > g["lt"] else g["lt"]
        if cip and cip != "-" and len(g["src"]) < 500:
            g["src"].add(cip)
        if status and status != "-" and len(g["status"]) < 500:
            g["status"].add(status)
        if method and len(g["methods"]) < 50:
            g["methods"].add(method)
        if log_src and len(g["log_sources"]) < 50:
            g["log_sources"].add(log_src)
        if len(groups) >= 5_000:
            _flush_groups()

    if read_errors:
        cov_meta["failed"] += len(read_errors)
        cov_meta["reasons"].extend(read_errors)

    _flush_groups()
    if not items:
        return [], total_http, cov_meta

    try:
        report = pan.build_report(items, "mapper_http_logs", digest.hexdigest())
    except Exception as exc:
        cov_meta["failed"] += 1
        cov_meta["reasons"].append(f"HTTP report build failed ({type(exc).__name__})")
        return [], total_http, cov_meta

    labels = getattr(rb, "LABELS", {}) or {}
    attack_cats = getattr(rb, "ATTACK", set()) or set()
    out = []
    for u in report.get("units") or []:
        cat = str(u.get("effective_category") or "").strip()
        if not cat or (attack_cats and cat not in attack_cats):
            continue
        an = u.get("analysis") or {}
        rules = list(an.get("rule_ids") or [])
        decoded = str(u.get("final_decoded_value") or u.get("raw_value") or "")
        phase, lane, _primary = attack_store._phase((cat, rules, an, decoded))
        if not phase:
            phase = "probing"

        sites, paths, ips, statuses, log_sources = set(), set(), set(), set(), set()
        reqs = 0
        t0, t1 = None, None
        for occ in u.get("occurrences") or []:
            tgt = occ.get("target") or {}
            act = occ.get("activity") or {}
            s_site = str(tgt.get("site") or "").strip()
            s_path = str(tgt.get("uri_path") or "").strip()
            if s_site:
                sites.add(s_site)
            if s_path:
                paths.add(s_path)
            meta = key_meta.get((s_site, s_path))
            if meta:
                log_sources.update(meta["log_sources"])
                if meta["et"] is not None:
                    t0 = meta["et"] if t0 is None or meta["et"] < t0 else t0
                if meta["lt"] is not None:
                    t1 = meta["lt"] if t1 is None or meta["lt"] > t1 else t1
            for ip in act.get("source_ips") or []:
                if ip:
                    ips.add(str(ip))
            for st in act.get("statuses") or []:
                if st:
                    statuses.add(str(st))
            reqs += int(act.get("request_count") or 0)

        out.append({
            "origin": "http_logs",
            "log_source": sorted(log_sources)[0] if log_sources else "http logs",
            "log_sources": sorted(log_sources),
            "category": cat,
            "category_label": labels.get(cat) or cat.replace("_", " ").capitalize(),
            "stage": phase,
            "lane": str(lane or ""),
            "sev": STAGE_SEV.get(phase, "low"),
            "site": sorted(sites)[0] if sites else "",
            "sites": sorted(sites),
            "uri_path": sorted(paths)[0] if paths else "",
            "param": str(u.get("parameter_name") or ""),
            "decoded": decoded[:420],
            "summary": str(an.get("summary") or ""),
            "techniques": list(an.get("techniques") or []),
            "rules": rules[:6],
            "source_ips": sorted(ips),
            "statuses": sorted(statuses),
            "requests": max(1, reqs),
            "t0": t0,
            "t1": t1,
        })
    return out, total_http, cov_meta


def _read_network_runs(inv_dir):
    """Stream all classified payloads from any dedicated network/*/attack.db runs of the investigation."""
    from voyager.analyzers.incident import network as net_mod
    labels = net_mod._labels()
    out = []
    meta = {"eligible": 0, "scanned": 0, "skipped": 0, "failed": 0, "reasons": []}
    for jid, title, nd in net_mod.runs(inv_dir):
        db = nd / "attack.db"
        if not db.is_file():
            continue
        con = None
        try:
            con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
            q = ",".join("?" * len(net_mod.STAGES))
            cur = con.execute(
                "SELECT p.id, p.cat, p.phase, p.lane, p.rules, p.param, coalesce(p.value, p.raw, ''), "
                "t.site, t.path, min(g.t), max(coalesce(g.t_last, g.t)), sum(g.requests) "
                "FROM payload p JOIN target t ON t.id = p.target JOIN grp g ON g.payload = p.id "
                f"WHERE p.phase IN ({q}) GROUP BY p.id ORDER BY sum(g.requests) DESC",
                net_mod.STAGES,
            )
            for pid, cat, phase, lane, rules_s, param, val, site, path, t0, t1, reqs in cur:
                meta["eligible"] += 1
                meta["scanned"] += 1
                ips = [r[0] for r in con.execute(
                    "SELECT DISTINCT a.ip FROM grp g JOIN srcset_ip x ON x.srcset = g.srcset "
                    "JOIN ip a ON a.id = x.ip WHERE g.payload = ?", (pid,)
                )]
                st_set = set()
                for (st_raw,) in con.execute("SELECT statuses FROM grp WHERE payload = ?", (pid,)):
                    if not st_raw:
                        continue
                    try:
                        parsed = json.loads(st_raw)
                        if isinstance(parsed, list):
                            st_set.update(str(x) for x in parsed if x)
                    except ValueError:
                        st_set.add(str(st_raw))
                rules = []
                if rules_s:
                    try:
                        parsed_r = json.loads(rules_s)
                        if isinstance(parsed_r, list):
                            rules = [str(x) for x in parsed_r]
                    except ValueError:
                        rules = [str(rules_s)]
                out.append({
                    "origin": "network_run",
                    "run_id": jid,
                    "log_source": f"network analysis · {title}",
                    "log_sources": [f"network analysis · {title}"],
                    "category": cat,
                    "category_label": labels.get(cat) or cat.replace("_", " ").capitalize(),
                    "stage": phase,
                    "lane": str(lane or ""),
                    "sev": STAGE_SEV.get(phase, "low"),
                    "site": str(site or ""),
                    "sites": [str(site)] if site else [],
                    "uri_path": str(path or ""),
                    "param": str(param or ""),
                    "decoded": str(val or "")[:420],
                    "summary": f"{labels.get(cat) or cat} ({phase}) via {param or 'request'}",
                    "techniques": [],
                    "rules": rules[:6],
                    "source_ips": sorted(ips),
                    "statuses": sorted(st_set),
                    "requests": int(reqs or 0),
                    "t0": t0,
                    "t1": t1,
                })
        except sqlite3.Error as exc:
            meta["failed"] += 1
            meta["reasons"].append(f"network run read failed ({type(exc).__name__})")
            continue
        finally:
            if con is not None:
                con.close()
    return out, meta


def match_http_logs(ed, episodes=None, own=None):
    """Build the unified http_analysis structure for workspace.snapshot():
    combines Payload Analyzer matches from mapper.db HTTP logs and any network/*/attack.db runs,
    cross-linked with investigation episodes, with explicit streaming coverage accounting."""
    from voyager.analyzers.incident import coverage
    ed = Path(ed)
    http_items, total_http, http_meta = _analyze_http_logs(ed, own)
    net_items, net_meta = _read_network_runs(ed.parent)
    combined = http_items + net_items

    # Cross-link with episodes: require known overlapping timestamps AND concrete entity match for attribution;
    # keep same-source-only overlaps in separate `context_episodes` (never attributed evidence); no slice cap.
    eps = list(episodes or [])
    for it in combined:
        linked = []
        context = []
        it_sources = set(it.get("log_sources") or [])
        it_ips = {str(ip).strip().lower() for ip in (it.get("source_ips") or []) if str(ip).strip()}
        it_site = (it.get("site") or "").strip().lower()
        t0, t1 = it.get("t0"), it.get("t1")
        if t0 is not None:
            it_end = t1 if t1 is not None else t0
            for ep in eps:
                et0 = ep.get("t")
                if et0 is None:
                    continue  # unknown timestamp is never compatible
                et1 = ep.get("t1") if ep.get("t1") is not None else et0
                if it_end < et0 - 3600 or t0 > et1 + 3600:
                    continue
                ep_src = ep.get("source") or ""
                ep_hosts = {str(h).strip().lower() for h in (ep.get("hosts") or []) if str(h).strip()}
                ep_ents = {str(x.get("value") or "").strip().lower() for x in (ep.get("ents") or [])
                           if str(x.get("value") or "").strip()}
                entity_match = bool((it_site and it_site in ep_hosts) or (it_ips & ep_ents))
                if entity_match:
                    linked.append((float(et0), str(ep["id"])))
                elif ep_src and ep_src in it_sources:
                    context.append((float(et0), str(ep["id"])))
        linked.sort()
        context.sort()
        it["episodes"] = list(dict.fromkeys(eid for _, eid in linked))
        it["context_episodes"] = list(dict.fromkeys(eid for _, eid in context))

    combined.sort(key=lambda x: (
        STAGE_RANK.get(x["stage"], 9),
        -int(x.get("requests") or 0),
        x.get("t0") is None,
        x.get("t0") or 0,
        x.get("site") or "",
    ))
    for i, it in enumerate(combined, 1):
        it["id"] = f"H{i}"

    cats = {}
    stages = {"exploitation": 0, "extraction": 0, "enumeration": 0, "probing": 0}
    all_sites, all_ips = set(), set()
    h_t0, h_t1 = None, None
    for it in combined:
        c = it["category_label"]
        cats[c] = cats.get(c, 0) + 1
        if it["stage"] in stages:
            stages[it["stage"]] += 1
        all_sites.update(it.get("sites") or [])
        all_ips.update(it.get("source_ips") or [])
        for tv in (it.get("t0"), it.get("t1")):
            if tv is not None:
                h_t0 = tv if h_t0 is None or tv < h_t0 else h_t0
                h_t1 = tv if h_t1 is None or tv > h_t1 else h_t1

    eligible = http_meta["eligible"] + net_meta["eligible"]
    scanned = http_meta["scanned"] + net_meta["scanned"]
    skipped = http_meta["skipped"] + net_meta["skipped"]
    failed = http_meta["failed"] + net_meta["failed"]
    reasons = http_meta["reasons"] + net_meta["reasons"]
    status = "skipped" if (http_meta["skipped_module"] and eligible == 0 and failed == 0) else None
    cov = coverage.make(
        "http",
        eligible=eligible,
        scanned=scanned,
        skipped=skipped,
        failed=failed,
        found=len(combined),
        status=status,
        reason="; ".join(reasons),
    )

    return {
        "stats": {
            "total_http_events": total_http,
            "matched_payloads": len(combined),
            "from_http_logs": len(http_items),
            "from_network_runs": len(net_items),
            "stages": stages,
            "categories": cats,
            "sites": sorted(all_sites),
            "source_ips": sorted(all_ips),
            "t0": h_t0,
            "t1": h_t1,
        },
        "coverage": cov,
        "items": combined,
    }
