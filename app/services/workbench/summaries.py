"""Background summaries of an investigation (event counts, suggested entities) and their caches."""
import os
import threading
import time
from pathlib import Path

from voyager import rebuild
from app.config import logger
from .core import _read
from . import core as _core, jobs as _jobs


_legacy_s1_cache = {}
_seed_stats_cache = {}          # str(ed) -> (sig, seed_sig, ts_monotonic, dict)
_suggested_cache = {}           # str(d)  -> (fingerprint, list, destination groups with incomplete launch history)
_DB_CACHE_LOCK = threading.Lock()
_SUMMARIES = {}                 # (kind, investigation dir) -> {"thread": pass running or None, "last": value,
                                #  "inputs": what "last" was computed from (None: not computed or failed), "want": asked}
_SUMMARY_WAIT_S = 0.25          # an unchanged summary (its own cache) answers well within this


def _summary(kind, d, inputs, compute, default):
    """(value, loading): one background pass per investigation and kind computes `compute()` from `inputs`; the
    caller gets its result when it is ready within a moment (cached summaries are), else the last known value and
    loading=True. loading stays True while the value is not the one of these inputs: a pass still running for
    earlier inputs, or one that failed (tried again at the next call). A pass already running is joined, never
    started twice, so polls never pile up reads of a large store."""
    key = (kind, str(d))
    with _DB_CACHE_LOCK:
        ent = _SUMMARIES.setdefault(key, {"thread": None, "last": default, "inputs": None, "want": inputs})
        ent["want"] = inputs
        t = ent["thread"]
        if t is None:
            def run(inp=inputs):
                try:
                    with rebuild.result_access(d, "computing an investigation summary"):
                        v = compute()
                except Exception as e:                  # noqa: BLE001 - the page keeps the last value, marked old
                    logger.warning("%s of %s not computed: %s", kind, Path(d).name, type(e).__name__)
                    with _DB_CACHE_LOCK:
                        ent["inputs"] = None
                else:
                    with _DB_CACHE_LOCK:
                        ent["last"], ent["inputs"] = v, inp
                finally:
                    with _DB_CACHE_LOCK:
                        ent["thread"] = None
            t = ent["thread"] = threading.Thread(target=run, daemon=True, name=f"{kind}-{Path(d).name[:24]}")
            t.start()
    t.join(_SUMMARY_WAIT_S)
    with _DB_CACHE_LOCK:
        return ent["last"], ent["thread"] is not None or ent["inputs"] != inputs


def _summaries_loading(d):
    """True while a summary of investigation d is not the current one (a pass runs, or the last one failed or was
    for other inputs): its answer is about to change, so it is never tagged."""
    ds = str(d)
    with _DB_CACHE_LOCK:
        return any(k[1] == ds and (e["thread"] is not None or e["inputs"] != e["want"]) for k, e in _SUMMARIES.items())


_SEED_STATS_WAL_TTL_S = 5.0


def _file_sig(path):
    """Cheap (mtime_ns, size) signature of a file, or None when absent."""
    try:
        st = os.stat(path)
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return None


def _legacy_stage1_counts(stage_dir, col):
    """Cached (events, sources) from pre-4.3 stage-1 part files (JSONL or CSV), else None."""
    from voyager import exportfiles, pivot_graph as pg
    stage_dir = Path(stage_dir)
    if not stage_dir.is_dir():
        return None
    parts = exportfiles.parts(stage_dir, "jsonl") or exportfiles.parts(stage_dir, "csv")
    if not parts:
        return None
    sig = tuple((p.key, p.size) for p in parts)
    key = (str(stage_dir), col)
    hit = _legacy_s1_cache.get(key)
    if hit and hit[0] == sig:
        return hit[1]
    nodes = pg.stage1_nodes(stage_dir, col)
    res = (sum(int(d.get("count") or 0) for d in nodes.values()), len(nodes))
    if len(_legacy_s1_cache) > 512:
        _legacy_s1_cache.clear()
    _legacy_s1_cache[key] = (sig, res)
    return res


def _seed_stats(ed, seeds):
    """{seed_value: (events, sources)} from mapper.db's stage-1 table, falling back to pre-4.3 legacy
    stage-1 part files and mapper.db's raw-pull table (pt) so pre-overhaul investigations show real counts.

    Cached by mapper.db / WAL / seed signatures so frequent /api/inv/<slug> polling avoids repeated SQLite reads
    and gracefully reuses the last result if a writer briefly locks a legacy non-WAL database."""
    import sqlite3
    ed = Path(ed)
    if not seeds:
        return {}
    from voyager import pivot_graph as pg
    by_key = {}
    seed_slices = {}
    for s in seeds:
        v = s.get("value")
        if not v:
            continue
        slices = []
        if not s.get("group") and s.get("slug"):
            run, col = f"seeds/{s['slug']}/stage1", "count"
            by_key[(run, col)] = v
            slices.append((ed / "seeds" / s["slug"] / "stage1", col, f"seeds/{s['slug']}/raw/", ""))
        for gid, gi in pg.seed_group_refs(s):
            run, col = f"groups/{gid}/stage1", f"s{gi}"
            by_key[(run, col)] = v
            slices.append((ed / "groups" / gid / "stage1", col, f"groups/{gid}/raw/", str(gi)))
        if slices:
            seed_slices[v] = slices
    if not by_key:
        return {}
    db = ed / "mapper.db"
    seed_sig = tuple(sorted(by_key.items()))
    sig = (
        seed_sig,
        _file_sig(db),
        _file_sig(ed / "mapper.db-wal"),
    )
    ck = str(ed)
    now_m = time.monotonic()
    with _DB_CACHE_LOCK:
        hit = _seed_stats_cache.get(ck)
    if hit:
        if hit[0] == sig:
            return dict(hit[3])
        # While active Splunk pull jobs write to mapper.db-wal continuously, throttle re-querying
        # to once every _SEED_STATS_WAL_TTL_S when the seed list itself hasn't changed.
        if hit[1] == seed_sig and (now_m - hit[2]) < _SEED_STATS_WAL_TTL_S:
            return dict(hit[3])
    out = {}
    pt_rows = None
    locked = False
    if db.is_file():
        try:
            con = sqlite3.connect(f"file:{db.resolve().as_posix()}?mode=ro", uri=True, timeout=1.0)
            try:
                tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                if "s1" in tables:
                    ev_sum = {}
                    src_sets = {}
                    for run, col, idx, st, evs in con.execute(
                            "SELECT run, col, idx, st, sum(n) FROM s1 GROUP BY run, col, idx, st"):
                        v = by_key.get((str(run).replace("\\", "/"), col))
                        if v is not None:
                            ev_sum[v] = ev_sum.get(v, 0) + int(evs or 0)
                            src_sets.setdefault(v, set()).add((idx, st))
                    for v, total in ev_sum.items():
                        out[v] = (total, len(src_sets.get(v, ())))
                if any(v not in out for v in seed_slices) and "pt" in tables:
                    pt_rows = [(str(run).replace("\\", "/"), str(tag or ""), int(nev or 0))
                               for run, tag, nev in con.execute("SELECT run, tag, nev FROM pt")]
            finally:
                con.close()
        except sqlite3.OperationalError as e:
            if "locked" in str(e).lower() or "busy" in str(e).lower():
                locked = True
                from voyager import health
                health.tracker.record_db_lock("mapper.db", "seed_stats busy")
        except sqlite3.Error:
            pass
    if locked and hit:
        return dict(hit[3])
    # Fallback 1: pre-4.3 legacy stage-1 part files (JSONL/CSV/zip)
    for v, slices in seed_slices.items():
        if v not in out:
            tot_ev, tot_src = 0, 0
            for stage_dir, col, _, _ in slices:
                got = _legacy_stage1_counts(stage_dir, col)
                if got is not None and got[0] > 0:
                    tot_ev += got[0]
                    tot_src += got[1]
            if tot_ev > 0:
                out[v] = (tot_ev, tot_src)
    # Fallback 2: mapper.db raw-pull table (pt) if stage-1 rows and legacy stage-1 files are absent
    if pt_rows:
        for v, slices in seed_slices.items():
            if v not in out:
                matched = [nev for _, _, raw_prefix, want_tag in slices
                           for run, tag, nev in pt_rows
                           if run.startswith(raw_prefix) and tag == want_tag and nev > 0]
                if matched:
                    out[v] = (sum(matched), len(matched))
    if not locked:
        with _DB_CACHE_LOCK:
            if len(_seed_stats_cache) > 128:
                _seed_stats_cache.clear()
            _seed_stats_cache[ck] = (sig, seed_sig, now_m, dict(out))
    return out


def _entity_search_running(d, jobs):
    """True only when an entity job's active step is actually searching Splunk (not merely rebuilding Incident report)."""
    for j in jobs or ():
        if j.get("kind") != "entities" or j.get("status") not in ("running", "waiting", "queued"):
            continue
        job = _read(d / "jobs" / j["id"] / "job.json", {}) or {}
        steps = job.get("steps") or []
        idx = int(j.get("step") or 0)
        cur = steps[idx] if 0 <= idx < len(steps) else None
        if cur is None:
            continue
        argv = cur.get("argv") or []
        if _jobs._searches_splunk(argv) or "voyager.cred_seeds" in argv:
            return True
    return False


def _stage1_done(ed, s):
    """True when the seed's Stage-1 Splunk export manifest completed all windows (even if a later raw pull stopped)."""
    if s.get("group"):
        m = Path(ed) / "groups" / s["group"] / "stage1" / "manifest.json"
    elif s.get("slug"):
        m = Path(ed) / "seeds" / s["slug"] / "stage1" / "manifest.json"
    else:
        return False
    ws = (_read(m, {}) or {}).get("windows") or []
    return bool(ws) and all(w.get("state") == "done" for w in ws)


def _incomplete_seeds(ed, *, automatic=False):
    """Mapped values in case.json whose Stage-1 search has not completed yet (no done flag, no Stage-1 rows,
    and no completed Stage-1 manifest)."""
    case = _read(Path(ed) / "case.json", {"seeds": []})
    seeds = case.get("seeds") or []
    stats = _seed_stats(ed, seeds)
    out = []
    for s in seeds:
        v = (s.get("value") or "").strip()
        if automatic and s.get("kind") == "explicit_account":
            continue
        if not v or s.get("done") or v in stats or _stage1_done(ed, s):
            continue
        out.append(v)
    return out


def _page_seed(s, ed, stats=None, searching=False, case=None):
    """A mapped value as the page shows it: always its actual string entity so the analyst can see and drop
    exactly what is mapped, with its own stage-1 Splunk event/source counts and truthful status. `covered` is the
    absolute interval its finished searches cover (epoch seconds), apart from the range it was asked for."""
    done = bool(s.get("done")) or _stage1_done(ed, s)
    from voyager import cred_seeds
    out = {"value": s["value"], "id": cred_seeds.tag(s["value"]), "earliest": s.get("earliest"), "latest": s.get("latest"),
           "done": done}
    if case is not None and done:
        from voyager import pivot_graph as pg
        try:
            out["covered"] = pg.search_bounds(ed, case, s)
        except (OSError, ValueError, KeyError, TypeError):
            out["covered"] = None
    if stats and s["value"] in stats:
        out["events"], out["sources"] = stats[s["value"]]
        out["status"] = "mapped"
    elif done:
        out["events"], out["sources"] = 0, 0
        out["status"] = "mapped"
    else:
        out["status"] = "searching" if searching else "incomplete"
    if s.get("kind") in ("credential", "explicit_account") or s.get("expanded"):
        out["found"] = True         # taken from the logs, not typed: the page offers to remove them together
    if s.get("kind") == "credential":
        out.update(credential=True, note=cred_seeds.label(s["value"], ed))
    elif s.get("kind") == "explicit_account":
        out["note"] = "explicit-credential use"
    return out


def _valid_ip(val):
    import ipaddress
    s = str(val or "").strip()
    if not s or ("." not in s and ":" not in s):
        return ""
    if s.lower().startswith("::ffff:"):
        s = s[7:]
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return ""
    if ip.is_unspecified or ip.is_loopback or ip.is_multicast:
        return ""
    return str(ip)


def _suggested_sig(d, bl):
    """Cheap stat fingerprint of every file suggested_entities() reads."""
    ed = d / "entities"
    net_sigs = []
    nd_root = d / "network"
    if nd_root.is_dir():
        try:
            for nd in sorted(p for p in nd_root.iterdir() if p.is_dir()):
                net_sigs.append((nd.name, _file_sig(nd / "attack.db"), _file_sig(nd / "attack.db-wal")))
        except OSError:
            pass
    bl_sig = (getattr(bl, "single_label", None), tuple(r[2] for r in getattr(bl, "rules", ()))) if bl else None
    from voyager import published
    rep = published.path(ed, "incident_report.html")
    rep_sig = _file_sig(rep) and (str(rep), _file_sig(rep))
    # ws_snapshot is written alongside incident_report.html; omit mapper.db-wal once a report exists so
    # active Splunk pull writes do not thrash suggested_entities() on every poll.
    db_sig = None if rep_sig is not None else (_file_sig(ed / "mapper.db"), _file_sig(ed / "mapper.db-wal"))
    return (
        _file_sig(ed / "case.json"),
        (str(published.path(ed, "credentials_found.json")), _file_sig(published.path(ed, "credentials_found.json"))),
        _file_sig(d / "credentials_unmapped.json"),
        rep_sig,
        db_sig,
        _file_sig(ed / "workspace.json"),
        tuple(net_sigs),
        bl_sig,
    )


def command_history(snap):
    """Present saved command results without changing the store. Before v96 only the reason identified a
    history gap. Match the old analyzer labels, never command text; count each destination group once."""
    from voyager.analyzers.incident import launch_coverage
    old_gap = "command evidence needs a rebuild of this investigation"
    old_link = "the data between the launch and this event needs a rebuild of this investigation"
    count = 0
    for row in (snap.get("kerberos_analysis") or {}).get("explicit_targets") or ():
        for gap in row.get("command_gaps") or ():
            if gap.get("reason") == old_gap:
                gap["reason"] = launch_coverage.REBUILD
                row["launch_history_gap"] = True
        for command in row.get("commands") or ():
            how = command.get("how") or ""
            if how.endswith("; not confirmed: " + old_link):
                command["how"] = how.removesuffix(old_link) + launch_coverage.Q_REBUILD
                row["launch_history_gap"] = True
        if row.get("launch_history_gap") or row.get("command_gaps"):
            count += 1
    ka = snap.get("kerberos_analysis")
    if ka:
        from voyager.analyzers.incident.command_reasons import dominant
        from voyager.analyzers.incident.command_binding import notice
        ka["command_reason"] = notice(ka.get("command_binding"), dominant(ka.get("explicit_targets") or ()))
    return count


def command_gap_groups(d, sig, *, reason=False):
    """Reuse the background snapshot read, never reopen the store or reuse a previous publication's count."""
    with _DB_CACHE_LOCK:
        hit = _suggested_cache.get(str(d))
        return hit[3 if reason else 2] if hit and hit[0] == sig else None


def _shared_events(case, ws, candidates):
    """One witness per address from the already loaded snapshot, not an episode-level join."""
    if not candidates or not case.get("seeds"):
        return {}
    from voyager.explicit_accounts import _roots
    roots = {str(v).strip().casefold() for v in _roots(case) if str(v).strip()}
    matches = {}
    if not roots:
        return matches
    addresses = ("client_ip", "src_ip", "dst_ip", "src", "dst")
    identities = ("user", "target_user", "subject_account", "target_account", "host", "workstation", "http_host")
    for ep in ws.get("episodes") or ():
        if not isinstance(ep, dict):
            continue
        for row in ep.get("events") or ():
            if isinstance(row, dict):
                fields, host = row, row.get("host")
            elif isinstance(row, (list, tuple)) and len(row) >= 5 and isinstance(row[4], dict):
                fields, host = row[4], row[1]
            else:
                continue
            if not any(fields.get(k) for k in addresses):
                continue
            if str(host or "").strip().casefold() not in roots and not any(
                    str(fields[k]).strip().casefold() in roots for k in identities + addresses if fields.get(k)):
                continue
            for key in addresses:
                if fields.get(key):
                    ip = _valid_ip(fields[key])
                    if ip in candidates:
                        matches.setdefault(ip, ep.get("id"))
            if len(matches) == len(candidates):
                return matches
    return matches


def suggested_entities(d, bl=None):
    """Addresses from detections awaiting explicit user confirmation before being
    searched in Splunk. Excludes already-mapped seeds, discarded values, and blocklisted IPs. Passwords in clear are
    not suggestions: the owner's rule searches them on their own (Y1).

    Cached by file fingerprints so frequent /api/inv/<slug> polling avoids re-parsing multi-MB workspace snapshots
    and gracefully returns the last cached result if a database is briefly locked."""
    import sqlite3
    from voyager import cred_seeds
    d = Path(d)
    ed = d / "entities"
    if bl is None:
        from voyager import blocklist
        bl = blocklist.from_settings()
    ck = str(d)
    sig = _suggested_sig(d, bl)
    with _DB_CACHE_LOCK:
        hit = _suggested_cache.get(ck)
    if hit and hit[0] == sig:
        return [dict(item) for item in hit[1]]

    case = _read(ed / "case.json", {"seeds": []}) or {}
    mapped = {str(s.get("value") or "").strip() for s in (case.get("seeds") or []) if isinstance(s, dict)}
    mapped_low = {v.lower() for v in mapped}
    dismissed = cred_seeds.unmapped(ed)

    # An address may be mentioned without being the source of an attack.
    ip_info = {}
    locked = False

    def add_ip(raw_ip, source, reason, sev="high", rank=1, count=0):
        ip = _valid_ip(raw_ip)
        if not ip or ip in mapped or ip.lower() in mapped_low:
            return
        if cred_seeds.tag(ip) in dismissed:
            return
        if bl and bl.match(ip):
            return
        rec = ip_info.setdefault(ip, {"evidence": {}, "sev": sev, "rank": rank, "count": 0})
        rec["evidence"].setdefault(source, {})[reason] = None
        if sev == "high":
            rec["sev"] = "high"
        rec["rank"] = max(rec["rank"], rank)
        rec["count"] += int(count or 0)

    # 2a. Dedicated Network Analysis runs (attack.db: exploitation & extraction only)
    nd_root = d / "network"
    if nd_root.is_dir():
        for nd in sorted(p for p in nd_root.iterdir() if p.is_dir()):
            adb = nd / "attack.db"
            if not adb.is_file():
                continue
            try:
                con = sqlite3.connect(f"file:{adb.resolve().as_posix()}?mode=ro", uri=True, timeout=1.0)
                try:
                    for ip, phase, cat, reqs, sites in con.execute(
                            "SELECT i.ip, p.phase, p.cat, sum(g.requests), count(DISTINCT nullif(t.site, '')) "
                            "FROM payload p JOIN grp g ON g.payload = p.id "
                            "JOIN srcset_ip si ON si.srcset = g.srcset "
                            "JOIN ip i ON i.id = si.ip LEFT JOIN target t ON t.id = g.target "
                            "WHERE p.phase IN ('exploitation', 'extraction') "
                            "GROUP BY i.ip, p.phase, p.cat"):
                        stage = phase.capitalize()
                        msg = f"{stage} ({cat.upper()})" if cat else stage
                        if reqs:
                            msg += f" · {reqs:,} request{'s' if reqs != 1 else ''}"
                        if sites:
                            msg += f" · {sites} site{'s' if sites != 1 else ''}"
                        add_ip(ip, f"Network run {nd.name}", msg,
                               rank=4 if phase == "exploitation" else 3, count=reqs)
                finally:
                    con.close()
            except sqlite3.OperationalError as e:
                if "locked" in str(e).lower() or "busy" in str(e).lower():
                    locked = True
                    from voyager import health
                    health.tracker.record_db_lock("attack.db", "suggested_entities busy")
            except sqlite3.Error:
                pass

    # 2b-2d. Workspace snapshot (stored in mapper.db ws_snapshot, with optional workspace.json fallback)
    ws = None
    try:
        from voyager.analyzers.incident import workspace as _ws_mod
        ws = _ws_mod.read(ed, timeout=1.0)
    except sqlite3.OperationalError as e:
        if "locked" in str(e).lower() or "busy" in str(e).lower():
            locked = True
            from voyager import health
            health.tracker.record_db_lock("mapper.db", "workspace read busy")
        ws = None
    except Exception:
        ws = None
    if not isinstance(ws, dict):
        ws = _read(ed / "workspace.json", {}) or {}
    if isinstance(ws, dict):
        # 2b. HTTP payload analysis (exploitation & extraction from HTTP logs / network runs)
        for it in ((ws.get("http_analysis") or {}).get("items") or ()):
            stage = str(it.get("stage") or "").lower()
            if stage not in ("exploitation", "extraction"):
                continue
            cat = str(it.get("category_label") or it.get("category") or "HTTP attack")
            reqs = int(it.get("requests") or 1)
            if it.get("origin") == "network_run":
                src_lbl = "Network run " + str(it.get("run_id") or it.get("log_source") or "(not named)")
            else:
                src_lbl = "Report · HTTP logs"
            for ip in (it.get("source_ips") or ()):
                add_ip(ip, src_lbl, f"{stage.capitalize()} ({cat})", sev="high",
                       rank=4 if stage == "exploitation" else 3, count=reqs)

        # 2c. High-severity IDS / Suricata alert source IPs
        for ep in (ws.get("episodes") or ()):
            if not isinstance(ep, dict):
                continue
            rules = set(ep.get("rules") or ())
            is_ids = ep.get("cat") == "ids" or "ids.alert" in rules
            if not is_ids or str(ep.get("sev") or "").lower() != "high":
                continue
            sig_lbl = str(ep.get("title") or "High severity alert")
            ips = list(ep.get("addresses") or ())
            for ev in (ep.get("events") or ()):
                if isinstance(ev, dict) and ev.get("src"):
                    ips.append(ev["src"])
            source = "Report · IDS alert" + (f" {ep['id']}" if ep.get("id") else "")
            for ip in ips:
                add_ip(ip, source, sig_lbl, sev="high", rank=3, count=int(ep.get("count") or 1))

        # 2d. Kerberos & Windows auth attack source IPs (high/medium findings)
        for f in ((ws.get("kerberos_analysis") or {}).get("findings") or ()):
            if not isinstance(f, dict):
                continue
            sev = str(f.get("severity") or "").lower()
            if sev not in ("high", "medium"):
                continue
            title = str(f.get("title") or f.get("rule") or "Kerberos finding")
            cnt = int(f.get("count") or 1)
            for ip in (f.get("src_ips") or ()):
                add_ip(ip, "Report · Kerberos", f"{title} ({cnt:,}×)", sev=sev,
                       rank=3 if sev == "high" else 2, count=cnt)

    if locked and hit:
        # A previous result can still supply addresses, but cannot prove a link for the current selection.
        return [dict(item, same_event=False, event_episode=None) for item in hit[1]
                if item["value"] not in mapped and cred_seeds.tag(item["value"]) not in dismissed
                and not (bl and bl.match(item["value"]))]

    shared = _shared_events(case, ws, ip_info) if isinstance(ws, dict) else {}
    result = []
    for ip in sorted(ip_info, key=lambda x: (x not in shared, -ip_info[x]["rank"], -ip_info[x]["count"], x)):
        rec = ip_info[ip]
        details = [f"{source}: {', '.join(reasons)}" for source, reasons in rec["evidence"].items()]
        result.append({
            "event_episode": shared.get(ip),
            "kind": "attacker_ip",  # legacy filter key, not a verdict
            "kind_label": "IP address",
            "value": ip,
            "same_event": ip in shared,
            "meta": " · ".join(details),
            "severity": rec["sev"],
            "sources": list(rec["evidence"]),
        })
    if not locked:
        groups = command_history(ws) if isinstance(ws, dict) and ws else None
        with _DB_CACHE_LOCK:
            if len(_suggested_cache) > 128:
                _suggested_cache.clear()
            reason = (ws.get("kerberos_analysis") or {}).get("command_reason") if groups else None
            _suggested_cache[ck] = (sig, [dict(item) for item in result], groups, reason)
    return result


def discard_suggested(slug, values):
    """Dismiss/blacklist suggested candidate values so they are not suggested again for this investigation."""
    from voyager import cred_seeds
    d = _core.inv_dir(slug)
    ed = d / "entities"
    ed.mkdir(parents=True, exist_ok=True)
    clean = [str(v).strip() for v in (values or ()) if v and str(v).strip()]
    if clean:
        cred_seeds.dismiss(ed, clean)
    with _DB_CACHE_LOCK:
        _suggested_cache.pop(str(d), None)
    return suggested_entities(d)
