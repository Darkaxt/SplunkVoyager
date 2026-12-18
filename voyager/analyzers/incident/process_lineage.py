"""Stage C1: Selective process lineage reconstruction and C2 missing-evidence interface.

Reconstructs qualified ancestry and descendants for deterministic representative instances
per behavioural group from retained evidence first (proc_link, historical actions starts/ends,
successful Linux audit_group execve/execveat). Rejects ended/future/undated/incompatible/ambiguous
links, zero/colliding GUIDs, and cycles; uses identical verified parent resolution for multi-hop
descendants with no silent hop cap; scopes window receipts by run/host and half-open bounds; and
restricts C2 missing-evidence requests to relevant Windows process evidence.
"""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import defaultdict, deque
import hashlib
import json
from pathlib import Path
import sqlite3
import statistics

from voyager import process_linkage
from voyager.analyzers.incident.win_match import _norm_host, _norm_pid, _short_proc

_C2_LOOKBACK_S = 3600.0
_C2_LOOKAHEAD_S = 60.0


def _hid(prefix: str, *parts) -> str:
    raw = "\x1f".join(str(p or "") for p in parts).encode("utf-8", "replace")
    return f"{prefix}-{hashlib.blake2b(raw, digest_size=6).hexdigest()}"


def _norm_img(val) -> str:
    s = _short_proc(str(val or "")).strip().strip("'\"").lower()
    return "" if s in ("", "unknown", "-", "none") else s


def _images_compatible(a: str, b: str) -> bool:
    na, nb = _norm_img(a), _norm_img(b)
    if not na or not nb:
        return True
    return na == nb


def _empty_index() -> dict:
    return {
        "starts_by_host_pid": defaultdict(list),
        "start_ts_by_host_pid": {},
        "by_host_guid": {},
        "colliding_guids": set(),
        "children_by_host_ppid": defaultdict(list),
        "children_ts_by_host_ppid": {},
        "children_by_host_ppguid": defaultdict(list),
        "ends_by_host_pid": defaultdict(list),
        "ends_by_host_guid": {},
    }


def _add_start_record(idx: dict, seen_starts: set, rec: dict) -> None:
    dedupe_key = (rec["host"], rec["pid"], round(rec["start_t"], 3), rec["pguid"], rec["ppid"])
    if dedupe_key in seen_starts:
        return
    seen_starts.add(dedupe_key)
    idx["starts_by_host_pid"][(rec["host"], rec["pid"])].append(rec)
    if rec["pguid"]:
        gkey = (rec["host"], rec["pguid"])
        prev = idx["by_host_guid"].get(gkey)
        if prev is not None and (prev["pid"] != rec["pid"] or not _images_compatible(prev["proc"], rec["proc"])):
            idx["colliding_guids"].add(gkey)
            idx["by_host_guid"].pop(gkey, None)
        elif gkey not in idx["colliding_guids"]:
            idx["by_host_guid"][gkey] = rec
    if rec["ppid"]:
        idx["children_by_host_ppid"][(rec["host"], rec["ppid"])].append(rec)
    if rec["ppguid"]:
        idx["children_by_host_ppguid"][(rec["host"], rec["ppguid"])].append(rec)


def _load_actions_fallback(con: sqlite3.Connection, idx: dict, seen_starts: set, proc_link_keys: set) -> None:
    """Load historical Actions starts and ends when proc_link rows are absent."""
    for run, t, ref, body_s in con.execute(
        "SELECT run, t, ref, body FROM an_obs WHERE analyzer='actions' AND kind='action' ORDER BY t ASC"
    ):
        if t is None:
            continue
        try:
            body = json.loads(body_s)
        except Exception:
            continue
        act = str(body.get("action") or "")
        flds = body.get("fields") if isinstance(body.get("fields"), dict) else {}
        host = _norm_host(flds.get("computer") or body.get("host") or "")
        if not host:
            continue
        if act in ("4689", "5"):
            pid = _norm_pid(flds.get("process_id") or "")
            if pid:
                idx["ends_by_host_pid"][(host, pid)].append(float(t))
        elif act in ("4688", "1"):
            pid = _norm_pid(flds.get("new_process_id") if act == "4688" else flds.get("process_id"))
            if not pid or (host, pid, round(float(t), 3)) in proc_link_keys:
                continue
            ref_s = ref.hex() if isinstance(ref, (bytes, bytearray)) else str(ref or "")
            _add_start_record(idx, seen_starts, {
                "node_id": _hid("PN", host, pid, f"{float(t):.3f}", "actions"),
                "host": host, "pid": pid, "ppid": "", "pguid": "", "ppguid": "",
                "proc": str(flds.get("process") or "unknown").strip(), "parent_proc": "",
                "start_t": float(t), "end_t": None, "next_start": None,
                "family": str(body.get("family") or "windows"),
                "source": str(body.get("source") or f"windows:{act}"),
                "ref": ref_s, "run": str(run or ""),
            })


def _load_linux_records(con: sqlite3.Connection, idx: dict, seen_starts: set) -> None:
    """Load successful Linux audit_group execve/execveat launches (no failed or non-exec syscalls)."""
    for run, t, ref, body_s in con.execute(
        "SELECT run, t, ref, body FROM an_obs WHERE analyzer='linux' AND kind='audit_group' ORDER BY t ASC"
    ):
        try:
            body = json.loads(body_s)
        except Exception:
            continue
        if str(body.get("action") or "").lower() not in ("execve", "execveat"):
            continue
        outcome = str(body.get("outcome") or "").lower()
        exit_code = body.get("exit")
        if outcome != "success" or (exit_code is not None and exit_code != 0):
            continue
        t_raw = body.get("t") if body.get("t") is not None else t
        if t_raw is None:
            continue
        host = _norm_host(body.get("host") or body.get("node") or "")
        proc_obj = body.get("process") if isinstance(body.get("process"), dict) else {}
        pid = _norm_pid(proc_obj.get("pid") or "")
        ppid = _norm_pid(proc_obj.get("ppid") or "")
        if not host or not pid:
            continue
        exe = str(proc_obj.get("exe") or "").strip() or "unknown"
        ref_s = ref.hex() if isinstance(ref, (bytes, bytearray)) else str(ref or body.get("rec") or "")
        src = " · ".join(x for x in (body.get("idx"), body.get("st")) if x) or "linux:exec"
        _add_start_record(idx, seen_starts, {
            "node_id": _hid("PN", host, pid, f"{float(t_raw):.3f}", "linux"),
            "host": host, "pid": pid, "ppid": ppid, "pguid": "", "ppguid": "",
            "proc": exe, "parent_proc": "",
            "start_t": float(t_raw), "end_t": None, "next_start": None,
            "family": "linux", "source": src, "ref": ref_s, "run": str(run or ""),
        })


def _finalize_index(idx: dict) -> dict:
    """Sort per-(host, pid) starts/ends/children and attach end_t & next_start in O(N log N)."""
    for key, recs in idx["starts_by_host_pid"].items():
        recs.sort(key=lambda r: (r["start_t"], r["node_id"]))
        idx["start_ts_by_host_pid"][key] = [r["start_t"] for r in recs]
        ends = sorted(idx["ends_by_host_pid"].get(key, ()))
        # O(N) backward pass for next strictly greater start_t (same-timestamp collisions stay both alive -> ambiguous)
        nxt_strict = None
        for i in range(len(recs) - 1, -1, -1):
            if i + 1 < len(recs) and recs[i + 1]["start_t"] > recs[i]["start_t"]:
                nxt_strict = recs[i + 1]["start_t"]
            recs[i]["next_start"] = nxt_strict
        for rec in recs:
            nxt = rec["next_start"]
            if rec["pguid"] and (rec["host"], rec["pguid"]) in idx["ends_by_host_guid"]:
                et = idx["ends_by_host_guid"][(rec["host"], rec["pguid"])]
                if et >= rec["start_t"]:
                    rec["end_t"] = et
                    continue
            if ends:
                pos = bisect_left(ends, rec["start_t"])
                if pos < len(ends) and (nxt is None or ends[pos] <= nxt):
                    rec["end_t"] = ends[pos]
    for key, chs in idx["children_by_host_ppid"].items():
        chs.sort(key=lambda r: (r["start_t"], r["node_id"]))
        idx["children_ts_by_host_ppid"][key] = [r["start_t"] for r in chs]
    return idx


def _load_retained_index(ed) -> dict:
    """Load retained process starts, ends, and linkage rows into sorted O(log N) indexes."""
    idx = _empty_index()
    if not ed:
        return idx
    db = Path(ed) / "mapper.db"
    if not db.is_file():
        return idx
    seen_starts, proc_link_keys = set(), set()
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "proc_link" in tables:
            for run, ref, t, host, fam, act, pid, ppid, pguid, ppguid, proc, pproc in con.execute(
                "SELECT run, ref, t, host, family, action, pid, ppid, pguid, ppguid, proc, parent_proc "
                "FROM proc_link ORDER BY t ASC"
            ):
                ng = process_linkage._norm_guid(pguid)
                npg = process_linkage._norm_guid(ppguid)
                if act in ("4689", "5"):
                    idx["ends_by_host_pid"][(host, pid)].append(float(t))
                    if ng:
                        idx["ends_by_host_guid"][(host, ng)] = float(t)
                else:
                    proc_link_keys.add((host, pid, round(float(t), 3)))
                    _add_start_record(idx, seen_starts, {
                        "node_id": _hid("PN", host, pid, f"{float(t):.3f}", ng or act),
                        "host": host, "pid": pid, "ppid": ppid, "pguid": ng, "ppguid": npg,
                        "proc": proc or "unknown", "parent_proc": pproc or "",
                        "start_t": float(t), "end_t": None, "next_start": None,
                        "family": fam, "source": f"{fam}:{act}", "ref": ref, "run": run,
                    })
        if "an_obs" in tables:
            _load_actions_fallback(con, idx, seen_starts, proc_link_keys)
            _load_linux_records(con, idx, seen_starts)
    finally:
        con.close()
    return _finalize_index(idx)


def _is_alive_at(rec: dict, t: float) -> bool:
    if rec["start_t"] > t:
        return False
    if rec["end_t"] is not None and t > rec["end_t"]:
        return False
    if rec["next_start"] is not None and t >= rec["next_start"]:
        return False
    return True


def _resolve_node(
    idx: dict, host: str, pid: str, t: float | None,
    *, expected_proc: str = "", expected_guid: str = "",
) -> tuple[dict | None, str]:
    """Strictly resolve a launch instance at timestamp t (no future grace, ended PID, or undated match)."""
    if t is None:
        return None, "missing_timestamp"
    if expected_guid:
        ng = process_linkage._norm_guid(expected_guid)
        if not ng:
            return None, "zero_guid"
        gkey = (host, ng)
        if gkey in idx["colliding_guids"]:
            return None, "guid_collision"
        cand = idx["by_host_guid"].get(gkey)
        if not cand or not _is_alive_at(cand, t):
            return None, "no_retained_start"
        if pid and cand["pid"] != pid:
            return None, "conflicting_guid"
        if not _images_compatible(expected_proc, cand["proc"]):
            return None, "incompatible_image"
        return cand, "exact_guid"

    key = (host, pid)
    recs = idx["starts_by_host_pid"].get(key)
    if not recs:
        return None, "no_retained_start"
    ts = idx["start_ts_by_host_pid"][key]
    hi = bisect_right(ts, t)
    alive = [recs[i] for i in range(hi) if _is_alive_at(recs[i], t)]
    if not alive:
        return None, "no_retained_start"
    compat = [c for c in alive if _images_compatible(expected_proc, c["proc"])]
    if not compat:
        return None, "incompatible_image"
    if len(compat) == 1:
        return compat[0], "pid_lifetime"
    exact_t = [c for c in compat if c["start_t"] == t]
    if len(exact_t) == 1:
        return exact_t[0], "pid_lifetime"
    return None, "ambiguous_pid_reuse"


def _resolve_parent(idx: dict, node: dict) -> tuple[dict | None, str]:
    """Strictly resolve parent of node; conflicting/missing ppguid never falls through to PID."""
    host, t = node["host"], node["start_t"]
    if node["ppguid"]:
        gkey = (host, node["ppguid"])
        if gkey in idx["colliding_guids"]:
            return None, "guid_collision"
        cand = idx["by_host_guid"].get(gkey)
        if cand is None:
            return None, "parent_guid_missing_in_retained_evidence"
        if cand["node_id"] == node["node_id"] or not _is_alive_at(cand, t):
            return None, "conflicting_parent_guid"
        if node["ppid"] and cand["pid"] != node["ppid"]:
            return None, "conflicting_parent_guid"
        if not _images_compatible(node["parent_proc"], cand["proc"]):
            return None, "conflicting_parent_guid"
        return cand, "exact_guid"

    if not node["ppid"]:
        return None, "missing_parent_id"
    key = (host, node["ppid"])
    recs = idx["starts_by_host_pid"].get(key)
    if not recs:
        return None, "parent_start_missing_in_retained_evidence"
    times = idx["start_ts_by_host_pid"][key]
    hi = bisect_right(times, t)
    # An intervening launch closes all earlier lifetimes; keep ties for ambiguity.
    lo = bisect_left(times, times[hi - 1]) if hi else 0
    alive = [recs[i] for i in range(lo, hi) if recs[i]["node_id"] != node["node_id"] and _is_alive_at(recs[i], t)]
    if not alive:
        return None, "parent_start_missing_in_retained_evidence"
    compat = [c for c in alive if _images_compatible(node["parent_proc"], c["proc"])]
    if not compat:
        return None, "incompatible_parent_image"
    if len(compat) > 1:
        return None, "ambiguous_pid_reuse"
    return compat[0], "pid_lifetime"


def _walk_ancestry(idx: dict, node: dict) -> tuple[list, list, list]:
    """Walk full acyclic ancestry chain (no silent hop cap); returns (ancestry, uncertain, gap_nodes)."""
    ancestry, uncertain, gap_nodes = [], [], []
    visited = {node["node_id"]}
    cur = node
    while True:
        parent, qual = _resolve_parent(idx, cur)
        if parent is None:
            if qual in ("ambiguous_pid_reuse", "conflicting_parent_guid", "guid_collision",
                        "incompatible_parent_image", "zero_guid"):
                uncertain.append({"edge": "parent", "pid": cur["ppid"], "reason": qual})
            else:
                gap_nodes.append((cur, qual))
            break
        if parent["node_id"] in visited:
            uncertain.append({"edge": "parent", "pid": parent["pid"], "reason": "cycle_rejected"})
            break
        visited.add(parent["node_id"])
        ancestry.append({
            "pid": parent["pid"], "proc": _short_proc(parent["proc"]),
            "host": parent["host"], "start_t": parent["start_t"],
            "qualification": qual, "source": parent["source"],
        })
        cur = parent
    return ancestry, uncertain, gap_nodes


def _walk_descendants(idx: dict, root: dict) -> list:
    """BFS multi-hop descendants verified via identical _resolve_parent resolution (no hop cap)."""
    out = []
    visited = {root["node_id"]}
    q = deque([root])
    while q:
        cur = q.popleft()
        cands = []
        if cur["pguid"]:
            cands.extend(idx["children_by_host_ppguid"].get((cur["host"], cur["pguid"]), ()))
        pkey = (cur["host"], cur["pid"])
        pid_chs = idx["children_by_host_ppid"].get(pkey)
        if pid_chs:
            lo = bisect_left(idx["children_ts_by_host_ppid"][pkey], cur["start_t"])
            hi = (bisect_right(idx["children_ts_by_host_ppid"][pkey], cur["end_t"])
                  if cur["end_t"] is not None else len(pid_chs))
            cands.extend(pid_chs[lo:hi])
        for ch in cands:
            if ch["node_id"] in visited:
                continue
            resolved_parent, qual = _resolve_parent(idx, ch)
            if resolved_parent is None or resolved_parent["node_id"] != cur["node_id"]:
                continue
            visited.add(ch["node_id"])
            out.append({
                "pid": ch["pid"], "proc": _short_proc(ch["proc"]),
                "host": ch["host"], "start_t": ch["start_t"],
                "qualification": qual, "source": ch["source"],
            })
            q.append(ch)
    return out


def _window_status_for(link_cov: dict, *, run: str = "", t: float | None = None) -> str:
    """Scoped half-open [earliest, latest) receipt lookup; never lets unrelated runs suppress C2."""
    if t is None or not link_cov.get("windows"):
        return "historical_unmeasured"
    statuses = set()
    for w in link_cov["windows"]:
        if run and w.get("run") != run:
            continue
        if not run:
            return "historical_unmeasured"
        lo, hi = w.get("earliest"), w.get("latest")
        if lo is not None and hi is not None and lo <= t < hi and w.get("ver") == process_linkage.LINKAGE_VERSION:
            statuses.add(w["status"])
    if "measured_with_links" in statuses:
        return "measured_with_links"
    if "measured_empty" in statuses:
        return "measured_empty"
    return "historical_unmeasured"


def _parent_transitions(idx, launches, pick):
    # Compare immediate parents only; reserve full graph walks for the representatives.
    previous, seen = None, set()
    for item in launches:
        key = item["host"], item["pid"]
        times = idx["start_ts_by_host_pid"].get(key, ())
        left, right = bisect_left(times, item["t"]), bisect_right(times, item["t"])
        if right - left != 1:
            continue
        node = idx["starts_by_host_pid"][key][left]
        if not _images_compatible(item["proc"], node["proc"]):
            continue
        parent, _ = _resolve_parent(idx, node)
        image = _norm_img(parent["proc"]) if parent else ""
        if not image:
            continue
        if previous and image != previous[0] and image not in seen:
            pick(previous[1], "before_parent_change")
            pick(item, "parent_change")
        seen.add(image)
        previous = image, item


def _select_representatives(g: dict, corr: dict | None = None, idx=None) -> tuple[list, int, int]:
    """Deterministic representative sampling: first/last/typical, before/after exposure and change,
    failures, unusual times, and all materially distinct suspicious deviations. Excludes non-launch proofs."""
    launches, non_launch = [], 0
    for v in (g.get("variants") or ()):
        reasons = list(v.get("suspicious_reasons") or ())
        is_exc = bool(v.get("is_exception"))
        for inst in (v.get("instances") or ()):
            if inst.get("is_launch") is False or inst.get("launch_t") is None:
                non_launch += 1
                continue
            launches.append({
                "instance_id": str(inst.get("instance_id") or _hid("CI", g.get("group_id"), inst.get("pid"), inst.get("launch_t"))),
                "variant_id": str(v.get("variant_id") or ""),
                "host": _norm_host(inst.get("host") or g.get("host") or ""),
                "pid": _norm_pid(inst.get("pid") or ""),
                "t": float(inst["launch_t"]),
                "proc": str(g.get("executable") or ""),
                "source": str(inst.get("source") or (g.get("provenance") or [""])[0]),
                "family": str(inst.get("family") or ""),
                "_run": str(inst.get("_run") or ""),
                "suspicious_reasons": reasons,
                "is_exception": is_exc,
            })
    pop = len(launches)
    if not launches:
        return [], 0, non_launch
    launches.sort(key=lambda x: (x["t"], x["instance_id"]))
    chosen = {}

    def _pick(item: dict, reason: str):
        iid = item["instance_id"]
        if iid not in chosen:
            chosen[iid] = dict(item, why_sampled=[reason])
        elif reason not in chosen[iid]["why_sampled"]:
            chosen[iid]["why_sampled"].append(reason)

    _pick(launches[0], "first_seen")
    if pop > 1:
        _pick(launches[-1], "last_seen")
        _pick(launches[pop // 2], "typical")
    if idx and pop > 1:
        _parent_transitions(idx, launches, _pick)
    # Before/after exposure & failure instances from B correlation
    exp_t = (corr or {}).get("earliest_exposure_t")
    if exp_t is not None:
        before = [x for x in launches if x["t"] < exp_t]
        after = [x for x in launches if x["t"] >= exp_t]
        if before:
            _pick(before[-1], "before_exposure")
        if after:
            _pick(after[0], "after_exposure")
    failed = set((corr or {}).get("failure_instances") or ())
    failures = [item for item in launches if item["instance_id"] in failed]
    if failures:
        _pick(failures[0], "correlated_failure")
        _pick(failures[-1], "correlated_failure")
    # Before/after variant change & unusual inter-arrival gap
    for i in range(1, pop):
        if launches[i]["variant_id"] != launches[i - 1]["variant_id"]:
            _pick(launches[i - 1], "before_change")
            _pick(launches[i], "after_change")
            break
    if pop >= 4:
        gaps = [launches[i]["t"] - launches[i - 1]["t"] for i in range(1, pop)]
        med = statistics.median(gaps)
        max_gap = max(gaps)
        if med > 0 and max_gap >= med * 2.5:
            _pick(launches[gaps.index(max_gap) + 1], "unusual_time")
    # All materially distinct suspicious deviations (no arbitrary cap)
    seen_sus = set()
    for item in launches:
        if (item["suspicious_reasons"] or item["is_exception"]) and item["variant_id"] not in seen_sus:
            seen_sus.add(item["variant_id"])
            _pick(item, "suspicious_deviation")
    return list(chosen.values()), pop, non_launch


def _maybe_add_c2(c2_list: list, seen_c2: set, *, g_id: str, rep: dict, cur: dict | None,
                  reason: str, wstat: str) -> None:
    """Restrict C2 requests strictly to relevant Windows process evidence with host, source, PID and time."""
    fam = (cur["family"] if cur else rep.get("family")) or ""
    src = (cur["source"] if cur else rep.get("source")) or ""
    if fam == "linux" or src.lower().startswith("linux"):
        return
    host = (cur["host"] if cur else rep.get("host")) or ""
    pid = (cur["pid"] if cur else rep.get("pid")) or ""
    t = cur["start_t"] if cur else rep.get("t")
    if wstat == "measured_empty" or not host or not pid or t is None or not src:
        return
    c2_key = (host, rep["instance_id"], reason)
    if c2_key in seen_c2:
        return
    seen_c2.add(c2_key)
    run = cur["run"] if cur else rep.get("_run")
    c2_list.append({
        "_run": hashlib.sha256(run.encode()).hexdigest() if run else "",
        "request_id": _hid("C2R", host, rep["instance_id"], reason),
        "origin": host, "instance_id": rep["instance_id"], "group_id": g_id,
        "source": src, "pid": pid,
        "ppid": cur["ppid"] if cur else "", "pguid": cur["pguid"] if cur else "",
        "ppguid": cur["ppguid"] if cur else "",
        "reason": reason, "window_status": wstat,
        "bounds": {"earliest": t - _C2_LOOKBACK_S, "latest": t + _C2_LOOKAHEAD_S},
    })


def _reconstruct_group(g: dict, idx: dict, link_cov: dict, corr: dict | None, seen_c2: set) -> tuple[dict, dict]:
    """Reconstruct C1 lineage for one command group and return (group_lineage, group_process_context)."""
    g_id = str(g.get("group_id") or "")
    reps, pop, non_launch = _select_representatives(g, corr, idx)
    trees, q_parents, q_descs, group_c2 = [], [], [], []
    ambiguous_edges = missing_links = sampled_with_parent = 0

    for rep in reps:
        node, res_reason = _resolve_node(idx, rep["host"], rep["pid"], rep["t"], expected_proc=rep["proc"])
        ancestry, descendants, uncertain, gaps = [], [], [], []
        if node is None:
            missing_links += 1
            wstat = _window_status_for(link_cov, run=rep["_run"], t=rep["t"])
            reason = ("historical_window_without_linkage_receipt" if wstat == "historical_unmeasured"
                      else ("measured_empty_window" if wstat == "measured_empty" else res_reason))
            gaps.append(reason)
            _maybe_add_c2(group_c2, seen_c2, g_id=g_id, rep=rep, cur=None, reason=reason, wstat=wstat)
        else:
            ancestry, uncertain, gap_nodes = _walk_ancestry(idx, node)
            ambiguous_edges += len(uncertain)
            if ancestry:
                sampled_with_parent += 1
                for p in ancestry:
                    if not any(x["pid"] == p["pid"] and x["start_t"] == p["start_t"] for x in q_parents):
                        q_parents.append(p)
            for cur, qual in gap_nodes:
                missing_links += 1
                wstat = _window_status_for(link_cov, run=cur["run"], t=cur["start_t"])
                reason = ("historical_window_without_linkage_receipt"
                          if wstat == "historical_unmeasured" and qual == "missing_parent_id" else qual)
                gaps.append(reason)
                _maybe_add_c2(group_c2, seen_c2, g_id=g_id, rep=rep, cur=cur, reason=reason, wstat=wstat)
            descendants = _walk_descendants(idx, node)
            for d in descendants:
                if not any(x["pid"] == d["pid"] and x["start_t"] == d["start_t"] for x in q_descs):
                    q_descs.append(d)
        trees.append({
            "instance_id": rep["instance_id"], "variant_id": rep["variant_id"],
            "host": rep["host"], "pid": rep["pid"], "why_sampled": rep["why_sampled"],
            "ancestry": ancestry, "descendants": descendants,
            "uncertain_edges": uncertain, "gaps": gaps,
        })

    unsampled = max(0, pop - len(reps))
    all_complete = bool(reps) and sampled_with_parent == len(reps) and unsampled == 0 and ambiguous_edges == 0 and non_launch == 0
    status = "qualified" if all_complete else ("partial" if q_parents else ("ambiguous" if ambiguous_edges else "unknown"))
    for request in group_c2:
        request["linked"] = bool(g.get("linked"))
    g_lineage = {
        "group_id": g_id, "sampled_count": len(reps), "population_count": pop,
        "unsampled_count": unsampled, "non_launch_proofs": non_launch,
        "unsampled_limit": (
            f"Reconstructed {len(reps)} representative(s) of {pop}; "
            f"{unsampled} unsampled instance(s) may have different ancestry or descendants."
            if unsampled > 0 else "All retained launch instances in this group were inspected."
        ),
        "trees": trees, "qualified_parents": q_parents, "qualified_descendants": q_descs,
        "ambiguous_edges": ambiguous_edges, "missing_links": missing_links, "c2_requests": group_c2,
    }
    pctx = {
        "status": status, "parent_known": all_complete, "descendants_known": bool(q_descs),
        "qualified_parents": q_parents, "qualified_descendants": q_descs,
        "ambiguous_edges": ambiguous_edges, "missing_links": missing_links,
        "sampled_count": len(reps), "population_count": pop, "c2_needed": bool(group_c2),
        "note": (
            f"Qualified parent lineage established for all {len(reps)} instance(s)." if all_complete
            else (f"Partial lineage: {sampled_with_parent}/{len(reps)} sampled with parents ({unsampled} unsampled)."
                  if q_parents else "No verified parent lineage established from retained evidence.")
        ),
    }
    return g_lineage, pctx


def reconstruct_process_lineage(
    ed, command_evidence: dict, *, coverage: dict = None, correlations: dict = None,
) -> dict:
    """Reconstruct C1 selective process lineage from retained evidence and build C2 requests."""
    ce = command_evidence if isinstance(command_evidence, dict) else {}
    by_group_corr = (correlations or {}).get("by_group") or {}
    idx = _load_retained_index(ed)
    link_cov = process_linkage.linkage_coverage(ed)

    c2_requests, seen_c2, process_context, by_group = [], set(), {}, {}
    for g in (ce.get("groups") or ()):
        g_id = str(g.get("group_id") or "")
        g_lin, pctx = _reconstruct_group(g, idx, link_cov, by_group_corr.get(g_id), seen_c2)
        for variant in g.get("variants", ()):
            for instance in variant.get("instances", ()):
                instance.pop("_run", None)
        g["process_lineage"] = g_lin
        by_group[g_id] = g_lin
        process_context[g_id] = pctx
        c2_requests.extend(g_lin["c2_requests"])

    ce["process_lineage"] = {
        "version": 1,
        "linkage_coverage": {
            "total_windows": link_cov["total_windows"],
            "measured_with_links_windows": link_cov["measured_with_links_windows"],
            "measured_empty_windows": link_cov["measured_empty_windows"],
            "historical_unmeasured_windows": link_cov["historical_unmeasured_windows"],
        },
        "c2_requests": c2_requests,
    }
    return {
        "version": 1, "linkage_coverage": link_cov,
        "by_group": by_group, "process_context": process_context, "c2_requests": c2_requests,
    }
