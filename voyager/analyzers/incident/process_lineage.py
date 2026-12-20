"""Stage C1: Selective process lineage reconstruction and C2 missing-evidence interface.

Reconstructs qualified ancestry and descendants for deterministic representative instances
per behavioural group from retained evidence first (proc_link, historical actions starts/ends,
successful Linux audit_group execve/execveat). Rejects ended/future/undated/incompatible/ambiguous
links, zero/colliding GUIDs, and cycles; uses identical verified parent resolution for multi-hop
descendants with no silent hop cap; scopes window receipts by run/host and half-open bounds; and
restricts C2 missing-evidence requests to relevant Windows process evidence.
"""
from __future__ import annotations

from array import array
from collections import deque
from .command_spool import ordered_instances
from contextlib import closing
import hashlib
import statistics

from voyager import common, lineage_recovery, process_linkage, published
from .lineage_index import RetainedIndex, compatible as _images_compatible, image as _norm_img
from voyager.analyzers.incident.win_match import _norm_host, _norm_pid, _short_proc

_C2_LOOKBACK_S = 3600.0
_C2_LOOKAHEAD_S = 60.0


def _hid(prefix: str, *parts) -> str:
    raw = "\x1f".join(str(p or "") for p in parts).encode("utf-8", "replace")
    return f"{prefix}-{hashlib.blake2b(raw, digest_size=6).hexdigest()}"


def _load_retained_index(ed, hosts=(), coverage=None):
    return RetainedIndex(ed, hosts, coverage if coverage is not None else process_linkage.linkage_coverage(ed))


def _is_alive_at(rec: dict, t: float) -> bool:
    if rec["start_t"] > t:
        return False
    if rec["end_t"] is not None and t > rec["end_t"]:
        return False
    if rec["next_start"] is not None and t >= rec["next_start"]:
        return False
    return True


def _resolve_node(
    idx: RetainedIndex, host: str, pid: str, t: float | None,
    *, expected_proc: str = "", expected_guid: str = "",
) -> tuple[dict | None, str]:
    """Strictly resolve a launch instance at timestamp t (no future grace, ended PID, or undated match)."""
    if t is None:
        return None, "missing_timestamp"
    if expected_guid:
        ng = process_linkage._norm_guid(expected_guid)
        if not ng:
            return None, "zero_guid"
        cand, collision = idx.guid(host, ng)
        if collision:
            return None, "guid_collision"
        if not cand or not _is_alive_at(cand, t):
            return None, "no_retained_start"
        if pid and cand["pid"] != pid:
            return None, "conflicting_guid"
        if not _images_compatible(expected_proc, cand["proc"]):
            return None, "incompatible_image"
        return cand, "exact_guid"

    alive = [r for r in idx.candidates(host, pid, t) if _is_alive_at(r, t)]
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


def _resolve_parent(idx: RetainedIndex, node: dict) -> tuple[dict | None, str]:
    """Strictly resolve parent of node; conflicting/missing ppguid never falls through to PID."""
    host, t = node["host"], node["start_t"]
    if node["ppguid"]:
        cand, collision = idx.guid(host, node["ppguid"])
        if collision:
            return None, "guid_collision"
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
    alive = [r for r in idx.candidates(host, node["ppid"], t) if r["node_id"] != node["node_id"] and _is_alive_at(r, t)]
    if not alive:
        return None, "parent_start_missing_in_retained_evidence"
    compat = [c for c in alive if _images_compatible(node["parent_proc"], c["proc"])]
    if not compat:
        return None, "incompatible_parent_image"
    if len(compat) > 1:
        return None, "ambiguous_pid_reuse"
    if compat[0]["start_t"] >= t or compat[0]["end_t"] == t:
        return None, "parent_order_unconfirmed"
    if not idx.covered(compat[0], node):
        return None, "parent_lifetime_coverage_gap"
    return compat[0], "pid_lifetime"


def _walk_ancestry(idx: RetainedIndex, node: dict) -> tuple[list, list, list]:
    """Walk full acyclic ancestry chain (no silent hop cap); returns (ancestry, uncertain, gap_nodes)."""
    ancestry, uncertain, gap_nodes = [], [], []
    visited = {node["node_id"]}
    cur = node
    while True:
        parent, qual = _resolve_parent(idx, cur)
        if parent is None:
            if qual in ("ambiguous_pid_reuse", "conflicting_parent_guid", "guid_collision",
                        "incompatible_parent_image", "zero_guid", "parent_order_unconfirmed", "parent_lifetime_coverage_gap"):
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


def _walk_descendants(idx: RetainedIndex, root: dict) -> list:
    """BFS multi-hop descendants verified via identical _resolve_parent resolution (no hop cap)."""
    out = []
    visited = {root["node_id"]}
    q = deque([root])
    while q:
        cur = q.popleft()
        for ch in idx.children(cur):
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
    if not run:
        return "historical_unmeasured"
    statuses = set()
    routes = {run}
    if '/origins/' in run:
        routes.add(lineage_recovery.recovery_route(run))
    for w in link_cov["windows"]:
        if w.get("run") not in routes:
            continue
        lo, hi = w.get("earliest"), w.get("latest")
        if lo is not None and hi is not None and lo <= t < hi and w.get("ver") == process_linkage.LINKAGE_VERSION:
            statuses.add(w["status"])
    if "measured_with_links" in statuses:
        return "measured_with_links"
    if "partial_or_incomplete" in statuses:
        return "partial_or_incomplete"
    if "measured_empty" in statuses:
        return "measured_empty"
    return "historical_unmeasured"


def _representative(g, v, inst):
    return {
        "instance_id": str(inst.get("instance_id") or _hid("CI", g.get("group_id"), inst.get("pid"), inst.get("launch_t"))),
        "variant_id": str(v.get("variant_id") or ""),
        "host": _norm_host(inst.get("host") or g.get("host") or ""),
        "pid": _norm_pid(inst.get("pid") or ""),
        "t": float(inst["launch_t"]),
        "proc": str(g.get("executable") or ""),
        "source": str(inst.get("source") or (g.get("provenance") or [""])[0]),
        "family": str(inst.get("family") or ""),
        "_run": str(inst.get("_run") or ""),
        "_origin_hash": inst.get("_origin_hash") or "",
        "suspicious_reasons": v.get("suspicious_reasons"),
        "is_exception": v.get("is_exception"),
    }


def _parent_image(idx, item):
    node, _ = _resolve_node(idx, item["host"], item["pid"], item["t"], expected_proc=item["proc"])
    if node and node["start_t"] == item["t"]:
        parent, _ = _resolve_parent(idx, node)
        if parent:
            return _norm_img(parent["proc"])
    return ""


def _select_representatives(g: dict, corr: dict | None = None, idx=None) -> tuple[list, int, int]:
    """One pass in launch order. Keep sampled witnesses and compact intervals, not a second list of proofs."""
    pop, non_launch, launches = ordered_instances(g)
    chosen = {}

    def _pick(item: dict, reason: str):
        iid = item["instance_id"]
        if iid not in chosen:
            chosen[iid] = dict(item, why_sampled=[reason])
        elif reason not in chosen[iid]["why_sampled"]:
            chosen[iid]["why_sampled"].append(reason)

    exp_t = (corr or {}).get("earliest_exposure_t")
    failed = set((corr or {}).get("failure_instances") or ())
    seen_sus, seen_parents = set(), set()
    sampled_routine_change = False
    previous = last_failure = previous_parent = max_item = before = after = None
    max_gap, gaps = 0, array('d')
    for i, (v, inst) in enumerate(launches):
        item = _representative(g, v, inst)
        if not i:
            _pick(item, "first_seen")
        if pop > 1 and i == pop - 1:
            _pick(item, "last_seen")
        if pop > 1 and i == pop // 2:
            _pick(item, "typical")
        if idx and pop > 1:
            image = _parent_image(idx, item)
            if image:
                if previous_parent and image not in seen_parents:
                    _pick(previous_parent, "before_parent_change")
                    _pick(item, "parent_change")
                seen_parents.add(image)
                previous_parent = item
        if exp_t is not None:
            if item["t"] < exp_t:
                before = item
            elif after is None:
                after = item
        if item["instance_id"] in failed:
            if not last_failure:
                _pick(item, "correlated_failure")
            last_failure = item
        deviation = item["suspicious_reasons"] or item["is_exception"]
        if previous:
            # Ordinary variations of a volatile argument do not each warrant a tree.
            # Retain a before/after example and every distinct material deviation.
            if (item["variant_id"] != previous["variant_id"] and item["variant_id"] not in seen_sus
                    and (deviation or not sampled_routine_change)):
                if not deviation:
                    sampled_routine_change = True
                _pick(previous, "before_change")
                _pick(item, "after_change")
            gap = item["t"] - previous["t"]
            gaps.append(gap)
            if gap > max_gap:
                max_gap, max_item = gap, item
        if deviation and item["variant_id"] not in seen_sus:
            _pick(item, "suspicious_deviation")
            seen_sus.add(item["variant_id"])
        previous = item
    if last_failure:
        _pick(last_failure, "correlated_failure")
    if before:
        _pick(before, "before_exposure")
    if after:
        _pick(after, "after_exposure")
    if pop >= 4:
        med = statistics.median(gaps)
        if med > 0 and max_gap >= med * 2.5:
            _pick(max_item, "unusual_time")
    return list(chosen.values()), pop, non_launch


def _unfinished_requests(ed, windows):
    """Keep the original bounds across an interrupted multi-window recovery, never widen a receipt."""
    from voyager.origin_process import _missing
    from collections import defaultdict
    sources = {lineage_recovery.recovery_route(w['run']): w['run'] for w in windows
               if '/origins/' in w['run'] and not lineage_recovery.is_recovery_route(w['run'])}
    measured, historical = defaultdict(list), defaultdict(list)
    for w in windows:
        span = w['earliest'], w['latest']
        if None in span:
            continue
        if w['run'] in sources and w['ver'] == process_linkage.LINKAGE_VERSION:
            measured[lineage_recovery.run_hash(sources[w['run']])].append(span)
        elif w['status'] == 'historical_unmeasured' and '/origins/' in w['run']:
            historical[lineage_recovery.run_hash(w['run'])].append(span)
    pending = defaultdict(list)
    if not ed or not measured:
        return pending
    previous = common.read_json(published.path(ed, lineage_recovery.FOUND), [])
    for req in previous if isinstance(previous, list) else ():
        if not isinstance(req, dict) or req.get('linked') is not True or req.get('window_status') != 'historical_unmeasured':
            continue
        key, bounds = req.get('_run'), req.get('bounds')
        if not isinstance(key, str) or key not in measured or not isinstance(bounds, dict):
            continue
        lo, hi = bounds.get('earliest'), bounds.get('latest')
        if not isinstance(lo, (int, float)) or not isinstance(hi, (int, float)) or not lo < hi:
            continue
        if not any(a < hi and lo < b for a, b in measured[key]):
            continue
        # A request clipped by the case boundary has no work beyond the historical pull.
        if any(next(_missing(max(a, lo), min(b, hi), measured[key]), None)
               for a, b in historical[key] if a < hi and lo < b):
            pending[key, str(req.get('origin')), str(req.get('pid'))].append((lo, hi))
    return pending


def _maybe_add_c2(c2_list: list, seen_c2: set, *, g_id: str, rep: dict, cur: dict | None,
                  reason: str, wstat: str, pending: dict) -> None:
    """Restrict C2 requests strictly to relevant Windows process evidence with host, source, PID and time."""
    fam = (cur["family"] if cur else rep.get("family")) or ""
    src = (cur["source"] if cur else rep.get("source")) or ""
    if fam == "linux" or src.lower().startswith("linux"):
        return
    host = (cur["host"] if cur else rep.get("host")) or ""
    pid = (cur["pid"] if cur else rep.get("pid")) or ""
    t = cur["start_t"] if cur else rep.get("t")
    if not host or not pid or t is None or not src:
        return
    run = cur["run"] if cur else rep.get("_run")
    key = lineage_recovery.run_hash(run) if run else rep.get("_origin_hash", "")
    lo, hi = t - _C2_LOOKBACK_S, t + _C2_LOOKAHEAD_S
    if wstat != "historical_unmeasured":
        prior = next(((a, b) for a, b in pending.get((key, host, pid), ()) if a <= t < b), None)
        if not prior:
            return
        lo, hi = max(lo, prior[0]), min(hi, prior[1])
    c2_key = (host, rep["instance_id"], reason)
    if c2_key in seen_c2:
        return
    seen_c2.add(c2_key)
    c2_list.append({
        "_run": key,
        "request_id": _hid("C2R", host, rep["instance_id"], reason),
        "origin": host, "instance_id": rep["instance_id"], "group_id": g_id,
        "source": src, "pid": pid,
        "ppid": cur["ppid"] if cur else "", "pguid": cur["pguid"] if cur else "",
        "ppguid": cur["ppguid"] if cur else "",
        "reason": reason if wstat == "historical_unmeasured" else "unfinished_lookback",
        "window_status": "historical_unmeasured", "bounds": {"earliest": lo, "latest": hi},
    })


def _reconstruct_group(g: dict, idx: RetainedIndex, link_cov: dict, corr: dict | None, seen_c2: set) -> tuple[dict, dict]:
    """Reconstruct C1 lineage for one command group and return (group_lineage, group_process_context)."""
    g_id = str(g.get("group_id") or "")
    reps, pop, non_launch = _select_representatives(g, corr, idx)
    trees, q_parents, q_descs, group_c2 = [], {}, {}, []
    ambiguous_edges = missing_links = sampled_with_parent = 0

    for rep in reps:
        node, res_reason = _resolve_node(idx, rep["host"], rep["pid"], rep["t"], expected_proc=rep["proc"])
        ancestry, descendants, uncertain, gaps = [], [], [], []
        if node is None:
            missing_links += 1
            route = rep["_run"] or idx.origins.get(rep["_origin_hash"], "")
            wstat = _window_status_for(link_cov, run=route, t=rep["t"])
            reason = ("historical_window_without_linkage_receipt" if wstat == "historical_unmeasured"
                      else ("measured_empty_window" if wstat == "measured_empty" else res_reason))
            if wstat == "partial_or_incomplete":
                reason = "partial_or_incomplete"
            if res_reason in ("ambiguous_pid_reuse", "guid_collision", "incompatible_image"):
                uncertain.append({"edge": "launch", "pid": rep["pid"], "reason": res_reason})
                ambiguous_edges += 1
            gaps.append(reason)
            _maybe_add_c2(group_c2, seen_c2, g_id=g_id, rep=rep, cur=None, reason=reason, wstat=wstat, pending=idx.pending)
        else:
            ancestry, uncertain, gap_nodes = _walk_ancestry(idx, node)
            ambiguous_edges += len(uncertain)
            if ancestry:
                sampled_with_parent += 1
                for p in ancestry:
                    q_parents.setdefault((p["host"], p["pid"], p["start_t"]), p)
            for cur, qual in gap_nodes:
                missing_links += 1
                wstat = _window_status_for(link_cov, run=cur["run"], t=cur["start_t"])
                reason = ("historical_window_without_linkage_receipt"
                          if wstat == "historical_unmeasured" and qual == "missing_parent_id" else qual)
                if wstat in ("partial_or_incomplete", "measured_empty"):
                    reason = wstat
                gaps.append(reason)
                _maybe_add_c2(group_c2, seen_c2, g_id=g_id, rep=rep, cur=cur, reason=reason, wstat=wstat, pending=idx.pending)
            descendants = _walk_descendants(idx, node)
            for d in descendants:
                q_descs.setdefault((d["host"], d["pid"], d["start_t"]), d)
        trees.append({
            "instance_id": rep["instance_id"], "variant_id": rep["variant_id"],
            "host": rep["host"], "pid": rep["pid"], "why_sampled": rep["why_sampled"],
            "ancestry": ancestry, "descendants": descendants,
            "uncertain_edges": uncertain, "gaps": gaps,
        })

    unsampled = max(0, pop - len(reps))
    q_parents, q_descs = list(q_parents.values()), list(q_descs.values())
    immediate_known = bool(reps) and sampled_with_parent == len(reps) and unsampled == 0 and ambiguous_edges == 0 and non_launch == 0
    all_complete = immediate_known and not missing_links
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
        "status": status, "parent_known": immediate_known, "ancestry_complete": all_complete, "descendants_known": bool(q_descs),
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
    link_cov = process_linkage.linkage_coverage(ed)
    groups = ce.get("groups") or ()
    hosts = {_norm_host(g.get("host")) for g in groups if g.get("process_instances")}
    c2_requests, seen_c2, process_context, by_group = [], set(), {}, {}
    with closing(_load_retained_index(ed, hosts, link_cov)) as idx:
        idx.pending = _unfinished_requests(ed, link_cov["windows"])
        for g in groups:
            g_id = str(g.get("group_id") or "")
            g_lin, pctx = _reconstruct_group(g, idx, link_cov, by_group_corr.get(g_id), seen_c2)
            for variant in g["variants"] if isinstance(g.get("variants"), list) else ():
                if isinstance(variant.get("instances"), list):
                    for instance in variant["instances"]:
                        instance.pop("_run", None)
            g["process_lineage"] = g_lin
            by_group[g_id] = g_lin
            process_context[g_id] = pctx
            c2_requests.extend(g_lin["c2_requests"])

    ce["process_lineage"] = {
        "version": 1,
        "linkage_coverage": {
            "partial_windows": link_cov["partial_windows"],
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
