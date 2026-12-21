"""Module 6, Cross-Application Transaction Tracing (docs/modules/tracing.md): a typed analyzer (4i) consuming
`http` and `app` records with a strict inline prefilter over trace, B3, request and correlation keys
(`voyager/families/trace_ids.read_trace_ids`).

Constraints:
- Strict inline prefilter (`SHAPE`): records without trace/B3/request/correlation identifiers are dropped before
  storage. Records already kept by the `auth` or `unix` stores are not stored again.
- Small `trace_span` observations: normalized IDs, tier/host, native time, status/outcome, latency, scoped
  session/request refs, and masked display fields via shared `incident.evidence.mask` (`pivot_graph`). No raw bodies.
- Disk-backed SQLite temporary dedup & chain builder: streaming, no numeric caps, collapses equivalent plain/Base64/
  URL views while retaining all proof refs and repeated real spans.
- Selection versioning (`selection_version = 1` recorded in `an_win.ver`): later selection/field changes never count
  older windows as covered.
- Gaps report what is missing in the collected data (never "rebuild" unless an old pull predates the store).

Upstreams credited in docs/modules/tracing.md (open-telemetry/opentelemetry-python 1e90767, ocsf/ocsf-schema 8f2d17b,
elastic/integrations 3b8ed43).
"""
from __future__ import annotations

import hashlib
import heapq
from itertools import chain
import ipaddress
import json
import re
import sqlite3
import tempfile
from collections import defaultdict
from pathlib import Path

from voyager import common
from voyager.analyzers.anomalies.encoded import MAX_TEXT
from voyager.analyzers.auth.parsers import SUBSTRINGS as _AUTH_SOURCETYPES
from voyager.analyzers.base import Analyzer, record_text
from voyager.analyzers.incident import evidence as ev_mask
from voyager.families.envelope import envelope
from voyager.families.trace_ids import read_trace_ids

_SEP = "\x1f"

# Strict inline prefilter & unread_hint (A3 #116): matches every trace, B3, request and correlation key that
# trace_ids.read_trace_ids reads (including dotted trace.id, http.request.id and nested trace/id, http/request/id),
# case-insensitively across plain, URL and Base64 via Analyzer.may_keep's shared decoder.
SHAPE = "(?i)(?:" + "|".join((
    r"\btraceparent\b\s*[:=]",
    r'\\?"traceparent\\?"\s*:',
    r"\bx-b3-(?:traceid|spanid)\b\s*[:=]",
    r'\\?"x-b3-(?:traceid|spanid)\\?"\s*:',
    r"(?:^|[\s,{])(?:\\?[\"'])?b3(?:\\?[\"'])?\s*[:=]\s*(?:\\?[\"'])?[0-9a-fA-F]{16}",
    r"\b(?:trace_id|trace\.id|request_id|x-request-id|http\.request\.id|correlation_id|x-correlation-id)\b\s*[:=]",
    r'\\?"(?:trace_id|trace\.id|request_id|x-request-id|http\.request\.id|correlation_id|x-correlation-id)\\?"\s*:',
    r'^(?s:(?=.*\\?"trace\\?"\s*:\s*\{)(?=.*\\?"id\\?"\s*:))',
    r'^(?s:(?=.*\\?"http\\?"\s*:\s*\{)(?=.*\\?"request\\?"\s*:\s*\{)(?=.*\\?"id\\?"\s*:))',
)) + ")"

_KV_META_RE = re.compile(
    r"""(?<![\w.-])(peer|upstream|upstream_addr|duration_ms|latency_ms|request_time|rt|urt|service|tier|operation|outcome|result|status|status_code|success|ok|failed|error|tenant|env|environment)\s*=\s*(?:"([^"\r\n]*)"|'([^'\r\n]*)'|([^\s,;\]\)]+))""",
    re.I,
)
_OUTCOME_MAP = {
    "success": "success", "succeeded": "success", "ok": "success", "allow": "success", "allowed": "success",
    "true": "success",
    "failure": "failure", "failed": "failure", "fail": "failure", "denied": "failure", "deny": "failure",
    "error": "failure", "timeout": "failure", "false": "failure",
    "partial": "partial", "unclear": "unclear",
}
_WRAPPER_KEYS = frozenset({"metadata", "meta", "wrapper", "envelope", "collector", "ingest", "agent"})


def _str(v) -> str | None:
    if isinstance(v, str) and (s := v.strip()):
        return s
    return None


def _mask(v) -> str | None:
    s = _str(v)
    return ev_mask.mask(s) if s is not None else None


def _ip(v) -> str | None:
    s = _str(v)
    if not s:
        return None
    try:
        return ipaddress.ip_address(s).compressed
    except ValueError:
        return None


def _is_auth_sourcetype(st: str) -> bool:
    low = (st or "").lower()
    return bool(low) and any(sub in low for sub in _AUTH_SOURCETYPES)


def _rec_key(r, text: str) -> str:
    raw = _SEP.join((r["idx"], r["st"], r["host"], text))
    return hashlib.sha1(raw.encode("utf-8", "replace")).hexdigest()[:16]


def _num_ms(val, div: float = 1.0) -> float | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        num = float(str(val).strip())
    except ValueError:
        return None
    if num < 0 or num != num or num == float("inf"):
        return None
    return round(num / div, 3)


class _JsonObj(list):
    """Distinguishes JSON objects from arrays while preserving duplicate keys during object_pairs_hook decoding."""


def _extract_meta(r, text: str) -> dict:
    """Extract small non-raw context (tier, peer, operation, status, outcome, duration_ms, tenant, env, native time)
    from the event's own fields/payload without reading wrapper metadata sub-objects."""
    f = r["fields"]
    payload, head = envelope(text)
    payload_s = payload.strip()
    meta: dict = {}
    signals: set[str] = set()
    status_codes: list[int] = []
    hard_failure = False

    def add_status(raw_val):
        if raw_val is None or isinstance(raw_val, bool):
            return
        s = str(raw_val).strip()
        if s.isdigit():
            status_codes.append(int(s))

    def add_bool(val, *, true_out="success", false_out="failure"):
        if isinstance(val, bool):
            signals.add(true_out if val else false_out)
        elif isinstance(val, str):
            low = val.strip().lower()
            if low == "true":
                signals.add(true_out)
            elif low == "false":
                signals.add(false_out)

    def add_error_flag(val):
        nonlocal hard_failure
        if isinstance(val, bool):
            if val:
                hard_failure = True
                signals.add("failure")
        elif isinstance(val, str):
            low = val.strip().lower()
            if low == "true":
                hard_failure = True
                signals.add("failure")
            elif low and low != "false":
                signals.add("failure")

    if payload_s.startswith("{"):
        try:
            obj = json.loads(payload_s, object_pairs_hook=_JsonObj)
        except (ValueError, RecursionError):
            obj = None
        if isinstance(obj, _JsonObj):
            flat: dict[str, list] = defaultdict(list)
            bools: dict[str, list[bool]] = defaultdict(list)

            def walk(node: _JsonObj, prefix: str, depth: int):
                if depth > 3:
                    return
                for k, v in node:
                    kl = str(k).lower()
                    if depth == 0 and kl in _WRAPPER_KEYS and isinstance(v, _JsonObj):
                        continue
                    path = f"{prefix}.{kl}" if prefix else kl
                    if isinstance(v, _JsonObj):
                        walk(v, path, depth + 1)
                    elif isinstance(v, bool):
                        bools[path].append(v)
                    elif isinstance(v, (str, int, float)):
                        flat[path].append(v)

            walk(obj, "", 0)

            def first(key: str):
                vals = flat.get(key)
                return vals[0] if vals else None

            meta["tier"] = _mask(
                _str(first("service.name")) or _str(first("service")) or _str(first("tier"))
                or _str(first("component")) or _str(first("logger"))
            )
            peer = _str(first("peer")) or _str(first("upstream")) or _str(first("upstream_addr"))
            if not peer and (da := _str(first("destination.address"))):
                dp_raw = first("destination.port")
                dp = _str(str(dp_raw)) if dp_raw is not None else None
                peer = f"{da}:{dp}" if (dp and ":" not in da) else da
            meta["peer"] = _mask(peer)
            meta["operation"] = _mask(
                _str(first("operation")) or _str(first("rpc.method")) or _str(first("db.operation"))
            )
            for st_key in (
                "status", "status_code", "http.status_code",
                "http.response.status_code", "http.response.status",
                "response.status", "response.status_code",
            ):
                for raw_v in flat.get(st_key, ()):
                    add_status(raw_v)
            for ok_key in ("event.outcome", "outcome", "result"):
                for raw_v in flat.get(ok_key, ()):
                    if (out_raw := _str(raw_v)) and (mapped := _OUTCOME_MAP.get(out_raw.lower())):
                        signals.add(mapped)
            for bk in ("success", "ok", "event.success"):
                for bv in bools.get(bk, ()):
                    add_bool(bv)
                for sv in flat.get(bk, ()):
                    add_bool(sv)
            for fk in ("failed", "is_error"):
                for bv in bools.get(fk, ()):
                    add_bool(bv, true_out="failure", false_out="success")
                for sv in flat.get(fk, ()):
                    add_bool(sv, true_out="failure", false_out="success")
            for ek in ("error", "event.error"):
                for bv in bools.get(ek, ()):
                    add_error_flag(bv)
                for sv in flat.get(ek, ()):
                    add_error_flag(sv)
            for ek in ("error.message", "error.code"):
                if any(_str(v) for v in flat.get(ek, ())):
                    signals.add("failure")
            for key, div in (("duration_ms", 1.0), ("latency_ms", 1.0), ("request_time", 0.001),
                             ("event.duration", 1_000_000.0)):
                if (d := _num_ms(first(key), div)) is not None:
                    meta["duration_ms"] = d
                    break
            meta["tenant"] = (_str(first("tenant")) or _str(first("organization_id")) or "").lower()
            meta["env"] = (_str(first("env")) or _str(first("environment")) or "").lower()
            meta["native_time"] = (
                _str(first("time")) or _str(first("timestamp"))
                or _str(first("@timestamp")) or _str(first("time_dt"))
            )
    else:
        kv_all: dict[str, list[str]] = defaultdict(list)
        for m in _KV_META_RE.finditer(payload_s):
            val = m.group(2) if m.group(2) is not None else (m.group(3) if m.group(3) is not None else m.group(4))
            kv_all[m.group(1).lower()].append(val)

        def kv_first(key: str):
            vals = kv_all.get(key)
            return vals[0] if vals else None

        meta["tier"] = _mask(kv_first("service") or kv_first("tier") or (head.get("program") if head else None))
        meta["peer"] = _mask(kv_first("peer") or kv_first("upstream") or kv_first("upstream_addr"))
        meta["operation"] = _mask(kv_first("operation"))
        for st_key in ("status", "status_code"):
            for raw_v in kv_all.get(st_key, ()):
                add_status(raw_v)
        for ok_key in ("outcome", "result"):
            for out_s in kv_all.get(ok_key, ()):
                if mapped := _OUTCOME_MAP.get(out_s.lower()):
                    signals.add(mapped)
        for bk in ("success", "ok"):
            for bv in kv_all.get(bk, ()):
                add_bool(bv)
        for fv in kv_all.get("failed", ()):
            add_bool(fv, true_out="failure", false_out="success")
        for ev in kv_all.get("error", ()):
            add_error_flag(ev)
        for key, div in (("duration_ms", 1.0), ("latency_ms", 1.0), ("request_time", 0.001),
                         ("rt", 0.001), ("urt", 0.001)):
            if (d := _num_ms(kv_first(key), div)) is not None:
                meta["duration_ms"] = d
                break
        meta["tenant"] = (kv_first("tenant") or "").lower()
        meta["env"] = (kv_first("env") or kv_first("environment") or "").lower()

    # Fall back to family-parsed fields (HTTP method/uri/query/status, App component/time)
    if r["family"] == "http":
        method, uri, query = _str(f.get("method")), _str(f.get("uri")), _str(f.get("query"))
        if method and uri and not meta.get("operation"):
            full_uri = f"{uri}?{query}" if query else uri
            meta["operation"] = f"{method} {ev_mask.mask(full_uri)}"
        add_status(_str(f.get("status")))
    if not meta.get("tier"):
        meta["tier"] = _mask(f.get("component") or (head.get("program") if head else None)
                             or _str(r.get("st")).split(":")[-1] or _str(r.get("host")))
    # Conservative status/outcome conflict resolution (A2 #117, #125): collect ALL top-level and nested signals;
    # any 5xx or explicit error=true is ALWAYS failure; any non-5xx conflict is unclear, never success.
    if status_codes:
        meta["status"] = max(status_codes)
        for code in status_codes:
            if 500 <= code <= 599:
                hard_failure = True
                signals.add("failure")
            elif 400 <= code <= 499:
                signals.add("failure")
            elif 100 <= code < 400:
                signals.add("success")
    if hard_failure:
        meta["outcome"] = "failure"
    elif "success" in signals and (signals - {"success"}):
        meta["outcome"] = "unclear"
    elif "failure" in signals:
        meta["outcome"] = "failure"
    elif "unclear" in signals:
        meta["outcome"] = "unclear"
    elif "partial" in signals:
        meta["outcome"] = "partial"
    elif "success" in signals:
        meta["outcome"] = "success"
    else:
        meta["outcome"] = "unknown"
    if not meta.get("native_time"):
        meta["native_time"] = _str(f.get("time"))
    return meta


def _order_and_link(hops: list[dict]):
    """Order hops causally using explicit local span ownership (`span_id`) and explicit parent evidence
    (`parent_span_id`) ONLY (A1 #114), rejecting any cycle edges, using O(N log N) heapq sort (A5 #118).
    Returns (ordered_hops, causal_edges, missing_parents)."""
    n = len(hops)
    provider_by_span: dict[str, list[int]] = defaultdict(list)
    for i, h in enumerate(hops):
        if h.get("span_id"):
            provider_by_span[h["span_id"]].append(i)

    parent_of: dict[int, int] = {}
    missing_parents: list[tuple[str, str]] = []
    seen_missing: set[tuple[str, str]] = set()

    for child_i, h in enumerate(hops):
        pref = h.get("parent_span_id")
        if not pref or pref == h.get("span_id"):
            continue
        cands = [p for p in provider_by_span.get(pref, ()) if p != child_i]
        if len(cands) == 1:
            parent_of[child_i] = cands[0]
        elif len(cands) == 0:
            if (pref, h["tier"]) not in seen_missing:
                seen_missing.add((pref, h["tier"]))
                missing_parents.append((pref, h["tier"]))

    # O(N) 3-color walk over parent pointers to detect cycles and exclude all cycle edges from causality.
    state = [0] * n   # 0=unvisited, 1=visiting, 2=done
    cycle_nodes: set[int] = set()
    for start in range(n):
        if state[start] != 0 or start not in parent_of:
            continue
        path: list[int] = []
        pos_in_path: dict[int, int] = {}
        cur = start
        while cur is not None and state[cur] == 0:
            state[cur] = 1
            pos_in_path[cur] = len(path)
            path.append(cur)
            cur = parent_of.get(cur)
        if cur is not None and state[cur] == 1:
            cycle_nodes.update(path[pos_in_path[cur]:])
        for node in path:
            state[node] = 2

    adj: dict[int, list[int]] = defaultdict(list)
    indeg = [0] * n
    causal_edges: list[tuple[int, int]] = []
    for child_i, p_i in parent_of.items():
        if p_i in cycle_nodes or child_i in cycle_nodes:
            continue
        adj[p_i].append(child_i)
        indeg[child_i] += 1
        causal_edges.append((p_i, child_i))

    def sort_key(i: int):
        h = hops[i]
        return (h["t"], h["tier"], h.get("span_id") or "", h["rec"], h["occ"])

    heap = [(sort_key(i), i) for i in range(n) if indeg[i] == 0]
    heapq.heapify(heap)
    order: list[int] = []
    while heap:
        _, cur = heapq.heappop(heap)
        order.append(cur)
        for nxt in adj.get(cur, ()):
            indeg[nxt] -= 1
            if indeg[nxt] == 0:
                heapq.heappush(heap, (sort_key(nxt), nxt))
    if len(order) < n:
        seen_ord = set(order)
        order.extend(sorted((i for i in range(n) if i not in seen_ord), key=sort_key))
    return [hops[i] for i in order], causal_edges, missing_parents


def _format_topology(hops: list[dict], causal_edges: list[tuple[int, int]]) -> str:
    """Iteratively render acyclic causal edges as a call graph using an explicit stack (A4 #124: no recursion limit;
    A2 #115: branches rendered as `parent -> [b1, b2]`, never sibling -> sibling, and unlinked contextual hops are
    never merged into the transaction call graph; A2 #118: linear runs compressed into list + join and consumed child
    renders freed immediately so memory stays proportional to output)."""
    if not causal_edges:
        return ""
    children: dict[int, list[int]] = defaultdict(list)
    in_count: dict[int, int] = defaultdict(int)
    involved: set[int] = set()
    for p_i, c_i in causal_edges:
        children[p_i].append(c_i)
        in_count[c_i] += 1
        involved.add(p_i)
        involved.add(c_i)

    def _node_key(i: int):
        return (hops[i]["tier"], hops[i]["t"], hops[i].get("span_id") or "", hops[i]["rec"], hops[i]["occ"])

    for p_i in children:
        if len(children[p_i]) > 1:
            children[p_i].sort(key=_node_key)

    roots = sorted((i for i in involved if in_count[i] == 0), key=_node_key)
    rendered: dict[int, str] = {}

    def _consume(c: int) -> str:
        in_count[c] -= 1
        return rendered.pop(c) if in_count[c] <= 0 else rendered[c]

    def _join_run(prefix: list[int], tail_str: str) -> str:
        if not prefix:
            return tail_str
        parts_rev = [tail_str]
        single: str | None = tail_str
        for u in reversed(prefix):
            tier = hops[u]["tier"]
            if single is not None and tier == single:
                continue
            parts_rev.append(tier)
            single = None
        parts_rev.reverse()
        return " -> ".join(parts_rev)

    for root in roots:
        if root in rendered:
            continue
        stack: list[tuple[int, list[int], int | None]] = [(root, [], None)]
        while stack:
            entry, prefix, tail = stack.pop()
            if entry in rendered:
                continue
            if tail is None:
                run: list[int] = []
                cur = entry
                while True:
                    ch = children.get(cur)
                    if ch and len(ch) == 1 and in_count[ch[0]] == 1 and ch[0] not in rendered:
                        run.append(cur)
                        cur = ch[0]
                    else:
                        break
                ch = children.get(cur)
                if not ch:
                    rendered[entry] = _join_run(run, hops[cur]["tier"])
                else:
                    stack.append((entry, run, cur))
                    for c in reversed(ch):
                        if c not in rendered:
                            stack.append((c, [], None))
            else:
                ch = children[tail]
                sub_dedup = list(dict.fromkeys(_consume(c) for c in ch))
                tail_tier = hops[tail]["tier"]
                if len(sub_dedup) == 1:
                    tail_str = sub_dedup[0] if sub_dedup[0] == tail_tier else f"{tail_tier} -> {sub_dedup[0]}"
                else:
                    tail_str = f"{tail_tier} -> [{', '.join(sub_dedup)}]"
                rendered[entry] = _join_run(prefix, tail_str)

    parts = list(dict.fromkeys(rendered.pop(r) for r in roots))
    return "; ".join(parts)


def _proof(what: str, hops: list[dict]):
    by = {}
    for h in hops:
        g = by.setdefault((h["idx"], h["st"]), {"recs": set(), "times": [], "refs": set()})
        g["recs"].add((h["rec"], h["t"], h["occ"]))
        g["times"].append(h["t"])
        g["refs"].update(h["refs"])
    return [
        {
            "what": what,
            "source": f"{idx} · {st}" if idx and st else (st or idx),
            "count": len(g["recs"]),
            "t0": min(g["times"]),
            "t1": max(g["times"]),
            "records": [{"eid": e, "ref": ref} for e, ref in sorted(g["refs"]) if ref],
        }
        for (idx, st), g in sorted(by.items())
    ]


class Tracing(Analyzer):
    name = "tracing"
    title = "Cross-Application Transaction Tracing"
    description = "multi-tier transaction paths across HTTP and application logs by trace, span, request and correlation keys"
    listed = False
    consumes = {"http": None, "app": None}
    keeps = ("trace_span",)
    selection_version = 1
    prefilter = SHAPE
    unread_hint = SHAPE
    lacking = "without a valid trace, B3, request or correlation identifier"

    def wants(self, r):
        return super().wants(r) and not _is_auth_sourcetype(r["st"])

    def observe(self, con, run, r):
        # Never re-store records owned by the auth store (unix is already excluded by consumes).
        if _is_auth_sourcetype(r["st"]):
            return False
        text = record_text(r)
        if not text:
            return False
        if len(text) > MAX_TEXT:
            return "oversized"

        ids = read_trace_ids(text, mask_session=lambda v: self.scoped(con, "session", v))
        if not ids or not any(ids.get(k) for k in ("trace_id", "request_id", "correlation_id")):
            return False

        meta = _extract_meta(r, text)
        t_nat = common.to_epoch(meta.get("native_time")) if meta.get("native_time") else None
        t = t_nat if (t_nat is not None and t_nat > 1e8) else r["t"]
        f = r["fields"]
        actor = _mask(f.get("user"))
        client = _ip(f.get("client_ip"))
        sess_ref = ids.get("session_ref")
        if not sess_ref and (raw_sess := _str(f.get("session"))):
            sess_ref = self.scoped(con, "session", raw_sess)

        req_key_raw = (
            f"trace:{ids['trace_id']}" if ids.get("trace_id")
            else f"req:{ids['request_id']}" if ids.get("request_id")
            else f"corr:{ids['correlation_id']}"
        )
        req_scoped = self.scoped(con, "request", _SEP.join((meta.get("tenant") or "", meta.get("env") or "", req_key_raw)))
        tier = meta.get("tier") or _mask(r["st"]) or _mask(r["host"]) or "tier"

        body = {
            "t": t, "idx": r["idx"], "st": r["st"], "host": _mask(r["host"]) or "",
            "rec": _rec_key(r, text),
            "tier": tier,
            "peer": meta.get("peer"),
            "operation": meta.get("operation"),
            "status": meta.get("status"),
            "outcome": meta.get("outcome") or "unknown",
            "duration_ms": meta.get("duration_ms"),
            "tenant": meta.get("tenant") or "",
            "env": meta.get("env") or "",
            "actor": actor,
            "client": client,
            "session_ref": sess_ref,
            "trace_id": ids.get("trace_id"),
            "span_id": ids.get("span_id"),
            "parent_span_id": ids.get("parent_span_id"),
            "remote_span_id": ids.get("remote_span_id"),
            "remote_parent_span_id": ids.get("remote_parent_span_id"),
            "transaction_id": ids.get("transaction_id"),
            "request_id": ids.get("request_id"),
            "correlation_id": ids.get("correlation_id"),
            "tracestate_keys": list(ids.get("tracestate_keys") or ()),
        }
        keys = {
            "principal": actor.lower() if actor else None,
            "session": sess_ref,
            "request": req_scoped,
            "object": self.scoped(con, "object", meta["peer"]) if meta.get("peer") else None,
        }
        self.keep(con, run, r, "trace_span", body, keys)
        return True

    def _collect_groups(self, entities_dir):
        """Disk-backed bounded SQLite deduplication and streaming cross-tier grouping (A5 #118: no caps, no
        whole-table fetchall or Python sort over group keys)."""
        obs = iter(self.observations(entities_dir, kind="trace_span"))
        first = next(obs, None)
        if first is None:                # no span: no scratch store is made (a case without tracing records)
            return
        scratch = Path(entities_dir) / ".scratch"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="sv-tracing-join-", dir=scratch) as tmpdir:
            db = sqlite3.connect(str(Path(tmpdir) / "join.db"))
            db.execute("PRAGMA temp_store = FILE")
            try:
                db.executescript(
                    "CREATE TABLE hop(k TEXT PRIMARY KEY, t REAL, hop_json TEXT);"
                    "CREATE TABLE evt(k TEXT, eid BLOB, n INTEGER NOT NULL, PRIMARY KEY (k, eid));"
                    "CREATE TABLE prf(k TEXT, eid TEXT, ref TEXT, PRIMARY KEY (k, eid, ref));"
                    "CREATE TABLE grp(ns_rank INTEGER NOT NULL, gk TEXT NOT NULL, k TEXT NOT NULL, PRIMARY KEY (gk, k));"
                    "CREATE TABLE emitted(sig TEXT PRIMARY KEY);"
                    "CREATE TABLE opq_trace(ok TEXT, trace_id TEXT, PRIMARY KEY (ok, trace_id));"
                    "CREATE TABLE opq_hop(ok TEXT, ns_rank INTEGER NOT NULL, k TEXT, PRIMARY KEY (ok, k));"
                    "CREATE TABLE ambig(ok TEXT PRIMARY KEY);"
                    "CREATE INDEX grp_by_rank_gk ON grp(ns_rank, gk);"
                    "CREATE INDEX opq_hop_by_ok ON opq_hop(ok);"
                )
                any_rows = False
                for o in chain((first,), obs):
                    any_rows = True
                    b = o["body"]
                    k = f"{b['rec']}\x1f{b['t']}"
                    db.execute("INSERT OR IGNORE INTO hop(k, t, hop_json) VALUES (?,?,?)",
                               (k, b["t"], json.dumps(b, sort_keys=True)))
                    db.execute(
                        "INSERT INTO evt(k, eid, n) VALUES (?,?,1) ON CONFLICT(k, eid) DO UPDATE SET n = n + 1",
                        (k, o["eid"]),
                    )
                    db.execute(
                        "INSERT OR IGNORE INTO prf(k, eid, ref) VALUES (?,?,?)",
                        (k, o["eid"].hex(), o["ref"].hex() if o["ref"] else ""),
                    )
                    boundary = f"{b.get('tenant') or ''}\x1f{b.get('env') or ''}"
                    if b.get("trace_id"):
                        gk = f"{boundary}\x1ftrace\x1f{b['trace_id']}"
                        db.execute("INSERT OR IGNORE INTO grp(ns_rank, gk, k) VALUES (0,?,?)", (gk, k))
                    for ns_rank, ns, val in (
                        (1, "request_id", b.get("request_id")),
                        (2, "correlation_id", b.get("correlation_id")),
                    ):
                        if not val:
                            continue
                        ok = f"{boundary}\x1f{ns}\x1f{val}"
                        db.execute("INSERT OR IGNORE INTO opq_hop(ok, ns_rank, k) VALUES (?,?,?)", (ok, ns_rank, k))
                        if b.get("trace_id"):
                            db.execute("INSERT OR IGNORE INTO opq_trace(ok, trace_id) VALUES (?,?)", (ok, b["trace_id"]))

                if not any_rows:
                    return

                db.execute(
                    "INSERT INTO ambig(ok) SELECT ok FROM opq_trace GROUP BY ok HAVING count(DISTINCT trace_id) > 1"
                )
                # Keep trace groups strictly to records that carry a trace_id (A1 #115: never pull request-only
                # hops without a trace_id into a trace group); group pure opaque-ID hops in their own shared context.
                wcur = db.cursor()
                wcur.execute(
                    "INSERT OR IGNORE INTO grp(ns_rank, gk, k) "
                    "SELECT h.ns_rank, h.ok, h.k FROM opq_hop h "
                    "LEFT JOIN opq_trace t ON t.ok = h.ok WHERE t.ok IS NULL"
                )

                # Separate cursors (A3 #123): qcur for group membership queries, hcur exclusively for load_hops
                # point lookups, so an iterating cursor is never reset mid-iteration.
                qcur = db.cursor()
                hcur = db.cursor()

                def load_hops(keys_rows):
                    loaded = []
                    for (k,) in keys_rows:
                        row = hcur.execute("SELECT hop_json FROM hop WHERE k = ?", (k,)).fetchone()
                        if not row:
                            continue
                        base = json.loads(row[0])
                        max_n = hcur.execute("SELECT max(n) FROM evt WHERE k = ?", (k,)).fetchone()[0] or 1
                        refs = tuple(hcur.execute("SELECT eid, ref FROM prf WHERE k = ? ORDER BY eid, ref", (k,)))
                        for occ in range(max_n):
                            loaded.append(dict(base, refs=refs, occ=occ))
                    return loaded

                for (ok,) in db.execute("SELECT ok FROM ambig ORDER BY ok"):
                    _, _, ns, val = ok.split("\x1f", 3)
                    traces = [r[0] for r in qcur.execute("SELECT trace_id FROM opq_trace WHERE ok = ? ORDER BY trace_id", (ok,))]
                    k_rows = list(qcur.execute("SELECT k FROM opq_hop WHERE ok = ? ORDER BY k", (ok,)))
                    hops = load_hops(k_rows)
                    yield "ambiguous_id", {"namespace": ns, "id": val, "traces": traces, "hops": hops}

                for _, gk in db.execute("SELECT DISTINCT ns_rank, gk FROM grp ORDER BY ns_rank, gk"):
                    tenant, env, ns, val = gk.split("\x1f", 3)
                    k_rows = list(qcur.execute("SELECT k FROM grp WHERE gk = ? ORDER BY k", (gk,)))
                    sig = hashlib.sha1("\x1f".join(r[0] for r in k_rows).encode("utf-8")).hexdigest()
                    if qcur.execute("SELECT 1 FROM emitted WHERE sig = ?", (sig,)).fetchone():
                        continue
                    hops = load_hops(k_rows)
                    if len(hops) < 2:
                        continue
                    distinct_tiers = {(h["tier"], h["st"], h["host"]) for h in hops}
                    if len(distinct_tiers) < 2:
                        continue
                    wcur.execute("INSERT OR IGNORE INTO emitted(sig) VALUES (?)", (sig,))
                    yield "chain", {"namespace": ns, "id": val, "tenant": tenant, "env": env, "hops": hops}
            finally:
                db.close()

    def _chain_finding(self, info: dict) -> dict:
        hops = info["hops"]
        ordered, causal_edges, missing = _order_and_link(hops)
        topo = _format_topology(hops, causal_edges)
        # A1 (#115): isolate contextual outcomes — when causal edges exist, ONLY hops in the causal chain
        # participate in transaction outcome, failure attribution, latency, and proof.
        if causal_edges:
            involved = {i for p, c in causal_edges for i in (p, c)}
            involved_ids = {id(hops[i]) for i in involved}
            active_hops = [h for h in ordered if id(h) in involved_ids]
            unlinked_hops = [h for h in ordered if id(h) not in involved_ids]
        else:
            active_hops = ordered
            unlinked_hops = []
        tier_list = list(dict.fromkeys(h["tier"] for h in active_hops))
        failed_hops = [h for h in active_hops if h["outcome"] == "failure"]
        has_unclear = any(h["outcome"] == "unclear" for h in active_hops)

        # A4 (#117): attribute first failing tier ONLY from timestamps (never call/traversal order); ties -> unknown.
        first_fail_tier = None
        first_fail_op = None
        tied_fail_tiers: list[str] = []
        if failed_hops:
            min_t = min(h["t"] for h in failed_hops)
            earliest_hops = [h for h in failed_hops if h["t"] == min_t]
            earliest_tiers = sorted({h["tier"] for h in earliest_hops})
            if len(earliest_tiers) == 1:
                first_fail_tier = earliest_tiers[0]
                ops_at_fail = [h["operation"] for h in earliest_hops if h["operation"]]
                first_fail_op = ops_at_fail[0] if ops_at_fail else None
            else:
                tied_fail_tiers = earliest_tiers

        scope_phrase = f"within {tier_list[0]}" if len(tier_list) == 1 else f"across {', '.join(tier_list)}"
        if failed_hops:
            rule, sev, outcome = "tracing.failure", "medium", "failure"
            if causal_edges:
                if first_fail_tier:
                    title = f"Transaction failed at {first_fail_tier} ({topo})"
                else:
                    title = f"Transaction failed across {', '.join(tied_fail_tiers)} (first failing tier unknown; {topo})"
            else:
                if first_fail_tier:
                    title = f"Failure observed in shared {info['namespace']} context at {first_fail_tier} ({', '.join(tier_list)})"
                else:
                    title = f"Failure observed in shared {info['namespace']} context (first failing tier unknown; {', '.join(tier_list)})"
        else:
            rule, sev = "tracing.chain", "low"
            outs = {h["outcome"] for h in active_hops}
            outcome = "unclear" if has_unclear else ("success" if outs == {"success"} else "unknown")
            if causal_edges:
                if len(tier_list) == 1 and "->" not in topo:
                    title = f"Traced transaction within {tier_list[0]}"
                else:
                    title = f"Traced transaction across {topo}"
            else:
                title = f"Shared {info['namespace']} context {scope_phrase}"

        parts = [f"{info['namespace']} {ev_mask.mask(info['id'])}"]
        if info.get("tenant"):
            parts.append(f"tenant {ev_mask.mask(info['tenant'])}")
        if not causal_edges:
            parts.append(f"seen in the same {info['namespace']} without causal parent->child span links")
        if failed_hops:
            if first_fail_tier:
                op_txt = f" ({first_fail_op})" if first_fail_op else ""
                parts.append(f"failed at {first_fail_tier}{op_txt}")
            else:
                parts.append(f"failing tiers tied at earliest timestamp ({', '.join(tied_fail_tiers)}); first failing tier unknown")
        elif has_unclear:
            parts.append("conflicting status and outcome signals (outcome unclear)")
        durs = [(h["tier"], h["duration_ms"]) for h in active_hops if h["duration_ms"] is not None]
        if durs:
            parts.append("durations: " + ", ".join(f"{t} {d:.1f} ms" for t, d in durs))
            slowest = max(durs, key=lambda x: x[1])
            parts.append(f"slowest {slowest[0]} ({slowest[1]:.1f} ms)")
        ops = list(dict.fromkeys(f"{h['tier']}: {h['operation']}" for h in active_hops if h["operation"]))
        if ops:
            parts.append("operations: " + ", ".join(ops))
        if causal_edges and missing:
            present_spans = {h["span_id"] for h in hops if h.get("span_id")}
            causal_missing: list[tuple[str, str]] = []
            seen_cm: set[tuple[str, str]] = set()
            for h in active_hops:
                pref = h.get("parent_span_id")
                if pref and pref != h.get("span_id") and pref not in present_spans:
                    key = (pref, h["tier"])
                    if key not in seen_cm:
                        seen_cm.add(key)
                        causal_missing.append(key)
            unlinked_missing: list[tuple[str, str]] = []
            seen_um: set[tuple[str, str]] = set()
            for h in unlinked_hops:
                pref = h.get("parent_span_id")
                if pref and pref != h.get("span_id") and pref not in present_spans:
                    key = (pref, h["tier"])
                    if key not in seen_cm and key not in seen_um:
                        seen_um.add(key)
                        unlinked_missing.append(key)
        else:
            causal_missing = missing
            unlinked_missing = []
        if causal_missing:
            parts.append("missing parent spans in collected logs: "
                         + ", ".join(f"{pid} before {tier}" for pid, tier in causal_missing))
        if unlinked_missing:
            parts.append("unlinked spans in same trace missing parent: "
                         + ", ".join(f"{pid} before {tier}" for pid, tier in unlinked_missing))
        sess_refs = sorted({h["session_ref"] for h in active_hops if h["session_ref"]})
        if sess_refs:
            parts.append(f"session_ref {sess_refs[0]}")

        accounts = list(dict.fromkeys(h["actor"] for h in active_hops if h["actor"]))
        addresses = list(dict.fromkeys(h["client"] for h in active_hops if h["client"]))
        times = [h["t"] for h in active_hops]
        idxs = sorted({h["idx"] for h in active_hops if h["idx"]})
        sts = sorted({h["st"] for h in active_hops if h["st"]})
        return {
            "rule": rule,
            "severity": sev,
            "outcome": outcome,
            "title": title,
            "t0": min(times),
            "t1": max(times),
            "count": len(active_hops),
            "accounts": accounts,
            "addresses": addresses,
            "hosts": [],
            "idx": idxs[0] if len(idxs) == 1 else "",
            "st": sts[0] if len(sts) == 1 else "",
            "criterion": ("HTTP and application spans linked by explicit parent->child span IDs"
                          if causal_edges else
                          "HTTP and application records observed sharing the same trace, request or correlation ID"),
            "detail": "; ".join(parts),
            "proof": _proof("traced transaction records", active_hops),
        }

    def _ambiguous_finding(self, info: dict) -> dict:
        hops = sorted(info["hops"], key=lambda h: (h["t"], h["tier"], h["rec"], h["occ"]))
        times = [h["t"] for h in hops]
        id_masked = ev_mask.mask(info["id"])
        traces = info["traces"]
        accounts = list(dict.fromkeys(h["actor"] for h in hops if h["actor"]))
        addresses = list(dict.fromkeys(h["client"] for h in hops if h["client"]))
        return {
            "rule": "tracing.ambiguous_id",
            "severity": "medium",
            "outcome": "unknown",
            "title": f"Ambiguous {info['namespace']} reused across {len(traces):,} distinct traces",
            "t0": min(times),
            "t1": max(times),
            "count": len(hops),
            "accounts": accounts,
            "addresses": addresses,
            "hosts": [],
            "idx": "",
            "st": "",
            "criterion": "an opaque request or correlation ID observed across multiple distinct distributed traces",
            "detail": f"{info['namespace']} {id_masked} appeared in {len(traces):,} distinct traces ({', '.join(traces)}); traces kept separate",
            "proof": _proof("ambiguous correlation records", hops),
        }

    def _scan(self, entities_dir, *, want_findings: bool, want_facts: bool):
        out = []
        entities = {}
        rels = {}

        def add_ent(kind, eid):
            entities[(kind, eid)] = {"kind": kind, "id": eid, "attributes": {}}

        def add_rel(src, dst, t, evidence):
            add_ent("host", src)
            add_ent("host", dst)
            key = (src, "called", dst)
            cur = rels.get(key)
            if cur is None:
                rels[key] = {"source": src, "target": dst, "kind": "called",
                             "first": t, "last": t, "count": 1, "evidence": evidence}
            else:
                cur["count"] += 1
                if t is not None:
                    cur["first"] = t if cur["first"] is None else min(cur["first"], t)
                    cur["last"] = t if cur["last"] is None else max(cur["last"], t)

        for gkind, info in self._collect_groups(entities_dir):
            if want_findings:
                if gkind == "ambiguous_id":
                    out.append(self._ambiguous_finding(info))
                else:
                    out.append(self._chain_finding(info))
            if want_facts and gkind == "chain" and info["namespace"] == "trace":
                hops = info["hops"]
                _, causal_edges, _ = _order_and_link(hops)
                for p_i, c_i in causal_edges:
                    src, dst = hops[p_i]["tier"], hops[c_i]["tier"]
                    if src and dst and src != dst:
                        add_rel(src, dst, hops[c_i]["t"], f"trace {info['id']}")

        findings_out = sorted(out, key=lambda f: (f["t0"], f["rule"], f["title"], f["detail"])) if want_findings else []
        facts_out = (
            ([entities[k] for k in sorted(entities)], [rels[k] for k in sorted(rels)])
            if want_facts else ([], [])
        )
        return findings_out, facts_out

    def findings_and_facts(self, entities_dir):
        return self._scan(entities_dir, want_findings=True, want_facts=True)

    def findings(self, entities_dir):
        return self._scan(entities_dir, want_findings=True, want_facts=False)[0]

    def facts(self, entities_dir):
        """Emit directed `called` relations ONLY for positive causal parent->child span links across distinct tiers."""
        return self._scan(entities_dir, want_findings=False, want_facts=True)[1]

    def analyze(self, events, out_dir, options):
        return ""


ANALYZER = Tracing()
