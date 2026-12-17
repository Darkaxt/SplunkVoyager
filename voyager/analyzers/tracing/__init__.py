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

# Strict inline prefilter & unread_hint: ONLY records carrying a W3C traceparent, B3 single/multi header,
# or explicit trace_id / trace.id / request_id / X-Request-ID / correlation_id / X-Correlation-ID / transaction_id.
SHAPE = "|".join((
    r"\btraceparent\b\s*[:=]",
    r'\\?"traceparent\\?"\s*:',
    r"\bx-b3-(?:traceid|spanid)\b\s*[:=]",
    r'\\?"x-b3-(?:traceid|spanid)\\?"\s*:',
    r"(?:^|[\s,{])(?:\\?[\"'])?b3(?:\\?[\"'])?\s*[:=]\s*(?:\\?[\"'])?[0-9a-fA-F]{16}",
    r"\b(?:trace_id|trace\.id|request_id|x-request-id|correlation_id|x-correlation-id|transaction_id|transaction\.id)\b\s*[:=]",
    r'\\?"(?:trace_id|trace|request_id|x-request-id|correlation_id|x-correlation-id|transaction_id|transaction)\\?"\s*:',
))

_KV_META_RE = re.compile(
    r"""(?<![\w.-])(peer|upstream|upstream_addr|duration_ms|latency_ms|request_time|rt|urt|service|tier|operation|outcome|status|tenant|env|environment)\s*=\s*(?:"([^"\r\n]*)"|'([^'\r\n]*)'|([^\s,;\]\)]+))""",
    re.I,
)
_OUTCOME_MAP = {
    "success": "success", "succeeded": "success", "ok": "success", "allow": "success", "allowed": "success",
    "failure": "failure", "failed": "failure", "fail": "failure", "denied": "failure", "deny": "failure",
    "error": "failure", "timeout": "failure",
    "partial": "partial",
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


def _extract_meta(r, text: str) -> dict:
    """Extract small non-raw context (tier, peer, operation, status, outcome, duration_ms, tenant, env, native time)
    from the event's own fields/payload without reading wrapper metadata sub-objects."""
    f = r["fields"]
    payload, head = envelope(text)
    payload_s = payload.strip()
    meta: dict = {}

    if payload_s.startswith("{"):
        try:
            obj = json.loads(payload_s)
        except (ValueError, RecursionError):
            obj = None
        if isinstance(obj, dict):
            flat: dict = {}

            def walk(node: dict, prefix: str, depth: int):
                if depth > 3:
                    return
                for k, v in node.items():
                    kl = str(k).lower()
                    if depth == 0 and kl in _WRAPPER_KEYS and isinstance(v, dict):
                        continue
                    path = f"{prefix}.{kl}" if prefix else kl
                    if isinstance(v, dict):
                        walk(v, path, depth + 1)
                    elif isinstance(v, (str, int, float)) and not isinstance(v, bool):
                        flat.setdefault(path, v)

            walk(obj, "", 0)
            meta["tier"] = _mask(
                _str(flat.get("service.name")) or _str(flat.get("service")) or _str(flat.get("tier"))
                or _str(flat.get("component")) or _str(flat.get("logger"))
            )
            peer = _str(flat.get("peer")) or _str(flat.get("upstream")) or _str(flat.get("upstream_addr"))
            if not peer and (da := _str(flat.get("destination.address"))):
                dp = _str(str(flat["destination.port"])) if "destination.port" in flat else None
                peer = f"{da}:{dp}" if (dp and ":" not in da) else da
            meta["peer"] = _mask(peer)
            meta["operation"] = _mask(
                _str(flat.get("operation")) or _str(flat.get("rpc.method")) or _str(flat.get("db.operation"))
            )
            st_raw = flat.get("status") if "status" in flat else flat.get("http.response.status_code")
            if st_raw is not None and str(st_raw).strip().isdigit():
                meta["status"] = int(str(st_raw).strip())
            out_raw = _str(flat.get("event.outcome")) or _str(flat.get("outcome"))
            if out_raw and (mapped := _OUTCOME_MAP.get(out_raw.lower())):
                meta["outcome"] = mapped
            for key, div in (("duration_ms", 1.0), ("latency_ms", 1.0), ("request_time", 0.001),
                             ("event.duration", 1_000_000.0)):
                if (d := _num_ms(flat.get(key), div)) is not None:
                    meta["duration_ms"] = d
                    break
            meta["tenant"] = (_str(flat.get("tenant")) or _str(flat.get("organization_id")) or "").lower()
            meta["env"] = (_str(flat.get("env")) or _str(flat.get("environment")) or "").lower()
            meta["native_time"] = (
                _str(flat.get("time")) or _str(flat.get("timestamp"))
                or _str(flat.get("@timestamp")) or _str(flat.get("time_dt"))
            )
    else:
        kv: dict[str, str] = {}
        for m in _KV_META_RE.finditer(payload_s):
            val = m.group(2) if m.group(2) is not None else (m.group(3) if m.group(3) is not None else m.group(4))
            kv.setdefault(m.group(1).lower(), val)
        meta["tier"] = _mask(kv.get("service") or kv.get("tier") or (head.get("program") if head else None))
        meta["peer"] = _mask(kv.get("peer") or kv.get("upstream") or kv.get("upstream_addr"))
        meta["operation"] = _mask(kv.get("operation"))
        if (st_s := kv.get("status")) and st_s.isdigit():
            meta["status"] = int(st_s)
        if (out_s := kv.get("outcome")) and (mapped := _OUTCOME_MAP.get(out_s.lower())):
            meta["outcome"] = mapped
        for key, div in (("duration_ms", 1.0), ("latency_ms", 1.0), ("request_time", 0.001),
                         ("rt", 0.001), ("urt", 0.001)):
            if (d := _num_ms(kv.get(key), div)) is not None:
                meta["duration_ms"] = d
                break
        meta["tenant"] = (kv.get("tenant") or "").lower()
        meta["env"] = (kv.get("env") or kv.get("environment") or "").lower()

    # Fall back to family-parsed fields (HTTP method/uri/query/status, App component/time)
    if r["family"] == "http":
        method, uri, query = _str(f.get("method")), _str(f.get("uri")), _str(f.get("query"))
        if method and uri and not meta.get("operation"):
            full_uri = f"{uri}?{query}" if query else uri
            meta["operation"] = f"{method} {ev_mask.mask(full_uri)}"
        if "status" not in meta and (st_f := _str(f.get("status"))) and st_f.isdigit():
            meta["status"] = int(st_f)
    if not meta.get("tier"):
        meta["tier"] = _mask(f.get("component") or (head.get("program") if head else None)
                             or _str(r.get("st")).split(":")[-1] or _str(r.get("host")))
    if "outcome" not in meta and "status" in meta:
        code = meta["status"]
        if 400 <= code <= 599:
            meta["outcome"] = "failure"
        elif 100 <= code < 400:
            meta["outcome"] = "success"
    if "outcome" not in meta:
        meta["outcome"] = "unknown"
    if not meta.get("native_time"):
        meta["native_time"] = _str(f.get("time"))
    return meta


def _order_and_link(hops: list[dict]):
    """Order hops causally using positive span parent->child links (falling back to time/tier/rec for unlinked hops).
    Returns (ordered_hops, causal_edges, missing_parents)."""
    n = len(hops)
    provider_by_span: dict[str, list[int]] = defaultdict(list)
    for i, h in enumerate(hops):
        if h["span_id"]:
            provider_by_span[h["span_id"]].append(i)
        elif h["remote_span_id"]:
            provider_by_span[h["remote_span_id"]].append(i)

    adj: dict[int, list[int]] = defaultdict(list)
    indeg = [0] * n
    causal_edges: list[tuple[int, int]] = []
    missing_parents: list[tuple[str, str]] = []
    seen_edges: set[tuple[int, int]] = set()
    seen_missing: set[tuple[str, str]] = set()

    for child_i, h in enumerate(hops):
        parent_refs = []
        for field in ("parent_span_id", "remote_parent_span_id", "transaction_id"):
            val = h.get(field)
            if val and val != h.get("span_id") and val not in parent_refs:
                parent_refs.append(val)
        for pref in parent_refs:
            cands = [p for p in provider_by_span.get(pref, ()) if p != child_i]
            if len(cands) == 1:
                p_i = cands[0]
                if (p_i, child_i) not in seen_edges:
                    seen_edges.add((p_i, child_i))
                    adj[p_i].append(child_i)
                    indeg[child_i] += 1
                    causal_edges.append((p_i, child_i))
            elif len(cands) == 0:
                if (pref, h["tier"]) not in seen_missing:
                    seen_missing.add((pref, h["tier"]))
                    missing_parents.append((pref, h["tier"]))

    def sort_key(i: int):
        h = hops[i]
        return (h["t"], h["tier"], h["span_id"] or h["remote_span_id"] or "", h["rec"], h["occ"])

    ready = sorted((i for i in range(n) if indeg[i] == 0), key=sort_key)
    order: list[int] = []
    while ready:
        cur = ready.pop(0)
        order.append(cur)
        for nxt in adj.get(cur, ()):
            indeg[nxt] -= 1
            if indeg[nxt] == 0:
                ready.append(nxt)
                ready.sort(key=sort_key)
    if len(order) < n:
        order.extend(sorted((i for i in range(n) if i not in set(order)), key=sort_key))
    return [hops[i] for i in order], causal_edges, missing_parents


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
        """Disk-backed bounded SQLite deduplication and cross-tier grouping (streaming, no caps)."""
        with tempfile.TemporaryDirectory(prefix="sv-tracing-join-") as tmpdir:
            db = sqlite3.connect(str(Path(tmpdir) / "join.db"))
            try:
                db.executescript(
                    "CREATE TABLE hop(k TEXT PRIMARY KEY, t REAL, hop_json TEXT);"
                    "CREATE TABLE evt(k TEXT, eid BLOB, n INTEGER NOT NULL, PRIMARY KEY (k, eid));"
                    "CREATE TABLE prf(k TEXT, eid TEXT, ref TEXT, PRIMARY KEY (k, eid, ref));"
                    "CREATE TABLE grp(gk TEXT, k TEXT, PRIMARY KEY (gk, k));"
                    "CREATE TABLE emitted(sig TEXT PRIMARY KEY);"
                    "CREATE TABLE opq_trace(ok TEXT, trace_id TEXT, PRIMARY KEY (ok, trace_id));"
                    "CREATE TABLE opq_hop(ok TEXT, k TEXT, PRIMARY KEY (ok, k));"
                    "CREATE INDEX grp_by_gk ON grp(gk);"
                    "CREATE INDEX opq_hop_by_ok ON opq_hop(ok);"
                )
                any_rows = False
                for o in self.observations(entities_dir, kind="trace_span"):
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
                        db.execute("INSERT OR IGNORE INTO grp(gk, k) VALUES (?,?)", (gk, k))
                    for ns, val in (("request_id", b.get("request_id")), ("correlation_id", b.get("correlation_id"))):
                        if not val:
                            continue
                        ok = f"{boundary}\x1f{ns}\x1f{val}"
                        db.execute("INSERT OR IGNORE INTO opq_hop(ok, k) VALUES (?,?)", (ok, k))
                        if b.get("trace_id"):
                            db.execute("INSERT OR IGNORE INTO opq_trace(ok, trace_id) VALUES (?,?)", (ok, b["trace_id"]))

                if not any_rows:
                    return

                def load_hops(keys_rows):
                    loaded = []
                    for (k,) in keys_rows:
                        row = db.execute("SELECT hop_json FROM hop WHERE k = ?", (k,)).fetchone()
                        if not row:
                            continue
                        base = json.loads(row[0])
                        max_n = db.execute("SELECT max(n) FROM evt WHERE k = ?", (k,)).fetchone()[0] or 1
                        refs = tuple(db.execute("SELECT eid, ref FROM prf WHERE k = ? ORDER BY eid, ref", (k,)).fetchall())
                        for occ in range(max_n):
                            loaded.append(dict(base, refs=refs, occ=occ))
                    return loaded

                ambiguous_ok = set()
                for (ok, _) in db.execute(
                    "SELECT ok, count(DISTINCT trace_id) FROM opq_trace GROUP BY ok HAVING count(DISTINCT trace_id) > 1"
                ).fetchall():
                    ambiguous_ok.add(ok)
                    _, _, ns, val = ok.split("\x1f", 3)
                    traces = [r[0] for r in db.execute("SELECT trace_id FROM opq_trace WHERE ok = ? ORDER BY trace_id", (ok,))]
                    hops = load_hops(db.execute("SELECT k FROM opq_hop WHERE ok = ? ORDER BY k", (ok,)).fetchall())
                    yield "ambiguous_id", {"namespace": ns, "id": val, "traces": traces, "hops": hops}

                for (ok,) in db.execute("SELECT DISTINCT ok FROM opq_hop ORDER BY ok").fetchall():
                    if ok in ambiguous_ok:
                        continue
                    linked_traces = [r[0] for r in db.execute("SELECT trace_id FROM opq_trace WHERE ok = ?", (ok,))]
                    hop_keys = db.execute("SELECT k FROM opq_hop WHERE ok = ?", (ok,)).fetchall()
                    if len(linked_traces) == 1:
                        tenant, env, _, _ = ok.split("\x1f", 3)
                        gk = f"{tenant}\x1f{env}\x1ftrace\x1f{linked_traces[0]}"
                        for (k,) in hop_keys:
                            db.execute("INSERT OR IGNORE INTO grp(gk, k) VALUES (?,?)", (gk, k))
                    elif len(linked_traces) == 0:
                        for (k,) in hop_keys:
                            db.execute("INSERT OR IGNORE INTO grp(gk, k) VALUES (?,?)", (ok, k))

                grp_rows = db.execute("SELECT DISTINCT gk FROM grp ORDER BY gk").fetchall()
                ns_rank = {"trace": 0, "request_id": 1, "correlation_id": 2}
                grp_rows.sort(key=lambda row: (ns_rank.get(row[0].split("\x1f", 3)[2], 9), row[0]))
                for (gk,) in grp_rows:
                    tenant, env, ns, val = gk.split("\x1f", 3)
                    k_rows = db.execute("SELECT k FROM grp WHERE gk = ? ORDER BY k", (gk,)).fetchall()
                    sig = hashlib.sha1("\x1f".join(r[0] for r in k_rows).encode("utf-8")).hexdigest()
                    if db.execute("SELECT 1 FROM emitted WHERE sig = ?", (sig,)).fetchone():
                        continue
                    hops = load_hops(k_rows)
                    if len(hops) < 2:
                        continue
                    distinct_tiers = {(h["tier"], h["st"], h["host"]) for h in hops}
                    if len(distinct_tiers) < 2:
                        continue
                    db.execute("INSERT OR IGNORE INTO emitted(sig) VALUES (?)", (sig,))
                    yield "chain", {"namespace": ns, "id": val, "tenant": tenant, "env": env, "hops": hops}
            finally:
                db.close()

    def _chain_finding(self, info: dict) -> dict:
        ordered, _, missing = _order_and_link(info["hops"])
        tiers = []
        for h in ordered:
            if not tiers or tiers[-1] != h["tier"]:
                tiers.append(h["tier"])
        path_str = " -> ".join(tiers)
        failed_hops = [h for h in ordered if h["outcome"] == "failure"]
        if failed_hops:
            rule, sev, outcome = "tracing.failure", "medium", "failure"
            first_fail = failed_hops[0]
            title = f"Transaction failed at {first_fail['tier']} ({path_str})"
        else:
            rule, sev = "tracing.chain", "low"
            outs = {h["outcome"] for h in ordered}
            outcome = "success" if outs == {"success"} else "unknown"
            title = f"Traced transaction across {path_str}"

        parts = [f"{info['namespace']} {ev_mask.mask(info['id'])}"]
        if info.get("tenant"):
            parts.append(f"tenant {ev_mask.mask(info['tenant'])}")
        if failed_hops:
            f0 = failed_hops[0]
            op_txt = f" ({f0['operation']})" if f0["operation"] else ""
            parts.append(f"failed at {f0['tier']}{op_txt}")
        durs = [(h["tier"], h["duration_ms"]) for h in ordered if h["duration_ms"] is not None]
        if durs:
            parts.append("durations: " + ", ".join(f"{t} {d:.1f} ms" for t, d in durs))
            slowest = max(durs, key=lambda x: x[1])
            parts.append(f"slowest {slowest[0]} ({slowest[1]:.1f} ms)")
        ops = list(dict.fromkeys(f"{h['tier']}: {h['operation']}" for h in ordered if h["operation"]))
        if ops:
            parts.append("operations: " + ", ".join(ops))
        if missing:
            parts.append("missing parent spans in collected logs: "
                         + ", ".join(f"{pid} before {tier}" for pid, tier in missing))
        sess_refs = sorted({h["session_ref"] for h in ordered if h["session_ref"]})
        if sess_refs:
            parts.append(f"session_ref {sess_refs[0]}")

        accounts = list(dict.fromkeys(h["actor"] for h in ordered if h["actor"]))
        addresses = list(dict.fromkeys(h["client"] for h in ordered if h["client"]))
        times = [h["t"] for h in ordered]
        idxs = sorted({h["idx"] for h in ordered if h["idx"]})
        sts = sorted({h["st"] for h in ordered if h["st"]})
        return {
            "rule": rule,
            "severity": sev,
            "outcome": outcome,
            "title": title,
            "t0": min(times),
            "t1": max(times),
            "count": len(ordered),
            "accounts": accounts,
            "addresses": addresses,
            "hosts": [],
            "idx": idxs[0] if len(idxs) == 1 else "",
            "st": sts[0] if len(sts) == 1 else "",
            "criterion": "HTTP and application records joined across tiers by normalized trace, request or correlation IDs",
            "detail": "; ".join(parts),
            "proof": _proof("traced transaction records", ordered),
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

    def findings(self, entities_dir):
        out = []
        for gkind, info in self._collect_groups(entities_dir):
            if gkind == "ambiguous_id":
                out.append(self._ambiguous_finding(info))
            else:
                out.append(self._chain_finding(info))
        return sorted(out, key=lambda f: (f["t0"], f["rule"], f["title"], f["detail"]))

    def facts(self, entities_dir):
        """Emit directed `called` relations ONLY for positive causal parent->child span links across distinct tiers."""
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
            if gkind != "chain" or info["namespace"] != "trace":
                continue
            hops = info["hops"]
            _, causal_edges, _ = _order_and_link(hops)
            for p_i, c_i in causal_edges:
                src, dst = hops[p_i]["tier"], hops[c_i]["tier"]
                if src and dst and src != dst:
                    add_rel(src, dst, hops[c_i]["t"], f"trace {info['id']}")

        return (
            [entities[k] for k in sorted(entities)],
            [rels[k] for k in sorted(rels)],
        )

    def analyze(self, events, out_dir, options):
        return ""


ANALYZER = Tracing()
