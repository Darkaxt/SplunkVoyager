"""Shared scaffolding for built-in typed (4i) analyzers (#226, #223, #224).

Provides uniform value masking/parsing, typed detail-slot assembly, disk-backed SQLite
observation deduplication (`evt`/`prf`), streaming proof-reference aggregation (keeping
only running aggregates and record references in open episodes — never resident row
bodies), graph-fact collection, and single-pass temporary SQLite execution.
"""
from __future__ import annotations

import ipaddress
import math
import sqlite3
import tempfile
from pathlib import Path

from voyager.analyzers.incident import evidence as ev_mask

DEDUP_TABLES_SQL = (
    "CREATE TABLE evt(k TEXT, eid BLOB, n INTEGER NOT NULL, PRIMARY KEY (k, eid));"
    "CREATE TABLE prf(k TEXT, eid TEXT, ref TEXT, PRIMARY KEY (k, eid, ref));"
)


def mask(v) -> str:
    s = str(v or "").strip()
    return ev_mask.mask(s) if s else ""


def ip(v) -> str:
    try:
        return ipaddress.ip_address(str(v or "").strip()).compressed
    except ValueError:
        return ""


SQLITE_INT_MAX = (1 << 63) - 1


def int_or_none(v, *, nonneg: bool = False, max_val: int | None = None) -> int | None:
    s = str(v or "").strip()
    if not s:
        return None
    if max_val is not None and len(s.lstrip("+-0")) > 30 and s.lstrip("+-").isascii() and s.lstrip("+-").isdecimal():
        return None
    try:
        n = int(s)
    except ValueError:
        try:
            f = float(s)
        except ValueError:
            return None
        if not math.isfinite(f):
            return None
        n = int(f)
    if nonneg and n < 0:
        return None
    if max_val is not None and n > max_val:
        return None
    return n


def float_or_none(v) -> float | None:
    s = str(v or "").strip()
    if not s:
        return None
    try:
        n = float(s)
        return n if math.isfinite(n) else None
    except ValueError:
        return None


def is_valid_number(v: str) -> bool:
    return float_or_none(v) is not None


def is_decimal_code(v: str) -> bool:
    s = (v or "").strip()
    return bool(s) and s.isascii() and s.isdecimal()


def detail_parts(slots: list[tuple[str, str, str]]) -> tuple[str, list[tuple[str, str]]]:
    parts: list[tuple[str, str]] = []
    for styp, prefix, val in slots:
        if val:
            if parts:
                parts.append(("text", "; "))
            if prefix:
                parts.append(("text", prefix))
            parts.append((styp, val))
    return "".join(t for _, t in parts), parts


class ProofAgg:
    """Running proof-reference aggregate for open episodes (#224): stores only per-source
    counts, min/max timestamps, and deduplicated (eid, ref) pairs — never parsed row bodies."""

    __slots__ = ("count", "t0", "t1", "_by_src")

    def __init__(self):
        self.count = 0
        self.t0: float | None = None
        self.t1: float | None = None
        self._by_src: dict[str, dict] = {}

    def add(self, idx: str, st: str, t: float | None, refs, extra_refs=(), *, default_src: str = "") -> None:
        self.count += 1
        if t is not None:
            self.t0 = t if self.t0 is None or t < self.t0 else self.t0
            self.t1 = t if self.t1 is None or t > self.t1 else self.t1
        src = f"{idx} · {st}" if idx and st else (st or default_src)
        bucket = self._by_src.get(src)
        if bucket is None:
            bucket = {"count": 0, "t0": None, "t1": None, "recs": [], "_seen": set()}
            self._by_src[src] = bucket
        bucket["count"] += 1
        if t is not None:
            bucket["t0"] = t if bucket["t0"] is None or t < bucket["t0"] else bucket["t0"]
            bucket["t1"] = t if bucket["t1"] is None or t > bucket["t1"] else bucket["t1"]
        seen = bucket["_seen"]
        recs = bucket["recs"]
        for pair in tuple(refs) + tuple(extra_refs or ()):
            key = (pair[0], pair[1])
            if key not in seen:
                seen.add(key)
                recs.append({"eid": key[0], "ref": key[1]})

    def merge(self, other: ProofAgg) -> None:
        self.count += other.count
        if other.t0 is not None:
            self.t0 = other.t0 if self.t0 is None or other.t0 < self.t0 else self.t0
        if other.t1 is not None:
            self.t1 = other.t1 if self.t1 is None or other.t1 > self.t1 else self.t1
        for src, ob in other._by_src.items():
            bucket = self._by_src.get(src)
            if bucket is None:
                self._by_src[src] = {
                    "count": ob["count"], "t0": ob["t0"], "t1": ob["t1"],
                    "recs": list(ob["recs"]), "_seen": set(ob["_seen"]),
                }
                continue
            bucket["count"] += ob["count"]
            if ob["t0"] is not None:
                bucket["t0"] = ob["t0"] if bucket["t0"] is None or ob["t0"] < bucket["t0"] else bucket["t0"]
            if ob["t1"] is not None:
                bucket["t1"] = ob["t1"] if bucket["t1"] is None or ob["t1"] > bucket["t1"] else bucket["t1"]
            seen = bucket["_seen"]
            recs = bucket["recs"]
            for r in ob["recs"]:
                key = (r["eid"], r["ref"])
                if key not in seen:
                    seen.add(key)
                    recs.append(r)

    def to_proof(self, what: str) -> list[dict]:
        return [
            {"what": what, "source": src, "count": b["count"], "t0": b["t0"], "t1": b["t1"], "records": b["recs"]}
            for src, b in sorted(self._by_src.items())
        ]


def proof(what: str, items: list[dict], *, default_src: str = "") -> list[dict]:
    """Build proof blocks from either legacy {body, refs, extra_refs} or lightweight {idx, st, t, refs} items."""
    agg = ProofAgg()
    for item in items:
        b = item.get("body") or item
        agg.add(
            b.get("idx", ""), b.get("st", ""), b.get("t"),
            item.get("refs") or (), item.get("extra_refs") or (),
            default_src=default_src,
        )
    return agg.to_proof(what)


class GraphSink:
    """Collects findings and confirmed graph facts for one streaming correlation pass."""

    def __init__(self, *, want_findings: bool, want_facts: bool):
        self.want_findings = want_findings
        self.want_facts = want_facts
        self.findings: list[dict] = []
        self.ents: dict[str, dict] = {}
        self.rels: dict[tuple[str, str, str], dict] = {}

    def add_finding(self, f: dict) -> None:
        if self.want_findings:
            self.findings.append(f)

    def add_rel(self, src_kind: str, src_val: str, tgt_kind: str, tgt_val: str, kind: str,
                t: float | None, evidence: str) -> None:
        if not self.want_facts or not src_val or not tgt_val:
            return
        sid, tid = f"{src_kind}:{src_val}", f"{tgt_kind}:{tgt_val}"
        self.ents.setdefault(sid, {"kind": src_kind, "id": sid, "attributes": {"name": src_val}})
        self.ents.setdefault(tid, {"kind": tgt_kind, "id": tid, "attributes": {"name": tgt_val}})
        k = (sid, tid, kind)
        r = self.rels.get(k)
        if r is None:
            self.rels[k] = {"source": sid, "target": tid, "kind": kind, "first": t, "last": t,
                            "count": 1, "evidence": evidence}
        else:
            r["count"] += 1
            if t is not None:
                r["first"] = t if r["first"] is None or t < r["first"] else r["first"]
                r["last"] = t if r["last"] is None or t > r["last"] else r["last"]


def record_obs_refs(db: sqlite3.Connection, k: str, eid: bytes, ref: bytes | None) -> None:
    """Record per-event occurrence count and deduplicated proof reference in the temp SQLite spool."""
    db.execute(
        "INSERT INTO evt(k, eid, n) VALUES (?,?,1) ON CONFLICT(k, eid) DO UPDATE SET n = n + 1",
        (k, eid),
    )
    db.execute(
        "INSERT OR IGNORE INTO prf(k, eid, ref) VALUES (?,?,?)",
        (k, eid.hex(), ref.hex() if ref else ""),
    )


def refs_and_n(db: sqlite3.Connection, k: str, *, count_once: bool = False) -> tuple[list[tuple[str, str]], int]:
    """Stream proof references for key `k` (zero fetchall()); return (refs, 1 if count_once else max_n) (#223)."""
    refs = [tuple(r) for r in db.execute("SELECT eid, ref FROM prf WHERE k = ? ORDER BY eid, ref", (k,))]
    if count_once:
        return refs, 1
    row = db.execute("SELECT max(n) FROM evt WHERE k = ?", (k,)).fetchone()
    return refs, (row[0] or 1) if row else 1


def scan_temp_db(prefix: str, runner, *, want_findings: bool, want_facts: bool):
    """Run one single-pass SQLite-backed correlation pass and return sorted (findings, (entities, relations))."""
    sink = GraphSink(want_findings=want_findings, want_facts=want_facts)
    with tempfile.TemporaryDirectory(prefix=prefix) as tmpdir:
        db = sqlite3.connect(str(Path(tmpdir) / "work.db"))
        db.execute("PRAGMA temp_store = FILE")
        try:
            runner(db, sink)
        finally:
            db.close()
    sink.findings.sort(key=lambda f: (f["t0"] is None, f["t0"] or 0.0, f["rule"], f["title"]))
    return sink.findings, (list(sink.ents.values()), list(sink.rels.values()))


class TypedScanMixin:
    """Standard single-pass `findings_and_facts` / `findings` / `facts` interface over `_scan`."""

    def findings_and_facts(self, entities_dir):
        return self._scan(entities_dir, want_findings=True, want_facts=True)

    def findings(self, entities_dir):
        return self._scan(entities_dir, want_findings=True, want_facts=False)[0]

    def facts(self, entities_dir):
        return self._scan(entities_dir, want_findings=False, want_facts=True)[1]
