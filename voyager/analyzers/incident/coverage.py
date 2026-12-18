"""Unified coverage accounting for incident report modules and Splunk export manifests.

Keeps six outcome states distinct across reports, workspace snapshots, exports, and digests:
  - complete:      all eligible telemetry was scanned and yielded findings/rows
  - verified_zero: all eligible telemetry was scanned completely with zero findings
  - unobserved:    no eligible telemetry/manifests were present for this module
  - incomplete:    some eligible telemetry/windows were skipped, truncated, or unfinished
  - skipped:       module did not run (e.g., optional dependency or input unavailable)
  - failed:        one or more runtime, query, parse, or export failures occurred
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path


class DiskBackedDedup:
    """Exact bounded-memory deduplicator: keeps compact 12-byte digests in a Python set up to
    `mem_limit`, then transparently spills to a private auto-deleted SQLite temporary database
    so Python heap memory stays flat even across millions of streamed events."""

    def __init__(self, mem_limit: int = 20_000):
        self._limit = max(1000, int(mem_limit))
        self._mem: set[bytes] | None = set()
        self._con: sqlite3.Connection | None = None
        self._cur: sqlite3.Cursor | None = None

    def _spill(self):
        con = sqlite3.connect("", isolation_level=None)
        con.execute("PRAGMA journal_mode=OFF")
        con.execute("PRAGMA synchronous=OFF")
        con.execute("PRAGMA temp_store=FILE")
        con.execute("PRAGMA cache_size=-8192")
        con.execute("CREATE TABLE s (k BLOB PRIMARY KEY) WITHOUT ROWID")
        con.execute("BEGIN")
        if self._mem:
            con.executemany("INSERT OR IGNORE INTO s VALUES (?)", ((k,) for k in self._mem))
        self._mem = None
        self._con = con
        self._cur = con.cursor()

    def contains_digest(self, digest: bytes) -> bool:
        if self._mem is not None:
            return digest in self._mem
        return self._cur.execute("SELECT 1 FROM s WHERE k=?", (digest,)).fetchone() is not None

    def add_bytes(self, key: bytes) -> bool:
        """Return True if key is new (and recorded), False if already seen."""
        digest = hashlib.blake2b(key, digest_size=12).digest() if len(key) > 12 else key
        if self._mem is not None:
            if digest in self._mem:
                return False
            self._mem.add(digest)
            if len(self._mem) >= self._limit:
                self._spill()
            return True
        self._cur.execute("INSERT OR IGNORE INTO s VALUES (?)", (digest,))
        return self._cur.rowcount == 1

    def close(self):
        self._mem = None
        self._cur = None
        if self._con is not None:
            try:
                self._con.close()
            finally:
                self._con = None

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()


class DiskBackedKV:
    """Exact bounded-memory key-value map: stores Python dicts up to `mem_limit` in RAM, then
    spills transparently to a private auto-deleted SQLite temp DB so heap stays flat at millions of keys."""

    def __init__(self, mem_limit: int = 20_000):
        self._limit = max(1000, int(mem_limit))
        self._mem: dict[str, dict] | None = {}
        self._con: sqlite3.Connection | None = None
        self._cur: sqlite3.Cursor | None = None

    def _spill(self):
        con = sqlite3.connect("", isolation_level=None)
        con.execute("PRAGMA journal_mode=OFF")
        con.execute("PRAGMA synchronous=OFF")
        con.execute("PRAGMA temp_store=FILE")
        con.execute("PRAGMA cache_size=-4096")
        con.execute("CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT) WITHOUT ROWID")
        con.execute("BEGIN")
        if self._mem:
            con.executemany(
                "INSERT OR REPLACE INTO kv VALUES (?, ?)",
                ((k, json.dumps(v)) for k, v in self._mem.items()),
            )
        self._mem = None
        self._con = con
        self._cur = con.cursor()

    def get(self, key: str):
        if self._mem is not None:
            return self._mem.get(key)
        row = self._cur.execute("SELECT v FROM kv WHERE k = ?", (key,)).fetchone()
        return json.loads(row[0]) if row is not None else None

    def put(self, key: str, value: dict):
        if self._mem is not None:
            self._mem[key] = value
            if len(self._mem) >= self._limit:
                self._spill()
            return
        self._cur.execute("INSERT OR REPLACE INTO kv VALUES (?, ?)", (key, json.dumps(value)))

    def close(self):
        self._mem = None
        self._cur = None
        if self._con is not None:
            try:
                self._con.close()
            finally:
                self._con = None

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()


class DiskBackedEventSpool:
    """Bounded-memory event spool for exact time-windowed correlation over arbitrarily long streams.
    Keeps up to `mem_limit` tuples in RAM; once exceeded, spills in compact batches to a private
    auto-deleted SQLite temp DB and streams sorted groups back via SQLite's bounded-cache external sort."""

    def __init__(self, mem_limit: int = 15_000, batch_size: int = 2_000):
        self._limit = max(1000, int(mem_limit))
        self._batch_size = max(200, int(batch_size))
        self._mem: list[tuple] | None = []
        self._buf: list[tuple] = []
        self._con: sqlite3.Connection | None = None
        self._indexed = False

    def _spill(self):
        con = sqlite3.connect("", isolation_level=None)
        con.execute("PRAGMA journal_mode=OFF")
        con.execute("PRAGMA synchronous=OFF")
        con.execute("PRAGMA temp_store=FILE")
        con.execute("PRAGMA cache_size=-4096")
        con.execute(
            "CREATE TABLE ev (kind INT, grp TEXT, lbl TEXT, t REAL, "
            "eid TEXT, src TEXT, ep TEXT, host TEXT, svc TEXT)"
        )
        con.execute("BEGIN")
        if self._mem:
            con.executemany("INSERT INTO ev VALUES (?,?,?,?,?,?,?,?,?)", self._mem)
        self._mem = None
        self._con = con

    def add(self, kind: int, grp: str, lbl: str, t: float, eid: str, src: str, ep: str, host: str, svc: str):
        row = (kind, grp, lbl, float(t), eid, src, ep, host, svc)
        if self._mem is not None:
            self._mem.append(row)
            if len(self._mem) >= self._limit:
                self._spill()
            return
        self._buf.append(row)
        if len(self._buf) >= self._batch_size:
            self._con.executemany("INSERT INTO ev VALUES (?,?,?,?,?,?,?,?,?)", self._buf)
            self._buf.clear()

    def _flush(self):
        if self._con is not None and self._buf:
            self._con.executemany("INSERT INTO ev VALUES (?,?,?,?,?,?,?,?,?)", self._buf)
            self._buf.clear()

    def _ensure_index(self):
        if self._con is not None and not self._indexed:
            self._flush()
            self._con.execute("CREATE INDEX idx_ev_kgt ON ev(kind, grp, t)")
            self._indexed = True

    def iter_groups(self, kind: int):
        """Yield `(grp, iterable_of_(lbl, t, eid, src, ep, host, svc))` ordered by `(grp, t)`."""
        if self._mem is not None:
            rows = [r for r in self._mem if r[0] == kind]
            rows.sort(key=lambda r: (r[1], r[3]))
            i, n = 0, len(rows)
            while i < n:
                grp = rows[i][1]
                j = i + 1
                while j < n and rows[j][1] == grp:
                    j += 1
                yield grp, (r[2:] for r in rows[i:j])
                i = j
            return
        self._ensure_index()
        cur = self._con.execute(
            "SELECT grp, lbl, t, eid, src, ep, host, svc FROM ev WHERE kind = ? ORDER BY grp, t",
            (kind,),
        )
        from itertools import groupby
        for grp, it in groupby(cur, key=lambda r: r[0]):
            yield grp, (r[1:] for r in it)

    def iter_group(self, kind: int, grp: str):
        """Yield `(lbl, t, eid, src, ep, host, svc)` for one `(kind, grp)` ordered by `t`."""
        if self._mem is not None:
            rows = [r[2:] for r in self._mem if r[0] == kind and r[1] == grp]
            rows.sort(key=lambda r: r[1])
            yield from rows
            return
        self._ensure_index()
        cur = self._con.execute(
            "SELECT lbl, t, eid, src, ep, host, svc FROM ev WHERE kind = ? AND grp = ? ORDER BY t",
            (kind, grp),
        )
        # A partial reader can outlive the spool. Don't delegate generator.close() to a cursor
        # whose connection the spool has already closed.
        for row in cur:
            yield row

    def close(self):
        self._mem = None
        self._buf.clear()
        if self._con is not None:
            try:
                self._con.close()
            finally:
                self._con = None

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()


class DiskBackedMultiMap:
    """Exact bounded-memory multimap (`key -> list[json_value]`): stays pure in-memory below
    `mem_limit` total items, then spills cleanly in batches to an auto-deleted private SQLite
    temp DB so zero entries are ever silently dropped."""

    def __init__(self, mem_limit: int = 20_000, batch_size: int = 2_000):
        self._limit = max(1000, int(mem_limit))
        self._batch_size = max(200, int(batch_size))
        self._mem: dict[str, list] | None = {}
        self._count = 0
        self._buf: list[tuple[str, str]] = []
        self._con: sqlite3.Connection | None = None
        self._indexed = False

    def _spill(self):
        con = sqlite3.connect("", isolation_level=None)
        con.execute("PRAGMA journal_mode=OFF")
        con.execute("PRAGMA synchronous=OFF")
        con.execute("PRAGMA temp_store=FILE")
        con.execute("PRAGMA cache_size=-4096")
        con.execute("CREATE TABLE mm (k TEXT, v TEXT)")
        con.execute("BEGIN")
        if self._mem:
            batch = []
            for k, vals in self._mem.items():
                for v in vals:
                    batch.append((k, json.dumps(v)))
                    if len(batch) >= self._batch_size:
                        con.executemany("INSERT INTO mm VALUES (?, ?)", batch)
                        batch.clear()
            if batch:
                con.executemany("INSERT INTO mm VALUES (?, ?)", batch)
        self._mem = None
        self._con = con

    def append(self, key: str, value):
        if self._mem is not None:
            self._mem.setdefault(key, []).append(value)
            self._count += 1
            if self._count >= self._limit:
                self._spill()
            return
        self._buf.append((key, json.dumps(value)))
        if len(self._buf) >= self._batch_size:
            self._con.executemany("INSERT INTO mm VALUES (?, ?)", self._buf)
            self._buf.clear()

    def _ensure_index(self):
        if self._con is not None:
            if self._buf:
                self._con.executemany("INSERT INTO mm VALUES (?, ?)", self._buf)
                self._buf.clear()
            if not self._indexed:
                self._con.execute("CREATE INDEX idx_mm_k ON mm(k)")
                self._indexed = True

    def get_list(self, key: str) -> list:
        if self._mem is not None:
            return list(self._mem.get(key) or ())
        self._ensure_index()
        return [json.loads(r[0]) for r in self._con.execute("SELECT v FROM mm WHERE k = ?", (key,))]

    def iter_items(self):
        """Yield `(key, list_of_values)` for every key in deterministic order."""
        if self._mem is not None:
            for k, vals in self._mem.items():
                yield k, vals
            return
        self._ensure_index()
        from itertools import groupby
        cur = self._con.execute("SELECT k, v FROM mm ORDER BY k")
        for k, it in groupby(cur, key=lambda r: r[0]):
            yield k, [json.loads(r[1]) for r in it]

    def close(self):
        self._mem = None
        self._buf.clear()
        if self._con is not None:
            try:
                self._con.close()
            finally:
                self._con = None

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()

MODULE_LABELS = {
    "splunk_export": "Splunk export windows",
    "detections": "Detections & timeline changes",
    "logons": "Logons",
    "kerberos": "Kerberos & auth",
    "http": "HTTP & network payloads",
    "windows": "Windows & PowerShell",
    "temporal_evidence": "Temporal evidence",
}

INCOMPLETE_STATES = frozenset({"failed", "incomplete", "skipped"})


def make(
    module: str,
    *,
    eligible: int = 0,
    scanned: int = 0,
    skipped: int = 0,
    failed: int = 0,
    found: int = 0,
    status: str | None = None,
    reason: str = "",
) -> dict:
    """Build a normalized coverage record with explicit eligible/scanned/skipped/failed counts."""
    elig = max(0, int(eligible or 0))
    scan = max(0, int(scanned or 0))
    skip = max(0, int(skipped or 0))
    fail = max(0, int(failed or 0))
    if status is None:
        if fail > 0:
            status = "failed"
        elif skip > 0 or (elig > 0 and scan < elig):
            status = "incomplete"
        elif elig == 0 and scan == 0:
            status = "unobserved"
        elif int(found or 0) > 0:
            status = "complete"
        else:
            status = "verified_zero"
    return {
        "module": str(module),
        "status": str(status),
        "eligible": elig,
        "scanned": scan,
        "skipped": skip,
        "failed": fail,
        "reason": str(reason or ""),
    }


def splunk_export_coverage(ed) -> dict:
    """Inspect Splunk export manifest.json files under an investigation's entities dir (and sibling network/)."""
    if ed is None:
        return make("splunk_export", status="unobserved", reason="No investigation directory")
    ed_path = Path(ed)
    roots = [ed_path]
    net_dir = ed_path.parent / "network"
    if net_dir.is_dir():
        roots.append(net_dir)

    seen_files = set()
    eligible = scanned = skipped = failed = 0
    bad_manifests = 0
    unfinished = short_or_trunc = unknown_outcome = 0
    for root in roots:
        if not root.is_dir():
            continue
        from voyager import exportfiles
        for mp in sorted(exportfiles.manifests(root)):          # a top-up's replay is not the pull's (#150)
            rp = str(mp.resolve())
            if rp in seen_files:
                continue
            seen_files.add(rp)
            try:
                data = json.loads(mp.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                bad_manifests += 1
                failed += 1
                eligible += 1
                continue
            windows = data.get("windows") if isinstance(data, dict) else None
            if not isinstance(windows, list):
                continue
            for w in windows:
                if not isinstance(w, dict):
                    continue
                eligible += 1
                state = str(w.get("state") or "").strip().lower()
                outcome = str(w.get("outcome") or "").strip().lower()
                notes_l = [str(n).lower() for n in (w.get("notes") or ())]
                legacy_partial = bool(w.get("truncated")) or any(
                    "short download:" in n or "truncat" in n for n in notes_l
                )
                if state == "failed":
                    failed += 1
                elif state != "done":
                    skipped += 1
                    unfinished += 1
                elif outcome in ("complete", "complete after retry") and not w.get("truncated"):
                    scanned += 1
                elif outcome in ("short", "truncated", "accepted_partial") or legacy_partial:
                    skipped += 1
                    short_or_trunc += 1
                else:
                    # Legacy "done" window without a persisted outcome field -> unknown, never complete.
                    skipped += 1
                    unknown_outcome += 1

    if eligible == 0 and failed == 0:
        return make("splunk_export", status="unobserved")
    parts = []
    if failed:
        parts.append(f"{failed:,} failed")
    if unfinished:
        parts.append(f"{unfinished:,} unfinished/interrupted")
    if short_or_trunc:
        parts.append(f"{short_or_trunc:,} short/truncated/accepted-partial")
    if unknown_outcome:
        parts.append(f"{unknown_outcome:,} legacy unknown-outcome")
    if bad_manifests:
        parts.append(f"{bad_manifests:,} unreadable manifest(s)")
    reason = (", ".join(parts) + " export window(s)") if parts else ""
    status = "failed" if failed else ("incomplete" if skipped else "complete")
    return make(
        "splunk_export",
        eligible=eligible,
        scanned=scanned,
        skipped=skipped,
        failed=failed,
        found=scanned,
        status=status,
        reason=reason,
    )


def limitation_reasons(coverage_map: dict | None, unpulled=(), *, sources_read: int | None = None) -> list[str]:
    """Return human-readable reasons why coverage is incomplete, failed, skipped, or overall unobserved."""
    reasons = []
    for mod_key in ("splunk_export", "detections", "logons", "kerberos", "http", "windows", "temporal_evidence"):
        cov = (coverage_map or {}).get(mod_key)
        if not isinstance(cov, dict):
            continue
        st = str(cov.get("status") or "")
        if st in INCOMPLETE_STATES:
            lbl = MODULE_LABELS.get(mod_key, mod_key)
            detail = cov.get("reason") or (
                f"eligible {cov.get('eligible', 0):,}, scanned {cov.get('scanned', 0):,}, "
                f"skipped {cov.get('skipped', 0):,}, failed {cov.get('failed', 0):,}"
            )
            reasons.append(f"{lbl} {st} ({detail})")
    for mod_key, cov in sorted((coverage_map or {}).items()):
        if mod_key in MODULE_LABELS or not isinstance(cov, dict):
            continue
        st = str(cov.get("status") or "")
        if st in INCOMPLETE_STATES:
            detail = cov.get("reason") or f"failed {cov.get('failed', 0):,}, skipped {cov.get('skipped', 0):,}"
            reasons.append(f"{mod_key} {st} ({detail})")
    unpulled_list = list(unpulled or ())
    if unpulled_list:
        reasons.append(f"{len(unpulled_list):,} profiled source(s) not pulled")
    if sources_read is not None and int(sources_read) == 0:
        reasons.append("no sources were read")
    return reasons


def format_line(cov: dict) -> str:
    """Single-line status summary safe for reports, PDF, and sanitised digests."""
    st = str(cov.get("status") or "unobserved")
    base = (
        f"{st} (eligible {int(cov.get('eligible') or 0):,}, "
        f"scanned {int(cov.get('scanned') or 0):,}, "
        f"skipped {int(cov.get('skipped') or 0):,}, "
        f"failed {int(cov.get('failed') or 0):,})"
    )
    reason = str(cov.get("reason") or "").strip()
    return f"{base} — {reason}" if reason else base
