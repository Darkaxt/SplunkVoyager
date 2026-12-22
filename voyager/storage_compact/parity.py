"""What proves a pruning round lost nothing: the invariant counts, the protected-proof hashes taken before it,
and the report + Credentials found digest compared after it."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import zlib
from pathlib import Path

from voyager.storage_compact import locking, protect


def _invariant_counts(con: sqlite3.Connection, tables: set[str]) -> dict:
    """Invariants that MUST remain 100% identical across compaction (zero lost detections,
    dedup keys, kinds, auth event rows, or temporal evidence ev_* tables)."""
    out = {}
    for tbl in ("anom_hit", "seen", "co_seen", "kind", "ent", "pt", "dir_bin", "dir_stats", "ent_kind_bin", "seq_bin",
                "ev_obs", "ev_obs_occ", "ev_alias", "ev_link", "ev_hypothesis", "ev_hop_cell",
                "ev_behaviour", "ev_origin", "ev_explanation", "an_obs", "an_evidence", "an_cov", "an_win",
                "an_gap", "topup_rev"):
        if tbl in tables:
            out[tbl] = int(con.execute(f"SELECT count(*) FROM {tbl}").fetchone()[0] or 0)
    if "auth_block" in tables:
        out["auth_events"] = int(con.execute("SELECT coalesce(sum(n), 0) FROM auth_block").fetchone()[0] or 0)
    return out


def _pruned_counts(con: sqlite3.Connection, tables: set[str]) -> dict:
    """Row counts of the tables pruning removes rows from."""
    return {t: int(con.execute(f"SELECT count(*) FROM {t}").fetchone()[0] or 0)
            for t in ("kind_ex", "sample_ev") if t in tables}


def _protected_proof_snapshot(
    con: sqlite3.Connection,
    tables: set[str],
    anom_hours: set[int],
    anom_windows: list[tuple[float, float]],
    *, check=None,
) -> dict:
    """Capture exact content hashes of every protected kind_ex example and every protected auth_block
    raw event BEFORE pruning so proof parity is verified before COMMIT. The keep decisions are pruning's own
    (protect._kind_keeps, protect._auth_keep), so what is protected is exactly what pruning must leave."""
    kind_proof: dict[tuple[str, str, str, int], str] = {}
    if {"kind_ex", "sample_ev"} <= tables:
        groups = con.execute("SELECT DISTINCT run, tag, sig FROM kind_ex").fetchall()
        for run, tag, sig in groups:
            if check:
                check()
            rows = con.execute(
                "SELECT x.hr, e.t, e.raw FROM kind_ex x LEFT JOIN sample_ev e ON e.id = x.ev "
                "WHERE x.run = ? AND x.tag = ? AND x.sig = ? ORDER BY x.hr",
                (run, tag, sig),
            ).fetchall()
            for hr, raw, keep in protect._kind_keeps(rows, len(rows), anom_hours, anom_windows):
                if keep:
                    kind_proof[(run, tag, sig, int(hr))] = hashlib.sha256((raw or "").encode("utf-8", "replace")).hexdigest()

    auth_proof: dict[tuple[int, int], str] = {}
    if "auth_block" in tables:
        block_ids = [r[0] for r in con.execute("SELECT id FROM auth_block ORDER BY tmin, id")]
        first_fail_t, last_pos = protect._auth_first_pass(con, block_ids, check=check)
        seen_counts: dict[tuple, int] = {}
        seen_acct_src: set[tuple[str, str]] = set()
        for bid in block_ids:
            if check:
                check()
            data = con.execute("SELECT data FROM auth_block WHERE id = ?", (bid,)).fetchone()[0]
            for seq, line in enumerate(zlib.decompress(data).split(b"\n")):
                if not line:
                    continue
                x = json.loads(line)
                t, e = x[0], x[-1]
                raw = e.get("raw") or ""
                if not raw:
                    continue
                keep, _counted, _added = protect._auth_keep(e, t, (bid, seq), anom_hours, first_fail_t, last_pos,
                                                            seen_counts, seen_acct_src)
                if keep:
                    auth_proof[(int(bid), int(seq))] = hashlib.sha256(str(raw).encode("utf-8", "replace")).hexdigest()
    return {"kind_ex": kind_proof, "auth_raw": auth_proof}


def _verify_protected_proof(con: sqlite3.Connection, tables: set[str], proof: dict) -> tuple[bool, str]:
    """Verify every protected kind_ex example and auth_block raw row is still present with identical hash."""
    kind_proof = proof.get("kind_ex") or {}
    if kind_proof:
        if not {"kind_ex", "sample_ev"} <= tables:
            return False, "kind_ex/sample_ev missing"
        for (run, tag, sig, hr), want_h in kind_proof.items():
            row = con.execute(
                "SELECT e.raw FROM kind_ex x JOIN sample_ev e ON e.id = x.ev "
                "WHERE x.run = ? AND x.tag = ? AND x.sig = ? AND x.hr = ?",
                (run, tag, sig, hr),
            ).fetchone()
            if row is None:
                return False, f"protected kind_ex missing ({run}, {sig}, hr={hr})"
            got_h = hashlib.sha256((row[0] or "").encode("utf-8", "replace")).hexdigest()
            if got_h != want_h:
                return False, f"protected kind_ex content changed ({run}, {sig}, hr={hr})"

    auth_proof = proof.get("auth_raw") or {}
    if auth_proof:
        if "auth_block" not in tables:
            return False, "auth_block missing"
        by_bid: dict[int, list[tuple[int, str]]] = {}
        for (bid, seq), want_h in auth_proof.items():
            by_bid.setdefault(bid, []).append((seq, want_h))
        for bid, items in by_bid.items():
            row = con.execute("SELECT data FROM auth_block WHERE id = ?", (bid,)).fetchone()
            if row is None:
                return False, f"protected auth_block missing (id={bid})"
            lines = [ln for ln in zlib.decompress(row[0]).split(b"\n") if ln]
            for seq, want_h in items:
                if seq >= len(lines):
                    return False, f"protected auth row missing (block={bid}, seq={seq})"
                e = json.loads(lines[seq])[-1]
                raw = e.get("raw") or ""
                if not raw:
                    return False, f"protected auth raw stripped (block={bid}, seq={seq})"
                got_h = hashlib.sha256(str(raw).encode("utf-8", "replace")).hexdigest()
                if got_h != want_h:
                    return False, f"protected auth raw changed (block={bid}, seq={seq})"
    return True, ""


def _report_parity_digest(ed: Path, errors: list | None = None, memo: dict | None = None,
                          *, phase: str = "", check=None) -> tuple[str, list] | None:
    """Compute a deterministic digest of the incident report markdown and Credentials found rows
    so backup deletion verifies end-to-end report + credential parity (returns None if uncertain,
    appending the error's type name to `errors`). `memo`: see incident.prepare; pruning never writes what it holds."""
    try:
        from voyager.analyzers import incident
        pulse = (lambda _msg: check(force=True)) if check else None
        plog = incident._ProgressLog(log=pulse, stage_prefix=f"{phase}: ") if phase else None
        res, model, _, _ = incident.prepare(ed, log=plog, memo=memo)
        if plog:
            plog.emit("Parity check: rendering the report text...", stage="Incident report: rendering HTML/MD")
        md = incident.markdown("Parity check", res, model)
        md_sha = hashlib.sha256(md.encode("utf-8")).hexdigest()
        creds_sig = [
            (str(r.get("n") or ""), str(r.get("value") or ""), str(r.get("verdict") or ""), str(r.get("account") or ""))
            for r in (model.get("creds") or ())
        ]
        return md_sha, creds_sig
    except locking.StopRequested:
        raise
    except Exception as exc:  # any failure only means "could not be checked"; the caller keeps data safe
        if errors is not None:
            errors.append(type(exc).__name__)
        return None
