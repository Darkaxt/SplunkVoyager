"""The Stage D tables (`ev_behaviour`, `ev_origin`, `ev_explanation`): schema, write path, read-only accessor."""
from __future__ import annotations

import sqlite3
from pathlib import Path

STAGE_D_TABLES = ("ev_behaviour", "ev_origin", "ev_explanation")

STAGE_D_SCHEMA = """
CREATE TABLE IF NOT EXISTS ev_behaviour (
    beh_id TEXT PRIMARY KEY,
    entity_typ TEXT NOT NULL,
    entity_val TEXT NOT NULL,
    target_typ TEXT NOT NULL DEFAULT '',
    target_val TEXT NOT NULL DEFAULT '',
    t REAL NOT NULL,
    regime TEXT NOT NULL,
    prior_bins INTEGER NOT NULL DEFAULT 0,
    prior_span_s REAL NOT NULL DEFAULT 0.0,
    peer_count INTEGER NOT NULL DEFAULT 0,
    is_novel INTEGER NOT NULL DEFAULT 0,
    is_rare INTEGER NOT NULL DEFAULT 0,
    is_periodic INTEGER NOT NULL DEFAULT 0,
    cross_community INTEGER NOT NULL DEFAULT 0,
    plain_summary TEXT NOT NULL DEFAULT '',
    meta_json TEXT
);
CREATE TABLE IF NOT EXISTS ev_origin (
    origin_id TEXT PRIMARY KEY,
    obs_id TEXT NOT NULL,
    source_key TEXT NOT NULL,
    host TEXT NOT NULL DEFAULT '',
    index_name TEXT NOT NULL DEFAULT '',
    sourcetype TEXT NOT NULL DEFAULT '',
    t REAL,
    event_sig TEXT NOT NULL DEFAULT '',
    plane TEXT NOT NULL DEFAULT '',
    proof_ref TEXT NOT NULL DEFAULT '',
    collapsed_count INTEGER NOT NULL DEFAULT 1,
    meta_json TEXT
);
CREATE TABLE IF NOT EXISTS ev_explanation (
    exp_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    verdict TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    confidence_reason TEXT NOT NULL,
    observed_effects INTEGER NOT NULL DEFAULT 0,
    independent_sources INTEGER NOT NULL DEFAULT 0,
    contradictions_json TEXT,
    missing_prereqs_json TEXT,
    supporting_eps_json TEXT,
    supporting_obs_json TEXT,
    plain_summary TEXT NOT NULL DEFAULT '',
    calibration_note TEXT NOT NULL DEFAULT '',
    meta_json TEXT
);
"""


def persist_behaviour(db_path: str | Path, result: dict) -> dict:
    """Write path ONLY: create Stage D ev_* tables if absent and persist `ev_behaviour`,
    `ev_origin`, and `ev_explanation` transactionally into `mapper.db`. Never call on read paths."""
    con = sqlite3.connect(str(Path(db_path)), timeout=30.0)
    try:
        behaviour_schema(con)
        with con:
            return write_behaviour(con, result)
    finally:
        con.close()


def behaviour_schema(con):
    """The Stage D tables, created if absent (outside any transaction: a script commits)."""
    con.executescript(STAGE_D_SCHEMA)


def write_behaviour(con, result: dict) -> dict:
    """Replace the Stage D rows with `result`'s, in the caller's transaction (its commit or rollback decides)."""
    beh_rows = result.get("behaviour") or []
    org_rows = result.get("origins") or []
    exp_rows = result.get("explanations") or []
    for tbl in STAGE_D_TABLES:
        con.execute(f"DELETE FROM {tbl}")
    con.executemany(
        "INSERT OR REPLACE INTO ev_behaviour VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (
                str(r["beh_id"]), str(r["entity_typ"]), str(r["entity_val"]),
                str(r.get("target_typ") or ""), str(r.get("target_val") or ""),
                float(r["t"]), str(r["regime"]),
                int(r.get("prior_bins") or 0), float(r.get("prior_span_s") or 0.0),
                int(r.get("peer_count") or 0),
                int(r.get("is_novel") or 0), int(r.get("is_rare") or 0),
                int(r.get("is_periodic") or 0), int(r.get("cross_community") or 0),
                str(r.get("plain_summary") or ""), str(r.get("meta_json") or ""),
            )
            for r in beh_rows
        ],
    )
    con.executemany(
        "INSERT OR REPLACE INTO ev_origin VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (
                str(r["origin_id"]), str(r["obs_id"]), str(r["source_key"]),
                str(r.get("host") or ""), str(r.get("index_name") or ""),
                str(r.get("sourcetype") or ""), r.get("t"),
                str(r.get("event_sig") or ""), str(r.get("plane") or ""),
                str(r.get("proof_ref") or ""), int(r.get("collapsed_count") or 1),
                str(r.get("meta_json") or ""),
            )
            for r in org_rows
        ],
    )
    con.executemany(
        "INSERT OR REPLACE INTO ev_explanation VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (
                str(r["exp_id"]), str(r["kind"]), str(r["title"]), str(r["verdict"]),
                str(r["severity"]), str(r["confidence"]), str(r["confidence_reason"]),
                int(r.get("observed_effects") or 0), int(r.get("independent_sources") or 0),
                str(r.get("contradictions_json") or "[]"), str(r.get("missing_prereqs_json") or "[]"),
                str(r.get("supporting_eps_json") or "[]"), str(r.get("supporting_obs_json") or "[]"),
                str(r.get("plain_summary") or ""), str(r.get("calibration_note") or ""),
                str(r.get("meta_json") or ""),
            )
            for r in exp_rows
        ],
    )
    return {
        "ev_behaviour": len(beh_rows),
        "ev_origin": len(org_rows),
        "ev_explanation": len(exp_rows),
    }


def read_behaviour_ro(db_path: str | Path) -> dict | None:
    """Read-only accessor for Stage D tables using SQLite `?mode=ro`.
    NEVER executes DDL or writes. Returns None cleanly on legacy databases without Stage D tables."""
    dbp = Path(db_path)
    if not dbp.is_file():
        return None
    con = None
    try:
        con = sqlite3.connect(f"file:{dbp.as_posix()}?mode=ro", uri=True, timeout=5.0)
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not set(STAGE_D_TABLES).issubset(tables):
            return None
        beh = [dict(zip(
            ("beh_id", "entity_typ", "entity_val", "target_typ", "target_val", "t", "regime",
             "prior_bins", "prior_span_s", "peer_count", "is_novel", "is_rare", "is_periodic",
             "cross_community", "plain_summary", "meta_json"),
            r,
        )) for r in con.execute("SELECT * FROM ev_behaviour ORDER BY t, beh_id")]
        org = [dict(zip(
            ("origin_id", "obs_id", "source_key", "host", "index_name", "sourcetype", "t",
             "event_sig", "plane", "proof_ref", "collapsed_count", "meta_json"),
            r,
        )) for r in con.execute("SELECT * FROM ev_origin ORDER BY t, origin_id")]
        exp = [dict(zip(
            ("exp_id", "kind", "title", "verdict", "severity", "confidence", "confidence_reason",
             "observed_effects", "independent_sources", "contradictions_json", "missing_prereqs_json",
             "supporting_eps_json", "supporting_obs_json", "plain_summary", "calibration_note", "meta_json"),
            r,
        )) for r in con.execute("SELECT * FROM ev_explanation ORDER BY exp_id")]
        return {"behaviour": beh, "origins": org, "explanations": exp}
    except sqlite3.Error:
        return None
    finally:
        if con is not None:
            con.close()
