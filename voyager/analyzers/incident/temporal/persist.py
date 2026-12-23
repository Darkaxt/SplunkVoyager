"""The ev_* tables in mapper.db: schema, the write path, and the read-only accessor."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from voyager.analyzers.incident.temporal.links import written_out
from voyager.analyzers.incident.temporal.model import _HopCell, _LazyHops
from voyager.analyzers.incident.temporal.observations import _obs_occurrences_with_proof, _stable_obs_id
from voyager.analyzers.incident.temporal.vocab import OUTCOME_INFO, STATUS_TEXT


EV_TABLES = ("ev_obs", "ev_obs_occ", "ev_alias", "ev_link", "ev_hypothesis")

EV_SCHEMA = """
CREATE TABLE IF NOT EXISTS ev_obs (
    obs_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    subject_typ TEXT,
    subject_val TEXT,
    target_typ TEXT,
    target_val TEXT,
    source TEXT,
    time_kind TEXT NOT NULL,
    t0 REAL,
    t1 REAL,
    clock_skew_s REAL NOT NULL DEFAULT 0.0,
    session_id TEXT,
    outcome TEXT NOT NULL DEFAULT 'info',
    summary TEXT,
    meta_json TEXT
);
CREATE TABLE IF NOT EXISTS ev_obs_occ (
    obs_id TEXT NOT NULL,
    t REAL NOT NULL,
    end_t REAL,
    count INTEGER NOT NULL DEFAULT 1,
    source TEXT NOT NULL DEFAULT '',
    session_id TEXT NOT NULL DEFAULT '',
    proof_ref TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (obs_id, t, source, session_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS ev_alias (
    canonical_typ TEXT NOT NULL,
    canonical_val TEXT NOT NULL,
    alias_typ TEXT NOT NULL,
    alias_val TEXT NOT NULL,
    scope TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (canonical_typ, canonical_val, alias_typ, alias_val, scope)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS ev_link (
    link_id TEXT PRIMARY KEY,
    from_obs TEXT NOT NULL,
    to_obs TEXT NOT NULL,
    edge_kind TEXT NOT NULL,
    reason TEXT,
    shared_entity TEXT,
    t0 REAL,
    t1 REAL,
    meta_json TEXT
);
CREATE TABLE IF NOT EXISTS ev_hypothesis (
    hyp_id TEXT PRIMARY KEY,
    anchor_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    status TEXT NOT NULL,
    status_text TEXT NOT NULL,
    hop_count INTEGER NOT NULL DEFAULT 0,
    hops_json TEXT,
    blocked_reason TEXT,
    incomplete INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS ev_hop_cell (
    cell_id INTEGER PRIMARY KEY,
    prev_id INTEGER,
    hop_json TEXT NOT NULL
);
"""


def persist_evidence(db_path: str | Path, result: dict) -> dict:
    """Write path ONLY: create ev_* tables if absent and persist observations, occurrences, aliases,
    links, and hypotheses transactionally into `mapper.db`. Never call on read/render paths."""
    con = sqlite3.connect(str(Path(db_path)), timeout=30.0)
    try:
        evidence_schema(con)
        with con:
            return write_evidence(con, result)
    finally:
        con.close()


def evidence_schema(con):
    """The ev_* tables, created if absent (outside any transaction: a script commits)."""
    con.executescript(EV_SCHEMA)
    occ_cols = {r[1] for r in con.execute("PRAGMA table_info(ev_obs_occ)")}
    if "proof_ref" not in occ_cols:
        con.execute("ALTER TABLE ev_obs_occ ADD COLUMN proof_ref TEXT NOT NULL DEFAULT ''")
        con.commit()


def write_evidence(con, result: dict) -> dict:
    """Replace the ev_* rows with `result`'s, in the caller's transaction (its commit or rollback decides)."""
    obs_list = result.get("observations") or []
    alias_list = result.get("aliases") or []
    link_list = written_out(result.get("links"))     # what a hub reaches is in the paths that used it (their hops)
    hyps = list(((result.get("inference") or {}).get("hypotheses") or {}).values())
    occ_count = 0
    existing = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    for tbl in EV_TABLES:
        con.execute(f"DELETE FROM {tbl}")
    has_cell_tbl = "ev_hop_cell" in existing
    if has_cell_tbl:
        con.execute("DELETE FROM ev_hop_cell")
    obs_rows = []
    occ_rows = []
    for o in obs_list:
        oid = str(o.get("obs_id") or "")
        if not oid:
            continue
        src = str(o.get("source") or "")
        sess = str(o.get("session_id") or "")
        meta = {k: v for k, v in o.items() if k not in (
            "obs_id", "kind", "subject_typ", "subject_val", "target_typ", "target_val",
            "source", "time_kind", "t0", "t1", "clock_skew_s", "session_id", "outcome",
            "summary", "occurrences", "step",
        )}
        obs_rows.append((
            oid, str(o.get("kind") or "observation"),
            str(o.get("subject_typ") or ""), str(o.get("subject_val") or ""),
            str(o.get("target_typ") or ""), str(o.get("target_val") or ""),
            src, str(o.get("time_kind") or "point"),
            o.get("t0"), o.get("t1"), float(o.get("clock_skew_s") or 0.0),
            sess, str(o.get("outcome") or OUTCOME_INFO),
            str(o.get("summary") or ""), json.dumps(meta) if meta else "",
        ))
        for ot0, ot1, ocnt, opref in _obs_occurrences_with_proof(o):
            occ_rows.append((oid, float(ot0), float(ot1), int(ocnt), src, sess, str(opref or "")))
    con.executemany(
        "INSERT OR REPLACE INTO ev_obs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        obs_rows,
    )
    con.executemany(
        "INSERT OR REPLACE INTO ev_obs_occ VALUES (?, ?, ?, ?, ?, ?, ?)",
        occ_rows,
    )
    occ_count = len(occ_rows)
    con.executemany(
        "INSERT OR REPLACE INTO ev_alias VALUES (?, ?, ?, ?, ?)",
        [(str(a[0]), str(a[1]), str(a[2]), str(a[3]), str(a[4]) if len(a) > 4 else "")
         for a in alias_list if len(a) >= 4],
    )
    link_rows = []
    for idx, lk in enumerate(link_list):
        lid = str(lk.get("link_id") or _stable_obs_id(
            "EL", lk.get("from_obs"), lk.get("to_obs"), lk.get("edge_kind"), lk.get("shared_entity"), idx,
        ))
        meta = {k: v for k, v in lk.items() if k not in (
            "link_id", "from_obs", "to_obs", "edge_kind", "reason", "shared_entity", "t0", "t1",
        )}
        link_rows.append((
            lid, str(lk.get("from_obs") or ""), str(lk.get("to_obs") or ""),
            str(lk.get("edge_kind") or "context"), str(lk.get("reason") or ""),
            str(lk.get("shared_entity") or ""), lk.get("t0"), lk.get("t1"),
            json.dumps(meta) if meta else "",
        ))
    con.executemany(
        "INSERT OR REPLACE INTO ev_link VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        link_rows,
    )
    cell_ids: dict[int, int] = {}
    cell_rows: list[tuple[int, int | None, str]] = []

    def _intern_cell(cell: _HopCell) -> int:
        stack: list[_HopCell] = []
        cur: _HopCell | None = cell
        while cur is not None and id(cur) not in cell_ids:
            stack.append(cur)
            cur = cur.prev
        for node in reversed(stack):
            cid = len(cell_rows) + 1
            prev_id = cell_ids[id(node.prev)] if node.prev is not None else None
            cell_ids[id(node)] = cid
            cell_rows.append((cid, prev_id, json.dumps(node.hop)))
        return cell_ids[id(cell)]

    hyp_rows = []
    for h in hyps:
        hops = h.get("hops")
        if has_cell_tbl and isinstance(hops, _LazyHops):
            hops_json = json.dumps({"v": 3, "cell": _intern_cell(hops._cell)}) if hops._cell is not None else "[]"
        else:
            hops_json = json.dumps(list(hops) if isinstance(hops, _LazyHops) else (hops or []))
        hyp_rows.append((
            str(h.get("hyp_id") or ""), str(h.get("anchor_id") or ""), str(h.get("target_id") or ""),
            str(h.get("status") or "unlinked"), str(h.get("status_text") or STATUS_TEXT["unlinked"]),
            int(h.get("hop_count") or 0), hops_json,
            str(h.get("blocked_reason") or ""), 1 if h.get("incomplete") else 0,
        ))
    if has_cell_tbl and cell_rows:
        con.executemany(
            "INSERT OR REPLACE INTO ev_hop_cell VALUES (?, ?, ?)",
            cell_rows,
        )
    con.executemany(
        "INSERT OR REPLACE INTO ev_hypothesis VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        hyp_rows,
    )
    return {"ev_obs": len(obs_rows), "ev_obs_occ": occ_count, "ev_alias": len(alias_list),
            "ev_link": len(link_rows), "ev_hypothesis": len(hyp_rows)}


def read_evidence_ro(db_path: str | Path) -> dict | None:
    """Read-only accessor for ev_* tables using SQLite `?mode=ro`.
    NEVER executes DDL or writes. Returns None cleanly on legacy databases without ev_* tables."""
    dbp = Path(db_path)
    if not dbp.is_file():
        return None
    con = None
    try:
        con = sqlite3.connect(f"file:{dbp.as_posix()}?mode=ro", uri=True, timeout=5.0, isolation_level=None)
        con.execute("BEGIN")            # one snapshot: a report saved meanwhile never mixes with what is read here
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not set(EV_TABLES).issubset(tables):
            return None
        obs = [dict(zip(
            ("obs_id", "kind", "subject_typ", "subject_val", "target_typ", "target_val",
             "source", "time_kind", "t0", "t1", "clock_skew_s", "session_id", "outcome", "summary", "meta_json"),
            r,
        )) for r in con.execute("SELECT * FROM ev_obs")]
        occ_cols = {r[1] for r in con.execute("PRAGMA table_info(ev_obs_occ)")}
        occ_by_obs: dict[str, list[tuple[float, float, int, str]]] = {}
        if "proof_ref" in occ_cols:
            for oid, t, end_t, cnt, pref in con.execute(
                "SELECT obs_id, t, end_t, count, proof_ref FROM ev_obs_occ ORDER BY obs_id, t"
            ):
                occ_by_obs.setdefault(oid, []).append(
                    (float(t), float(end_t if end_t is not None else t), int(cnt), str(pref or ""))
                )
        else:
            for oid, t, end_t, cnt in con.execute("SELECT obs_id, t, end_t, count FROM ev_obs_occ ORDER BY obs_id, t"):
                occ_by_obs.setdefault(oid, []).append(
                    (float(t), float(end_t if end_t is not None else t), int(cnt), "")
                )
        for o in obs:
            o["occurrences"] = occ_by_obs.get(o["obs_id"], [])
        aliases = [tuple(r) for r in con.execute("SELECT * FROM ev_alias")]
        links = [dict(zip(
            ("link_id", "from_obs", "to_obs", "edge_kind", "reason", "shared_entity", "t0", "t1", "meta_json"),
            r,
        )) for r in con.execute("SELECT * FROM ev_link")]
        cells: dict[int, _HopCell] = {}
        if "ev_hop_cell" in tables:
            for cid, prev_id, hop_json in con.execute(
                "SELECT cell_id, prev_id, hop_json FROM ev_hop_cell ORDER BY cell_id"
            ):
                if prev_id is not None and prev_id not in cells:
                    return None
                cells[cid] = _HopCell(json.loads(hop_json), cells[prev_id] if prev_id is not None else None)
        hyps = {}
        for r in con.execute("SELECT * FROM ev_hypothesis"):
            h = dict(zip(
                ("hyp_id", "anchor_id", "target_id", "status", "status_text",
                 "hop_count", "hops_json", "blocked_reason", "incomplete"),
                r,
            ))
            raw_hops = json.loads(h.pop("hops_json") or "[]")
            if isinstance(raw_hops, dict) and raw_hops.get("v") == 3:
                cell = cells.get(raw_hops.get("cell"))
                if cell is None:                    # a broken row is no evidence, never a shorter path
                    return None
                h["hops"] = _LazyHops(cell)
            else:
                h["hops"] = raw_hops if isinstance(raw_hops, list) else []
            h["incomplete"] = bool(h["incomplete"])
            hyps[h["target_id"]] = h
        return {
            "observations": obs,
            "aliases": aliases,
            "links": links,
            "hypotheses": hyps,
        }
    except sqlite3.Error:
        return None
    finally:
        if con is not None:
            con.close()
