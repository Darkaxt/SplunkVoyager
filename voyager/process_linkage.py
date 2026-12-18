"""Compact, indexed per-record process linkage projection and coverage receipts (Stage C1).

Stored alongside mapper.db inside the same pull transaction without altering legacy Actions
selection_version or an_obs body identity. Older cases without these tables open cleanly and
their windows are reported as historical_unmeasured (never assuming a start proves parent coverage).
"""
from __future__ import annotations

import sqlite3
from pathlib import Path

from voyager.analyzers.actions import SUPPORTED, qualified
from voyager.analyzers.incident.win_match import _norm_host, _norm_pid

LINKAGE_VERSION = 1
TABLES = ("proc_link", "proc_link_win")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS proc_link (
    run TEXT NOT NULL,
    ref TEXT NOT NULL,
    t REAL NOT NULL,
    host TEXT NOT NULL,
    family TEXT NOT NULL,
    action TEXT NOT NULL,
    pid TEXT NOT NULL,
    ppid TEXT NOT NULL DEFAULT '',
    pguid TEXT NOT NULL DEFAULT '',
    ppguid TEXT NOT NULL DEFAULT '',
    proc TEXT NOT NULL DEFAULT '',
    parent_proc TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (run, ref, family, action, pid)
);
CREATE INDEX IF NOT EXISTS proc_link_host_pid ON proc_link(host, pid, t);
CREATE INDEX IF NOT EXISTS proc_link_host_ppid ON proc_link(host, ppid, t) WHERE ppid != '';
CREATE INDEX IF NOT EXISTS proc_link_guid ON proc_link(host, pguid) WHERE pguid != '';
CREATE INDEX IF NOT EXISTS proc_link_parent_guid ON proc_link(host, ppguid, t) WHERE ppguid != '';
CREATE TABLE IF NOT EXISTS proc_link_win (
    run TEXT NOT NULL,
    n INTEGER NOT NULL,
    earliest REAL,
    latest REAL,
    ver INTEGER NOT NULL DEFAULT 1,
    seen INTEGER NOT NULL DEFAULT 0,
    linked INTEGER NOT NULL DEFAULT 0,
    unread INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (run, n)
);
"""


def _norm_guid(val) -> str:
    s = str(val or "").strip().strip("{}").lower()
    if len(s) < 8:
        return ""
    # Reject zero/all-zeros GUIDs (e.g. 00000000-0000-0000-0000-000000000000)
    hex_chars = s.replace("-", "")
    if not hex_chars or set(hex_chars) == {"0"}:
        return ""
    return s


def open(con: sqlite3.Connection) -> None:
    """Create the linkage projection and receipt tables on demand."""
    con.executescript(_SCHEMA)
    if not any(r[1] == "unread" for r in con.execute("PRAGMA table_info(proc_link_win)")):
        con.execute("ALTER TABLE proc_link_win ADD COLUMN unread INTEGER NOT NULL DEFAULT 0")


def extract(r: dict) -> dict | None:
    """Extract normalized process linkage fields from a parsed reading, or None if unsupported."""
    if not isinstance(r, dict) or r.get("t") is None:
        return None
    fam = r.get("family") or ""
    act = str(r.get("event_type") or "")
    word = SUPPORTED.get(fam, {}).get(act)
    if word is None:
        return None
    f = r.get("fields") or {}
    if not qualified(word, f):
        return None

    host = _norm_host(f.get("computer") or r.get("host") or "")
    if not host:
        return None

    pid = ppid = pguid = ppguid = proc = parent_proc = ""
    if fam == "windows" and act == "4688":
        pid = _norm_pid(f.get("new_process_id") or "")
        ppid = _norm_pid(f.get("process_id") or "")
        proc = str(f.get("process") or "").strip()
        parent_proc = str(f.get("parent_process") or "").strip()
    elif fam == "windows" and act == "1":
        pid = _norm_pid(f.get("process_id") or "")
        ppid = _norm_pid(f.get("parent_process_id") or "")
        pguid = _norm_guid(f.get("process_guid"))
        ppguid = _norm_guid(f.get("parent_process_guid"))
        proc = str(f.get("process") or "").strip()
        parent_proc = str(f.get("parent_process") or "").strip()
    elif fam == "windows" and act in ("4689", "5"):
        pid = _norm_pid(f.get("process_id") or "")
        if act == "5":
            pguid = _norm_guid(f.get("process_guid"))
        proc = str(f.get("process") or "").strip()
    else:
        return None

    if not pid:
        return None

    raw_ref = r.get("ref")
    if isinstance(raw_ref, (bytes, bytearray)):
        ref = raw_ref.hex()
    elif raw_ref:
        ref = str(raw_ref)
    else:
        ref = f"{fam}:{act}:{pid}:{float(r['t']):.3f}"
    return {
        "ref": ref,
        "t": float(r["t"]),
        "host": host,
        "family": fam,
        "action": act,
        "pid": pid,
        "ppid": ppid,
        "pguid": pguid,
        "ppguid": ppguid,
        "proc": proc,
        "parent_proc": parent_proc,
    }


def observe(con: sqlite3.Connection, run: str, r: dict) -> bool:
    """Insert one linkage projection row inside the active pull transaction. Returns True if complete."""
    row = extract(r)
    if not row:
        return False
    con.execute(
        "INSERT OR IGNORE INTO proc_link "
        "(run, ref, t, host, family, action, pid, ppid, pguid, ppguid, proc, parent_proc) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            run, row["ref"], row["t"], row["host"], row["family"], row["action"],
            row["pid"], row["ppid"], row["pguid"], row["ppguid"], row["proc"], row["parent_proc"],
        ),
    )
    if row["action"] in ("4689", "5"):
        return True
    # Launches require an actual parent identifier (ppid or ppguid) to count as linked
    return bool(row["ppid"] or row["ppguid"])


def record_window(
    con: sqlite3.Connection,
    run: str,
    n: int,
    earliest: float | None,
    latest: float | None,
    seen: int,
    linked: int,
    unread: int = 0,
) -> None:
    """Record a per-window linkage receipt inside the active pull transaction."""
    con.execute(
        "INSERT OR REPLACE INTO proc_link_win(run, n, earliest, latest, ver, seen, linked, unread) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (run, int(n), earliest, latest, LINKAGE_VERSION, int(seen), int(linked), int(unread)),
    )


def linkage_coverage(ed) -> dict:
    """Summarize historical unmeasured windows vs newly measured empty/linked windows."""
    out = {
        "has_linkage_table": False,
        "total_windows": 0,
        "measured_with_links_windows": 0,
        "measured_empty_windows": 0,
        "historical_unmeasured_windows": 0,
        "partial_windows": 0,
        "windows": [],
    }
    if not ed:
        return out
    db = Path(ed) / "mapper.db"
    if not db.is_file():
        return out
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "pull_window" not in tables:
            return out
        has_plw = "proc_link_win" in tables
        out["has_linkage_table"] = has_plw
        plw_map = {}
        if has_plw:
            column = "unread" if any(r[1] == "unread" for r in con.execute("PRAGMA table_info(proc_link_win)")) else "0"
            for run, n, earliest, latest, ver, seen, linked, unread in con.execute(
                f"SELECT run, n, earliest, latest, ver, seen, linked, {column} FROM proc_link_win"
            ):
                plw_map[(run, int(n))] = {
                    "ver": int(ver),
                    "seen": int(seen),
                    "linked": int(linked),
                    "unread": int(unread),
                    "earliest": earliest,
                    "latest": latest,
                }
        unread_runs = set()
        if "an_cov" in tables:
            for (run,) in con.execute(
                "SELECT DISTINCT run FROM an_cov WHERE analyzer='actions' "
                "AND view IN ('error', 'invalid_encoding', 'failed', 'not_read', 'lacking') AND n > 0"
            ):
                unread_runs.add(run)
        for run, n, earliest, latest in con.execute(
            "SELECT run, n, earliest, latest FROM pull_window ORDER BY run, n"
        ):
            out["total_windows"] += 1
            rec = plw_map.get((run, int(n)))
            if rec is None or rec["ver"] != LINKAGE_VERSION:
                status = "historical_unmeasured"
                out["historical_unmeasured_windows"] += 1
            elif rec["unread"] or run in unread_runs or (rec["seen"] > 0 and rec["linked"] < rec["seen"]):
                status = "partial_or_incomplete"
                out["partial_windows"] += 1
            elif rec["linked"] > 0:
                status = "measured_with_links"
                out["measured_with_links_windows"] += 1
            else:
                status = "measured_empty"
                out["measured_empty_windows"] += 1
            out["windows"].append({
                "run": run,
                "n": int(n),
                "earliest": earliest,
                "latest": latest,
                "ver": rec["ver"] if rec else 0,
                "status": status,
                "seen": rec["seen"] if rec else 0,
                "unread": rec["unread"] if rec else 0,
                "linked": rec["linked"] if rec else 0,
            })
    finally:
        con.close()
    return out
