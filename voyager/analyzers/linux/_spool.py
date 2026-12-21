"""Disk-backed SQLite spool for Linux analyzer findings (keeps peak RAM bounded)."""
from __future__ import annotations

import json
import sqlite3
import tempfile
from pathlib import Path

from voyager.families import unix as unix_fam

_SCHEMA = (
    "PRAGMA temp_store=FILE; PRAGMA synchronous=OFF; PRAGMA journal_mode=OFF; PRAGMA cache_size=-4000;"
    "CREATE TABLE audit_obs(aid INTEGER PRIMARY KEY, idx TEXT NOT NULL, st TEXT NOT NULL, host_l TEXT NOT NULL,"
    " host TEXT NOT NULL, when_s TEXT NOT NULL, serial INTEGER NOT NULL, t REAL NOT NULL, rec TEXT NOT NULL,"
    " ses_id INTEGER, incomplete INTEGER NOT NULL, body TEXT NOT NULL,"
    " UNIQUE(idx, st, host_l, when_s, serial));"
    "CREATE TABLE audit_prf(aid INTEGER NOT NULL, eid TEXT NOT NULL, ref TEXT NOT NULL,"
    " PRIMARY KEY(aid, eid, ref)) WITHOUT ROWID;"
    "CREATE TABLE other_obs(oid INTEGER PRIMARY KEY, kind TEXT NOT NULL, idx TEXT NOT NULL, st TEXT NOT NULL,"
    " rec TEXT NOT NULL, t REAL NOT NULL, gk TEXT, host_l TEXT, ses_id INTEGER, body TEXT NOT NULL,"
    " UNIQUE(kind, idx, st, rec, t));"
    "CREATE TABLE evt(oid INTEGER NOT NULL, eid BLOB NOT NULL, n INTEGER NOT NULL,"
    " PRIMARY KEY(oid, eid)) WITHOUT ROWID;"
    "CREATE TABLE prf(oid INTEGER NOT NULL, eid TEXT NOT NULL, ref TEXT NOT NULL,"
    " PRIMARY KEY(oid, eid, ref)) WITHOUT ROWID;"
    "CREATE INDEX audit_by_ses ON audit_obs(host_l, ses_id, t, host, serial, rec);"
    "CREATE INDEX other_by_gk ON other_obs(kind, gk, t, rec) WHERE gk IS NOT NULL;"
    "CREATE INDEX sess_by_hs ON other_obs(host_l, ses_id, t, rec) WHERE kind = 'session_auth' AND ses_id IS NOT NULL;"
)


def _group_key(kind: str, b: dict) -> str | None:
    if kind == "exec_cmd":
        return json.dumps([
            b["idx"], b["st"], (b.get("host") or "").lower(), b["kind"],
            (b.get("user") or "").lower(), b.get("src_ip") or "", b.get("src_port"),
            b.get("command") or "",
        ])
    if kind == "priv_change":
        if b["kind"] == "sudo":
            return json.dumps([
                b["idx"], b["st"], (b.get("host") or "").lower(), "sudo",
                (b.get("actor") or "").lower(), (b.get("target_user") or "").lower(),
                b.get("outcome") or "", b.get("command") or "",
                b.get("tty") or "", b.get("cwd") or "", b.get("tsid") or "",
            ])
        return json.dumps([
            b["idx"], b["st"], (b.get("host") or "").lower(), b["kind"],
            (b.get("actor") or "").lower(), b.get("actor_uid"),
            (b.get("target_user") or "").lower(), b.get("target_uid"),
            b.get("outcome") or "",
        ])
    return None


def _is_relevant_session(b: dict) -> bool:
    if b.get("source_kind") != "audit_session" or b.get("audit_ses") is None or b.get("outcome") != "success":
        return False
    if not unix_fam.is_login_session_actor(program=b.get("program"), process=b.get("process")):
        return False
    at = b.get("audit_type")
    return at in ("USER_END", "USER_LOGIN") or (at == "USER_START" and bool(b.get("src_ip")))


def spool_observations(db: sqlite3.Connection, observations) -> None:
    """Stream kept observations into temp SQLite, deduplicating plain/decoded copies."""
    db.executescript(_SCHEMA)
    for o in observations:
        b = o["body"]
        kind = o["kind"]
        eid_hex = o["eid"].hex()
        ref_hex = o["ref"].hex() if o["ref"] else ""
        if kind == "audit_group":
            host = b.get("host") or ""
            host_l = host.lower()
            when_s, serial = str(b["key"][2]), int(b["key"][3])
            ses_raw = (b.get("session") or {}).get("id")
            ses_id = int(ses_raw) if ses_raw is not None else None
            inc = int(bool(b.get("incomplete")))
            body_s = json.dumps(b, sort_keys=True)
            cur = db.execute(
                "INSERT OR IGNORE INTO audit_obs(idx, st, host_l, host, when_s, serial, t, rec, ses_id, incomplete,"
                " body) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (b["idx"], b["st"], host_l, host, when_s, serial, b["t"], b["rec"], ses_id, inc, body_s),
            )
            if cur.rowcount == 1:
                aid = cur.lastrowid
            else:
                aid, cur_inc = db.execute(
                    "SELECT aid, incomplete FROM audit_obs WHERE idx=? AND st=? AND host_l=? AND when_s=? AND serial=?",
                    (b["idx"], b["st"], host_l, when_s, serial),
                ).fetchone()
                if cur_inc and not inc:
                    db.execute("UPDATE audit_obs SET incomplete=0, ses_id=?, body=? WHERE aid=?", (ses_id, body_s, aid))
            db.execute("INSERT OR IGNORE INTO audit_prf(aid, eid, ref) VALUES (?,?,?)", (aid, eid_hex, ref_hex))
            for e, rf in (b.get("parts") or ()):
                db.execute("INSERT OR IGNORE INTO audit_prf(aid, eid, ref) VALUES (?,?,?)", (aid, e, rf))
            continue

        t = b.get("t", o["t"])
        gk = _group_key(kind, b)
        host_l, ses_id = None, None
        if kind == "session_auth" and _is_relevant_session(b):
            host_l = (b.get("host") or "").lower()
            ses_id = int(b["audit_ses"])
        cur = db.execute(
            "INSERT OR IGNORE INTO other_obs(kind, idx, st, rec, t, gk, host_l, ses_id, body)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (kind, b["idx"], b["st"], b["rec"], t, gk, host_l, ses_id, json.dumps(b, sort_keys=True)),
        )
        if cur.rowcount == 1:
            oid = cur.lastrowid
        else:
            oid = db.execute(
                "SELECT oid FROM other_obs WHERE kind=? AND idx=? AND st=? AND rec=? AND t=?",
                (kind, b["idx"], b["st"], b["rec"], t),
            ).fetchone()[0]
        db.execute(
            "INSERT INTO evt(oid, eid, n) VALUES (?,?,1) ON CONFLICT(oid, eid) DO UPDATE SET n = n + 1",
            (oid, o["eid"]),
        )
        db.execute("INSERT OR IGNORE INTO prf(oid, eid, ref) VALUES (?,?,?)", (oid, eid_hex, ref_hex))
    db.commit()


def _load_session_bucket(analyzer, db: sqlite3.Connection, host_l: str, ses_id: int) -> dict:
    rows = []
    for oid, body_s, max_n in db.execute(
        "SELECT o.oid, o.body, (SELECT max(e.n) FROM evt e WHERE e.oid = o.oid) "
        "FROM other_obs o WHERE o.kind = 'session_auth' AND o.host_l = ? AND o.ses_id = ? "
        "ORDER BY o.t, o.rec",
        (host_l, ses_id),
    ):
        refs = tuple(db.execute("SELECT eid, ref FROM prf WHERE oid = ? ORDER BY eid, ref", (oid,)))
        b = json.loads(body_s)
        for occ in range(max_n or 1):
            rows.append({"kind": "session_auth", "body": b, "refs": refs, "occ": occ})
    return analyzer._build_session_index(rows)


def _stream_grouped(db: sqlite3.Connection, kind: str, emit):
    cur_gk, b0, t0, t1, cnt, refs, first_ord = None, None, None, None, 0, set(), None
    for oid, gk, t, rec, body_s, max_n in db.execute(
        "SELECT o.oid, o.gk, o.t, o.rec, o.body, (SELECT max(e.n) FROM evt e WHERE e.oid = o.oid) "
        "FROM other_obs o WHERE o.kind = ? AND o.gk IS NOT NULL ORDER BY o.gk, o.t, o.rec",
        (kind,),
    ):
        n = max_n or 1
        row_refs = db.execute("SELECT eid, ref FROM prf WHERE oid = ?", (oid,)).fetchall()
        if gk != cur_gk:
            if b0 is not None:
                emit(b0, t0, t1, cnt, tuple(sorted(refs)), first_ord)
            cur_gk = gk
            b0 = json.loads(body_s)
            t0 = t1 = t
            cnt = n
            refs = set(row_refs)
            first_ord = (t, rec)
        else:
            if t < t0:
                t0 = t
            if t > t1:
                t1 = t
            cnt += n
            refs.update(row_refs)
    if b0 is not None:
        emit(b0, t0, t1, cnt, tuple(sorted(refs)), first_ord)


def run_findings(analyzer, entities_dir) -> list[dict]:
    """Spool Linux observations to temp SQLite and stream audit, exec_cmd, and priv_change findings."""
    with tempfile.TemporaryDirectory(prefix="sv-linux-") as tmpdir:
        db = sqlite3.connect(str(Path(tmpdir) / "work.db"))
        try:
            spool_observations(db, analyzer.observations(entities_dir))
            tagged = []
            cur_hs, cur_ix = None, {}
            for aid, host_l, host, serial, t, rec, ses_id, body_s in db.execute(
                "SELECT aid, host_l, host, serial, t, rec, ses_id, body FROM audit_obs "
                "ORDER BY host_l, ses_id, t, host, serial, rec"
            ):
                if ses_id is not None and host_l:
                    hs = (host_l, ses_id)
                    if hs != cur_hs:
                        cur_hs = hs
                        cur_ix = _load_session_bucket(analyzer, db, host_l, ses_id)
                else:
                    cur_ix = {}
                refs = tuple(db.execute("SELECT eid, ref FROM audit_prf WHERE aid = ? ORDER BY eid, ref", (aid,)))
                o = {"kind": "audit_group", "body": json.loads(body_s), "refs": refs}
                for f in analyzer._audit_findings(o, cur_ix):
                    tagged.append(((f["t0"], f["rule"], f["title"], 0, t, host, serial, rec), f))

            def emit_exec(b0, t0, t1, cnt, refs, first_ord):
                f = analyzer._exec_cmd_finding_agg(b0, t0, t1, cnt, refs)
                tagged.append(((f["t0"], f["rule"], f["title"], 1, first_ord[0], first_ord[1], 0, ""), f))

            def emit_priv(b0, t0, t1, cnt, refs, first_ord):
                f = analyzer._priv_finding_agg(b0, t0, t1, cnt, refs)
                if f is not None:
                    tagged.append(((f["t0"], f["rule"], f["title"], 2, first_ord[0], first_ord[1], 0, ""), f))

            _stream_grouped(db, "exec_cmd", emit_exec)
            _stream_grouped(db, "priv_change", emit_priv)
        finally:
            db.close()
    tagged.sort(key=lambda x: x[0])
    return [f for _, f in tagged]
