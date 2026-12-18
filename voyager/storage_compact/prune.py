"""Pruning mapper.db: bounded BEGIN IMMEDIATE rounds that drop routine kind_ex examples, orphaned stored events
and repetitive auth raw text, each round checked (invariants, protected proof, report parity) and undoable."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
import uuid
import zlib
from pathlib import Path

from voyager import jobrun, progress
from voyager.storage_compact.common import BUSY_TIMEOUT_S, COMPACT_VERSION, FREE_RESERVE, MAX_KIND_EX_PER_SIG
from voyager.storage_compact.recovery import UNDO_JOB, UNDO_NAME, UNDO_REASON
from voyager.storage_compact import common, locking, protect, parity, recovery, reclaim


ROUND_MIN = 64 * 2**20           # smallest extra disk one pruning round may use
ROUND_MAX = 4 * 2**30            # largest extra disk one pruning round may use
CACHE_BYTES = 16 * 2**20         # page cache of the pruning connection (its dirty pages spill to the log)


def _plan_kind_group(con: sqlite3.Connection, run: str, tag: str, sig: str, anom_hours: set[int],
                     anom_windows: list[tuple[float, float]]) -> list[int]:
    """The hours of one (run, tag, sig) group that compaction drops, read row by row (only the hours are kept in
    memory). What is kept is protect._kind_keeps."""
    n = int(con.execute("SELECT count(*) FROM kind_ex WHERE run = ? AND tag = ? AND sig = ?",
                        (run, tag, sig)).fetchone()[0] or 0)
    if n <= MAX_KIND_EX_PER_SIG:
        return []
    rows = con.execute(
        "SELECT x.hr, e.t, e.raw FROM kind_ex x LEFT JOIN sample_ev e ON e.id = x.ev "
        "WHERE x.run = ? AND x.tag = ? AND x.sig = ? ORDER BY x.hr", (run, tag, sig))
    return [int(hr) for hr, _raw, keep in protect._kind_keeps(rows, n, anom_hours, anom_windows) if not keep]


def _always_room(_est: int) -> bool:
    return True


CAND_TABLE = "compact_cand"         # stored events whose examples were dropped, still to check and delete


def _compact_kind_ex(con: sqlite3.Connection, tables: set[str], anom_hours: set[int],
                     anom_windows: list[tuple[float, float]], *, undo=None, room=None, state=None) -> int:
    """Drop the routine hourly examples beyond MAX_KIND_EX_PER_SIG per group, then the stored events nothing
    references any more. Works in slices: `room(estimated_bytes)` says whether one more row fits this round, `undo`
    keeps every removed row, and `state` carries where the work stopped (group cursor, the rest of an oversized
    group, the candidates) to the next round. Returns the examples dropped in this call."""
    st = state if state is not None else {}
    room = room or _always_room
    if not {"kind_ex", "sample_ev"} <= tables:
        st["kind_done"] = st["orph_done"] = True
        return 0
    if not st.get("cand_made"):
        # In the store, committed with the round that dropped their examples: a run stopped after any round leaves
        # its pending candidates for the next run, which checks their references again before deleting any.
        con.execute(f"CREATE TABLE IF NOT EXISTS {CAND_TABLE} (ev INTEGER PRIMARY KEY)")
        st["cand_made"] = True
    cols = [r[1] for r in con.execute("PRAGMA table_info(kind_ex)")]
    ev_i = cols.index("ev")
    deleted = 0
    while not st.get("kind_done"):
        carry = st.get("carry")
        if carry is None:
            cur = st.get("cursor")
            if cur:
                g = con.execute("SELECT run, tag, sig FROM kind_ex WHERE (run, tag, sig) > (?, ?, ?) "
                                "GROUP BY run, tag, sig HAVING count(*) > ? ORDER BY run, tag, sig LIMIT 1",
                                (*cur, MAX_KIND_EX_PER_SIG)).fetchone()
            else:
                g = con.execute("SELECT run, tag, sig FROM kind_ex GROUP BY run, tag, sig HAVING count(*) > ? "
                                "ORDER BY run, tag, sig LIMIT 1", (MAX_KIND_EX_PER_SIG,)).fetchone()
            if g is None:
                st["kind_done"] = True
                break
            st["cursor"] = tuple(g)
            drops = _plan_kind_group(con, g[0], g[1], g[2], anom_hours, anom_windows)
            if not drops:
                continue
            carry = st["carry"] = [tuple(g), drops, 0]
        (run, tag, sig), drops, i = carry
        while i < len(drops):
            key = (run, tag, sig, drops[i])
            row = con.execute("SELECT * FROM kind_ex WHERE run = ? AND tag = ? AND sig = ? AND hr = ?", key).fetchone()
            if row is None:
                i += 1
                continue
            if not room(64 + sum(len(str(v)) for v in row)):
                carry[2] = i
                return deleted
            if undo is not None:
                undo.rows("kind_ex", [row])
            con.execute("DELETE FROM kind_ex WHERE run = ? AND tag = ? AND sig = ? AND hr = ?", key)
            st["freed"] = st.get("freed", 0) + common.kind_ex_bytes(row)
            if row[ev_i] is not None:
                con.execute(f"INSERT OR IGNORE INTO {CAND_TABLE} VALUES (?)", (row[ev_i],))
            st.setdefault("touched_groups", set()).add((run, tag, sig))
            deleted += 1
            i += 1
        st["carry"] = None
    if st.get("kind_done") and not st.get("orph_done"):
        _drop_orphans(con, tables, undo, room, st)
    return deleted


def _drop_orphans(con: sqlite3.Connection, tables: set[str], undo, room, st: dict) -> None:
    """Delete the stored events whose examples were dropped and that nothing else references, in slices."""
    if not st.get("orph_ready"):
        # Candidates something still references stay, checked again whenever another writer committed. One join per
        # referencing table: the temporary space it needs is bounded by the candidates, not by the referencing table.
        refs = [t for t in ("ent_sample", "co_sample", "kind", "kind_ex") if t in tables]
        for t in refs:
            con.execute(f"DELETE FROM {CAND_TABLE} WHERE ev IN (SELECT s.ev FROM {t} s JOIN {CAND_TABLE} c "
                        "ON c.ev = s.ev)")
        st["orph_ready"] = True
    cols = [r[1] for r in con.execute("PRAGMA table_info(sample_ev)")]
    raw_i = cols.index("raw")
    while True:
        r = con.execute(f"SELECT ev FROM {CAND_TABLE} ORDER BY ev LIMIT 1").fetchone()
        if r is None:
            st["orph_done"] = True
            return
        row = con.execute("SELECT * FROM sample_ev WHERE id = ?", (r[0],)).fetchone()
        if row is not None:
            if not room(64 + len(row[raw_i] or "")):
                return
            if undo is not None:
                undo.rows("sample_ev", [row])
            con.execute("DELETE FROM sample_ev WHERE id = ?", (r[0],))
            st["freed"] = st.get("freed", 0) + common.sample_ev_bytes(row[raw_i])
            st["orph_deleted"] = st.get("orph_deleted", 0) + 1
        con.execute(f"DELETE FROM {CAND_TABLE} WHERE ev = ?", (r[0],))


def _compact_auth_blocks(con: sqlite3.Connection, tables: set[str], anom_hours: set[int], *,
                         undo=None, room=None, state=None) -> int:
    """Streaming two-pass auth_block raw compaction.
    Pass 1: find earliest failure timestamp per account and last-seen (bid, seq) per routine tuple.
    Pass 2: rewrite only blocks containing repetitive routine internal successful logons beyond
    AUTH_RAW_SAMPLES while preserving 100% of relevant proof and exact event counts.
    Works block by block within `room`; `state` keeps the position and the counters for the next round."""
    st = state if state is not None else {}
    room = room or _always_room
    if "auth_block" not in tables:
        st["auth_done"] = True
        return 0
    a = st.get("auth")
    if a is None:
        ids = [r[0] for r in con.execute("SELECT id FROM auth_block ORDER BY tmin, id")]
        fft, last = protect._auth_first_pass(con, ids, check=st.get("check"))
        a = st["auth"] = {"ids": ids, "pos": 0, "fft": fft, "last": last, "seen": {}, "seen_as": set()}
    first_fail_t, last_pos, seen_counts, seen_acct_src = a["fft"], a["last"], a["seen"], a["seen_as"]
    page = int(con.execute("PRAGMA page_size").fetchone()[0] or 4096)
    stripped = 0
    while a["pos"] < len(a["ids"]):
        if st.get("check"):
            st["check"]()
        bid = a["ids"][a["pos"]]
        row = con.execute("SELECT * FROM auth_block WHERE id = ?", (bid,)).fetchone()
        if row is None:
            a["pos"] += 1
            continue
        data = con.execute("SELECT data FROM auth_block WHERE id = ?", (bid,)).fetchone()[0]
        counted: list[tuple] = []
        added: list[tuple[str, str]] = []
        changed = False
        n_block = 0
        new_lines = []
        for seq, line in enumerate(zlib.decompress(data).split(b"\n")):
            if not line:
                continue
            x = json.loads(line)
            t, e = x[0], x[-1]
            must_keep, ctup, apair = protect._auth_keep(e, t, (bid, seq), anom_hours, first_fail_t, last_pos,
                                                        seen_counts, seen_acct_src)
            if ctup is not None:
                counted.append(ctup)
            if apair is not None:
                added.append(apair)

            line_changed = False
            if not must_keep and e.get("raw"):
                if protect.compact_auth_event(e):
                    x[-1] = e
                    changed = True
                    line_changed = True
                    n_block += 1
            new_lines.append(json.dumps(x, default=str) if line_changed else line.decode("utf-8"))

        if changed:
            blob = zlib.compress("\n".join(new_lines).encode("utf-8"), 6)
            if not room(len(data) + len(blob) + 2 * page):
                for tup in counted:                      # this block waits for the next round: undo its counting
                    if seen_counts[tup] <= 1:
                        seen_counts.pop(tup, None)
                    else:
                        seen_counts[tup] -= 1
                seen_acct_src.difference_update(added)
                return stripped
            if undo is not None:
                undo.rows("auth_block", [row])
                undo.auth_post(bid, hashlib.sha256(blob).hexdigest())
            con.execute("UPDATE auth_block SET data = ? WHERE id = ?", (blob, bid))
            st.setdefault("touched_blocks", set()).add(bid)
            stripped += n_block
        a["pos"] += 1
    st["auth_done"] = True
    return stripped


def _round_budget(free: int) -> int:
    """Extra disk one pruning round may use: a sixteenth of the free space, between ROUND_MIN and ROUND_MAX.
    Never derived from the database size."""
    return min(ROUND_MAX, max(ROUND_MIN, int(free) // 16))


def compact_mapper_db(ed: Path, *, pre_swap_check=None, swap_lock=None, log=None) -> dict:
    """Compact entities/mapper.db in place; pruning never needs disk space proportional to the store:
    - Holds the per-investigation exclusive OS lock; overlapping callers get an immediate `busy` refusal.
    - Refuses while a kept undo (or a legacy `mapper.backup.db`) awaits the owner's review.
    - Prunes in bounded rounds (`_round_budget` of the free space, never the store size). Each round runs in one
      BEGIN IMMEDIATE transaction, checks the table invariants and the protected proof before COMMIT, and keeps the
      rows it removes in a small undo file committed before the store's COMMIT.
    - After each round the report and Credentials found must be identical; otherwise the round is undone
      automatically from its undo file. Only an undo that cannot be applied stays for the owner.
    - Then returns the freed pages to the disk (`_return_space`: incremental vacuum, or a one-time rewrite of an
      older store that copies its live data, only when the disk has room)."""
    log = log or (lambda _m: None)
    ed = Path(ed)
    db_path = ed / "mapper.db"
    if not ed.is_dir():
        return {"bytes_before": 0, "bytes_after": 0, "reclaimed_bytes": 0,
                "vacuumed": False, "shrunk": False, "aborted": False, "failed": False, "busy": False,
                "rolled_back": False, "undo_removed": False, "recovery_pending": False, "reason": ""}

    lock = locking._InvCompactLock(locking._lock_path_for(ed))
    if not lock.acquire():
        before = common._dir_size(db_path) + common._dir_size(Path(str(db_path) + "-wal")) if db_path.is_file() else 0
        msg = "compaction already running on this investigation"
        log(f"Skipping mapper.db compaction: {msg}")
        return {
            "bytes_before": before, "bytes_after": before, "reclaimed_bytes": 0,
            "kind_ex_dropped": 0, "auth_raw_stripped": 0,
            "vacuumed": False, "shrunk": False, "aborted": True, "failed": True, "busy": True,
            "rolled_back": False, "undo_removed": False,
            "recovery_pending": recovery._recovery_status(ed)[0], "reason": msg,
        }
    try:
        recovery._drop_uncommitted_undo(ed, db_path, log)
        rec_pending, rec_reason = recovery._recovery_status(ed)
        if rec_pending:
            before = common._dir_size(db_path) + common._dir_size(Path(str(db_path) + "-wal")) if db_path.is_file() else 0
            log(f"Refusing mapper.db compaction: {rec_reason}")
            return {
                "bytes_before": before, "bytes_after": before, "reclaimed_bytes": 0,
                "kind_ex_dropped": 0, "auth_raw_stripped": 0,
                "vacuumed": False, "shrunk": False, "aborted": True, "failed": True, "busy": False,
                "rolled_back": False, "undo_removed": False,
                "recovery_pending": True, "reason": rec_reason,
            }
        if not db_path.is_file():
            return {"bytes_before": 0, "bytes_after": 0, "reclaimed_bytes": 0,
                    "vacuumed": False, "shrunk": False, "aborted": False, "failed": False, "busy": False,
                    "rolled_back": False, "undo_removed": False, "recovery_pending": False, "reason": ""}
        return _compact_mapper_db_locked(ed, db_path, pre_swap_check=pre_swap_check, swap_lock=swap_lock, log=log)
    finally:
        lock.release()


def _compact_mapper_db_locked(ed: Path, db_path: Path, *, pre_swap_check=None, swap_lock=None, log=None) -> dict:
    log = log or (lambda _m: None)
    wal = Path(str(db_path) + "-wal")
    undo_path = ed / UNDO_NAME
    before = common._dir_size(db_path) + common._dir_size(wal)
    r = {"kind_ex_dropped": 0, "auth_raw_stripped": 0, "aborted": False, "failed": False, "rolled_back": False,
         "reason": "", "rounds": 0, "peak_extra_bytes": 0, "budget_bytes": 0, "max_slice_bytes": 0,
         "undo_removed": False, "method": "none", "shrunk": False, "reusable_bytes": 0, "round_seconds": []}
    need = FREE_RESERVE + ROUND_MIN
    free = common._free_bytes(ed)
    budget = _round_budget(free)
    if free < need:
        r.update(aborted=True, failed=True, retry_later=True,       # free space changes outside the case
                 reason=(f"not enough free disk space to compact safely ({free / 2**20:,.0f} MB free, "
                         f"{need / 2**20:,.0f} MB needed); nothing was changed"))
        log(f"Skipping mapper.db pruning: {r['reason']}")
    else:
        con = sqlite3.connect(str(db_path), isolation_level=None, timeout=BUSY_TIMEOUT_S)
        try:
            con.execute(f"PRAGMA busy_timeout={BUSY_TIMEOUT_S * 1000}")
            con.execute(f"PRAGMA cache_size=-{CACHE_BYTES // 1024}")   # dirty pages spill to the measured log
            db_id = recovery._ensure_db_id(con)
            try:
                _prune_rounds(con, ed, db_id, undo_path, wal, r, log, pre_swap_check=pre_swap_check)
            except locking.StopRequested:
                if con.in_transaction:
                    con.execute("ROLLBACK")
                r.update(aborted=True, stopped=True, rolled_back=True, reason=locking._stop_reason(pre_swap_check, r["rounds"]))
                log(r["reason"])
            if r.get("stopped"):
                r["reusable_bytes"] = (con.execute("PRAGMA freelist_count").fetchone()[0]
                                       * con.execute("PRAGMA page_size").fetchone()[0])
        except BaseException as exc:
            if con.in_transaction:
                try:
                    con.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
            r.update(aborted=True, failed=True, rolled_back=True,
                     reason=f"mapper.db prune interrupted ({type(exc).__name__}: {exc})")
            log(f"{r['reason']}; the round in progress was rolled back")
            if isinstance(exc, KeyboardInterrupt):
                raise
        finally:
            con.close()
        budget = max(r["budget_bytes"], budget)
        if not r["aborted"]:
            progress.stage("returning freed space")
            sp = reclaim._return_space(db_path, _round_budget(common._free_bytes(ed)), pre_swap_check=pre_swap_check,
                               swap_lock=swap_lock, log=log)
            r["peak_extra_bytes"] = max(r["peak_extra_bytes"], sp["peak_extra_bytes"])
            r.update(method=sp["method"], shrunk=sp["shrunk"], reusable_bytes=sp["reusable_bytes"])
            if sp.get("aborted"):
                r.update(aborted=True, stopped=True, reason=locking._stop_reason(pre_swap_check, r["rounds"]))
    after = common._dir_size(db_path) + common._dir_size(wal)
    reclaimed = max(0, before - after)
    log(
        f"Compacted mapper.db ({before / 2**20:,.1f} MB -> {after / 2**20:,.1f} MB, reclaimed "
        f"{reclaimed / 2**20:,.1f} MB, {r['reusable_bytes'] / 2**20:,.1f} MB reusable inside the file; "
        f"kind_ex -{r['kind_ex_dropped']:,}, auth_raw -{r['auth_raw_stripped']:,}, rounds {r['rounds']}, "
        f"peak extra disk {r['peak_extra_bytes'] / 2**20:,.1f} MB, space returned by {r['method']}, "
        f"aborted={'yes' if r['aborted'] else 'no'}, failed={'yes' if r['failed'] else 'no'})"
    )
    pending = recovery._recovery_status(ed)[0]
    return {
        "bytes_before": before, "bytes_after": after, "reclaimed_bytes": reclaimed,
        "kind_ex_dropped": r["kind_ex_dropped"], "auth_raw_stripped": r["auth_raw_stripped"],
        "vacuumed": r["shrunk"], "shrunk": r["shrunk"], "method": r["method"],
        "reusable_bytes": r["reusable_bytes"], "rounds": r["rounds"],
        "peak_extra_bytes": r["peak_extra_bytes"], "budget_bytes": max(r["budget_bytes"], budget),
        "max_slice_bytes": r["max_slice_bytes"], "round_seconds": r["round_seconds"],
        "undo_removed": r["undo_removed"], "aborted": r["aborted"], "failed": r["failed"], "busy": False,
        "rolled_back": r["rolled_back"], "recovery_pending": pending, "reason": r["reason"],
        "stopped": bool(r.get("stopped")), "retry_later": bool(r.get("retry_later")),
    }


def _prune_rounds(con: sqlite3.Connection, ed: Path, db_id: str, undo_path: Path, wal: Path, r: dict, log,
                  *, pre_swap_check=None) -> None:
    """The pruning rounds (see compact_mapper_db). Fills `r`."""
    check = pre_swap_check.check_stop if isinstance(pre_swap_check, locking.JobCheck) else None
    state: dict = {}
    parity_before = proof = inv_base = None
    rows_base: dict = {}
    anom_hours: set[int] = set()
    anom_windows: list[tuple[float, float]] = []
    tables: set[str] = set()
    seen_dv = None
    memo: dict = {}      # the scans of tables pruning never writes, kept while no other connection commits
    journal = wal.with_name(wal.name[:-len("-wal")] + "-journal")    # the store's own log when WAL is unavailable
    rnd = 0
    while True:
        if rnd and pre_swap_check is not None and not pre_swap_check():
            r.update(aborted=True, stopped=True, reason=locking._stop_reason(pre_swap_check, rnd))
            log(r["reason"])
            return
        if check:
            check(force=True)
        busy, frames, done = reclaim._checkpoint(con)
        if busy or frames != done:
            r.update(aborted=True, reason=("database busy (another connection kept its log in use); "
                                           + ("nothing was changed" if rnd == 0 else f"stopped after {rnd} round(s)")))
            log(f"mapper.db pruning: {r['reason']}")
            return
        free = common._free_bytes(ed)
        if free < FREE_RESERVE + ROUND_MIN:
            r.update(aborted=True, reason=f"free disk space ran low; stopped after {rnd} round(s)")
            log(f"mapper.db pruning: {r['reason']}")
            return
        budget = _round_budget(free)
        r["budget_bytes"] = max(r["budget_bytes"], budget)
        t_round = time.monotonic()
        con.execute("BEGIN IMMEDIATE")
        rec, rec_reason = recovery._recovery_status(ed)
        if rec:
            con.execute("ROLLBACK")
            r.update(aborted=True, failed=True, reason=rec_reason)
            return
        dv = int(con.execute("PRAGMA data_version").fetchone()[0])
        # Compared with the value read under the previous round's lock: a commit by another writer at any time since
        # (even between this connection's own commit and the next round) changes it, and the round plans again.
        replan = rnd == 0 or dv != seen_dv
        seen_dv = dv
        if replan:
            tables = {t[0] for t in con.execute("SELECT name FROM main.sqlite_master WHERE type='table'")}
            memo = {}
            with locking.reversible_sql(con, pre_swap_check):
                anom_hours, anom_windows, anom_ok = protect._anomalous_context(ed, con, tables, memo)
            if not anom_ok:
                con.execute("ROLLBACK")
                r.update(aborted=True, failed=True, reason="anomaly analysis unavailable (fail-closed protection)")
                log(f"Skipping mapper.db pruning: {r['reason']}")
                return
            errs: list = []
            phase = "report check before pruning"
            progress.stage(phase, done=rnd)
            parity_before = parity._report_parity_digest(ed, errs, memo=memo, phase=phase, check=check)
            if check:
                check(force=True)
            if parity_before is None:
                con.execute("ROLLBACK")
                why = ", ".join(errs) or "no report"
                r.update(aborted=True, failed=True, reason=(
                    f"report could not be checked before pruning ({why}); nothing was changed" if rnd == 0 else
                    f"report could not be checked before round {rnd + 1} ({why}); the earlier rounds were kept"))
                log(f"Skipping mapper.db pruning: {r['reason']}")
                return
            progress.stage("checking protected examples", done=rnd)
            with locking.reversible_sql(con, pre_swap_check):
                proof = parity._protected_proof_snapshot(con, tables, anom_hours, anom_windows, check=check)
                inv_base = parity._invariant_counts(con, tables)
                rows_base = parity._pruned_counts(con, tables)
            state = {"cand_made": state.get("cand_made")}      # plan again from what is there now
        state["touched_groups"], state["touched_blocks"] = set(), set()
        state["freed"] = 0
        progress.stage(f"pruning round {rnd + 1}", done=rnd)
        if isinstance(pre_swap_check, locking.JobCheck):
            jobrun.write(ed / UNDO_JOB, {"job": pre_swap_check.jd.name})
        else:
            (ed / UNDO_JOB).unlink(missing_ok=True)
        undo = recovery._Undo(undo_path, con, db_id, uuid.uuid4().hex)
        committed = False
        try:
            used = [0, 0]                       # units, estimated bytes

            def measure() -> int:
                v = undo.size() + common._fsize(wal) + common._fsize(journal)
                r["peak_extra_bytes"] = max(r["peak_extra_bytes"], v)
                return v

            def room(est: int) -> bool:
                if check:
                    check()
                if used[0] and measure() + CACHE_BYTES + est > budget:
                    return False
                used[0] += 1
                used[1] += est
                return True

            with locking.reversible_sql(con, pre_swap_check):
                state["check"] = check
                kd = _compact_kind_ex(con, tables, anom_hours, anom_windows, undo=undo, room=room, state=state)
                ad = 0
                if state.get("kind_done") and state.get("orph_done"):
                    ad = _compact_auth_blocks(con, tables, anom_hours, undo=undo, room=room, state=state)
                finished = bool(state.get("kind_done") and state.get("orph_done") and state.get("auth_done"))
                # the removable-bytes counter: what this round deleted comes off; once every removable row is gone
                # what remains is zero (the examples kept now are protected ones, never counted again)
                rows_done = bool(state.get("kind_done") and state.get("orph_done"))
                cur = common.read_removable(con)
                if rows_done or cur is not None:
                    left = 0 if rows_done else max(0, cur - int(state.get("freed") or 0))
                    recovery._set_meta_with_undo(con, undo, common.REMOVABLE_KEY, str(left))
                round_id = undo.con.execute("SELECT v FROM u_meta_info WHERE k = 'round'").fetchone()[0]
                recovery._set_meta_with_undo(con, undo, "compact_round", round_id)
                recovery._set_meta_with_undo(con, undo, "compacted_at", str(time.time()))
                if finished:
                    recovery._set_meta_with_undo(con, undo, "compacted_version", str(COMPACT_VERSION))
                inv_after = parity._invariant_counts(con, tables)
                touched_g, touched_b = state["touched_groups"], state["touched_blocks"]
                sub = {"kind_ex": {k: v for k, v in proof["kind_ex"].items() if k[:3] in touched_g},
                       "auth_raw": {k: v for k, v in proof["auth_raw"].items() if k[0] in touched_b}}
                proof_ok, proof_err = parity._verify_protected_proof(con, tables, sub)
                rows_after = parity._pruned_counts(con, tables)
                unrecorded = {t: rows_base[t] - rows_after[t] - undo.n.get(t, 0) for t in rows_base}
                if proof_ok and any(unrecorded.values()):
                    # Every removed row must be in the undo: this also catches a removal outside the checked groups.
                    proof_ok, proof_err = False, f"rows removed without an undo record ({unrecorded})"
            if inv_after != inv_base or not proof_ok:
                con.execute("ROLLBACK")
                undo.remove()
                r.update(aborted=True, failed=True, rolled_back=True,
                         reason=proof_err or f"invariant mismatch (before={inv_base}, after={inv_after})")
                log(f"Aborted mapper.db prune via SQLite ROLLBACK: {r['reason']}")
                return
            measure()
            undo.commit()
            if check:
                check(force=True)
            con.execute("COMMIT")
            committed = True
            measure()
        except BaseException:
            if not committed:
                if con.in_transaction:
                    con.execute("ROLLBACK")
                undo.remove()
            else:
                undo.close()
            raise
        undo.close()  # the post-commit proof can be interrupted; leave a closed, recoverable undo
        rnd += 1
        r["rounds"] = rnd
        r["max_slice_bytes"] = max(r["max_slice_bytes"], used[1])
        r["kind_ex_dropped"] += kd
        r["auth_raw_stripped"] += ad
        errs = []
        phase = f"report check after round {rnd}"
        progress.stage(phase, done=rnd)
        try:
            # a Stop ends the check at its next window or stage boundary (it rebuilds the whole report)
            parity_after = parity._report_parity_digest(ed, errs, memo=memo, phase=phase, check=check)
            if parity_after is not None and parity_after == parity_before \
                    and int(con.execute("PRAGMA data_version").fetchone()[0]) != seen_dv:
                # another connection committed since this round's lock: what was reused may be out of date, so the
                # round is proven again from a fresh read (the next round plans again anyway)
                memo = {}
                errs = []
                parity_after = parity._report_parity_digest(ed, errs, phase=phase, check=check)
        except locking.StopRequested:
            # the round was never proven: it is undone before the stop is reported, as a mismatch would be; if
            # that fails the closed undo stays and the next compaction recovers it first
            try:
                recovery._apply_undo(con, undo_path)
            except (recovery._UndoConflict, sqlite3.Error, OSError) as e:
                r["reason"] = f"stopped before the round was proven; undoing it failed ({type(e).__name__})"
                log(f"mapper.db pruning: {r['reason']}; the undo file was kept")
            else:
                recovery._remove_undo(ed)
                rnd -= 1
                r["rounds"] = rnd
                r["kind_ex_dropped"] -= kd
                r["auth_raw_stripped"] -= ad
            raise
        measure()
        if parity_after is None or parity_after != parity_before:
            why = ("report/credentials parity mismatch" if parity_after is not None
                   else f"report could not be checked after compaction ({', '.join(errs) or 'not run'})")
            undo.close()
            r.update(aborted=True, failed=True)
            try:
                recovery._apply_undo(con, undo_path)
            except recovery._UndoConflict as e:
                r["reason"] = f"{why}; the round could not be undone because {e}; the undo file was kept"
            except (sqlite3.Error, OSError) as e:
                r["reason"] = f"{why}; undoing the round failed ({type(e).__name__}: {e}); the undo file was kept"
            else:
                recovery._remove_undo(ed)
                r.update(rolled_back=True, reason=f"{why}; the round's changes were undone")
                r["kind_ex_dropped"] -= kd
                r["auth_raw_stripped"] -= ad
            if undo_path.is_file():
                try:
                    (ed / UNDO_REASON).write_text(r["reason"] + "\n", encoding="utf-8")
                except OSError:
                    pass
            log(f"mapper.db pruning: {r['reason']}")
            return
        undo.remove()
        if isinstance(pre_swap_check, locking.JobCheck):
            pre_swap_check.unit_done = True
        r["undo_removed"] = True
        r["round_seconds"].append(round(time.monotonic() - t_round, 3))
        inv_base = inv_after
        rows_base = rows_after
        if finished:
            if pre_swap_check is not None and not pre_swap_check():
                r.update(aborted=True, stopped=True, reason=locking._stop_reason(pre_swap_check, rnd))
                log(r["reason"])
                return
            busy, frames, done = reclaim._checkpoint(con)
            measure()
            return
