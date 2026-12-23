"""The workspace store in mapper.db: save, the read-only readers, report and workbook stamps, marks."""
import io
import json
import os
import re
import sqlite3
import time
import uuid
import zlib
from pathlib import Path

from voyager.analyzers.incident.workspace.assemble import snapshot
from voyager.analyzers.incident.workspace.event_rows import as_json
from voyager.analyzers.incident.workspace.relations import creds_payload


SCHEMA = """
CREATE TABLE IF NOT EXISTS ws_snapshot (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS ws_baseline (key TEXT PRIMARY KEY, at REAL);
"""


def _db(ed):
    from voyager import mapper_store
    return mapper_store.path(ed)


def _connect(ed, create=False):
    p = _db(ed)
    if not create and not p.is_file():
        return None
    con = sqlite3.connect(p, timeout=300)
    con.execute("PRAGMA busy_timeout=300000")
    try:
        con.execute("PRAGMA journal_mode=WAL")
    except sqlite3.OperationalError:
        pass
    con.executescript(SCHEMA)
    return con


def _connect_ro(ed, timeout=5.0):
    """Open mapper.db strictly read-only without running DDL (never acquires a SQLite write lock)."""
    p = _db(ed)
    if not p.is_file():
        return None
    return sqlite3.connect(f"file:{p.resolve().as_posix()}?mode=ro", uri=True, timeout=timeout)


class StreamText:
    """Re-iterable text stream for _put_value so large HTML bodies never sit whole in RAM."""

    def __init__(self, factory):
        self._factory = factory

    def __iter__(self):
        return iter(self._factory())


def _parts(value, size):
    """Bound the serialization buffer even for one long string. JSON is ASCII; HTML is already rendered."""
    if isinstance(value, str):
        for start in range(0, len(value), size):
            yield value[start:start + size]
        return
    if isinstance(value, StreamText):
        buf, n = [], 0
        for chunk in value:
            if not chunk:
                continue
            if n + len(chunk) > size and buf:
                yield "".join(buf)
                buf, n = [], 0
            if len(chunk) > size:
                for start in range(0, len(chunk), size):
                    yield chunk[start:start + size]
                continue
            buf.append(chunk)
            n += len(chunk)
        if buf:
            yield "".join(buf)
        return
    buf, n = [], 0
    for token in json.JSONEncoder(separators=(",", ":"), default=as_json).iterencode(value):
        if n + len(token) > size and buf:
            yield "".join(buf)
            buf, n = [], 0
        if len(token) > size:
            yield from _parts(token, size)
            continue
        buf.append(token)
        n += len(token)
    if buf:
        yield "".join(buf)


def _put_value(con, key, value):
    """Inside the generation transaction. Keep small values as legacy TEXT. Larger ones get numbered,
    individually compressed rows and a BLOB header (never confused with a literal HTML or JSON string)."""
    # SQLite limits both the binding and the complete row. Allow for UTF-8, row headers and zlib overhead.
    size = min(1 << 20, con.getlimit(sqlite3.SQLITE_LIMIT_LENGTH) // 5)
    con.execute("DELETE FROM ws_snapshot WHERE k GLOB ?", (key + ":*",))
    parts = _parts(value, size)
    first = next(parts, "")
    second = next(parts, None)
    total = len(first)
    header = first
    if second is not None:
        from itertools import chain
        total = i = 0
        for part in chain((first, second), parts):
            i += 1
            con.execute("INSERT INTO ws_snapshot VALUES (?, ?)",
                        (f"{key}:{i:012d}", zlib.compress(part.encode("utf-8"), 1)))
            total += len(part)
        header = f"z1:{i}".encode("ascii")
    con.execute("INSERT OR REPLACE INTO ws_snapshot VALUES (?, ?)", (key, header))
    return total


def _value(con, key):
    """Read the header and its parts in the caller's single read transaction; never return a partial value."""
    row = con.execute("SELECT v FROM ws_snapshot WHERE k = ?", (key,)).fetchone()
    if row is None:
        return None
    header = row[0]
    if not isinstance(header, bytes) or not header.startswith(b"z1:"):
        return header
    count = int(header[3:])
    buf = io.StringIO()
    n = 0
    for n, (k, part) in enumerate(con.execute("SELECT k, v FROM ws_snapshot WHERE k GLOB ? ORDER BY k",
                                            (key + ":*",)), 1):
        if k != f"{key}:{n:012d}":
            raise sqlite3.DatabaseError(f"Missing workspace part for {key}")
        buf.write(zlib.decompress(part).decode("utf-8"))
    if n != count or not n:
        raise sqlite3.DatabaseError(f"Incomplete workspace value for {key}")
    return buf.getvalue()


def save(ed, res, model, report_html=None, title=None, log=None, *, auth_projection=None, on_snapshot=None, command_db=None):
    """Keep the snapshot of this analysis in the investigation's store, every narrative/log text through the report's
    masks while keeping mapped key entities as their actual strings (so analysts can see and drop them on the canvas),
    the dedicated Credentials found table, and the report's body (`report_html`: the body, or a function that
    renders it from res once the snapshot has added to it; it runs before the store is opened, never under its lock).

    E(h): one analysis is one generation. Its snapshot, credentials, report body and stored proof (the ev_* rows) are
    committed in ONE transaction, so an interrupted save leaves the previous generation whole. When the proof cannot be
    stored, the snapshot is saved alone with that failure in its coverage and the store says its proof belongs to
    another generation (`read_bundle` then gives no proof). Returns (generation, saved snapshot). `on_snapshot` is
    given the snapshot as made, before any masking (the digest's section inputs are read from it then)."""
    from voyager import cred_seeds
    from voyager.analyzers.incident import _hider, _make_plog, mask
    plog = _make_plog(log)
    cmask = cred_seeds.masker(model.get("cred_seeds"), ed)
    hide = _hider(model.get("steps") or [])
    ev_holder = {}
    raw_snap = snapshot(res, model, title=title, ed=ed, log=plog, ev_out=ev_holder, auth_projection=auth_projection,
                        command_db=command_db)
    if on_snapshot is not None:
        on_snapshot(raw_snap)
    orig_keys = list(raw_snap["keys"])
    orig_key_vals = [e["value"] for e in raw_snap["entities"] if e.get("key")]
    orig_rel_endpoints = [
        (r["from_val"] if r["from_typ"] == "cred_key" else None,
         r["to_val"] if r["to_typ"] == "cred_key" else None)
        for r in raw_snap.get("relations") or []
    ]
    orig_ep_keys = [list(e.get("key_entities") or []) for e in raw_snap.get("episodes") or []]
    orig_src_keys = [list(s.get("key_entities") or []) for s in raw_snap.get("sources_graph") or []]
    assess_for_creds = {"by_ref": {c["ref"]: c for c in ((raw_snap.get("assessment") or {}).get("credentials") or [])}}
    creds_clear = creds_payload(model, res, assessment=assess_for_creds)
    t_save = time.perf_counter()
    plog.emit("Workspace: masking & saving snapshot to mapper.db...", stage="Incident report: saving workspace")
    from functools import lru_cache

    @lru_cache(maxsize=16384)
    def _mask_short(s: str) -> str:
        return hide(cmask(mask(s)))

    def mask_fn(s: str) -> str:
        return _mask_short(s) if len(s) <= 256 else hide(cmask(mask(s)))
    # Keys that may share references with res/model are copied; the large snapshot-owned trees (episodes, entities,
    # relations, etc.) are masked in place to avoid doubling snapshot peak RAM.
    shared_keys = frozenset({
        "explicit_accounts", "coverage", "kerberos_analysis", "http_analysis",
        "windows_analysis", "command_evidence", "behaviour",
    })
    snap = {}
    for k in list(raw_snap):
        v = raw_snap.pop(k)
        nk = mask_fn(k) if isinstance(k, str) else k
        if k in shared_keys:
            snap[nk] = cred_seeds.mask_data(v, mask_fn)
        else:
            snap[nk] = cred_seeds.mask_data_in_place(v, mask_fn)
    del raw_snap
    # Keep explicitly mapped key entities (including auto-mapped passwords) as their real string on the canvas
    snap["keys"] = orig_keys
    if snap.get("kpis"):
        snap["kpis"]["keys"] = orig_keys
    ki = 0
    for e in snap["entities"]:
        if e.get("key") and ki < len(orig_key_vals):
            e["value"] = orig_key_vals[ki]
            ki += 1
    for r, (fv, tv) in zip(snap.get("relations") or [], orig_rel_endpoints):
        if fv is not None:
            r["from_val"] = fv
        if tv is not None:
            r["to_val"] = tv
    for ep_obj, ek in zip(snap.get("episodes") or [], orig_ep_keys):
        ep_obj["key_entities"] = ek
    for src_obj, sk in zip(snap.get("sources_graph") or [], orig_src_keys):
        src_obj["key_entities"] = sk
    snap["written"] = time.time()
    gen = uuid.uuid4().hex
    snap["generation"] = gen
    render = report_html if callable(report_html) else (lambda: report_html)
    body = render()

    def put(con, proof):
        size = _put_value(con, "snapshot", snap)
        _put_value(con, "creds_clear", creds_clear)
        if body is not None:
            _put_value(con, "report_html", body)
        else:
            con.execute("DELETE FROM ws_snapshot WHERE k = 'report_html' OR k GLOB 'report_html:*'")
        rows = [("generation", gen)]
        if proof:
            rows.append(("proof_generation", gen))
        con.executemany("INSERT OR REPLACE INTO ws_snapshot VALUES (?, ?)", rows)
        return size

    # Persist the EXACT unified `temporal.build_temporal_model` + Stage D `behaviour` results on write path ONLY,
    # with the snapshot they prove. Never swallow persistence errors silently: coverage -> "Not fully checked".
    from voyager.analyzers.incident import behaviour as _beh, temporal
    saved_size = None
    writing_snapshot = False
    con = _connect(ed, create=True)
    try:
        try:
            temporal.evidence_schema(con)
            _beh.behaviour_schema(con)
            with con:
                ev_model = ev_holder.get("ev_model")
                if isinstance(ev_model, dict):
                    temporal.write_evidence(con, ev_model)
                beh_full = ev_holder.get("behaviour")
                if isinstance(beh_full, dict):
                    _beh.write_behaviour(con, beh_full)
                writing_snapshot = True
                saved_size = put(con, True)
        except Exception as exc:
            if writing_snapshot:
                raise  # A snapshot or commit failure is not a proof failure. Keep the previous generation.
            plog.emit(f"Workspace: temporal evidence persistence failed ({type(exc).__name__}: {exc})")
    finally:
        con.close()
    if saved_size is None:
        from voyager.analyzers.incident import coverage as _cov
        prev_te = (snap.get("coverage") or {}).get("temporal_evidence") or {}
        prev_reason = str(prev_te.get("reason") or "").strip()
        save_reason = "stored evidence could not be saved"
        full_reason = f"{prev_reason}; {save_reason}" if (prev_reason and save_reason not in prev_reason) else save_reason
        fail_cov = _cov.make(
            "temporal_evidence",
            eligible=max(1, int(prev_te.get("eligible") or 1)),
            scanned=int(prev_te.get("scanned") or 0),
            failed=int(prev_te.get("failed") or 0) + 1,
            status="failed",
            reason=full_reason,
        )
        if isinstance(res, dict):
            res.setdefault("coverage", {})["temporal_evidence"] = fail_cov
        snap.setdefault("coverage", {})["temporal_evidence"] = fail_cov
        # Update snap["answers"] so "Not fully checked" reaches workspace UI & PDF immediately
        from voyager.analyzers import incident as _inc
        unpulled_s = sorted(_inc._unpulled(res, model)) if isinstance(res, dict) else []
        read_n_s = len(_inc._sources_read(res, model)) if isinstance(res, dict) else None
        lims = _cov.limitation_reasons(snap.get("coverage"), unpulled=unpulled_s, sources_read=read_n_s)
        ans_list = list(snap.get("answers") or [])
        updated_nfc = False
        for ans in ans_list:
            if ans.get("label") == "Not fully checked":
                if save_reason not in str(ans.get("text") or ""):
                    ans["text"] = str(ans.get("text") or "").rstrip(".") + "; " + "; ".join(lims) + "."
                updated_nfc = True
                break
        if not updated_nfc:
            ans_list = [a for a in ans_list if a.get("label") != "Not seen"]
            ans_list.append({
                "label": "Not fully checked",
                "text": "coverage incomplete: " + "; ".join(lims) + ".",
                "tone": "warn",
            })
        snap["answers"] = ans_list
        snap["scope"] = [{"label": k, "text": v} for k, v in _inc.scope(res, model)] if isinstance(res, dict) else snap.get("scope", [])
        body = render()                             # the report says the proof could not be stored
        con2 = _connect(ed, create=True)            # the snapshot alone; its proof stays another generation's
        try:
            with con2:
                saved_size = put(con2, False)
        finally:
            con2.close()
    plog.emit(f"Workspace: saved snapshot ({saved_size:,} bytes) in {plog.elapsed(t_save)}")
    return gen, snap


def read(ed, timeout=5.0):
    """The last snapshot with each episode's baseline mark ("marked"), None before the first analysis."""
    if not Path(ed).is_dir():
        return None
    con = _connect_ro(ed, timeout=timeout)
    if con is None:
        return None
    try:
        try:
            con.execute("BEGIN")
            value = _value(con, "snapshot")
        except sqlite3.OperationalError as e:
            if "no such table" in str(e).lower():
                return None
            raise
        try:
            marked = {k for (k,) in con.execute("SELECT key FROM ws_baseline")}
        except sqlite3.OperationalError as e:
            if "no such table" in str(e).lower():
                marked = set()
            else:
                raise
    finally:
        con.close()
    if value is None:
        return None
    snap = json.loads(value)
    for e in snap["episodes"]:
        e["marked"] = e["key"] in marked
    return snap


def read_creds(ed, timeout=5.0):
    """The verifiable Credentials found rows (clear values only here); [] for older pre-v2 stores."""
    if not Path(ed).is_dir():
        return []
    con = _connect_ro(ed, timeout=timeout)
    if con is None:
        return []
    try:
        try:
            con.execute("BEGIN")
            value = _value(con, "creds_clear")
        except sqlite3.OperationalError as e:
            if "no such table" in str(e).lower():
                return []
            raise
    finally:
        con.close()
    return json.loads(value) if value is not None else []


def read_bundle(ed, timeout=5.0):
    """E(h): what an export shows, read in ONE read transaction so it is one generation: {generation, snap, report,
    creds, proof, workbook}. `proof`: the stored ev_* rows are this generation's; `workbook`: the workbook file is.
    None before the first analysis."""
    if not Path(ed).is_dir():
        return None
    con = _connect_ro(ed, timeout=timeout)
    if con is None:
        return None
    try:
        con.execute("BEGIN")
        try:
            kv = dict(con.execute("SELECT k, v FROM ws_snapshot WHERE k IN "
                                  "('generation', 'proof_generation', 'workbook_generation')"))
            for key in ("snapshot", "report_html", "creds_clear"):
                value = _value(con, key)
                if value is not None:
                    kv[key] = value
        except sqlite3.OperationalError as e:
            if "no such table" in str(e).lower():
                return None
            raise
        try:
            marked = {k for (k,) in con.execute("SELECT key FROM ws_baseline")}
        except sqlite3.OperationalError as e:
            if "no such table" not in str(e).lower():
                raise
            marked = set()
        con.execute("COMMIT")
    finally:
        con.close()
    if "snapshot" not in kv:
        return None
    snap = json.loads(kv.pop("snapshot"))
    for e in snap["episodes"]:
        e["marked"] = e["key"] in marked
    gen = kv.get("generation")
    return {"generation": gen, "snap": snap, "report": kv.get("report_html"),
            "creds": json.loads(kv["creds_clear"]) if kv.get("creds_clear") else [],
            "proof": gen is not None and kv.get("proof_generation") == gen,
            "workbook": gen is not None and kv.get("workbook_generation") == gen}


def _file_id(st):
    return json.dumps([st.st_ino, st.st_size, st.st_mtime_ns])


_REPORT_STAMP = re.compile(rb'<meta name="voyager-report" content="([1-9][0-9]{0,8})">')


def report_file_stamp(ed):
    """The standalone report's own version/completion and local file identity, without reading its body."""
    return report_file_info(ed)[0]


def report_file_info(ed, *, with_reason=False):
    """The stamp and command-history flag from the same published file, never the live mapper store."""
    try:
        from voyager import published
        with published.path(ed, "incident_report.html").open("rb") as fh:
            st = os.fstat(fh.fileno())
            head = fh.read(4096)
            match = _REPORT_STAMP.search(head)
            fh.seek(max(0, st.st_size - 512))
            complete = bool(match) and st.st_size >= 500 and fh.read(512).lower().rstrip().endswith(b"</html>")
            gap = complete and b'<meta name="voyager-command-history" content="incomplete">' in head
            stamp = [int(match[1]) if match else None, complete, _file_id(st)]
            if with_reason:
                from ..command_reasons import read_header
                try:
                    counts, detail = read_header(head) if complete else (None, None)
                except ValueError:
                    counts = detail = None
                return stamp, gap or bool(counts and counts[2]), detail[0] if detail else None
            return stamp, gap
    except FileNotFoundError:
        return ([None, False, None], False, None) if with_reason else ([None, False, None], False)


def report_generation(ed, *, live=False):
    """Published generation key. Only the live view can use a legacy snapshot row as its cache stamp."""
    con = _connect_ro(ed, timeout=0.1)
    if con is None:
        return None
    try:
        if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ws_snapshot'").fetchone():
            row = con.execute("SELECT v FROM ws_snapshot WHERE k='generation'").fetchone()
            if live and not (row and row[0]):
                # A legacy save replaces the snapshot row. Its indexed rowid, unlike the file
                # timestamp, stays put during unrelated writes and needs no snapshot decode.
                stamp = con.execute("SELECT rowid FROM ws_snapshot WHERE k='snapshot'").fetchone()
                return f"legacy:{stamp[0]}" if stamp else None
            return row[0] if row else None
        return None
    finally:
        con.close()


def mark_workbook(ed, generation, st, parts=None):
    """Record that the workbook file now on disk (its os.stat `st`) is `generation`'s, after it was moved into place."""
    con = _connect(ed, create=True)
    try:
        with con:
            con.executemany("INSERT OR REPLACE INTO ws_snapshot VALUES (?, ?)",
                            [("workbook_generation", generation), ("workbook_file", _file_id(st)),
                             ("logon_parts", json.dumps(dict(parts, file=_file_id(st)) if parts else None))])
    finally:
        con.close()


def workbook_current(ed, st, timeout=5.0):
    """Audit A2/A3: whether the workbook file whose open handle has os.fstat `st` is the one the current generation
    wrote: True, False, or None when the store cannot be read now (audit B1: never assumed). Only a store known to
    have no generation (none yet, or from before generations) serves its file as it always did. Reads three keys
    only, never the snapshot."""
    try:
        con = _connect_ro(ed, timeout=timeout) if Path(ed).is_dir() else None
        if con is None:
            return True                             # no workspace store: nothing binds the file
        try:
            if not con.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'ws_snapshot'").fetchone():
                return True                         # a store with no workspace yet
            kv = dict(con.execute("SELECT k, v FROM ws_snapshot WHERE k IN ('generation', 'workbook_generation', "
                                  "'workbook_file')"))
        finally:
            con.close()
    except sqlite3.Error:
        return None
    if not kv.get("generation"):
        return True
    return kv.get("workbook_generation") == kv["generation"] and kv.get("workbook_file") == _file_id(st)


def read_report(ed, timeout=5.0):
    """The report's body as the last analysis wrote it, None before the first analysis."""
    if not Path(ed).is_dir():
        return None
    con = _connect_ro(ed, timeout=timeout)
    if con is None:
        return None
    try:
        try:
            con.execute("BEGIN")
            return _value(con, "report_html")
        except sqlite3.OperationalError as e:
            if "no such table" in str(e).lower():
                return None
            raise
    finally:
        con.close()


def clear(ed):
    """Nothing left to tell: drop the snapshot and the report's body; the baseline marks stay with the investigation."""
    con = _connect(ed)
    if con is None:
        return
    try:
        with con:
            con.execute("DELETE FROM ws_snapshot")
    finally:
        con.close()


def mark(ed, key, on):
    """Mark an episode (by its key) as baseline/expected in this investigation, or clear the mark."""
    con = _connect(ed, create=True)
    try:
        with con:
            if on:
                con.execute("INSERT OR REPLACE INTO ws_baseline VALUES (?, ?)", (key, time.time()))
            else:
                con.execute("DELETE FROM ws_baseline WHERE key = ?", (key,))
    finally:
        con.close()
