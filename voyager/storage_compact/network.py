"""Network runs: what legacy bulk input a run still holds, the proof that its derived files cover it, the kept
verdict, and the compaction that converts the run and removes only proven inputs."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

from voyager.storage_compact import common, locking, recovery


_LEGACY_NET_FILES = (
    "requests.jsonl",
    "requests.jsonl.gz",
    "requests.jsonl.info.json",
    "analysis.json",
    "analysis.json.gz",
)


def _attack_db_info(db_path: Path) -> dict | None:
    """Verify attack.db integrity, non-empty derived tables, complete join integrity, and
    exact reconciliation against stored store_meta counts; returns parsed info dict or None."""
    if not db_path.is_file() or db_path.stat().st_size == 0:
        return None
    try:
        con = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True, timeout=5)
        try:
            chk = con.execute("PRAGMA quick_check").fetchone()
            if not chk or str(chk[0]).lower() != "ok":
                return None
            tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if not {"meta", "payload", "grp", "target", "ip", "srcset_ip"} <= tables:
                return None
            n_pay = int(con.execute("SELECT count(*) FROM payload").fetchone()[0] or 0)
            n_grp = int(con.execute("SELECT count(*) FROM grp").fetchone()[0] or 0)
            n_tgt = int(con.execute("SELECT count(*) FROM target").fetchone()[0] or 0)
            n_ip = int(con.execute("SELECT count(*) FROM ip").fetchone()[0] or 0)
            n_sip = int(con.execute("SELECT count(*) FROM srcset_ip").fetchone()[0] or 0)
            if n_pay <= 0 or n_grp <= 0 or n_tgt <= 0 or n_ip <= 0 or n_sip <= 0:
                return None
            # Every group row must join cleanly to valid payload and target rows (zero orphaned groups).
            joined = int(con.execute(
                "SELECT count(*) FROM payload p JOIN target t ON t.id = p.target JOIN grp g ON g.payload = p.id"
            ).fetchone()[0] or 0)
            if joined != n_grp:
                return None
            meta = dict(con.execute("SELECT key, value FROM meta"))
            store_raw = meta.get("store")
            if not store_raw:
                return None
            store_meta = json.loads(store_raw)
            if not isinstance(store_meta, dict):
                return None
            if int(store_meta.get("payloads") or 0) != n_pay:
                return None
            if int(store_meta.get("groups") or 0) != n_grp:
                return None
            if "targets" in store_meta and int(store_meta.get("targets") or 0) != n_tgt:
                return None
            if "srcsets" in store_meta and "srcset" in tables:
                n_ss = int(con.execute("SELECT count(*) FROM srcset").fetchone()[0] or 0)
                if int(store_meta.get("srcsets") or 0) != n_ss:
                    return None
            db_targets = {(str(s or ""), str(p or "")) for s, p in con.execute("SELECT site, path FROM target")}
            db_max_grp_reqs = {
                (str(s or ""), str(p or "")): int(mr or 0)
                for s, p, mr in con.execute(
                    "SELECT t.site, t.path, max(g.requests) FROM grp g JOIN target t ON t.id = g.target GROUP BY t.id"
                )
            }
            ameta = json.loads(meta.get("analysis_meta") or "{}")
            return {
                "payloads": n_pay, "groups": n_grp, "targets": n_tgt, "joined": joined,
                "db_targets": db_targets, "db_max_grp_reqs": db_max_grp_reqs,
                "store": store_meta, "analysis_meta": ameta if isinstance(ameta, dict) else {},
            }
        finally:
            con.close()
    except (sqlite3.Error, ValueError, TypeError):
        return None


def _findings_valid(nd: Path) -> bool:
    """Findings must exist, parse as valid JSON, and contain non-empty verified counts/lists."""
    sp = nd / "findings" / "summary.json"
    if sp.is_file() and sp.stat().st_size > 0:
        try:
            s = json.loads(sp.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return False
        if not isinstance(s, dict):
            return False
        counts = s.get("counts")
        if not isinstance(counts, dict) or sum(int(v or 0) for v in counts.values()) <= 0:
            return False
        files = s.get("files") if isinstance(s.get("files"), dict) else {}
        for k, cnt in counts.items():
            if int(cnt or 0) > 0:
                fn = files.get(k) or f"{k}.jsonl"
                fp = nd / "findings" / fn
                if not fp.is_file() or fp.stat().st_size <= 0:
                    return False
        return True
    fj = nd / "findings.json"
    if fj.is_file() and fj.stat().st_size > 0:
        try:
            d = json.loads(fj.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return False
        if isinstance(d, dict) and any(
            isinstance(d.get(k), list) and len(d[k]) > 0
            for k in ("sources", "callbacks", "targets", "credentials")
        ):
            return True
    return False


def _view_valid(nd: Path) -> bool:
    """analysis.view.json must exist, parse as dict, and carry non-empty voyager_view / units."""
    vp = nd / "analysis.view.json"
    if not vp.is_file() or vp.stat().st_size == 0:
        return False
    try:
        data = json.loads(vp.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    if not isinstance(data, dict):
        return False
    units = data.get("units")
    meta = data.get("meta")
    if not isinstance(units, list) or not isinstance(meta, dict):
        return False
    vv = meta.get("voyager_view")
    if not isinstance(vv, dict):
        return False
    return bool(
        len(units) > 0
        or int(vv.get("attack_units") or 0) > 0
        or sum(int(v or 0) for v in (vv.get("units") or {}).values()) > 0
    )


def _report_valid(nd: Path) -> bool:
    """report.html must exist and be a non-empty HTML document."""
    rp = nd / "report.html"
    if not rp.is_file():
        return False
    try:
        if rp.stat().st_size < 200:
            return False
        head = rp.read_bytes()[:512].decode("utf-8", errors="ignore").lower()
        return "<html" in head or "<!doctype" in head
    except OSError:
        return False


def _scan_raw_requests(rq: Path) -> dict | None:
    """Stream one raw requests.jsonl(.gz) file directly to compute live uncompressed SHA256 and
    reconciliation counts (never trusting a cached sidecar)."""
    import gzip
    h = hashlib.sha256()
    lines = 0
    total_reqs = 0
    targets: set[tuple[str, str]] = set()
    reqs_by_target: dict[tuple[str, str], int] = {}
    try:
        opener = gzip.open if rq.name.endswith(".gz") else open
        with opener(rq, "rb") as fh:
            for raw_line in fh:
                h.update(raw_line)
                stripped = raw_line.strip()
                if not stripped:
                    continue
                obj = json.loads(stripped.decode("utf-8"))
                if not isinstance(obj, dict):
                    return None
                r = obj.get("result", obj) if isinstance(obj.get("result"), dict) else obj
                site = str(r.get("site") or "")
                path = str(r.get("uri_path") or r.get("path") or "")
                try:
                    cnt = int(float(r.get("count") if r.get("count") is not None else 1))
                except (TypeError, ValueError):
                    return None
                if cnt < 0:
                    return None
                lines += 1
                rc = max(1, cnt)
                total_reqs += rc
                key = (site, path)
                targets.add(key)
                reqs_by_target[key] = reqs_by_target.get(key, 0) + rc
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    if lines <= 0:
        return None
    return {
        "sha256": h.hexdigest().lower(),
        "lines": lines,
        "total_requests": total_reqs,
        "targets": targets,
        "reqs_by_target": reqs_by_target,
    }


def _analysis_json_covered(p: Path, adb: dict, want_sha: str) -> bool:
    """Prove that an analysis.json(.gz) file matches the source recorded by attack.db (never delete
    unverified analysis.json(.gz))."""
    import gzip
    if not p.is_file() or p.stat().st_size == 0:
        return False
    store_meta = adb.get("store") or {}
    want_analysis_sha = str(store_meta.get("analysis_sha256") or "").strip().lower()
    if not want_sha and not want_analysis_sha:
        return False
    from voyager.network.report import iter_analysis
    # streamed: the hash over chunks, then one top-level element at a time (memory bounded by one element)
    meta, n_units = None, 0
    try:
        h, head, tail = hashlib.sha256(), None, b""
        opener = gzip.open if p.name.endswith(".gz") else open
        with opener(p, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
                head = chunk[:2] if head is None else head
                tail = (tail + chunk[-64:])[-64:]
        got_file_sha = h.hexdigest().lower()
        # a file cut short is never proof, even when its count matches: one element per line ends with a bare "}"
        # line (an element's own "}" is indented); a one-line file cut inside its arrays fails to decode below
        end = tail.rstrip()
        if not (end.splitlines()[-1:] == [b"}"] if head in (b"{\n", b"{\r") else end.endswith(b"}")):
            return False
        for key, el in iter_analysis(p):
            if key == "meta":
                meta = el
            elif key == "units":
                n_units += 1
    except (OSError, ValueError, UnicodeDecodeError, IndexError, EOFError):
        return False
    if not isinstance(meta, dict):
        return False
    if want_analysis_sha:
        if got_file_sha != want_analysis_sha:
            return False
    else:
        got_src_sha = str(meta.get("source_sha256") or "").strip().lower()
        if not got_src_sha or got_src_sha != want_sha:
            return False
    if n_units != adb["payloads"]:
        return False
    return True


def _network_removable_inputs(nd: Path) -> set[str]:
    """The run's input files that may be removed, verifying EVERY input individually. Any input whose coverage
    cannot be cryptographically & quantitatively proven is kept; export/ and slices/ are never removed here (they
    stay until exact per-member hash coverage exists; an export-era run's conversion handles its export)."""
    adb = _attack_db_info(nd / "attack.db")
    if adb is None:
        return set()
    if not (_view_valid(nd) and _findings_valid(nd) and _report_valid(nd)):
        return set()

    # Reconcile analysis.view.json metadata with attack.db
    try:
        vdata = json.loads((nd / "analysis.view.json").read_text(encoding="utf-8"))
        vv = (vdata.get("meta") or {}).get("voyager_view") or {}
        if len(vdata.get("units") or []) > adb["payloads"]:
            return set()
        if int(vv.get("attack_units") or 0) > adb["payloads"]:
            return set()
        view_sha = str((vdata.get("meta") or {}).get("source_sha256") or "").strip().lower()
    except (OSError, ValueError, TypeError, AttributeError):
        return set()

    ameta = adb.get("analysis_meta") or {}
    want_sha = str(ameta.get("source_sha256") or "").strip().lower()
    if view_sha and want_sha and view_sha != want_sha:
        return set()

    rem_files: set[str] = set()
    stream = _is_stream_run(nd)

    # 1. Verify ALL present raw requests.jsonl(.gz) siblings together (fail closed if missing SHA or any sibling diverges).
    raw_files = [nd / n for n in ("requests.jsonl.gz", "requests.jsonl") if (nd / n).is_file()]
    if raw_files:
        if not want_sha:
            return set()
        for rq in raw_files:
            if rq.stat().st_size == 0:
                return set()
            rinfo = _scan_raw_requests(rq)
            if rinfo is None or rinfo["sha256"] != want_sha:
                return set()
            if adb["targets"] > len(rinfo["targets"]):
                return set()
            if not adb["db_targets"].issubset(rinfo["targets"]):
                return set()
            for tkey, max_reqs in adb["db_max_grp_reqs"].items():
                if max_reqs > rinfo["reqs_by_target"].get(tkey, 0):
                    return set()
            for rec_k in ("input_records", "total_records", "records"):
                rec_v = ameta.get(rec_k)
                if isinstance(rec_v, int) and rec_v > 0 and rec_v != rinfo["lines"]:
                    return set()
        for rq in raw_files:
            rem_files.add(rq.name)

    # 2. analysis.json(.gz) is removable ONLY when its own source hash/unit count matches attack.db.
    for fn in ("analysis.json.gz", "analysis.json"):
        p = nd / fn
        if not p.is_file():
            continue
        if stream and fn == "analysis.json.gz" and p.stat().st_size < 10_000_000:
            continue
        if _analysis_json_covered(p, adb, want_sha):
            rem_files.add(fn)

    return rem_files


def _network_derived_covers_raw(nd: Path) -> bool:
    """Strict fail-closed gate: returns True only when derived artifacts exist, reconcile cleanly,
    and at least one obsolete raw/intermediate input is individually proven covered."""
    return bool(_network_removable_inputs(nd))


def _is_stream_run(nd: Path) -> bool:
    mp = nd / "analysis.mode.json"
    if not mp.is_file():
        return False
    try:
        return json.loads(mp.read_text(encoding="utf-8")).get("reason") == "stream"
    except (OSError, ValueError, AttributeError):
        return False


def _net_pending(nd: Path) -> bool:
    """A network run compaction has work in: legacy bytes to remove, or a conversion left unfinished (its journal
    alone may hold next to no bytes)."""
    return _legacy_net_bytes(nd) > 0 or _converting(nd)


def _converting(nd: Path) -> bool:
    """A conversion of the run was left unfinished: it is resumed, whatever an earlier verdict said."""
    from voyager import network_stream
    return (Path(nd) / network_stream.JOURNAL).is_file()


def journal_state(nd: Path) -> str:
    """The state of a conversion's record in the run ('' without one, "unreadable" when it can't be read)."""
    from voyager import network_stream
    p = Path(nd) / network_stream.JOURNAL
    if not p.is_file():
        return ""
    try:
        j = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return "unreadable"
    return str(j.get("state") or "unreadable") if isinstance(j, dict) else "unreadable"


def interrupted_install(inv: Path) -> bool:
    """A network run of the investigation holds a conversion install that did not finish (undone by recovery)."""
    nd_root = Path(inv) / "network"
    return nd_root.is_dir() and any(journal_state(d) == "installing" for d in nd_root.iterdir() if d.is_dir())


def staging_bytes(nd: Path) -> tuple[int, int]:
    """(bytes of a conversion's stage, bytes of the earlier results it moved aside while installing): neither is
    space a compaction gives back; the stage is space a conversion is using."""
    from voyager import network_stream
    return common._dir_size(nd / network_stream.CONVERT_DIR), common._dir_size(nd / network_stream.OLD_DIR)


def _legacy_net_bytes(nd: Path) -> int:
    """Legacy bytes of a run: an export-era run's export (the input a conversion would replace, freed only once an
    explicit conversion, which first needs extra space, is done), or a converted run's bulk files."""
    total = 0
    from voyager import network_stream
    if network_stream.export_run(nd):
        total += common._dir_size(nd / "export")
        total += sum(common._dir_size(p) for p in nd.glob(".slices-*"))
    stream = _is_stream_run(nd)
    for fn in _LEGACY_NET_FILES:
        p = nd / fn
        if p.is_file():
            try:
                sz = p.stat().st_size
                if stream and fn == "analysis.json.gz" and sz < 10_000_000:
                    continue
                total += sz
            except OSError:
                pass
    return total


def _tree_digest(root: Path, h, skip: frozenset = frozenset()) -> None:
    """Feed every file under root (relative name, size, modification time) into h; names in skip are left out."""
    stack = [root]
    while stack:
        d = stack.pop()
        try:
            with os.scandir(d) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            continue
        for e in entries:
            if e.name in skip:
                continue
            try:
                if e.is_dir(follow_symlinks=False):
                    stack.append(Path(e.path))
                    continue
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            rel = os.path.relpath(e.path, root)
            h.update(f"{rel}\0{st.st_size}\0{st.st_mtime_ns}\n".encode("utf-8", "surrogatepass"))


# Proving that a network run's derived files cover its raw inputs takes an integrity check of attack.db and a full
# hash of the raw requests: minutes on a large run. Only a compaction (the operation that deletes) proves it. When it
# finds nothing it may remove, it keeps that verdict with the run, keyed by the run's files and the rules' version, so
# the status stops offering the run until a file in it changes. The status itself never proves anything.
VERDICT_FILE = ".storage_verdict.json"
VERDICT_VERSION = 2               # 2: export-era runs are converted (their export counts)


def _run_fingerprint(nd: Path) -> str:
    h = hashlib.sha256(f"v{VERDICT_VERSION}".encode())
    _tree_digest(nd, h, frozenset({VERDICT_FILE, VERDICT_FILE + ".tmp"}))
    return h.hexdigest()


def _record_verdict(nd: Path, covered: bool, attempted: bool = False) -> None:
    """attempted: a compaction converted what it could and still found nothing it may remove (a completed no-op),
    unlike a check made before any conversion."""
    tmp = nd / (VERDICT_FILE + ".tmp")
    try:
        tmp.write_text(json.dumps({"fingerprint": _run_fingerprint(nd), "covered": covered, "attempted": attempted,
                                   "checked_at": time.time()}), encoding="utf-8")
        os.replace(tmp, nd / VERDICT_FILE)
    except OSError:
        tmp.unlink(missing_ok=True)


def _kept_verdict(nd: Path):
    """The kept verdict record when it still matches the run's files, else None."""
    try:
        rec = json.loads((nd / VERDICT_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if (isinstance(rec, dict) and isinstance(rec.get("covered"), bool)
            and rec.get("fingerprint") == _run_fingerprint(nd)):
        return rec
    return None


def _kept_no_op(nd: Path) -> bool:
    rec = _kept_verdict(nd)
    return bool(rec and rec.get("attempted") and not rec["covered"])


def network_run_verdict(nd, compute: bool = True):
    """True/False: the run's raw inputs are (not) proven covered; None when no kept verdict matches and compute is
    off."""
    nd = Path(nd)
    rec = _kept_verdict(nd)
    if rec is not None:
        return rec["covered"]
    if not compute:
        return None
    covered = _network_derived_covers_raw(nd)
    _record_verdict(nd, covered)
    return covered


def compact_network_run(nd: Path, log=None, stop=None, after_window=None, convert=False) -> dict:
    """Strip obsolete bulk intermediates from one completed network run; an export-era run is converted only when
    convert is asked (otherwise only what an earlier conversion left half done is settled).
    NEVER deletes raw files unless derived artifacts exist, are non-empty, and verifiably cover them."""
    log = log or (lambda _m: None)
    nd = Path(nd)
    inv_ed = nd.parent.parent / "entities" if nd.parent.name == "network" else None
    lock = locking._InvCompactLock(locking._lock_path_for(nd))
    if not lock.acquire():
        before = common._dir_size(nd)
        return {
            "converted": False, "removed_files": [], "bytes_before": before, "bytes_after": before,
            "reclaimed_bytes": 0, "aborted": True, "failed": True, "busy": True,
            "skipped": "compaction already running on this investigation",
        }
    try:
        if inv_ed is not None and inv_ed.is_dir():
            rec_pending, rec_reason = recovery._recovery_status(inv_ed)
            if rec_pending:
                before = common._dir_size(nd)
                return {
                    "converted": False, "removed_files": [], "bytes_before": before, "bytes_after": before,
                    "reclaimed_bytes": 0, "aborted": True, "failed": True, "recovery_pending": True,
                    "skipped": rec_reason,
                }
        return _compact_network_run_locked(nd, log=log, stop=stop, after_window=after_window, convert=convert)
    finally:
        lock.release()


def _compact_network_run_locked(nd: Path, log=None, stop=None, after_window=None, convert=False) -> dict:
    log = log or (lambda _m: None)
    nd = Path(nd)
    before = common._dir_size(nd)
    converted = False
    removed = []

    from voyager import network_stream
    if network_stream.export_run(nd):
        cv = network_stream.convert_export(nd, stop=stop, log=log, after_window=after_window, recover_only=not convert)
        if not convert and not cv["failed"] and network_stream.export_run(nd):
            after = common._dir_size(nd)
            return {"converted": False, "removed_files": [], "bytes_before": before, "bytes_after": after,
                    "reclaimed_bytes": max(0, before - after), "kept": True, "recovered": bool(cv.get("recovered")),
                    "reason": cv["reason"] or "an export-era run: converted only when you ask for it"}
        if cv["failed"] or cv["aborted"]:
            if cv["failed"]:
                _record_verdict(nd, False, attempted=True)     # tried again once the run's files change
            after = common._dir_size(nd)
            return {"converted": False, "removed_files": [], "bytes_before": before, "bytes_after": after,
                    "reclaimed_bytes": max(0, before - after), "aborted": cv["aborted"], "failed": cv["failed"],
                    "reason": cv["reason"], "skipped": cv["reason"]}
        converted = True
        removed += cv["removed"]

    src = nd / "analysis.json" if (nd / "analysis.json").is_file() else (
        nd / "analysis.json.gz" if (nd / "analysis.json.gz").is_file() else None
    )

    if src is not None:
        if _attack_db_info(nd / "attack.db") is None:
            from voyager import attack_store
            log(f"Building attack.db for legacy network run {nd.name}...")
            attack_store.build(src, log=log)
            converted = True
        if not _view_valid(nd):
            from voyager import network_feed as nf
            log(f"Building analysis.view.json for legacy network run {nd.name}...")
            nf.view(src, compress=False, log=log)
            converted = True
        if not _findings_valid(nd):
            from voyager import network_feed as nf
            log(f"Building findings/ for legacy network run {nd.name}...")
            nf.iocs(src, nd / "findings")
            converted = True
        if not _report_valid(nd) and _view_valid(nd):
            from voyager import vendored
            pa = vendored.PA
            rep = nd / "report.html"
            rtmp = nd / "report.html.tmp"
            r = subprocess.run(
                [sys.executable, "-I", str(pa / "report_builder.py"), str(nd / "analysis.view.json"), "-o", str(rtmp)],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace",
            )
            if r.returncode == 0 and rtmp.is_file():
                os.replace(rtmp, rep)
                converted = True
            else:
                rtmp.unlink(missing_ok=True)

    # Iron rule: NEVER remove any raw/intermediate input unless it is individually proven covered.
    rem_files = _network_removable_inputs(nd)
    if not rem_files:
        _record_verdict(nd, False, attempted=True)
        after = common._dir_size(nd)
        return {
            "converted": converted,
            "removed_files": removed,
            "bytes_before": before,
            "bytes_after": after,
            "reclaimed_bytes": max(0, before - after),
            "skipped": "derived proof artifacts missing, empty, or do not cover raw inputs",
        }

    for fn in _LEGACY_NET_FILES:
        if fn not in rem_files:
            continue
        p = nd / fn
        if p.is_file():
            try:
                p.unlink()
                removed.append(fn)
            except OSError:
                pass

    after = common._dir_size(nd)
    if removed:
        log(f"Compacted network run {nd.name}: reclaimed {(before - after) / 2**20:,.1f} MB ({', '.join(removed)})")
    return {
        "converted": converted,
        "removed_files": removed,
        "bytes_before": before,
        "bytes_after": after,
        "reclaimed_bytes": max(0, before - after),
    }
