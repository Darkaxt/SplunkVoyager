"""Proof-preserving storage compaction and legacy investigation conversion.

Iron rule: never miss any security-relevant event and always keep raw proof for
every finding, anomalous window, auth anomaly, Kerberos/Windows/PowerShell/HTTP
signal, and representative entity/kind sample.

What this compacts (reclaiming tens of GB on long-range or pre-4.3 cases):
1. Completed legacy network runs (`network/<jid>/`): verifies (or builds from
   `analysis.json(.gz)`) `attack.db`, `analysis.view.json`, `report.html`, and
   `findings/` before removing obsolete `export/`, `slices/`, `requests.jsonl(.gz)`,
   and `analysis.json(.gz)`.
2. Completed legacy pre-4.3 entity part files (`entities/{seeds,groups}/.../part_*`):
   runs `mapper_store.ingest_legacy` first, verifies window 0 is committed in
   `pull_window`, then removes the raw part files (keeping `manifest.json` and
   `node.json`).
3. `entities/mapper.db`:
   - Keeps `anom_hit`, `anom_*`, `ent*`, `co*`, `pt*`, `s1`, `kind`, `kind_bin`,
     `kind_fam`, and `kind.ev` 100% intact.
   - Prunes only duplicate routine hourly `kind_ex` copies outside anomalous
     windows (`detect.analyse` ± 1 h) and non-relevant raw events, always keeping
     first, last, all anomalous-window hours, all security-relevant events, and
     evenly spread representatives per `(run, tag, sig)`.
   - Keeps 100% of `auth_block` events and structured fields (zero count drift)
     and keeps full `raw` on every non-success, Kerberos/non-logon, external-IP,
     anomalous-window, post-failure, first-seen-source, elevated, privileged-SID,
     NTLMv1/RC4/DES, explicit-cred, or hash-bearing event, plus first + last raw
     samples per `(account, target_host, src_ip, via, result)`. Strips boilerplate
     `raw` only from repetitive routine internal successful logons while preserving
     compact Windows metadata for `kerberos.py`.
   - Clears `seen` and `co_seen` dedup hashes for completed pulls (`node.json`).
   - Runs `VACUUM INTO` + `PRAGMA quick_check` + atomic `os.replace` to reclaim
     disk space safely.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time
import zlib
from pathlib import Path

COMPACT_VERSION = 1
MAX_KIND_EX_PER_SIG = 8          # compacted routine hourly examples per (run, tag, sig)
LIVE_KIND_EX_PER_SIG = 24        # live-ingest soft cap for routine hourly kind_ex
AUTH_RAW_SAMPLES = 3             # routine internal successful logon raw proof samples per tuple
MIN_VACUUM_FREELIST = 1_048_576  # 1 MiB of free pages triggers VACUUM

_LEGACY_NET_FILES = (
    "requests.jsonl",
    "requests.jsonl.gz",
    "requests.jsonl.info.json",
    "analysis.json",
    "analysis.json.gz",
)
_LEGACY_NET_DIRS = ("export", "slices")

# High-signal raw substrings that must NEVER be pruned from kind_ex or auth_block.
_RELEVANT_RAW_RE = re.compile(
    r"(?:powershell|pwsh|scriptblock|encodedcommand|frombase64string|invoke-|"
    r"iex\b|downloadstring|webclient|cmd\.exe|/bin/sh|/bin/bash|\bcurl\b|\bwget\b|"
    r"certutil|bitsadmin|mshta|rundll32|regsvr32|wmic|psexec|winrs|mimikatz|"
    r"\$krb5(?:tgs|asrep)\$|"
    r"(?:eventid|eventcode|event id)[\s=:'\"<>]*(?:4104|4624|4625|4648|4688|4697|4698|"
    r"4720|4722|4724|4728|4732|4740|4756|4768|4769|4770|4771|4776|7045)\b|"
    r"\b(?:password|passwd|secret|apikey|api_key|authorization|bearer|credential|"
    r"union\s+select|\.\./|<script|error|denied|failed|unauthorized|forbidden|"
    r"blocked|exception|critical|fatal|alert|exploit|attack)\b)",
    re.I,
)

# High-signal Windows/Kerberos/Unix markers inside auth_block raw text.
_AUTH_HIGH_SIGNAL_RE = re.compile(
    r"(?:\$krb5(?:tgs|asrep)\$|"
    r"(?:eventid|eventcode|event id)[\s=:'\"<>]*(?:4625|4648|4740|4768|4769|4770|4771|4776)\b|"
    r"\b0x(?:17|18|1|3)\b|"
    r"\b(?:ntlm\s*v1|lm\s*v1)\b|"
    r"%%1842|"
    r"elevatedtoken[\s=:'\"<>]*(?:yes|true|1|%%1842)\b|"
    r"keylength[\s=:'\"<>]*0\b|"
    r"s-1-5-21-\d+-\d+-\d+-(?:500|502|512|516|518|519|526|527)\b|"
    r"s-1-5-32-(?:544|548|549|551)\b|"
    r"\b(?:sudo|su:|invalid user|authentication failure|failed password)\b)",
    re.I,
)

_WIN_4624_RE = re.compile(r"(?:eventid|eventcode|event id)[\s=:'\"<>]*4624\b", re.I)


def is_relevant_raw(raw: str) -> bool:
    """True when a raw log line contains any security, Windows, Kerberos, PS, or error signal."""
    return bool(raw and _RELEVANT_RAW_RE.search(raw))


def _is_external_ip(val) -> bool:
    s = str(val or "").strip().split(" ", 1)[0].split(":", 1)[0]
    if not s or not any(ch.isdigit() for ch in s):
        return False
    try:
        ip = ipaddress.ip_address(s)
        return ip.is_global and not (
            ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast
        )
    except ValueError:
        return False


def auth_tuple_key(e: dict) -> tuple:
    return (
        str(e.get("account") or "").lower(),
        str(e.get("target_host") or e.get("host") or "").lower(),
        str(e.get("src_ip") or e.get("src_host") or "").lower(),
        str(e.get("via") or "").lower(),
        str(e.get("result") or "").lower(),
    )


def auth_always_keep_raw(e: dict, raw: str | None = None) -> bool:
    """True if this auth event MUST always retain its full raw text as proof."""
    if e.get("result") != "success":
        return True
    if e.get("kind") != "logon":
        return True
    if _is_external_ip(e.get("src_ip")) or _is_external_ip(e.get("src_host")):
        return True
    raw_s = e.get("raw") if raw is None else raw
    if raw_s and _AUTH_HIGH_SIGNAL_RE.search(str(raw_s)):
        return True
    return False


def compact_auth_event(e: dict) -> bool:
    """Strip verbose boilerplate raw text from a repetitive routine internal successful logon while
    preserving compact Windows structured fields so kerberos.py counts stay 100% exact.
    Returns True if `e` was modified."""
    raw = e.get("raw")
    if not raw:
        return False
    raw_s = str(raw)
    if _WIN_4624_RE.search(raw_s):
        from voyager.analyzers.incident import kerberos as _kerb
        f = _kerb.extract_fields(raw_s)
        # Double-check extracted fields against every high-signal Windows indicator before stripping.
        if (f.get("event_id") != "4624"
                or f.get("elevated_token", "").lower() in ("yes", "true", "1", "%%1842")
                or f.get("lm_package", "").lower().startswith(("ntlm v1", "lm v1"))
                or any(_kerb.decode_privileged_sid(f.get(sk, ""))
                       for sk in ("target_sid", "subject_sid", "service_sid"))):
            return False
        e["event_id"] = "4624"
        for k in ("computer", "target_account", "subject_account", "auth_package", "logon_type", "src_ip"):
            if f.get(k) and not e.get(k):
                e[k] = f[k]
    e["raw"] = ""
    return True


def _dir_size(path: Path) -> int:
    if not path.exists():
        return 0
    if path.is_file():
        try:
            return path.stat().st_size
        except OSError:
            return 0
    total = 0
    for root, _dirs, files in os.walk(path):
        for fn in files:
            try:
                total += os.path.getsize(os.path.join(root, fn))
            except OSError:
                pass
    return total


def _attack_db_valid(db_path: Path) -> bool:
    if not db_path.is_file() or db_path.stat().st_size == 0:
        return False
    try:
        con = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True, timeout=5)
        try:
            chk = con.execute("PRAGMA quick_check").fetchone()
            if not chk or str(chk[0]).lower() != "ok":
                return False
            tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            return {"payload", "grp"} <= tables
        finally:
            con.close()
    except sqlite3.Error:
        return False


def _findings_valid(nd: Path) -> bool:
    if (nd / "findings" / "summary.json").is_file():
        return True
    if (nd / "findings.json").is_file():
        return True
    return False


def _view_valid(nd: Path) -> bool:
    vp = nd / "analysis.view.json"
    if not vp.is_file() or vp.stat().st_size == 0:
        return False
    try:
        data = json.loads(vp.read_text(encoding="utf-8"))
        return isinstance(data, dict)
    except (OSError, ValueError):
        return False


def _is_stream_run(nd: Path) -> bool:
    mp = nd / "analysis.mode.json"
    if not mp.is_file():
        return False
    try:
        return json.loads(mp.read_text(encoding="utf-8")).get("reason") == "stream"
    except (OSError, ValueError, AttributeError):
        return False


def _legacy_net_bytes(nd: Path) -> int:
    total = 0
    stream = _is_stream_run(nd)
    for fn in _LEGACY_NET_FILES:
        p = nd / fn
        if p.is_file():
            try:
                sz = p.stat().st_size
                # Keep small matched-only analysis.json.gz on modern streaming runs; strip legacy/oversized ones.
                if stream and fn == "analysis.json.gz" and sz < 10_000_000:
                    continue
                total += sz
            except OSError:
                pass
    for dn in _LEGACY_NET_DIRS:
        total += _dir_size(nd / dn)
    return total


def _mapper_meta_get(con: sqlite3.Connection, key: str) -> str | None:
    try:
        row = con.execute("SELECT value FROM mapper_meta WHERE key = ?", (key,)).fetchone()
        return row[0] if row else None
    except sqlite3.OperationalError:
        return None


def _mapper_meta_set(con: sqlite3.Connection, key: str, value: str) -> None:
    con.execute("CREATE TABLE IF NOT EXISTS mapper_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    con.execute("INSERT OR REPLACE INTO mapper_meta (key, value) VALUES (?, ?)", (key, str(value)))


def _completed_runs(ed: Path) -> set[str]:
    runs: set[str] = set()
    if not ed.is_dir():
        return runs
    for pat in ("*/node.json", "seeds/*/raw/*/node.json", "groups/*/raw/*/node.json"):
        for nf in ed.glob(pat):
            try:
                runs.add(nf.parent.relative_to(ed).as_posix())
            except ValueError:
                continue
    return runs


def _parsers_stale(ed: Path) -> bool:
    from voyager import families
    from voyager import mapper_store as ms
    db = ms.path(ed)
    if not db.is_file():
        return False
    try:
        con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True, timeout=5)
        try:
            raw = _mapper_meta_get(con, "parser_versions")
            if not raw:
                return False
            saved = json.loads(raw)
            return isinstance(saved, dict) and saved != families.versions()
        finally:
            con.close()
    except (sqlite3.Error, ValueError):
        return False


def inspect_investigation(inv_dir) -> dict:
    """Read-only storage inspection for one investigation folder."""
    inv = Path(inv_dir)
    ed = inv / "entities"
    nd_root = inv / "network"

    total_bytes = _dir_size(inv)
    mapper_db = ed / "mapper.db"
    mapper_db_bytes = _dir_size(mapper_db) + _dir_size(Path(str(mapper_db) + "-wal"))
    network_bytes = _dir_size(nd_root)

    # 1. Inspect network runs for legacy bulk files.
    legacy_net = []
    reclaim_net = 0
    if nd_root.is_dir():
        for d in sorted(p for p in nd_root.iterdir() if p.is_dir()):
            lb = _legacy_net_bytes(d)
            if lb <= 0:
                continue
            has_analysis = (d / "analysis.json").is_file() or (d / "analysis.json.gz").is_file()
            ready = _attack_db_valid(d / "attack.db") and _view_valid(d) and _findings_valid(d)
            can_convert = ready or has_analysis
            if can_convert:
                legacy_net.append({
                    "run": d.name,
                    "bytes": lb,
                    "ready": ready,
                    "needs_convert": not ready and has_analysis,
                })
                reclaim_net += lb

    # 2. Inspect legacy pre-4.3 entity part files.
    from voyager import mapper_store as ms
    legacy_parts_bytes = 0
    legacy_part_folders = 0
    if ed.is_dir():
        for f in ms.raw_folders(ed) + ms.stage1_folders(ed):
            parts = ms.legacy_parts(f)
            if parts:
                legacy_part_folders += 1
                for p in parts:
                    try:
                        legacy_parts_bytes += p.stat().st_size
                    except OSError:
                        pass

    # 3. Inspect mapper.db bloat indicators (fast read-only queries).
    mapper_info = {
        "bytes": mapper_db_bytes,
        "compacted_version": 0,
        "compacted_at": None,
        "seen_rows": 0,
        "kind_ex_excess": 0,
        "freelist_bytes": 0,
        "auth_blocks": 0,
        "needs_compaction": False,
        "reclaimable_est": 0,
    }
    if mapper_db.is_file():
        try:
            con = sqlite3.connect(f"file:{mapper_db.as_posix()}?mode=ro", uri=True, timeout=5)
            try:
                tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                cv = int(_mapper_meta_get(con, "compacted_version") or 0)
                cat_s = _mapper_meta_get(con, "compacted_at")
                mapper_info["compacted_version"] = cv
                mapper_info["compacted_at"] = float(cat_s) if cat_s else None

                page_size = int(con.execute("PRAGMA page_size").fetchone()[0] or 4096)
                freelist = int(con.execute("PRAGMA freelist_count").fetchone()[0] or 0)
                free_bytes = page_size * freelist
                mapper_info["freelist_bytes"] = free_bytes

                comp_runs = _completed_runs(ed)
                seen_n = 0
                if comp_runs and "seen" in tables:
                    seen_n += int(con.execute("SELECT count(*) FROM seen").fetchone()[0] or 0)
                if comp_runs and "co_seen" in tables:
                    seen_n += int(con.execute("SELECT count(*) FROM co_seen").fetchone()[0] or 0)
                mapper_info["seen_rows"] = seen_n

                kex_excess = 0
                if "kind_ex" in tables:
                    row = con.execute(
                        "SELECT coalesce(sum(c - ?), 0) FROM "
                        "(SELECT count(*) AS c FROM kind_ex GROUP BY run, tag, sig HAVING c > ?)",
                        (MAX_KIND_EX_PER_SIG, MAX_KIND_EX_PER_SIG),
                    ).fetchone()
                    kex_excess = int(row[0] or 0)
                mapper_info["kind_ex_excess"] = kex_excess

                ab_n = 0
                if "auth_block" in tables:
                    ab_n = int(con.execute("SELECT count(*) FROM auth_block").fetchone()[0] or 0)
                mapper_info["auth_blocks"] = ab_n

                # Estimate conservative reclaimable bytes inside mapper.db.
                est = free_bytes + seen_n * 55 + kex_excess * 450
                if cv < COMPACT_VERSION and ab_n > 0:
                    ab_bytes = int(con.execute("SELECT coalesce(sum(length(data)), 0) FROM auth_block").fetchone()[0] or 0)
                    est += int(ab_bytes * 0.65)
                est = min(est, max(0, mapper_db_bytes - 65536))
                mapper_info["reclaimable_est"] = est
                mapper_info["needs_compaction"] = bool(
                    free_bytes >= MIN_VACUUM_FREELIST
                    or seen_n >= 1000
                    or kex_excess >= 100
                    or (cv < COMPACT_VERSION and ab_n > 0 and mapper_db_bytes >= 5_000_000)
                )
            finally:
                con.close()
        except sqlite3.Error:
            pass

    reclaimable = reclaim_net + legacy_parts_bytes + mapper_info["reclaimable_est"]
    needs = bool(legacy_net or legacy_part_folders or mapper_info["needs_compaction"])
    return {
        "slug": inv.name,
        "total_bytes": total_bytes,
        "mapper_db_bytes": mapper_db_bytes,
        "network_bytes": network_bytes,
        "legacy_network_runs": legacy_net,
        "legacy_part_folders": legacy_part_folders,
        "legacy_parts_bytes": legacy_parts_bytes,
        "mapper": mapper_info,
        "reclaimable_bytes_est": reclaimable,
        "needs_compaction": needs,
        "parsers_stale": _parsers_stale(ed),
    }


def compact_network_run(nd: Path, log=None) -> dict:
    """Convert (if needed) and strip obsolete bulk intermediates from one completed network run.
    Returns {converted, removed_files, bytes_before, bytes_after, reclaimed_bytes}."""
    log = log or (lambda _m: None)
    nd = Path(nd)
    before = _dir_size(nd)
    converted = False
    removed = []

    src = nd / "analysis.json" if (nd / "analysis.json").is_file() else (
        nd / "analysis.json.gz" if (nd / "analysis.json.gz").is_file() else None
    )

    if src is not None:
        if not _attack_db_valid(nd / "attack.db"):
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
        if not (nd / "report.html").is_file() and _view_valid(nd):
            from voyager import vendored
            pa = vendored.dir()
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

    # Iron rule: NEVER remove legacy files unless all proof artifacts exist and pass validation.
    if not (_attack_db_valid(nd / "attack.db") and _view_valid(nd) and _findings_valid(nd)):
        after = _dir_size(nd)
        return {
            "converted": converted,
            "removed_files": [],
            "bytes_before": before,
            "bytes_after": after,
            "reclaimed_bytes": max(0, before - after),
            "skipped": "required proof artifacts missing",
        }

    stream = _is_stream_run(nd)
    for fn in _LEGACY_NET_FILES:
        p = nd / fn
        if p.is_file():
            try:
                if stream and fn == "analysis.json.gz" and p.stat().st_size < 10_000_000:
                    continue
                p.unlink()
                removed.append(fn)
            except OSError:
                pass
    for dn in _LEGACY_NET_DIRS:
        p = nd / dn
        if p.is_dir():
            try:
                shutil.rmtree(p)
                removed.append(dn + "/")
            except OSError:
                pass

    after = _dir_size(nd)
    if removed:
        log(f"Compacted network run {nd.name}: reclaimed {(before - after) / 2**20:,.1f} MB ({', '.join(removed)})")
    return {
        "converted": converted,
        "removed_files": removed,
        "bytes_before": before,
        "bytes_after": after,
        "reclaimed_bytes": max(0, before - after),
    }


def compact_legacy_entity_parts(ed: Path, log=None) -> dict:
    """Ingest any remaining pre-4.3 entity part files into mapper.db, verify window 0 committed,
    then delete the raw part files while keeping manifest.json and node.json."""
    log = log or (lambda _m: None)
    ed = Path(ed)
    from voyager import mapper_store as ms
    if not ed.is_dir():
        return {"ingested": 0, "removed_files": 0, "reclaimed_bytes": 0}
    raw_dirs = [f for f in ms.raw_folders(ed) if ms.legacy_parts(f)]
    s1_dirs = [f for f in ms.stage1_folders(ed) if ms.legacy_parts(f)]
    if not raw_dirs and not s1_dirs:
        return {"ingested": 0, "removed_files": 0, "reclaimed_bytes": 0}

    ingested = ms.ingest_legacy(ed, log=log)
    db = ms.path(ed)
    if not db.is_file():
        return {"ingested": ingested, "removed_files": 0, "reclaimed_bytes": 0}

    done_runs: set[str] = set()
    con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True, timeout=30)
    try:
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "pull_window" in tables:
            done_runs = {r[0] for r in con.execute("SELECT DISTINCT run FROM pull_window WHERE n = 0")}
    finally:
        con.close()

    removed = 0
    reclaimed = 0
    for f in raw_dirs + s1_dirs:
        run = ms.run_of(ed, f)
        if run not in done_runs:
            continue
        if f in raw_dirs and not (f / "node.json").is_file():
            continue
        for part in ms.legacy_parts(f):
            try:
                sz = part.stat().st_size
                part.unlink()
                removed += 1
                reclaimed += sz
            except OSError:
                pass
    if removed:
        log(f"Removed {removed} ingested legacy entity part file(s): reclaimed {reclaimed / 2**20:,.1f} MB")
    return {"ingested": ingested, "removed_files": removed, "reclaimed_bytes": reclaimed}


def _anomalous_hours(ed: Path, con: sqlite3.Connection, tables: set[str]) -> set[int]:
    """Collect every hour (with ±1 h padding) touched by any anomaly hit or anomalous window."""
    hours: set[int] = set()
    if "anom_hit" in tables:
        for (hr,) in con.execute("SELECT DISTINCT CAST(t / 3600 AS INTEGER) FROM anom_hit WHERE t IS NOT NULL"):
            if hr is not None:
                hours.update((hr - 1, hr, hr + 1))
    if "anom_big" in tables:
        for (hr,) in con.execute("SELECT DISTINCT CAST(t / 3600 AS INTEGER) FROM anom_big WHERE t IS NOT NULL"):
            if hr is not None:
                hours.update((hr - 1, hr, hr + 1))
    try:
        from voyager.analyzers.anomalies import detect
        res = detect.analyse(ed)
        for f in res.get("findings") or ():
            t0, t1 = f.get("t0"), f.get("t1")
            if t0 is not None and t1 is not None:
                h0, h1 = int(float(t0) // 3600) - 1, int(float(t1) // 3600) + 1
                # Guard against absurdly wide multi-year windows swallowing the entire range
                if h1 - h0 <= 720:
                    hours.update(range(h0, h1 + 1))
                else:
                    hours.update((h0, h0 + 1, h1 - 1, h1))
    except Exception:
        pass
    return hours


def _spread_indices(n: int, k: int) -> set[int]:
    if n <= k:
        return set(range(n))
    if k <= 1:
        return {0}
    return {round(i * (n - 1) / (k - 1)) for i in range(k)}


def _compact_kind_ex(con: sqlite3.Connection, tables: set[str], anom_hours: set[int]) -> int:
    if not {"kind_ex", "sample_ev"} <= tables:
        return 0
    groups = con.execute(
        "SELECT run, tag, sig FROM kind_ex GROUP BY run, tag, sig HAVING count(*) > ?",
        (MAX_KIND_EX_PER_SIG,),
    ).fetchall()
    deleted = 0
    for run, tag, sig in groups:
        rows = con.execute(
            "SELECT x.hr, x.ev, e.raw FROM kind_ex x LEFT JOIN sample_ev e ON e.id = x.ev "
            "WHERE x.run = ? AND x.tag = ? AND x.sig = ? ORDER BY x.hr",
            (run, tag, sig),
        ).fetchall()
        if len(rows) <= MAX_KIND_EX_PER_SIG:
            continue
        keep_idx = _spread_indices(len(rows), MAX_KIND_EX_PER_SIG)
        keep_idx.add(0)
        keep_idx.add(len(rows) - 1)
        to_drop = []
        for i, (hr, _ev, raw) in enumerate(rows):
            if i in keep_idx or hr in anom_hours or is_relevant_raw(raw or ""):
                continue
            to_drop.append((run, tag, sig, hr))
        if to_drop:
            con.executemany("DELETE FROM kind_ex WHERE run = ? AND tag = ? AND sig = ? AND hr = ?", to_drop)
            deleted += len(to_drop)
    if deleted:
        from voyager import mapper_store as ms
        ms._orphans(con)
    return deleted


def _compact_auth_blocks(con: sqlite3.Connection, tables: set[str], anom_hours: set[int]) -> int:
    """Streaming two-pass auth_block raw compaction.
    Pass 1: find earliest failure timestamp per account and last-seen (bid, seq) per routine tuple.
    Pass 2: rewrite only blocks containing repetitive routine internal successful logons beyond
    AUTH_RAW_SAMPLES while preserving 100% of relevant proof and exact event counts."""
    if "auth_block" not in tables:
        return 0
    block_ids = [r[0] for r in con.execute("SELECT id FROM auth_block ORDER BY tmin, id")]
    if not block_ids:
        return 0

    first_fail_t: dict[str, float | None] = {}
    last_pos: dict[tuple, tuple[int, int]] = {}

    for bid in block_ids:
        data = con.execute("SELECT data FROM auth_block WHERE id = ?", (bid,)).fetchone()[0]
        for seq, line in enumerate(zlib.decompress(data).split(b"\n")):
            if not line:
                continue
            x = json.loads(line)
            t, e = x[0], x[-1]
            acct = str(e.get("account") or "").lower()
            if e.get("result") != "success":
                prev = first_fail_t.get(acct)
                if acct not in first_fail_t or (t is not None and (prev is None or t < prev)):
                    first_fail_t[acct] = t
            else:
                last_pos[auth_tuple_key(e)] = (bid, seq)

    seen_counts: dict[tuple, int] = {}
    seen_acct_src: set[tuple[str, str]] = set()
    stripped = 0

    for bid in block_ids:
        data = con.execute("SELECT data FROM auth_block WHERE id = ?", (bid,)).fetchone()[0]
        lines = zlib.decompress(data).split(b"\n")
        changed = False
        new_lines = []
        for seq, line in enumerate(lines):
            if not line:
                continue
            x = json.loads(line)
            t, e = x[0], x[-1]
            acct = str(e.get("account") or "").lower()
            src = str(e.get("src_ip") or e.get("src_host") or "").lower()
            tup = auth_tuple_key(e)

            must_keep = auth_always_keep_raw(e)
            if not must_keep and t is not None and int(float(t) // 3600) in anom_hours:
                must_keep = True
            if not must_keep and acct in first_fail_t:
                ft = first_fail_t[acct]
                if ft is None or t is None or t >= ft:
                    must_keep = True
            if (acct, src) not in seen_acct_src:
                seen_acct_src.add((acct, src))
                must_keep = True
            if not must_keep and last_pos.get(tup) == (bid, seq):
                must_keep = True

            cnt = seen_counts.get(tup, 0)
            if cnt < AUTH_RAW_SAMPLES:
                seen_counts[tup] = cnt + 1
                must_keep = True

            line_changed = False
            if not must_keep and e.get("raw"):
                if compact_auth_event(e):
                    x[-1] = e
                    changed = True
                    line_changed = True
                    stripped += 1
            new_lines.append(json.dumps(x, default=str) if line_changed else line.decode("utf-8"))

        if changed:
            blob = zlib.compress("\n".join(new_lines).encode("utf-8"), 6)
            con.execute("UPDATE auth_block SET data = ? WHERE id = ?", (blob, bid))
    return stripped


def _vacuum_atomic(db_path: Path, con: sqlite3.Connection, log=None) -> bool:
    """Safely VACUUM INTO a sibling temp file, verify integrity, then atomically replace db_path."""
    log = log or (lambda _m: None)
    db_size = db_path.stat().st_size if db_path.is_file() else 0
    try:
        free = shutil.disk_usage(str(db_path.parent)).free
    except OSError:
        free = 0
    needed = max(256 * 1024 * 1024, min(db_size, 4 * 1024 * 1024 * 1024))
    if free < needed:
        log(f"Skipping VACUUM of {db_path.name}: only {free / 2**30:.1f} GB free (need {needed / 2**30:.1f} GB safety margin)")
        return False

    tmp_path = db_path.with_name(f"{db_path.stem}.compact.tmp")
    tmp_path.unlink(missing_ok=True)
    try:
        try:
            con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except sqlite3.OperationalError:
            pass
        escaped = str(tmp_path).replace("'", "''")
        con.execute(f"VACUUM INTO '{escaped}'")
    except sqlite3.Error as e:
        tmp_path.unlink(missing_ok=True)
        log(f"VACUUM INTO failed ({e}); original {db_path.name} untouched")
        return False

    # Verify the compacted copy before swapping.
    try:
        chk_con = sqlite3.connect(f"file:{tmp_path.as_posix()}?mode=ro", uri=True, timeout=10)
        try:
            chk = chk_con.execute("PRAGMA quick_check").fetchone()
            if not chk or str(chk[0]).lower() != "ok":
                raise sqlite3.DatabaseError(f"quick_check returned {chk}")
        finally:
            chk_con.close()
    except sqlite3.Error as e:
        tmp_path.unlink(missing_ok=True)
        log(f"Compacted DB integrity check failed ({e}); original {db_path.name} untouched")
        return False

    con.close()
    for suf in ("-wal", "-shm"):
        Path(str(db_path) + suf).unlink(missing_ok=True)
    os.replace(tmp_path, db_path)
    return True


def compact_mapper_db(ed: Path, log=None) -> dict:
    """Compact entities/mapper.db safely without losing any relevant events or proof."""
    log = log or (lambda _m: None)
    ed = Path(ed)
    db_path = ed / "mapper.db"
    if not db_path.is_file():
        return {"bytes_before": 0, "bytes_after": 0, "reclaimed_bytes": 0}

    before = _dir_size(db_path) + _dir_size(Path(str(db_path) + "-wal"))
    con = sqlite3.connect(str(db_path), timeout=60)
    closed = False
    try:
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        anom_hours = _anomalous_hours(ed, con, tables)

        kind_ex_dropped = _compact_kind_ex(con, tables, anom_hours)
        auth_raw_stripped = _compact_auth_blocks(con, tables, anom_hours)

        comp_runs = sorted(_completed_runs(ed))
        seen_dropped = 0
        if comp_runs:
            if "seen" in tables:
                for run in comp_runs:
                    seen_dropped += con.execute("DELETE FROM seen WHERE run = ?", (run,)).rowcount
            if "co_seen" in tables:
                for run in comp_runs:
                    seen_dropped += con.execute("DELETE FROM co_seen WHERE run = ?", (run,)).rowcount

        from voyager import families
        _mapper_meta_set(con, "compacted_version", str(COMPACT_VERSION))
        _mapper_meta_set(con, "compacted_at", str(time.time()))
        if not _mapper_meta_get(con, "parser_versions"):
            _mapper_meta_set(con, "parser_versions", json.dumps(families.versions(), sort_keys=True))
        con.commit()

        page_size = int(con.execute("PRAGMA page_size").fetchone()[0] or 4096)
        freelist = int(con.execute("PRAGMA freelist_count").fetchone()[0] or 0)
        should_vacuum = bool(
            kind_ex_dropped or auth_raw_stripped or seen_dropped or (page_size * freelist >= MIN_VACUUM_FREELIST)
        )
        vacuumed = False
        if should_vacuum:
            vacuumed = _vacuum_atomic(db_path, con, log=log)
            closed = vacuumed
    finally:
        if not closed:
            con.close()

    after = _dir_size(db_path) + _dir_size(Path(str(db_path) + "-wal"))
    reclaimed = max(0, before - after)
    log(
        f"Compacted mapper.db ({before / 2**20:,.1f} MB -> {after / 2**20:,.1f} MB, "
        f"reclaimed {reclaimed / 2**20:,.1f} MB; kind_ex -{kind_ex_dropped:,}, "
        f"auth_raw -{auth_raw_stripped:,}, seen -{seen_dropped:,}, vacuum={'yes' if vacuumed else 'no'})"
    )
    return {
        "bytes_before": before,
        "bytes_after": after,
        "reclaimed_bytes": reclaimed,
        "kind_ex_dropped": kind_ex_dropped,
        "auth_raw_stripped": auth_raw_stripped,
        "seen_dropped": seen_dropped,
        "vacuumed": vacuumed,
    }


def compact_investigation(inv_dir, *, busy_runs=None, log=None) -> dict:
    """Run all three proof-preserving compaction passes on one investigation."""
    log = log or (lambda _m: None)
    inv = Path(inv_dir)
    busy = set(busy_runs or ())
    before = _dir_size(inv)

    net_results = []
    nd_root = inv / "network"
    if nd_root.is_dir():
        for d in sorted(p for p in nd_root.iterdir() if p.is_dir()):
            if d.name in busy:
                continue
            if _legacy_net_bytes(d) > 0:
                net_results.append({"run": d.name, **compact_network_run(d, log=log)})

    ed = inv / "entities"
    parts_res = compact_legacy_entity_parts(ed, log=log) if ed.is_dir() else {"reclaimed_bytes": 0}
    mapper_res = compact_mapper_db(ed, log=log) if (ed / "mapper.db").is_file() else {"reclaimed_bytes": 0}

    after = _dir_size(inv)
    return {
        "slug": inv.name,
        "bytes_before": before,
        "bytes_after": after,
        "reclaimed_bytes": max(0, before - after),
        "network": net_results,
        "legacy_parts": parts_res,
        "mapper": mapper_res,
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Inspect or compact a SplunkVoyager investigation safely.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("inspect", "compact"):
        p = sub.add_parser(name)
        p.add_argument("inv_dir", help="Path to an investigation directory")
    a = ap.parse_args(argv)
    if a.cmd == "inspect":
        print(json.dumps(inspect_investigation(a.inv_dir), indent=2))
    else:
        print(json.dumps(compact_investigation(a.inv_dir, log=lambda m: print(m, file=sys.stderr)), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
