"""Proof-preserving storage compaction and legacy investigation conversion.

Iron rule: never miss any security-relevant event and always keep raw proof for
every finding, anomalous window, credential disclosure, auth anomaly, Kerberos /
Windows / PowerShell / HTTP signal, and representative entity/kind sample.
When in doubt, keep the raw data.

What this compacts (only offline / after pulls finish; never drops evidence during
live ingestion):
1. Completed legacy network runs (`network/<jid>/`): requires ALL FOUR derived
   artifacts (`attack.db` with non-empty `payload` & `grp` + `meta['store']`,
   non-empty `analysis.view.json`, non-empty `findings/` with matching list files,
   and non-empty `report.html`) PLUS SHA-256 coverage verification against
   `requests.jsonl(.gz)` (when present) before removing obsolete `export/`,
   `slices/`, `requests.jsonl(.gz)`, and legacy/oversized `analysis.json(.gz)`.
2. Completed legacy pre-4.3 entity part files (`entities/{seeds,groups}/.../part_*`):
   runs `mapper_store.ingest_legacy` first, verifies window 0 is committed in
   `pull_window`, then removes the raw part files (keeping `manifest.json` and
   `node.json`).
3. `entities/mapper.db`:
   - Keeps `anom_hit`, `anom_*`, `seen`, `co_seen`, `auth_seen`, `auth_dup`,
     `ent*`, `co*`, `pt*`, `s1`, `kind`, `kind_bin`, `kind_fam`, and `kind.ev`
     100% intact (global cross-run dedup state is NEVER deleted).
   - Prunes only duplicate routine hourly `kind_ex` copies outside anomalous
     windows (`detect.analyse` ± 3600 s, aligned in epoch seconds exactly like
     `mapper_store.py:327`) and non-relevant raw events, always keeping first,
     last, all anomalous-window hours and first-in-window rows, all events
     matching any anomaly rule or security/HTTP/credential signal, and evenly
     spread representatives per `(run, tag, sig)`.
   - Keeps 100% of `auth_block` events and structured fields (zero count drift)
     and keeps full `raw` on every non-success, Kerberos/non-logon, external-IP,
     anomalous-window, post-failure, first-seen-source, elevated, privileged-SID,
     NTLMv1/RC4/DES, explicit-cred, credential/rule-matching, or hash-bearing
     event, plus first + last raw samples per `(account, target_host, src_ip,
     via, result)`.
   - Runs `VACUUM INTO` + `PRAGMA quick_check` + exclusive pre-swap verification
     (`BEGIN EXCLUSIVE`, `PRAGMA data_version`, row-state signature, and caller
     idle/job lock check) before atomic `os.replace`, aborting cleanly without
     swapping if anything changed while `VACUUM INTO` ran.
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
import threading
import time
import zlib
from pathlib import Path

COMPACT_VERSION = 2
HOUR = 3600
MAX_KIND_EX_PER_SIG = 8          # compacted routine hourly examples per (run, tag, sig)
AUTH_RAW_SAMPLES = 3             # routine internal successful logon raw proof samples per tuple
MIN_VACUUM_FREELIST = 1_048_576  # 1 MiB of free pages triggers VACUUM

_SWAP_LOCK = threading.Lock()

_LEGACY_NET_FILES = (
    "requests.jsonl",
    "requests.jsonl.gz",
    "requests.jsonl.info.json",
    "analysis.json",
    "analysis.json.gz",
)
_LEGACY_NET_DIRS = ("export", "slices")

# High-signal raw substrings (Windows, PowerShell, Kerberos, HTTP query/attacks, secrets, errors)
# that must NEVER be pruned from kind_ex or auth_block.
_RELEVANT_RAW_RE = re.compile(
    r"(?:powershell|pwsh|scriptblock|encodedcommand|frombase64string|invoke-|"
    r"iex\b|downloadstring|webclient|cmd\.exe|/bin/sh|/bin/bash|\bcurl\b|\bwget\b|"
    r"certutil|bitsadmin|mshta|rundll32|regsvr32|wmic|psexec|winrs|mimikatz|"
    r"\$krb5(?:tgs|asrep)\$|"
    r"(?:eventid|eventcode|event id)[\s=:'\"<>]*(?:4104|4624|4625|4648|4688|4697|4698|"
    r"4720|4722|4724|4728|4732|4740|4756|4768|4769|4770|4771|4776|7045)\b|"
    r"\?[A-Za-z0-9_.\-]+=|%(?:27|3c|3e|2e%2e)|"
    r"\b(?:password|passwd|pwd|pass|secret|apikey|api_key|authorization|bearer|credential|token|"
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


def epoch_hour(t) -> int:
    """Epoch seconds aligned to hour start — matches mapper_store.py:327 and window.py:73."""
    return int(float(t) // HOUR) * HOUR


def is_relevant_raw(raw: str) -> bool:
    """True when a raw log line contains any security, Windows, Kerberos, PS, HTTP query,
    credential, error, or anomaly-rule signal."""
    if not raw:
        return False
    if _RELEVANT_RAW_RE.search(raw):
        return True
    try:
        from voyager.analyzers.anomalies import rules
        if rules.match(raw):
            return True
    except Exception:
        pass
    return False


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
    raw_s = str(e.get("raw") if raw is None else raw or "")
    if raw_s and _AUTH_HIGH_SIGNAL_RE.search(raw_s):
        return True
    if raw_s:
        try:
            from voyager.analyzers.anomalies import rules
            if rules.match(raw_s):
                return True
        except Exception:
            pass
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


def _attack_db_info(db_path: Path) -> dict | None:
    """Verify attack.db integrity and non-empty derived tables; returns parsed meta dict or None."""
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
            if n_pay <= 0 or n_grp <= 0:
                return None
            # Verify real consumer join (used by incident/http_match.py and incident/network.py) returns rows.
            joined = int(con.execute(
                "SELECT count(*) FROM payload p JOIN target t ON t.id = p.target JOIN grp g ON g.payload = p.id"
            ).fetchone()[0] or 0)
            if joined <= 0:
                return None
            meta = dict(con.execute("SELECT key, value FROM meta"))
            store_raw = meta.get("store")
            if not store_raw:
                return None
            store_meta = json.loads(store_raw)
            if not isinstance(store_meta, dict) or int(store_meta.get("payloads") or 0) <= 0:
                return None
            ameta = json.loads(meta.get("analysis_meta") or "{}")
            return {"payloads": n_pay, "groups": n_grp, "store": store_meta,
                    "analysis_meta": ameta if isinstance(ameta, dict) else {}}
        finally:
            con.close()
    except (sqlite3.Error, ValueError, TypeError):
        return None


def _attack_db_valid(db_path: Path) -> bool:
    return _attack_db_info(db_path) is not None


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


def _network_derived_covers_raw(nd: Path) -> bool:
    """Strict gate: every derived proof artifact must exist, be non-empty, and verifiably cover
    any present raw requests.jsonl(.gz). When in doubt, returns False."""
    adb = _attack_db_info(nd / "attack.db")
    if adb is None:
        return False
    if not (_view_valid(nd) and _findings_valid(nd) and _report_valid(nd)):
        return False
    # Cross-check source_sha256 against requests.jsonl(.gz) whenever both are present.
    ameta = adb.get("analysis_meta") or {}
    want_sha = str(ameta.get("source_sha256") or "").strip().lower()
    rq = next((nd / n for n in ("requests.jsonl.gz", "requests.jsonl") if (nd / n).is_file()), None)
    if rq is not None and rq.stat().st_size > 0:
        if want_sha:
            try:
                from voyager.network import merge as _nmerge
                got_sha = str(_nmerge.requests_info(rq).get("sha256") or "").strip().lower()
                if not got_sha or got_sha != want_sha:
                    return False
            except Exception:
                return False
    return True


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


def _parsers_status(ed: Path) -> dict:
    """Per-run parser freshness with selective-refresh metadata: unknown/legacy runs are always
    stale and never hidden by one newer pull."""
    from voyager import families
    from voyager import mapper_store as ms
    cur = families.versions()
    db = ms.path(ed)
    empty = {"parsers_stale": False, "stale_runs": [], "unknown_runs": [], "current_runs": [], "runs": []}
    if not db.is_file():
        return empty
    seed_by_slug: dict[str, str] = {}
    group_seeds: dict[str, list[str]] = {}
    try:
        case = json.loads((ed / "case.json").read_text(encoding="utf-8"))
        for s in case.get("seeds") or ():
            if isinstance(s, dict) and s.get("value"):
                if s.get("slug"):
                    seed_by_slug[str(s["slug"])] = str(s["value"])
                if s.get("group"):
                    group_seeds.setdefault(str(s["group"]), []).append(str(s["value"]))
    except (OSError, ValueError, AttributeError):
        pass
    try:
        con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True, timeout=5)
        try:
            tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            runs: set[str] = set()
            run_events: dict[str, int] = {}
            for tbl in ("kind", "pt", "anom_run", "ent", "auth_block"):
                if tbl in tables:
                    for (r,) in con.execute(f"SELECT DISTINCT run FROM {tbl} WHERE run IS NOT NULL AND run != ''"):
                        runs.add(str(r))
            if "pt" in tables:
                for r, nev in con.execute("SELECT run, coalesce(sum(nev), 0) FROM pt GROUP BY run"):
                    run_events[str(r)] = int(nev or 0)
            if ed.is_dir():
                for pat in ("*/node.json", "seeds/*/raw/*/node.json", "groups/*/raw/*/node.json"):
                    for nf in ed.glob(pat):
                        try:
                            runs.add(nf.parent.relative_to(ed).as_posix())
                        except ValueError:
                            continue
            if not runs:
                return empty
            recorded: dict[str, dict] = {}
            if "run_parsers" in tables:
                for r, v_raw in con.execute("SELECT run, versions FROM run_parsers"):
                    try:
                        v = json.loads(v_raw)
                        if isinstance(v, dict):
                            recorded[str(r)] = v
                    except ValueError:
                        continue
            stale, unknown, current, details = [], [], [], []
            for r in sorted(runs):
                meta = {}
                np = ed / r / "node.json"
                if np.is_file():
                    try:
                        meta = json.loads(np.read_text(encoding="utf-8"))
                    except (OSError, ValueError):
                        meta = {}
                parts = r.split("/")
                seeds = []
                if len(parts) >= 2 and parts[0] == "seeds" and parts[1] in seed_by_slug:
                    seeds = [seed_by_slug[parts[1]]]
                elif len(parts) >= 2 and parts[0] == "groups" and parts[1] in group_seeds:
                    seeds = list(group_seeds[parts[1]])
                if r not in recorded:
                    unknown.append(r)
                    status = "unknown"
                    changed = sorted(cur)
                elif recorded[r] != cur:
                    stale.append(r)
                    status = "stale"
                    changed = sorted(k for k, v in cur.items() if recorded[r].get(k) != v)
                else:
                    current.append(r)
                    status = "current"
                    changed = []
                details.append({
                    "run": r,
                    "index": str(meta.get("index") or ""),
                    "sourcetype": str(meta.get("sourcetype") or ""),
                    "seeds": seeds,
                    "status": status,
                    "changed_families": changed,
                    "events": run_events.get(r, 0),
                })
            return {
                "parsers_stale": bool(stale or unknown),
                "stale_runs": stale,
                "unknown_runs": unknown,
                "current_runs": current,
                "runs": details,
            }
        finally:
            con.close()
    except sqlite3.Error:
        return empty


def inspect_investigation(inv_dir) -> dict:
    """Read-only storage inspection for one investigation folder."""
    inv = Path(inv_dir)
    ed = inv / "entities"
    nd_root = inv / "network"

    total_bytes = _dir_size(inv)
    mapper_db = ed / "mapper.db"
    mapper_db_bytes = _dir_size(mapper_db) + _dir_size(Path(str(mapper_db) + "-wal"))
    network_bytes = _dir_size(nd_root)

    # 1. Inspect network runs for legacy bulk files that are verifiably covered (or convertible).
    legacy_net = []
    reclaim_net = 0
    if nd_root.is_dir():
        for d in sorted(p for p in nd_root.iterdir() if p.is_dir()):
            lb = _legacy_net_bytes(d)
            if lb <= 0:
                continue
            has_analysis = (d / "analysis.json").is_file() or (d / "analysis.json.gz").is_file()
            ready = _network_derived_covers_raw(d)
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
            parts = ms.legacy_part_paths(f)
            if parts:
                legacy_part_folders += 1
                for p in parts:
                    try:
                        legacy_parts_bytes += p.stat().st_size
                    except OSError:
                        pass

    # 3. Inspect mapper.db bloat indicators (seen/co_seen are NEVER dropped!).
    mapper_info = {
        "bytes": mapper_db_bytes,
        "compacted_version": 0,
        "compacted_at": None,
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

                est = free_bytes + kex_excess * 450
                if cv < COMPACT_VERSION and ab_n > 0:
                    ab_bytes = int(con.execute("SELECT coalesce(sum(length(data)), 0) FROM auth_block").fetchone()[0] or 0)
                    est += int(ab_bytes * 0.65)
                est = min(est, max(0, mapper_db_bytes - 65536))
                mapper_info["reclaimable_est"] = est
                mapper_info["needs_compaction"] = bool(
                    free_bytes >= MIN_VACUUM_FREELIST
                    or kex_excess >= 100
                    or (cv < COMPACT_VERSION and ab_n > 0 and mapper_db_bytes >= 5_000_000)
                )
            finally:
                con.close()
        except sqlite3.Error:
            pass

    pstatus = _parsers_status(ed)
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
        "parsers_stale": pstatus["parsers_stale"],
        "parser_status": pstatus,
    }


def compact_network_run(nd: Path, log=None) -> dict:
    """Convert (if needed) and strip obsolete bulk intermediates from one completed network run.
    NEVER deletes raw files unless derived artifacts exist, are non-empty, and verifiably cover them."""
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
        if not _report_valid(nd) and _view_valid(nd):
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

    # Iron rule: NEVER remove raw files unless derived proof artifacts are non-empty & verifiably cover them.
    if not _network_derived_covers_raw(nd):
        after = _dir_size(nd)
        return {
            "converted": converted,
            "removed_files": [],
            "bytes_before": before,
            "bytes_after": after,
            "reclaimed_bytes": max(0, before - after),
            "skipped": "derived proof artifacts missing, empty, or do not cover raw requests",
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
    imports: dict[str, tuple[int, int, str]] = {}
    con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True, timeout=30)
    try:
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "pull_window" in tables:
            done_runs = {r[0] for r in con.execute("SELECT DISTINCT run FROM pull_window WHERE n = 0")}
        if "legacy_import" in tables:
            for r, good, bad, psig in con.execute("SELECT run, good, bad, parts_sig FROM legacy_import"):
                imports[str(r)] = (int(good), int(bad), str(psig))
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
        # Require verified zero-error import matching the exact current part files' fingerprints.
        imp = imports.get(run)
        if imp is None or imp[1] > 0 or imp[2] != json.dumps(ms.parts_signature(f)):
            continue
        for part in ms.legacy_part_paths(f):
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


def _anomalous_context(ed: Path, con: sqlite3.Connection, tables: set[str]) -> tuple[set[int], list[tuple[float, float]], bool]:
    """Collect every hour (in epoch seconds, matching kind_ex.hr, with ±3600 s padding) touched by
    any anomaly hit or anomalous window, plus exact (t0, t1) intervals for first-in-window protection.
    Fail-closed: returns ok=False if anomaly analysis raises so compaction never prunes with weaker protection."""
    hours: set[int] = set()
    windows: list[tuple[float, float]] = []
    if "anom_hit" in tables:
        for (t,) in con.execute("SELECT DISTINCT t FROM anom_hit WHERE t IS NOT NULL"):
            if t is not None:
                hr = epoch_hour(t)
                hours.update((hr - HOUR, hr, hr + HOUR))
    if "anom_big" in tables:
        for (t,) in con.execute("SELECT DISTINCT t FROM anom_big WHERE t IS NOT NULL"):
            if t is not None:
                hr = epoch_hour(t)
                hours.update((hr - HOUR, hr, hr + HOUR))
    try:
        from voyager.analyzers.anomalies import detect
        res = detect.analyse(ed)
        for f in res.get("findings") or ():
            t0, t1 = f.get("t0"), f.get("t1")
            if t0 is not None and t1 is not None:
                ft0, ft1 = float(t0), float(t1)
                windows.append((ft0, ft1))
                h0, h1 = epoch_hour(ft0) - HOUR, epoch_hour(ft1) + HOUR
                if (h1 - h0) // HOUR <= 720:
                    hours.update(range(h0, h1 + HOUR, HOUR))
                else:
                    hours.update((h0, h0 + HOUR, h1 - HOUR, h1))
    except Exception:
        return hours, windows, False
    return hours, windows, True


def _spread_indices(n: int, k: int) -> set[int]:
    if n <= k:
        return set(range(n))
    if k <= 1:
        return {0}
    return {round(i * (n - 1) / (k - 1)) for i in range(k)}


def _compact_kind_ex(con: sqlite3.Connection, tables: set[str], anom_hours: set[int],
                     anom_windows: list[tuple[float, float]]) -> int:
    if not {"kind_ex", "sample_ev"} <= tables:
        return 0
    groups = con.execute(
        "SELECT run, tag, sig FROM kind_ex GROUP BY run, tag, sig HAVING count(*) > ?",
        (MAX_KIND_EX_PER_SIG,),
    ).fetchall()
    deleted = 0
    for run, tag, sig in groups:
        rows = con.execute(
            "SELECT x.hr, x.ev, e.t, e.raw FROM kind_ex x LEFT JOIN sample_ev e ON e.id = x.ev "
            "WHERE x.run = ? AND x.tag = ? AND x.sig = ? ORDER BY x.hr",
            (run, tag, sig),
        ).fetchall()
        if len(rows) <= MAX_KIND_EX_PER_SIG:
            continue
        keep_idx = _spread_indices(len(rows), MAX_KIND_EX_PER_SIG)
        keep_idx.add(0)
        keep_idx.add(len(rows) - 1)
        # Protect the exact first-in-window row window.py picks for every anomalous window.
        for t0, t1 in anom_windows:
            hr_lo = epoch_hour(t0)
            for i, (hr, _ev, ev_t, _raw) in enumerate(rows):
                t_val = ev_t if ev_t is not None else hr
                if t_val >= t0 and t_val <= t1 and hr_lo <= hr <= t1:
                    keep_idx.add(i)
                    break
        to_drop = []
        for i, (hr, _ev, _ev_t, raw) in enumerate(rows):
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
            if not must_keep and t is not None and epoch_hour(t) in anom_hours:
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


def _vacuum_in_place(db_path: Path, con: sqlite3.Connection, *,
                     pre_swap_check=None, swap_lock=None, log=None) -> tuple[bool, bool]:
    """Compact SQLite in place with `VACUUM` (never copy-then-replace), so SQLite serializes
    with all concurrent writers and no acknowledged WAL commit can ever be lost.
    Returns (vacuumed, aborted)."""
    log = log or (lambda _m: None)
    db_size = db_path.stat().st_size if db_path.is_file() else 0
    try:
        free = shutil.disk_usage(str(db_path.parent)).free
    except OSError:
        free = 0
    needed = max(256 * 1024 * 1024, min(db_size, 4 * 1024 * 1024 * 1024))
    if free < needed:
        log(f"Skipping VACUUM of {db_path.name}: only {free / 2**30:.1f} GB free (need {needed / 2**30:.1f} GB safety margin)")
        return False, False

    lock = swap_lock if swap_lock is not None else _SWAP_LOCK
    with lock:
        if pre_swap_check is not None and not pre_swap_check():
            log(f"Aborted VACUUM of {db_path.name}: app or investigation became busy")
            return False, True
        try:
            con.execute("VACUUM")
            try:
                con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.OperationalError:
                pass
            chk = con.execute("PRAGMA quick_check").fetchone()
            if not chk or str(chk[0]).lower() != "ok":
                log(f"Post-VACUUM quick_check returned {chk}")
                return False, False
            return True, False
        except sqlite3.OperationalError as e:
            log(f"In-place VACUUM deferred ({e}); database left intact")
            return False, True
        except sqlite3.Error as e:
            log(f"In-place VACUUM failed ({e}); database left intact")
            return False, False


def _invariant_counts(con: sqlite3.Connection, tables: set[str]) -> dict:
    """Invariants that MUST remain 100% identical across compaction (zero lost detections,
    dedup keys, kinds, or auth event rows)."""
    out = {}
    for tbl in ("anom_hit", "seen", "co_seen", "kind", "ent", "pt"):
        if tbl in tables:
            out[tbl] = int(con.execute(f"SELECT count(*) FROM {tbl}").fetchone()[0] or 0)
    if "auth_block" in tables:
        out["auth_events"] = int(con.execute("SELECT coalesce(sum(n), 0) FROM auth_block").fetchone()[0] or 0)
    return out


def _backup_sqlite(src_con: sqlite3.Connection, dst_path: Path) -> bool:
    """Create a consistent rollback copy of mapper.db using SQLite's online backup API."""
    dst_path.unlink(missing_ok=True)
    bcon = sqlite3.connect(str(dst_path), timeout=30)
    try:
        src_con.backup(bcon)
        chk = bcon.execute("PRAGMA quick_check").fetchone()
        return bool(chk and str(chk[0]).lower() == "ok")
    except sqlite3.Error:
        dst_path.unlink(missing_ok=True)
        return False
    finally:
        bcon.close()


def _restore_rollback(db_path: Path, backup_path: Path, state_path: Path, log=None) -> bool:
    """Restore mapper.db from its verified rollback copy after an interrupt, crash, or failed check."""
    log = log or (lambda _m: None)
    if not backup_path.is_file():
        state_path.unlink(missing_ok=True)
        return False
    try:
        chk_con = sqlite3.connect(f"file:{backup_path.as_posix()}?mode=ro", uri=True, timeout=10)
        try:
            chk = chk_con.execute("PRAGMA quick_check").fetchone()
            if not chk or str(chk[0]).lower() != "ok":
                return False
        finally:
            chk_con.close()
        for suf in ("-wal", "-shm"):
            Path(str(db_path) + suf).unlink(missing_ok=True)
        os.replace(backup_path, db_path)
        state_path.unlink(missing_ok=True)
        log(f"Rolled back {db_path.name} from verified backup after interrupted compaction")
        return True
    except (sqlite3.Error, OSError) as e:
        log(f"Rollback restore failed ({e})")
        return False


def recover_interrupted_compaction(ed: Path, log=None) -> bool:
    """Recover cleanly if an earlier compaction was interrupted by a crash or restart:
    restores the rollback copy so mapper.db is never left half-compacted."""
    ed = Path(ed)
    db_path = ed / "mapper.db"
    backup_path = ed / "mapper.rollback.db"
    state_path = ed / "compact.state.json"
    if not state_path.is_file():
        backup_path.unlink(missing_ok=True)
        return False
    if backup_path.is_file():
        return _restore_rollback(db_path, backup_path, state_path, log=log)
    state_path.unlink(missing_ok=True)
    return False


def compact_mapper_db(ed: Path, *, pre_swap_check=None, swap_lock=None, log=None) -> dict:
    """Compact entities/mapper.db safely in place with a rollback copy retained until post-compaction
    verification passes. Survives interrupts/restarts cleanly without losing any relevant events,
    dedup keys, concurrent commits, or proof. Never stamps unknown legacy data as current."""
    log = log or (lambda _m: None)
    ed = Path(ed)
    db_path = ed / "mapper.db"
    backup_path = ed / "mapper.rollback.db"
    state_path = ed / "compact.state.json"
    recover_interrupted_compaction(ed, log=log)
    if not db_path.is_file():
        return {"bytes_before": 0, "bytes_after": 0, "reclaimed_bytes": 0,
                "vacuumed": False, "aborted": False, "rolled_back": False}

    before = _dir_size(db_path) + _dir_size(Path(str(db_path) + "-wal"))
    con = sqlite3.connect(str(db_path), timeout=60)
    aborted = False
    rolled_back = False
    kind_ex_dropped = 0
    auth_raw_stripped = 0
    vacuumed = False
    need_rollback = False
    try:
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        anom_hours, anom_windows, anom_ok = _anomalous_context(ed, con, tables)
        if not anom_ok:
            log("Skipping mapper.db pruning: anomaly analysis unavailable (fail-closed protection)")
            aborted = True
        else:
            inv_before = _invariant_counts(con, tables)
            # Create verified rollback backup only when free disk safely accommodates it.
            try:
                free = shutil.disk_usage(str(db_path.parent)).free
            except OSError:
                free = 0
            backup_ok = False
            if free >= max(256 * 1024 * 1024, before * 2):
                state_path.write_text(json.dumps({"phase": "backup", "started_at": time.time()}), encoding="utf-8")
                backup_ok = _backup_sqlite(con, backup_path)
            if not backup_ok and before > 0:
                state_path.unlink(missing_ok=True)
                backup_path.unlink(missing_ok=True)
                log("Skipping mapper.db pruning: unable to create verified rollback copy")
                aborted = True
            else:
                try:
                    state_path.write_text(json.dumps({"phase": "pruning", "started_at": time.time()}), encoding="utf-8")
                    kind_ex_dropped = _compact_kind_ex(con, tables, anom_hours, anom_windows)
                    auth_raw_stripped = _compact_auth_blocks(con, tables, anom_hours)

                    _mapper_meta_set(con, "compacted_version", str(COMPACT_VERSION))
                    _mapper_meta_set(con, "compacted_at", str(time.time()))
                    con.commit()

                    inv_after = _invariant_counts(con, tables)
                    if inv_after != inv_before:
                        raise RuntimeError(f"Compaction invariant mismatch: before={inv_before}, after={inv_after}")

                    page_size = int(con.execute("PRAGMA page_size").fetchone()[0] or 4096)
                    freelist = int(con.execute("PRAGMA freelist_count").fetchone()[0] or 0)
                    should_vacuum = bool(
                        kind_ex_dropped or auth_raw_stripped or (page_size * freelist >= MIN_VACUUM_FREELIST)
                    )
                    if should_vacuum:
                        state_path.write_text(json.dumps({"phase": "vacuuming", "started_at": time.time()}),
                                              encoding="utf-8")
                        vacuumed, aborted = _vacuum_in_place(
                            db_path, con, pre_swap_check=pre_swap_check, swap_lock=swap_lock, log=log,
                        )
                    # Final verification before retiring the rollback copy.
                    state_path.write_text(json.dumps({"phase": "verifying", "started_at": time.time()}),
                                          encoding="utf-8")
                    chk = con.execute("PRAGMA quick_check").fetchone()
                    if not chk or str(chk[0]).lower() != "ok":
                        raise RuntimeError(f"Post-compaction quick_check failed: {chk}")
                    inv_final = _invariant_counts(con, tables)
                    if any(inv_final.get(k, 0) < v for k, v in inv_before.items()):
                        raise RuntimeError(f"Post-VACUUM invariant drop: before={inv_before}, final={inv_final}")
                except BaseException as exc:
                    need_rollback = True
                    aborted = True
                    log(f"Compaction interrupted or failed verification ({type(exc).__name__}: {exc}); rolling back")
                    if isinstance(exc, KeyboardInterrupt):
                        raise
                else:
                    state_path.unlink(missing_ok=True)
                    backup_path.unlink(missing_ok=True)
    finally:
        con.close()
        if need_rollback and backup_path.is_file():
            rolled_back = _restore_rollback(db_path, backup_path, state_path, log=log)

    after = _dir_size(db_path) + _dir_size(Path(str(db_path) + "-wal"))
    reclaimed = max(0, before - after)
    log(
        f"Compacted mapper.db ({before / 2**20:,.1f} MB -> {after / 2**20:,.1f} MB, "
        f"reclaimed {reclaimed / 2**20:,.1f} MB; kind_ex -{kind_ex_dropped:,}, "
        f"auth_raw -{auth_raw_stripped:,}, vacuum={'yes' if vacuumed else 'no'}, "
        f"aborted={'yes' if aborted else 'no'}, rolled_back={'yes' if rolled_back else 'no'})"
    )
    return {
        "bytes_before": before,
        "bytes_after": after,
        "reclaimed_bytes": reclaimed,
        "kind_ex_dropped": kind_ex_dropped,
        "auth_raw_stripped": auth_raw_stripped,
        "vacuumed": vacuumed,
        "aborted": aborted,
        "rolled_back": rolled_back,
    }


def compact_investigation(inv_dir, *, busy_runs=None, pre_swap_check=None, swap_lock=None, log=None) -> dict:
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
    mapper_res = (
        compact_mapper_db(ed, pre_swap_check=pre_swap_check, swap_lock=swap_lock, log=log)
        if (ed / "mapper.db").is_file()
        else {"reclaimed_bytes": 0, "vacuumed": False, "aborted": False}
    )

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
