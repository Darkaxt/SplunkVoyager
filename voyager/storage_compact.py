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
   - Requires a verified mandatory `mapper.backup.db` safety copy before pruning
     (no disk space means do not prune; never auto-restored), recomputes anomalous
     protection inside `BEGIN IMMEDIATE`, verifies protected proof parity before
     `COMMIT` (rolling back on mismatch), runs in-place `VACUUM`, and keeps the
     backup unless post-VACUUM integrity, proof parity, and report + Credentials
     found parity all pass cleanly.
"""
from __future__ import annotations

import argparse
import hashlib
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
import uuid
import zlib
from pathlib import Path

from voyager import jobrun, progress
from voyager.voyager_settings import env

COMPACT_VERSION = 2
_INV_LOCKS_GUARD = threading.Lock()
_INV_HELD_BY_THREAD: dict[str, int] = {}
_INV_HELD_DEPTH: dict[str, int] = {}


class _InvCompactLock:
    """Per-investigation exclusive non-blocking OS lock (`entities/compact.lock`).
    - Held across the whole compaction call; the OS automatically releases the lock if the process dies.
    - Non-blocking: another thread or another process holding the lock returns False immediately
      (no waiting, no stealing).
    - Reentrant within the same thread (e.g., `compact_investigation` calling `compact_mapper_db`)."""

    def __init__(self, lock_path: Path):
        self.path = Path(lock_path)
        self._key = ""
        self._fd: int | None = None
        self._acquired = False
        self._reentrant = False

    def acquire(self, *, probe=False) -> bool:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._key = str(self.path.resolve())
        tid = threading.get_ident()
        with _INV_LOCKS_GUARD:
            owner = _INV_HELD_BY_THREAD.get(self._key)
            if owner == tid:
                _INV_HELD_DEPTH[self._key] = _INV_HELD_DEPTH.get(self._key, 0) + 1
                self._acquired = True
                self._reentrant = True
                return True
            if owner is not None:
                return False
            _INV_HELD_BY_THREAD[self._key] = tid
            _INV_HELD_DEPTH[self._key] = 1

        fd = None
        try:
            fd = os.open(str(self.path), os.O_CREAT | os.O_RDWR, 0o600)
            os.lseek(fd, 0, os.SEEK_SET)
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._fd = fd
            self._acquired = True
            if not probe and (self.path.parent / ".rebuild.json").exists():
                self.release()
                return False
            return True
        except OSError:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            with _INV_LOCKS_GUARD:
                if _INV_HELD_BY_THREAD.get(self._key) == tid:
                    _INV_HELD_BY_THREAD.pop(self._key, None)
                    _INV_HELD_DEPTH.pop(self._key, None)
            return False

    def release(self):
        if not self._acquired:
            return
        self._acquired = False
        tid = threading.get_ident()
        if self._reentrant:
            self._reentrant = False
            with _INV_LOCKS_GUARD:
                if _INV_HELD_BY_THREAD.get(self._key) == tid:
                    d = _INV_HELD_DEPTH.get(self._key, 1) - 1
                    if d > 0:
                        _INV_HELD_DEPTH[self._key] = d
                    else:
                        _INV_HELD_DEPTH.pop(self._key, None)
                        _INV_HELD_BY_THREAD.pop(self._key, None)
            return
        fd = self._fd
        self._fd = None
        if fd is not None:
            try:
                if os.name == "nt":
                    import msvcrt
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            finally:
                try:
                    os.close(fd)
                except OSError:
                    pass
        with _INV_LOCKS_GUARD:
            if _INV_HELD_BY_THREAD.get(self._key) == tid:
                _INV_HELD_DEPTH.pop(self._key, None)
                _INV_HELD_BY_THREAD.pop(self._key, None)

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.release()


def _lock_path_for(path: Path) -> Path:
    """Resolve the single per-investigation lock file `<inv>/compact.lock` from any investigation
    folder, `entities/` folder, or `network/<run>` folder — never creates `entities/`."""
    p = Path(path)
    if p.name == "entities":
        return p.parent / "compact.lock"
    if p.parent.name == "network":
        return p.parent.parent / "compact.lock"
    return p / "compact.lock"


def is_compaction_locked_in_process(path: Path) -> bool:
    """Read-only probe (never acquires the OS lock) for whether a thread in this process holds
    `<inv>/compact.lock`."""
    lp = _lock_path_for(path)
    if not lp.parent.is_dir():
        return False
    key = str(lp.resolve())
    with _INV_LOCKS_GUARD:
        return key in _INV_HELD_BY_THREAD


def is_compaction_locked(path: Path) -> bool:
    """Non-blocking probe: returns True if another thread or process holds `<inv>/compact.lock`."""
    if is_compaction_locked_in_process(path):
        return True
    lp = _lock_path_for(path)
    if not lp.parent.is_dir():
        return False
    lock = _InvCompactLock(lp)
    if not lock.acquire(probe=True):
        return True
    lock.release()
    return False
HOUR = 3600
BUSY_TIMEOUT_S = 300             # 5 min SQLite busy wait so writers serialize cleanly across large VACUUMs
MAX_KIND_EX_PER_SIG = 8          # compacted routine hourly examples per (run, tag, sig)
AUTH_RAW_SAMPLES = 3             # routine internal successful logon raw proof samples per tuple
MIN_VACUUM_FREELIST = 1_048_576  # 1 MiB of free pages is worth giving back
FREE_RESERVE = 512 * 2**20       # free disk compaction never eats into
ROUND_MIN = 64 * 2**20           # smallest extra disk one pruning round may use
ROUND_MAX = 4 * 2**30            # largest extra disk one pruning round may use
CACHE_BYTES = 16 * 2**20         # page cache of the pruning connection (its dirty pages spill to the log)
UNDO_NAME = "mapper.undo.db"
UNDO_REASON = "mapper.undo.reason.txt"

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


def _dir_size(path: Path, *, skip_jobs=False) -> int:
    if not path.exists():
        return 0
    if path.is_file():
        try:
            return path.stat().st_size
        except OSError:
            return 0
    total = 0
    for root, dirs, files in os.walk(path):
        if skip_jobs and Path(root) == path and "jobs" in dirs:
            dirs.remove("jobs")
        for fn in files:
            try:
                total += os.path.getsize(os.path.join(root, fn))
            except OSError:
                pass
    return total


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


def _network_removable_inputs(nd: Path) -> tuple[set[str], set[str]]:
    """Return (removable_files, removable_dirs) for a network run, verifying EVERY input individually.
    Any input whose coverage cannot be cryptographically & quantitatively proven is kept."""
    adb = _attack_db_info(nd / "attack.db")
    if adb is None:
        return set(), set()
    if not (_view_valid(nd) and _findings_valid(nd) and _report_valid(nd)):
        return set(), set()

    # Reconcile analysis.view.json metadata with attack.db
    try:
        vdata = json.loads((nd / "analysis.view.json").read_text(encoding="utf-8"))
        vv = (vdata.get("meta") or {}).get("voyager_view") or {}
        if len(vdata.get("units") or []) > adb["payloads"]:
            return set(), set()
        if int(vv.get("attack_units") or 0) > adb["payloads"]:
            return set(), set()
        view_sha = str((vdata.get("meta") or {}).get("source_sha256") or "").strip().lower()
    except (OSError, ValueError, TypeError, AttributeError):
        return set(), set()

    ameta = adb.get("analysis_meta") or {}
    want_sha = str(ameta.get("source_sha256") or "").strip().lower()
    if view_sha and want_sha and view_sha != want_sha:
        return set(), set()

    rem_files: set[str] = set()
    rem_dirs: set[str] = set()
    stream = _is_stream_run(nd)

    # 1. Verify ALL present raw requests.jsonl(.gz) siblings together (fail closed if missing SHA or any sibling diverges).
    raw_files = [nd / n for n in ("requests.jsonl.gz", "requests.jsonl") if (nd / n).is_file()]
    req_info = None
    requests_verified = False
    if raw_files:
        if not want_sha:
            return set(), set()
        for rq in raw_files:
            if rq.stat().st_size == 0:
                return set(), set()
            rinfo = _scan_raw_requests(rq)
            if rinfo is None or rinfo["sha256"] != want_sha:
                return set(), set()
            if adb["targets"] > len(rinfo["targets"]):
                return set(), set()
            if not adb["db_targets"].issubset(rinfo["targets"]):
                return set(), set()
            for tkey, max_reqs in adb["db_max_grp_reqs"].items():
                if max_reqs > rinfo["reqs_by_target"].get(tkey, 0):
                    return set(), set()
            for rec_k in ("input_records", "total_records", "records"):
                rec_v = ameta.get(rec_k)
                if isinstance(rec_v, int) and rec_v > 0 and rec_v != rinfo["lines"]:
                    return set(), set()
            req_info = rinfo
        requests_verified = True
        for rq in raw_files:
            rem_files.add(rq.name)

    # 2. export/ and slices/ are kept intact until exact per-member hash coverage exists
    #    (never deleted recursively on manifest totals or requests-file verification alone).

    # 3. analysis.json(.gz) is removable ONLY when its own source hash/unit count matches attack.db.
    for fn in ("analysis.json.gz", "analysis.json"):
        p = nd / fn
        if not p.is_file():
            continue
        if stream and fn == "analysis.json.gz" and p.stat().st_size < 10_000_000:
            continue
        if _analysis_json_covered(p, adb, want_sha):
            rem_files.add(fn)

    return rem_files, rem_dirs


def _network_derived_covers_raw(nd: Path) -> bool:
    """Strict fail-closed gate: returns True only when derived artifacts exist, reconcile cleanly,
    and at least one obsolete raw/intermediate input is individually proven covered."""
    rem_files, rem_dirs = _network_removable_inputs(nd)
    return bool(rem_files or rem_dirs)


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


def _legacy_net_bytes(nd: Path) -> int:
    total = 0
    from voyager import network_stream
    if network_stream.export_run(nd):                       # an export-era run: converted, then its export goes
        total += _dir_size(nd / "export") + _dir_size(nd / network_stream.CONVERT_DIR)             + _dir_size(nd / network_stream.OLD_DIR)
        total += sum(_dir_size(p) for p in nd.glob(".slices-*"))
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


def _recovery_status(ed: Path) -> tuple[bool, str]:
    """Return (recovery_pending, reason) when a kept undo (or a legacy mapper.backup.db) awaits owner review."""
    undo = Path(ed) / UNDO_NAME
    if undo.is_file():
        detail = ""
        try:
            detail = (Path(ed) / UNDO_REASON).read_text(encoding="utf-8").strip()
        except OSError:
            pass
        base = f"compaction recovery copy pending owner review ({UNDO_NAME} holds the removed rows)"
        return True, f"{base}: {detail}" if detail else base
    backup_path = Path(ed) / "mapper.backup.db"
    if not backup_path.is_file():
        return False, ""
    reason_path = Path(ed) / "mapper.backup.reason.txt"
    detail = ""
    if reason_path.is_file():
        try:
            detail = reason_path.read_text(encoding="utf-8").strip()
        except OSError:
            detail = ""
    base = "recovery copy pending owner review (mapper.backup.db exists)"
    return True, f"{base}: {detail}" if detail else base


def _write_recovery_reason(ed: Path, reason: str) -> None:
    try:
        (Path(ed) / "mapper.backup.reason.txt").write_text(str(reason or "").strip() + "\n", encoding="utf-8")
    except OSError:
        pass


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
                for eg in (s.get("extra_groups") or ()):
                    if isinstance(eg, dict) and eg.get("group"):
                        group_seeds.setdefault(str(eg["group"]), []).append(str(s["value"]))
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
            run_windows: dict[str, set[int]] = {}
            if "pull_window" in tables:
                for r, wn in con.execute("SELECT run, n FROM pull_window"):
                    run_windows.setdefault(str(r), set()).add(int(wn))
            win_parsers: dict[str, dict[int, dict]] = {}
            if "window_parsers" in tables:
                for r, wn, v_raw in con.execute("SELECT run, n, versions FROM window_parsers"):
                    try:
                        v = json.loads(v_raw)
                        if isinstance(v, dict):
                            win_parsers.setdefault(str(r), {})[int(wn)] = v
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
                wins = sorted(run_windows.get(r) or set())
                wmap = win_parsers.get(r) or {}
                all_wn = sorted(set(wins) | set(wmap))
                stale_wins: list[int] = []
                unknown_wins: list[int] = []
                current_wins: list[int] = []
                if all_wn and (wmap or r not in recorded):
                    for wn in all_wn:
                        if wn not in wmap:
                            unknown_wins.append(wn)
                        elif wmap[wn] != cur:
                            stale_wins.append(wn)
                        else:
                            current_wins.append(wn)
                    if stale_wins:
                        stale.append(r)
                        status = "stale"
                        changed_set = {k for wn in stale_wins for k, v in cur.items() if wmap[wn].get(k) != v}
                        if unknown_wins:
                            changed_set.update(cur)
                        changed = sorted(changed_set)
                    elif unknown_wins:
                        if current_wins:
                            stale.append(r)
                            status = "stale"
                        else:
                            unknown.append(r)
                            status = "unknown"
                        changed = sorted(cur)
                    else:
                        current.append(r)
                        status = "current"
                        changed = []
                elif r not in recorded:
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
                    "stale_windows": stale_wins,
                    "unknown_windows": unknown_wins,
                    "current_windows": current_wins,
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


# The status of an investigation is worked out once per generation of its files. The generation is one directory walk
# (names, sizes and modification times, which the walk already returns) plus the parser versions; the mapper SQL, the
# part stats run only when it changes. Free disk space, which no file records, is read again on every answer (it decides
# whether freed pages can be returned to the disk).
_INSPECT_CACHE: dict[str, tuple[str, float, dict]] = {}
_INSPECT_CACHE_LOCK = threading.Lock()


_INSPECT_KEY_LOCKS: dict[str, threading.Lock] = {}


def _key_lock(key: str) -> threading.Lock:
    with _INSPECT_CACHE_LOCK:
        return _INSPECT_KEY_LOCKS.setdefault(key, threading.Lock())


def clear_inspection_cache() -> None:
    with _INSPECT_CACHE_LOCK:
        _INSPECT_CACHE.clear()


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


def _stat_entries(d: Path, root: Path, h, skip=None) -> list:
    """Feed the entries directly in d (relative name, size, modification time) into h; returns its sub-folders.
    skip(name) leaves an entry out."""
    try:
        entries = sorted(os.scandir(d), key=lambda e: e.name)
    except OSError:
        return []
    subs = []
    for e in entries:
        if skip is not None and skip(e.name):
            continue
        try:
            if e.is_dir(follow_symlinks=False):      # a folder by name only: NTFS updates its times lazily
                subs.append(Path(e.path))
                h.update(f"{os.path.relpath(e.path, root)}\0dir\n".encode("utf-8", "surrogatepass"))
                continue
            st = e.stat(follow_symlinks=False)
        except OSError:
            continue
        h.update(f"{os.path.relpath(e.path, root)}\0{st.st_size}\0{st.st_mtime_ns}\n".encode("utf-8", "surrogatepass"))
    return subs


def _generation(inv: Path, skip=None, *, skip_compact_jobs=False) -> str:
    """What the status depends on, from a handful of stats rather than a walk of every pulled file: the
    investigation's own files, the entity database and its write-ahead log, each network run's files, and every job's
    record. Pulled folders deep in the tree are written only by jobs (a pull, a backfill) or a compaction, and each
    updates its record (job.json, compact.last.json) when it ends, so their changes are seen then."""
    from voyager import families
    h = hashlib.sha256(json.dumps(families.versions(), sort_keys=True, default=str).encode())
    _stat_entries(inv, inv, h, skip)
    _stat_entries(inv / "entities", inv, h, skip)
    for run in _stat_entries(inv / "network", inv, h, skip):
        _stat_entries(run, inv, h, skip)
    job_skip = (lambda name: name.startswith("compact-")) if skip_compact_jobs else None
    for jd in _stat_entries(inv / "jobs", inv, h, job_skip):
        jf = jd / "job.json"
        try:
            st = jf.stat()
        except OSError:
            continue
        h.update(f"{jd.name}\0{st.st_size}\0{st.st_mtime_ns}\n".encode("utf-8", "surrogatepass"))
    return h.hexdigest()


def identity(inv) -> str:
    """The investigation's files as compaction sees them, leaving out what a compaction attempt or a read-only look
    writes by itself (its outcome record, its lock, SQLite's shared-memory index): equal before and after a failed
    attempt that changed nothing, different once a job or a person changed something."""
    own = {LAST_FILE, LAST_FILE + ".tmp", "compact.lock", ".job-admission.lock"}
    return _generation(Path(inv), skip=lambda n: n in own or n.endswith("-shm"), skip_compact_jobs=True)


def _is_legacy_part(rel: tuple, name: str) -> bool:
    """A pre-4.3 entity part file or archive: entity pulls since then are written into mapper.db, so a part file in
    a pull folder (seeds|groups/<x>/raw/<y>, or .../stage1) is legacy by its place and name."""
    if not (len(rel) >= 4 and rel[0] == "entities" and rel[1] in ("seeds", "groups")
            and ((len(rel) == 5 and rel[3] == "raw") or (len(rel) == 4 and rel[3] == "stage1"))):
        return False
    return name == "export.zip" or (name.startswith("part-") and name.endswith((".jsonl", ".csv", ".jsonl.zip",
                                                                                ".csv.zip")))


def _walk_facts(inv: Path) -> dict:
    """One walk of the investigation: its total size, the network runs' size, and the legacy part files."""
    total = net = 0
    legacy: dict[str, int] = {}
    stack = [(str(inv), ())]
    while stack:
        d, rel = stack.pop()
        try:
            entries = list(os.scandir(d))
        except OSError:
            continue
        for e in entries:
            try:
                if e.is_dir(follow_symlinks=False):
                    stack.append((e.path, rel + (e.name,)))
                    continue
                size = e.stat(follow_symlinks=False).st_size
            except OSError:
                continue
            total += size
            if rel[:1] == ("network",):
                net += size
            if _is_legacy_part(rel, e.name):
                legacy[d] = legacy.get(d, 0) + size
    return {"total": total, "network": net, "legacy_folders": len(legacy), "legacy_bytes": sum(legacy.values())}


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


def inspect_investigation(inv_dir, *, verify: bool = True, allow_stale: bool = False) -> dict:
    """Read-only storage inspection for one investigation folder, computed again only when its files changed.
    verify=False never proves a network run's coverage: a run without a kept verdict is offered unchecked (Compact
    proves it before deleting anything). allow_stale returns the last answer even if files changed (a job writes them)."""
    inv = Path(inv_dir)
    key = f"{inv.resolve()}|{int(verify)}"
    if allow_stale:
        with _INSPECT_CACHE_LOCK:
            hit = _INSPECT_CACHE.get(key)
        if hit:
            return {**_apply_disk_room(json.loads(hit[2]), inv / "entities"), "stale": True}
    gen = _generation(inv)
    with _INSPECT_CACHE_LOCK:
        hit = _INSPECT_CACHE.get(key)
    if hit and hit[0] == gen:
        return _apply_disk_room(json.loads(hit[2]), inv / "entities")
    with _key_lock(key):                 # a second request for the same investigation waits for this measurement
        with _INSPECT_CACHE_LOCK:
            hit = _INSPECT_CACHE.get(key)
        if hit and hit[0] == gen:
            return _apply_disk_room(json.loads(hit[2]), inv / "entities")
        info = _inspect_investigation_now(inv, verify)
        with _INSPECT_CACHE_LOCK:
            _INSPECT_CACHE[key] = (gen, time.monotonic(), json.dumps(info))
    return _apply_disk_room(info, inv / "entities")


def _apply_disk_room(info: dict, ed: Path) -> dict:
    """Fill in what depends on free disk space: freed database pages go back to the disk only in incremental mode, or
    by a one-time rewrite when the disk has room for it; otherwise they stay inside the file for new pulls to reuse."""
    m = info["mapper"]
    free = int(m.get("freelist_bytes") or 0)
    returnable = bool(m.get("incremental")) or not free or _free_bytes(ed) >= 2 * int(m.get("live_bytes") or 0) + FREE_RESERVE
    rf = free if returnable else 0
    m["reusable_bytes"] = 0 if returnable else free
    pending = bool(info.get("recovery_pending"))
    m["reclaimable_est"] = min(rf + int(m.get("est_rest") or 0), max(0, int(m["bytes"]) - 65536)) if m.get("present") else 0
    m["needs_compaction"] = bool(m.get("present") and not pending and (rf >= MIN_VACUUM_FREELIST or m.get("needs_other")))
    info["reclaimable_bytes_est"] = 0 if pending else int(info.get("reclaim_other") or 0) + m["reclaimable_est"]
    info["needs_compaction"] = False if pending else bool(info.get("needs_other") or m["needs_compaction"])
    return info


def _inspect_investigation_now(inv: Path, verify: bool = True) -> dict:
    ed = inv / "entities"
    nd_root = inv / "network"

    facts = _walk_facts(inv)
    total_bytes = facts["total"]
    mapper_db = ed / "mapper.db"
    mapper_db_bytes = _dir_size(mapper_db) + _dir_size(Path(str(mapper_db) + "-wal"))
    network_bytes = facts["network"]

    # 1. Inspect network runs for legacy bulk files that are verifiably covered (or convertible).
    from voyager import network_stream
    legacy_net = []
    not_covered = []
    reclaim_net = 0
    if nd_root.is_dir():
        for d in sorted(p for p in nd_root.iterdir() if p.is_dir()):
            lb = _legacy_net_bytes(d)
            unfinished = _converting(d)
            if lb <= 0 and not unfinished:
                continue
            has_analysis = (d / "analysis.json").is_file() or (d / "analysis.json.gz").is_file()
            if unfinished or (network_stream.export_run(d) and not _kept_no_op(d)):
                legacy_net.append({"run": d.name, "bytes": lb, "ready": False, "checked": False, "needs_convert": True})
                reclaim_net += lb
                continue
            verdict = network_run_verdict(d, compute=verify)
            if verdict is False and (not has_analysis or _kept_no_op(d)):
                not_covered.append(d.name)
                continue
            if verdict is None and not (has_analysis or (d / "attack.db").is_file()):
                continue
            ready = bool(verdict)
            legacy_net.append({
                "run": d.name,
                "bytes": lb,
                "ready": ready,
                "checked": verdict is not None,
                "needs_convert": not ready and has_analysis,
            })
            reclaim_net += lb

    # 2. Legacy pre-4.3 entity part files, found in the same walk (Compact reads and verifies them before removing).
    legacy_parts_bytes = facts["legacy_bytes"]
    legacy_part_folders = facts["legacy_folders"]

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
        "reusable_bytes": 0,
        "incremental": False,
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
                incremental = int(con.execute("PRAGMA auto_vacuum").fetchone()[0] or 0) == 2
                live = int(con.execute("PRAGMA page_count").fetchone()[0] or 0) * page_size - free_bytes
                # Freed pages go back to the disk only in incremental mode, or by a one-time rewrite when the disk
                # has room for it; otherwise they stay inside the file for new pulls to reuse.
                mapper_info["incremental"] = incremental
                mapper_info["live_bytes"] = live

                kex_excess = 0
                if "kind_ex" in tables:
                    row = con.execute(
                        "SELECT coalesce(sum(c - ?), 0) FROM "
                        "(SELECT count(*) AS c FROM kind_ex GROUP BY run, tag, sig HAVING c > ?)",
                        (MAX_KIND_EX_PER_SIG, MAX_KIND_EX_PER_SIG),
                    ).fetchone()
                    kex_excess = int(row[0] or 0)
                mapper_info["kind_ex_excess"] = kex_excess
                pending = 0
                if CAND_TABLE in tables:                 # events a stopped run had still to check and drop
                    pending = int(con.execute(f"SELECT count(*) FROM {CAND_TABLE}").fetchone()[0] or 0)

                ab_n = 0
                if "auth_block" in tables:
                    ab_n = int(con.execute("SELECT count(*) FROM auth_block").fetchone()[0] or 0)
                mapper_info["auth_blocks"] = ab_n

                est = kex_excess * 450
                if cv < COMPACT_VERSION and ab_n > 0:
                    ab_bytes = int(con.execute("SELECT coalesce(sum(length(data)), 0) FROM auth_block").fetchone()[0] or 0)
                    est += int(ab_bytes * 0.65)
                mapper_info["est_rest"] = est
                mapper_info["needs_other"] = bool(
                    kex_excess >= 100
                    or pending > 0
                    or (cv < COMPACT_VERSION and ab_n > 0 and mapper_db_bytes >= 5_000_000)
                )
                mapper_info["present"] = True
            finally:
                con.close()
        except sqlite3.Error:
            pass

    pstatus = _parsers_status(ed)
    rec_pending, rec_reason = _recovery_status(ed) if ed.is_dir() else (False, "")
    return {
        "slug": inv.name,
        "total_bytes": total_bytes,
        "mapper_db_bytes": mapper_db_bytes,
        "network_bytes": network_bytes,
        "legacy_network_runs": legacy_net,
        "network_runs_not_covered": not_covered,
        "checked_at": time.time(),
        "reclaim_other": reclaim_net + legacy_parts_bytes,
        "needs_other": bool(legacy_net or legacy_part_folders),
        "legacy_part_folders": legacy_part_folders,
        "legacy_parts_bytes": legacy_parts_bytes,
        "mapper": mapper_info,
        "recovery_pending": rec_pending,
        "recovery_reason": rec_reason,
        "compact_failed": rec_pending,
        "parsers_stale": pstatus["parsers_stale"],
        "parser_status": pstatus,
    }


def compact_network_run(nd: Path, log=None, stop=None) -> dict:
    """Convert (if needed) and strip obsolete bulk intermediates from one completed network run.
    NEVER deletes raw files unless derived artifacts exist, are non-empty, and verifiably cover them."""
    log = log or (lambda _m: None)
    nd = Path(nd)
    inv_ed = nd.parent.parent / "entities" if nd.parent.name == "network" else None
    lock = _InvCompactLock(_lock_path_for(nd))
    if not lock.acquire():
        before = _dir_size(nd)
        return {
            "converted": False, "removed_files": [], "bytes_before": before, "bytes_after": before,
            "reclaimed_bytes": 0, "aborted": True, "failed": True, "busy": True,
            "skipped": "compaction already running on this investigation",
        }
    try:
        if inv_ed is not None and inv_ed.is_dir():
            rec_pending, rec_reason = _recovery_status(inv_ed)
            if rec_pending:
                before = _dir_size(nd)
                return {
                    "converted": False, "removed_files": [], "bytes_before": before, "bytes_after": before,
                    "reclaimed_bytes": 0, "aborted": True, "failed": True, "recovery_pending": True,
                    "skipped": rec_reason,
                }
        return _compact_network_run_locked(nd, log=log, stop=stop)
    finally:
        lock.release()


def _compact_network_run_locked(nd: Path, log=None, stop=None) -> dict:
    log = log or (lambda _m: None)
    nd = Path(nd)
    before = _dir_size(nd)
    converted = False
    removed = []

    from voyager import network_stream
    if network_stream.export_run(nd):
        cv = network_stream.convert_export(nd, stop=stop, log=log)
        if cv["failed"] or cv["aborted"]:
            if cv["failed"]:
                _record_verdict(nd, False, attempted=True)     # tried again once the run's files change
            after = _dir_size(nd)
            return {"converted": False, "removed_files": [], "bytes_before": before, "bytes_after": after,
                    "reclaimed_bytes": max(0, before - after), "aborted": cv["aborted"], "failed": cv["failed"],
                    "reason": cv["reason"], "skipped": cv["reason"]}
        converted = True
        removed += cv["removed"]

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
    rem_files, rem_dirs = _network_removable_inputs(nd)
    if not (rem_files or rem_dirs):
        _record_verdict(nd, False, attempted=True)
    if not rem_files and not rem_dirs:
        after = _dir_size(nd)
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
    for dn in _LEGACY_NET_DIRS:
        if dn not in rem_dirs:
            continue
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


def compact_legacy_entity_parts(ed: Path, log=None, *, after_unit=None) -> dict:
    """Ingest any remaining pre-4.3 entity part files into mapper.db, verify window 0 committed,
    then delete the raw part files while keeping manifest.json and node.json."""
    log = log or (lambda _m: None)
    ed = Path(ed)
    if not ed.is_dir():
        return {"ingested": 0, "removed_files": 0, "reclaimed_bytes": 0}
    lock = _InvCompactLock(_lock_path_for(ed))
    if not lock.acquire():
        return {"ingested": 0, "removed_files": 0, "reclaimed_bytes": 0,
                "aborted": True, "failed": True, "busy": True,
                "reason": "compaction already running on this investigation"}
    try:
        rec_pending, rec_reason = _recovery_status(ed)
        if rec_pending:
            return {"ingested": 0, "removed_files": 0, "reclaimed_bytes": 0,
                    "aborted": True, "failed": True, "recovery_pending": True,
                    "reason": rec_reason}
        return _compact_legacy_entity_parts_locked(ed, log=log, after_unit=after_unit)
    finally:
        lock.release()


def _compact_legacy_entity_parts_locked(ed: Path, log=None, *, after_unit=None) -> dict:
    log = log or (lambda _m: None)
    ed = Path(ed)
    from voyager import mapper_store as ms
    if not ed.is_dir():
        return {"ingested": 0, "removed_files": 0, "reclaimed_bytes": 0}
    raw_dirs = [f for f in ms.raw_folders(ed) if ms.legacy_parts(f)]
    s1_dirs = [f for f in ms.stage1_folders(ed) if ms.legacy_parts(f)]
    if not raw_dirs and not s1_dirs:
        return {"ingested": 0, "removed_files": 0, "reclaimed_bytes": 0}

    stopped = False

    def imported():
        nonlocal stopped
        stopped = not after_unit()
        return not stopped

    ingested = ms.ingest_legacy(ed, log=log, after_import=imported if after_unit is not None else None)
    db = ms.path(ed)
    if stopped or not db.is_file():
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
        if stopped:
            break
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
                continue
            if after_unit is not None and not after_unit():
                stopped = True
                break
    if removed:
        log(f"Removed {removed} ingested legacy entity part file(s): reclaimed {reclaimed / 2**20:,.1f} MB")
    return {"ingested": ingested, "removed_files": removed, "reclaimed_bytes": reclaimed}


def _anomalous_context(ed: Path, con: sqlite3.Connection, tables: set[str],
                       memo: dict | None = None) -> tuple[set[int], list[tuple[float, float]], bool]:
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
        if memo is not None:
            memo["detect"] = res            # the report's parity check reads the same scan (prepare copies it)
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


def _plan_kind_group(con: sqlite3.Connection, run: str, tag: str, sig: str, anom_hours: set[int],
                     anom_windows: list[tuple[float, float]]) -> list[int]:
    """The hours of one (run, tag, sig) group that compaction drops, read row by row (only the hours are kept in
    memory). Keeps the spread examples, the first and last, the first example inside every anomalous window, the
    anomalous hours and every relevant raw event."""
    n = int(con.execute("SELECT count(*) FROM kind_ex WHERE run = ? AND tag = ? AND sig = ?",
                        (run, tag, sig)).fetchone()[0] or 0)
    if n <= MAX_KIND_EX_PER_SIG:
        return []
    keep_idx = _spread_indices(n, MAX_KIND_EX_PER_SIG)
    keep_idx.update((0, n - 1))
    claimed: set[int] = set()
    drops: list[int] = []
    rows = con.execute(
        "SELECT x.hr, e.t, e.raw FROM kind_ex x LEFT JOIN sample_ev e ON e.id = x.ev "
        "WHERE x.run = ? AND x.tag = ? AND x.sig = ? ORDER BY x.hr", (run, tag, sig))
    for i, (hr, ev_t, raw) in enumerate(rows):
        keep = i in keep_idx
        t_val = ev_t if ev_t is not None else hr
        for w, (t0, t1) in enumerate(anom_windows):
            if w not in claimed and t0 <= t_val <= t1 and epoch_hour(t0) <= hr <= t1:
                claimed.add(w)
                keep = True
        if keep or hr in anom_hours or is_relevant_raw(raw or ""):
            continue
        drops.append(int(hr))
    return drops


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
            st["orph_deleted"] = st.get("orph_deleted", 0) + 1
        con.execute(f"DELETE FROM {CAND_TABLE} WHERE ev = ?", (r[0],))


def _auth_first_pass(con: sqlite3.Connection, block_ids: list[int]) -> tuple[dict, dict]:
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
    return first_fail_t, last_pos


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
        fft, last = _auth_first_pass(con, ids)
        a = st["auth"] = {"ids": ids, "pos": 0, "fft": fft, "last": last, "seen": {}, "seen_as": set()}
    first_fail_t, last_pos, seen_counts, seen_acct_src = a["fft"], a["last"], a["seen"], a["seen_as"]
    page = int(con.execute("PRAGMA page_size").fetchone()[0] or 4096)
    stripped = 0
    while a["pos"] < len(a["ids"]):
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
                added.append((acct, src))
                must_keep = True
            if not must_keep and last_pos.get(tup) == (bid, seq):
                must_keep = True

            cnt = seen_counts.get(tup, 0)
            if cnt < AUTH_RAW_SAMPLES:
                seen_counts[tup] = cnt + 1
                counted.append(tup)
                must_keep = True

            line_changed = False
            if not must_keep and e.get("raw"):
                if compact_auth_event(e):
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


def _invariant_counts(con: sqlite3.Connection, tables: set[str]) -> dict:
    """Invariants that MUST remain 100% identical across compaction (zero lost detections,
    dedup keys, kinds, auth event rows, or temporal evidence ev_* tables)."""
    out = {}
    for tbl in ("anom_hit", "seen", "co_seen", "kind", "ent", "pt", "dir_bin", "dir_stats", "ent_kind_bin", "seq_bin",
                "ev_obs", "ev_obs_occ", "ev_alias", "ev_link", "ev_hypothesis",
                "ev_behaviour", "ev_origin", "ev_explanation"):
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
) -> dict:
    """Capture exact content hashes of every protected kind_ex example and every protected auth_block
    raw event BEFORE pruning so proof parity is verified before COMMIT and before removing backup."""
    kind_proof: dict[tuple[str, str, str, int], str] = {}
    if {"kind_ex", "sample_ev"} <= tables:
        groups = con.execute("SELECT DISTINCT run, tag, sig FROM kind_ex").fetchall()
        for run, tag, sig in groups:
            rows = con.execute(
                "SELECT x.hr, x.ev, e.t, e.raw FROM kind_ex x LEFT JOIN sample_ev e ON e.id = x.ev "
                "WHERE x.run = ? AND x.tag = ? AND x.sig = ? ORDER BY x.hr",
                (run, tag, sig),
            ).fetchall()
            if not rows:
                continue
            keep_idx = _spread_indices(len(rows), MAX_KIND_EX_PER_SIG)
            keep_idx.add(0)
            keep_idx.add(len(rows) - 1)
            for t0, t1 in anom_windows:
                hr_lo = epoch_hour(t0)
                for i, (hr, _ev, ev_t, _raw) in enumerate(rows):
                    t_val = ev_t if ev_t is not None else hr
                    if t_val >= t0 and t_val <= t1 and hr_lo <= hr <= t1:
                        keep_idx.add(i)
                        break
            for i, (hr, _ev, _ev_t, raw) in enumerate(rows):
                if len(rows) <= MAX_KIND_EX_PER_SIG or i in keep_idx or hr in anom_hours or is_relevant_raw(raw or ""):
                    kind_proof[(run, tag, sig, int(hr))] = hashlib.sha256((raw or "").encode("utf-8", "replace")).hexdigest()

    auth_proof: dict[tuple[int, int], str] = {}
    if "auth_block" in tables:
        block_ids = [r[0] for r in con.execute("SELECT id FROM auth_block ORDER BY tmin, id")]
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
        for bid in block_ids:
            data = con.execute("SELECT data FROM auth_block WHERE id = ?", (bid,)).fetchone()[0]
            for seq, line in enumerate(zlib.decompress(data).split(b"\n")):
                if not line:
                    continue
                x = json.loads(line)
                t, e = x[0], x[-1]
                raw = e.get("raw") or ""
                if not raw:
                    continue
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
                if must_keep:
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
                          *, phase: str = "") -> tuple[str, list] | None:
    """Compute a deterministic digest of the incident report markdown and Credentials found rows
    so backup deletion verifies end-to-end report + credential parity (returns None if uncertain,
    appending the error's type name to `errors`). `memo`: see incident.prepare; pruning never writes what it holds."""
    try:
        from voyager.analyzers import incident
        plog = incident._ProgressLog(stage_prefix=f"{phase}: ") if phase else None
        res, model, _, _ = incident.prepare(ed, log=plog, memo=memo)
        md = incident.markdown("Parity check", res, model)
        md_sha = hashlib.sha256(md.encode("utf-8")).hexdigest()
        creds_sig = [
            (str(r.get("n") or ""), str(r.get("value") or ""), str(r.get("verdict") or ""), str(r.get("account") or ""))
            for r in (model.get("creds") or ())
        ]
        return md_sha, creds_sig
    except Exception as exc:  # any failure only means "could not be checked"; the caller keeps data safe
        if errors is not None:
            errors.append(type(exc).__name__)
        return None


def _round_budget(free: int) -> int:
    """Extra disk one pruning round may use: a sixteenth of the free space, between ROUND_MIN and ROUND_MAX.
    Never derived from the database size."""
    return min(ROUND_MAX, max(ROUND_MIN, int(free) // 16))


def _free_bytes(p: Path) -> int:
    try:
        return int(shutil.disk_usage(str(p)).free)
    except OSError:
        return 0


def _fsize(p: Path) -> int:
    try:
        return Path(p).stat().st_size
    except OSError:
        return 0


def _checkpoint(con: sqlite3.Connection) -> tuple[int, int, int]:
    """PRAGMA wal_checkpoint(TRUNCATE): (busy, log frames, checkpointed frames)."""
    row = con.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
    return (int(row[0]), int(row[1]), int(row[2])) if row else (1, -1, -1)


def _ensure_db_id(con: sqlite3.Connection) -> str:
    """A persistent identity for this database, so an undo file can never be applied to another one."""
    con.execute("CREATE TABLE IF NOT EXISTS mapper_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    have = _mapper_meta_get(con, "db_id")
    if have:
        return have
    con.execute("BEGIN IMMEDIATE")
    try:
        have = _mapper_meta_get(con, "db_id")
        if not have:
            have = uuid.uuid4().hex
            _mapper_meta_set(con, "db_id", have)
        con.execute("COMMIT")
    except BaseException:
        con.execute("ROLLBACK")
        raise
    return have


class _UndoConflict(RuntimeError):
    """The undo file does not match the database as it is now; nothing was applied."""


class _Undo:
    """The rows one pruning round removes or rewrites, kept in a small rollback-journalled SQLite file next to the
    store (never a copy of the store). Its whole content is one transaction: it exists, committed, before the
    store's own COMMIT, so a crash at any point leaves either nothing to undo or a complete undo."""

    def __init__(self, path: Path, src: sqlite3.Connection, db_id: str, round_id: str):
        self.path = Path(path)
        fd = os.open(str(self.path), os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)   # never clobbers another undo
        os.close(fd)
        self._src = src
        self._cols: dict[str, list[str]] = {}
        self.n: dict[str, int] = {}                 # rows kept per table, to check the round removed nothing else
        self.con = sqlite3.connect(str(self.path), isolation_level=None, timeout=BUSY_TIMEOUT_S)
        try:
            self.con.execute("PRAGMA journal_mode=DELETE")
            self.con.execute("PRAGMA synchronous=FULL")
            self.con.execute("PRAGMA cache_size=-1024")
            self.con.execute("BEGIN")
            self.con.execute("CREATE TABLE u_meta_info (k TEXT PRIMARY KEY, v TEXT)")
            self.con.executemany("INSERT INTO u_meta_info VALUES (?, ?)", (("db_id", db_id), ("round", round_id)))
            self.con.execute("CREATE TABLE u_auth_post (id INTEGER PRIMARY KEY, sha TEXT)")
            self.con.execute("CREATE TABLE u_meta (key TEXT PRIMARY KEY, existed INTEGER, old TEXT, new TEXT)")
        except BaseException:
            self.remove()
            raise

    def rows(self, tbl: str, rows) -> None:
        cols = self._cols.get(tbl)
        if cols is None:
            cols = self._cols[tbl] = [r[1] for r in self._src.execute(f"PRAGMA main.table_info({tbl})")]
            self.con.execute(f"CREATE TABLE u_{tbl} ({', '.join(chr(34) + c + chr(34) for c in cols)})")
        rows = list(rows)
        self.con.executemany(f"INSERT INTO u_{tbl} VALUES ({', '.join('?' * len(cols))})", rows)
        self.n[tbl] = self.n.get(tbl, 0) + len(rows)

    def auth_post(self, bid: int, sha: str) -> None:
        self.con.execute("INSERT OR REPLACE INTO u_auth_post VALUES (?, ?)", (bid, sha))

    def meta(self, key: str, old: str | None, new: str) -> None:
        self.con.execute("INSERT OR REPLACE INTO u_meta VALUES (?, ?, ?, ?)", (key, int(old is not None), old, new))

    def size(self) -> int:
        return _fsize(self.path) + _fsize(Path(str(self.path) + "-journal"))

    def commit(self) -> None:
        self.con.execute("COMMIT")

    def close(self) -> None:
        if self.con is not None:
            try:
                if self.con.in_transaction:
                    self.con.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            self.con.close()
            self.con = None

    def remove(self) -> None:
        self.close()
        _remove_undo(self.path.parent)


def _remove_undo(ed: Path) -> None:
    for name in (UNDO_NAME, UNDO_NAME + "-journal", UNDO_REASON, UNDO_JOB):
        (Path(ed) / name).unlink(missing_ok=True)


def _set_meta_with_undo(con: sqlite3.Connection, undo: _Undo, key: str, value: str) -> None:
    undo.meta(key, _mapper_meta_get(con, key), str(value))
    _mapper_meta_set(con, key, str(value))


def _undo_info(undo_path: Path) -> tuple[set, dict]:
    """Table names and u_meta_info of an undo file; opening it rolls a torn undo back."""
    u = sqlite3.connect(str(undo_path), isolation_level=None, timeout=BUSY_TIMEOUT_S)
    try:
        names = {r[0] for r in u.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        info = dict(u.execute("SELECT k, v FROM u_meta_info").fetchall()) if "u_meta_info" in names else {}
    finally:
        u.close()
    return names, info


def _drop_uncommitted_undo(ed: Path, db_path: Path, log) -> None:
    """An undo whose round never committed (a crash before the store's COMMIT) holds nothing the store lacks:
    remove it so it does not wait for the owner. An undo of a committed round, or of another database, stays."""
    undo_path = ed / UNDO_NAME
    if not undo_path.is_file() or not db_path.is_file():
        return
    try:
        _names, info = _undo_info(undo_path)
        if info:
            con = sqlite3.connect(str(db_path), timeout=BUSY_TIMEOUT_S)
            try:
                if info.get("db_id") != _mapper_meta_get(con, "db_id"):
                    return
                if _mapper_meta_get(con, "compact_round") == info.get("round"):
                    return
            finally:
                con.close()
    except sqlite3.Error:
        return
    _remove_undo(ed)
    log("An interrupted compaction round never committed; its undo file was removed (nothing had changed)")


def _apply_undo(con: sqlite3.Connection, undo_path: Path) -> str:
    """Put a round's removed rows back, in one transaction, only when the store is exactly as that round left it.
    Returns "applied", or "discarded" when the round never committed (an incomplete undo, or the store does not
    carry the round's marker). Raises _UndoConflict, applying nothing, when the undo belongs to another database or
    another writer changed any row the undo would restore."""
    undo_path = Path(undo_path)
    names, info = _undo_info(undo_path)
    if not info:
        return "discarded"
    if info.get("db_id") != _mapper_meta_get(con, "db_id"):
        raise _UndoConflict("the undo file belongs to a different database")
    if _mapper_meta_get(con, "compact_round") != info.get("round"):
        return "discarded"
    con.execute("ATTACH DATABASE ? AS u", (str(undo_path),))
    try:
        con.execute("BEGIN IMMEDIATE")
        try:
            if _mapper_meta_get(con, "compact_round") != info.get("round"):
                con.execute("ROLLBACK")
                return "discarded"
            conflicts = []
            if "u_kind_ex" in names:
                n = con.execute("SELECT count(*) FROM u.u_kind_ex x JOIN main.kind_ex k "
                                "ON k.run = x.run AND k.tag = x.tag AND k.sig = x.sig AND k.hr = x.hr").fetchone()[0]
                if n:
                    conflicts.append(f"{n} removed example(s) were written again")
            if "u_sample_ev" in names:
                n = con.execute("SELECT count(*) FROM u.u_sample_ev x WHERE EXISTS "
                                "(SELECT 1 FROM main.sample_ev e WHERE e.id = x.id OR e.h = x.h)").fetchone()[0]
                if n:
                    conflicts.append(f"{n} removed event(s) were stored again")
            if "u_auth_block" in names:
                n = 0
                for bid, sha in con.execute("SELECT id, sha FROM u.u_auth_post").fetchall():
                    row = con.execute("SELECT data FROM main.auth_block WHERE id = ?", (bid,)).fetchone()
                    if row is None or hashlib.sha256(row[0]).hexdigest() != sha:
                        n += 1
                if n:
                    conflicts.append(f"{n} authentication block(s) changed")
            for key, _existed, _old, new in con.execute("SELECT key, existed, old, new FROM u.u_meta").fetchall():
                if _mapper_meta_get(con, key) != new:
                    conflicts.append(f"marker {key} changed")
            if conflicts:
                con.execute("ROLLBACK")
                raise _UndoConflict("the database changed since the round (" + "; ".join(conflicts) + ")")
            restore = [t for t in ("kind_ex", "sample_ev") if f"u_{t}" in names]
            for t in restore:
                con.execute(f"INSERT INTO main.{t} SELECT * FROM u.u_{t}")
            if "u_auth_block" in names:
                con.execute("INSERT OR REPLACE INTO main.auth_block SELECT * FROM u.u_auth_block")
                restore.append("auth_block")
            for key, existed, old, _new in con.execute("SELECT key, existed, old, new FROM u.u_meta").fetchall():
                if existed:
                    _mapper_meta_set(con, key, old)
                else:
                    con.execute("DELETE FROM main.mapper_meta WHERE key = ?", (key,))
            for t in restore:
                if con.execute(f"SELECT 1 FROM (SELECT * FROM u.u_{t} EXCEPT SELECT * FROM main.{t}) LIMIT 1").fetchone():
                    raise sqlite3.DatabaseError(f"undo verification failed for {t}")
            con.execute("COMMIT")
        except BaseException:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
    finally:
        con.execute("DETACH DATABASE u")
    return "applied"


def _copy_back(src: sqlite3.Connection, dst: sqlite3.Connection) -> int:
    """Copy the converted file over the store through SQLite (the store's rollback journal makes it crash safe).
    Returns the largest journal size seen."""
    jp = Path(dst.execute("PRAGMA database_list").fetchone()[2] + "-journal")
    peak = [0]

    def progress(_status, _remaining, _total):
        peak[0] = max(peak[0], _fsize(jp))
    src.backup(dst, pages=4096, progress=progress)
    return max(peak[0], _fsize(jp))


UNDO_JOB = "mapper.undo.job.json"


UPDATE_YIELD_REASON = "an update is waiting"


class JobCheck:
    """Cooperative stop requests are only read at compaction's safe points."""

    def __init__(self, jd: Path):
        self.jd = jd
        self.reason = ""
        self.competing = False
        self.unit_done = False

    def completed_unit(self):
        self.unit_done = True
        return self()

    def __call__(self):
        if self.reason:
            return False
        request = jobrun.optional(self.jd / "yield.json").get("reason", "")
        if request != UPDATE_YIELD_REASON or self.unit_done:
            self.reason = request
        if not self.reason:
            for other in self.jd.parent.iterdir():
                if other == self.jd or not other.is_dir():
                    continue
                job = jobrun.optional(other / "job.json")
                if jobrun.active(job, other.name):
                    self.competing = True
                    self.reason = f"another job is waiting or working on this investigation ({job.get('title') or other.name})"
                    break
        if self.reason:
            progress.stage("stopping at a safe point")
        return not self.reason


def _stop_reason(check, rounds):
    why = getattr(check, "reason", "") or "another job needs this investigation"
    return f"stopped at a safe point after {rounds} round(s): {why}; what was done so far is kept"


def unproven_job_undo(ed: Path) -> bool:
    """The job created this undo before its report proof; no owner Keep is safe yet."""
    return (ed / UNDO_NAME).is_file() and (ed / UNDO_JOB).exists() and not (ed / UNDO_REASON).exists()


def pending_undo_owner(inv: Path) -> Path | None:
    """The job record bound to an existing undo, regardless of liveness, outcome, or conflict."""
    ed = inv / "entities"
    if not (ed / UNDO_NAME).is_file():
        return None
    owner = jobrun.optional(ed / UNDO_JOB).get("job")
    if not isinstance(owner, str) or not owner.startswith("compact-") or Path(owner).name != owner:
        return None
    return inv / "jobs" / owner


def interrupted_undo(inv: Path, current: Path | None = None):
    """Only a job-owned in-flight undo (not an owner-held copy) is eligible."""
    if not unproven_job_undo(inv / "entities"):
        return None
    jd = pending_undo_owner(inv)
    if jd is None:
        return None
    job = jobrun.optional(jd / "job.json")
    if job.get("kind") == "compact" and (jd == current or not jobrun.active(job, jd.name)):
        return jd
    return None


def _recover_interrupted_undo(ed, jd, log):
    progress.stage("recovering interrupted round")
    try:
        con = sqlite3.connect((ed / "mapper.db").resolve().as_uri() + "?mode=rw", uri=True,
                              isolation_level=None, timeout=BUSY_TIMEOUT_S)
        try:
            outcome = _apply_undo(con, ed / UNDO_NAME)
        finally:
            con.close()
    except (sqlite3.Error, OSError, _UndoConflict) as e:
        reason = f"Interrupted round could not be recovered ({e}); the undo file was kept"
        (ed / UNDO_REASON).write_text(reason + "\n", encoding="utf-8")
        log(reason)
        return False
    _remove_undo(ed)
    jobrun.write(jd / "recovered.json", {"outcome": outcome})
    log(f"Interrupted compaction round recovered ({outcome})")
    return True


def _return_space(db_path: Path, budget: int, *, pre_swap_check=None, swap_lock=None, log=None) -> dict:
    """Give the pages pruning freed back to the disk without ever needing room for a copy of the whole store:
    - incremental stores: PRAGMA incremental_vacuum in chunks of at most `budget`, checkpointed in between;
    - older stores: converted once to incremental mode only when the disk has room for twice the remaining data
      plus FREE_RESERVE; otherwise the freed pages stay inside the file for new pulls to reuse.
    Plain VACUUM is never used."""
    log = log or (lambda _m: None)
    db_path = Path(db_path)
    out = {"method": "none", "shrunk": False, "reusable_bytes": 0, "peak_extra_bytes": 0, "aborted": False}
    con = sqlite3.connect(str(db_path), isolation_level=None, timeout=BUSY_TIMEOUT_S)
    try:
        con.execute(f"PRAGMA busy_timeout={BUSY_TIMEOUT_S * 1000}")
        page = int(con.execute("PRAGMA page_size").fetchone()[0] or 4096)
        av = int(con.execute("PRAGMA auto_vacuum").fetchone()[0] or 0)
        free_pages = int(con.execute("PRAGMA freelist_count").fetchone()[0] or 0)
        pages = int(con.execute("PRAGMA page_count").fetchone()[0] or 0)
        if pre_swap_check is not None and not pre_swap_check():
            out.update(aborted=True, reusable_bytes=free_pages * page)
            return out
        if not free_pages:
            return out
        if av == 2:
            before = _fsize(db_path)
            wal = Path(str(db_path) + "-wal")
            chunk = max(1, int(budget) // page)
            while True:
                n = int(con.execute("PRAGMA freelist_count").fetchone()[0] or 0)
                if not n:
                    break
                if pre_swap_check is not None and not pre_swap_check():
                    out["aborted"] = True
                    break
                # executescript runs the pragma to completion; execute() would step it once, freeing one page
                con.executescript(f"PRAGMA incremental_vacuum({int(min(n, chunk))});")
                out["peak_extra_bytes"] = max(out["peak_extra_bytes"], _fsize(wal))
                busy, frames, done = _checkpoint(con)
                if busy or frames != done:
                    log("Returning space paused: the database is in use; the rest is returned next time")
                    break
            out.update(method="incremental", shrunk=_fsize(db_path) < before,
                       reusable_bytes=int(con.execute("PRAGMA freelist_count").fetchone()[0] or 0) * page)
            return out
        live = (pages - free_pages) * page
        out["reusable_bytes"] = free_pages * page
        if av == 0 and _free_bytes(db_path.parent) >= 2 * live + FREE_RESERVE:
            con.close()
            con = None
            out.update(_rewrite_incremental(db_path, pre_swap_check=pre_swap_check, swap_lock=swap_lock, log=log))
            if out["method"] == "rewrite":
                out["reusable_bytes"] = 0
            return out
        log(f"{db_path.name}: {free_pages * page / 2**20:,.1f} MB freed inside the file, kept for new pulls to reuse "
            "(the disk has no room to rewrite it; its size on disk is unchanged)")
        return out
    finally:
        if con is not None:
            con.close()


def _rewrite_incremental(db_path: Path, *, pre_swap_check=None, swap_lock=None, log=None) -> dict:
    """Convert an older store to incremental auto-vacuum once, crash safe: under an exclusive lock held by one
    connection in rollback-journal mode, VACUUM INTO a checked copy, then copy it back through SQLite (a crash
    rolls the store back from its journal); other writers wait on the lock and commit afterwards."""
    log = log or (lambda _m: None)
    ed = db_path.parent
    out = {"method": "none", "shrunk": False, "peak_extra_bytes": 0, "aborted": False}
    lock = swap_lock if swap_lock is not None else _SWAP_LOCK
    with lock:
        for stale in ed.glob(".mapper.convert.*.tmp*"):
            stale.unlink(missing_ok=True)
        if pre_swap_check is not None and not pre_swap_check():
            log(f"Returning space of {db_path.name} deferred: app or investigation became busy")
            out["aborted"] = True
            return out
        tmp = ed / f".mapper.convert.{os.getpid()}.tmp"
        before = _fsize(db_path)
        con = sqlite3.connect(str(db_path), isolation_level=None, timeout=BUSY_TIMEOUT_S)
        switched = False
        try:
            con.execute("PRAGMA busy_timeout=2000")
            try:
                mode = str(con.execute("PRAGMA journal_mode=DELETE").fetchone()[0]).lower()
            except sqlite3.OperationalError:
                mode = ""
            if mode != "delete":
                log(f"Returning space of {db_path.name} deferred: other connections have it open")
                return out
            switched = True
            con.execute(f"PRAGMA busy_timeout={BUSY_TIMEOUT_S * 1000}")
            con.execute("PRAGMA locking_mode=EXCLUSIVE")
            con.execute("BEGIN EXCLUSIVE")
            con.execute("COMMIT")                       # the exclusive lock stays with this connection
            # what the copy and the store must hold afterwards: the original's counts, read under the same lock
            tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            counts = _invariant_counts(con, tables)
            con.execute("PRAGMA auto_vacuum=INCREMENTAL")
            con.execute("VACUUM INTO ?", (str(tmp),))
            src = sqlite3.connect(str(tmp), isolation_level=None)
            try:
                if (str(src.execute("PRAGMA quick_check").fetchone()[0]).lower() != "ok"
                        or int(src.execute("PRAGMA auto_vacuum").fetchone()[0]) != 2
                        or _invariant_counts(src, tables) != counts):
                    raise sqlite3.DatabaseError("the converted copy failed its check")
                journal_peak = _copy_back(src, con)
            finally:
                src.close()
            out["peak_extra_bytes"] = _fsize(tmp) + journal_peak
            if (str(con.execute("PRAGMA quick_check").fetchone()[0]).lower() != "ok"
                    or _invariant_counts(con, tables) != counts):
                raise sqlite3.DatabaseError("the rewritten store failed its check")
            out.update(method="rewrite", shrunk=_fsize(db_path) < before)
        except sqlite3.Error as e:
            log(f"Returning space of {db_path.name} failed ({e})")
            if con.in_transaction:
                con.execute("ROLLBACK")
        finally:
            if switched:
                try:
                    con.execute("PRAGMA locking_mode=NORMAL")
                    con.execute("PRAGMA journal_mode=WAL").fetchall()
                except sqlite3.Error as e:
                    log(f"{db_path.name} stays in rollback-journal mode until the next pull opens it ({e})")
            con.close()
            for p in (tmp, Path(str(tmp) + "-journal")):
                p.unlink(missing_ok=True)
    return out


def compact_mapper_db(ed: Path, *, pre_swap_check=None, swap_lock=None, log=None) -> dict:
    """Compact entities/mapper.db in place without ever needing disk space proportional to the store:
    - Holds the per-investigation exclusive OS lock; overlapping callers get an immediate `busy` refusal.
    - Refuses while a kept undo (or a legacy `mapper.backup.db`) awaits the owner's review.
    - Prunes in bounded rounds (`_round_budget` of the free space, never the store size). Each round runs in one
      BEGIN IMMEDIATE transaction, checks the table invariants and the protected proof before COMMIT, and keeps the
      rows it removes in a small undo file committed before the store's COMMIT.
    - After each round the report and Credentials found must be identical; otherwise the round is undone
      automatically from its undo file. Only an undo that cannot be applied stays for the owner.
    - Then returns the freed pages to the disk when that needs no copy of the store (`_return_space`)."""
    log = log or (lambda _m: None)
    ed = Path(ed)
    db_path = ed / "mapper.db"
    if not ed.is_dir():
        return {"bytes_before": 0, "bytes_after": 0, "reclaimed_bytes": 0,
                "vacuumed": False, "shrunk": False, "aborted": False, "failed": False, "busy": False,
                "rolled_back": False, "undo_removed": False, "recovery_pending": False, "reason": ""}

    lock = _InvCompactLock(_lock_path_for(ed))
    if not lock.acquire():
        before = _dir_size(db_path) + _dir_size(Path(str(db_path) + "-wal")) if db_path.is_file() else 0
        msg = "compaction already running on this investigation"
        log(f"Skipping mapper.db compaction: {msg}")
        return {
            "bytes_before": before, "bytes_after": before, "reclaimed_bytes": 0,
            "kind_ex_dropped": 0, "auth_raw_stripped": 0,
            "vacuumed": False, "shrunk": False, "aborted": True, "failed": True, "busy": True,
            "rolled_back": False, "undo_removed": False,
            "recovery_pending": _recovery_status(ed)[0], "reason": msg,
        }
    try:
        _drop_uncommitted_undo(ed, db_path, log)
        rec_pending, rec_reason = _recovery_status(ed)
        if rec_pending:
            before = _dir_size(db_path) + _dir_size(Path(str(db_path) + "-wal")) if db_path.is_file() else 0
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
    before = _dir_size(db_path) + _dir_size(wal)
    r = {"kind_ex_dropped": 0, "auth_raw_stripped": 0, "aborted": False, "failed": False, "rolled_back": False,
         "reason": "", "rounds": 0, "peak_extra_bytes": 0, "budget_bytes": 0, "max_slice_bytes": 0,
         "undo_removed": False, "method": "none", "shrunk": False, "reusable_bytes": 0, "round_seconds": []}
    need = FREE_RESERVE + ROUND_MIN
    free = _free_bytes(ed)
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
            db_id = _ensure_db_id(con)
            _prune_rounds(con, ed, db_id, undo_path, wal, r, log, pre_swap_check=pre_swap_check)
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
            sp = _return_space(db_path, _round_budget(_free_bytes(ed)), pre_swap_check=pre_swap_check,
                               swap_lock=swap_lock, log=log)
            r["peak_extra_bytes"] = max(r["peak_extra_bytes"], sp["peak_extra_bytes"])
            r.update(method=sp["method"], shrunk=sp["shrunk"], reusable_bytes=sp["reusable_bytes"])
            if sp.get("aborted"):
                r.update(aborted=True, stopped=True, reason=_stop_reason(pre_swap_check, r["rounds"]))
    after = _dir_size(db_path) + _dir_size(wal)
    reclaimed = max(0, before - after)
    log(
        f"Compacted mapper.db ({before / 2**20:,.1f} MB -> {after / 2**20:,.1f} MB, reclaimed "
        f"{reclaimed / 2**20:,.1f} MB, {r['reusable_bytes'] / 2**20:,.1f} MB reusable inside the file; "
        f"kind_ex -{r['kind_ex_dropped']:,}, auth_raw -{r['auth_raw_stripped']:,}, rounds {r['rounds']}, "
        f"peak extra disk {r['peak_extra_bytes'] / 2**20:,.1f} MB, space returned by {r['method']}, "
        f"aborted={'yes' if r['aborted'] else 'no'}, failed={'yes' if r['failed'] else 'no'})"
    )
    pending = _recovery_status(ed)[0]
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
            r.update(aborted=True, stopped=True, reason=_stop_reason(pre_swap_check, rnd))
            log(r["reason"])
            return
        busy, frames, done = _checkpoint(con)
        if busy or frames != done:
            r.update(aborted=True, reason=("database busy (another connection kept its log in use); "
                                           + ("nothing was changed" if rnd == 0 else f"stopped after {rnd} round(s)")))
            log(f"mapper.db pruning: {r['reason']}")
            return
        free = _free_bytes(ed)
        if free < FREE_RESERVE + ROUND_MIN:
            r.update(aborted=True, reason=f"free disk space ran low; stopped after {rnd} round(s)")
            log(f"mapper.db pruning: {r['reason']}")
            return
        budget = _round_budget(free)
        r["budget_bytes"] = max(r["budget_bytes"], budget)
        t_round = time.monotonic()
        con.execute("BEGIN IMMEDIATE")
        rec, rec_reason = _recovery_status(ed)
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
            anom_hours, anom_windows, anom_ok = _anomalous_context(ed, con, tables, memo)
            if not anom_ok:
                con.execute("ROLLBACK")
                r.update(aborted=True, failed=True, reason="anomaly analysis unavailable (fail-closed protection)")
                log(f"Skipping mapper.db pruning: {r['reason']}")
                return
            errs: list = []
            phase = "report check before pruning"
            progress.stage(phase, done=rnd)
            parity_before = _report_parity_digest(ed, errs, memo=memo, phase=phase)
            if parity_before is None:
                con.execute("ROLLBACK")
                why = ", ".join(errs) or "no report"
                r.update(aborted=True, failed=True, reason=(
                    f"report could not be checked before pruning ({why}); nothing was changed" if rnd == 0 else
                    f"report could not be checked before round {rnd + 1} ({why}); the earlier rounds were kept"))
                log(f"Skipping mapper.db pruning: {r['reason']}")
                return
            proof = _protected_proof_snapshot(con, tables, anom_hours, anom_windows)
            inv_base = _invariant_counts(con, tables)
            rows_base = _pruned_counts(con, tables)
            state = {"cand_made": state.get("cand_made")}      # plan again from what is there now
        state["touched_groups"], state["touched_blocks"] = set(), set()
        progress.stage(f"pruning round {rnd + 1}", done=rnd)
        if isinstance(pre_swap_check, JobCheck):
            jobrun.write(ed / UNDO_JOB, {"job": pre_swap_check.jd.name})
        else:
            (ed / UNDO_JOB).unlink(missing_ok=True)
        undo = _Undo(undo_path, con, db_id, uuid.uuid4().hex)
        committed = False
        try:
            used = [0, 0]                       # units, estimated bytes

            def measure() -> int:
                v = undo.size() + _fsize(wal) + _fsize(journal)
                r["peak_extra_bytes"] = max(r["peak_extra_bytes"], v)
                return v

            def room(est: int) -> bool:
                if used[0] and measure() + CACHE_BYTES + est > budget:
                    return False
                used[0] += 1
                used[1] += est
                return True

            kd = _compact_kind_ex(con, tables, anom_hours, anom_windows, undo=undo, room=room, state=state)
            ad = 0
            if state.get("kind_done") and state.get("orph_done"):
                ad = _compact_auth_blocks(con, tables, anom_hours, undo=undo, room=room, state=state)
            finished = bool(state.get("kind_done") and state.get("orph_done") and state.get("auth_done"))
            round_id = undo.con.execute("SELECT v FROM u_meta_info WHERE k = 'round'").fetchone()[0]
            _set_meta_with_undo(con, undo, "compact_round", round_id)
            _set_meta_with_undo(con, undo, "compacted_at", str(time.time()))
            if finished:
                _set_meta_with_undo(con, undo, "compacted_version", str(COMPACT_VERSION))
            inv_after = _invariant_counts(con, tables)
            touched_g, touched_b = state["touched_groups"], state["touched_blocks"]
            sub = {"kind_ex": {k: v for k, v in proof["kind_ex"].items() if k[:3] in touched_g},
                   "auth_raw": {k: v for k, v in proof["auth_raw"].items() if k[0] in touched_b}}
            proof_ok, proof_err = _verify_protected_proof(con, tables, sub)
            rows_after = _pruned_counts(con, tables)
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
        parity_after = _report_parity_digest(ed, errs, memo=memo, phase=phase)
        if parity_after is not None and parity_after == parity_before \
                and int(con.execute("PRAGMA data_version").fetchone()[0]) != seen_dv:
            # another connection committed since this round's lock: what was reused may be out of date, so the
            # round is proven again from a fresh read (the next round plans again anyway)
            memo = {}
            errs = []
            parity_after = _report_parity_digest(ed, errs, phase=phase)
        measure()
        if parity_after is None or parity_after != parity_before:
            why = ("report/credentials parity mismatch" if parity_after is not None
                   else f"report could not be checked after compaction ({', '.join(errs) or 'not run'})")
            undo.close()
            r.update(aborted=True, failed=True)
            try:
                _apply_undo(con, undo_path)
            except _UndoConflict as e:
                r["reason"] = f"{why}; the round could not be undone because {e}; the undo file was kept"
            except (sqlite3.Error, OSError) as e:
                r["reason"] = f"{why}; undoing the round failed ({type(e).__name__}: {e}); the undo file was kept"
            else:
                _remove_undo(ed)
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
        if isinstance(pre_swap_check, JobCheck):
            pre_swap_check.unit_done = True
        r["undo_removed"] = True
        r["round_seconds"].append(round(time.monotonic() - t_round, 3))
        inv_base = inv_after
        rows_base = rows_after
        if finished:
            if pre_swap_check is not None and not pre_swap_check():
                r.update(aborted=True, stopped=True, reason=_stop_reason(pre_swap_check, rnd))
                log(r["reason"])
                return
            busy, frames, done = _checkpoint(con)
            measure()
            return


def resolve_recovery(inv_dir, action: str) -> dict:
    """Owner-initiated way out of a kept undo (`entities/mapper.undo.db`) or a legacy recovery copy
    (`entities/mapper.backup.db`):
    - "keep": keep the compacted mapper.db and delete the undo or copy (and its reason file);
    - "restore": put the round's rows back (undo: only when nothing changed them since, otherwise RuntimeError
      and the undo is kept; legacy copy: copied back in place with SQLite's backup API), then delete it.
    Runs under the per-investigation lock; raises RuntimeError when compaction holds it, ValueError for an
    unknown action or when nothing is kept."""
    if action not in ("keep", "restore"):
        raise ValueError("action must be keep or restore")
    inv = Path(inv_dir)
    ed = inv / "entities"
    db_path = ed / "mapper.db"
    backup_path = ed / "mapper.backup.db"
    lock = _InvCompactLock(_lock_path_for(inv))
    if not lock.acquire():
        raise RuntimeError("Compaction is running on this investigation; try again when it finishes.")
    try:
        if unproven_job_undo(ed):
            raise RuntimeError("An interrupted compaction round must be recovered before its undo can be removed.")
        if (ed / UNDO_NAME).is_file():
            outcome = "kept"
            if action == "restore":
                con = sqlite3.connect(str(db_path), isolation_level=None, timeout=BUSY_TIMEOUT_S)
                try:
                    con.execute(f"PRAGMA busy_timeout={BUSY_TIMEOUT_S * 1000}")
                    outcome = _apply_undo(con, ed / UNDO_NAME)
                except _UndoConflict as e:
                    raise RuntimeError(f"The removed rows cannot be put back: {e}; the undo file was kept.") from e
                finally:
                    con.close()
            _remove_undo(ed)
            return {"action": action, "outcome": outcome, "bytes": _dir_size(db_path) if db_path.is_file() else 0}
        if not backup_path.is_file():
            raise ValueError("No recovery copy is kept for this investigation.")
        if action == "restore":
            src = sqlite3.connect(f"file:{backup_path.as_posix()}?mode=ro", uri=True, timeout=BUSY_TIMEOUT_S)
            dst = sqlite3.connect(str(db_path), timeout=BUSY_TIMEOUT_S)
            try:
                src.backup(dst)
                chk = dst.execute("PRAGMA quick_check").fetchone()
                if not chk or str(chk[0]).lower() != "ok":
                    raise RuntimeError("The restored database failed its check; the recovery copy was kept.")
            finally:
                dst.close()
                src.close()
        backup_path.unlink()
        (ed / "mapper.backup.reason.txt").unlink(missing_ok=True)
        return {"action": action, "outcome": action, "bytes": _dir_size(db_path) if db_path.is_file() else 0}
    finally:
        lock.release()


LAST_FILE = "compact.last.json"


def last_compaction(inv_dir):
    """The last compaction's outcome on this investigation (who, when, done/failed/skipped, bytes returned to the
    disk, and why nothing was returned), or None."""
    try:
        rec = json.loads((Path(inv_dir) / LAST_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return rec if isinstance(rec, dict) else None


def _outcome_reason(res: dict) -> str:
    if res.get("failed") or res.get("aborted"):
        return str(res.get("reason") or "it did not complete")
    if res.get("recovered") and not res.get("rounds") and res.get("reason"):
        return res["reason"]
    if res.get("reclaimed_bytes"):
        return ""
    kept = [r["run"] for r in res.get("network") or [] if not r.get("reclaimed_bytes")]
    why = []
    if kept:
        why.append(f"the raw requests of network run {', '.join(kept)} are not proven covered by its derived files, "
                   "so they were kept")
    m = res.get("mapper") or {}
    if m.get("reusable_bytes"):
        why.append("space freed inside the entity database stays there for new pulls (not enough free disk to "
                   "rewrite it)")
    return "; ".join(why) or "nothing was found that could be removed"


def _compaction_status(res):
    if res.get("failed"):
        return "failed"
    return "stopped" if res.get("aborted") else "done"


def compact_investigation(inv_dir, *, by: str = "Compact", **kw) -> dict:
    """Compact one investigation (see _compact_investigation) and keep the outcome with it for the page."""
    inv = Path(inv_dir)
    refused = (inv / "entities").is_dir() and _recovery_status(inv / "entities")[0]
    res = _compact_investigation(inv, **kw)
    if kw.get("recovery_only") or (refused and not res.get("recovered")) or res.get("busy"):          # refused before touching anything: the tree stays as it was
        return res
    status = _compaction_status(res)
    # interrupted (stopped, a job came) or transient (database busy, disk low: aborted without failing): worth
    # another try as it is; a failure otherwise repeats until the investigation changes
    retry = bool((res.get("aborted") and not res.get("failed")) or (res.get("mapper") or {}).get("retry_later"))
    rec = {"when": time.strftime("%Y-%m-%dT%H:%M:%S"), "by": by, "status": status,
           "reclaimed_bytes": int(res.get("reclaimed_bytes") or 0), "reason": _outcome_reason(res),
           "reusable_bytes": int(res.get("reusable_bytes") or 0), "recovered": bool(res.get("recovered")),
           "retry": retry, "identity": identity(inv)}
    tmp = inv / (LAST_FILE + ".tmp")
    try:
        tmp.write_text(json.dumps(rec), encoding="utf-8")
        os.replace(tmp, inv / LAST_FILE)
    except OSError:
        tmp.unlink(missing_ok=True)
    return res


def _compact_investigation(inv_dir, *, busy_runs=None, pre_swap_check=None, swap_lock=None, log=None,
                           recovery_only=False) -> dict:
    """Run all three proof-preserving compaction passes on one investigation.
    Acquires the per-investigation exclusive OS lock (`entities/compact.lock`) FIRST and refuses
    the ENTIRE investigation (before network, legacy-part, or mapper passes) if another compactor
    holds the lock or if an outstanding `mapper.backup.db` recovery copy exists (even when
    `mapper.db` is absent)."""
    log = log or (lambda _m: None)
    inv = Path(inv_dir)
    ed = inv / "entities"
    busy = set(busy_runs or ())
    before = _dir_size(inv, skip_jobs=True)

    lock = _InvCompactLock(_lock_path_for(inv))
    if not lock.acquire():
        msg = "compaction already running on this investigation"
        log(f"Skipping compaction of {inv.name}: {msg}")
        return {
            "slug": inv.name,
            "bytes_before": before,
            "bytes_after": before,
            "reclaimed_bytes": 0,
            "failed": True,
            "aborted": True,
            "busy": True,
            "recovery_pending": _recovery_status(ed)[0],
            "reason": msg,
            "network": [],
            "legacy_parts": {"ingested": 0, "removed_files": 0, "reclaimed_bytes": 0},
            "mapper": {"reclaimed_bytes": 0, "vacuumed": False, "aborted": True, "failed": True,
                       "busy": True, "recovery_pending": _recovery_status(ed)[0], "reason": msg},
        }
    try:
        net_results = []
        parts_res = {"ingested": 0, "removed_files": 0, "reclaimed_bytes": 0}
        recovered = False

        def yielded(*, initial=False):
            if pre_swap_check is None or pre_swap_check():
                return None
            msg = _stop_reason(pre_swap_check, 0)
            log(f"Compaction of {inv.name}: {msg}")
            after = _dir_size(inv, skip_jobs=True)
            # A different writer present at admission isn't a case attempt.
            busy_now = initial and getattr(pre_swap_check, "competing", not isinstance(pre_swap_check, JobCheck))
            return {"slug": inv.name, "bytes_before": before, "bytes_after": after,
                    "reclaimed_bytes": max(0, before - after), "failed": False, "aborted": True,
                    "busy": busy_now, "recovery_pending": _recovery_status(ed)[0], "reason": msg,
                    "network": net_results, "legacy_parts": parts_res, "mapper": {}, "recovered": recovered}

        if (stop := yielded(initial=True)) is not None:
            return stop
        if isinstance(pre_swap_check, JobCheck) and (owner := interrupted_undo(inv, pre_swap_check.jd)):
            recovered = _recover_interrupted_undo(ed, owner, log)
            # Recovery removes the old undo; do not log its temporary bytes as new savings.
            before = _dir_size(inv, skip_jobs=True)
        rec_pending, rec_reason = _recovery_status(ed)
        if rec_pending:
            log(f"Refusing compaction of {inv.name}: {rec_reason}")
            return {"slug": inv.name, "bytes_before": before, "bytes_after": before, "reclaimed_bytes": 0,
                    "failed": True, "aborted": True, "busy": False, "recovery_pending": True, "reason": rec_reason,
                    "network": net_results, "legacy_parts": parts_res,
                    "mapper": {"reclaimed_bytes": 0, "vacuumed": False, "aborted": True, "failed": True,
                               "busy": False, "recovery_pending": True, "reason": rec_reason}}

        if recovery_only:
            return {"slug": inv.name, "bytes_before": before, "bytes_after": before, "reclaimed_bytes": 0,
                    "recovered": recovered, "reason": "Interrupted round recovered" if recovered else "No interrupted round"}

        nd_root = inv / "network"
        if nd_root.is_dir():
            runs = [d for d in sorted(nd_root.iterdir()) if d.is_dir() and d.name not in busy and _net_pending(d)]
            for i, d in enumerate(runs, 1):
                if (stop := yielded()) is not None:
                    return stop
                progress.stage(f"network run {i}/{len(runs)}", done=i - 1, total=len(runs))
                if _kept_no_op(d) and not _converting(d):
                    net_results.append({"run": d.name, "kept": True, "reclaimed_bytes": 0})
                    continue
                net_results.append({"run": d.name, **compact_network_run(
                    d, log=log, stop=None if pre_swap_check is None else (lambda: not pre_swap_check()))})
                if isinstance(pre_swap_check, JobCheck):
                    pre_swap_check.unit_done = True

        if (stop := yielded()) is not None:
            return stop
        progress.stage("legacy parts")
        if ed.is_dir():
            after_unit = pre_swap_check.completed_unit if isinstance(pre_swap_check, JobCheck) else None
            parts_res = compact_legacy_entity_parts(ed, log=log, after_unit=after_unit)
        if (stop := yielded()) is not None:
            return stop
        mapper_res = (
            compact_mapper_db(ed, pre_swap_check=pre_swap_check, swap_lock=swap_lock, log=log)
            if (ed / "mapper.db").is_file()
            else {"reclaimed_bytes": 0, "vacuumed": False, "aborted": False, "failed": False, "busy": False,
                  "recovery_pending": _recovery_status(ed)[0], "reason": ""}
        )

        after = _dir_size(inv, skip_jobs=True)
        net_bad = [r for r in net_results if r.get("failed") or r.get("aborted")]
        reasons = [str(mapper_res["reason"])] if mapper_res.get("reason") else []
        reasons += [f"network run {r['run']}: {r.get('reason') or 'not completed'}" for r in net_bad]
        return {
            "slug": inv.name,
            "bytes_before": before,
            "bytes_after": after,
            "reclaimed_bytes": max(0, before - after),
            "failed": bool(mapper_res.get("failed")) or any(r.get("failed") for r in net_bad),
            "aborted": bool(mapper_res.get("aborted")) or any(r.get("aborted") for r in net_bad),
            "busy": bool(mapper_res.get("busy")),
            "recovery_pending": bool(mapper_res.get("recovery_pending")),
            "reason": "; ".join(reasons),
            "network": net_results,
            "legacy_parts": parts_res,
            "mapper": mapper_res,
            "rounds": mapper_res.get("rounds", 0),
            "reusable_bytes": mapper_res.get("reusable_bytes", 0),
            "recovered": recovered,
        }
    finally:
        lock.release()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Inspect or compact a SplunkVoyager investigation safely.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("inspect", "compact"):
        p = sub.add_parser(name)
        p.add_argument("inv_dir", help="Path to an investigation directory")
        if name == "compact":
            p.add_argument("--automatic", action="store_true", help="Run as automatic storage compaction")
            p.add_argument("--recover-only", action="store_true", help="Recover an interrupted job without pruning")
    a = ap.parse_args(argv)
    if a.cmd == "inspect":
        print(json.dumps(inspect_investigation(a.inv_dir), indent=2))
        return 0
    stage_file = env(progress.ENV)
    jd = Path(stage_file).parent if stage_file else None
    inv = Path(a.inv_dir)
    if (jd is not None and jd.parent.resolve() == (inv / "jobs").resolve()
            and jobrun.optional(jd / "job.json").get("kind") == "compact"):
        jd = inv / "jobs" / jd.name
    else:
        jd = None
    res = compact_investigation(inv, by="automatic" if a.automatic else "Compact",
                                pre_swap_check=JobCheck(jd) if jd else None, recovery_only=a.recover_only,
                                log=lambda m: print(m, file=sys.stderr))
    res["status"] = _compaction_status(res)
    if jd:
        outcome = {k: res.get(k, 0) for k in ("reclaimed_bytes", "reusable_bytes", "rounds", "bytes_before", "bytes_after")}
        outcome.update({k: bool(res.get(k)) for k in ("failed", "aborted", "busy", "recovered")})
        jobrun.write(jd / "outcome.json", {**outcome, "status": res["status"], "reason": _outcome_reason(res)})
    print(json.dumps(res, indent=2))
    if res.get("failed"):
        if res.get("reason"):
            print(f"ERROR: Compaction failed: {res['reason']}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
