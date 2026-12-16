"""What compaction must never remove: the relevance rules for raw text and auth events, the anomalous hours
and windows, and the per-group keep rule shared by pruning and its proof snapshot."""
from __future__ import annotations

import ipaddress
import json
import re
import sqlite3
import zlib
from pathlib import Path

from voyager.storage_compact.common import MAX_KIND_EX_PER_SIG

HOUR = 3600
AUTH_RAW_SAMPLES = 3             # routine internal successful logon raw proof samples per tuple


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


def _auth_first_pass(con: sqlite3.Connection, block_ids: list[int], *, check=None) -> tuple[dict, dict]:
    first_fail_t: dict[str, float | None] = {}
    last_pos: dict[tuple, tuple[int, int]] = {}
    for bid in block_ids:
        if check:
            check()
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


def _kind_keeps(rows, n: int, anom_hours: set[int], anom_windows: list[tuple[float, float]]):
    """Yield (hr, raw, keep) for each (hr, event time, raw) example of one (run, tag, sig) group, in hour order (n
    examples). A group of at most MAX_KIND_EX_PER_SIG keeps everything; otherwise the spread examples, the first and
    last, the first example inside every anomalous window, the anomalous hours and every relevant raw event are kept.
    Pruning drops what this does not keep; the proof snapshot hashes what it keeps."""
    if n <= MAX_KIND_EX_PER_SIG:
        for hr, _t, raw in rows:
            yield hr, raw, True
        return
    keep_idx = _spread_indices(n, MAX_KIND_EX_PER_SIG)
    keep_idx.update((0, n - 1))
    claimed: set[int] = set()
    for i, (hr, ev_t, raw) in enumerate(rows):
        keep = i in keep_idx
        t_val = ev_t if ev_t is not None else hr
        for w, (t0, t1) in enumerate(anom_windows):
            if w not in claimed and t0 <= t_val <= t1 and epoch_hour(t0) <= hr <= t1:
                claimed.add(w)
                keep = True
        yield hr, raw, keep or hr in anom_hours or is_relevant_raw(raw or "")


def _auth_keep(e: dict, t, pos: tuple[int, int], anom_hours: set[int], first_fail_t: dict, last_pos: dict,
               seen_counts: dict, seen_acct_src: set) -> tuple[bool, tuple | None, tuple | None]:
    """Whether auth event `e` (time t, at (block id, line) `pos`) keeps its raw text, given the first pass
    (_auth_first_pass) and the running counters, which it updates. Also returns the tuple it counted and the
    (account, source) pair it added (None when it did neither), so a caller can take them back."""
    acct = str(e.get("account") or "").lower()
    src = str(e.get("src_ip") or e.get("src_host") or "").lower()
    tup = auth_tuple_key(e)
    keep = auth_always_keep_raw(e)
    if not keep and t is not None and epoch_hour(t) in anom_hours:
        keep = True
    if not keep and acct in first_fail_t:
        ft = first_fail_t[acct]
        if ft is None or t is None or t >= ft:
            keep = True
    added = None
    if (acct, src) not in seen_acct_src:
        seen_acct_src.add((acct, src))
        added = (acct, src)
        keep = True
    if not keep and last_pos.get(tup) == pos:
        keep = True
    counted = None
    cnt = seen_counts.get(tup, 0)
    if cnt < AUTH_RAW_SAMPLES:
        seen_counts[tup] = cnt + 1
        counted = tup
        keep = True
    return keep, counted, added
