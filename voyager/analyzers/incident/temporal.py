"""Temporal Evidence Model (Stage C): unified production evidence store and dual-projection causal engine.

ONE engine drives:
  - Report / workspace compromise chains (`workspace._compute_compromise_chains`),
  - Permissive canvas projection (retains all observations and `context`/`mention`/`change` links),
  - Constrained directed causal inference (traverses ONLY directed `enables` and explicitly scoped
    `precedes` edges; never `context`, `mention`, `change`, `same_entity`, unscoped co-occurrence, or
    reverse edges), and
  - Persisted `ev_*` SQLite tables (`ev_obs`, `ev_obs_occ`, `ev_alias`, `ev_link`, `ev_hypothesis`) in
    `entities/mapper.db` (DDL/writes on analysis write paths ONLY; zero DDL on read/render paths).

Core invariants:
  - Time kinds: `point`, `recurring` (per-occurrence times in `ev_obs_occ`, never collapsed `[min, max]`),
    `valid_interval` (bounded validity with TTL / revocation), and `unknown` (never orders causally).
  - Per-source clock uncertainty (`source_clock_skew_s`): same source has 0s skew; cross-source events
    whose uncertainty intervals overlap yield "order unclear (clocks overlap)", never "shown by the logs".
  - Real revocation / TTL bounds: password reset, account disable, lockout, and logoff events read
    generically through family canonical fields attach `revoked_at` to matching credentials/sessions so
    post-revocation use yields "credential was reset/expired before use".
  - Shared infrastructure without degree thresholds: a host/proxy bridges from account A to another
    account B ONLY when that host has a compromise or credential-access observation strictly before
    B's exposure or use (no `acct_deg > N` cap).
  - Scoped `precedes` only: `precedes` requires an explicit scope (`session`, `credential`, or
    compromised `host`); unscoped co-occurrence is `context`.
  - Provider/family-scoped process event IDs (never bare ambiguous IDs such as "1").
  - Distinct transport success (`transport_success`) vs. observed effect (`effect`).
  - Mixed `sent`/`ran` steps split into separate observations.
  - Exact earliest-arrival search with no hop, frontier, or score cutoffs (and plain-words reporting
    "chain search was not finished" if explicitly interrupted).
"""
from __future__ import annotations

import bisect
import hashlib
import heapq
import json
import re
import sqlite3
import zlib
from functools import lru_cache
from pathlib import Path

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
"""

OUTCOME_EFFECT = "effect"
OUTCOME_TRANSPORT_SUCCESS = "transport_success"
OUTCOME_ATTEMPT_SENT = "attempt_sent"
OUTCOME_FAILED = "failed"
OUTCOME_INFO = "info"
OUTCOME_UNKNOWN = "unknown"

INFERENCE_EDGE_KINDS = frozenset({"enables", "precedes"})
NON_CAUSAL_EDGE_KINDS = frozenset({"context", "mention", "change", "same_entity"})
NON_ENABLING_OUTCOMES = frozenset({OUTCOME_TRANSPORT_SUCCESS, OUTCOME_ATTEMPT_SENT, OUTCOME_FAILED})
VALID_PRECEDES_SCOPES = frozenset({"session", "credential", "host"})

# Default per-source clock uncertainty (seconds) when comparing timestamps across two DIFFERENT log sources.
# Two different sources each have ±30s uncertainty -> combined ±60s overlap band yields "order unclear (clocks overlap)".
DEFAULT_SOURCE_CLOCK_SKEW_S = 30.0

STATUS_TEXT = {
    "anchor": "starting point",
    "confirmed": "shown by the logs",
    "plausible": "possible",
    "used_after_reset": "the account was used after its password was reset",
    "ambiguous": "order unclear (clocks overlap)",
    "impossible_before": "not possible: happened before",
    "impossible_revoked": "credential was reset/expired before use",
    "unlinked": "not linked",
    "independent": "independent activity",
    "search_incomplete": "chain search was not finished",
}

# Scoped (provider_family, event_id) pairs that record genuine host process/audit creation effects.
# Bare event IDs (especially "1") are NEVER accepted without a matching provider/family.
_SCOPED_PROCESS_EVENT_IDS = frozenset({
    ("sysmon", "1"),
    ("windows_security", "4688"),
    ("windows_security", "4697"),
    ("windows_security", "4698"),
    ("windows_security", "4720"),
    ("windows_security", "4728"),
    ("windows_system", "7045"),
    ("powershell", "4104"),
})

# Scoped (provider_family, event_id) pairs for password invalidation, temporary account blocks,
# reactivations, and token/session-only endings.
_SCOPED_REVOCATION_EVENT_IDS = {
    ("windows_security", "4723"): "password_change",
    ("windows_security", "4724"): "password_reset",
    ("windows_security", "4725"): "account_disabled",
    ("windows_security", "4726"): "account_deleted",
    ("windows_security", "4740"): "account_lockout",
    ("windows_security", "4634"): "logoff",
    ("windows_security", "4647"): "logoff",
}
_SCOPED_REACTIVATION_EVENT_IDS = {
    ("windows_security", "4722"): "account_enabled",
    ("windows_security", "4767"): "account_unlocked",
}

_PASSWORD_RESET_KINDS = frozenset({"password_reset", "password_change"})
_PASSWORD_INVALIDATING_KINDS = frozenset({"password_reset", "password_change", "account_deleted"})
_TEMP_BLOCK_KINDS = frozenset({"account_lockout", "account_disabled"})
_REACTIVATION_KINDS = frozenset({"account_unlocked", "account_enabled"})
_TOKEN_SESSION_REV_KINDS = frozenset({"token_revoked", "token_expired", "session_revoked", "session_expired", "logoff"})
_LOGON_KINDS = frozenset({"logon", "compromise_logon", "kerberos"})

# Fast C-level substring precheck tokens used while streaming anom_hit / sample_ev / hits.
# Zero list buffering; a single transient lowercased string per row is freed each iteration.
_REV_PRECHECK_TOKENS = (
    "4722", "4723", "4724", "4725", "4726", "4740", "4767", "4634", "4647",
    "reset", "disable", "enable", "unlock", "lockout", "locked", "logoff", "logout",
    "revoke", "expire", "password_change", "password change", "account_delete", "account delete",
)


def _has_rev_token(raw_s: str) -> bool:
    low = raw_s.lower()
    for tok in _REV_PRECHECK_TOKENS:
        if tok in low:
            return True
    return False

_REVOCATION_ACTION_RE = re.compile(
    r"(?:password[_\s-]*(?:reset|change|changed)|reset[_\s-]*password|"
    r"account[_\s-]*(?:disabled|enabled|reenabled|re-enabled|unlocked|locked|lockout|deleted)|"
    r"session[_\s-]*(?:ended|revoked?|expired)|token[_\s-]*(?:revoked?|expired)|"
    r"\b(?:unlocked?|re-?enabled?|lockout|locked\s+out|disabled|revoked?|expired|logoff|logout)\b)",
    re.I,
)

_HOST_PROCESS_RULES = frozenset({
    "unix.sudo", "unix.revshell", "unix.tmpexec",
    "ps.encoded", "ps.cradle", "ps.evasion", "ps.lateral", "ps.persistence",
    "win.webshell", "win.task", "win.service", "win.account", "win.group",
})
_HOST_COMPROMISE_RULES = frozenset({
    "web.sqli", "web.injection", "web.shell", "net.access", "net.execution",
    "win.kerb.delegation", "kerb.delegation", "kerb.hash_dump",
    "leak.secret", "leak.key", "leak.kerb_hash", "net.creds",
}) | _HOST_PROCESS_RULES
_PROCESS_CATS = frozenset({"process", "proc_create", "process_creation", "auditd_execve"})
_NEGATIVE_OUTCOMES = frozenset({"fail", "failure", "failed", "denied", "blocked", "error", "locked"})
_LOGON_ANALYSER_RULES = frozenset({"auth.valid", "auth.guessing", "auth.external_ip"})

_COMPROMISE_KINDS = frozenset({
    "compromise", "compromise_logon", "execution", "exploit", "access", "cred_access", "cred_exposed",
})


def _normalize_provider_family(provider_or_family: str | None) -> str:
    raw = str(provider_or_family or "").strip().lower()
    if not raw:
        return ""
    if "sysmon" in raw:
        return "sysmon"
    if "powershell" in raw or raw in ("ps", "win_ps"):
        return "powershell"
    if any(tok in raw for tok in ("security-auditing", "windows_security", "win_sec", "win · sec", "wineventlog:security")):
        return "windows_security"
    if any(tok in raw for tok in ("windows_system", "service control manager", "wineventlog:system", "win_sys")):
        return "windows_system"
    if raw in ("win", "windows", "xmlwineventlog"):
        return "windows_security"
    return raw


def is_process_event(provider_or_family: str | None, event_id: str | int | None) -> bool:
    """Return True iff `(provider_or_family, event_id)` is a known host process/audit creation event.
    Bare event IDs (like '1') with missing or unrelated providers always return False."""
    eid = str(event_id or "").strip()
    if not eid:
        return False
    fam = _normalize_provider_family(provider_or_family)
    if not fam:
        return False
    if (fam, eid) in _SCOPED_PROCESS_EVENT_IDS:
        return True
    if fam == "windows_security" and ("windows_system", eid) in _SCOPED_PROCESS_EVENT_IDS:
        return True
    return False


def revocation_kind_from_fields(family_or_provider: str | None, fields: dict | None) -> str:
    """Detect password reset/change, account delete/disable/lockout/enable/unlock, or token/session
    revoke/expiry generically from canonical family fields. Returns a typed kind string or ''."""
    if not isinstance(fields, dict):
        return ""
    fam = _normalize_provider_family(family_or_provider or fields.get("channel") or fields.get("provider"))
    eid = str(fields.get("event_id") or "").strip()
    if fam and eid:
        if (fam, eid) in _SCOPED_REACTIVATION_EVENT_IDS:
            return _SCOPED_REACTIVATION_EVENT_IDS[(fam, eid)]
        if (fam, eid) in _SCOPED_REVOCATION_EVENT_IDS:
            return _SCOPED_REVOCATION_EVENT_IDS[(fam, eid)]
    for k in ("action", "operation", "event_type", "result", "outcome", "status", "meaning"):
        val = str(fields.get(k) or "").strip()
        if not val:
            continue
        low = val.lower()
        # Reactivations MUST be checked before disable/lock so "unlocked"/"reenabled" never misclassify!
        if "unlock" in low:
            return "account_unlocked"
        if re.search(r"\b(?:re-?enabled?|account[_\s-]*enabled|enable[_\s-]*account)\b", low):
            return "account_enabled"
        if low in ("locked", "account locked out", "account_lockout", "lockout"):
            return "account_lockout"
        if low in ("logoff", "logout", "session_ended", "session ended"):
            return "logoff"
        if low in ("token expired", "token_expired"):
            return "token_expired"
        if low in ("token revoked", "token_revoked"):
            return "token_revoked"
        if low in ("session expired", "session_expired"):
            return "session_expired"
        if low in ("session revoked", "session_revoked"):
            return "session_revoked"
        if _REVOCATION_ACTION_RE.search(val):
            if ("password" in low or "passwd" in low) and ("reset" in low or "change" in low):
                return "password_change" if "change" in low and "reset" not in low else "password_reset"
            if "reset_password" in low or "reset password" in low:
                return "password_reset"
            if "account" in low and "delete" in low:
                return "account_deleted"
            if "disable" in low:
                return "account_disabled"
            if "lock" in low:
                return "account_lockout"
            if "logoff" in low or "logout" in low or ("session" in low and "end" in low):
                return "logoff"
            if "session" in low:
                return "session_expired" if "expir" in low else "session_revoked"
            # Generic token/session revoke or expiry — NEVER invalidates a password!
            return "token_expired" if "expir" in low else "token_revoked"
    return ""


def source_clock_skew_s(source: str | None, overrides: dict[str, float] | None = None) -> float:
    """Per-source clock error in seconds for cross-source temporal comparisons."""
    s = str(source or "").strip()
    if not s:
        return DEFAULT_SOURCE_CLOCK_SKEW_S
    if overrides:
        if s in overrides:
            return max(0.0, float(overrides[s]))
        low = s.lower()
        if low in overrides:
            return max(0.0, float(overrides[low]))
    return DEFAULT_SOURCE_CLOCK_SKEW_S


def _seen_channel(where: str | None) -> str:
    w = str(where or "").strip()
    if w == "run as a process":
        return "ran"
    if w.startswith(("in ", "outside the URL")):
        return "sent"
    return "log"


def _pattern_span(pats: list[dict], fallback_t0, fallback_t1):
    ts = []
    occs = []
    for g in pats:
        for it in (g.get("items") or ()):
            if isinstance(it, (list, tuple)) and len(it) >= 3 and it[2] is not None:
                t_val = float(it[2])
                cnt = int(it[1]) if len(it) >= 2 and it[1] is not None else 1
                ts.append(t_val)
                occs.append((t_val, t_val, max(1, cnt)))
    if ts:
        return min(ts), max(ts), occs
    t0 = float(fallback_t0) if fallback_t0 is not None else None
    t1 = float(fallback_t1) if fallback_t1 is not None else t0
    if t0 is not None:
        occs.append((t0, t1 if t1 is not None else t0, 1))
    return t0, t1, occs


def observations_from_step(step: dict) -> list[dict]:
    """Convert an incident step into one or more typed observations.
    A step carrying mixed `sent` (request-injected) and `ran` (run as a process) evidence yields
    separate observations so `ran` can verify/enable while `sent` never does."""
    if not isinstance(step, dict):
        return []
    f = step.get("f") or {}
    base_id = str(f.get("id") or step.get("n") or "step")
    rule = str(f.get("rule") or "").strip().lower()
    src = str(f.get("source") or "")
    t0 = f.get("t0")
    t1 = f.get("t1") if f.get("t1") is not None else t0
    hosts = list(step.get("hosts") or f.get("hosts") or ())
    accounts = list(f.get("accounts") or ())
    ips = list(f.get("addresses") or f.get("source_ips") or ())
    ents = step.get("ents")
    items = ents.keys() if isinstance(ents, dict) else (ents or ())
    for it in items:
        if isinstance(it, (list, tuple)) and len(it) >= 2:
            tl = str(it[0]).lower()
            if tl in ("account", "user") and str(it[1]) not in accounts:
                accounts.append(str(it[1]))
            elif tl == "ip" and str(it[1]) not in ips:
                ips.append(str(it[1]))
            elif tl in ("host", "domain", "site") and str(it[1]) not in hosts:
                hosts.append(str(it[1]))
    subj_typ = "account" if accounts else ("ip" if ips else ("host" if hosts else ""))
    subj_val = accounts[0] if accounts else (ips[0] if ips else (hosts[0] if hosts else ""))
    tgt_typ = "host" if hosts else ("account" if accounts else "")
    tgt_val = hosts[0] if hosts else (accounts[0] if accounts else "")
    sess = str(f.get("session_id") or f.get("logon_id") or f.get("subject_logon_id") or "")
    skew = float(f["clock_skew_s"]) if f.get("clock_skew_s") is not None else source_clock_skew_s(src)

    pats = list(step.get("patterns") or ())
    if pats:
        by_ch: dict[str, list[dict]] = {}
        for g in pats:
            ch = _seen_channel(g.get("where"))
            by_ch.setdefault(ch, []).append(g)
        out = []
        for ch in ("ran", "sent", "log"):
            grp = by_ch.get(ch)
            if not grp:
                continue
            pt0, pt1, occs = _pattern_span(grp, t0, t1)
            outcome = OUTCOME_EFFECT if ch == "ran" else (OUTCOME_ATTEMPT_SENT if ch == "sent" else OUTCOME_INFO)
            out.append({
                "obs_id": f"{base_id}:{ch}" if len(by_ch) > 1 else base_id,
                "kind": "execution" if ch == "ran" else ("attempt" if ch == "sent" else "log"),
                "seen": ch,
                "subject_typ": subj_typ,
                "subject_val": subj_val,
                "target_typ": tgt_typ,
                "target_val": tgt_val,
                "source": src,
                "time_kind": "point" if pt0 is not None else "unknown",
                "t0": pt0,
                "t1": pt1,
                "occurrences": occs,
                "clock_skew_s": skew,
                "session_id": sess,
                "outcome": outcome,
                "summary": str(f.get("title") or rule or "step"),
                "step": step,
            })
        return out

    raw_out = str(f.get("outcome") or "").strip().lower()
    cat = str(f.get("cat") or "").strip().lower()
    prov = f.get("provider") or f.get("family") or ""
    eid = f.get("event_id")
    if not prov and src:
        low_s = src.lower()
        if "sysmon" in low_s:
            prov = "sysmon"
        elif "powershell" in low_s:
            prov = "powershell"
        elif "win · sec" in low_s or "xmlwineventlog:security" in low_s:
            prov = "windows_security"
        elif "win · sys" in low_s or "xmlwineventlog:system" in low_s:
            prov = "windows_system"

    rev_k = revocation_kind_from_fields(prov, f)
    seen = ""
    obs_kind = str(step.get("phase") or cat or "observation")
    if rev_k in _REACTIVATION_KINDS:
        outcome = OUTCOME_EFFECT
        obs_kind = "reactivation"
    elif rev_k and not (int(f.get("ok") or 0) > 0):
        outcome = OUTCOME_EFFECT
        obs_kind = "revocation"
    elif raw_out in _NEGATIVE_OUTCOMES:
        outcome = OUTCOME_FAILED
    elif str(f.get("seen") or "").strip().lower() == "ran":
        outcome = OUTCOME_EFFECT
        seen = "ran"
        obs_kind = "execution"
    elif is_process_event(prov, eid) or cat in _PROCESS_CATS or rule in _HOST_PROCESS_RULES:
        outcome = OUTCOME_EFFECT
        seen = "ran"
        obs_kind = "execution"
    elif (cat == "logon" or step.get("phase") == "valid") and (
        int(f.get("ok") or 0) > 0 or bool(f.get("after_lock")) or raw_out == "success"
    ):
        outcome = OUTCOME_EFFECT
        obs_kind = "compromise_logon" if bool(f.get("after_lock")) else "logon"
    elif raw_out in ("success", OUTCOME_EFFECT):
        outcome = OUTCOME_EFFECT
    else:
        st_code = 0
        try:
            st_code = int(f.get("status") or 0)
        except (TypeError, ValueError):
            st_code = 0
        if 200 <= st_code < 300:
            outcome = OUTCOME_TRANSPORT_SUCCESS
        elif rule in _HOST_COMPROMISE_RULES and str(f.get("sev") or "").lower() == "high":
            outcome = OUTCOME_EFFECT
            if rule in ("web.sqli", "web.injection", "web.shell", "net.access"):
                obs_kind = "exploit"
            elif rule in ("kerb.hash_dump", "ps.creds"):
                obs_kind = "cred_access"
            elif rule in ("leak.secret", "leak.key", "leak.kerb_hash", "net.creds"):
                obs_kind = "cred_exposed"
        else:
            outcome = OUTCOME_INFO

    ft0 = float(t0) if t0 is not None else None
    ft1 = float(t1) if t1 is not None else ft0
    return [{
        "obs_id": base_id,
        "kind": obs_kind,
        "seen": seen,
        "revocation_kind": rev_k,
        "subject_typ": subj_typ,
        "subject_val": subj_val,
        "target_typ": tgt_typ,
        "target_val": tgt_val,
        "source": src,
        "time_kind": "point" if ft0 is not None else "unknown",
        "t0": ft0,
        "t1": ft1,
        "occurrences": [(ft0, ft1, 1)] if ft0 is not None else [],
        "clock_skew_s": skew,
        "session_id": sess,
        "outcome": outcome,
        "summary": str(f.get("title") or rule or "step"),
        "step": step,
    }]


def _stable_obs_id(prefix: str, *parts) -> str:
    """Deterministic, order-independent observation ID derived strictly from scoped content & proof lineage
    (never from enumerate ordinals, so inserting/reordering unrelated observations never shifts IDs)."""
    raw = "|".join(str(p or "").strip().lower() for p in parts)
    digest = hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]
    return f"{prefix}:{digest}"


def compact_occurrences(timestamps, bucket_s: float = 60.0) -> list[tuple[float, float, int]]:
    """Compact raw timestamps into sorted fixed-boundary (non-chaining) `(t_start, t_end, count)` buckets.
    Never chains adjacent windows: events every 59s over an hour stay as discrete <60s buckets,
    never collapsing into one continuous hour-long span."""
    pts = []
    for item in (timestamps or ()):
        if isinstance(item, (list, tuple)):
            if len(item) >= 3 and item[0] is not None:
                t0 = float(item[0])
                t1 = float(item[1]) if item[1] is not None else t0
                cnt = max(1, int(item[2]))
                pts.append((t0, max(t0, t1), cnt))
            elif len(item) >= 1 and item[0] is not None:
                t0 = float(item[0])
                pts.append((t0, t0, 1))
        elif item is not None:
            t0 = float(item)
            pts.append((t0, t0, 1))
    if not pts:
        return []
    if bucket_s <= 0:
        by_exact: dict[float, int] = {}
        for t0, _t1, n in pts:
            by_exact[t0] = by_exact.get(t0, 0) + n
        return [(t, t, cnt) for t, cnt in sorted(by_exact.items())]
    buckets: dict[int, list] = {}
    for t0, t1, n in pts:
        bid = int(t0 // bucket_s)
        cur = buckets.get(bid)
        if cur is None:
            buckets[bid] = [t0, t1, n]
        else:
            if t0 < cur[0]:
                cur[0] = t0
            if t1 > cur[1]:
                cur[1] = t1
            cur[2] += n
    return [(b[0], b[1], b[2]) for b in sorted(buckets.values(), key=lambda x: (x[0], x[1]))]


_LOCAL_DOMAIN_MARKERS = frozenset({".", "local", "localhost", "localmachine", "builtin"})
_LOCAL_BARE_ACCTS = frozenset({"administrator", "root", "localadmin"})
_IGNORED_DOMAINS = frozenset({"-", "", "nt authority"})
_IGNORED_ACCTS = frozenset({
    "-", "", "not named", "anonymous logon", "system", "local service", "network service",
})


def _bare_acct(val: str | None) -> str:
    s = str(val or "").strip().lower()
    if s.startswith("local:") and "\\" in s:
        return s.rsplit("\\", 1)[-1]
    if "\\" in s:
        s = s.rsplit("\\", 1)[-1]
    if "@" in s:
        s = s.split("@", 1)[0]
    return s


def _host_short(val: str | None) -> str:
    s = str(val or "").strip().lower()
    if not s or s in ("-", "(unknown host)", "—"):
        return ""
    if ":" in s and not s.startswith("["):
        h, maybe_port = s.rsplit(":", 1)
        if maybe_port.isdigit():
            s = h
    return s.split(".", 1)[0]


def _parse_account_parts(raw_acct: str | None, domain: str | None = "") -> tuple[str, str, bool]:
    """Return `(bare_or_local, dom_raw, is_already_local_canon)`."""
    s = str(raw_acct or "").strip().lower()
    if not s or s in _IGNORED_ACCTS:
        return "", "", False
    if s.startswith("local:") and "\\" in s:
        return s, "", True
    dom = ""
    bare = s
    if "\\" in s:
        dom, bare = s.split("\\", 1)
    elif "@" in s:
        bare, dom = s.split("@", 1)
    bare = bare.strip()
    dom = dom.strip()
    if not dom and domain:
        d = str(domain).strip().lower()
        if d not in _IGNORED_DOMAINS:
            dom = d
    if not bare or bare in _IGNORED_ACCTS:
        return "", "", False
    return bare, dom, False


class PrincipalResolver:
    """Evidence-backed account identity resolver.

    Invariants:
      - `DOMAIN\\u` and `u@domain` join ONLY when domain/realm match (and never across distinct domains).
      - Accounts carrying the same non-empty SID join to one canonical principal.
      - Explicit alias mappings are honoured.
      - Local accounts (domain equals host/computer short name, `.`/`local`/`builtin`, local-SAM context,
        or bare `administrator`/`root`/`localadmin` with a host) are scoped as `local:<host_short>\\<bare>`.
      - A bare username joins a qualified domain principal ONLY when that bare name is unambiguous in the
        investigation (seen with exactly one non-local domain and zero local hosts).
    """

    def __init__(self, explicit_aliases: list[tuple] | None = None):
        self.explicit_aliases: dict[str, str] = {}
        for row in (explicit_aliases or ()):
            if len(row) >= 4 and str(row[0]).strip().lower() in ("account", "user"):
                cv = str(row[1]).strip().lower()
                av = str(row[3]).strip().lower()
                if cv and av:
                    self.explicit_aliases[av] = cv
        self.known_host_shorts: set[str] = set()
        self.ad_domain_roots: set[str] = set()
        self.realms_by_root: dict[str, set[str]] = {}
        self.domains_for_bare: dict[str, set[str]] = {}
        self.locals_for_bare: dict[str, set[str]] = {}
        self.sid_members: dict[str, set[str]] = {}
        self.sid_canonical: dict[str, str] = {}
        self.sid_canonical_by_member: dict[str, str] = {}
        self.bare_unambiguous: dict[str, str] = {}
        # one entry per distinct input, in first-seen order: every answer is a set or first-seen choice over them, so
        # repeating an input (one per event) changes nothing and used to hold a parsed copy per event
        self._records: dict[tuple[str, str, str, str, str, bool, str], None] = {}
        self._seen: set[tuple] = set()
        self._resolved: dict[tuple, str] = {}
        self._finalized = False

    def register_host(self, host: str | None):
        hs = _host_short(host)
        if hs:
            self.known_host_shorts.add(hs)

    def observe(
        self,
        raw_acct: str | None,
        *,
        domain: str | None = "",
        host: str | None = "",
        sid: str | None = "",
        is_local_sam: bool = False,
        scope: str = "",
    ):
        key = (raw_acct, domain, host, sid, is_local_sam, scope)
        if key in self._seen:
            return
        self._seen.add(key)
        self._finalized = False
        hs = _host_short(host)
        if hs:
            self.known_host_shorts.add(hs)
        bare, dom, already_local = _parse_account_parts(raw_acct, domain)
        if not bare:
            return
        raw_low = str(raw_acct or "").strip().lower()
        sid_l = str(sid or "").strip().lower()
        if sid_l in ("-", "s-1-0-0", "null sid"):
            sid_l = ""
        if not already_local and dom and dom not in _LOCAL_DOMAIN_MARKERS:
            dom_root = dom.split(".", 1)[0]
            if "." in dom:
                self.realms_by_root.setdefault(dom_root, set()).add(dom)
            if (hs and dom_root != hs) or ("." in dom and not (hs and dom_root == hs)):
                self.ad_domain_roots.add(dom_root)
        self._records[(raw_low, bare, dom, hs, sid_l, bool(is_local_sam), scope)] = None

    def _preliminary_canon(self, raw_low: str, bare: str, dom: str, hs: str, is_local_sam: bool) -> tuple[str, bool, str]:
        """Return `(prelim_canon, is_local, loc_host)`."""
        if raw_low in self.explicit_aliases:
            return self.explicit_aliases[raw_low], False, ""
        if bare.startswith("local:") and "\\" in bare:
            loc_h = bare[len("local:"):].split("\\", 1)[0]
            return bare, True, loc_h
        dom_root = dom.split(".", 1)[0] if dom else ""
        is_local = bool(
            is_local_sam
            or dom in _LOCAL_DOMAIN_MARKERS
            or (dom_root and hs and dom_root == hs)
            or (dom_root and dom_root in self.known_host_shorts and dom_root not in self.ad_domain_roots)
            or (not dom and bare in _LOCAL_BARE_ACCTS and hs)
        )
        if is_local:
            loc_host = hs or (dom_root if dom_root and dom_root not in _LOCAL_DOMAIN_MARKERS else "")
            canon = f"local:{loc_host}\\{bare}" if loc_host else f"local:{bare}"
            return canon, True, loc_host
        if dom:
            realms = self.realms_by_root.get(dom_root) or set()
            dom_key = dom if ("." in dom and len(realms) > 1) else dom_root
            return f"{dom_key}\\{bare}", False, ""
        return bare, False, ""

    def finalize(self):
        if self._finalized:
            return
        self._resolved.clear()
        self.domains_for_bare.clear()
        self.locals_for_bare.clear()
        self.sid_members.clear()
        self.sid_canonical.clear()
        self.sid_canonical_by_member.clear()
        self.bare_unambiguous.clear()

        for raw_low, bare, dom, hs, sid_l, is_local_sam, _scope in self._records:
            canon, is_local, loc_host = self._preliminary_canon(raw_low, bare, dom, hs, is_local_sam)
            b_name = _bare_acct(canon)
            if is_local:
                if loc_host and b_name:
                    self.locals_for_bare.setdefault(b_name, set()).add(loc_host)
            elif "\\" in canon and not canon.startswith("local:") and b_name:
                self.domains_for_bare.setdefault(b_name, set()).add(canon)
            if sid_l:
                self.sid_members.setdefault(sid_l, set()).add(canon)
                if raw_low and ("\\" in raw_low or "@" in raw_low or raw_low.startswith("local:")):
                    self.sid_members[sid_l].add(raw_low)

        for sid_l, members in self.sid_members.items():
            # Prefer qualified domain or local principal over bare spelling
            ordered = sorted(
                members,
                key=lambda m: (0 if ("\\" in m and not m.startswith("local:")) else (1 if m.startswith("local:") else 2), m),
            )
            chosen = ordered[0]
            self.sid_canonical[sid_l] = chosen
            # Item C: ONLY qualified spellings join via sid_canonical_by_member; bare names without a SID
            # MUST still obey is_unambiguous_bare (never bypass the ambiguity rule through one SID event!).
            for m in members:
                if "\\" in m or "@" in m or m.startswith("local:"):
                    self.sid_canonical_by_member[m] = chosen

        for bare, doms in self.domains_for_bare.items():
            if len(doms) == 1 and not self.locals_for_bare.get(bare):
                sole = next(iter(doms))
                self.bare_unambiguous[bare] = self.sid_canonical_by_member.get(sole, sole)

        self._finalized = True

    def is_unambiguous_bare(self, bare: str | None) -> bool:
        self.finalize()
        b = _bare_acct(bare)
        if not b or b in _LOCAL_BARE_ACCTS:
            return False
        doms = self.domains_for_bare.get(b) or set()
        locs = self.locals_for_bare.get(b) or set()
        return len(doms) <= 1 and len(locs) == 0

    def resolve(
        self,
        raw_acct: str | None,
        *,
        domain: str | None = "",
        host: str | None = "",
        sid: str | None = "",
        is_local_sam: bool = False,
    ) -> str:
        self.finalize()
        key = (raw_acct, domain, host, sid, is_local_sam)
        got = self._resolved.get(key)
        if got is None:
            got = self._resolved[key] = self._resolve(raw_acct, domain, host, sid, is_local_sam)
        return got

    def _resolve(self, raw_acct, domain, host, sid, is_local_sam) -> str:
        raw_low = str(raw_acct or "").strip().lower()
        if not raw_low or raw_low in _IGNORED_ACCTS:
            return ""
        if raw_low in self.explicit_aliases:
            return self.explicit_aliases[raw_low]
        sid_l = str(sid or "").strip().lower()
        if sid_l and sid_l in self.sid_canonical:
            return self.sid_canonical[sid_l]
        bare, dom, already_local = _parse_account_parts(raw_acct, domain)
        if not bare:
            return ""
        if already_local:
            return self.sid_canonical_by_member.get(bare, bare)
        hs = _host_short(host)
        canon, is_local, _ = self._preliminary_canon(raw_low, bare, dom, hs, is_local_sam)
        if is_local:
            return self.sid_canonical_by_member.get(canon, canon)
        if "\\" in canon:
            return self.sid_canonical_by_member.get(canon, canon)
        if bare in self.bare_unambiguous:
            return self.bare_unambiguous[bare]
        return bare

    def context_free_aliases(self) -> list[tuple[str, str, str, str, str]]:
        """Emit evidence-backed, context-free `(canonical_typ, canonical_val, alias_typ, alias_val, scope)` rows.
        NEVER emits an ambiguous bare name or a host-stripped local account name."""
        self.finalize()
        out: set[tuple[str, str, str, str, str]] = set()
        # Track canonical targets per raw spelling so ambiguous spellings are never emitted globally
        spell_targets: dict[str, set[str]] = {}
        spell_scopes: dict[tuple[str, str], str] = {}
        for raw_low, bare, dom, hs, sid_l, is_local_sam, scope in self._records:
            canon = self.resolve(raw_low, domain=dom, host=hs, sid=sid_l, is_local_sam=is_local_sam)
            if not canon:
                continue
            # Never emit bare spelling of a local account as a global alias
            is_bare_spelling = ("\\" not in raw_low and "@" not in raw_low and not raw_low.startswith("local:"))
            if is_bare_spelling and (canon.startswith("local:") or bare not in self.bare_unambiguous):
                pass
            elif raw_low != canon:
                spell_targets.setdefault(raw_low, set()).add(canon)
                ev_sc = (
                    "sid" if sid_l and sid_l in self.sid_canonical
                    else ("local_sam" if canon.startswith("local:")
                          else ("unambiguous_bare" if is_bare_spelling else (scope or "domain_match")))
                )
                spell_scopes.setdefault((canon, raw_low), ev_sc)
            # Also record domain-matched form when domain came from a separate field (e.g. TargetDomainName)
            if dom and dom not in _LOCAL_DOMAIN_MARKERS and is_bare_spelling and not canon.startswith("local:"):
                dom_root = dom.split(".", 1)[0]
                qual = f"{dom_root}\\{bare}"
                if qual != canon:
                    spell_targets.setdefault(qual, set()).add(canon)
                    spell_scopes.setdefault((canon, qual), scope or "domain_match")
        # Emit unambiguous bare -> single domain principal even when bare wasn't seen alone yet
        for bare, sole in self.bare_unambiguous.items():
            if bare != sole and bare not in spell_targets:
                spell_targets.setdefault(bare, set()).add(sole)
                spell_scopes.setdefault((sole, bare), "unambiguous_bare")
        for alias_val, targets in spell_targets.items():
            if len(targets) == 1:
                canon = next(iter(targets))
                if alias_val != canon:
                    out.add(("account", canon, "account", alias_val, spell_scopes.get((canon, alias_val), "domain_match")))
        return sorted(out)


def auth_event_revocation_kind(e: dict, classify=None) -> str:
    """Classify an auth store event dict using the canonical revocation/reactivation rules."""
    res_l = str(e.get("result") or "").strip().lower()
    code_s = str(e.get("code") or "").strip()
    eid = code_s.split(" ", 1)[0] if code_s else ""
    ev_kind_l = str(e.get("kind") or "logon").strip().lower()
    st_name = str(e.get("sourcetype") or "auth").strip()
    return (classify or _auth_revocation)(st_name, eid, res_l, str(e.get("meaning") or ""), ev_kind_l)


def _cached_auth_revocation():
    cached = lru_cache(maxsize=2048)(_auth_revocation)

    def classify(*fields):
        return (cached if max(map(len, fields)) <= 128 else _auth_revocation)(*fields)

    return classify


def _auth_revocation(st_name, eid, result, meaning, kind):
    return revocation_kind_from_fields(
        "windows_security" if eid.isdigit() else st_name,
        {"event_id": eid, "result": result, "meaning": meaning, "action": kind},
    )


def classify_lockout_at(
    canon_p: str,
    t_ev: float,
    lockouts_by_principal: dict[str, list[float]],
    reacts_by_principal: dict[str, list[tuple[float, str, str]]],
) -> tuple[str, float | None, tuple[float, str, str] | None]:
    """Single canonical per-witness lockout-vs-reactivation classifier shared across Stage C,
    auth/report.analyse, and logons.after_failures:
      - 'normal':     no account_lockout strictly before `t_ev`
      - 'unlocked':   latest account_lockout < `t_ev` has an intervening reactivation in `[t_lk, t_ev]`
      - 'compromise': latest account_lockout < `t_ev` has NO reactivation in `[t_lk, t_ev]`
    """
    lks = lockouts_by_principal.get(canon_p)
    if not lks:
        return "normal", None, None
    idx = bisect.bisect_left(lks, t_ev)
    if idx <= 0:
        return "normal", None, None
    t_lk = lks[idx - 1]
    reacts = reacts_by_principal.get(canon_p)
    if reacts:
        intervening = [r for r in reacts if t_lk <= r[0] <= t_ev]
        if intervening:
            return "unlocked", t_lk, intervening[-1]
    return "compromise", t_lk, None


def build_auth_lockout_context(events) -> dict:
    """Build ONE PrincipalResolver + canonical lockout/reactivation tables over auth store events
    so `auth/report.analyse` and `logons.after_failures` use the exact same identity and unlock
    decision as `temporal.extract_production_evidence` (zero duplicate exact-string matching)."""
    collect = _AuthLockoutCollector()
    for e in events or ():
        collect.observe(e)
    return collect.finish()


class _AuthLockoutCollector:
    def __init__(self):
        self.resolver = PrincipalResolver()
        self.actions = []
        self.classify = _cached_auth_revocation()
        self.hosts = set()

    def observe(self, e):
        ident = _auth_identity(e)
        acct, dom, host, sid = ident
        if host and host not in self.hosts:
            self.hosts.add(host)
            self.resolver.register_host(host)
        if acct:
            self.resolver.observe(acct, domain=dom, host=host, sid=sid, scope=str(e.get("sourcetype") or "auth"))
        if e.get("t") is None:
            return
        if e.get("kind") == "logon" and str(e.get("result") or "").strip().lower() == "locked":
            rev_k = "account_lockout"
        else:
            rev_k = auth_event_revocation_kind(e, self.classify)
        if rev_k == "account_lockout" or rev_k in _REACTIVATION_KINDS:
            self.actions.append((ident, float(e["t"]), rev_k))

    def finish(self):
        resolver = self.resolver
        resolver.finalize()
        lockouts_by_principal: dict[str, list[float]] = {}
        reacts_by_principal: dict[str, list[tuple[float, str, str]]] = {}

        def resolve_event(e: dict) -> str:
            acct, dom, host, sid = _auth_identity(e)
            return resolver.resolve(acct, domain=dom, host=host, sid=sid)

        for (acct, dom, host, sid), ft, rev_k in self.actions:
            canon_p = resolver.resolve(acct, domain=dom, host=host, sid=sid)
            if not canon_p:
                continue
            if rev_k == "account_lockout":
                lockouts_by_principal.setdefault(canon_p, []).append(ft)
            else:
                reacts_by_principal.setdefault(canon_p, []).append((ft, rev_k, ""))
        self.actions.clear()
        for rows in lockouts_by_principal.values():
            rows.sort()
        for rows in reacts_by_principal.values():
            rows.sort(key=lambda x: x[0])
        return {
            "resolver": resolver,
            "resolve_event": resolve_event,
            "lockouts_by_principal": lockouts_by_principal,
            "reacts_by_principal": reacts_by_principal,
        }


def _auth_identity(e):
    return (str(e.get("account") or "").strip(), str(e.get("target") or e.get("domain") or "").strip(),
            str(e.get("target_host") or e.get("host") or "").strip(),
            str(e.get("sid") or e.get("target_sid") or e.get("subject_sid") or "").strip())


def _canon_ent_str(val: str, alias_map: dict[tuple[str, str], str]) -> str:
    raw = str(val or "").strip()
    if not raw:
        return ""
    if ":" in raw:
        typ, rest = raw.split(":", 1)
        t_low = typ.strip().lower()
        v_low = rest.strip().lower()
        v_low = alias_map.get((t_low, v_low), v_low)
        return f"{t_low}:{v_low}"
    return raw.lower()


def _canon_val(typ: str | None, val: str | None, alias_map: dict[tuple[str, str], str]) -> str:
    t_low = str(typ or "").strip().lower()
    v_low = str(val or "").strip().lower()
    if not v_low:
        return ""
    return alias_map.get((t_low, v_low), v_low)


def _obs_host_context(obs: dict) -> str:
    h = str(obs.get("host") or "").strip()
    if h:
        return h
    if str(obs.get("target_typ") or "").strip().lower() in ("host", "domain", "site"):
        v = str(obs.get("target_val") or "").strip()
        if v:
            return v
    if str(obs.get("subject_typ") or "").strip().lower() in ("host", "domain", "site"):
        v = str(obs.get("subject_val") or "").strip()
        if v:
            return v
    return ""


def _obs_accounts(
    obs: dict,
    alias_map: dict[tuple[str, str], str],
    resolver: PrincipalResolver | None = None,
) -> set[str]:
    out = set()
    host_ctx = _obs_host_context(obs)
    dom_ctx = str(obs.get("domain") or "").strip()
    is_loc = bool(obs.get("is_local_sam"))
    if str(obs.get("subject_typ") or "").strip().lower() in ("account", "user"):
        raw_v = obs.get("subject_val")
        sid_v = str(obs.get("subject_sid") or obs.get("sid") or "").strip()
        v = (
            resolver.resolve(raw_v, domain=dom_ctx, host=host_ctx, sid=sid_v, is_local_sam=is_loc)
            if resolver is not None else _canon_val("account", raw_v, alias_map)
        )
        if v:
            out.add(v)
    if str(obs.get("target_typ") or "").strip().lower() in ("account", "user"):
        raw_v = obs.get("target_val")
        sid_v = str(obs.get("target_sid") or obs.get("sid") or "").strip()
        v = (
            resolver.resolve(raw_v, domain=dom_ctx, host=host_ctx, sid=sid_v, is_local_sam=is_loc)
            if resolver is not None else _canon_val("account", raw_v, alias_map)
        )
        if v:
            out.add(v)
    return out


def _obs_hosts(obs: dict, alias_map: dict[tuple[str, str], str]) -> set[str]:
    out = set()
    if str(obs.get("subject_typ") or "").strip().lower() in ("host", "domain", "site"):
        v = _canon_val("host", obs.get("subject_val"), alias_map)
        if v:
            out.add(v)
    if str(obs.get("target_typ") or "").strip().lower() in ("host", "domain", "site"):
        v = _canon_val("host", obs.get("target_val"), alias_map)
        if v:
            out.add(v)
    return out


def _obs_occurrences_with_proof(obs: dict) -> list[tuple[float, float, int, str]]:
    occs = obs.get("occurrences")
    if occs:
        out = []
        for it in occs:
            if isinstance(it, (list, tuple)) and len(it) >= 2 and it[0] is not None:
                t0 = float(it[0])
                t1 = float(it[1]) if it[1] is not None else t0
                cnt = int(it[2]) if len(it) >= 3 and it[2] is not None else 1
                pref = str(it[3]) if len(it) >= 4 and it[3] is not None else ""
                out.append((t0, max(t0, t1), max(1, cnt), pref))
            elif isinstance(it, (int, float)):
                out.append((float(it), float(it), 1, ""))
        if out:
            out.sort(key=lambda x: (x[0], x[1]))
            return out
    t0 = obs.get("t0")
    if t0 is None:
        return []
    ft0 = float(t0)
    ft1 = float(obs["t1"]) if obs.get("t1") is not None else ft0
    prefs = obs.get("proof_refs") or ()
    p0 = str(prefs[0]) if prefs else ""
    return [(ft0, max(ft0, ft1), 1, p0)]


def _obs_occurrences(obs: dict) -> list[tuple[float, float, int]]:
    return [(t0, t1, cnt) for t0, t1, cnt, _ in _obs_occurrences_with_proof(obs)]


def _pair_clock_skew(u: dict, v: dict) -> tuple[float, float, float]:
    """Return `(u_skew, v_skew, combined_skew)` for comparing observation `u` and `v`.
    Same non-empty source -> 0s skew (single clock domain). Cross-source uses each observation's
    explicit `clock_skew_s` (defaulting to DEFAULT_SOURCE_CLOCK_SKEW_S when omitted)."""
    u_src = str(u.get("source") or "").strip().lower()
    v_src = str(v.get("source") or "").strip().lower()
    if u_src and v_src and u_src == v_src and u.get("clock_skew_s") is None and v.get("clock_skew_s") is None:
        return 0.0, 0.0, 0.0
    if u_src and v_src and u_src == v_src:
        # Same clock domain unless a test explicitly supplied a non-default skew
        us = float(u.get("clock_skew_s") or 0.0)
        vs = float(v.get("clock_skew_s") or 0.0)
        if us == DEFAULT_SOURCE_CLOCK_SKEW_S and vs == DEFAULT_SOURCE_CLOCK_SKEW_S:
            return 0.0, 0.0, 0.0
    u_skew = max(0.0, float(u["clock_skew_s"])) if u.get("clock_skew_s") is not None else DEFAULT_SOURCE_CLOCK_SKEW_S
    v_skew = max(0.0, float(v["clock_skew_s"])) if v.get("clock_skew_s") is not None else DEFAULT_SOURCE_CLOCK_SKEW_S
    return u_skew, v_skew, u_skew + v_skew


def _is_successful_logon_obs(obs: dict) -> bool:
    k = str(obs.get("kind") or "").strip().lower()
    o = str(obs.get("outcome") or "").strip().lower()
    return k in _LOGON_KINDS and o in (OUTCOME_EFFECT, "success")


def _check_revocation_at(
    u: dict,
    v: dict,
    v_t0: float,
    u_skew: float,
    v_skew: float,
    rev_ctx: dict | None,
    *,
    u_arr_t: float | None = None,
) -> str:
    """Return '', 'revoked', or 'used_after_reset' for moving from `u` to `v` at `v_t0`.

    Rules:
      - Explicit TTL expiry (`time_kind == 'valid_interval'` and `u.t1`) -> 'revoked'.
      - Only password reset/change of the same canonical principal, or account deletion, invalidates
        an exposed password; a later successful logon of that same principal after password reset/change
        returns 'used_after_reset' ("the account was used after its password was reset").
      - Lockout and disable are temporary: they block use ONLY until a later unlock/enable OR until
        any later successful logon of that canonical principal.
      - Token/session revoke or expiry applies ONLY to a token/session credential, NEVER to a password.
    """
    u_tk = str(u.get("time_kind") or "").strip().lower()
    u_cred_kind = str(u.get("cred_kind") or "password").strip().lower()
    u_sess = str(u.get("session_id") or "").strip().lower()
    u_t0 = float(u["t0"]) if u.get("t0") is not None else None
    u_id = str(u.get("obs_id") or "")
    v_id = str(v.get("obs_id") or "")
    accts_by_obs = (rev_ctx or {}).get("accts_by_obs") or {}
    u_accts = accts_by_obs.get(u_id) or set()
    v_accts = accts_by_obs.get(v_id) or set()
    same_principal = bool(u_accts & v_accts)
    v_succ_logon = _is_successful_logon_obs(v)

    # 1. Explicit TTL expiry on valid_interval
    if u_tk == "valid_interval" and u.get("t1") is not None:
        if (v_t0 - v_skew) > (float(u["t1"]) + u_skew):
            return "revoked"

    # 2. Explicit scalar revoked_at on `u` (direct API or pre-resolved)
    if u.get("revoked_at") is not None:
        rev_t = float(u["revoked_at"])
        rk = str(u.get("revoked_kind") or "").strip().lower()
        if rk in _TOKEN_SESSION_REV_KINDS and u_cred_kind != "token":
            pass
        elif rk in _TEMP_BLOCK_KINDS:
            if (v_t0 - v_skew) > (rev_t + u_skew):
                lifted = False
                if rev_ctx and u_accts:
                    for acct in u_accts:
                        if any(rev_t <= tr <= v_t0 + v_skew for tr in rev_ctx["reactivations"].get(acct, ())):
                            lifted = True
                            break
                        if any(rev_t <= tok <= v_t0 + v_skew for tok in rev_ctx["succ_logons"].get(acct, ())):
                            lifted = True
                            break
                if not lifted and not (v_succ_logon and same_principal):
                    return "revoked"
        elif (v_t0 - v_skew) > (rev_t + u_skew):
            if rk in _PASSWORD_RESET_KINDS and v_succ_logon and same_principal:
                return "used_after_reset"
            return "revoked"

    # 3. Structured revocation / reactivation observations for the SAME canonical principal
    if not rev_ctx or not u_accts:
        return ""
    u_kind_l = str(u.get("kind") or "").strip().lower()
    if u_kind_l != "cred_exposed":
        # Non-cred_exposed observations (e.g. pre-reset logon / logon_source / execution) MUST NOT
        # causally bridge across a password reset or account deletion for a shared canonical principal!
        # Use the exact arrival time `u_arr_t` when traversing from a specific occurrence of a recurring obs.
        u_ref_t = float(u_arr_t) if u_arr_t is not None else u_t0
        if u_ref_t is None:
            return ""
        shared_accts = u_accts & v_accts
        if not shared_accts:
            return ""
        for acct in shared_accts:
            for t_del in rev_ctx["acct_deletes"].get(acct, ()):
                if t_del >= u_ref_t and (v_t0 - v_skew) > (t_del + u_skew):
                    return "revoked"
            for t_res in rev_ctx["pw_resets"].get(acct, ()):
                if t_res >= u_ref_t and (v_t0 - v_skew) > (t_res + u_skew):
                    return "revoked"
        return ""
    if u_t0 is None:
        return ""

    for acct in u_accts:
        # 3a. Account deletion invalidates password/credential permanently
        for t_del in rev_ctx["acct_deletes"].get(acct, ()):
            if t_del >= u_t0 and (v_t0 - v_skew) > (t_del + u_skew):
                return "revoked"

        # 3b. Password reset/change invalidates exposed password; later successful logon of same principal
        #     is surfaced explicitly as 'used_after_reset' (attacker persistence signal).
        if u_cred_kind != "token":
            for t_res in rev_ctx["pw_resets"].get(acct, ()):
                if t_res >= u_t0 and (v_t0 - v_skew) > (t_res + u_skew):
                    if v_succ_logon and acct in v_accts:
                        return "used_after_reset"
                    return "revoked"

            # 3c. Temporary lockout / disable blocks ONLY until unlock/enable OR any later successful logon
            for t_blk in rev_ctx["temp_blocks"].get(acct, ()):
                if t_blk >= u_t0 and (v_t0 - v_skew) > (t_blk + u_skew):
                    has_react = any(t_blk <= tr <= v_t0 + v_skew for tr in rev_ctx["reactivations"].get(acct, ()))
                    has_succ = any(t_blk <= tok <= v_t0 + v_skew for tok in rev_ctx["succ_logons"].get(acct, ()))
                    if not has_react and not has_succ:
                        return "revoked"
        else:
            # 3d. Token/session revoke or expiry applies ONLY to token/session credentials (never passwords)
            for t_tr, tr_sess in rev_ctx["token_revs"].get(acct, ()):
                if t_tr >= u_t0 and (v_t0 - v_skew) > (t_tr + u_skew):
                    if not u_sess or not tr_sess or u_sess == tr_sess:
                        return "revoked"

    return ""


def _eval_hop_time(
    u: dict,
    u_arr: float,
    v: dict,
    *,
    anchor_link: bool = False,
    rev_ctx: dict | None = None,
    witness_resolver=None,
) -> tuple[str, float | None]:
    """Evaluate forward temporal validity of moving from `u` (arrived at `u_arr`) to `v`.

    Strict witness invariant (Finding 3):
      - A hop may ONLY land on an ACTUAL observed witness timestamp at or after arrival (`u_arr`).
      - NEVER invents an arrival inside a span `(o0, o1)` where nothing was observed.
      - Revocation is ALWAYS checked at the exact landing witness timestamp `t_w` (not at an earlier `o0`).
      - Legacy first-last spans (`o0 < o1`) are NEVER treated as continuous access (evaluated ONLY at
        concrete observed endpoints `[o0, o1]`, or exact store witnesses via `witness_resolver` when `count > 2`).
    """
    u_skew, v_skew, comb_skew = (0.0, 0.0, 0.0) if anchor_link else _pair_clock_skew(u, v)

    v_kind = str(v.get("time_kind") or "point").strip().lower()
    if v_kind == "unknown" or (v.get("t0") is None and not v.get("occurrences")):
        return "ambiguous", None

    def _eval_witnesses(witness_times: list[float]) -> tuple[str, float | None, bool, bool, float | None, bool]:
        saw_ambig = False
        saw_uar = False
        uar_t: float | None = None
        saw_rev = False
        for t_w in witness_times:
            if t_w < u_arr - comb_skew:
                continue
            if comb_skew > 0 and t_w <= u_arr + comb_skew:
                saw_ambig = True
                continue
            rev_st = _check_revocation_at(u, v, t_w, u_skew, v_skew, rev_ctx, u_arr_t=u_arr)
            if rev_st == "used_after_reset":
                saw_uar = True
                if uar_t is None or t_w < uar_t:
                    uar_t = t_w
                continue
            if rev_st == "revoked":
                saw_rev = True
                continue
            return "ok", t_w, saw_ambig, saw_uar, uar_t, saw_rev
        return "", None, saw_ambig, saw_uar, uar_t, saw_rev

    if v_kind == "recurring":
        occs = _obs_occurrences(v)
        if not occs:
            return "ambiguous", None
        saw_ambig = False
        saw_used_after_reset = False
        uar_best_t: float | None = None
        saw_revoked = False
        saw_incomplete = False
        for o0, o1, cnt in occs:
            if o1 < u_arr - comb_skew:
                continue
            if o0 == o1:
                w_times = [o0]
            elif cnt > 2 and o0 < u_arr + comb_skew and witness_resolver is not None:
                resolved = witness_resolver(v, o0, o1)
                if isinstance(resolved, dict):
                    if resolved.get("incomplete"):
                        saw_incomplete = True
                        continue
                    r_ts = resolved.get("times") or ()
                    w_times = sorted(set(r_ts)) if r_ts else [o0, o1]
                else:
                    w_times = sorted(set(resolved)) if resolved else [o0, o1]
            else:
                # Concrete observed endpoints only — NEVER invent an unobserved interior point!
                w_times = [o0, o1]
            st_w, land_t, amb, uar, ut, rev = _eval_witnesses(w_times)
            if st_w == "ok":
                return "ok", land_t
            if amb:
                saw_ambig = True
            if uar:
                saw_used_after_reset = True
                if ut is not None and (uar_best_t is None or ut < uar_best_t):
                    uar_best_t = ut
            if rev:
                saw_revoked = True
        if saw_incomplete:
            return "incomplete", None
        if saw_used_after_reset:
            return "used_after_reset", uar_best_t if uar_best_t is not None else occs[-1][1]
        if saw_ambig:
            return "ambiguous", None
        if saw_revoked:
            return "revoked", None
        return "before", None

    v0 = float(v["t0"])
    v1 = float(v["t1"]) if v.get("t1") is not None else v0
    if v1 < v0:
        v1 = v0
    # Legacy first-last spans on `point` are also NEVER continuous access: only concrete endpoints `[v0, v1]`!
    w_pts = [v0] if v0 == v1 else [v0, v1]
    st_w, land_t, saw_ambig, saw_uar, uar_t, saw_rev = _eval_witnesses(w_pts)
    if st_w == "ok":
        return "ok", land_t
    if saw_uar:
        return "used_after_reset", uar_t if uar_t is not None else v1
    if saw_ambig:
        return "ambiguous", None
    if saw_rev:
        return "revoked", None
    return "before", None


def _link_scope(lk: dict, alias_map: dict[tuple[str, str], str]) -> tuple[str, str]:
    """Return `(scope_kind, canon_scope_val)` for a link (`session`, `credential`, `host`, or '')."""
    sk = str(lk.get("scope_kind") or "").strip().lower()
    sh = _canon_ent_str(lk.get("shared_entity") or lk.get("scope_val") or "", alias_map)
    if not sk and ":" in sh:
        pref = sh.split(":", 1)[0]
        if pref in ("session", "logon_id"):
            sk = "session"
        elif pref in ("credential", "cred", "account"):
            sk = "credential"
        elif pref in ("host", "domain", "site"):
            sk = "host"
    return sk, sh


def _first_obs_t(o: dict) -> float | None:
    """Earliest known occurrence timestamp for `o`, or None when time is unknown."""
    if str(o.get("time_kind") or "point").lower() == "unknown":
        return None
    occs = _obs_occurrences(o)
    if not occs:
        return None
    return float(occs[0][0])


def build_hop_context(
    observations: list[dict],
    *,
    aliases: list[tuple] | None = None,
    shared_infra: set[str] | tuple[str, ...] | list[str] = (),
    compromised_hosts: dict[str, float] | None = None,
    witness_resolver=None,
    hub_before_fn=None,
) -> dict:
    """Build the single shared eligibility context used by BOTH Stage C's path search and Stage D's
    chain grouping (`hop_status`)."""
    alias_rows: list[tuple[str, str, str, str, str]] = []
    alias_map: dict[tuple[str, str], str] = {}
    for row in (aliases or ()):
        if len(row) >= 4:
            ct, cv = str(row[0]).strip().lower(), str(row[1]).strip().lower()
            at, av = str(row[2]).strip().lower(), str(row[3]).strip().lower()
            sc = str(row[4]).strip() if len(row) >= 5 else ""
            if ct and cv and at and av:
                alias_rows.append((ct, cv, at, av, sc))
                alias_map[(at, av)] = cv

    obs_by_id: dict[str, dict] = {}
    for raw_o in (observations or ()):
        oid = str(raw_o.get("obs_id") or "").strip()
        if not oid:
            continue
        obs_by_id[oid] = dict(raw_o, obs_id=oid)

    resolver = PrincipalResolver(explicit_aliases=alias_rows)
    for o in obs_by_id.values():
        h_ctx = _obs_host_context(o)
        if h_ctx:
            resolver.register_host(h_ctx)
        dom_ctx = str(o.get("domain") or "").strip()
        is_loc = bool(o.get("is_local_sam"))
        if str(o.get("subject_typ") or "").strip().lower() in ("account", "user"):
            resolver.observe(
                o.get("subject_val"),
                domain=dom_ctx, host=h_ctx,
                sid=str(o.get("subject_sid") or o.get("sid") or ""),
                is_local_sam=is_loc, scope=str(o.get("source") or ""),
            )
        if str(o.get("target_typ") or "").strip().lower() in ("account", "user"):
            resolver.observe(
                o.get("target_val"),
                domain=dom_ctx, host=h_ctx,
                sid=str(o.get("target_sid") or o.get("sid") or ""),
                is_local_sam=is_loc, scope=str(o.get("source") or ""),
            )
    resolver.finalize()
    existing_alias_keys = {(a[0], a[1], a[2], a[3]) for a in alias_rows}
    for row in resolver.context_free_aliases():
        if (row[0], row[1], row[2], row[3]) not in existing_alias_keys:
            alias_rows.append(row)
            existing_alias_keys.add((row[0], row[1], row[2], row[3]))
        alias_map.setdefault((row[2], row[3]), row[1])

    shared_set = {_canon_ent_str(x, alias_map) for x in (shared_infra or ()) if x}
    shared_vals = {s.split(":", 1)[-1] if ":" in s else s for s in shared_set}
    accts_by_obs: dict[str, set[str]] = {oid: _obs_accounts(o, alias_map, resolver) for oid, o in obs_by_id.items()}
    rev_ctx = {
        "accts_by_obs": accts_by_obs,
        "pw_resets": {},       # canonical_principal -> [t, ...]
        "acct_deletes": {},    # canonical_principal -> [t, ...]
        "temp_blocks": {},     # canonical_principal -> [t, ...]
        "reactivations": {},   # canonical_principal -> [t, ...]
        "token_revs": {},      # canonical_principal -> [(t, session_id_low), ...]
        "succ_logons": {},     # canonical_principal -> [t, ...]
    }
    for oid, o in obs_by_id.items():
        k_l = str(o.get("kind") or "").strip().lower()
        accts = accts_by_obs.get(oid) or set()
        if not accts:
            continue
        if k_l in ("revocation", "reactivation") and o.get("t0") is not None:
            rt = float(o["t0"])
            rk = str(o.get("revocation_kind") or "").strip().lower()
            if not rk:
                rk = revocation_kind_from_fields(o.get("source"), {"action": o.get("summary") or ""})
            rsess = str(o.get("session_id") or "").strip().lower()
            for a in accts:
                if rk in _PASSWORD_RESET_KINDS:
                    rev_ctx["pw_resets"].setdefault(a, []).append(rt)
                elif rk == "account_deleted":
                    rev_ctx["acct_deletes"].setdefault(a, []).append(rt)
                elif rk in _TEMP_BLOCK_KINDS:
                    rev_ctx["temp_blocks"].setdefault(a, []).append(rt)
                elif rk in _REACTIVATION_KINDS or k_l == "reactivation":
                    rev_ctx["reactivations"].setdefault(a, []).append(rt)
                elif rk in _TOKEN_SESSION_REV_KINDS:
                    rev_ctx["token_revs"].setdefault(a, []).append((rt, rsess))
        elif _is_successful_logon_obs(o):
            occs = _obs_occurrences(o)
            for a in accts:
                lst = rev_ctx["succ_logons"].setdefault(a, [])
                for o0, o1, _ in occs:
                    lst.append(o0)
                    if o1 > o0:
                        lst.append(o1)

    comp_host_t: dict[str, float] = {}
    for hk, ht in (compromised_hosts or {}).items():
        if ht is not None:
            ch = _canon_val("host", hk.split(":", 1)[-1] if ":" in str(hk) else hk, alias_map)
            if ch:
                comp_host_t[ch] = min(comp_host_t[ch], float(ht)) if ch in comp_host_t else float(ht)
    for o in obs_by_id.values():
        k_l = str(o.get("kind") or "").strip().lower()
        o_out = str(o.get("outcome") or "").strip().lower()
        if k_l in _COMPROMISE_KINDS and o_out in (OUTCOME_EFFECT, "success") and o.get("t0") is not None:
            ot = float(o["t0"])
            for h in _obs_hosts(o, alias_map):
                if h not in comp_host_t or ot < comp_host_t[h]:
                    comp_host_t[h] = ot

    return {
        "obs_by_id": obs_by_id,
        "alias_rows": alias_rows,
        "alias_map": alias_map,
        "resolver": resolver,
        "accts_by_obs": accts_by_obs,
        "rev_ctx": rev_ctx,
        "shared_set": shared_set,
        "shared_vals": shared_vals,
        "comp_host_t": comp_host_t,
        "witness_resolver": witness_resolver,
        "hub_before_fn": hub_before_fn,
    }


def hop_gate_ok(
    u_obs: dict,
    v_obs: dict,
    link: dict,
    ctx: dict,
    *,
    u_arr_t: float | None = None,
    check_hub_time: bool = True,
) -> tuple[bool, str]:
    """Single shared structural + principal + session + hub gating decision for one directed hop."""
    ek = str(link.get("edge_kind") or "").strip().lower()
    if ek not in INFERENCE_EDGE_KINDS:
        return False, "gated_out"
    u_id = str(u_obs.get("obs_id") or "")
    v_id = str(v_obs.get("obs_id") or "")
    if not u_id or not v_id or u_id == v_id:
        return False, "gated_out"

    u_out = str(u_obs.get("outcome") or OUTCOME_INFO).strip().lower()
    if ek == "enables" and u_out in NON_ENABLING_OUTCOMES:
        return False, "gated_out"

    alias_map = ctx["alias_map"]
    accts_by_obs = ctx["accts_by_obs"]
    u_accts = accts_by_obs.get(u_id) or set()
    v_accts = accts_by_obs.get(v_id) or set()
    same_acct = bool(u_accts & v_accts)
    diff_acct = bool(u_accts and v_accts and not same_acct)
    u_sess = str(u_obs.get("session_id") or "").strip().lower()
    v_sess = str(v_obs.get("session_id") or "").strip().lower()
    same_sess = bool(u_sess and v_sess and u_sess == v_sess)
    diff_sess = bool(u_sess and v_sess and u_sess != v_sess)

    scope_kind, sh = _link_scope(link, alias_map)
    if ek == "precedes" and (scope_kind not in VALID_PRECEDES_SCOPES or not sh):
        return False, "gated_out"
    if diff_acct and not same_sess and scope_kind == "credential":
        return False, "gated_out"
    if diff_sess and not (ek == "enables" and same_acct):
        return False, "gated_out"

    sh_val = sh.split(":", 1)[-1] if ":" in sh else sh
    is_shared = bool(sh and (sh in ctx["shared_set"] or sh_val in ctx["shared_vals"]))
    u_t_ref = float(u_arr_t) if u_arr_t is not None else _first_obs_t(u_obs)
    if not is_shared and sh_val and ctx.get("hub_before_fn") is not None:
        if ctx["hub_before_fn"](sh_val, u_t_ref):
            is_shared = True

    if (is_shared and not (same_acct or same_sess)) or (diff_acct and not same_sess and scope_kind == "host"):
        t_comp = ctx["comp_host_t"].get(sh_val)
        if t_comp is None:
            return False, "gated_out"
        if check_hub_time:
            if u_t_ref is None:
                return False, "ambiguous"
            if t_comp > u_t_ref:
                return False, "before"

    return True, ""


def hop_status(
    u_obs: dict,
    v_obs: dict,
    link: dict,
    ctx: dict,
    *,
    u_arr_t: float | None = None,
) -> tuple[str, float | None]:
    """Single shared hop eligibility decision used by BOTH Stage C's Dijkstra path search and Stage D's
    chain grouping. Returns `(status, t_next)` where `status` is `"ok"` iff the hop is eligible, else
    `"gated_out"`, `"ambiguous"`, `"revoked"`, `"before"`, `"incomplete"`, or `"used_after_reset"`."""
    ok_g, rej_st = hop_gate_ok(u_obs, v_obs, link, ctx, u_arr_t=u_arr_t, check_hub_time=True)
    if not ok_g:
        return rej_st, None
    arr_t = float(u_arr_t) if u_arr_t is not None else _first_obs_t(u_obs)
    if arr_t is None:
        return "ambiguous", None
    return _eval_hop_time(
        u_obs,
        arr_t,
        v_obs,
        anchor_link=bool(link.get("anchor_entry")),
        rev_ctx=ctx["rev_ctx"],
        witness_resolver=ctx["witness_resolver"],
    )


def build_gated_adj(
    links: list[dict] | tuple[dict, ...],
    obs_by_id: dict[str, dict],
    ctx: dict,
    *,
    exclude_anchor: bool = False,
) -> dict[str, list[dict]]:
    """Build static-gated directed inference adjacency using the single shared `hop_gate_ok`."""
    gated_adj: dict[str, list[dict]] = {oid: [] for oid in obs_by_id}
    for lk in (links or ()):
        if exclude_anchor and lk.get("anchor_entry"):
            continue
        u_id = str(lk.get("from_obs") or "")
        v_id = str(lk.get("to_obs") or "")
        if not u_id or not v_id or u_id == v_id:
            continue
        if exclude_anchor and u_id.startswith("ANCHOR:"):
            continue
        u = obs_by_id.get(u_id)
        v = obs_by_id.get(v_id)
        if u is None or v is None:
            continue
        if exclude_anchor and str(u.get("kind") or "").lower() == "anchor":
            continue
        ok_g, _ = hop_gate_ok(u, v, lk, ctx, check_hub_time=False)
        if not ok_g:
            continue
        gated_adj[u_id].append(lk)
    return gated_adj


def reachable_from(
    starts: list[tuple[str, float]],
    gated_adj: dict[str, list[dict]],
    ctx: dict,
    *,
    same_origin_peers: dict[str, list[str]] | None = None,
    max_expansions: int | None = None,
) -> dict[str, float]:
    """Exact earliest-arrival time-respecting traversal using the single shared `hop_status`.

    Propagates `u_arr_t = t_next` at every hop so a recurring node reached at a later occurrence
    can NEVER jump backward through an earlier occurrence. Returns `{obs_id: earliest_arr_t}` for
    every observation reachable via a witnessed time-respecting path from `starts`.
    """
    obs_by_id = ctx["obs_by_id"]
    best_t: dict[str, float] = {}
    pq: list[tuple[float, str]] = []
    for s_id, s_t in (starts or ()):
        if not s_id or s_t is None or s_id not in obs_by_id:
            continue
        st_f = float(s_t)
        if st_f < best_t.get(s_id, float("inf")):
            best_t[s_id] = st_f
            heapq.heappush(pq, (st_f, s_id))

    expansions = 0
    while pq:
        arr_t, u_id = heapq.heappop(pq)
        if arr_t > best_t.get(u_id, float("inf")):
            continue
        if max_expansions is not None and expansions >= int(max_expansions):
            break
        expansions += 1
        u_obs = obs_by_id.get(u_id)
        if u_obs is None:
            continue
        # Co-origin observations represent the exact same underlying event (same canonical origin_id)
        if same_origin_peers:
            for sib_id in same_origin_peers.get(u_id, ()):
                if sib_id in obs_by_id and arr_t < best_t.get(sib_id, float("inf")):
                    best_t[sib_id] = arr_t
                    heapq.heappush(pq, (arr_t, sib_id))
        for lk in gated_adj.get(u_id, ()):
            if lk.get("anchor_entry"):
                continue
            v_id = str(lk.get("to_obs") or "")
            v_obs = obs_by_id.get(v_id)
            if v_obs is None:
                continue
            st_h, nxt_t = hop_status(u_obs, v_obs, lk, ctx, u_arr_t=arr_t)
            if st_h != "ok" or nxt_t is None:
                continue
            if nxt_t < best_t.get(v_id, float("inf")):
                best_t[v_id] = nxt_t
                heapq.heappush(pq, (nxt_t, v_id))
    return best_t


def build_temporal_model(
    anchor_id: str,
    observations: list[dict],
    links: list[dict] | None = None,
    aliases: list[tuple] | None = None,
    *,
    shared_infra: set[str] | tuple[str, ...] | list[str] = (),
    compromised_hosts: dict[str, float] | None = None,
    max_expansions: int | None = None,
    witness_resolver=None,
    unlocked_post_lockout: list[dict] | None = None,
) -> dict:
    """Build dual-projection temporal evidence model (canvas + strictly directed causal inference).

    Shared-infrastructure rule (NO degree threshold):
      - Any host/proxy switching from account A to a different account B requires a compromise or
        credential-access observation on that host at or before A's time (unless same canonical
        account or same non-empty session_id).
    Scoped `precedes` rule:
      - `precedes` links are traversed ONLY when explicitly scoped (`session`, `credential`, or
        compromised `host`); unscoped co-occurrence is treated as `context` (canvas only).
    """
    hop_ctx = build_hop_context(
        observations,
        aliases=aliases,
        shared_infra=shared_infra,
        compromised_hosts=compromised_hosts,
        witness_resolver=witness_resolver,
    )
    obs_by_id = hop_ctx["obs_by_id"]
    alias_rows = hop_ctx["alias_rows"]
    alias_map = hop_ctx["alias_map"]
    accts_by_obs = hop_ctx["accts_by_obs"]
    rev_ctx = hop_ctx["rev_ctx"]

    all_links = [dict(lk) for lk in (links or ()) if lk.get("from_obs") and lk.get("to_obs")]

    # Build gated directed inference adjacency using shared `build_gated_adj` / `hop_gate_ok`
    gated_adj = build_gated_adj(all_links, obs_by_id, hop_ctx, exclude_anchor=False)

    anchor = obs_by_id.get(str(anchor_id))
    hypotheses: dict[str, dict] = {}
    search_incomplete = False
    incomplete_reason = ""

    if anchor is None:
        return {
            "anchor_id": str(anchor_id),
            "observations": list(obs_by_id.values()),
            "aliases": alias_rows,
            "links": all_links,
            "canvas": {"observations": list(obs_by_id.values()), "links": all_links},
            "inference": {
                "anchor_id": str(anchor_id),
                "hypotheses": {},
                "paths": [],
                "search_incomplete": False,
                "incomplete_reason": "",
            },
        }

    # Timeless reachability on gated causal graph so we distinguish "happened before" from "not linked"
    gated_reach: set[str] = {anchor["obs_id"]}
    q_r = [anchor["obs_id"]]
    while q_r:
        cur = q_r.pop(0)
        for lk in gated_adj.get(cur, ()):
            nxt = str(lk["to_obs"])
            if nxt not in gated_reach:
                gated_reach.add(nxt)
                q_r.append(nxt)

    # Exact earliest-arrival Dijkstra on gated directed graph (NO hop cap, NO frontier[:12], NO score floor)
    anc_id = anchor["obs_id"]
    anc_occs = _obs_occurrences(anchor)
    anc_unknown = str(anchor.get("time_kind") or "point").lower() == "unknown" or not anc_occs

    best_state: dict[str, tuple[float, int, int, list[dict]]] = {}
    used_after_reset_nodes: dict[str, tuple[int, list[dict]]] = {}
    incomplete_nodes: dict[str, str] = {}
    ambiguous_nodes: dict[str, str] = {}
    revoked_nodes: dict[str, str] = {}
    before_nodes: dict[str, str] = {}

    if not anc_unknown:
        anc_t0 = anc_occs[0][0]
        best_state[anc_id] = (anc_t0, 0, 0, [])
        pq: list[tuple[float, int, int, str, list[dict]]] = [(anc_t0, 0, 0, anc_id, [])]
        expansions = 0
        while pq:
            arr_t, rank, hops, u_id, path = heapq.heappop(pq)
            cur_best = best_state.get(u_id)
            if cur_best is not None and (arr_t, rank, hops) > (cur_best[0], cur_best[1], cur_best[2]):
                continue
            if max_expansions is not None and expansions >= int(max_expansions):
                search_incomplete = True
                incomplete_reason = STATUS_TEXT["search_incomplete"]
                break
            expansions += 1
            u = obs_by_id[u_id]
            in_path = {anc_id} | {h["to_obs"] for h in path}
            for lk in gated_adj.get(u_id, ()):
                v_id = str(lk["to_obs"])
                if v_id in in_path:
                    continue
                v = obs_by_id[v_id]
                is_anc_link = bool(lk.get("anchor_entry"))
                st, nxt_t = hop_status(u, v, lk, hop_ctx, u_arr_t=arr_t)
                if st == "gated_out":
                    continue
                if st == "used_after_reset":
                    ek = str(lk.get("edge_kind") or "").lower()
                    hop_rec = {
                        "link_id": str(lk.get("link_id") or ""),
                        "from_obs": u_id,
                        "to_obs": v_id,
                        "edge_kind": ek,
                        "shared_entity": str(lk.get("shared_entity") or ""),
                        "reason": STATUS_TEXT["used_after_reset"],
                        "t0": nxt_t,
                        "anchor_entry": is_anc_link,
                    }
                    nxt_path = path if is_anc_link else (path + [hop_rec])
                    nxt_hops = hops + (0 if is_anc_link else 1)
                    if v_id not in used_after_reset_nodes or nxt_hops < used_after_reset_nodes[v_id][0]:
                        used_after_reset_nodes[v_id] = (nxt_hops, nxt_path)
                    continue
                if st == "incomplete":
                    search_incomplete = True
                    w_errs = list(getattr(witness_resolver, "errors", ()) or ())
                    w_reason = w_errs[0] if w_errs else "stored evidence could not be fully read"
                    incomplete_reason = w_reason
                    incomplete_nodes.setdefault(v_id, w_reason)
                    continue
                if st == "ambiguous":
                    ambiguous_nodes.setdefault(v_id, STATUS_TEXT["ambiguous"])
                    continue
                if st == "revoked":
                    revoked_nodes.setdefault(v_id, STATUS_TEXT["impossible_revoked"])
                    continue
                if st == "before":
                    before_nodes.setdefault(v_id, STATUS_TEXT["impossible_before"])
                    continue
                assert nxt_t is not None
                ek = str(lk.get("edge_kind") or "").lower()
                nxt_rank = rank if ek == "enables" else 1
                nxt_hops = hops + (0 if is_anc_link else 1)
                prev = best_state.get(v_id)
                if prev is not None and (prev[0], prev[1], prev[2]) <= (nxt_t, nxt_rank, nxt_hops):
                    continue
                hop_rec = {
                    "link_id": str(lk.get("link_id") or ""),
                    "from_obs": u_id,
                    "to_obs": v_id,
                    "edge_kind": ek,
                    "shared_entity": str(lk.get("shared_entity") or ""),
                    "reason": str(lk.get("reason") or ""),
                    "t0": nxt_t,
                    "anchor_entry": is_anc_link,
                }
                nxt_path = path if is_anc_link else (path + [hop_rec])
                best_state[v_id] = (nxt_t, nxt_rank, nxt_hops, nxt_path)
                heapq.heappush(pq, (nxt_t, nxt_rank, nxt_hops, v_id, nxt_path))
    else:
        for oid in gated_reach:
            if oid != anc_id:
                ambiguous_nodes[oid] = STATUS_TEXT["ambiguous"]

    paths_out = []
    for oid in sorted(obs_by_id):
        if oid == anc_id:
            hyp = {
                "hyp_id": f"{anc_id}->{oid}",
                "anchor_id": anc_id,
                "target_id": oid,
                "status": "anchor",
                "status_text": STATUS_TEXT["anchor"],
                "hop_count": 0,
                "hops": [],
                "blocked_reason": "",
                "incomplete": bool(search_incomplete),
            }
        elif oid in best_state:
            _, rank, hops, path = best_state[oid]
            st_key = "confirmed" if rank == 0 else "plausible"
            hyp = {
                "hyp_id": f"{anc_id}->{oid}",
                "anchor_id": anc_id,
                "target_id": oid,
                "status": st_key,
                "status_text": STATUS_TEXT[st_key],
                "hop_count": hops,
                "hops": path,
                "blocked_reason": "",
                "incomplete": bool(search_incomplete),
            }
            paths_out.append(hyp)
        elif oid in incomplete_nodes:
            hyp = {
                "hyp_id": f"{anc_id}->{oid}",
                "anchor_id": anc_id,
                "target_id": oid,
                "status": "search_incomplete",
                "status_text": STATUS_TEXT["search_incomplete"],
                "hop_count": 0,
                "hops": [],
                "blocked_reason": incomplete_nodes[oid],
                "incomplete": True,
            }
        elif oid in used_after_reset_nodes:
            u_hops, u_path = used_after_reset_nodes[oid]
            hyp = {
                "hyp_id": f"{anc_id}->{oid}",
                "anchor_id": anc_id,
                "target_id": oid,
                "status": "used_after_reset",
                "status_text": STATUS_TEXT["used_after_reset"],
                "hop_count": u_hops,
                "hops": u_path,
                "blocked_reason": STATUS_TEXT["used_after_reset"],
                "incomplete": bool(search_incomplete),
            }
            paths_out.append(hyp)
        elif oid in ambiguous_nodes:
            hyp = {
                "hyp_id": f"{anc_id}->{oid}",
                "anchor_id": anc_id,
                "target_id": oid,
                "status": "ambiguous",
                "status_text": STATUS_TEXT["ambiguous"],
                "hop_count": 0,
                "hops": [],
                "blocked_reason": STATUS_TEXT["ambiguous"],
                "incomplete": bool(search_incomplete),
            }
        elif oid in revoked_nodes:
            hyp = {
                "hyp_id": f"{anc_id}->{oid}",
                "anchor_id": anc_id,
                "target_id": oid,
                "status": "impossible_revoked",
                "status_text": STATUS_TEXT["impossible_revoked"],
                "hop_count": 0,
                "hops": [],
                "blocked_reason": STATUS_TEXT["impossible_revoked"],
                "incomplete": bool(search_incomplete),
            }
        elif oid in before_nodes or (oid in gated_reach and not search_incomplete):
            hyp = {
                "hyp_id": f"{anc_id}->{oid}",
                "anchor_id": anc_id,
                "target_id": oid,
                "status": "impossible_before",
                "status_text": STATUS_TEXT["impossible_before"],
                "hop_count": 0,
                "hops": [],
                "blocked_reason": STATUS_TEXT["impossible_before"],
                "incomplete": bool(search_incomplete),
            }
        else:
            st_key = "search_incomplete" if (search_incomplete and oid in gated_reach) else "unlinked"
            hyp = {
                "hyp_id": f"{anc_id}->{oid}",
                "anchor_id": anc_id,
                "target_id": oid,
                "status": st_key,
                "status_text": STATUS_TEXT[st_key],
                "hop_count": 0,
                "hops": [],
                "blocked_reason": STATUS_TEXT[st_key],
                "incomplete": bool(search_incomplete),
            }
        hypotheses[oid] = hyp

    # Item A: Derive post-reset successful use directly from evidence, independent of Dijkstra hop status
    # (so recurring logons with occurrences BEFORE and AFTER a password reset keep their confirmed/plausible
    # hop status AND still surface "the account was used after its password was reset"!).
    post_reset_uses: list[dict] = []
    seen_pru: set[tuple[str, str]] = set()
    for oid_c, o_c in obs_by_id.items():
        if str(o_c.get("kind") or "").strip().lower() != "cred_exposed":
            continue
        if str(o_c.get("cred_kind") or "password").strip().lower() == "token":
            continue
        if o_c.get("t0") is None:
            continue
        exp_t = float(o_c["t0"])
        for acct in sorted(accts_by_obs.get(oid_c) or ()):
            res_times = [tr for tr in rev_ctx["pw_resets"].get(acct, ()) if tr >= exp_t]
            if (
                o_c.get("revoked_at") is not None
                and str(o_c.get("revoked_kind") or "").strip().lower() in _PASSWORD_RESET_KINDS
                and float(o_c["revoked_at"]) >= exp_t
            ):
                res_times.append(float(o_c["revoked_at"]))
            if not res_times:
                continue
            first_res = min(res_times)
            for oid_v, o_v in obs_by_id.items():
                if not _is_successful_logon_obs(o_v):
                    continue
                if acct not in (accts_by_obs.get(oid_v) or ()):
                    continue
                post_ts = [
                    max(o0, o1)
                    for o0, o1, _ in _obs_occurrences(o_v)
                    if o0 > first_res or o1 > first_res
                ]
                if not post_ts:
                    continue
                pk = (acct, oid_v)
                if pk in seen_pru:
                    continue
                seen_pru.add(pk)
                acct_lbl = (
                    str(o_v.get("subject_val") or "")
                    if str(o_v.get("subject_typ") or "").lower() in ("account", "user")
                    else str(o_c.get("target_val") or acct)
                )
                post_reset_uses.append({
                    "principal": acct,
                    "account": acct_lbl or acct,
                    "cred_obs_id": oid_c,
                    "logon_obs_id": oid_v,
                    "exposed_at": exp_t,
                    "reset_at": first_res,
                    "used_at": max(post_ts),
                    "target_hosts": sorted(_obs_hosts(o_v, alias_map)),
                    "message": STATUS_TEXT["used_after_reset"],
                })

    witness_errors = list(getattr(witness_resolver, "errors", ()) or ())
    if witness_errors and not search_incomplete:
        search_incomplete = True
        incomplete_reason = witness_errors[0]

    return {
        "anchor_id": anc_id,
        "observations": list(obs_by_id.values()),
        "aliases": alias_rows,
        "links": all_links,
        "canvas": {"observations": list(obs_by_id.values()), "links": all_links},
        "hop_ctx": hop_ctx,
        "inference": {
            "anchor_id": anc_id,
            "hypotheses": hypotheses,
            "paths": paths_out,
            "post_reset_uses": post_reset_uses,
            "unlocked_post_lockout": list(unlocked_post_lockout or ()),
            "search_incomplete": bool(search_incomplete),
            "incomplete_reason": incomplete_reason,
            "witness_errors": witness_errors,
        },
    }


def _norm_session_id(val) -> str:
    s = str(val or "").strip()
    if not s or s.lower() in ("-", "0x0", "0x00000000", "(null)", "none"):
        return ""
    return s


def _extract_rev_from_raw(
    t_v,
    h_v,
    src_v: str,
    raw_v,
    out_list: list[dict],
    fam_mod_ref: list,
    proof_ref: str = "",
):
    """Streaming inline precheck + generic family parse for a single raw log line.
    Uses zero-allocation regex precheck so non-matching rows keep O(1) memory."""
    if not raw_v or t_v is None:
        return
    raw_s = raw_v if isinstance(raw_v, str) else str(raw_v)
    if not _has_rev_token(raw_s):
        return
    if not fam_mod_ref:
        from voyager import families as _fam
        fam_mod_ref.append(_fam)
    fam, flds = fam_mod_ref[0].read({"_raw": raw_s})
    if not flds:
        return
    fam_name = getattr(fam, "name", "") if fam is not None else ""
    rev_k = revocation_kind_from_fields(fam_name or flds.get("channel"), flds)
    if not rev_k:
        return
    acct = str(
        flds.get("target_account") or flds.get("user") or flds.get("account")
        or flds.get("subject_account") or ""
    ).strip()
    dom = str(flds.get("target_domain") or flds.get("subject_domain") or "").strip()
    bare, _, _ = _parse_account_parts(acct, dom)
    if not bare:
        return
    host_v = str(flds.get("computer") or flds.get("host") or h_v or "").strip()
    sid_v = str(flds.get("target_sid") or flds.get("subject_sid") or flds.get("sid") or "").strip()
    sess_v = _norm_session_id(
        flds.get("target_logon_id") or flds.get("subject_logon_id") or flds.get("session_id") or ""
    )
    out_list.append({
        "raw_account": acct,
        "domain": dom,
        "host": host_v,
        "sid": sid_v,
        "t": float(t_v),
        "kind": rev_k,
        "source": src_v or fam_name or "audit",
        "session_id": sess_v,
        "summary": f"{rev_k} ({acct})",
        "proof_ref": str(proof_ref or ""),
    })


class _AuthProjection:
    """The temporal auth facts, shared by prepare and standalone read-only snapshots."""

    _REV_EIDS = frozenset({"4722", "4723", "4724", "4725", "4726", "4740", "4767", "4634", "4647"})

    def __init__(self):
        self.hosts, self.sources = {}, {}
        self.host_order, self.src_order = {}, {}
        self.revocations = []
        self.has_rows = False
        self.classify = _cached_auth_revocation()

    def observe(self, rank, blk_id, seq, item):
        # Legacy two-field blocks feed logon summaries but historically do not carry typed proofs.
        if not isinstance(item, list) or len(item) < 3 or not isinstance(item[2], dict):
            return
        self.has_rows = True
        t_val, ev_key, ev = item[:3]
        order = (rank, seq)
        host_map, src_map, revs = self.hosts, self.sources, self.revocations
        t = float(t_val) if t_val is not None else None
        acct_raw = str(ev.get("account") or "").strip()
        dom_raw = str(ev.get("target") or ev.get("domain") or "").strip()
        bare, _, _ = _parse_account_parts(acct_raw, dom_raw)
        if not bare:
            return
        host_raw = str(ev.get("target_host") or ev.get("host") or "").strip()
        host_l = host_raw.lower()
        sid_raw = str(ev.get("sid") or ev.get("target_sid") or ev.get("subject_sid") or "").strip()
        sid_l = sid_raw.lower()
        st_name = str(ev.get("sourcetype") or "auth").strip()
        res_l = str(ev.get("result") or "").strip().lower()
        code_s = str(ev.get("code") or "").strip()
        eid = code_s.split(" ", 1)[0] if code_s else ""
        ev_kind_l = str(ev.get("kind") or "logon").strip().lower()
        sess_raw = _norm_session_id(ev.get("logon_id") or ev.get("session_id"))
        sess_l = sess_raw.lower()
        pref = f"auth:{ev_key}" if ev_key else f"auth_block:{blk_id}:{t_val}"
        rev_k = ""
        if res_l != "success" or eid in self._REV_EIDS or ev_kind_l not in ("logon", "kerberos"):
            rev_k = self.classify(st_name, eid, res_l, str(ev.get("meaning") or ""), ev_kind_l)
            if rev_k and t is not None:
                revs.append((order, {
                    "raw_account": acct_raw, "domain": dom_raw, "host": host_raw, "sid": sid_raw,
                    "t": t, "kind": rev_k, "source": st_name,
                    "session_id": sess_raw,
                    "summary": str(ev.get("meaning") or rev_k),
                    "proof_ref": pref,
                }))
        if t is None:
            return
        # Non-logon account-change events (e.g. 4724 password reset) are already recorded as revocations
        if rev_k and ev_kind_l not in ("logon", "kerberos"):
            return
        ev_out = OUTCOME_EFFECT if res_l == "success" else OUTCOME_FAILED
        bid = int(t // 60)
        acct_l = acct_raw.lower()
        dom_l = dom_raw.lower()
        if host_l:
            hkey = (acct_l, dom_l, sid_l, host_l, st_name, sess_l, ev_kind_l, ev_out)
            hst = host_map.get(hkey)
            if hst is None:
                self.host_order[hkey] = order
                host_map[hkey] = [{bid: [t, t, 1, pref, pref]}, acct_raw, dom_raw, host_raw, ev_kind_l, sid_raw, sess_raw]
            else:
                if order < self.host_order[hkey]:
                    self.host_order[hkey] = order
                    hst[1:] = [acct_raw, dom_raw, host_raw, ev_kind_l, sid_raw, sess_raw]
                bmap = hst[0]
                b = bmap.get(bid)
                if b is None:
                    bmap[bid] = [t, t, 1, pref, pref]
                else:
                    b[2] += 1
                    if t < b[0] or (t == b[0] and pref < b[3]):
                        b[0] = t
                        b[3] = pref
                    if t > b[1] or (t == b[1] and pref < b[4]):
                        b[1] = t
                        b[4] = pref
        sip_raw = str(ev.get("ip") or ev.get("src_ip") or "").strip()
        if sip_raw and sip_raw not in ("-", "::", "0.0.0.0") and any(ch.isdigit() for ch in sip_raw):
            skey = (sip_raw.lower(), acct_l, dom_l, sid_l, st_name, sess_l, ev_kind_l, ev_out)
            sst = src_map.get(skey)
            if sst is None:
                self.src_order[skey] = order
                src_map[skey] = [{bid: [t, t, 1, pref, pref]}, sip_raw, acct_raw, dom_raw, ev_kind_l, sid_raw, sess_raw]
            else:
                if order < self.src_order[skey]:
                    self.src_order[skey] = order
                    sst[1:] = [sip_raw, acct_raw, dom_raw, ev_kind_l, sid_raw, sess_raw]
                bmap = sst[0]
                b = bmap.get(bid)
                if b is None:
                    bmap[bid] = [t, t, 1, pref, pref]
                else:
                    b[2] += 1
                    if t < b[0] or (t == b[0] and pref < b[3]):
                        b[0] = t
                        b[3] = pref
                    if t > b[1] or (t == b[1] and pref < b[4]):
                        b[1] = t
                        b[4] = pref

    def apply(self, out):
        """Transfer these facts to the single temporal model run and drop the ordering index."""
        out["has_auth_block"] = self.has_rows
        out["auth_host"] = {key: self.hosts[key] for key in sorted(self.hosts, key=self.host_order.__getitem__)}
        out["auth_src"] = {key: self.sources[key] for key in sorted(self.sources, key=self.src_order.__getitem__)}
        out["revocations"] = [rev for _, rev in sorted(self.revocations, key=lambda row: row[0])]
        self.hosts.clear()
        self.sources.clear()
        self.host_order.clear()
        self.src_order.clear()
        self.revocations.clear()


def _scan_mapper_db_ro(ed: str | Path | None, auth_projection=None) -> dict:
    """Read-only streaming scan of stored mapper.db rows (`auth_block`, `anom_hit`, `kind_ex` + `sample_ev`)
    using `?mode=ro` (ZERO DDL, ZERO writes).

    Memory bound & invariants (Findings 1, 2, 3):
      - Streams every SQLite cursor inline so non-matching rows are discarded immediately (O(1) per row).
      - Uses uncapped per-event facts from `auth_block` (every host, every source IP, per-event outcome,
        scoped by SID, session_id, event kind, and outcome).
      - Compacts recurring occurrences into FIXED non-chaining 60s buckets (`int(t // 60)`) with
        order-independent `[min_t, max_t, count, min_proof_ref, max_proof_ref]` tuples.
      - Records any SQLite or decompression failure in `out["errors"]` (NEVER silently swallowed).
    """
    out = {
        # (acct_l, dom_l, sid_l, host_l, st_name, sess_l, ev_kind_l, ev_out) ->
        #   [buckets_dict, raw_acct, raw_dom, raw_host, ev_kind_l, sid_raw, sess_raw]
        "auth_host": {},
        # (sip_l, acct_l, dom_l, sid_l, st_name, sess_l, ev_kind_l, ev_out) ->
        #   [buckets_dict, raw_sip, raw_acct, raw_dom, ev_kind_l, sid_raw, sess_raw]
        "auth_src": {},
        "has_auth_block": False,
        "revocations": [],      # [{raw_account, domain, host, sid, t, kind, source, session_id, summary, proof_ref}]
        "errors": [],           # explicit read/decompress errors surfaced to coverage ("Not fully checked")
        "eligible": 0,
        "scanned": 0,
    }
    if not ed:
        return out
    dbp = Path(ed) / "mapper.db"
    if not dbp.is_file():
        return out
    con = None
    fam_mod_ref: list = []
    tables = set()
    try:
        con = sqlite3.connect(f"file:{dbp.as_posix()}?mode=ro", uri=True, timeout=5.0)
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}

        if "auth_block" in tables:
            out["eligible"] += 1
            auth_err = False
            if auth_projection is None:
                auth_projection = _AuthProjection()
                for rank, (blk_id, blob) in enumerate(con.execute("SELECT id, data FROM auth_block ORDER BY tmin, id")):
                    if not blob:
                        continue
                    try:
                        lines = zlib.decompress(blob).decode("utf-8", errors="replace").splitlines()
                    except (zlib.error, OSError, ValueError) as exc:
                        if not auth_err:
                            out["errors"].append(f"stored evidence could not be fully read (auth_block: {type(exc).__name__})")
                            auth_err = True
                        continue
                    for seq, ln in enumerate(lines):
                        try:
                            item = json.loads(ln)
                        except ValueError:
                            continue
                        auth_projection.observe(rank, blk_id, seq, item)
            if not auth_err:
                out["scanned"] += 1

        # Stream stored anom_hit + kind_ex/sample_ev inline (ZERO raw_candidates buffering!)
        if "anom_hit" in tables:
            out["eligible"] += 1
            for rid, t_v, h_v, idx_v, st_v, raw_v in con.execute(
                "SELECT rowid, t, host, idx, st, raw FROM anom_hit WHERE raw IS NOT NULL"
            ):
                if raw_v and t_v is not None and _has_rev_token(raw_v if isinstance(raw_v, str) else str(raw_v)):
                    src_s = f"{idx_v} · {st_v}" if idx_v else str(st_v or "")
                    _extract_rev_from_raw(
                        t_v, h_v, src_s, raw_v, out["revocations"], fam_mod_ref,
                        proof_ref=f"anom_hit:{rid}",
                    )
            out["scanned"] += 1
        if {"kind_ex", "sample_ev"} <= tables:
            out["eligible"] += 1
            for eid_v, t_v, raw_v in con.execute(
                "SELECT DISTINCT e.id, e.t, e.raw FROM kind_ex x JOIN sample_ev e ON e.id = x.ev WHERE e.raw IS NOT NULL"
            ):
                if raw_v and t_v is not None and _has_rev_token(raw_v if isinstance(raw_v, str) else str(raw_v)):
                    _extract_rev_from_raw(
                        t_v, "", "", raw_v, out["revocations"], fam_mod_ref,
                        proof_ref=f"sample_ev:{eid_v}",
                    )
            out["scanned"] += 1
    except sqlite3.Error as exc:
        out["errors"].append(f"stored evidence could not be fully read ({type(exc).__name__}: {exc})")
    finally:
        if con is not None:
            con.close()
    if auth_projection is not None and "auth_block" in tables:
        other_revs = out["revocations"]
        auth_projection.apply(out)
        out["revocations"].extend(other_revs)
    return out


class _AuthWitnessResolver:
    """Lazy, cached, strictly read-only exact-witness resolver over `auth_block`.

    Invariants (18.88):
      - Respects original event kind (`event_kind`), session_id, SID (including empty), outcome,
        source, canonical principal, and host or source IP (`logon_source`).
      - NEVER silently skips corrupt/unreadable blocks or SQLite errors: marks the lookup
        `incomplete=True` and appends to `self.errors` so callers surface coverage failure and
        never treat an unreadable bucket as `ok`.
    """

    def __init__(self, db_path: Path, resolver: PrincipalResolver):
        self.db_path = db_path
        self.resolver = resolver
        self.errors: list[str] = []
        self._cache: dict[tuple[str, float, float], dict] = {}

    def _record_error(self, msg: str) -> str:
        if msg not in self.errors:
            self.errors.append(msg)
        return msg

    def resolve_events(self, obs: dict, o0: float, o1: float) -> dict:
        oid = str(obs.get("obs_id") or "")
        ck = (oid, float(o0), float(o1))
        if ck in self._cache:
            return self._cache[ck]
        obs_kind = str(obs.get("kind") or "").strip().lower()
        obs_ev_kind = str(obs.get("event_kind") or "").strip().lower()
        if not obs_ev_kind:
            if obs_kind == "kerberos":
                obs_ev_kind = "kerberos"
            elif obs_kind in ("logon", "compromise_logon"):
                obs_ev_kind = "logon"
        obs_out = str(obs.get("outcome") or "").strip().lower()
        obs_src = str(obs.get("source") or "").strip()
        obs_sess = _norm_session_id(obs.get("session_id")).lower()
        obs_sid = str(obs.get("sid") or "").strip().lower()
        obs_dom = str(obs.get("domain") or "").strip()
        obs_host = str(
            obs.get("host") or (obs.get("target_val") if obs.get("target_typ") == "host" else "") or ""
        ).strip().lower()
        is_src_obs = (obs_kind == "logon_source")
        want_ip = str(obs.get("subject_val") or "").strip().lower() if is_src_obs else ""
        acct_raw = str(obs.get("target_val") if is_src_obs else obs.get("subject_val") or "").strip()
        want_prin = self.resolver.resolve(acct_raw, domain=obs_dom, host=obs_host, sid=obs_sid)
        _rev_eids = frozenset({"4722", "4723", "4724", "4725", "4726", "4740", "4767", "4634", "4647"})

        events: list[tuple[float, str]] = []
        incomplete = False
        err_msg = ""
        con = None
        try:
            con = sqlite3.connect(f"file:{self.db_path.as_posix()}?mode=ro", uri=True, timeout=5.0)
            for blk_id, blob in con.execute(
                "SELECT id, data FROM auth_block WHERE tmax >= ? AND tmin <= ? ORDER BY tmin, id",
                (float(o0), float(o1)),
            ):
                if not blob:
                    continue
                try:
                    lines = zlib.decompress(blob).decode("utf-8", errors="replace").splitlines()
                except (zlib.error, OSError, ValueError) as exc:
                    incomplete = True
                    err_msg = self._record_error(
                        f"stored evidence could not be fully read (auth_block witness: {type(exc).__name__})"
                    )
                    continue
                for ln in lines:
                    if not ln:
                        continue
                    try:
                        item = json.loads(ln)
                        if not isinstance(item, list) or len(item) < 3 or not isinstance(item[2], dict):
                            continue
                        t_v, ev_key, ev = item[0], item[1], item[2]
                    except ValueError as exc:
                        incomplete = True
                        err_msg = self._record_error(
                            f"stored evidence could not be fully read (auth_block witness JSON: {type(exc).__name__})"
                        )
                        continue
                    if t_v is None:
                        continue
                    ft = float(t_v)
                    if ft < o0 or ft > o1:
                        continue
                    st_n = str(ev.get("sourcetype") or "auth").strip()
                    if obs_src and st_n != obs_src:
                        continue
                    res_l = str(ev.get("result") or "").strip().lower()
                    code_s = str(ev.get("code") or "").strip()
                    eid = code_s.split(" ", 1)[0] if code_s else ""
                    ev_k = str(ev.get("kind") or "logon").strip().lower()
                    if res_l != "success" or eid in _rev_eids or ev_k not in ("logon", "kerberos"):
                        rev_k = revocation_kind_from_fields(
                            "windows_security" if eid.isdigit() else st_n,
                            {"event_id": eid, "result": res_l, "meaning": ev.get("meaning") or "", "action": ev_k},
                        )
                        if rev_k and ev_k not in ("logon", "kerberos"):
                            continue
                    if obs_ev_kind and ev_k != obs_ev_kind:
                        continue
                    ev_out = OUTCOME_EFFECT if res_l == "success" else OUTCOME_FAILED
                    if obs_out and ev_out != obs_out:
                        continue
                    if _norm_session_id(ev.get("logon_id") or ev.get("session_id")).lower() != obs_sess:
                        continue
                    ev_sid = str(ev.get("sid") or ev.get("target_sid") or ev.get("subject_sid") or "").strip()
                    if ev_sid.lower() != obs_sid:
                        continue
                    if not is_src_obs:
                        h_v = str(ev.get("target_host") or ev.get("host") or "").strip().lower()
                        if obs_host and h_v != obs_host:
                            continue
                    else:
                        ip_v = str(ev.get("ip") or ev.get("src_ip") or "").strip().lower()
                        if want_ip and ip_v != want_ip:
                            continue
                    ev_acct = str(ev.get("account") or "").strip()
                    ev_dom = str(ev.get("target") or ev.get("domain") or "").strip()
                    ev_h = str(ev.get("target_host") or ev.get("host") or "").strip()
                    if want_prin and self.resolver.resolve(ev_acct, domain=ev_dom, host=ev_h, sid=ev_sid) != want_prin:
                        continue
                    pref = f"auth:{ev_key}" if ev_key else f"auth_block:{blk_id}:{t_v}"
                    events.append((ft, pref))
        except sqlite3.Error as exc:
            incomplete = True
            err_msg = self._record_error(
                f"stored evidence could not be fully read (auth_block witness: {type(exc).__name__})"
            )
        finally:
            if con is not None:
                con.close()
        events.sort(key=lambda x: (x[0], x[1]))
        res = {
            "events": events,
            "times": sorted({t for t, _ in events}),
            "incomplete": incomplete,
            "error": err_msg,
        }
        self._cache[ck] = res
        return res

    def __call__(self, obs: dict, o0: float, o1: float) -> dict:
        return self.resolve_events(obs, o0, o1)


def _make_auth_witness_resolver(ed: str | Path | None, resolver: PrincipalResolver):
    """Build a lazy, cached, read-only exact-timestamp witness resolver over `auth_block`
    for fixed 60s buckets with `count > 2` when an arrival falls strictly inside `(o0, o1)`."""
    if not ed:
        return None
    dbp = Path(ed) / "mapper.db"
    if not dbp.is_file():
        return None
    return _AuthWitnessResolver(dbp, resolver)


def extract_production_evidence(
    ed: str | Path | None,
    res: dict | None,
    model: dict | None,
    relations: list[dict] | None,
    account_profiles: list[dict] | None,
    assessment: dict | None,
    keys: list[str] | tuple[str, ...] | None,
    *,
    cred_key_map: dict | None = None,
    anchor_override: str | None = None,
    http_analysis: dict | None = None,
    windows_analysis: dict | None = None,
    kerberos_analysis: dict | None = None,
    auth_projection=None,
) -> dict:
    """Build ALL production `ev_obs`, `ev_obs_occ`, `ev_alias`, `ev_link`, and anchor/target mappings
    from real analysis rows and stored `mapper.db` tables (read-only), feeding ONE `build_temporal_model` run."""
    from voyager import pivot_graph
    from voyager.analyzers.incident import coverage as _cov

    cred_key_low = set((cred_key_map or {}).keys())
    key_low_map = {str(k).lower(): str(k) for k in (keys or ()) if str(k).lower() not in cred_key_low}

    db_scan = _scan_mapper_db_ro(ed, auth_projection=auth_projection)
    revocations: list[dict] = list(db_scan["revocations"])
    scan_errors = list(db_scan.get("errors") or ())
    if scan_errors:
        ev_cov = _cov.make(
            "temporal_evidence",
            eligible=max(1, int(db_scan.get("eligible") or 0)),
            scanned=int(db_scan.get("scanned") or 0),
            failed=len(scan_errors),
            status="failed",
            reason="stored evidence could not be fully read",
        )
    else:
        ev_cov = _cov.make(
            "temporal_evidence",
            eligible=int(db_scan.get("eligible") or 0),
            scanned=int(db_scan.get("scanned") or 0),
            found=len(db_scan.get("auth_host") or ()) + len(db_scan.get("auth_src") or ()) + len(revocations),
        )

    # Stream res["hits"] inline with zero-allocation regex precheck (no intermediate raw list!)
    if isinstance(res, dict) and res.get("hits"):
        fam_mod_ref: list = []
        for h_idx, h in enumerate(res.get("hits") or ()):
            if not isinstance(h, dict):
                continue
            raw_v = h.get("raw")
            t_v = h.get("t")
            if not raw_v or t_v is None:
                continue
            raw_s = raw_v if isinstance(raw_v, str) else str(raw_v)
            if not _has_rev_token(raw_s):
                continue
            src_h = f"{h.get('idx')} · {h.get('st')}" if h.get("idx") else str(h.get("st") or "audit")
            h_ref = str(h.get("id") or f"hit:{h_idx}")
            _extract_rev_from_raw(t_v, h.get("host") or "", src_h, raw_s, revocations, fam_mod_ref, proof_ref=h_ref)

    # Pre-convert model["steps"] once so Pass 1 (PrincipalResolver) and Pass 2 share exact step observations
    step_obs_pairs: list[tuple[dict, list[dict]]] = []
    for st in (model or {}).get("steps") or ():
        obs_list = observations_from_step(st)
        step_obs_pairs.append((st, obs_list))
        for o in obs_list:
            if o.get("kind") in ("revocation", "reactivation") and o.get("t0") is not None:
                acct_raw = str(o.get("subject_val") or o.get("target_val") or "").strip()
                if acct_raw:
                    revocations.append({
                        "raw_account": acct_raw,
                        "domain": str(o.get("domain") or ""),
                        "host": str(o.get("target_val") or "") if o.get("target_typ") in ("host", "domain", "site") else "",
                        "sid": str(o.get("sid") or ""),
                        "t": float(o["t0"]),
                        "kind": o.get("revocation_kind") or ("account_enabled" if o.get("kind") == "reactivation" else "token_revoked"),
                        "source": o.get("source") or "",
                        "session_id": o.get("session_id") or "",
                        "summary": o.get("summary") or "revocation",
                    })

    # Pass 1: Build evidence-backed PrincipalResolver across ALL investigation identities & hosts
    resolver = PrincipalResolver()
    for st in (db_scan.get("auth_host") or {}).values():
        resolver.observe(st[1], domain=st[2], host=st[3], sid=st[5], scope="auth_block")
    for sst in (db_scan.get("auth_src") or {}).values():
        resolver.observe(sst[2], domain=sst[3], sid=sst[5], scope="auth_block")
    for rv in revocations:
        resolver.observe(
            rv.get("raw_account"), domain=rv.get("domain") or "", host=rv.get("host") or "",
            sid=rv.get("sid") or "", scope=str(rv.get("source") or "audit"),
        )
    for p in (account_profiles or ()):
        ra = str(p.get("account") or "").strip()
        p_doms = [str(d).strip() for d in (p.get("domains") or ()) if str(d or "").strip()]
        p_tgts = [str(t.get("host") or t.get("target") or "").strip() for t in (p.get("targets") or ()) if str(t.get("host") or t.get("target") or "").strip()]
        for h in p_tgts:
            resolver.register_host(h)
        if ra:
            p_sid = str(p.get("sid") or "").strip()
            p_dom = p_doms[0] if len(p_doms) == 1 else ""
            if p_tgts:
                for h in p_tgts:
                    resolver.observe(ra, domain=p_dom, host=h, sid=p_sid, scope="account_profile")
            else:
                resolver.observe(ra, domain=p_dom, sid=p_sid, scope="account_profile")
            for d in p_doms:
                resolver.observe(ra, domain=d, sid=p_sid, scope="account_profile")
    for _st, obs_list in step_obs_pairs:
        for o in obs_list:
            h_ctx = _obs_host_context(o)
            if h_ctx:
                resolver.register_host(h_ctx)
            if str(o.get("subject_typ") or "").lower() in ("account", "user"):
                resolver.observe(o.get("subject_val"), host=h_ctx, sid=str(o.get("sid") or ""), scope="step")
            if str(o.get("target_typ") or "").lower() in ("account", "user"):
                resolver.observe(o.get("target_val"), host=h_ctx, sid=str(o.get("sid") or ""), scope="step")
    for r in (model or {}).get("creds") or ():
        acc = str(r.get("account") or "").strip()
        hosts_r = [str(h).strip() for h in (r.get("hosts") or ()) if str(h or "").strip()]
        for h in hosts_r:
            resolver.register_host(h)
        if acc and acc.lower() != "not named":
            dom_r = str(r.get("domain") or "").strip()
            sid_r = str(r.get("sid") or "").strip()
            if hosts_r:
                for h in hosts_r:
                    resolver.observe(acc, domain=dom_r, host=h, sid=sid_r, scope="cred")
            else:
                resolver.observe(acc, domain=dom_r, sid=sid_r, scope="cred")
    for r in (relations or ()):
        ft, fv = str(r.get("from_typ") or "").lower(), str(r.get("from_val") or "").strip()
        tt, tv = str(r.get("to_typ") or "").lower(), str(r.get("to_val") or "").strip()
        h_ctx = fv if ft in ("host", "domain", "site") else (tv if tt in ("host", "domain", "site") else "")
        if h_ctx:
            resolver.register_host(h_ctx)
        if ft in ("account", "user") and fv:
            resolver.observe(fv, host=h_ctx, scope="relation")
        if tt in ("account", "user") and tv:
            resolver.observe(tv, host=h_ctx, scope="relation")
    for c in (assessment or {}).get("credentials") or ():
        acc = str(c.get("account") or "").strip()
        hs_c = [str(h).strip() for h in (c.get("hosts") or ()) if str(h or "").strip()]
        for h in hs_c:
            resolver.register_host(h)
        if acc and acc.lower() != "not named":
            if hs_c:
                for h in hs_c:
                    resolver.observe(acc, host=h, scope="assessment")
            else:
                resolver.observe(acc, scope="assessment")
    for b in (assessment or {}).get("blast_radius") or ():
        bk = str(b.get("kind") or "").lower()
        bv = str(b.get("asset") or "").strip()
        if "host" in bk and bv:
            resolver.register_host(bv)
        elif "account" in bk and bv:
            resolver.observe(bv, scope="assessment")
    resolver.finalize()

    aliases_list = resolver.context_free_aliases()
    alias_map: dict[tuple[str, str], str] = {(at, av): cv for _, cv, at, av, _ in aliases_list}

    def canon_node(typ, val, *, domain: str = "", host: str = "", sid: str = ""):
        raw = str(val or "").strip()
        if not raw or raw.lower() in ("not named", "(unknown host)", "-", "—"):
            return None, None, None, ""
        t = str(typ or "other").strip().lower()
        if t in ("cred", "cred_key", "source") or raw.lower() in cred_key_low or re.fullmatch(r"K\d+", raw):
            return None, None, None, ""
        if t in ("user", "username", "acct"):
            t = "account"
        elif t in ("site", "computer", "server", "host / service"):
            t = "host"
        elif t in ("ip_address", "client_ip", "src_ip"):
            t = "ip"
        principal = ""
        if t == "account":
            principal = resolver.resolve(raw, domain=domain, host=host, sid=sid)
            # Scope bare local accounts (e.g. Administrator on HOST1 vs HOST2) to distinct per-host nodes!
            if principal.startswith("local:") and "\\" not in raw and "@" not in raw:
                loc_h = principal[len("local:"):].split("\\", 1)[0]
                if loc_h:
                    raw = f"{loc_h}\\{raw}"
        low = raw.lower()
        if low in key_low_map:
            return "key:" + low, key_low_map[low], t, principal
        if not pivot_graph.valid_entity(t, raw):
            return None, None, None, ""
        return f"ent:{t}:{low}", raw, t, principal

    nodes: dict[str, dict] = {}
    nid_by_low: dict[str, str] = {}
    nid_by_bare_acct: dict[str, str] = {}
    nids_by_principal: dict[str, list[str]] = {}

    def reg_node(typ, val, t0=None, *, domain: str = "", host: str = "", sid: str = ""):
        nid, lbl, nt, principal = canon_node(typ, val, domain=domain, host=host, sid=sid)
        if not nid:
            return None
        cur = nodes.get(nid)
        if cur is None:
            nodes[nid] = {
                "id": nid, "label": lbl, "typ": nt,
                "t0": float(t0) if t0 is not None else None,
                "principal": principal or lbl.lower(),
            }
        else:
            if t0 is not None and (cur["t0"] is None or float(t0) < cur["t0"]):
                cur["t0"] = float(t0)
            if principal and not cur.get("principal"):
                cur["principal"] = principal
        nid_by_low.setdefault(lbl.lower(), nid)
        if nt == "account":
            p_key = principal or lbl.lower()
            lst_p = nids_by_principal.setdefault(p_key, [])
            if nid not in lst_p:
                lst_p.append(nid)
            bare_lbl = _bare_acct(lbl)
            # Only register bare lookup when unambiguous across the whole investigation!
            if bare_lbl and resolver.is_unambiguous_bare(bare_lbl):
                nid_by_bare_acct.setdefault(bare_lbl, nid)
        return nid

    observations: list[dict] = []
    links: list[dict] = []
    obs_by_entity: dict[str, list[str]] = {}      # nid -> list of obs_ids targeting/involving nid
    obs_entity_meta: dict[str, dict] = {}         # obs_id -> {from_nid, to_nid, label, episodes}
    compromised_hosts: dict[str, float] = {}      # host_low -> earliest compromise/cred-access t

    def _mark_host_comp(host_val: str | None, t_val):
        hl = str(host_val or "").strip().lower()
        if hl and t_val is not None:
            ft = float(t_val)
            if hl not in compromised_hosts or ft < compromised_hosts[hl]:
                compromised_hosts[hl] = ft

    def _add_obs(o: dict, *, from_nid: str | None = None, to_nid: str | None = None,
                 episodes: list[str] | tuple[str, ...] = ()):
        oid = str(o["obs_id"])
        observations.append(o)
        obs_entity_meta[oid] = {
            "from_nid": from_nid, "to_nid": to_nid,
            "label": str(o.get("summary") or o.get("kind") or "linked")[:64],
            "episodes": list(dict.fromkeys(str(x) for x in (episodes or ()) if x)),
        }
        if to_nid:
            obs_by_entity.setdefault(to_nid, []).append(oid)
        if from_nid and not to_nid:
            obs_by_entity.setdefault(from_nid, []).append(oid)

    # 1. Real observations from model["steps"]
    for st, obs_list in step_obs_pairs:
        ep_ref = [str(st["n"])] if st.get("n") else []
        for o in obs_list:
            h_ctx = _obs_host_context(o)
            f_nid = reg_node(o.get("subject_typ"), o.get("subject_val"), t0=o.get("t0"), host=h_ctx)
            t_nid = reg_node(o.get("target_typ"), o.get("target_val"), t0=o.get("t0"), host=h_ctx)
            if o.get("kind") in _COMPROMISE_KINDS and o.get("outcome") == OUTCOME_EFFECT and o.get("t0") is not None:
                if o.get("target_typ") in ("host", "domain", "site"):
                    _mark_host_comp(o.get("target_val"), o["t0"])
            _add_obs(o, from_nid=f_nid, to_nid=t_nid, episodes=ep_ref)

    # 2. Real revocation & reactivation observations persisted into ev_obs + indexed by CANONICAL PRINCIPAL ONLY!
    rev_by_principal: dict[str, list[dict]] = {}
    lockouts_by_principal: dict[str, list[float]] = {}
    reacts_by_principal: dict[str, list[tuple[float, str, str]]] = {}
    seen_rev = set()
    resolved_revs = []
    for rv in revocations:
        canon_p = resolver.resolve(
            rv.get("raw_account"),
            domain=rv.get("domain") or "",
            host=rv.get("host") or "",
            sid=rv.get("sid") or "",
        )
        if not canon_p:
            continue
        resolved_revs.append((canon_p, rv))
    for canon_p, rv in sorted(
        resolved_revs,
        key=lambda x: (x[1]["t"], x[0], x[1]["kind"], str(x[1].get("proof_ref") or "")),
    ):
        rk = (canon_p, round(rv["t"], 2), rv["kind"], _host_short(rv.get("host")))
        if rk in seen_rev:
            continue
        seen_rev.add(rk)
        rev_by_principal.setdefault(canon_p, []).append(rv)
        is_react = rv["kind"] in _REACTIVATION_KINDS
        a_nid = reg_node(
            "account", rv["raw_account"], t0=rv["t"],
            domain=rv.get("domain") or "", host=rv.get("host") or "", sid=rv.get("sid") or "",
        )
        h_nid = reg_node("host", rv["host"], t0=rv["t"]) if rv.get("host") else None
        rv_pref = str(rv.get("proof_ref") or "")
        rv_oid = _stable_obs_id(
            "REACT" if is_react else "REV",
            canon_p, rv["kind"], rv.get("host"), rv.get("source"),
            rv.get("session_id"), f"{float(rv['t']):.3f}", rv_pref,
        )
        if rv["kind"] == "account_lockout":
            lockouts_by_principal.setdefault(canon_p, []).append(float(rv["t"]))
        elif is_react:
            reacts_by_principal.setdefault(canon_p, []).append((float(rv["t"]), rv["kind"], rv_oid))
        _add_obs({
            "obs_id": rv_oid,
            "kind": "reactivation" if is_react else "revocation",
            "revocation_kind": rv["kind"],
            "subject_typ": "account", "subject_val": canon_p,
            "target_typ": "host" if h_nid else "account", "target_val": rv["host"] if h_nid else canon_p,
            "domain": rv.get("domain") or "",
            "host": rv.get("host") or "",
            "sid": rv.get("sid") or "",
            "source": rv.get("source") or "audit",
            "time_kind": "point", "t0": rv["t"], "t1": rv["t"],
            "occurrences": [(rv["t"], rv["t"], 1, rv_pref)],
            "proof_refs": [rv_pref] if rv_pref else [],
            "clock_skew_s": source_clock_skew_s(rv.get("source")),
            "session_id": rv.get("session_id") or "",
            "outcome": OUTCOME_EFFECT,
            "summary": f"{rv['kind']}: {rv.get('summary') or canon_p}",
        }, from_nid=a_nid, to_nid=h_nid or a_nid)

    def _revoked_info_for(
        acct_val: str | None,
        t_exposed,
        *,
        domain: str = "",
        host: str = "",
        sid: str = "",
        cred_kind: str = "password",
        session_id: str = "",
    ) -> tuple[float | None, str]:
        """Look up earliest invalidating revocation for the SAME canonical principal ONLY.
        Lockout/disable are NOT treated as permanent revocations here (evaluated dynamically in
        `build_temporal_model` against reactivations & later successful logons).
        Token/session revokes apply ONLY to token/session credentials, never passwords."""
        canon_p = resolver.resolve(acct_val, domain=domain, host=host, sid=sid)
        if not canon_p or t_exposed is None:
            return None, ""
        ft = float(t_exposed)
        sess_l = str(session_id or "").strip().lower()
        for rv in rev_by_principal.get(canon_p, ()):
            if rv["t"] < ft:
                continue
            rk = rv["kind"]
            if cred_kind == "token":
                if rk in _TOKEN_SESSION_REV_KINDS:
                    rs = str(rv.get("session_id") or "").strip().lower()
                    if not sess_l or not rs or sess_l == rs:
                        return rv["t"], rk
                elif rk in _PASSWORD_INVALIDATING_KINDS:
                    return rv["t"], rk
            else:
                if rk in _PASSWORD_INVALIDATING_KINDS:
                    return rv["t"], rk
        return None, ""

    # 3. Uncapped, scoped per-event auth observations from `auth_block` (Findings 1, 2, 3), OR fallback
    #    to `account_profiles` ONLY when `auth_block` is absent (unit fixtures without stored mapper.db).
    has_auth_block = bool(db_scan.get("has_auth_block"))
    witness_resolver = _make_auth_witness_resolver(ed, resolver) if has_auth_block else None

    def _merge_buckets(dst: dict[int, list], src: dict[int, list]):
        for bid, b in src.items():
            cur = dst.get(bid)
            if cur is None:
                dst[bid] = b  # Both maps belong to this extraction; transfer the bucket, do not copy it.
            else:
                cur[2] += b[2]
                if b[0] < cur[0] or (b[0] == cur[0] and b[3] < cur[3]):
                    cur[0] = b[0]
                    cur[3] = b[3]
                if b[1] > cur[1] or (b[1] == cur[1] and b[4] < cur[4]):
                    cur[1] = b[1]
                    cur[4] = b[4]

    def _proof_refs_from_occs(occ_rows: list[tuple[float, float, int, str]]) -> tuple[dict, str]:
        """A preview of the proofs plus how many there are; every one stays enumerable in ev_obs_occ by obs_id."""
        prefs = sorted({o[3] for o in occ_rows if len(o) >= 4 and o[3]})
        shown = prefs[:16]
        return ({"proof_refs": shown, "proof_total": len(prefs), "proof_omitted": len(prefs) - len(shown)},
                prefs[0] if prefs else "")

    # 3a. Merge `auth_host` streams by canonical principal + SID + host + source + session + kind + outcome
    merged_host: dict[tuple, list] = {}
    for (_acct_l, _dom_l, sid_l, host_l, st_name, sess_l, ev_kind_l, ev_out), st in (db_scan.get("auth_host") or {}).items():
        bmap, acct_raw, dom_raw, host_raw, ev_k, sid_raw, sess_raw = st
        canon_p = resolver.resolve(acct_raw, domain=dom_raw, host=host_raw, sid=sid_raw)
        if not canon_p:
            continue
        mkey = (canon_p, sid_l, host_l, st_name, sess_l, ev_kind_l, ev_out)
        cur = merged_host.get(mkey)
        if cur is None:
            merged_host[mkey] = [bmap, acct_raw, dom_raw, host_raw, ev_k, sid_raw, sess_raw]
        else:
            _merge_buckets(cur[0], bmap)
            # Prefer qualified spelling deterministically (order-independent)
            if ("\\" in acct_raw and "\\" not in cur[1]) or (
                ("\\" in acct_raw) == ("\\" in cur[1]) and acct_raw < cur[1]
            ):
                cur[1] = acct_raw

    # Per-principal sorted lockout / reactivation timestamps for exact per-witness lockout classification (B1)
    for _cp in lockouts_by_principal:
        lockouts_by_principal[_cp].sort()
    for _cp in reacts_by_principal:
        reacts_by_principal[_cp].sort(key=lambda x: x[0])
    _change_pts_by_principal: dict[str, list[float]] = {}
    for _cp, _lks in lockouts_by_principal.items():
        _pts = list(_lks)
        if _cp in reacts_by_principal:
            _pts.extend(r[0] for r in reacts_by_principal[_cp])
        _pts.sort()
        _change_pts_by_principal[_cp] = _pts
    unlocked_post_lockout: list[dict] = []

    def _classify_lockout_at(canon_p: str, t_ev: float):
        return classify_lockout_at(canon_p, t_ev, lockouts_by_principal, reacts_by_principal)

    def _has_change_point_in(canon_p: str, b0: float, b1: float) -> bool:
        pts = _change_pts_by_principal.get(canon_p)
        if not pts:
            return False
        i = bisect.bisect_left(pts, b0)
        return i < len(pts) and pts[i] <= b1

    for (canon_p, sid_l, host_l, st_name, sess_l, ev_kind_l, ev_out), st in sorted(merged_host.items()):
        bmap, acct_raw, dom_raw, host_raw, ev_k, sid_raw, sess_raw = st
        ordered_b = sorted(bmap.values(), key=lambda x: (x[0], x[1]))
        if not ordered_b:
            continue
        t_first = ordered_b[0][0]
        a_nid = reg_node("account", acct_raw, t0=t_first, domain=dom_raw, host=host_raw, sid=sid_raw)
        h_nid = reg_node("host", host_raw, t0=t_first)
        if not a_nid or not h_nid:
            continue
        has_lockouts = bool(ev_out == OUTCOME_EFFECT and canon_p in lockouts_by_principal)
        pre_occs: list[tuple[float, float, int, str]] = []
        post_occs: list[tuple[float, float, int, str]] = []
        unlocked_hits: list[tuple[float, tuple[float, str, str], float]] = []
        if has_lockouts:
            for b0, b1, bcnt, pmin, pmax in ordered_b:
                if b0 == b1 or not _has_change_point_in(canon_p, b0, b1):
                    cls, t_lk, r_info = _classify_lockout_at(canon_p, b0)
                    if cls == "compromise":
                        post_occs.append((b0, b1, bcnt, pmin))
                    else:
                        pre_occs.append((b0, b1, bcnt, pmin))
                        if cls == "unlocked" and t_lk is not None and r_info is not None:
                            unlocked_hits.append((t_lk, r_info, b0))
                else:
                    # Bucket straddles a lockout or reactivation: classify ACTUAL observed witnesses (NEVER guess!)
                    if bcnt == 2:
                        for et, epf in ((b0, pmin), (b1, pmax or pmin)):
                            cls, t_lk, r_info = _classify_lockout_at(canon_p, et)
                            if cls == "compromise":
                                post_occs.append((et, et, 1, epf))
                            else:
                                pre_occs.append((et, et, 1, epf))
                                if cls == "unlocked" and t_lk is not None and r_info is not None:
                                    unlocked_hits.append((t_lk, r_info, et))
                    else:
                        w_res = None
                        if witness_resolver is not None:
                            w_probe = {
                                "obs_id": f"STRADDLE:{canon_p}:{sid_l}:{host_l}:{st_name}:{sess_l}:{ev_k}:{b0}",
                                "kind": "kerberos" if ev_k == "kerberos" else "logon",
                                "event_kind": ev_k,
                                "outcome": ev_out, "source": st_name, "session_id": sess_raw,
                                "sid": sid_raw, "domain": dom_raw, "host": host_raw,
                                "subject_typ": "account", "subject_val": acct_raw,
                                "target_typ": "host", "target_val": host_raw,
                            }
                            w_res = witness_resolver.resolve_events(w_probe, b0, b1)
                        if w_res is None or w_res.get("incomplete") or not w_res.get("events"):
                            # Cannot read exact witnesses -> NEVER guess; mark coverage failed & keep out of enabling hops!
                            scan_errors.append(
                                (w_res or {}).get("error")
                                or "stored evidence could not be fully read (straddling lockout bucket)"
                            )
                            ev_cov = _cov.make(
                                "temporal_evidence",
                                eligible=max(1, int(db_scan.get("eligible") or 1)),
                                scanned=int(db_scan.get("scanned") or 0),
                                failed=len(scan_errors),
                                status="failed",
                                reason="stored evidence could not be fully read",
                            )
                            continue
                        evs = w_res["events"]
                        pre_ev = []
                        post_ev = []
                        for et, epf in evs:
                            cls, t_lk, r_info = _classify_lockout_at(canon_p, et)
                            if cls == "compromise":
                                post_ev.append((et, epf))
                            else:
                                pre_ev.append((et, epf))
                                if cls == "unlocked" and t_lk is not None and r_info is not None:
                                    unlocked_hits.append((t_lk, r_info, et))
                        if pre_ev:
                            p0, p1 = pre_ev[0][0], pre_ev[-1][0]
                            p_ref = min(epf for et, epf in pre_ev if et == p0)
                            pre_occs.append((p0, p1, len(pre_ev), p_ref))
                        if post_ev:
                            q0, q1 = post_ev[0][0], post_ev[-1][0]
                            q_ref = min(epf for et, epf in post_ev if et == q0)
                            post_occs.append((q0, q1, len(post_ev), q_ref))
        else:
            pre_occs = [(b0, b1, bcnt, pmin) for b0, b1, bcnt, pmin, _pmax in ordered_b]

        base_kind = "kerberos" if ev_k == "kerberos" else "logon"
        if pre_occs:
            prefs, min_pref = _proof_refs_from_occs(pre_occs)
            oid_pre = _stable_obs_id(
                "AUTH", canon_p, sid_l, host_l, st_name, sess_l, ev_kind_l, ev_out, base_kind, min_pref,
            )
            _add_obs({
                "obs_id": oid_pre,
                "kind": base_kind,
                "event_kind": ev_k,
                "subject_typ": "account", "subject_val": nodes[a_nid]["label"],
                "target_typ": "host", "target_val": host_raw,
                "domain": dom_raw, "host": host_raw, "sid": sid_raw,
                "source": st_name,
                "time_kind": "recurring",
                "t0": pre_occs[0][0], "t1": pre_occs[-1][1],
                "occurrences": pre_occs,
                **prefs,
                "clock_skew_s": source_clock_skew_s(st_name),
                "session_id": sess_raw,
                "outcome": ev_out,
                "summary": f"Logged onto {host_raw}" if ev_out == OUTCOME_EFFECT else f"Failed logon on {host_raw}",
            }, from_nid=a_nid, to_nid=h_nid)
            for t_lk, (tr, rk, roid), t_ok in unlocked_hits:
                unlocked_post_lockout.append({
                    "account": nodes[a_nid]["label"],
                    "principal": canon_p,
                    "host": host_raw,
                    "source": st_name,
                    "t_lock": t_lk,
                    "t_unlock": tr,
                    "t_ok": t_ok,
                    "kind": rk,
                    "logon_obs_id": oid_pre,
                    "react_obs_id": roid,
                })
        if post_occs:
            # Mark ONLY this specific host compromised at its ACTUAL post-lockout success timestamp!
            _mark_host_comp(host_raw, post_occs[0][0])
            prefs, min_pref = _proof_refs_from_occs(post_occs)
            oid_post = _stable_obs_id(
                "AUTH", canon_p, sid_l, host_l, st_name, sess_l, ev_kind_l, ev_out, "compromise_logon", min_pref,
            )
            _add_obs({
                "obs_id": oid_post,
                "kind": "compromise_logon",
                "event_kind": ev_k,
                "subject_typ": "account", "subject_val": nodes[a_nid]["label"],
                "target_typ": "host", "target_val": host_raw,
                "domain": dom_raw, "host": host_raw, "sid": sid_raw,
                "source": st_name,
                "time_kind": "recurring",
                "t0": post_occs[0][0], "t1": post_occs[-1][1],
                "occurrences": post_occs,
                **prefs,
                "clock_skew_s": source_clock_skew_s(st_name),
                "session_id": sess_raw,
                "outcome": ev_out,
                "summary": "Logon after lockout",
            }, from_nid=a_nid, to_nid=h_nid)

    # 3b. Uncapped per-IP `auth_src` streams (NEVER capped at top_sources[:10], exact per-IP outcome!)
    merged_src: dict[tuple, list] = {}
    for (sip_l, _acct_l, _dom_l, sid_l, st_name, sess_l, ev_kind_l, ev_out), sst in (db_scan.get("auth_src") or {}).items():
        bmap, sip_raw, acct_raw, dom_raw, ev_k, sid_raw, sess_raw = sst
        canon_p = resolver.resolve(acct_raw, domain=dom_raw, sid=sid_raw)
        if not canon_p:
            continue
        mkey = (sip_l, canon_p, sid_l, st_name, sess_l, ev_kind_l, ev_out)
        cur = merged_src.get(mkey)
        if cur is None:
            merged_src[mkey] = [bmap, sip_raw, acct_raw, dom_raw, ev_k, sid_raw, sess_raw]
        else:
            _merge_buckets(cur[0], bmap)
            if ("\\" in acct_raw and "\\" not in cur[2]) or (
                ("\\" in acct_raw) == ("\\" in cur[2]) and acct_raw < cur[2]
            ):
                cur[2] = acct_raw

    for (sip_l, canon_p, sid_l, st_name, sess_l, ev_kind_l, ev_out), sst in sorted(merged_src.items()):
        bmap, sip_raw, acct_raw, dom_raw, ev_k, sid_raw, sess_raw = sst
        ordered_b = sorted(bmap.values(), key=lambda x: (x[0], x[1]))
        if not ordered_b:
            continue
        t_first = ordered_b[0][0]
        ip_nid = reg_node("ip", sip_raw, t0=t_first)
        a_nid = reg_node("account", acct_raw, t0=t_first, domain=dom_raw, sid=sid_raw)
        if not ip_nid or not a_nid:
            continue
        src_occs = [(b0, b1, bcnt, pmin) for b0, b1, bcnt, pmin, _pmax in ordered_b]
        total_cnt = sum(b[2] for b in src_occs)
        prefs, min_pref = _proof_refs_from_occs(src_occs)
        oid_src = _stable_obs_id(
            "AUTH_SRC", sip_l, canon_p, sid_l, st_name, sess_l, ev_kind_l, ev_out, min_pref,
        )
        _add_obs({
            "obs_id": oid_src,
            "kind": "logon_source",
            "event_kind": ev_k,
            "subject_typ": "ip", "subject_val": sip_raw,
            "target_typ": "account", "target_val": nodes[a_nid]["label"],
            "domain": dom_raw, "host": "", "sid": sid_raw,
            "source": st_name,
            "time_kind": "recurring",
            "t0": src_occs[0][0], "t1": src_occs[-1][1],
            "occurrences": src_occs,
            **prefs,
            "clock_skew_s": source_clock_skew_s(st_name),
            "session_id": sess_raw,
            "outcome": ev_out,
            "summary": f"Logon source IP ({total_cnt}×)" if ev_out == OUTCOME_EFFECT else f"Failed logon source IP ({total_cnt}×)",
        }, from_nid=ip_nid, to_nid=a_nid)

    # 3c. Fallback ONLY when `auth_block` is absent (summary fixtures without mapper.db):
    #     NEVER promote profile-wide flags (`p.after_lock`, `p.is_compromised`) onto unrelated targets,
    #     and NEVER invent timestamps/outcomes for summary-only `top_sources` or undated targets!
    if not has_auth_block:
        for p in (account_profiles or ()):
            acct = str(p.get("account") or "").strip()
            p_doms = [str(d).strip() for d in (p.get("domains") or ()) if str(d or "").strip()]
            p_dom = p_doms[0] if len(p_doms) == 1 else ""
            p_sid = str(p.get("sid") or "").strip()
            first_t = p.get("first_t") if p.get("first_t") is not None else p.get("first")
            src_p = ""
            tsts = p.get("top_sourcetypes") or ()
            if tsts and isinstance(tsts[0], (list, tuple)) and tsts[0]:
                src_p = str(tsts[0][0])
            src_p = src_p or "auth · log"
            p_tgts = list(p.get("targets") or ())
            p_default_host = str(p_tgts[0].get("host") or p_tgts[0].get("target") or "").strip() if len(p_tgts) == 1 else ""
            a_nid_default = reg_node("account", acct, t0=first_t, domain=p_dom, host=p_default_host, sid=p_sid)
            for t in p_tgts:
                host = str(t.get("host") or t.get("target") or "").strip()
                if not host:
                    continue
                t_raw_t0 = t.get("t0")
                a_nid = reg_node("account", acct, t0=t_raw_t0 if t_raw_t0 is not None else first_t,
                                 domain=p_dom, host=host, sid=p_sid)
                h_nid = reg_node("host", host, t0=t_raw_t0)
                if not a_nid or not h_nid:
                    continue
                canon_p = nodes[a_nid]["principal"]
                ok_n = int(t.get("ok") or 0)
                after_lk = bool(t.get("after_lock"))
                t_src = str(t.get("source") or src_p)
                t_sess = _norm_session_id(t.get("session_id"))
                if t_raw_t0 is None and not t.get("occurrences"):
                    # Summary-only item with unknown time -> canvas context only (never enables/orders!)
                    oid_pl = _stable_obs_id("PROF_LOGON", canon_p, host.lower(), t_src, t_sess, "context", "unknown")
                    _add_obs({
                        "obs_id": oid_pl,
                        "kind": "context",
                        "subject_typ": "account", "subject_val": nodes[a_nid]["label"],
                        "target_typ": "host", "target_val": host,
                        "domain": p_dom, "host": host, "sid": p_sid,
                        "source": t_src,
                        "time_kind": "unknown",
                        "t0": None, "t1": None,
                        "occurrences": [],
                        "proof_refs": [],
                        "clock_skew_s": float(t["clock_skew_s"]) if t.get("clock_skew_s") is not None else source_clock_skew_s(t_src),
                        "session_id": t_sess,
                        "outcome": OUTCOME_INFO,
                        "summary": f"Summary target ({ok_n} OK)",
                    }, from_nid=a_nid, to_nid=h_nid)
                    continue
                ev_out = OUTCOME_EFFECT if (ok_n > 0 or after_lk) else OUTCOME_FAILED
                # Per-target `after_lock` ONLY — never bleed profile-wide `p.after_lock` or `p.is_compromised`!
                is_comp = bool(after_lk and ev_out == OUTCOME_EFFECT)
                occs = list(t.get("occurrences") or ())
                t0_v = float(t_raw_t0) if t_raw_t0 is not None else float(occs[0][0])
                t1_v = float(t["t1"]) if t.get("t1") is not None else (float(occs[-1][1]) if occs else t0_v)
                if is_comp:
                    _mark_host_comp(host, t0_v)
                lbl_l = ("Logon after lockout" if after_lk else
                         (f"Logon ({ok_n} OK, {t.get('bad', 0)} fail)" if (t.get("locked") or t.get("bad"))
                          else f"Logged onto ({ok_n} OK)"))
                if not occs:
                    occs = [(t0_v, t1_v, max(1, ok_n))]
                obs_k = "compromise_logon" if is_comp else "logon"
                oid_pl = _stable_obs_id("PROF_LOGON", canon_p, host.lower(), t_src, t_sess, obs_k, ev_out, f"{t0_v:.3f}")
                _add_obs({
                    "obs_id": oid_pl,
                    "kind": obs_k,
                    "subject_typ": "account", "subject_val": nodes[a_nid]["label"],
                    "target_typ": "host", "target_val": host,
                    "domain": p_dom, "host": host, "sid": p_sid,
                    "source": t_src,
                    "time_kind": "recurring" if len(occs) > 1 else "point",
                    "t0": t0_v, "t1": t1_v,
                    "occurrences": occs,
                    "proof_refs": [],
                    "clock_skew_s": float(t["clock_skew_s"]) if t.get("clock_skew_s") is not None else source_clock_skew_s(t_src),
                    "session_id": t_sess,
                    "outcome": ev_out,
                    "summary": lbl_l,
                }, from_nid=a_nid, to_nid=h_nid)
            # Summary-only `top_sources` (no per-IP timestamp or per-IP outcome): ALWAYS context / unknown / info!
            if a_nid_default:
                canon_d = nodes[a_nid_default]["principal"]
                for src_pair in (p.get("top_sources") or ()):
                    src_s = src_pair[0] if isinstance(src_pair, (list, tuple)) else src_pair
                    cnt = src_pair[1] if isinstance(src_pair, (list, tuple)) and len(src_pair) > 1 else 1
                    sip = str(src_s or "").split(" ", 1)[0].strip()
                    if sip and any(ch.isdigit() for ch in sip):
                        ip_nid = reg_node("ip", sip)
                        if ip_nid:
                            oid_ps = _stable_obs_id("PROF_SRC", sip.lower(), canon_d, src_p)
                            _add_obs({
                                "obs_id": oid_ps,
                                "kind": "context",
                                "subject_typ": "ip", "subject_val": sip,
                                "target_typ": "account", "target_val": nodes[a_nid_default]["label"],
                                "domain": p_dom, "host": p_default_host, "sid": p_sid,
                                "source": src_p,
                                "time_kind": "unknown",
                                "t0": None, "t1": None,
                                "occurrences": [],
                                "proof_refs": [],
                                "clock_skew_s": source_clock_skew_s(src_p),
                                "session_id": "",
                                "outcome": OUTCOME_INFO,
                                "summary": f"Logon source IP summary ({cnt}×)",
                            }, from_nid=ip_nid, to_nid=a_nid_default)

    # 4. Credential exposure observations from model["creds"] (time_kind="valid_interval" + canonical principal revocation!)
    by_ref = (assessment or {}).get("by_ref") or {}
    for r in (model or {}).get("creds") or ():
        ref = r.get("n")
        a_info = by_ref.get(ref) or {}
        tier = a_info.get("tier") or ""
        if tier == "non_secret":
            continue
        acc = str(r.get("account") or "").strip()
        if not acc or acc.lower() == "not named":
            continue
        ct0 = float(r["t0"]) if r.get("t0") is not None else None
        ct1_exp = None
        if r.get("expires_at") is not None:
            ct1_exp = float(r["expires_at"])
        elif r.get("ttl_s") is not None and ct0 is not None:
            ct1_exp = ct0 + float(r["ttl_s"])
        ctype_l = str(a_info.get("cred_type") or r.get("cred_type") or "").lower()
        verdict_l = str(r.get("verdict") or "").lower()
        cred_kind = (
            "token"
            if (any(w in ctype_l for w in ("token", "jwt", "session", "cookie", "bearer")) or verdict_l == "token")
            else "password"
        )
        c_dom = str(r.get("domain") or "").strip()
        c_sid = str(r.get("sid") or "").strip()
        c_sess = _norm_session_id(r.get("session_id"))
        eps = list(dict.fromkeys(str(s["n"]) for s in (r.get("steps") or ()) if isinstance(s, dict) and "n" in s))
        srcs_c = list(r.get("sources") or ())
        src_c = str(srcs_c[0]) if srcs_c else "cred · log"
        lbl_c = f"Credential exposed ({a_info.get('cred_type') or 'secret'})"
        hosts_c = list(r.get("hosts") or ()) or [""]
        c_pref = f"cred:{ref}" if ref else ""
        for h in hosts_c:
            a_nid = reg_node("account", acc, t0=ct0, domain=c_dom, host=h, sid=c_sid)
            if not a_nid:
                continue
            h_nid = reg_node("host", h, t0=ct0) if h else None
            if r.get("revoked_at") is not None:
                rev_at, rev_k = float(r["revoked_at"]), str(r.get("revoked_kind") or "")
            else:
                rev_at, rev_k = _revoked_info_for(
                    acc, ct0, domain=c_dom, host=h, sid=c_sid, cred_kind=cred_kind, session_id=c_sess,
                )
            if h and ct0 is not None and tier in ("compromise", "at_risk"):
                _mark_host_comp(h, ct0)
            canon_a = nodes[a_nid]["principal"]
            oid_cred = _stable_obs_id(
                "CRED", ref or "", canon_a, h, c_dom, c_sid, c_sess, src_c, f"{ct0:.3f}" if ct0 is not None else "",
            )
            _add_obs({
                "obs_id": oid_cred,
                "kind": "cred_exposed",
                "cred_kind": cred_kind,
                "subject_typ": "host" if h_nid else "account", "subject_val": h if h_nid else nodes[a_nid]["label"],
                "target_typ": "account", "target_val": nodes[a_nid]["label"],
                "domain": c_dom, "host": h, "sid": c_sid,
                "source": src_c,
                "time_kind": "valid_interval" if (ct0 is not None and (ct1_exp is not None or rev_at is not None)) else ("point" if ct0 is not None else "unknown"),
                "t0": ct0,
                "t1": ct1_exp if (ct1_exp is not None or rev_at is not None) else (float(r["t1"]) if r.get("t1") is not None else ct0),
                "revoked_at": rev_at,
                "revoked_kind": rev_k,
                "occurrences": [(ct0, ct0, int(r.get("events") or 1), c_pref)] if ct0 is not None else [],
                "proof_refs": [c_pref] if c_pref else [],
                "clock_skew_s": float(r["clock_skew_s"]) if r.get("clock_skew_s") is not None else source_clock_skew_s(src_c),
                "session_id": c_sess,
                "outcome": OUTCOME_EFFECT if tier in ("compromise", "at_risk") else OUTCOME_INFO,
                "summary": lbl_c,
                "cred_ref": str(ref or ""),
            }, from_nid=h_nid, to_nid=a_nid, episodes=eps)

    # 5. Relations from _build_relations (HTTP exploitation, exfil, cred_key bridges, detections; change/context -> canvas ONLY)
    cred_key_accounts: dict[str, list[tuple]] = {}
    cred_key_hosts: dict[str, list[tuple]] = {}
    for r in (relations or ()):
        cat = str(r.get("cat") or "").lower()
        sev = str(r.get("sev") or "low").lower()
        lbl = str(r.get("label") or cat or "linked")
        lbl_l = lbl.lower()
        ft, fv = r.get("from_typ"), r.get("from_val")
        tt, tv = r.get("to_typ"), r.get("to_val")
        t0_r = float(r["t0"]) if r.get("t0") is not None else None
        t1_r = float(r["t1"]) if r.get("t1") is not None else t0_r
        eps_r = list(r.get("episodes") or ())
        srcs_r = list(r.get("sources") or ())
        src_r = str(srcs_r[0]) if srcs_r else (str(r.get("source") or "") or cat or "rel")

        if ft == "cred_key" or str(fv or "").lower() in cred_key_low:
            ck = str(fv or "").lower()
            other = reg_node(tt, tv, t0=t0_r)
            if other:
                if nodes[other]["typ"] == "account":
                    cred_key_accounts.setdefault(ck, []).append((other, tv, t0_r, t1_r, eps_r, src_r))
                else:
                    cred_key_hosts.setdefault(ck, []).append((other, tv, t0_r, t1_r, eps_r, lbl, src_r))
            continue
        if tt == "cred_key" or str(tv or "").lower() in cred_key_low:
            ck = str(tv or "").lower()
            other = reg_node(ft, fv, t0=t0_r)
            if other:
                if nodes[other]["typ"] == "account":
                    cred_key_accounts.setdefault(ck, []).append((other, fv, t0_r, t1_r, eps_r, src_r))
                else:
                    cred_key_hosts.setdefault(ck, []).append((other, fv, t0_r, t1_r, eps_r, lbl, src_r))
            continue

        rel_host = str(fv or "") if str(ft or "").lower() in ("host", "domain", "site") else (
            str(tv or "") if str(tt or "").lower() in ("host", "domain", "site") else ""
        )
        u_nid = reg_node(ft, fv, t0=t0_r, host=rel_host)
        v_nid = reg_node(tt, tv, t0=t0_r, host=rel_host)
        if not u_nid or not v_nid or u_nid == v_nid:
            continue

        is_non_causal = (
            cat in ("change", "context", "mention")
            or (cat == "http" and ("probing" in lbl_l or "enumeration" in lbl_l))
        )
        if is_non_causal:
            obs_k, obs_out = "context", OUTCOME_INFO
        elif cat == "http":
            obs_k, obs_out = "exploit", OUTCOME_EFFECT
            if nodes[v_nid]["typ"] == "host" and t0_r is not None:
                _mark_host_comp(nodes[v_nid]["label"], t0_r)
        elif cat == "cred":
            obs_k, obs_out = "cred_exposed", (OUTCOME_EFFECT if sev in ("high", "medium") else OUTCOME_INFO)
            if nodes[u_nid]["typ"] == "host" and t0_r is not None and obs_out == OUTCOME_EFFECT:
                _mark_host_comp(nodes[u_nid]["label"], t0_r)
        elif cat == "logon":
            if has_auth_block and nodes[u_nid]["typ"] == "account" and nodes[v_nid]["typ"] == "host":
                # Uncapped per-event auth_block rows already supply exact causal logon facts;
                # never let summary logon_rows promote or duplicate causal logons!
                obs_k, obs_out = "context", OUTCOME_INFO
            elif t0_r is None:
                obs_k, obs_out = "context", OUTCOME_INFO
            else:
                is_comp_l = ("after lockout" in lbl_l)
                obs_k = "compromise_logon" if is_comp_l else "logon"
                obs_out = OUTCOME_EFFECT
                if is_comp_l and nodes[v_nid]["typ"] == "host":
                    _mark_host_comp(nodes[v_nid]["label"], t0_r)
        elif cat in ("exfil", "ids_cmd"):
            obs_k, obs_out = "execution", OUTCOME_EFFECT
        elif cat == "detection" and sev == "high":
            # Provenance ONLY (never title words): only detections emitted by the logons analyser
            # (rule in _LOGON_ANALYSER_RULES, or synthetic 'logons · <st>' source when rule is absent)
            # are deferred to auth_block / classified as logon observations.
            rel_rules = {str(x).strip().lower() for x in (r.get("rules") or ()) if str(x or "").strip()}
            if r.get("rule"):
                rel_rules.add(str(r["rule"]).strip().lower())
            rel_sources = [str(x or "").strip() for x in (r.get("sources") or ())]
            if src_r:
                rel_sources.append(src_r)
            is_logon_det = bool(
                (rel_rules and rel_rules.issubset(_LOGON_ANALYSER_RULES))
                or (not rel_rules and any(s.lower().startswith("logons ·") for s in rel_sources))
            )
            if is_logon_det:
                if has_auth_block:
                    obs_k, obs_out = "context", OUTCOME_INFO
                else:
                    obs_k = "compromise_logon" if (rel_rules & {"auth.valid", "auth.external_ip"}) else "logon"
                    obs_out = OUTCOME_EFFECT
            else:
                obs_k, obs_out = "execution", OUTCOME_EFFECT
        else:
            obs_k, obs_out = "context", OUTCOME_INFO

        rel_ck = "token" if any(w in lbl_l for w in ("token", "jwt", "session", "cookie", "bearer")) else "password"
        rel_sess = _norm_session_id(r.get("session_id"))
        if obs_k == "cred_exposed" and nodes[v_nid]["typ"] == "account":
            rev_c, rev_ck = _revoked_info_for(
                nodes[v_nid]["label"], t0_r, host=rel_host, cred_kind=rel_ck,
                session_id=rel_sess,
            )
        else:
            rev_c, rev_ck = None, ""
        oid_rel = _stable_obs_id(
            "REL", u_nid, v_nid, cat, lbl, src_r, rel_sess, obs_k, obs_out, f"{t0_r:.3f}" if t0_r is not None else "",
        )
        rel_pref = f"ep:{eps_r[0]}" if eps_r else ""
        _add_obs({
            "obs_id": oid_rel,
            "kind": obs_k,
            "cred_kind": rel_ck if obs_k == "cred_exposed" else "",
            "subject_typ": nodes[u_nid]["typ"], "subject_val": nodes[u_nid]["label"],
            "target_typ": nodes[v_nid]["typ"], "target_val": nodes[v_nid]["label"],
            "host": rel_host,
            "source": src_r,
            "time_kind": "valid_interval" if rev_c is not None else ("point" if t0_r is not None else "unknown"),
            "t0": t0_r, "t1": None if rev_c is not None else t1_r,
            "revoked_at": rev_c, "revoked_kind": rev_ck,
            "occurrences": [(t0_r, t1_r if t1_r is not None else t0_r, int(r.get("count") or 1), rel_pref)] if t0_r is not None else [],
            "proof_refs": [rel_pref] if rel_pref else [],
            "clock_skew_s": float(r["clock_skew_s"]) if r.get("clock_skew_s") is not None else source_clock_skew_s(src_r),
            "session_id": rel_sess,
            "outcome": obs_out,
            "summary": lbl,
        }, from_nid=u_nid, to_nid=v_nid, episodes=eps_r)

    for ck, accts in sorted(cred_key_accounts.items()):
        for a_nid, a_val, at0, at1, aeps, asrc in accts:
            for h_nid, h_val, ht0, ht1, heps, hlbl, hsrc in cred_key_hosts.get(ck, ()):
                ct0 = ht0 if ht0 is not None else at0
                ct1 = ht1 if ht1 is not None else at1
                rev_c, rev_ck = _revoked_info_for(a_val, ct0, host=h_val, cred_kind="password")
                if ct0 is not None:
                    _mark_host_comp(h_val, ct0)
                oid_ck = _stable_obs_id("CK", ck, a_nid, h_nid, hlbl, f"{ct0:.3f}" if ct0 is not None else "")
                _add_obs({
                    "obs_id": oid_ck,
                    "kind": "cred_exposed",
                    "cred_kind": "password",
                    "subject_typ": "host", "subject_val": h_val,
                    "target_typ": "account", "target_val": nodes[a_nid]["label"],
                    "host": h_val,
                    "source": hsrc or asrc or "cred",
                    "time_kind": "valid_interval" if rev_c is not None else ("point" if ct0 is not None else "unknown"),
                    "t0": ct0, "t1": None if rev_c is not None else ct1, "revoked_at": rev_c, "revoked_kind": rev_ck,
                    "occurrences": [(ct0, ct1 if ct1 is not None else ct0, 1, "")] if ct0 is not None else [],
                    "proof_refs": [],
                    "clock_skew_s": source_clock_skew_s(hsrc or asrc),
                    "session_id": "",
                    "outcome": OUTCOME_EFFECT,
                    "summary": f"Mapped credential ({hlbl})",
                }, from_nid=h_nid, to_nid=a_nid, episodes=list(heps) + list(aeps))

    # 6. Register all assessment targets as nodes (even if their only relation was non-causal context)
    for c in (assessment or {}).get("credentials") or ():
        acc = str(c.get("account") or "").strip()
        hs_c = [str(h).strip() for h in (c.get("hosts") or ()) if str(h or "").strip()]
        if acc and acc.lower() != "not named":
            reg_node("account", acc, host=(hs_c[0] if len(hs_c) == 1 else ""))
        for h in hs_c:
            reg_node("host", h)
    for b in (assessment or {}).get("blast_radius") or ():
        reg_node(b.get("kind") or "account", b.get("asset"))

    # 7. Select Main Anchor (deterministic priority: key account > compromised profile > key > blast radius)
    candidates = []
    seen_cand = set()

    def push_cand(nid, prio):
        if nid and nid in nodes and nid not in seen_cand:
            seen_cand.add(nid)
            n = nodes[nid]
            candidates.append((prio, n["t0"] if n["t0"] is not None else float("inf"), n["label"].lower(), n))

    def _lookup_acct_nid(val_s: str, *, host: str = "") -> str | None:
        low = str(val_s or "").strip().lower()
        if not low:
            return None
        if low in nid_by_low:
            return nid_by_low[low]
        p_can = resolver.resolve(low, host=host)
        if p_can and nids_by_principal.get(p_can):
            return nids_by_principal[p_can][0]
        bare = _bare_acct(low)
        if resolver.is_unambiguous_bare(bare) and bare in nid_by_bare_acct:
            return nid_by_bare_acct[bare]
        return None

    for k in (keys or ()):
        nid = nid_by_low.get(str(k).lower()) or _lookup_acct_nid(str(k))
        if nid and nodes[nid]["typ"] == "account":
            push_cand(nid, 0)
    for p in (account_profiles or ()):
        nid = _lookup_acct_nid(str(p.get("account") or ""))
        if nid:
            push_cand(nid, 1 if p.get("compromise_tier") == "compromise" else (2 if p.get("compromise_tier") == "at_risk" else 3))
    for k in (keys or ()):
        nid = nid_by_low.get(str(k).lower())
        if nid:
            push_cand(nid, 2)
    for b in (assessment or {}).get("blast_radius") or ():
        nid = nid_by_low.get(str(b.get("asset") or "").lower())
        if nid:
            push_cand(nid, 4 if b.get("tier") == "compromise" else 5)

    candidates.sort(key=lambda x: (x[0], x[1], x[2]))
    anchor_node = None
    if anchor_override:
        ov_low = str(anchor_override).strip().lower()
        ov_nid = anchor_override if anchor_override in nodes else (nid_by_low.get(ov_low) or _lookup_acct_nid(ov_low))
        if ov_nid and ov_nid in nodes:
            anchor_node = nodes[ov_nid]
    if anchor_node is None and candidates:
        anchor_node = candidates[0][3]

    if anchor_node is None:
        return {
            "anchor_node": None, "anchor_obs_id": "", "nodes": nodes, "candidates": [],
            "nid_by_low": nid_by_low, "nid_by_bare_acct": nid_by_bare_acct,
            "nids_by_principal": nids_by_principal,
            "observations": observations, "links": links, "aliases": aliases_list,
            "obs_by_entity": obs_by_entity, "obs_entity_meta": obs_entity_meta,
            "compromised_hosts": compromised_hosts, "coverage": ev_cov,
            "witness_resolver": witness_resolver,
            "unlocked_post_lockout": unlocked_post_lockout,
        }

    # Build anchor root observation
    anc_nid = anchor_node["id"]
    anc_obs_id = f"ANCHOR:{anc_nid}"
    anc_t0 = anchor_node.get("t0")
    observations.append({
        "obs_id": anc_obs_id,
        "kind": "anchor",
        "subject_typ": anchor_node["typ"], "subject_val": anchor_node["label"],
        "target_typ": anchor_node["typ"], "target_val": anchor_node["label"],
        "source": "anchor",
        "time_kind": "point" if anc_t0 is not None else "unknown",
        "t0": anc_t0, "t1": anc_t0,
        "occurrences": [(anc_t0, anc_t0, 1)] if anc_t0 is not None else [],
        "clock_skew_s": 0.0,
        "session_id": "",
        "outcome": OUTCOME_EFFECT,
        "summary": f"Anchor {anchor_node['label']}",
    })
    obs_entity_meta[anc_obs_id] = {"from_nid": anc_nid, "to_nid": anc_nid, "label": anchor_node["label"], "episodes": []}

    # 8. Build strictly directed causal links (`enables` and scoped `precedes`) + `context` links for canvas
    #    Key entity transitions by CANONICAL PRINCIPAL (so DOMAIN\u <-> u@domain join, while distinct
    #    domains and distinct local hosts stay strictly separate!).
    def _node_key(nid: str) -> tuple[str, str]:
        nd = nodes[nid]
        nt = nd["typ"]
        if nt == "account":
            return nt, nd.get("principal") or resolver.resolve(nd["label"])
        return nt, _canon_val(nt, nd["label"], alias_map)

    by_from_entity: dict[tuple[str, str], list[dict]] = {}
    by_host_target: dict[tuple[str, str], list[dict]] = {}
    for o in observations:
        if o["obs_id"] == anc_obs_id:
            continue
        meta = obs_entity_meta.get(o["obs_id"]) or {}
        fn = meta.get("from_nid")
        tn = meta.get("to_nid")
        if fn and fn in nodes:
            by_from_entity.setdefault(_node_key(fn), []).append(o)
        if tn and tn in nodes and tn != fn:
            tk = _node_key(tn)
            if tk[0] == "host" and str(o.get("kind") or "").lower() in (
                "execution", "exploit", "cred_access", "exfil", "compromise_logon", "logon",
            ):
                by_host_target.setdefault(tk, []).append(o)

    seen_link_pairs = set()

    def _emit_link(u_id: str, v_id: str, ek: str, scope_kind: str, shared_ent: str, reason: str,
                   t0=None, t1=None, anchor_entry: bool = False):
        if u_id == v_id:
            return
        k_pair = (u_id, v_id, ek)
        if k_pair in seen_link_pairs:
            return
        seen_link_pairs.add(k_pair)
        links.append({
            "link_id": _stable_obs_id("EL", u_id, v_id, ek, scope_kind, shared_ent),
            "from_obs": u_id, "to_obs": v_id,
            "edge_kind": ek,
            "scope_kind": scope_kind,
            "shared_entity": shared_ent,
            "reason": reason,
            "t0": t0, "t1": t1,
            "anchor_entry": anchor_entry,
        })

    # 8a. Anchor root -> every observation whose subject is the anchor canonical entity
    anc_key = _node_key(anc_nid)
    for o in by_from_entity.get(anc_key, ()):
        okind = str(o.get("kind") or "").lower()
        if okind in ("context", "revocation", "reactivation"):
            _emit_link(anc_obs_id, o["obs_id"], "context", "", f"{anc_key[0]}:{anc_key[1]}",
                       str(o.get("summary") or "context"), t0=o.get("t0"), t1=o.get("t1"))
        else:
            ek_a = "enables" if o.get("outcome") == OUTCOME_EFFECT else "context"
            _emit_link(anc_obs_id, o["obs_id"], ek_a,
                       "credential" if anc_key[0] == "account" else "host",
                       f"{anc_key[0]}:{anc_key[1]}",
                       str(o.get("summary") or "start"), t0=o.get("t0"), t1=o.get("t1"), anchor_entry=True)

    # 8b. Observation-to-observation strictly directed causal transitions
    for u in observations:
        u_id = u["obs_id"]
        if u_id == anc_obs_id or u.get("kind") in ("context", "revocation", "reactivation"):
            continue
        u_meta = obs_entity_meta.get(u_id) or {}
        u_to = u_meta.get("to_nid")
        if not u_to or u_to not in nodes:
            continue
        mid_typ, mid_val = _node_key(u_to)
        u_kind = str(u.get("kind") or "").lower()
        u_out = str(u.get("outcome") or "").lower()
        u_accts = _obs_accounts(u, alias_map, resolver)
        u_sess = str(u.get("session_id") or "").strip().lower()

        cand_vs = list(by_from_entity.get((mid_typ, mid_val), ()))
        if mid_typ == "host":
            seen_v = {v["obs_id"] for v in cand_vs}
            for v in by_host_target.get((mid_typ, mid_val), ()):
                if v["obs_id"] not in seen_v:
                    cand_vs.append(v)
                    seen_v.add(v["obs_id"])

        for v in cand_vs:
            v_id = v["obs_id"]
            if v_id == u_id or v.get("kind") in ("revocation", "reactivation"):
                continue
            v_kind = str(v.get("kind") or "").lower()
            if v_kind == "context":
                _emit_link(u_id, v_id, "context", "", f"{mid_typ}:{mid_val}",
                           str(v.get("summary") or "context"), t0=v.get("t0"), t1=v.get("t1"))
                continue

            v_accts = _obs_accounts(v, alias_map, resolver)
            v_sess = str(v.get("session_id") or "").strip().lower()
            same_acct = bool(u_accts & v_accts)
            same_sess = bool(u_sess and v_sess and u_sess == v_sess)

            if mid_typ == "host":
                if same_acct or same_sess:
                    ek = "enables" if u_out == OUTCOME_EFFECT else "precedes"
                    sk = "session" if same_sess else "credential"
                    _emit_link(u_id, v_id, ek, sk, f"host:{mid_val}",
                               str(v.get("summary") or "follow-on"), t0=v.get("t0"), t1=v.get("t1"))
                elif u_kind in _COMPROMISE_KINDS and u_out == OUTCOME_EFFECT and v_kind in (
                    "cred_exposed", "cred_access", "execution", "exploit", "logon", "compromise_logon",
                ):
                    _emit_link(u_id, v_id, "enables", "host", f"host:{mid_val}",
                               str(v.get("summary") or "host pivot"), t0=v.get("t0"), t1=v.get("t1"))
                else:
                    _emit_link(u_id, v_id, "context", "", f"host:{mid_val}",
                               str(v.get("summary") or "shared host"), t0=v.get("t0"), t1=v.get("t1"))
            elif mid_typ == "account":
                if u_kind == "cred_exposed":
                    _emit_link(u_id, v_id, "enables", "credential", f"account:{mid_val}",
                               str(v.get("summary") or "credential use"), t0=v.get("t0"), t1=v.get("t1"))
                elif u_kind == "logon_source":
                    _emit_link(u_id, v_id, "precedes", "credential", f"account:{mid_val}",
                               str(v.get("summary") or "logon"), t0=v.get("t0"), t1=v.get("t1"))
                elif u_out == OUTCOME_EFFECT:
                    _emit_link(u_id, v_id, "enables", "credential", f"account:{mid_val}",
                               str(v.get("summary") or "account activity"), t0=v.get("t0"), t1=v.get("t1"))
                else:
                    _emit_link(u_id, v_id, "context", "", f"account:{mid_val}",
                               str(v.get("summary") or "co-occurrence"), t0=v.get("t0"), t1=v.get("t1"))
            else:
                if same_sess:
                    _emit_link(u_id, v_id, "precedes", "session", f"session:{u_sess}",
                               str(v.get("summary") or "session"), t0=v.get("t0"), t1=v.get("t1"))
                else:
                    _emit_link(u_id, v_id, "context", "", f"{mid_typ}:{mid_val}",
                               str(v.get("summary") or "context"), t0=v.get("t0"), t1=v.get("t1"))

    # 8c. Linear O(K log K) same-canonical-account causal progression across effect observations
    #     (and logon -> effect follow-ons for the same canonical principal, NEVER logon -> logon).
    #     Gated by `hop_status` (clock skew, revocation/reset, unknown time, session scope).
    for (ek_typ, ek_val), obs_lst in by_from_entity.items():
        if ek_typ != "account":
            continue
        acct_eff = [
            o for o in obs_lst
            if str(o.get("kind") or "").lower() in ("execution", "exploit", "compromise_logon", "cred_access", "exfil")
            and str(o.get("outcome") or "").lower() == OUTCOME_EFFECT
        ]
        acct_eff.sort(key=lambda o: (_first_obs_t(o) is None, _first_obs_t(o) or 0.0, o["obs_id"]))
        n_ae = len(acct_eff)
        if n_ae >= 2:
            for i in range(n_ae - 1):
                u = acct_eff[i]
                tu = _first_obs_t(u)
                nxt = acct_eff[i + 1]
                _emit_link(
                    u["obs_id"], nxt["obs_id"], "precedes", "credential", f"account:{ek_val}",
                    str(nxt.get("summary") or "same-account follow-on"), t0=nxt.get("t0"), t1=nxt.get("t1"),
                )
                if tu is not None:
                    _us, _ns, sk_n = _pair_clock_skew(u, nxt)
                    tn = _first_obs_t(nxt)
                    if tn is None or (sk_n > 0 and tn <= tu + sk_n):
                        for j in range(i + 2, n_ae):
                            v = acct_eff[j]
                            tv = _first_obs_t(v)
                            if tv is None:
                                continue
                            _u2, _v2, sk_v = _pair_clock_skew(u, v)
                            if tv > tu + sk_v:
                                _emit_link(
                                    u["obs_id"], v["obs_id"], "precedes", "credential", f"account:{ek_val}",
                                    str(v.get("summary") or "same-account follow-on"), t0=v.get("t0"), t1=v.get("t1"),
                                )
                                break
        if n_ae >= 1:
            timed_eff = [(tv, o) for o in acct_eff for tv in (_first_obs_t(o),) if tv is not None]
            eff_ts = [x[0] for x in timed_eff]
            if eff_ts:
                acct_logons = [
                    o for o in obs_lst
                    if str(o.get("kind") or "").lower() == "logon"
                    and str(o.get("outcome") or "").lower() == OUTCOME_EFFECT
                ]
                for lg in acct_logons:
                    occs_lg = _obs_occurrences(lg)
                    occ_ts = sorted({o0 for o0, _o1, _c in occs_lg}) if occs_lg else (
                        [float(lg["t0"])] if lg.get("t0") is not None else []
                    )
                    for t_occ in occ_ts:
                        pos = bisect.bisect_left(eff_ts, t_occ)
                        if pos < len(timed_eff):
                            v0 = timed_eff[pos][1]
                            _emit_link(
                                lg["obs_id"], v0["obs_id"], "precedes", "credential", f"account:{ek_val}",
                                str(v0.get("summary") or "same-account follow-on"), t0=v0.get("t0"), t1=v0.get("t1"),
                            )
                            _us, _vs, sk_0 = _pair_clock_skew(lg, v0)
                            if sk_0 > 0 and timed_eff[pos][0] <= t_occ + sk_0:
                                pos2 = bisect.bisect_right(eff_ts, t_occ + sk_0)
                                if pos2 < len(timed_eff):
                                    v2 = timed_eff[pos2][1]
                                    _emit_link(
                                        lg["obs_id"], v2["obs_id"], "precedes", "credential", f"account:{ek_val}",
                                        str(v2.get("summary") or "same-account follow-on"), t0=v2.get("t0"), t1=v2.get("t1"),
                                    )

    return {
        "anchor_node": anchor_node,
        "anchor_obs_id": anc_obs_id,
        "nodes": nodes,
        "candidates": candidates,
        "nid_by_low": nid_by_low,
        "nid_by_bare_acct": nid_by_bare_acct,
        "nids_by_principal": nids_by_principal,
        "observations": observations,
        "links": links,
        "aliases": aliases_list,
        "obs_by_entity": obs_by_entity,
        "obs_entity_meta": obs_entity_meta,
        "compromised_hosts": compromised_hosts,
        "coverage": ev_cov,
        "witness_resolver": witness_resolver,
        "unlocked_post_lockout": unlocked_post_lockout,
    }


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
    link_list = result.get("links") or []
    hyps = list(((result.get("inference") or {}).get("hypotheses") or {}).values())
    occ_count = 0
    for tbl in EV_TABLES:
        con.execute(f"DELETE FROM {tbl}")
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
    hyp_rows = []
    for h in hyps:
        hyp_rows.append((
            str(h.get("hyp_id") or ""), str(h.get("anchor_id") or ""), str(h.get("target_id") or ""),
            str(h.get("status") or "unlinked"), str(h.get("status_text") or STATUS_TEXT["unlinked"]),
            int(h.get("hop_count") or 0), json.dumps(h.get("hops") or []),
            str(h.get("blocked_reason") or ""), 1 if h.get("incomplete") else 0,
        ))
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
        con = sqlite3.connect(f"file:{dbp.as_posix()}?mode=ro", uri=True, timeout=5.0)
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
        hyps = {}
        for r in con.execute("SELECT * FROM ev_hypothesis"):
            h = dict(zip(
                ("hyp_id", "anchor_id", "target_id", "status", "status_text",
                 "hop_count", "hops_json", "blocked_reason", "incomplete"),
                r,
            ))
            h["hops"] = json.loads(h.pop("hops_json") or "[]")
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
