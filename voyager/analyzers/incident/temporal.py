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

import heapq
import json
import re
import sqlite3
import zlib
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
            elif rule in ("leak.secret", "leak.key", "leak.kerb_hash", "net.creds", "kerb.hash_dump"):
                obs_kind = "cred_access"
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


def compact_occurrences(timestamps, bucket_s: float = 60.0) -> list[tuple[float, float, int]]:
    """Compact raw timestamps into sorted (t_start, t_end, count) occurrence spans within `bucket_s`
    so recurring observations stay compact at 1.6M events without collapsing across real time gaps."""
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
    pts.sort(key=lambda x: (x[0], x[1]))
    out: list[tuple[float, float, int]] = []
    cur_t0, cur_t1, cur_n = pts[0]
    for t0, t1, n in pts[1:]:
        if bucket_s > 0 and t0 <= cur_t1 + bucket_s:
            if t1 > cur_t1:
                cur_t1 = t1
            cur_n += n
        else:
            out.append((cur_t0, cur_t1, cur_n))
            cur_t0, cur_t1, cur_n = t0, t1, n
    out.append((cur_t0, cur_t1, cur_n))
    return out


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
        self._records: list[tuple[str, str, str, str, str, bool, str]] = []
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
        self._records.append((raw_low, bare, dom, hs, sid_l, bool(is_local_sam), scope))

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


def _obs_occurrences(obs: dict) -> list[tuple[float, float, int]]:
    occs = obs.get("occurrences")
    if occs:
        out = []
        for it in occs:
            if isinstance(it, (list, tuple)) and len(it) >= 2 and it[0] is not None:
                t0 = float(it[0])
                t1 = float(it[1]) if it[1] is not None else t0
                cnt = int(it[2]) if len(it) >= 3 and it[2] is not None else 1
                out.append((t0, max(t0, t1), max(1, cnt)))
            elif isinstance(it, (int, float)):
                out.append((float(it), float(it), 1))
        if out:
            out.sort(key=lambda x: (x[0], x[1]))
            return out
    t0 = obs.get("t0")
    if t0 is None:
        return []
    ft0 = float(t0)
    ft1 = float(obs["t1"]) if obs.get("t1") is not None else ft0
    return [(ft0, max(ft0, ft1), 1)]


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
    if not rev_ctx or u_t0 is None or str(u.get("kind") or "").strip().lower() != "cred_exposed" or not u_accts:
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
) -> tuple[str, float | None]:
    """Evaluate forward temporal validity of moving from `u` (arrived at `u_arr`) to `v`.
    Returns `(state, next_arr)` where state is one of:
      - 'ok': strictly ordered forward transition with earliest valid arrival time `next_arr`
      - 'used_after_reset': same principal succeeded logging on after its password was reset
      - 'ambiguous': unknown timestamp OR cross-source clock uncertainty intervals overlap
      - 'revoked': `u` expired or was invalidated before `v`
      - 'before': `v` strictly ended before `u_arr - comb_skew`
    """
    u_skew, v_skew, comb_skew = (0.0, 0.0, 0.0) if anchor_link else _pair_clock_skew(u, v)

    v_kind = str(v.get("time_kind") or "point").strip().lower()
    if v_kind == "unknown" or (v.get("t0") is None and not v.get("occurrences")):
        return "ambiguous", None

    if v_kind == "recurring":
        occs = _obs_occurrences(v)
        if not occs:
            return "ambiguous", None
        saw_ambig = False
        saw_used_after_reset = False
        saw_revoked = False
        for o0, o1, _ in occs:
            rev_st = _check_revocation_at(u, v, o0, u_skew, v_skew, rev_ctx)
            if rev_st == "used_after_reset":
                saw_used_after_reset = True
                continue
            if rev_st == "revoked":
                saw_revoked = True
                continue
            if o1 < u_arr - comb_skew:
                continue
            if comb_skew > 0 and o1 < u_arr + comb_skew and o0 <= u_arr + comb_skew:
                saw_ambig = True
                continue
            return "ok", max(u_arr, o0)
        if saw_used_after_reset:
            return "used_after_reset", occs[-1][0]
        if saw_ambig:
            return "ambiguous", None
        if saw_revoked:
            return "revoked", None
        return "before", None

    v0 = float(v["t0"])
    v1 = float(v["t1"]) if v.get("t1") is not None else v0
    if v1 < v0:
        v1 = v0

    rev_st = _check_revocation_at(u, v, v0, u_skew, v_skew, rev_ctx)
    if rev_st == "used_after_reset":
        return "used_after_reset", v0
    if rev_st == "revoked":
        return "revoked", None

    if v1 < u_arr - comb_skew:
        return "before", None

    # Cross-source symmetric clock overlap: if `v` is a point/short window whose entire span lies
    # within `u_arr ± comb_skew`, the true temporal order between the two sources cannot be established!
    if comb_skew > 0 and v0 < u_arr + comb_skew and v1 <= u_arr + comb_skew:
        return "ambiguous", None

    return "ok", max(u_arr, v0)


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


def build_temporal_model(
    anchor_id: str,
    observations: list[dict],
    links: list[dict] | None = None,
    aliases: list[tuple] | None = None,
    *,
    shared_infra: set[str] | tuple[str, ...] | list[str] = (),
    compromised_hosts: dict[str, float] | None = None,
    max_expansions: int | None = None,
) -> dict:
    """Build dual-projection temporal evidence model (canvas + strictly directed causal inference).

    Shared-infrastructure rule (NO degree threshold):
      - Any host/proxy switching from account A to a different account B requires a compromise or
        credential-access observation on that host strictly before B's exposure/use (unless same
        canonical account or same non-empty session_id).
    Scoped `precedes` rule:
      - `precedes` links are traversed ONLY when explicitly scoped (`session`, `credential`, or
        compromised `host`); unscoped co-occurrence is treated as `context` (canvas only).
    """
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

    # Build evidence-backed PrincipalResolver across all observations + explicit aliases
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

    # Precompute canonical account principals per observation and structured revocation/reactivation index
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

    # Derive earliest compromise / credential-access time per host directly from real observations
    # (merged with any explicitly supplied compromised_hosts map) — ZERO degree threshold!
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

    all_links = [dict(lk) for lk in (links or ()) if lk.get("from_obs") and lk.get("to_obs")]

    # Build gated directed inference adjacency (ONLY enables & scoped precedes; NEVER context/mention/change/reverse)
    gated_adj: dict[str, list[dict]] = {oid: [] for oid in obs_by_id}
    for lk in all_links:
        ek = str(lk.get("edge_kind") or "").strip().lower()
        if ek not in INFERENCE_EDGE_KINDS:
            continue
        u_id = str(lk["from_obs"])
        v_id = str(lk["to_obs"])
        u = obs_by_id.get(u_id)
        v = obs_by_id.get(v_id)
        if u is None or v is None or u_id == v_id:
            continue

        # Auditor C(2): transport-only success (e.g. HTTP 2xx) or sent attempt or failed step NEVER enables
        u_out = str(u.get("outcome") or OUTCOME_INFO).strip().lower()
        if ek == "enables" and u_out in NON_ENABLING_OUTCOMES:
            continue

        u_accts = accts_by_obs.get(u_id) or set()
        v_accts = accts_by_obs.get(v_id) or set()
        same_acct = bool(u_accts & v_accts)
        diff_acct = bool(u_accts and v_accts and not same_acct)
        u_sess = str(u.get("session_id") or "").strip().lower()
        v_sess = str(v.get("session_id") or "").strip().lower()
        same_sess = bool(u_sess and v_sess and u_sess == v_sess)
        diff_sess = bool(u_sess and v_sess and u_sess != v_sess)

        scope_kind, sh = _link_scope(lk, alias_map)
        # Finding 6: `precedes` MUST be explicitly scoped by session, credential, or host; unscoped is context!
        if ek == "precedes" and (scope_kind not in VALID_PRECEDES_SCOPES or not sh):
            continue

        # Gap 1: credential-scoped edges NEVER bridge two distinct canonical principals (different domains or local hosts)
        if diff_acct and not same_sess and scope_kind == "credential":
            continue

        # Finding 5: Shared host/proxy bridging between DIFFERENT accounts requires a compromise or
        # credential-access observation on that host (NO degree cap!). If the host has NO compromise
        # observation at all -> unlinked. If the host WAS compromised, keep the edge in gated_adj so
        # `_eval_hop_time` enforces strict temporal order (yielding "not possible: happened before"
        # when target's exposure/use preceded the compromise!).
        if sh and sh in shared_set and not (same_acct or same_sess):
            host_name = sh.split(":", 1)[-1] if ":" in sh else sh
            if comp_host_t.get(host_name) is None:
                continue
        if diff_acct and not same_sess and scope_kind == "host":
            host_name = sh.split(":", 1)[-1] if ":" in sh else sh
            if comp_host_t.get(host_name) is None:
                continue
        if diff_sess and not (ek == "enables" and same_acct):
            continue

        gated_adj[u_id].append(lk)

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
                st, nxt_t = _eval_hop_time(u, arr_t, v, anchor_link=is_anc_link, rev_ctx=rev_ctx)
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

    return {
        "anchor_id": anc_id,
        "observations": list(obs_by_id.values()),
        "aliases": alias_rows,
        "links": all_links,
        "canvas": {"observations": list(obs_by_id.values()), "links": all_links},
        "inference": {
            "anchor_id": anc_id,
            "hypotheses": hypotheses,
            "paths": paths_out,
            "post_reset_uses": post_reset_uses,
            "search_incomplete": bool(search_incomplete),
            "incomplete_reason": incomplete_reason,
        },
    }


def _extract_rev_from_raw(t_v, h_v, src_v: str, raw_v, out_list: list[dict], fam_mod_ref: list):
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
    sess_v = str(
        flds.get("target_logon_id") or flds.get("subject_logon_id") or flds.get("session_id") or ""
    ).strip()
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
    })


def _scan_mapper_db_ro(ed: str | Path | None) -> dict:
    """Read-only streaming scan of stored mapper.db rows (`auth_block`, `anom_hit`, `kind_ex` + `sample_ev`)
    using `?mode=ro` (ZERO DDL, ZERO writes).

    Memory bound:
      - Streams every SQLite cursor inline with `_REV_PRECHECK_RE` so non-matching rows are discarded
        immediately (never accumulated in a raw list).
      - Compacts recurring auth occurrences into 60s spans per `(account, domain, host, source, outcome)`.
    Coverage integrity:
      - Records any SQLite or decompression failure in `out["errors"]` (NEVER silently swallowed).
    """
    out = {
        "auth_recurring": {},   # (acct_low, dom_low, host_low, source, outcome) -> [t0, t1, cur_w0, cur_w1, cur_n, occs, raw_acct, raw_dom, raw_host, kind, sid]
        "revocations": [],      # [{raw_account, domain, host, sid, t, kind, source, session_id, summary}]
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
    try:
        con = sqlite3.connect(f"file:{dbp.as_posix()}?mode=ro", uri=True, timeout=5.0)
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}

        if "auth_block" in tables:
            out["eligible"] += 1
            rec_map = out["auth_recurring"]
            auth_err = False
            for (blob,) in con.execute("SELECT data FROM auth_block ORDER BY tmin, id"):
                if not blob:
                    continue
                try:
                    lines = zlib.decompress(blob).decode("utf-8", errors="replace").splitlines()
                except (zlib.error, OSError, ValueError) as exc:
                    if not auth_err:
                        out["errors"].append(f"stored evidence could not be fully read (auth_block: {type(exc).__name__})")
                        auth_err = True
                    continue
                for ln in lines:
                    if not ln:
                        continue
                    try:
                        item = json.loads(ln)
                        if not isinstance(item, list) or len(item) < 3:
                            continue
                        t_val, _, ev = item[0], item[1], item[2]
                        if not isinstance(ev, dict):
                            continue
                    except ValueError:
                        continue
                    t = float(t_val) if t_val is not None else None
                    acct_raw = str(ev.get("account") or "").strip()
                    dom_raw = str(ev.get("target") or ev.get("domain") or "").strip()
                    bare, _, _ = _parse_account_parts(acct_raw, dom_raw)
                    if not bare:
                        continue
                    host_raw = str(ev.get("target_host") or ev.get("host") or "").strip()
                    host_l = host_raw.lower()
                    sid_raw = str(ev.get("sid") or ev.get("target_sid") or ev.get("subject_sid") or "").strip()
                    st_name = str(ev.get("sourcetype") or "auth").strip()
                    res_l = str(ev.get("result") or "").strip().lower()
                    code_s = str(ev.get("code") or "").strip()
                    eid = code_s.split(" ", 1)[0] if code_s else ""
                    ev_kind = str(ev.get("kind") or "logon")
                    if res_l != "success" or eid in (
                        "4722", "4723", "4724", "4725", "4726", "4740", "4767", "4634", "4647",
                    ) or ev_kind not in ("logon", "kerberos"):
                        rev_k = revocation_kind_from_fields(
                            "windows_security" if eid.isdigit() else st_name,
                            {"event_id": eid, "result": res_l, "meaning": ev.get("meaning") or "", "action": ev_kind},
                        )
                        if rev_k and t is not None:
                            out["revocations"].append({
                                "raw_account": acct_raw, "domain": dom_raw, "host": host_raw, "sid": sid_raw,
                                "t": t, "kind": rev_k, "source": st_name,
                                "session_id": str(ev.get("logon_id") or ev.get("session_id") or ""),
                                "summary": str(ev.get("meaning") or rev_k),
                            })
                    if t is None or not host_l:
                        continue
                    ev_out = OUTCOME_EFFECT if res_l == "success" else OUTCOME_FAILED
                    key = (acct_raw.lower(), dom_raw.lower(), host_l, st_name, ev_out)
                    st = rec_map.get(key)
                    if st is None:
                        rec_map[key] = [t, t, t, t, 1, [], acct_raw, dom_raw, host_raw, ev_kind, sid_raw]
                    else:
                        if t < st[0]:
                            st[0] = t
                        if t > st[1]:
                            st[1] = t
                        if t <= st[3] + 60.0 and t >= st[2] - 60.0:
                            if t > st[3]:
                                st[3] = t
                            if t < st[2]:
                                st[2] = t
                            st[4] += 1
                        else:
                            st[5].append((st[2], st[3], st[4]))
                            st[2] = t
                            st[3] = t
                            st[4] = 1
            if not auth_err:
                out["scanned"] += 1

        # Stream stored anom_hit + kind_ex/sample_ev inline (ZERO raw_candidates buffering!)
        if "anom_hit" in tables:
            out["eligible"] += 1
            for t_v, h_v, idx_v, st_v, raw_v in con.execute(
                "SELECT t, host, idx, st, raw FROM anom_hit WHERE raw IS NOT NULL"
            ):
                if raw_v and t_v is not None and _has_rev_token(raw_v if isinstance(raw_v, str) else str(raw_v)):
                    src_s = f"{idx_v} · {st_v}" if idx_v else str(st_v or "")
                    _extract_rev_from_raw(t_v, h_v, src_s, raw_v, out["revocations"], fam_mod_ref)
            out["scanned"] += 1
        if {"kind_ex", "sample_ev"} <= tables:
            out["eligible"] += 1
            for t_v, raw_v in con.execute(
                "SELECT DISTINCT e.t, e.raw FROM kind_ex x JOIN sample_ev e ON e.id = x.ev WHERE e.raw IS NOT NULL"
            ):
                if raw_v and t_v is not None and _has_rev_token(raw_v if isinstance(raw_v, str) else str(raw_v)):
                    _extract_rev_from_raw(t_v, "", "", raw_v, out["revocations"], fam_mod_ref)
            out["scanned"] += 1
    except sqlite3.Error as exc:
        out["errors"].append(f"stored evidence could not be fully read ({type(exc).__name__}: {exc})")
    finally:
        if con is not None:
            con.close()
    return out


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
) -> dict:
    """Build ALL production `ev_obs`, `ev_obs_occ`, `ev_alias`, `ev_link`, and anchor/target mappings
    from real analysis rows and stored `mapper.db` tables (read-only), feeding ONE `build_temporal_model` run."""
    from voyager import pivot_graph
    from voyager.analyzers.incident import coverage as _cov

    cred_key_low = set((cred_key_map or {}).keys())
    key_low_map = {str(k).lower(): str(k) for k in (keys or ()) if str(k).lower() not in cred_key_low}

    db_scan = _scan_mapper_db_ro(ed)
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
            found=len(db_scan["auth_recurring"]) + len(revocations),
        )

    # Stream res["hits"] inline with zero-allocation regex precheck (no intermediate raw list!)
    if isinstance(res, dict) and res.get("hits"):
        fam_mod_ref: list = []
        for h in res.get("hits") or ():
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
            _extract_rev_from_raw(t_v, h.get("host") or "", src_h, raw_s, revocations, fam_mod_ref)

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
    for (_al, _dl, _hl, _sn, _eo), st in db_scan["auth_recurring"].items():
        resolver.observe(st[6], domain=st[7], host=st[8], sid=st[10], scope="auth_block")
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
    for idx_r, (canon_p, rv) in enumerate(sorted(resolved_revs, key=lambda x: (x[1]["t"], x[0], x[1]["kind"]))):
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
        _add_obs({
            "obs_id": f"{'REACT' if is_react else 'REV'}:{idx_r + 1}:{canon_p}",
            "kind": "reactivation" if is_react else "revocation",
            "revocation_kind": rv["kind"],
            "subject_typ": "account", "subject_val": canon_p,
            "target_typ": "host" if h_nid else "account", "target_val": rv["host"] if h_nid else canon_p,
            "domain": rv.get("domain") or "",
            "host": rv.get("host") or "",
            "sid": rv.get("sid") or "",
            "source": rv.get("source") or "audit",
            "time_kind": "point", "t0": rv["t"], "t1": rv["t"],
            "occurrences": [(rv["t"], rv["t"], 1)],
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

    # 3. Recurring logon observations from auth_block (when present) OR account_profiles -> ev_obs_occ!
    seen_logon_pairs: set[tuple[str, str]] = set()
    auth_rec = db_scan["auth_recurring"]
    for idx_ar, ((_acct_l, _dom_l, host_l, st_name, ev_out), st) in enumerate(sorted(auth_rec.items())):
        occs = list(st[5])
        occs.append((st[2], st[3], st[4]))
        acct_raw, dom_raw, host_raw, ev_kind, sid_raw = st[6], st[7], st[8], st[9], st[10]
        canon_p = resolver.resolve(acct_raw, domain=dom_raw, host=host_raw, sid=sid_raw)
        a_nid = reg_node("account", acct_raw, t0=st[0], domain=dom_raw, host=host_raw, sid=sid_raw)
        h_nid = reg_node("host", host_raw, t0=st[0])
        if not a_nid or not h_nid or not canon_p:
            continue
        seen_logon_pairs.add((canon_p, host_l))
        is_comp_logon = False
        for p in (account_profiles or ()):
            p_canon = resolver.resolve(p.get("account"), host=host_raw, sid=str(p.get("sid") or ""))
            if p_canon == canon_p and (p.get("after_lock") or p.get("is_compromised")):
                for tgt in (p.get("targets") or ()):
                    if str(tgt.get("host") or tgt.get("target") or "").strip().lower() == host_l and (
                        tgt.get("after_lock") or p.get("after_lock")
                    ):
                        is_comp_logon = True
                        break
        if is_comp_logon and ev_out == OUTCOME_EFFECT:
            _mark_host_comp(host_raw, st[0])
        _add_obs({
            "obs_id": f"AUTH:{idx_ar + 1}:{canon_p}@{host_l}",
            "kind": "compromise_logon" if is_comp_logon else ("kerberos" if ev_kind == "kerberos" else "logon"),
            "subject_typ": "account", "subject_val": nodes[a_nid]["label"],
            "target_typ": "host", "target_val": host_raw,
            "domain": dom_raw, "host": host_raw, "sid": sid_raw,
            "source": st_name,
            "time_kind": "recurring",
            "t0": st[0], "t1": st[1],
            "occurrences": occs,
            "clock_skew_s": source_clock_skew_s(st_name),
            "session_id": "",
            "outcome": ev_out,
            "summary": "Logon after lockout" if is_comp_logon else f"Logged onto {host_raw}",
        }, from_nid=a_nid, to_nid=h_nid)

    for idx_p, p in enumerate(account_profiles or ()):
        acct = str(p.get("account") or "").strip()
        p_doms = [str(d).strip() for d in (p.get("domains") or ()) if str(d or "").strip()]
        p_dom = p_doms[0] if len(p_doms) == 1 else ""
        p_sid = str(p.get("sid") or "").strip()
        first_t = p.get("first_t") if p.get("first_t") is not None else p.get("first")
        last_t = p.get("last_t") if p.get("last_t") is not None else first_t
        src_p = ""
        tsts = p.get("top_sourcetypes") or ()
        if tsts and isinstance(tsts[0], (list, tuple)) and tsts[0]:
            src_p = str(tsts[0][0])
        src_p = src_p or "auth · log"
        p_tgts = list(p.get("targets") or ())
        p_default_host = str(p_tgts[0].get("host") or p_tgts[0].get("target") or "").strip() if len(p_tgts) == 1 else ""
        a_nid_default = reg_node("account", acct, t0=first_t, domain=p_dom, host=p_default_host, sid=p_sid)
        for idx_t, t in enumerate(p_tgts):
            host = str(t.get("host") or t.get("target") or "").strip()
            if not host:
                continue
            a_nid = reg_node("account", acct, t0=t.get("t0") if t.get("t0") is not None else first_t,
                             domain=p_dom, host=host, sid=p_sid)
            h_nid = reg_node("host", host, t0=t.get("t0"))
            if not a_nid or not h_nid:
                continue
            canon_p = nodes[a_nid]["principal"]
            if (canon_p, host.lower()) in seen_logon_pairs:
                continue
            ok_n = int(t.get("ok") or 0)
            after_lk = bool(t.get("after_lock"))
            ev_out = OUTCOME_EFFECT if (ok_n > 0 or after_lk) else OUTCOME_FAILED
            is_comp = bool(after_lk or (p.get("is_compromised") and ok_n > 0))
            t0_v = float(t["t0"]) if t.get("t0") is not None else (float(first_t) if first_t is not None else None)
            t1_v = float(t["t1"]) if t.get("t1") is not None else t0_v
            if is_comp and ev_out == OUTCOME_EFFECT and t0_v is not None:
                _mark_host_comp(host, t0_v)
            lbl_l = ("Logon after lockout" if after_lk else
                     (f"Logon ({ok_n} OK, {t.get('bad', 0)} fail)" if (t.get("locked") or t.get("bad"))
                      else f"Logged onto ({ok_n} OK)"))
            occs = list(t.get("occurrences") or ())
            if not occs and t0_v is not None:
                occs = [(t0_v, t1_v if t1_v is not None else t0_v, max(1, ok_n))]
            _add_obs({
                "obs_id": f"PROF_LOGON:{idx_p + 1}:{idx_t + 1}:{canon_p}@{host.lower()}",
                "kind": "compromise_logon" if is_comp else "logon",
                "subject_typ": "account", "subject_val": nodes[a_nid]["label"],
                "target_typ": "host", "target_val": host,
                "domain": p_dom, "host": host, "sid": p_sid,
                "source": str(t.get("source") or src_p),
                "time_kind": "recurring" if len(occs) > 1 else ("point" if t0_v is not None else "unknown"),
                "t0": t0_v, "t1": t1_v,
                "occurrences": occs,
                "clock_skew_s": float(t["clock_skew_s"]) if t.get("clock_skew_s") is not None else source_clock_skew_s(t.get("source") or src_p),
                "session_id": str(t.get("session_id") or ""),
                "outcome": ev_out,
                "summary": lbl_l,
            }, from_nid=a_nid, to_nid=h_nid)
        # All top_sources (NO [:8] cap!) as IP -> Account logon-source observations
        if a_nid_default:
            canon_d = nodes[a_nid_default]["principal"]
            for idx_s, src_pair in enumerate(p.get("top_sources") or ()):
                src_s = src_pair[0] if isinstance(src_pair, (list, tuple)) else src_pair
                cnt = src_pair[1] if isinstance(src_pair, (list, tuple)) and len(src_pair) > 1 else 1
                sip = str(src_s or "").split(" ", 1)[0].strip()
                if sip and any(ch.isdigit() for ch in sip):
                    ip_nid = reg_node("ip", sip, t0=first_t)
                    if ip_nid:
                        ft0 = float(first_t) if first_t is not None else None
                        ft1 = float(last_t) if last_t is not None else ft0
                        _add_obs({
                            "obs_id": f"PROF_SRC:{idx_p + 1}:{idx_s + 1}:{sip}->{canon_d}",
                            "kind": "logon_source",
                            "subject_typ": "ip", "subject_val": sip,
                            "target_typ": "account", "target_val": nodes[a_nid_default]["label"],
                            "domain": p_dom, "host": p_default_host, "sid": p_sid,
                            "source": src_p,
                            "time_kind": "point" if ft0 is not None else "unknown",
                            "t0": ft0, "t1": ft1,
                            "occurrences": [(ft0, ft1, int(cnt or 1))] if ft0 is not None else [],
                            "clock_skew_s": source_clock_skew_s(src_p),
                            "session_id": "",
                            "outcome": OUTCOME_EFFECT if (p.get("ok") or p.get("after_lock")) else OUTCOME_INFO,
                            "summary": f"Logon source IP ({cnt}×)",
                        }, from_nid=ip_nid, to_nid=a_nid_default)

    # 4. Credential exposure observations from model["creds"] (time_kind="valid_interval" + canonical principal revocation!)
    by_ref = (assessment or {}).get("by_ref") or {}
    for idx_c, r in enumerate((model or {}).get("creds") or ()):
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
        c_sess = str(r.get("session_id") or "").strip()
        eps = list(dict.fromkeys(str(s["n"]) for s in (r.get("steps") or ()) if isinstance(s, dict) and "n" in s))
        srcs_c = list(r.get("sources") or ())
        src_c = str(srcs_c[0]) if srcs_c else "cred · log"
        lbl_c = f"Credential exposed ({a_info.get('cred_type') or 'secret'})"
        hosts_c = list(r.get("hosts") or ()) or [""]
        for idx_h, h in enumerate(hosts_c):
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
            _add_obs({
                "obs_id": f"CRED:{ref or idx_c}:{idx_h + 1}:{canon_a}",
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
                "occurrences": [(ct0, ct0, int(r.get("events") or 1))] if ct0 is not None else [],
                "clock_skew_s": float(r["clock_skew_s"]) if r.get("clock_skew_s") is not None else source_clock_skew_s(src_c),
                "session_id": c_sess,
                "outcome": OUTCOME_EFFECT if tier in ("compromise", "at_risk") else OUTCOME_INFO,
                "summary": lbl_c,
                "cred_ref": str(ref or ""),
            }, from_nid=h_nid, to_nid=a_nid, episodes=eps)

    # 5. Relations from _build_relations (HTTP exploitation, exfil, cred_key bridges, detections; change/context -> canvas ONLY)
    cred_key_accounts: dict[str, list[tuple]] = {}
    cred_key_hosts: dict[str, list[tuple]] = {}
    for idx_rel, r in enumerate(relations or ()):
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
            is_comp_l = ("after lockout" in lbl_l or sev == "high")
            obs_k = "compromise_logon" if is_comp_l else "logon"
            obs_out = OUTCOME_EFFECT
            if is_comp_l and nodes[v_nid]["typ"] == "host" and t0_r is not None:
                _mark_host_comp(nodes[v_nid]["label"], t0_r)
        elif cat in ("exfil", "ids_cmd"):
            obs_k, obs_out = "execution", OUTCOME_EFFECT
        elif cat == "detection" and sev == "high":
            obs_k, obs_out = "execution", OUTCOME_EFFECT
        else:
            obs_k, obs_out = "context", OUTCOME_INFO

        rel_ck = "token" if any(w in lbl_l for w in ("token", "jwt", "session", "cookie", "bearer")) else "password"
        if obs_k == "cred_exposed" and nodes[v_nid]["typ"] == "account":
            rev_c, rev_ck = _revoked_info_for(
                nodes[v_nid]["label"], t0_r, host=rel_host, cred_kind=rel_ck,
                session_id=str(r.get("session_id") or ""),
            )
        else:
            rev_c, rev_ck = None, ""
        _add_obs({
            "obs_id": f"REL:{idx_rel + 1}:{u_nid}->{v_nid}",
            "kind": obs_k,
            "cred_kind": rel_ck if obs_k == "cred_exposed" else "",
            "subject_typ": nodes[u_nid]["typ"], "subject_val": nodes[u_nid]["label"],
            "target_typ": nodes[v_nid]["typ"], "target_val": nodes[v_nid]["label"],
            "host": rel_host,
            "source": src_r,
            "time_kind": "valid_interval" if rev_c is not None else ("point" if t0_r is not None else "unknown"),
            "t0": t0_r, "t1": None if rev_c is not None else t1_r,
            "revoked_at": rev_c, "revoked_kind": rev_ck,
            "occurrences": [(t0_r, t1_r if t1_r is not None else t0_r, int(r.get("count") or 1))] if t0_r is not None else [],
            "clock_skew_s": float(r["clock_skew_s"]) if r.get("clock_skew_s") is not None else source_clock_skew_s(src_r),
            "session_id": str(r.get("session_id") or ""),
            "outcome": obs_out,
            "summary": lbl,
        }, from_nid=u_nid, to_nid=v_nid, episodes=eps_r)

    for ck, accts in cred_key_accounts.items():
        for idx_a, (a_nid, a_val, at0, at1, aeps, asrc) in enumerate(accts):
            for idx_h, (h_nid, h_val, ht0, ht1, heps, hlbl, hsrc) in enumerate(cred_key_hosts.get(ck, ())):
                ct0 = ht0 if ht0 is not None else at0
                ct1 = ht1 if ht1 is not None else at1
                rev_c, rev_ck = _revoked_info_for(a_val, ct0, host=h_val, cred_kind="password")
                if ct0 is not None:
                    _mark_host_comp(h_val, ct0)
                _add_obs({
                    "obs_id": f"CK:{ck[:8]}:{idx_a}:{idx_h}",
                    "kind": "cred_exposed",
                    "cred_kind": "password",
                    "subject_typ": "host", "subject_val": h_val,
                    "target_typ": "account", "target_val": nodes[a_nid]["label"],
                    "host": h_val,
                    "source": hsrc or asrc or "cred",
                    "time_kind": "valid_interval" if rev_c is not None else ("point" if ct0 is not None else "unknown"),
                    "t0": ct0, "t1": None if rev_c is not None else ct1, "revoked_at": rev_c, "revoked_kind": rev_ck,
                    "occurrences": [(ct0, ct1 if ct1 is not None else ct0, 1)] if ct0 is not None else [],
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
    for o in observations:
        if o["obs_id"] == anc_obs_id:
            continue
        meta = obs_entity_meta.get(o["obs_id"]) or {}
        fn = meta.get("from_nid")
        if fn and fn in nodes:
            by_from_entity.setdefault(_node_key(fn), []).append(o)

    link_seq = 0
    seen_link_pairs = set()

    def _emit_link(u_id: str, v_id: str, ek: str, scope_kind: str, shared_ent: str, reason: str,
                   t0=None, t1=None, anchor_entry: bool = False):
        nonlocal link_seq
        if u_id == v_id:
            return
        k_pair = (u_id, v_id, ek)
        if k_pair in seen_link_pairs:
            return
        seen_link_pairs.add(k_pair)
        link_seq += 1
        links.append({
            "link_id": f"EL{link_seq}",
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

        for v in by_from_entity.get((mid_typ, mid_val), ()):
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
    }


def persist_evidence(db_path: str | Path, result: dict) -> dict:
    """Write path ONLY: create ev_* tables if absent and persist observations, occurrences, aliases,
    links, and hypotheses transactionally into `mapper.db`. Never call on read/render paths."""
    dbp = Path(db_path)
    con = sqlite3.connect(str(dbp), timeout=30.0)
    try:
        con.executescript(EV_SCHEMA)
        obs_list = result.get("observations") or []
        alias_list = result.get("aliases") or []
        link_list = result.get("links") or []
        hyps = list(((result.get("inference") or {}).get("hypotheses") or {}).values())
        occ_count = 0
        with con:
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
                for ot0, ot1, ocnt in _obs_occurrences(o):
                    occ_rows.append((oid, float(ot0), float(ot1), int(ocnt), src, sess))
            con.executemany(
                "INSERT OR REPLACE INTO ev_obs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                obs_rows,
            )
            con.executemany(
                "INSERT OR REPLACE INTO ev_obs_occ VALUES (?, ?, ?, ?, ?, ?)",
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
                lid = str(lk.get("link_id") or f"L{idx + 1}")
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
    finally:
        con.close()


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
        occ_by_obs: dict[str, list[tuple[float, float, int]]] = {}
        for oid, t, end_t, cnt in con.execute("SELECT obs_id, t, end_t, count FROM ev_obs_occ ORDER BY obs_id, t"):
            occ_by_obs.setdefault(oid, []).append((float(t), float(end_t if end_t is not None else t), int(cnt)))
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
