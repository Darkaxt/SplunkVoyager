"""The engine's words: outcomes, edge kinds, chain statuses, and how event fields map to process,
revocation and reactivation kinds; per-source clock uncertainty."""
from __future__ import annotations

import re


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

# Event IDs of the scoped revocations and reactivations: an auth row with one of them is classified even on success.
_REV_EIDS = frozenset(eid for _, eid in (*_SCOPED_REVOCATION_EVENT_IDS, *_SCOPED_REACTIVATION_EVENT_IDS))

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


_WINDOWS_LOGS = {"security": "windows_security", "system": "windows_system"}


def revocation_kind_from_fields(family_or_provider: str | None, fields: dict | None) -> str:
    """Detect password reset/change, account delete/disable/lockout/enable/unlock, or token/session
    revoke/expiry generically from canonical family fields. Returns a typed kind string or ''."""
    if not isinstance(fields, dict):
        return ""
    fam = _normalize_provider_family(family_or_provider or fields.get("channel") or fields.get("provider"))
    if fam.startswith("windows_"):
        # The record's own log outranks the Windows family's default (#47): Security and System read as themselves,
        # any other log by its own name, so its numeric IDs match no scoped pair. With no channel, or only the
        # forwarding one, the event's own provider decides; with neither, the family's reading stands.
        own = _normalize_provider_family(fields.get("channel"))
        if not own or own == "forwardedevents":
            own = _normalize_provider_family(fields.get("provider"))
        if own:
            fam = _WINDOWS_LOGS.get(own, own)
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
