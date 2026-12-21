"""Mail transport constants, address/status helpers, and per-message lifecycle state."""
from __future__ import annotations

import re

from voyager.analyzers.typed_common import ProofAgg, ip

# Delivery set (#220): ONLY SEND and DELIVER with an accepting status confirm delivery.
_DELIVERY_EVENTS = frozenset({"SEND", "DELIVER"})
_CLIENT_SUBMIT_EVENTS = frozenset({"RECEIVE", "SUBMIT", "HARECEIVE", "RECIPIENTSUBMIT"})
_NEUTRAL_EVENTS = frozenset({
    "RECEIVE", "SUBMIT", "HARECEIVE", "RESOLVE", "RECIPIENTSUBMIT",
    "SAFETYNETRESUBMIT", "MODERATORAPPROVE", "NOTIFYMAPI", "HADISCARD", "HAREDIRECT",
    "EXPAND", "REDIRECT", "TRANSFER", "DUPLICATEDELIVER", "DUPLICATEEXPAND", "DUPLICATEREDIRECT",
})
_DEFER_EVENTS = frozenset({"DEFER", "SUBMITDEFER", "THROTTLE"})
_PERM_FAIL_EVENTS = frozenset({
    "FAIL", "DSN", "SUBMITDROP", "POISONMESSAGE", "BADMAIL", "DROP", "HAREDIRECTFAIL", "MODERATORREJECT",
})
_FAILURE_EVENTS = _DEFER_EVENTS | _PERM_FAIL_EVENTS
_CLIENT_HOST_EVENTS = _CLIENT_SUBMIT_EVENTS | _FAILURE_EVENTS
_SERVER_HANDIN_EVENTS = _CLIENT_SUBMIT_EVENTS | frozenset({"DELIVER"})
_COMPATIBLE_EVENTS = _DELIVERY_EVENTS | _NEUTRAL_EVENTS | _FAILURE_EVENTS
_VALID_DIRECTIONS = frozenset({"Incoming", "Originating", "Outgoing", "Undefined"})
_LOCAL_MAILERS = frozenset({"local", "local2", "cyrus", "cyrusv2", "dovecot", "procmail", "maildrop"})
_GENERIC_SLD = frozenset({
    "ac", "co", "com", "ed", "edu", "go", "gob", "gouv", "gov", "gr", "lg",
    "ltd", "me", "mil", "ne", "net", "nom", "or", "org", "plc", "sch",
})

_EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
# A8: enhanced status codes anchored at start, after `;`, after `LED=`, or right after 3-digit reply code
_SMTP_5XX_RE = re.compile(r"(?:^|;\s*|\[?\bLED=)(?:5\d\d(?:\s+5\.\d\.\d)?|5\.\d\.\d)(?=\s|;|\]|$)")
_SMTP_4XX_RE = re.compile(r"(?:^|;\s*|\[?\bLED=)(?:4\d\d(?:\s+4\.\d\.\d)?|4\.\d\.\d)(?=\s|;|\]|$)")
_SMTP_FAIL_RE = re.compile(r"(?:^|;\s*|\[?\bLED=)(?:[45]\d\d(?:\s+[45]\.\d\.\d)?|[45]\.\d\.\d)(?=\s|;|\]|$)")
_SMTP_OK_RE = re.compile(r"(?i)(?:^|;\s*|\[?\bLED=)(?:2\d\d(?:\s+2\.\d\.\d)?|2\.\d\.\d|sent\b|ok\b|delivered\b|accepted\b)")
_DEFER_STAT_RE = re.compile(r"(?i)\b(?:deferred|queued|try\s+again|timed\s+out)\b")
_FAIL_STAT_RE = re.compile(r"(?i)\b(?:rejected|failed|denied|bounced|blocked|user\s+unknown|host\s+unknown|unavailable)\b")

LIFECYCLE_GAP = 3600.0
EXFIL_MSG_BYTES = 5_000_000
EXFIL_HIGH_BYTES = 10_000_000
EXFIL_BURST_BYTES = 10_000_000
EXFIL_BURST_MIN = 3
EXFIL_BURST_GAP = 3600.0
FANOUT_MIN = 20
FANOUT_HIGH = 50
FAIL_BURST_MIN = 5
FAIL_BURST_HIGH = 20
FAIL_BURST_GAP = 3600.0


def _clean_email(v: str) -> str:
    s = str(v or "").strip().strip("<>\"' ")
    if not s or s.lower() in ("null", "none", "<>"):
        return ""
    return s if _EMAIL_RE.match(s) else ""


def _split_emails(raw: str) -> list[str]:
    out, seen = [], set()
    for part in re.split(r"[;,]", str(raw or "")):
        e = _clean_email(part)
        if e and e.lower() not in seen:
            seen.add(e.lower())
            out.append(e)
    return out


def _email_domain(addr: str) -> str:
    if "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[1].strip().lower().rstrip(".")


def _base_domain(dom: str) -> str:
    """Registrable base domain using country-code (2-letter) + generic second-level label rule (#221)."""
    labels = [x for x in (dom or "").lower().rstrip(".").split(".") if x]
    if len(labels) <= 2:
        return ".".join(labels)
    if len(labels[-1]) == 2 and labels[-1].isalpha() and labels[-2] in _GENERIC_SLD:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _is_srs(addr: str) -> bool:
    low = (addr or "").strip().lower()
    return low.startswith(("srs0=", "srs1=", "prvs=", "bounces+srs="))


def _fmt_bytes(n: int) -> str:
    if n >= 1_000_000:
        return f"{n / 1_000_000:.1f} MB"
    if n >= 1_000:
        return f"{n / 1_000:.1f} KB"
    return f"{n} B"


def _norm_id(v: str) -> str:
    return str(v or "").strip().lower()


def _status_disposition(status: str, *, is_mta: bool) -> str:
    """Classify recipient_status into 'deliver', 'perm_fail', 'defer', or 'neutral' (#220, A8)."""
    s = (status or "").strip()
    if _SMTP_5XX_RE.search(s):
        return "perm_fail"
    if _SMTP_4XX_RE.search(s):
        return "defer"
    if _SMTP_OK_RE.search(s):
        return "deliver"
    if _FAIL_STAT_RE.search(s):
        return "perm_fail"
    if _DEFER_STAT_RE.search(s):
        return "defer"
    if not s:
        return "neutral" if is_mta else "deliver"
    return "neutral"


def _short_host(h: str) -> str:
    return (h or "").strip().lower().split(".", 1)[0]


def _client_host_of(b: dict, mail_servers: set[str] | None = None) -> str:
    """Extract client_host from submission/failure rows, dropping any known mail server by short name (#225)."""
    if b["event"] not in _CLIENT_HOST_EVENTS:
        return ""
    ch = b["client_host"]
    if not ch or ip(ch):
        return ""
    ch_short = _short_host(ch)
    if mail_servers and ch_short in mail_servers:
        return ""
    for h in (b["host"], b["server_host"]):
        if h and not ip(h) and ch_short == _short_host(h):
            return ""
    return ch


class _MsgState:
    """Bounded per-message lifecycle accumulator with per-recipient outcomes and ProofAgg (#220, #224, #225)."""

    def __init__(self):
        self.idx = ""
        self.st = ""
        self.corr_key = ""
        self.t0: float | None = None
        self.t1: float | None = None
        self.sender = ""
        self.return_path = ""
        self.recipients: list[str] = []
        self._rcpt_seen: set[str] = set()
        self.rcpt_state: dict[str, dict] = {}
        self.any_deliver_t: float | None = None
        self.any_perm_fail_t: float | None = None
        self.any_defer_t: float | None = None
        self.reported_rcpt_count = 0
        self.total_bytes = 0
        self.direction = ""
        self.client_ip = ""
        self.client_hosts: list[str] = []
        self._chost_seen: set[str] = set()
        self.message_id = ""
        self.network_message_id = ""
        self.internal_id = ""
        self.subject = ""
        self.connector = ""
        self.tenant = ""
        self.statuses: list[str] = []
        self._status_seen: set[str] = set()
        self.proof_agg = ProofAgg()

    def _rstate(self, r: str) -> dict:
        low = r.lower()
        st = self.rcpt_state.get(low)
        if st is None:
            st = {"email": r, "deliver_t": None, "perm_fail_t": None, "defer_t": None}
            self.rcpt_state[low] = st
        return st

    def add(self, b: dict, refs: list[tuple[str, str]], corr_key: str,
            mail_servers: set[str] | None = None) -> None:
        if not self.idx:
            self.idx, self.st, self.corr_key = b["idx"], b["st"], corr_key
        t = b["t"]
        self.t0 = t if self.t0 is None or t < self.t0 else self.t0
        self.t1 = t if self.t1 is None or t > self.t1 else self.t1
        self.proof_agg.add(b["idx"], b["st"], t, refs, default_src="mail")

        if not self.sender and b["sender"]:
            self.sender = b["sender"]
        if not self.return_path and b["return_path"]:
            self.return_path = b["return_path"]
        for r in b["recipients"]:
            low = r.lower()
            if low not in self._rcpt_seen:
                self._rcpt_seen.add(low)
                self.recipients.append(r)
            self._rstate(r)
        rc = b["recipient_count"]
        if rc is not None and rc > self.reported_rcpt_count:
            self.reported_rcpt_count = rc
        nb = b["bytes"]
        if nb is not None and nb > self.total_bytes:
            self.total_bytes = nb
        d = b["direction"]
        if d and (not self.direction or (self.direction == "Undefined" and d != "Undefined")):
            self.direction = d
        cip = b["original_client_ip"] or b["client_ip"]
        if cip and not self.client_ip:
            self.client_ip = cip
        ch = _client_host_of(b, mail_servers)
        if ch and ch.lower() not in self._chost_seen:
            self._chost_seen.add(ch.lower())
            self.client_hosts.append(ch)
        if not self.network_message_id and b["network_message_id"]:
            self.network_message_id = b["network_message_id"]
        if b["message_id"] and (not self.message_id or (self.message_id == self.internal_id and b["message_id"] != b["internal_id"])):
            self.message_id = b["message_id"]
        if not self.internal_id and b["internal_id"]:
            self.internal_id = b["internal_id"]
        if not self.subject and b["subject"]:
            self.subject = b["subject"]
        if not self.connector and b["connector"]:
            self.connector = b["connector"]
        if not self.tenant and b["tenant"]:
            self.tenant = b["tenant"]
        st_s = b["recipient_status"]
        if st_s and st_s not in self._status_seen:
            self._status_seen.add(st_s)
            self.statuses.append(st_s)

        self._record_disposition(b, t)

    def _record_disposition(self, b: dict, t: float) -> None:
        ev = b["event"]
        st_s = b["recipient_status"]
        is_mta = bool(b.get("is_mta"))
        if ev in _DELIVERY_EVENTS:
            disp = _status_disposition(st_s, is_mta=is_mta)
        elif ev in _PERM_FAIL_EVENTS:
            disp = "perm_fail"
        elif ev in _DEFER_EVENTS:
            disp = "defer"
        else:
            return

        targets = [self._rstate(r) for r in b["recipients"]]
        if disp == "deliver":
            self.any_deliver_t = t if self.any_deliver_t is None or t > self.any_deliver_t else self.any_deliver_t
            for st in targets:
                st["deliver_t"] = t if st["deliver_t"] is None or t > st["deliver_t"] else st["deliver_t"]
        elif disp == "perm_fail":
            self.any_perm_fail_t = t if self.any_perm_fail_t is None or t > self.any_perm_fail_t else self.any_perm_fail_t
            for st in targets:
                st["perm_fail_t"] = t if st["perm_fail_t"] is None or t > st["perm_fail_t"] else st["perm_fail_t"]
        elif disp == "defer":
            self.any_defer_t = t if self.any_defer_t is None or t > self.any_defer_t else self.any_defer_t
            for st in targets:
                st["defer_t"] = t if st["defer_t"] is None or t > st["defer_t"] else st["defer_t"]

    @staticmethod
    def _resolve_times(dt: float | None, ft: float | None, df: float | None) -> str:
        """Resolve delivery vs failure timestamps: delivery beats same-second/earlier DEFER, ties perm FAIL (A16, A22)."""
        if dt is not None:
            if (ft is not None and dt < ft) or (df is not None and dt < df):
                return "failed"
            if ft is not None and dt == ft:
                return "unknown"
            return "delivered"
        return "failed" if (ft is not None or df is not None) else "unknown"

    def _rcpt_status(self, r_low: str) -> str:
        st = self.rcpt_state.get(r_low)
        if not st:
            return "unknown"
        return self._resolve_times(st["deliver_t"], st["perm_fail_t"], st["defer_t"])

    def outcome_for(self, subset: list[str]) -> tuple[str, list[str]]:
        """Per-recipient outcome over `subset` -> (outcome, delivered_recipients) (#220, A16)."""
        if not subset:
            s = self._resolve_times(self.any_deliver_t, self.any_perm_fail_t, self.any_defer_t)
            return ("success" if s == "delivered" else ("failure" if s == "failed" else "unknown")), []
        delivered, failed = [], []
        for r in subset:
            s = self._rcpt_status(r.lower())
            if s == "delivered":
                delivered.append(r)
            elif s == "failed":
                failed.append(r)
        if delivered and not failed:
            return "success", delivered
        if delivered and failed:
            return "partial", delivered
        if failed and not delivered:
            return "failure", []
        return "unknown", []

    def external_recipients(self) -> list[str]:
        sdom = _base_domain(_email_domain(self.sender))
        if not sdom:
            return []
        return [r for r in self.recipients if _base_domain(_email_domain(r)) not in ("", sdom)]

    def classify_direction(self, org_domains: set[str], host_domains: set[str] | None = None) -> str:
        """Return 'outbound', 'inbound', or 'unknown'. Logging-host domains may only recognise inbound (A21)."""
        if self.direction == "Incoming":
            return "inbound"
        if self.direction in ("Originating", "Outgoing"):
            return "outbound"
        if self.connector.strip().lower() in _LOCAL_MAILERS:
            return "inbound"
        s_base = _base_domain(_email_domain(self.sender))
        r_bases = {_base_domain(_email_domain(r)) for r in self.recipients if _email_domain(r)}
        if org_domains and s_base and r_bases:
            if s_base in org_domains and any(rb not in org_domains for rb in r_bases):
                return "outbound"
            if s_base not in org_domains and any(rb in org_domains for rb in r_bases):
                return "inbound"
        if host_domains and s_base and r_bases:
            if s_base not in host_domains and any(rb in host_domains for rb in r_bases):
                return "inbound"
        return "unknown"
