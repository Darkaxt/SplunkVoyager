"""Module 9, Mail Transport & Messaging (docs/modules/mail.md): built-in typed analyzer (4i) over
Mail family records (voyager/families/mail.py v3: 30-column CSV message tracking rows, split-subject
CSV tails, KV/JSON mail records, and Sendmail/MTA sm.* JSON).

Answers: where outbound external mail exfiltration occurred (`mail.exfil`), where envelope/header
sender spoofing occurred (`mail.spoofing`), where high-recipient phishing fan-out occurred
(`mail.fanout`), and where SMTP relay/rejection bursts occurred (`mail.relay_failure`). Correlates
multi-event mail lifecycles (`RECEIVE` -> `SEND`/`DELIVER`/`FAIL`/`DEFER`) per recipient in a
single disk-backed streaming pass using shared typed-module scaffolding (zero `fetchall()`).

Pinned public reuse:
- ocsf/ocsf-schema 8f2d17b: events/application/{email_activity,email_file_activity}.json
- elastic/integrations 3b8ed43: mail-transport / SMTP / message-tracking field mappings
- SigmaHQ/sigma & splunk/security_content 7cb440e: external exfil, spoofing, fan-out & relay-failure rules
"""
from __future__ import annotations

import json
import re
import sqlite3
from collections import deque

from voyager.analyzers.base import Analyzer
from voyager.analyzers.base import record_key as _record
from voyager.analyzers.typed_common import (
    DEDUP_TABLES_SQL,
    GraphSink,
    ProofAgg,
    TypedScanMixin,
    detail_parts,
    int_or_none,
    ip,
    mask,
    record_obs_refs,
    refs_and_n,
    scan_temp_db,
)

# Delivery set (#220): ONLY SEND and DELIVER with an accepting status confirm delivery.
_DELIVERY_EVENTS = frozenset({"SEND", "DELIVER"})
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
_COMPATIBLE_EVENTS = _DELIVERY_EVENTS | _NEUTRAL_EVENTS | _FAILURE_EVENTS
_VALID_DIRECTIONS = frozenset({"Incoming", "Originating", "Outgoing", "Undefined"})
_LOCAL_MAILERS = frozenset({"local", "local2", "cyrus", "cyrusv2", "dovecot", "procmail", "maildrop"})
_GENERIC_SLD = frozenset({
    "ac", "co", "com", "ed", "edu", "go", "gob", "gouv", "gov", "gr", "lg",
    "ltd", "me", "mil", "ne", "net", "nom", "or", "org", "plc", "sch",
})

# Order-independent, multiline-safe prefilter (A10: any non-alnum key separator + unquoted/quoted sm.*)
SHAPE = (
    r",(?:" + "|".join(sorted(_COMPATIBLE_EVENTS)) + r"),"
    r'|["\']?\b(?:event[^a-z0-9]?id|sender[^a-z0-9]?address|recipient[^a-z0-9]?address|'
    r'message[^a-z0-9]?id|network[^a-z0-9]?message[^a-z0-9]?id|return[^a-z0-9]?path|'
    r'message[^a-z0-9]?subject|recipient[^a-z0-9]?status|total[^a-z0-9]?bytes|'
    r'recipient[^a-z0-9]?count|directionality)["\']?\s*[=:]'
    r"|,(?:Incoming|Originating|Outgoing|Undefined),"
    r'|["\']sm["\']\s*:'
    r'|["\']?\bsm\.(?:qid|msgid|mailer|dsn|from|to|stat|sizeBytes|nrcpts)["\']?\s*[=:]'
    r"|,[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12},\d+(?:\.\d+){3}\s*$"
)

# Narrow unread_hint: explicit mail transport envelopes only
OWN = (
    r",(?:" + "|".join(sorted(_DELIVERY_EVENTS | _FAILURE_EVENTS | {"RECEIVE", "SUBMIT"})) + r"),"
    r'|["\']?\b(?:sender[^a-z0-9]?address|recipient[^a-z0-9]?address|network[^a-z0-9]?message[^a-z0-9]?id)["\']?\s*[=:]'
    r'|["\']sm["\']\s*:\s*\{'
    r'|["\']?\bsm\.(?:qid|msgid|dsn)["\']?\s*[=:]'
)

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

    def add(self, b: dict, refs: list[tuple[str, str]], corr_key: str) -> None:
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
        # A6 (#225): ONLY keep submitting client_host, NEVER transport/logging server hosts!
        ch = b["client_host"]
        transport_hosts = {b["host"].lower(), b["server_host"].lower()} - {""}
        if ch and not ip(ch) and ch.lower() not in transport_hosts and ch.lower() not in self._chost_seen:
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

    def _rcpt_status(self, r_low: str) -> str:
        st = self.rcpt_state.get(r_low)
        if not st:
            return "unknown"
        dt, ft, df = st["deliver_t"], st["perm_fail_t"], st["defer_t"]
        # Later delivery supersedes an earlier deferral (#220)
        if dt is not None and (ft is None or dt >= ft) and (df is None or dt >= df):
            return "delivered"
        if ft is not None or df is not None:
            return "failed"
        return "unknown"

    def outcome_for(self, subset: list[str]) -> tuple[str, list[str]]:
        """Per-recipient outcome over `subset` -> (outcome, delivered_recipients) (#220)."""
        if not subset:
            dt, ft, df = self.any_deliver_t, self.any_perm_fail_t, self.any_defer_t
            if dt is not None and (ft is None or dt >= ft) and (df is None or dt >= df):
                return "success", []
            if ft is not None or df is not None:
                return "failure", []
            return "unknown", []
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

    def classify_direction(self, org_domains: set[str]) -> str:
        """Return 'outbound', 'inbound', or 'unknown' using explicit direction or positive org-domain evidence (#221)."""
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
        return "unknown"


def _msg_common_slots(m: _MsgState) -> list[tuple[str, str, str]]:
    dir_slot = "text" if m.direction in _VALID_DIRECTIONS else "direction"
    slots: list[tuple[str, str, str]] = [
        (dir_slot, "direction ", m.direction),
        ("message_id", "message ", m.message_id or m.network_message_id or m.internal_id),
        ("subject", "subject ", m.subject),
        ("connector", "connector ", m.connector),
        ("tenant", "tenant ", m.tenant),
        ("ip", "from ", m.client_ip),
    ]
    if m.statuses:
        slots.append(("status", "status ", m.statuses[0]))
    return slots


def _add_delivery_facts(sink: GraphSink, m: _MsgState, delivered: list[str], evidence: str) -> None:
    """Emit graph facts ONLY for positively delivered recipients (#220)."""
    if not m.sender or not delivered:
        return
    for r in delivered:
        sink.add_rel("email", m.sender, "email", r, "sent-mail-to", m.t0, evidence)
    if m.client_ip:
        sink.add_rel("ip", m.client_ip, "email", m.sender, "sent-mail-as", m.t0, evidence)


def _emit_exfil_msg(sink: GraphSink, m: _MsgState, ext_rcpts: list[str], outcome: str,
                    delivered_ext: list[str], *, dir_unknown: bool = False) -> None:
    eff_outcome = "unknown" if dir_unknown else outcome
    sev = ("high" if m.total_bytes >= EXFIL_HIGH_BYTES else "medium") if eff_outcome == "success" else "low"
    who_typ, who = ("account", m.sender) if m.sender else (("ip", m.client_ip) if m.client_ip else ("text", "an unknown sender"))
    if dir_unknown:
        verb = f" transferred large cross-domain email ({_fmt_bytes(m.total_bytes)}, direction unknown)"
    elif eff_outcome == "success":
        verb = f" sent large external email ({_fmt_bytes(m.total_bytes)})"
    elif eff_outcome == "failure":
        verb = f" failed large external email ({_fmt_bytes(m.total_bytes)})"
    else:
        verb = f" attempted large external email ({_fmt_bytes(m.total_bytes)}, delivery unconfirmed)"
    shown_rcpts = delivered_ext if delivered_ext else ext_rcpts
    tparts = [(who_typ, who), ("text", verb)]
    if len(shown_rcpts) == 1:
        tparts += [("text", " to "), ("email", shown_rcpts[0])]
    elif shown_rcpts:
        tparts += [("text", f" to {len(shown_rcpts)} external recipients")]
    title = "".join(t for _, t in tparts)

    slots: list[tuple[str, str, str]] = [
        ("text", "size ", _fmt_bytes(m.total_bytes)),
        ("email", "external recipient ", shown_rcpts[0] if len(shown_rcpts) == 1 else ""),
    ]
    if len(shown_rcpts) > 1:
        slots.append(("text", "external recipients ", str(len(shown_rcpts))))
        slots.append(("email", "first recipient ", shown_rcpts[0]))
    slots.extend(_msg_common_slots(m))
    detail, dparts = detail_parts(slots)

    values = {"email": list(shown_rcpts)}
    if m.message_id:
        values["message_id"] = [m.message_id]
    sink.add_finding({
        "rule": "mail.exfil", "severity": sev, "outcome": eff_outcome,
        "title": title, "title_parts": tparts,
        "t0": m.t0, "t1": m.t1, "count": 1,
        "accounts": [m.sender] if m.sender else [],
        "addresses": [m.client_ip] if m.client_ip else [],
        "hosts": list(m.client_hosts), "idx": m.idx, "st": m.st,
        "criterion": f"an outbound external email of at least {_fmt_bytes(EXFIL_MSG_BYTES)}",
        "detail": detail, "detail_parts": dparts, "values": values,
        "proof": m.proof_agg.to_proof("outbound external mail transfer records"),
    })
    if not dir_unknown and delivered_ext:
        _add_delivery_facts(sink, m, delivered_ext, "mail.exfil")


def _emit_spoofing(sink: GraphSink, m: _MsgState, outcome: str, delivered: list[str], *, impersonation: bool) -> None:
    sev = ("high" if (impersonation and outcome == "success") else "low")
    sdom = _email_domain(m.sender)
    rdom = _email_domain(m.return_path)
    tparts = [
        ("text", "Sender/return-path mismatch for "),
        ("account", m.sender),
        ("text", " (return-path "),
        ("email", m.return_path),
        ("text", ")"),
    ]
    if outcome == "unknown":
        tparts.append(("text", " (delivery unconfirmed)"))
    elif outcome == "failure":
        tparts.append(("text", " (rejected)"))
    title = "".join(t for _, t in tparts)

    slots: list[tuple[str, str, str]] = [
        ("domain", "sender domain ", sdom),
        ("domain", "return-path domain ", rdom),
        ("email", "return-path ", m.return_path),
        ("email", "recipient ", m.recipients[0] if m.recipients else ""),
    ]
    slots.extend(_msg_common_slots(m))
    detail, dparts = detail_parts(slots)

    values = {"email": [m.return_path]}
    if m.message_id:
        values["message_id"] = [m.message_id]
    sink.add_finding({
        "rule": "mail.spoofing", "severity": sev, "outcome": outcome,
        "title": title, "title_parts": tparts,
        "t0": m.t0, "t1": m.t1, "count": 1,
        "accounts": [m.sender],
        "addresses": [m.client_ip] if m.client_ip else [],
        "hosts": list(m.client_hosts), "idx": m.idx, "st": m.st,
        "criterion": "sender domain impersonates a recipient's domain while return-path is foreign",
        "detail": detail, "detail_parts": dparts, "values": values,
        "proof": m.proof_agg.to_proof("sender spoofing mail records"),
    })
    if delivered:
        _add_delivery_facts(sink, m, delivered, "mail.spoofing")


def _emit_fanout(sink: GraphSink, m: _MsgState, rcpt_total: int, outcome: str, delivered: list[str]) -> None:
    sev = ("high" if rcpt_total >= FANOUT_HIGH else "medium") if outcome == "success" else "low"
    who_typ, who = ("account", m.sender) if m.sender else (("ip", m.client_ip) if m.client_ip else ("text", "an unknown sender"))
    verb = (
        f" sent mail to {rcpt_total} recipients" if outcome == "success"
        else f" failed mail fan-out to {rcpt_total} recipients" if outcome == "failure"
        else f" attempted mail fan-out to {rcpt_total} recipients (delivery unconfirmed)"
    )
    tparts = [(who_typ, who), ("text", verb)]
    title = "".join(t for _, t in tparts)

    slots: list[tuple[str, str, str]] = [
        ("text", "recipients ", str(rcpt_total)),
        ("email", "sample recipient ", m.recipients[0] if m.recipients else ""),
    ]
    slots.extend(_msg_common_slots(m))
    detail, dparts = detail_parts(slots)

    values = {}
    if m.message_id:
        values["message_id"] = [m.message_id]
    sink.add_finding({
        "rule": "mail.fanout", "severity": sev, "outcome": outcome,
        "title": title, "title_parts": tparts,
        "t0": m.t0, "t1": m.t1, "count": 1,
        "accounts": [m.sender] if m.sender else [],
        "addresses": [m.client_ip] if m.client_ip else [],
        "hosts": list(m.client_hosts), "idx": m.idx, "st": m.st,
        "criterion": f"a single message targeting at least {FANOUT_MIN} recipients",
        "detail": detail, "detail_parts": dparts, "values": values,
        "proof": m.proof_agg.to_proof("high-recipient mail fan-out records"),
    })
    if delivered:
        _add_delivery_facts(sink, m, delivered, "mail.fanout")


def _evaluate_message(db: sqlite3.Connection, sink: GraphSink, m: _MsgState, org_domains: set[str]) -> None:
    """Evaluate one correlated message lifecycle (counted once per message: #220, #221, #222, #223, A9)."""
    if m.proof_agg.count == 0:
        return
    ext_rcpts = m.external_recipients()
    dir_kind = m.classify_direction(org_domains)

    # 1. Outbound external exfiltration (per-recipient outcome over external recipients!)
    if dir_kind == "outbound" and ext_rcpts:
        ext_out, deliv_ext = m.outcome_for(ext_rcpts)
        is_single = m.total_bytes >= EXFIL_MSG_BYTES
        if is_single:
            _emit_exfil_msg(sink, m, ext_rcpts, ext_out, deliv_ext)
        # A9: spool EVERY confirmed outbound external message into the rolling burst!
        if deliv_ext and m.total_bytes > 0 and m.sender:
            recs = [
                [r["eid"], r["ref"]]
                for blk in m.proof_agg.to_proof("msg") for r in blk["records"]
            ]
            db.execute(
                "INSERT INTO egress_msg(idx, st, sender, t, bytes, client_ip, client_hosts, ext_rcpts, was_single, refs) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                (m.idx, m.st, m.sender.lower(), m.t0, m.total_bytes, m.client_ip,
                 json.dumps(m.client_hosts), json.dumps(deliv_ext), 1 if is_single else 0, json.dumps(recs)),
            )
    elif dir_kind == "unknown" and ext_rcpts and m.total_bytes >= EXFIL_MSG_BYTES:
        _emit_exfil_msg(sink, m, ext_rcpts, "unknown", [], dir_unknown=True)

    # 2. Sender / return-path spoofing (#222: high only on recipient-domain impersonation; bulk folded on disk)
    if m.sender and m.return_path and not _is_srs(m.return_path):
        s_base = _base_domain(_email_domain(m.sender))
        r_base = _base_domain(_email_domain(m.return_path))
        if s_base and r_base and s_base != r_base:
            all_out, deliv_all = m.outcome_for(m.recipients)
            rcpt_bases = {_base_domain(_email_domain(r)) for r in m.recipients if _email_domain(r)}
            if s_base in rcpt_bases or not m.recipients:
                _emit_spoofing(sink, m, all_out, deliv_all, impersonation=bool(s_base in rcpt_bases))
            else:
                recs = [[r["eid"], r["ref"]] for blk in m.proof_agg.to_proof("sp") for r in blk["records"]]
                db.execute(
                    "INSERT INTO bulk_spoof(idx, st, s_base, r_base, t, sender, return_path, client_ip, client_hosts, refs) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (m.idx, m.st, s_base, r_base, m.t0, m.sender, m.return_path,
                     m.client_ip, json.dumps(m.client_hosts), json.dumps(recs)),
                )

    # 3. High-recipient phishing fan-out
    rcpt_total = max(len(m.recipients), m.reported_rcpt_count)
    if rcpt_total >= FANOUT_MIN:
        all_out, deliv_all = m.outcome_for(m.recipients)
        _emit_fanout(sink, m, rcpt_total, all_out, deliv_all)


class _ExfilBurstAgg:
    """Running aggregate for an open rolling outbound-egress burst (zero resident bodies: #224)."""

    __slots__ = ("idx", "st", "sender", "count", "total_bytes", "last_t", "has_non_single",
                 "ips", "hosts", "rcpts", "proof_agg")

    def __init__(self, idx: str, st: str, sender: str):
        self.idx, self.st, self.sender = idx, st, sender
        self.count = 0
        self.total_bytes = 0
        self.last_t = 0.0
        self.has_non_single = False
        self.ips: set[str] = set()
        self.hosts: list[str] = []
        self.rcpts: list[str] = []
        self.proof_agg = ProofAgg()

    def add(self, item: tuple, sink: GraphSink) -> None:
        t, nbytes, cip, chosts, rcpts, was_single, refs = item
        self.count += 1
        self.total_bytes += nbytes
        self.last_t = t
        if not was_single:
            self.has_non_single = True
        if cip:
            self.ips.add(cip)
        for h in chosts:
            if h not in self.hosts:
                self.hosts.append(h)
        for r in rcpts:
            if r not in self.rcpts:
                self.rcpts.append(r)
        self.proof_agg.add(self.idx, self.st, t, refs, default_src="mail")
        if not was_single:
            for r in rcpts:
                sink.add_rel("email", self.sender, "email", r, "sent-mail-to", t, "mail.exfil")
            if cip:
                sink.add_rel("ip", cip, "email", self.sender, "sent-mail-as", t, "mail.exfil")

    def emit(self, sink: GraphSink) -> None:
        if not self.count:
            return
        ips_s = sorted(self.ips)
        tparts = [
            ("account", self.sender),
            ("text", f" sent {self.count} outbound external emails totalling {_fmt_bytes(self.total_bytes)}"),
        ]
        slots: list[tuple[str, str, str]] = [
            ("text", "messages ", str(self.count)),
            ("text", "total size ", _fmt_bytes(self.total_bytes)),
            ("text", "external recipients ", str(len(self.rcpts))),
            ("email", "first recipient ", self.rcpts[0] if self.rcpts else ""),
            ("ip", "from ", ips_s[0] if ips_s else ""),
        ]
        detail, dparts = detail_parts(slots)
        sink.add_finding({
            "rule": "mail.exfil", "severity": "high", "outcome": "success",
            "title": "".join(t for _, t in tparts), "title_parts": tparts,
            "t0": self.proof_agg.t0, "t1": self.proof_agg.t1, "count": self.count,
            "accounts": [self.sender], "addresses": ips_s, "hosts": list(self.hosts),
            "idx": self.idx, "st": self.st,
            "criterion": (f"at least {EXFIL_BURST_MIN} outbound external emails totalling "
                          f"at least {_fmt_bytes(EXFIL_BURST_BYTES)} within {int(EXFIL_BURST_GAP)} s"),
            "detail": detail, "detail_parts": dparts, "values": {"email": list(self.rcpts)},
            "proof": self.proof_agg.to_proof("outbound external mail volume burst records"),
        })


class _FailBurstAgg:
    """Running aggregate for an open rolling SMTP failure burst (zero resident bodies: #224)."""

    __slots__ = ("idx", "st", "count", "last_t", "ips", "senders", "hosts", "first_status", "proof_agg")

    def __init__(self, idx: str, st: str):
        self.idx, self.st = idx, st
        self.count = 0
        self.last_t = 0.0
        self.ips: set[str] = set()
        self.senders: set[str] = set()
        self.hosts: list[str] = []
        self.first_status = ""
        self.proof_agg = ProofAgg()

    def add(self, item: tuple) -> None:
        t, cip, snd, chost, status, refs = item
        self.count += 1
        self.last_t = t
        if cip:
            self.ips.add(cip)
        if snd:
            self.senders.add(snd)
        if chost and chost not in self.hosts:
            self.hosts.append(chost)
        if not self.first_status and status:
            self.first_status = status
        self.proof_agg.add(self.idx, self.st, t, refs, default_src="mail")

    def emit(self, sink: GraphSink) -> None:
        if not self.count:
            return
        ips_s, snd_s = sorted(self.ips), sorted(self.senders)
        who_typ = "account" if len(snd_s) == 1 else ("ip" if ips_s else "text")
        who = snd_s[0] if len(snd_s) == 1 else (ips_s[0] if ips_s else "an unknown sender")
        tparts = [("text", "SMTP relay failures for "), (who_typ, who), ("text", f" ({self.count}x)")]
        sev = "high" if self.count >= FAIL_BURST_HIGH else "medium"
        detail, dparts = detail_parts([
            ("account", "sender ", snd_s[0] if snd_s else ""),
            ("ip", "from ", ips_s[0] if ips_s else ""),
            ("status", "status ", self.first_status),
        ])
        sink.add_finding({
            "rule": "mail.relay_failure", "severity": sev, "outcome": "failure",
            "title": "".join(t for _, t in tparts), "title_parts": tparts,
            "t0": self.proof_agg.t0, "t1": self.proof_agg.t1, "count": self.count,
            "accounts": snd_s, "addresses": ips_s, "hosts": list(self.hosts),
            "idx": self.idx, "st": self.st,
            "criterion": f"at least {FAIL_BURST_MIN} mail relay failures within a {int(FAIL_BURST_GAP)} s rolling window",
            "detail": detail, "detail_parts": dparts,
            "proof": self.proof_agg.to_proof("SMTP relay failure records"),
        })


class MailAnalyzer(TypedScanMixin, Analyzer):
    name = "mail"
    title = "Mail Transport & Messaging"
    description = "Mail delivery correlation, outbound exfiltration, sender spoofing, phishing fan-out, and SMTP relay failures"
    listed = False
    consumes = {"mail": None}
    keeps = ("mail_delivery", "mail_anomaly")
    reads_fields = {
        "mail": (
            "time", "client_ip", "client_host", "server_ip", "server_host", "connector", "source",
            "event", "internal_id", "message_id", "network_message_id", "recipient", "recipient_status",
            "bytes", "recipient_count", "related_recipient", "subject", "sender", "return_path",
            "direction", "tenant", "original_client_ip", "original_server_ip", "traffic_type",
        ),
    }
    selection_version = 1
    prefilter = SHAPE
    unread_hint = OWN
    lacking = "without a timestamp for mail transport activity"

    @staticmethod
    def _route(f: dict) -> tuple[str | None, str]:
        ev = str(f.get("event") or "").strip().upper()
        st = str(f.get("recipient_status") or "").strip()
        if ev in _FAILURE_EVENTS or (ev in _DELIVERY_EVENTS and _status_disposition(st, is_mta=False) in ("perm_fail", "defer")):
            return "mail_anomaly", "fail"
        if ev in _DELIVERY_EVENTS:
            return "mail_delivery", "deliver"
        if ev in _NEUTRAL_EVENTS:
            return "mail_delivery", "neutral"
        if not ev:
            s = _clean_email(str(f.get("sender") or ""))
            rp = _clean_email(str(f.get("return_path") or ""))
            if s and rp and not _is_srs(rp):
                sb, rb = _base_domain(_email_domain(s)), _base_domain(_email_domain(rp))
                if sb and rb and sb != rb:
                    return "mail_anomaly", "tail"
        return None, ""

    def wants(self, r):
        if not super().wants(r):
            return False
        kind, _ = self._route(r["fields"])
        return kind is not None

    def compatible_in_store(self, con) -> bool:
        """Positive evidence check in mapper.db for scoped additive top-up."""
        have = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "kind_fam" not in have:
            return False
        for (act,) in con.execute("SELECT DISTINCT action FROM kind_fam WHERE fam='mail'"):
            if (act or "").strip().upper() in _COMPATIBLE_EVENTS:
                return True
        return False

    def observe(self, con, run, r):
        f = r["fields"]
        kind, sub = self._route(f)
        if kind is None:
            return False
        if r["t"] is None:
            return "lacking"

        ev = str(f.get("event") or "").strip().upper()
        src = r.get("src") or {}
        is_mta = any(str(v).startswith("sm.") for v in src.values())
        sender = _clean_email(str(f.get("sender") or ""))
        return_path = _clean_email(str(f.get("return_path") or ""))
        rcpts = _split_emails(str(f.get("recipient") or "") + ";" + str(f.get("related_recipient") or ""))
        cip = ip(f.get("original_client_ip")) or ip(f.get("client_ip"))
        mid = mask(f.get("message_id"))
        nid = mask(f.get("network_message_id"))
        iid = mask(f.get("internal_id"))

        keys = {
            "principal": (sender or cip).lower() or None,
            "request": self.scoped(con, "mail", nid or mid or iid) if (nid or mid or iid) else None,
            "object": self.scoped(con, "email", rcpts[0]) if rcpts else None,
        }
        body = {
            "t": r["t"], "idx": r["idx"], "st": r["st"], "host": mask(r.get("host")),
            "rec": _record(r), "sub": sub, "event": ev, "is_mta": is_mta,
            "sender": mask(sender) if sender else "",
            "return_path": mask(return_path) if return_path else "",
            "recipients": [mask(x) for x in rcpts],
            "recipient_count": int_or_none(f.get("recipient_count"), nonneg=True),
            "bytes": int_or_none(f.get("bytes"), nonneg=True),
            "direction": str(f.get("direction") or "").strip(),
            "client_ip": ip(f.get("client_ip")),
            "original_client_ip": ip(f.get("original_client_ip")),
            "server_ip": ip(f.get("server_ip")),
            "original_server_ip": ip(f.get("original_server_ip")),
            "client_host": mask(f.get("client_host")),
            "server_host": mask(f.get("server_host")),
            "message_id": mid, "network_message_id": nid, "internal_id": iid,
            "subject": mask(f.get("subject")),
            "connector": mask(f.get("connector")),
            "tenant": mask(f.get("tenant")),
            "recipient_status": mask(f.get("recipient_status")),
            "source": mask(f.get("source")),
            "traffic_type": mask(f.get("traffic_type")),
        }
        self.keep(con, run, r, kind, body, keys)
        return True

    def _build_db(self, db: sqlite3.Connection, entities_dir) -> set[str]:
        """Spool deduplicated observations into an indexed temp SQLite DB; return inferred org base domains (#221)."""
        db.executescript(
            "CREATE TABLE grp(k TEXT PRIMARY KEY, kind TEXT, sub TEXT, corr_key TEXT, idx TEXT, st TEXT, "
            "host TEXT, net_id TEXT, msg_id TEXT, int_id TEXT, t REAL, rec TEXT, seq INTEGER, body TEXT);"
            + DEDUP_TABLES_SQL +
            "CREATE TABLE id_map(idx TEXT, st TEXT, host TEXT, int_id TEXT, t REAL, corr_key TEXT);"
            "CREATE TABLE egress_msg(id INTEGER PRIMARY KEY AUTOINCREMENT, idx TEXT, st TEXT, sender TEXT, "
            "t REAL, bytes INTEGER, client_ip TEXT, client_hosts TEXT, ext_rcpts TEXT, was_single INTEGER, refs TEXT);"
            "CREATE TABLE bulk_spoof(id INTEGER PRIMARY KEY AUTOINCREMENT, idx TEXT, st TEXT, s_base TEXT, "
            "r_base TEXT, t REAL, sender TEXT, return_path TEXT, client_ip TEXT, client_hosts TEXT, refs TEXT);"
            "CREATE TABLE fail_evt(id INTEGER PRIMARY KEY AUTOINCREMENT, idx TEXT, st TEXT, host TEXT, "
            "grp_ip TEXT, grp_sender TEXT, dedup_key TEXT, t REAL, chost TEXT, status TEXT, refs TEXT, "
            "UNIQUE(idx, st, host, dedup_key));"
            "CREATE INDEX idx_id_map ON id_map(idx, st, host, int_id, t);"
            "CREATE INDEX idx_corr ON grp(corr_key, t, seq);"
            "CREATE INDEX idx_egress ON egress_msg(idx, st, sender, t, id);"
            "CREATE INDEX idx_bspoof ON bulk_spoof(idx, st, s_base, r_base, t, id);"
            "CREATE INDEX idx_fail ON fail_evt(idx, st, host, grp_ip, grp_sender, t, id);"
        )
        org_domains: set[str] = set()
        seq = 0
        for o in self.observations(entities_dir):
            seq += 1
            okind, b = o["kind"], o["body"]
            self._collect_org_domains(b, org_domains)
            nid, mid, iid = _norm_id(b["network_message_id"]), _norm_id(b["message_id"]), _norm_id(b["internal_id"])
            if nid:
                ckey = f"net\x1f{b['idx']}\x1f{b['st']}\x1f{nid}"
            elif mid and mid != iid:
                ckey = f"msg\x1f{b['idx']}\x1f{b['st']}\x1f{mid}"
            elif iid:
                ckey = f"int\x1f{b['idx']}\x1f{b['st']}\x1f{b['host']}\x1f{iid}"
            else:
                ckey = f"rec\x1f{b['idx']}\x1f{b['st']}\x1f{b['host']}\x1f{b['rec']}\x1f{b['t']}"
            k = f"{okind}\x1f{b['idx']}\x1f{b['st']}\x1f{b['host']}\x1f{b['rec']}\x1f{b['t']}"
            db.execute(
                "INSERT OR IGNORE INTO grp(k, kind, sub, corr_key, idx, st, host, net_id, msg_id, int_id, "
                "t, rec, seq, body) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (k, okind, b["sub"], ckey, b["idx"], b["st"], b["host"], nid, mid, iid,
                 b["t"], b["rec"], seq, json.dumps(b, sort_keys=True)),
            )
            record_obs_refs(db, k, o["eid"], o["ref"])

        db.execute(
            "INSERT INTO id_map(idx, st, host, int_id, t, corr_key) "
            "SELECT idx, st, host, int_id, t, corr_key FROM grp "
            "WHERE int_id != '' AND (corr_key LIKE 'net\x1f%' OR corr_key LIKE 'msg\x1f%')"
        )
        upd = db.cursor()
        for k_row, idx, st, host, int_id, t in db.execute(
            "SELECT k, idx, st, host, int_id, t FROM grp WHERE corr_key LIKE 'int\x1f%'"
        ):
            hit = upd.execute(
                "SELECT corr_key FROM id_map "
                "WHERE idx = ? AND st = ? AND host = ? AND int_id = ? AND ABS(t - ?) <= ? "
                "ORDER BY ABS(t - ?) ASC LIMIT 1",
                (idx, st, host, int_id, t, LIFECYCLE_GAP, t),
            ).fetchone()
            if hit:
                upd.execute("UPDATE grp SET corr_key = ? WHERE k = ?", (hit[0], k_row))
        return org_domains

    @staticmethod
    def _collect_org_domains(b: dict, org_domains: set[str]) -> None:
        d = b["direction"]
        if d in ("Originating", "Outgoing") and b["sender"]:
            if bd := _base_domain(_email_domain(b["sender"])):
                org_domains.add(bd)
        elif d == "Incoming" or b["connector"].strip().lower() in _LOCAL_MAILERS:
            for r in b["recipients"]:
                if bd := _base_domain(_email_domain(r)):
                    org_domains.add(bd)
        for h in (b["host"], b["server_host"]):
            if h and "." in h and not ip(h):
                if bd := _base_domain(h):
                    org_domains.add(bd)

    def _pass_messages(self, db: sqlite3.Connection, sink: GraphSink, org_domains: set[str]) -> None:
        """Stream correlated message lifecycles in (corr_key, t, seq) order (#220, #223)."""
        cur_ckey = None
        state = _MsgState()
        for k, ckey, body_s in db.execute("SELECT k, corr_key, body FROM grp ORDER BY corr_key, t, seq"):
            b = json.loads(body_s)
            refs, _ = refs_and_n(db, k, count_once=True)
            if ckey != cur_ckey or (state.t1 is not None and (b["t"] - state.t1) > LIFECYCLE_GAP):
                _evaluate_message(db, sink, state, org_domains)
                state = _MsgState()
                cur_ckey = ckey
            state.add(b, refs, ckey)

            ev = b["event"]
            st_s = b["recipient_status"]
            is_fail = ev in _FAILURE_EVENTS or _status_disposition(st_s, is_mta=bool(b.get("is_mta"))) in ("perm_fail", "defer")
            if is_fail:
                cip = (b["original_client_ip"] or b["client_ip"]).lower()
                snd = b["sender"].lower()
                if cip or snd:
                    transport = {b["host"].lower(), b["server_host"].lower()} - {""}
                    ch = b["client_host"] if (b["client_host"] and not ip(b["client_host"]) and b["client_host"].lower() not in transport) else ""
                    rcpts = b["recipients"] or [""]
                    refs_json = json.dumps([list(r) for r in refs])
                    for rc in rcpts:
                        # A4 (#223): failure row counted once per (message id, recipient)
                        dkey = f"{ckey}\x1f{rc.lower()}" if not ckey.startswith("rec\x1f") else f"{k}\x1f{rc.lower()}"
                        db.execute(
                            "INSERT OR IGNORE INTO fail_evt(idx, st, host, grp_ip, grp_sender, dedup_key, t, chost, status, refs) "
                            "VALUES (?,?,?,?,?,?,?,?,?,?)",
                            (b["idx"], b["st"], b["host"], cip, snd, dkey, b["t"], ch, st_s, refs_json),
                        )
        _evaluate_message(db, sink, state, org_domains)

    @staticmethod
    def _pass_bulk_spoof(db: sqlite3.Connection, sink: GraphSink) -> None:
        """Emit one low-severity disk-aggregated finding per (source, sender_base, return_path_base) (#222, #224)."""
        if not sink.want_findings:
            return
        cur_key = None
        agg: dict | None = None

        def _flush():
            nonlocal agg
            if agg is None:
                return
            idx, st, sb, rb = agg["key"]
            n = agg["count"]
            tparts = [
                ("text", "Sender/return-path domain mismatch: "),
                ("domain", sb), ("text", " vs "), ("domain", rb),
                ("text", f" ({n}x)"),
            ]
            detail, dparts = detail_parts([
                ("domain", "sender domain ", sb),
                ("domain", "return-path domain ", rb),
                ("account", "sample sender ", agg["sender"]),
                ("email", "sample return-path ", agg["rp"]),
                ("ip", "from ", agg["ip"]),
            ])
            sink.add_finding({
                "rule": "mail.spoofing", "severity": "low", "outcome": "unknown",
                "title": "".join(t for _, t in tparts), "title_parts": tparts,
                "t0": agg["proof"].t0, "t1": agg["proof"].t1, "count": n,
                "accounts": [agg["sender"]] if agg["sender"] else [],
                "addresses": [agg["ip"]] if agg["ip"] else [],
                "hosts": agg["hosts"], "idx": idx, "st": st,
                "criterion": "non-impersonating sender/return-path domain mismatch aggregated per domain pair",
                "detail": detail, "detail_parts": dparts,
                "values": {"domain": [sb, rb]},
                "proof": agg["proof"].to_proof("aggregated sender/return-path mismatch records"),
            })
            agg = None

        for idx, st, sb, rb, t, sender, rp, cip, chosts_s, refs_s in db.execute(
            "SELECT idx, st, s_base, r_base, t, sender, return_path, client_ip, client_hosts, refs "
            "FROM bulk_spoof ORDER BY idx, st, s_base, r_base, t, id"
        ):
            gkey = (idx, st, sb, rb)
            if gkey != cur_key:
                _flush()
                cur_key = gkey
                agg = {"key": gkey, "count": 0, "sender": sender, "rp": rp, "ip": cip,
                       "hosts": [], "proof": ProofAgg()}
            agg["count"] += 1
            for h in json.loads(chosts_s):
                if h not in agg["hosts"]:
                    agg["hosts"].append(h)
            agg["proof"].add(idx, st, t, [tuple(x) for x in json.loads(refs_s)], default_src="mail")
        _flush()

    @staticmethod
    def _pass_exfil_bursts(db: sqlite3.Connection, sink: GraphSink) -> None:
        """O(N)-amortized rolling 3600s outbound volume burst using running ProofAgg only (#224, A9)."""
        cur_key = None
        win: deque[tuple[float, int]] = deque()
        win_bytes = 0
        unpromoted: deque[tuple] = deque()
        active: _ExfilBurstAgg | None = None

        def _flush():
            nonlocal win_bytes, active
            if active is not None:
                active.emit(sink)
                active = None
            win.clear()
            win_bytes = 0
            unpromoted.clear()

        for idx, st, sender, t, nbytes, cip, chosts_s, rcpts_s, was_single, refs_s in db.execute(
            "SELECT idx, st, sender, t, bytes, client_ip, client_hosts, ext_rcpts, was_single, refs "
            "FROM egress_msg ORDER BY idx, st, sender, t, id"
        ):
            gkey = (idx, st, sender)
            if gkey != cur_key:
                _flush()
                cur_key = gkey
            item = (t, nbytes, cip, json.loads(chosts_s), json.loads(rcpts_s), bool(was_single),
                    [tuple(x) for x in json.loads(refs_s)])
            if active is not None and (t - active.last_t) > EXFIL_BURST_GAP:
                active.emit(sink)
                active = None
            while win and (t - win[0][0]) > EXFIL_BURST_GAP:
                _, old_b = win.popleft()
                win_bytes -= old_b
            while unpromoted and (t - unpromoted[0][0]) > EXFIL_BURST_GAP:
                unpromoted.popleft()
            win.append((t, nbytes))
            win_bytes += nbytes
            unpromoted.append(item)
            if len(win) >= EXFIL_BURST_MIN and win_bytes >= EXFIL_BURST_BYTES:
                if active is None:
                    active = _ExfilBurstAgg(idx, st, sender)
                while unpromoted:
                    active.add(unpromoted.popleft(), sink)
        _flush()

    @staticmethod
    def _pass_relay_failures(db: sqlite3.Connection, sink: GraphSink) -> None:
        """O(N)-amortized rolling 3600s SMTP failure burst using running ProofAgg only (#224)."""
        if not sink.want_findings:
            return
        cur_key = None
        win: deque[float] = deque()
        unpromoted: deque[tuple] = deque()
        active: _FailBurstAgg | None = None

        def _flush():
            nonlocal active
            if active is not None:
                active.emit(sink)
                active = None
            win.clear()
            unpromoted.clear()

        for idx, st, host, grp_ip, grp_sender, t, chost, status, refs_s in db.execute(
            "SELECT idx, st, host, grp_ip, grp_sender, t, chost, status, refs "
            "FROM fail_evt ORDER BY idx, st, host, grp_ip, grp_sender, t, id"
        ):
            gkey = (idx, st, host, grp_ip, grp_sender)
            if gkey != cur_key:
                _flush()
                cur_key = gkey
            item = (t, grp_ip, grp_sender, chost, status, [tuple(x) for x in json.loads(refs_s)])
            if active is not None and (t - active.last_t) > FAIL_BURST_GAP:
                active.emit(sink)
                active = None
            while win and (t - win[0]) > FAIL_BURST_GAP:
                win.popleft()
            while unpromoted and (t - unpromoted[0][0]) > FAIL_BURST_GAP:
                unpromoted.popleft()
            win.append(t)
            unpromoted.append(item)
            if len(win) >= FAIL_BURST_MIN:
                if active is None:
                    active = _FailBurstAgg(idx, st)
                while unpromoted:
                    active.add(unpromoted.popleft())
        _flush()

    def _scan(self, entities_dir, *, want_findings: bool, want_facts: bool):
        def _run(db: sqlite3.Connection, sink: GraphSink):
            org_domains = self._build_db(db, entities_dir)
            self._pass_messages(db, sink, org_domains)
            self._pass_bulk_spoof(db, sink)
            self._pass_exfil_bursts(db, sink)
            self._pass_relay_failures(db, sink)
        return scan_temp_db("sv-mail-", _run, want_findings=want_findings, want_facts=want_facts)


ANALYZER = MailAnalyzer()
