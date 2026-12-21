"""Module 9, Mail Transport & Messaging (docs/modules/mail.md): built-in typed analyzer (4i) over
Mail family records (voyager/families/mail.py v2: 30-column CSV message tracking rows, split-subject
CSV tails, KV/JSON mail records, and Sendmail/MTA sm.* JSON).

Answers: where outbound external mail exfiltration occurred (`mail.exfil`), where envelope/header
sender spoofing occurred (`mail.spoofing`), where high-recipient phishing fan-out occurred
(`mail.fanout`), and where SMTP relay/rejection bursts occurred (`mail.relay_failure`). Correlates
multi-event mail lifecycles (`RECEIVE` -> `SEND`/`DELIVER`/`FAIL`/`DEFER`) in a single disk-backed
streaming pass (zero `fetchall()`).

Pinned public reuse:
- ocsf/ocsf-schema 8f2d17b: events/application/{email_activity,email_file_activity}.json
- elastic/integrations 3b8ed43: mail-transport / SMTP / message-tracking field mappings
- SigmaHQ/sigma & splunk/security_content 7cb440e: external exfil, spoofing, fan-out & relay-failure rules
"""
from __future__ import annotations

import ipaddress
import json
import re
import sqlite3
import tempfile
from collections import deque
from pathlib import Path

from voyager.analyzers.base import Analyzer
from voyager.analyzers.base import record_key as _record
from voyager.analyzers.incident import evidence as ev_mask

_DELIVERY_EVENTS = frozenset({
    "SEND", "DELIVER", "TRANSFER", "REDIRECT", "EXPAND",
    "DUPLICATEDELIVER", "DUPLICATEEXPAND", "DUPLICATEREDIRECT",
})
_RECEIVE_EVENTS = frozenset({
    "RECEIVE", "SUBMIT", "HARECEIVE", "RESOLVE", "RECIPIENTSUBMIT",
    "SAFETYNETRESUBMIT", "MODERATORAPPROVE", "NOTIFYMAPI", "HADISCARD", "HAREDIRECT",
})
_FAILURE_EVENTS = frozenset({
    "FAIL", "DSN", "DEFER", "SUBMITDEFER", "SUBMITDROP", "POISONMESSAGE",
    "BADMAIL", "DROP", "HAREDIRECTFAIL", "MODERATORREJECT", "THROTTLE",
})
_COMPATIBLE_EVENTS = _DELIVERY_EVENTS | _RECEIVE_EVENTS | _FAILURE_EVENTS
_VALID_DIRECTIONS = frozenset({"Incoming", "Originating", "Outgoing", "Undefined"})
_LOCAL_MAILERS = frozenset({"local", "local2", "cyrus", "cyrusv2", "dovecot", "procmail", "maildrop"})
_TWO_LEVEL_TLDS = frozenset({
    "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au", "org.au",
    "co.jp", "ne.jp", "or.jp", "com.br", "com.cn", "co.nz", "co.in",
})

# Order-independent, multiline-safe prefilter over plain + decoded views
SHAPE = (
    r",(?:" + "|".join(sorted(_COMPATIBLE_EVENTS)) + r"),"
    r'|["\']?\b(?:event[-_]id|sender[-_]address|recipient[-_]address|message[-_]id|network[-_]message[-_]id|'
    r'return[-_]path|message[-_]subject|recipient[-_]status|total[-_]bytes|recipient[-_]count|directionality)["\']?\s*[=:]'
    r"|,(?:Incoming|Originating|Outgoing|Undefined),"
    r'|["\']sm["\']\s*:'
    r'|["\']sm\.(?:qid|msgid|mailer|dsn|from|to|stat|sizeBytes|nrcpts)["\']\s*[=:]'
    r"|,[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12},\d+(?:\.\d+){3}\s*$"
)

# Narrow unread_hint: explicit mail transport envelopes only
OWN = (
    r",(?:" + "|".join(sorted(_DELIVERY_EVENTS | _FAILURE_EVENTS | {"RECEIVE", "SUBMIT"})) + r"),"
    r'|["\']?\b(?:sender[-_]address|recipient[-_]address|network[-_]message[-_]id)["\']?\s*[=:]'
    r'|["\']sm["\']\s*:\s*\{'
)

_EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_SMTP_FAIL_RE = re.compile(r"(?:^|;\s*)(?:[45]\d\d\b|[45]\.\d\.\d\b)|(?<!\d)[45]\.\d\.\d(?!\d)")
_SMTP_5XX_RE = re.compile(r"(?:^|;\s*)(?:5\d\d\b|5\.\d\.\d\b)|(?<!\d)5\.\d\.\d(?!\d)")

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


def _mask(v) -> str:
    s = str(v or "").strip()
    return ev_mask.mask(s) if s else ""


def _ip(v) -> str:
    try:
        return ipaddress.ip_address(str(v or "").strip()).compressed
    except ValueError:
        return ""


def _int_or_none(v) -> int | None:
    s = str(v or "").strip()
    if not s:
        return None
    try:
        return int(s)
    except ValueError:
        try:
            return int(float(s))
        except ValueError:
            return None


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
    labels = [x for x in (dom or "").lower().rstrip(".").split(".") if x]
    if len(labels) <= 2:
        return ".".join(labels)
    if ".".join(labels[-2:]) in _TWO_LEVEL_TLDS and len(labels) >= 3:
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


def _detail_parts(slots: list[tuple[str, str, str]]) -> tuple[str, list[tuple[str, str]]]:
    parts: list[tuple[str, str]] = []
    for styp, prefix, val in slots:
        if val:
            if parts:
                parts.append(("text", "; "))
            if prefix:
                parts.append(("text", prefix))
            parts.append((styp, val))
    return "".join(t for _, t in parts), parts


def _proof(what: str, items: list[dict]) -> list[dict]:
    by_src: dict[str, list[dict]] = {}
    for item in items:
        b = item["body"]
        src = f"{b['idx']} · {b['st']}" if b["idx"] and b["st"] else (b["st"] or "mail")
        by_src.setdefault(src, []).append(item)
    out = []
    for src, group in sorted(by_src.items()):
        ts = [g["body"]["t"] for g in group if g["body"]["t"] is not None]
        recs, seen = [], set()
        for g in group:
            for pair in tuple(g["refs"]) + tuple(g.get("extra_refs") or ()):
                key = (pair[0], pair[1])
                if key not in seen:
                    seen.add(key)
                    recs.append({"eid": key[0], "ref": key[1]})
        out.append({
            "what": what, "source": src, "count": len(group),
            "t0": min(ts) if ts else None, "t1": max(ts) if ts else None, "records": recs,
        })
    return out


class _GraphSink:
    """Collects findings and confirmed graph facts for one streaming correlation pass."""

    def __init__(self, *, want_findings: bool, want_facts: bool):
        self.want_findings = want_findings
        self.want_facts = want_facts
        self.findings: list[dict] = []
        self.ents: dict[str, dict] = {}
        self.rels: dict[tuple[str, str, str], dict] = {}

    def add_finding(self, f: dict) -> None:
        if self.want_findings:
            self.findings.append(f)

    def add_rel(self, src_kind: str, src_val: str, tgt_kind: str, tgt_val: str, kind: str,
                t: float | None, evidence: str) -> None:
        if not self.want_facts or not src_val or not tgt_val:
            return
        sid, tid = f"{src_kind}:{src_val}", f"{tgt_kind}:{tgt_val}"
        self.ents.setdefault(sid, {"kind": src_kind, "id": sid, "attributes": {"name": src_val}})
        self.ents.setdefault(tid, {"kind": tgt_kind, "id": tid, "attributes": {"name": tgt_val}})
        k = (sid, tid, kind)
        r = self.rels.get(k)
        if r is None:
            self.rels[k] = {"source": sid, "target": tid, "kind": kind, "first": t, "last": t,
                            "count": 1, "evidence": evidence}
        else:
            r["count"] += 1
            if t is not None:
                r["first"] = t if r["first"] is None or t < r["first"] else r["first"]
                r["last"] = t if r["last"] is None or t > r["last"] else r["last"]


class _MsgState:
    """Bounded per-message lifecycle accumulator streamed across one correlated message."""

    def __init__(self):
        self.idx = ""
        self.st = ""
        self.t0: float | None = None
        self.t1: float | None = None
        self.sender = ""
        self.return_path = ""
        self.recipients: list[str] = []
        self._rcpt_seen: set[str] = set()
        self.reported_rcpt_count = 0
        self.total_bytes = 0
        self.direction = ""
        self.client_ip = ""
        self.server_ip = ""
        self.hosts: list[str] = []
        self._host_seen: set[str] = set()
        self.message_id = ""
        self.network_message_id = ""
        self.internal_id = ""
        self.subject = ""
        self.connector = ""
        self.tenant = ""
        self.statuses: list[str] = []
        self._status_seen: set[str] = set()
        self.has_deliver = False
        self.has_fail = False
        self.max_n = 1
        self.items: list[dict] = []

    def add(self, b: dict, refs: list[tuple[str, str]], max_n: int) -> None:
        if not self.idx:
            self.idx, self.st = b["idx"], b["st"]
        t = b["t"]
        self.t0 = t if self.t0 is None or t < self.t0 else self.t0
        self.t1 = t if self.t1 is None or t > self.t1 else self.t1
        self.max_n = max(self.max_n, max_n)
        self.items.append({"body": b, "refs": refs})

        if not self.sender and b["sender"]:
            self.sender = b["sender"]
        if not self.return_path and b["return_path"]:
            self.return_path = b["return_path"]
        for r in b["recipients"]:
            low = r.lower()
            if low not in self._rcpt_seen:
                self._rcpt_seen.add(low)
                self.recipients.append(r)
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
        sip = b["original_server_ip"] or b["server_ip"]
        if sip and not self.server_ip:
            self.server_ip = sip
        for h in (b["host"], b["server_host"], b["client_host"]):
            if h and not _ip(h) and h.lower() not in self._host_seen:
                self._host_seen.add(h.lower())
                self.hosts.append(h)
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

        ev = b["event"]
        has_5xx = bool(_SMTP_5XX_RE.search(st_s))
        if ev in _FAILURE_EVENTS or has_5xx:
            self.has_fail = True
        elif ev in _DELIVERY_EVENTS:
            self.has_deliver = True

    def outcome(self) -> str:
        if self.has_deliver and self.has_fail:
            return "partial"
        if self.has_deliver:
            return "success"
        if self.has_fail:
            return "failure"
        return "unknown"

    def external_recipients(self) -> list[str]:
        sdom = _base_domain(_email_domain(self.sender))
        if not sdom:
            return []
        return [r for r in self.recipients if _base_domain(_email_domain(r)) not in ("", sdom)]

    def is_outbound(self) -> bool:
        if self.direction == "Incoming":
            return False
        if self.direction in ("Originating", "Outgoing"):
            return True
        if self.connector.strip().lower() in _LOCAL_MAILERS:
            return False
        return bool(self.sender and self.external_recipients())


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


def _add_delivery_facts(sink: _GraphSink, m: _MsgState, rcpts: list[str], evidence: str) -> None:
    if not m.sender:
        return
    for r in rcpts:
        sink.add_rel("email", m.sender, "email", r, "sent-mail-to", m.t0, evidence)
    if m.client_ip:
        sink.add_rel("ip", m.client_ip, "email", m.sender, "sent-mail-as", m.t0, evidence)


def _emit_exfil_msg(sink: _GraphSink, m: _MsgState, ext_rcpts: list[str], outcome: str) -> None:
    sev = ("high" if m.total_bytes >= EXFIL_HIGH_BYTES else "medium") if outcome == "success" else "low"
    who_typ, who = ("account", m.sender) if m.sender else (("ip", m.client_ip) if m.client_ip else ("text", "an unknown sender"))
    verb = (
        f" sent large external email ({_fmt_bytes(m.total_bytes)})" if outcome == "success"
        else f" failed large external email ({_fmt_bytes(m.total_bytes)})" if outcome == "failure"
        else f" attempted large external email ({_fmt_bytes(m.total_bytes)}, delivery unconfirmed)"
    )
    tparts = [(who_typ, who), ("text", verb)]
    if len(ext_rcpts) == 1:
        tparts += [("text", " to "), ("email", ext_rcpts[0])]
    elif ext_rcpts:
        tparts += [("text", f" to {len(ext_rcpts)} external recipients")]
    title = "".join(t for _, t in tparts)

    slots: list[tuple[str, str, str]] = [
        ("text", "size ", _fmt_bytes(m.total_bytes)),
        ("email", "external recipient ", ext_rcpts[0] if len(ext_rcpts) == 1 else ""),
    ]
    if len(ext_rcpts) > 1:
        slots.append(("text", "external recipients ", str(len(ext_rcpts))))
        slots.append(("email", "first recipient ", ext_rcpts[0]))
    slots.extend(_msg_common_slots(m))
    detail, dparts = _detail_parts(slots)

    values = {"email": list(ext_rcpts)}
    if m.message_id:
        values["message_id"] = [m.message_id]
    for _ in range(m.max_n):
        sink.add_finding({
            "rule": "mail.exfil", "severity": sev, "outcome": outcome,
            "title": title, "title_parts": tparts,
            "t0": m.t0, "t1": m.t1, "count": 1,
            "accounts": [m.sender] if m.sender else [],
            "addresses": [m.client_ip] if m.client_ip else [],
            "hosts": list(m.hosts), "idx": m.idx, "st": m.st,
            "criterion": f"an outbound external email of at least {_fmt_bytes(EXFIL_MSG_BYTES)}",
            "detail": detail, "detail_parts": dparts, "values": values,
            "proof": _proof("outbound external mail transfer records", m.items),
        })
    if outcome == "success":
        _add_delivery_facts(sink, m, ext_rcpts, "mail.exfil")


def _emit_spoofing(sink: _GraphSink, m: _MsgState, outcome: str) -> None:
    if outcome == "success":
        sev = "high" if m.direction == "Incoming" else "medium"
    else:
        sev = "low"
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
    detail, dparts = _detail_parts(slots)

    values = {"email": [m.return_path]}
    if m.message_id:
        values["message_id"] = [m.message_id]
    for _ in range(m.max_n):
        sink.add_finding({
            "rule": "mail.spoofing", "severity": sev, "outcome": outcome,
            "title": title, "title_parts": tparts,
            "t0": m.t0, "t1": m.t1, "count": 1,
            "accounts": [m.sender],
            "addresses": [m.client_ip] if m.client_ip else [],
            "hosts": list(m.hosts), "idx": m.idx, "st": m.st,
            "criterion": "sender and return-path domains disagree (excluding empty bounces, subdomains, and SRS)",
            "detail": detail, "detail_parts": dparts, "values": values,
            "proof": _proof("sender spoofing mail records", m.items),
        })
    if outcome == "success":
        _add_delivery_facts(sink, m, m.recipients, "mail.spoofing")


def _emit_fanout(sink: _GraphSink, m: _MsgState, rcpt_total: int, outcome: str) -> None:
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
    detail, dparts = _detail_parts(slots)

    values = {}
    if m.message_id:
        values["message_id"] = [m.message_id]
    for _ in range(m.max_n):
        sink.add_finding({
            "rule": "mail.fanout", "severity": sev, "outcome": outcome,
            "title": title, "title_parts": tparts,
            "t0": m.t0, "t1": m.t1, "count": 1,
            "accounts": [m.sender] if m.sender else [],
            "addresses": [m.client_ip] if m.client_ip else [],
            "hosts": list(m.hosts), "idx": m.idx, "st": m.st,
            "criterion": f"a single message targeting at least {FANOUT_MIN} recipients",
            "detail": detail, "detail_parts": dparts, "values": values,
            "proof": _proof("high-recipient mail fan-out records", m.items),
        })
    if outcome == "success":
        _add_delivery_facts(sink, m, m.recipients, "mail.fanout")


def _evaluate_message(db: sqlite3.Connection, sink: _GraphSink, m: _MsgState) -> None:
    """Evaluate one complete correlated message lifecycle against all message-level rules."""
    if not m.items:
        return
    outcome = m.outcome()
    ext_rcpts = m.external_recipients()

    # 1. Single-message outbound external exfiltration
    if m.is_outbound() and ext_rcpts:
        if m.total_bytes >= EXFIL_MSG_BYTES:
            _emit_exfil_msg(sink, m, ext_rcpts, outcome)
        elif outcome == "success" and m.total_bytes > 0 and m.sender:
            # Spool for rolling multi-message outbound volume burst check
            row = (
                m.idx, m.st, m.sender.lower(), m.t0, m.total_bytes, m.client_ip,
                json.dumps(m.hosts), json.dumps(ext_rcpts),
                json.dumps([{"body": it["body"], "refs": [list(r) for r in it["refs"]]} for it in m.items]),
            )
            for _ in range(m.max_n):
                db.execute(
                    "INSERT INTO egress_msg(idx, st, sender, t, bytes, client_ip, hosts, ext_rcpts, items) "
                    "VALUES (?,?,?,?,?,?,?,?,?)",
                    row,
                )

    # 2. Envelope / header sender spoofing
    if m.sender and m.return_path and not _is_srs(m.return_path):
        s_base = _base_domain(_email_domain(m.sender))
        r_base = _base_domain(_email_domain(m.return_path))
        if s_base and r_base and s_base != r_base:
            _emit_spoofing(sink, m, outcome)

    # 3. High-recipient phishing fan-out
    rcpt_total = max(len(m.recipients), m.reported_rcpt_count)
    if rcpt_total >= FANOUT_MIN:
        _emit_fanout(sink, m, rcpt_total, outcome)


def _emit_exfil_burst(sink: _GraphSink, ep: list[dict]) -> None:
    total = sum(x["bytes"] for x in ep)
    n = len(ep)
    sender = ep[0]["sender"]
    all_rcpts = list(dict.fromkeys(r for x in ep for r in x["ext_rcpts"]))
    ips = sorted({x["client_ip"] for x in ep if x["client_ip"]})
    hosts = list(dict.fromkeys(h for x in ep for h in x["hosts"]))
    all_items = [it for x in ep for it in x["items"]]
    t0, t1 = min(x["t"] for x in ep), max(x["t"] for x in ep)

    tparts = [
        ("account", sender),
        ("text", f" sent {n} outbound external emails totalling {_fmt_bytes(total)}"),
    ]
    title = "".join(t for _, t in tparts)
    slots: list[tuple[str, str, str]] = [
        ("text", "messages ", str(n)),
        ("text", "total size ", _fmt_bytes(total)),
        ("text", "external recipients ", str(len(all_rcpts))),
        ("email", "first recipient ", all_rcpts[0] if all_rcpts else ""),
        ("ip", "from ", ips[0] if ips else ""),
    ]
    detail, dparts = _detail_parts(slots)
    sink.add_finding({
        "rule": "mail.exfil", "severity": "high", "outcome": "success",
        "title": title, "title_parts": tparts,
        "t0": t0, "t1": t1, "count": n,
        "accounts": [sender], "addresses": ips, "hosts": hosts,
        "idx": ep[0]["idx"], "st": ep[0]["st"],
        "criterion": (f"at least {EXFIL_BURST_MIN} outbound external emails totalling "
                      f"at least {_fmt_bytes(EXFIL_BURST_BYTES)} within {int(EXFIL_BURST_GAP)} s"),
        "detail": detail, "detail_parts": dparts,
        "values": {"email": all_rcpts},
        "proof": _proof("outbound external mail volume burst records", all_items),
    })
    for x in ep:
        for r in x["ext_rcpts"]:
            sink.add_rel("email", sender, "email", r, "sent-mail-to", x["t"], "mail.exfil")
        if x["client_ip"]:
            sink.add_rel("ip", x["client_ip"], "email", sender, "sent-mail-as", x["t"], "mail.exfil")


def _emit_fail_burst(sink: _GraphSink, ep: list[dict]) -> None:
    first, last = ep[0]["body"], ep[-1]["body"]
    n = len(ep)
    ips = sorted({x["client_ip"] for x in ep if x["client_ip"]})
    senders = sorted({x["sender"] for x in ep if x["sender"]})
    hosts = sorted({x["body"]["host"] for x in ep if x["body"]["host"]})
    statuses = list(dict.fromkeys(x["body"]["recipient_status"] for x in ep if x["body"]["recipient_status"]))

    who_typ = "account" if len(senders) == 1 else ("ip" if ips else "text")
    who = senders[0] if len(senders) == 1 else (ips[0] if ips else "an unknown sender")
    tparts = [("text", "SMTP relay failures for "), (who_typ, who), ("text", f" ({n}x)")]
    title = "".join(t for _, t in tparts)
    sev = "high" if n >= FAIL_BURST_HIGH else "medium"
    slots: list[tuple[str, str, str]] = [
        ("account", "sender ", senders[0] if senders else ""),
        ("ip", "from ", ips[0] if ips else ""),
        ("status", "status ", statuses[0] if statuses else ""),
    ]
    detail, dparts = _detail_parts(slots)
    sink.add_finding({
        "rule": "mail.relay_failure", "severity": sev, "outcome": "failure",
        "title": title, "title_parts": tparts,
        "t0": first["t"], "t1": last["t"], "count": n,
        "accounts": senders, "addresses": ips, "hosts": hosts,
        "idx": first["idx"], "st": first["st"],
        "criterion": f"at least {FAIL_BURST_MIN} mail relay failures within a {int(FAIL_BURST_GAP)} s rolling window",
        "detail": detail, "detail_parts": dparts,
        "proof": _proof("SMTP relay failure records", ep),
    })


class MailAnalyzer(Analyzer):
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
        if ev in _FAILURE_EVENTS or (ev in _DELIVERY_EVENTS and _SMTP_FAIL_RE.search(st)):
            return "mail_anomaly", "fail"
        if ev in _DELIVERY_EVENTS:
            return "mail_delivery", "deliver"
        if ev in _RECEIVE_EVENTS:
            return "mail_delivery", "receive"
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
        sender = _clean_email(str(f.get("sender") or ""))
        return_path = _clean_email(str(f.get("return_path") or ""))
        rcpts = _split_emails(str(f.get("recipient") or "") + ";" + str(f.get("related_recipient") or ""))
        cip = _ip(f.get("original_client_ip")) or _ip(f.get("client_ip"))
        mid = _mask(f.get("message_id"))
        nid = _mask(f.get("network_message_id"))
        iid = _mask(f.get("internal_id"))

        keys = {
            "principal": (sender or cip).lower() or None,
            "request": self.scoped(con, "mail", nid or mid or iid) if (nid or mid or iid) else None,
            "object": self.scoped(con, "email", rcpts[0]) if rcpts else None,
        }
        body = {
            "t": r["t"], "idx": r["idx"], "st": r["st"], "host": _mask(r.get("host")),
            "rec": _record(r), "sub": sub, "event": ev,
            "sender": _mask(sender) if sender else "",
            "return_path": _mask(return_path) if return_path else "",
            "recipients": [_mask(x) for x in rcpts],
            "recipient_count": _int_or_none(f.get("recipient_count")),
            "bytes": _int_or_none(f.get("bytes")),
            "direction": str(f.get("direction") or "").strip(),
            "client_ip": _ip(f.get("client_ip")),
            "original_client_ip": _ip(f.get("original_client_ip")),
            "server_ip": _ip(f.get("server_ip")),
            "original_server_ip": _ip(f.get("original_server_ip")),
            "client_host": _mask(f.get("client_host")),
            "server_host": _mask(f.get("server_host")),
            "message_id": mid, "network_message_id": nid, "internal_id": iid,
            "subject": _mask(f.get("subject")),
            "connector": _mask(f.get("connector")),
            "tenant": _mask(f.get("tenant")),
            "recipient_status": _mask(f.get("recipient_status")),
            "source": _mask(f.get("source")),
            "traffic_type": _mask(f.get("traffic_type")),
        }
        self.keep(con, run, r, kind, body, keys)
        return True

    def _build_db(self, db: sqlite3.Connection, entities_dir) -> None:
        """Spool deduplicated observations into an indexed temp SQLite DB and resolve correlation keys."""
        db.executescript(
            "CREATE TABLE grp(k TEXT PRIMARY KEY, kind TEXT, sub TEXT, corr_key TEXT, idx TEXT, st TEXT, "
            "host TEXT, net_id TEXT, msg_id TEXT, int_id TEXT, t REAL, rec TEXT, seq INTEGER, body TEXT);"
            "CREATE TABLE evt(k TEXT, eid BLOB, n INTEGER NOT NULL, PRIMARY KEY (k, eid));"
            "CREATE TABLE prf(k TEXT, eid TEXT, ref TEXT, PRIMARY KEY (k, eid, ref));"
            "CREATE TABLE id_map(idx TEXT, st TEXT, host TEXT, int_id TEXT, t REAL, corr_key TEXT);"
            "CREATE TABLE egress_msg(id INTEGER PRIMARY KEY AUTOINCREMENT, idx TEXT, st TEXT, sender TEXT, "
            "t REAL, bytes INTEGER, client_ip TEXT, hosts TEXT, ext_rcpts TEXT, items TEXT);"
            "CREATE TABLE fail_evt(id INTEGER PRIMARY KEY AUTOINCREMENT, idx TEXT, st TEXT, host TEXT, "
            "grp_ip TEXT, grp_sender TEXT, t REAL, rec TEXT, body TEXT, refs TEXT);"
            "CREATE INDEX idx_id_map ON id_map(idx, st, host, int_id, t);"
            "CREATE INDEX idx_corr ON grp(corr_key, t, seq);"
            "CREATE INDEX idx_egress ON egress_msg(idx, st, sender, t, id);"
            "CREATE INDEX idx_fail ON fail_evt(idx, st, host, grp_ip, grp_sender, t, rec, id);"
        )
        seq = 0
        for o in self.observations(entities_dir):
            seq += 1
            okind, b = o["kind"], o["body"]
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
            db.execute(
                "INSERT INTO evt(k, eid, n) VALUES (?,?,1) ON CONFLICT(k, eid) DO UPDATE SET n = n + 1",
                (k, o["eid"]),
            )
            db.execute(
                "INSERT OR IGNORE INTO prf(k, eid, ref) VALUES (?,?,?)",
                (k, o["eid"].hex(), o["ref"].hex() if o["ref"] else ""),
            )

        # Bridge Sendmail/MTA internal queue IDs (sm.qid) to full message IDs within LIFECYCLE_GAP in either order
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

    @staticmethod
    def _refs_and_n(db: sqlite3.Connection, k: str) -> tuple[list[tuple[str, str]], int]:
        refs = [tuple(r) for r in db.execute("SELECT eid, ref FROM prf WHERE k = ? ORDER BY eid, ref", (k,))]
        row = db.execute("SELECT max(n) FROM evt WHERE k = ?", (k,)).fetchone()
        return refs, (row[0] or 1) if row else 1

    def _pass_messages(self, db: sqlite3.Connection, sink: _GraphSink) -> None:
        """Stream correlated message lifecycles in (corr_key, t, seq) order, spooling failures and egress."""
        cur_ckey = None
        state = _MsgState()
        for k, ckey, body_s in db.execute("SELECT k, corr_key, body FROM grp ORDER BY corr_key, t, seq"):
            b = json.loads(body_s)
            refs, max_n = self._refs_and_n(db, k)
            if ckey != cur_ckey or (state.t1 is not None and (b["t"] - state.t1) > LIFECYCLE_GAP):
                _evaluate_message(db, sink, state)
                state = _MsgState()
                cur_ckey = ckey
            state.add(b, refs, max_n)

            # Spool failure/rejection events for rolling 3600s relay-failure burst detection
            ev = b["event"]
            if ev in _FAILURE_EVENTS or _SMTP_FAIL_RE.search(b["recipient_status"]):
                cip = (b["original_client_ip"] or b["client_ip"]).lower()
                snd = b["sender"].lower()
                if cip or snd:
                    row = (b["idx"], b["st"], b["host"], cip, snd, b["t"], b["rec"], body_s,
                           json.dumps([list(r) for r in refs]))
                    for _ in range(max_n):
                        db.execute(
                            "INSERT INTO fail_evt(idx, st, host, grp_ip, grp_sender, t, rec, body, refs) "
                            "VALUES (?,?,?,?,?,?,?,?,?)",
                            row,
                        )
        _evaluate_message(db, sink, state)

    @staticmethod
    def _pass_exfil_bursts(db: sqlite3.Connection, sink: _GraphSink) -> None:
        """Stream confirmed outbound external messages in O(N) amortized time for 3600s volume bursts."""
        cur_key = None
        win: deque[tuple[float, int]] = deque()
        win_bytes = 0
        unpromoted: deque[dict] = deque()
        active: list[dict] = []

        def _flush():
            nonlocal win_bytes, active
            if active:
                _emit_exfil_burst(sink, active)
                active = []
            win.clear()
            win_bytes = 0
            unpromoted.clear()

        for idx, st, sender, t, nbytes, cip, hosts_s, rcpts_s, items_s in db.execute(
            "SELECT idx, st, sender, t, bytes, client_ip, hosts, ext_rcpts, items "
            "FROM egress_msg ORDER BY idx, st, sender, t, id"
        ):
            gkey = (idx, st, sender)
            if gkey != cur_key:
                _flush()
                cur_key = gkey
            item = {
                "idx": idx, "st": st, "sender": sender, "t": t, "bytes": nbytes,
                "client_ip": cip, "hosts": json.loads(hosts_s), "ext_rcpts": json.loads(rcpts_s),
                "items": [{"body": it["body"], "refs": [tuple(r) for r in it["refs"]]} for it in json.loads(items_s)],
            }
            if active and (t - active[-1]["t"]) > EXFIL_BURST_GAP:
                _emit_exfil_burst(sink, active)
                active = []
            while win and (t - win[0][0]) > EXFIL_BURST_GAP:
                _, old_b = win.popleft()
                win_bytes -= old_b
            while unpromoted and (t - unpromoted[0]["t"]) > EXFIL_BURST_GAP:
                unpromoted.popleft()
            win.append((t, nbytes))
            win_bytes += nbytes
            unpromoted.append(item)
            if len(win) >= EXFIL_BURST_MIN and win_bytes >= EXFIL_BURST_BYTES:
                while unpromoted:
                    active.append(unpromoted.popleft())
        _flush()

    @staticmethod
    def _pass_relay_failures(db: sqlite3.Connection, sink: _GraphSink) -> None:
        """Stream spooled SMTP/MTA failures in O(N) amortized time with exact 3600s rolling window."""
        if not sink.want_findings:
            return
        cur_key = None
        win: deque[float] = deque()
        unpromoted: deque[dict] = deque()
        active: list[dict] = []

        def _flush():
            nonlocal active
            if active:
                _emit_fail_burst(sink, active)
                active = []
            win.clear()
            unpromoted.clear()

        for idx, st, host, grp_ip, grp_sender, t, body_s, refs_s in db.execute(
            "SELECT idx, st, host, grp_ip, grp_sender, t, body, refs "
            "FROM fail_evt ORDER BY idx, st, host, grp_ip, grp_sender, t, rec, id"
        ):
            gkey = (idx, st, host, grp_ip, grp_sender)
            if gkey != cur_key:
                _flush()
                cur_key = gkey
            item = {
                "body": json.loads(body_s), "client_ip": grp_ip, "sender": grp_sender,
                "refs": [tuple(x) for x in json.loads(refs_s)],
            }
            if active and (t - active[-1]["body"]["t"]) > FAIL_BURST_GAP:
                _emit_fail_burst(sink, active)
                active = []
            while win and (t - win[0]) > FAIL_BURST_GAP:
                win.popleft()
            while unpromoted and (t - unpromoted[0]["body"]["t"]) > FAIL_BURST_GAP:
                unpromoted.popleft()
            win.append(t)
            unpromoted.append(item)
            if len(win) >= FAIL_BURST_MIN:
                while unpromoted:
                    active.append(unpromoted.popleft())
        _flush()

    def _scan(self, entities_dir, *, want_findings: bool, want_facts: bool):
        sink = _GraphSink(want_findings=want_findings, want_facts=want_facts)
        with tempfile.TemporaryDirectory(prefix="sv-mail-") as tmpdir:
            db = sqlite3.connect(str(Path(tmpdir) / "mail.db"))
            try:
                self._build_db(db, entities_dir)
                self._pass_messages(db, sink)
                self._pass_exfil_bursts(db, sink)
                self._pass_relay_failures(db, sink)
            finally:
                db.close()
        sink.findings.sort(key=lambda f: (f["t0"] is None, f["t0"] or 0.0, f["rule"], f["title"]))
        return sink.findings, (list(sink.ents.values()), list(sink.rels.values()))

    def findings_and_facts(self, entities_dir):
        """Single-pass report interface: builds the temp SQLite DB once per report."""
        return self._scan(entities_dir, want_findings=True, want_facts=True)

    def findings(self, entities_dir):
        return self._scan(entities_dir, want_findings=True, want_facts=False)[0]

    def facts(self, entities_dir):
        return self._scan(entities_dir, want_findings=False, want_facts=True)[1]


ANALYZER = MailAnalyzer()
