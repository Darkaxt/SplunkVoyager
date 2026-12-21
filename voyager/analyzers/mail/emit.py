"""Mail transport finding emitters, message evaluator, and running burst aggregates."""
from __future__ import annotations

import json
import sqlite3

from voyager.analyzers.mail.state import (
    EXFIL_BURST_BYTES,
    EXFIL_BURST_GAP,
    EXFIL_BURST_MIN,
    EXFIL_HIGH_BYTES,
    EXFIL_MSG_BYTES,
    FAIL_BURST_GAP,
    FAIL_BURST_HIGH,
    FAIL_BURST_MIN,
    FANOUT_HIGH,
    FANOUT_MIN,
    _VALID_DIRECTIONS,
    _base_domain,
    _email_domain,
    _fmt_bytes,
    _is_srs,
    _MsgState,
)
from voyager.analyzers.typed_common import GraphSink, ProofAgg, detail_parts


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
    criterion = (
        f"a cross-domain email of at least {_fmt_bytes(EXFIL_MSG_BYTES)} with unknown direction"
        if dir_unknown else
        f"an outbound external email of at least {_fmt_bytes(EXFIL_MSG_BYTES)}"
    )
    sink.add_finding({
        "rule": "mail.exfil", "severity": sev, "outcome": eff_outcome,
        "title": title, "title_parts": tparts,
        "t0": m.t0, "t1": m.t1, "count": 1,
        "accounts": [m.sender] if m.sender else [],
        "addresses": [m.client_ip] if m.client_ip else [],
        "hosts": list(m.client_hosts), "idx": m.idx, "st": m.st,
        "criterion": criterion,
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
    criterion = (
        "sender domain impersonates a recipient's domain while return-path is foreign"
        if impersonation else
        "sender/return-path domain mismatch with no recipient list to confirm impersonation"
    )
    sink.add_finding({
        "rule": "mail.spoofing", "severity": sev, "outcome": outcome,
        "title": title, "title_parts": tparts,
        "t0": m.t0, "t1": m.t1, "count": 1,
        "accounts": [m.sender],
        "addresses": [m.client_ip] if m.client_ip else [],
        "hosts": list(m.client_hosts), "idx": m.idx, "st": m.st,
        "criterion": criterion,
        "detail": detail, "detail_parts": dparts, "values": values,
        "proof": m.proof_agg.to_proof("sender spoofing mail records"),
    })
    if delivered:
        _add_delivery_facts(sink, m, delivered, "mail.spoofing")


def _emit_fanout(sink: GraphSink, m: _MsgState, rcpt_total: int, outcome: str, delivered: list[str]) -> None:
    confirmed = len(delivered)
    sev = ("high" if rcpt_total >= FANOUT_HIGH else "medium") if outcome == "success" else "low"
    who_typ, who = ("account", m.sender) if m.sender else (("ip", m.client_ip) if m.client_ip else ("text", "an unknown sender"))
    if outcome == "success":
        if confirmed >= rcpt_total:
            verb = f" sent mail to {rcpt_total} recipients ({confirmed} confirmed)"
        else:
            verb = f" sent mail targeting {rcpt_total} recipients ({confirmed} confirmed)"
    elif outcome == "partial":
        verb = f" partially delivered mail targeting {rcpt_total} recipients ({confirmed} confirmed)"
    elif outcome == "failure":
        verb = f" failed mail fan-out targeting {rcpt_total} recipients (0 confirmed)"
    else:
        verb = f" attempted mail fan-out targeting {rcpt_total} recipients (0 confirmed, delivery unconfirmed)"
    tparts = [(who_typ, who), ("text", verb)]
    title = "".join(t for _, t in tparts)

    slots: list[tuple[str, str, str]] = [
        ("text", "reported recipients ", str(rcpt_total)),
        ("text", "confirmed recipients ", str(confirmed)),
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


def _evaluate_message(db: sqlite3.Connection, sink: GraphSink, m: _MsgState,
                      org_domains: set[str], host_domains: set[str] | None = None) -> None:
    """Evaluate one correlated message lifecycle (counted once per message: #220, #221, #222, #223, A9, A21)."""
    if m.proof_agg.count == 0:
        return
    ext_rcpts = m.external_recipients()
    dir_kind = m.classify_direction(org_domains, host_domains)

    # 1. Outbound external exfiltration (per-recipient outcome over external recipients)
    if dir_kind == "outbound" and ext_rcpts:
        ext_out, deliv_ext = m.outcome_for(ext_rcpts)
        is_single = m.total_bytes >= EXFIL_MSG_BYTES
        if is_single:
            _emit_exfil_msg(sink, m, ext_rcpts, ext_out, deliv_ext)
        # A9: spool every confirmed outbound external message into the rolling burst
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
    """Running aggregate for an open rolling outbound-egress burst (zero resident bodies: #224, A17, A20)."""

    __slots__ = ("idx", "st", "sender", "count", "total_bytes", "last_t", "has_non_single",
                 "ips", "hosts", "_hosts_seen", "rcpts", "_rcpts_seen", "proof_agg")

    def __init__(self, idx: str, st: str, sender: str):
        self.idx, self.st, self.sender = idx, st, sender
        self.count = 0
        self.total_bytes = 0
        self.last_t = 0.0
        self.has_non_single = False
        self.ips: set[str] = set()
        self.hosts: list[str] = []
        self._hosts_seen: set[str] = set()
        self.rcpts: list[str] = []
        self._rcpts_seen: set[str] = set()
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
            if h not in self._hosts_seen:
                self._hosts_seen.add(h)
                self.hosts.append(h)
        for r in rcpts:
            if r not in self._rcpts_seen:
                self._rcpts_seen.add(r)
                self.rcpts.append(r)
        self.proof_agg.add(self.idx, self.st, t, refs, default_src="mail")
        if not was_single:
            for r in rcpts:
                sink.add_rel("email", self.sender, "email", r, "sent-mail-to", t, "mail.exfil")
            if cip:
                sink.add_rel("ip", cip, "email", self.sender, "sent-mail-as", t, "mail.exfil")

    def emit(self, sink: GraphSink) -> None:
        # A17: skip a burst that only repeats messages already emitted as single findings
        if not self.count or not self.has_non_single:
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
    """Running aggregate for an open rolling SMTP failure burst (zero resident bodies: #224, A20)."""

    __slots__ = ("idx", "st", "count", "last_t", "ips", "senders", "hosts", "_hosts_seen", "first_status", "proof_agg")

    def __init__(self, idx: str, st: str):
        self.idx, self.st = idx, st
        self.count = 0
        self.last_t = 0.0
        self.ips: set[str] = set()
        self.senders: set[str] = set()
        self.hosts: list[str] = []
        self._hosts_seen: set[str] = set()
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
        if chost and chost not in self._hosts_seen:
            self._hosts_seen.add(chost)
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
