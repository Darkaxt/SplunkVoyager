"""Module 10, Firewall, IPS & Non-DNS Flows (docs/modules/firewall.md): built-in typed analyzer (4i)
over Network v5 records (voyager/families/network.py: firewall KV/CEF/JSON/text session logs, IPS
and domain threat-object alerts, martian drops, address-policy blocks, and Zeek connection logs).

Answers: where IPS/threat alerts fired (`firewall.threat_alert`), where vertical port scans or
horizontal host sweeps ran (`firewall.port_scan`), where blocked-egress/policy-denial bursts
occurred (`firewall.deny_burst`), and where outbound external direct-IP flows bypassed DNS
(`firewall.direct_ip_flow`, emitted only when DNS telemetry exists and excluding every destination
owned by Module 2 `dns`). Uses shared typed_common scaffolding (`ProofAgg`, `GraphSink`, SQLite
dedup spool, count-once dedup, zero resident row bodies, no logging firewall appliance in hosts).

Pinned public reuse:
- ocsf/ocsf-schema 8f2d17b: events/network/network_activity.json, events/findings/detection_finding.json
- zeek/zeek 8cef11e: scripts/base/protocols/conn/main.zeek (conn_state scan/refused vs established)
- elastic/integrations 3b8ed43 & SigmaHQ/sigma: firewall/IDS action, threat, and port-scan rules
"""
from __future__ import annotations

import ipaddress
import json
import re
import sqlite3
from collections import deque
from pathlib import Path

from voyager.analyzers.base import Analyzer
from voyager.analyzers.base import record_key as _record
from voyager.analyzers.typed_common import (
    DEDUP_TABLES_SQL,
    GraphSink,
    ProofAgg,
    TypedScanMixin,
    detail_parts,
    float_or_none,
    int_or_none,
    ip,
    mask,
    proof,
    record_obs_refs,
    refs_and_n,
    scan_temp_db,
)

# Order-independent, multiline-safe prefilter (compiled with re.I by Analyzer.may_keep)
SHAPE = (
    r'\b(?:src|source|orig_h)[^a-z0-9]?(?:ip|addr|address)?["\']?\s*[=:]\s*["\']?[0-9a-f.:[\]]{3,60}'
    r'|\bsrc\s+\S+\s+sport\s+\d+'
    r'|\bsession\s+(?:created|closed|denied)\b'
    r'|\bfrom\s+[0-9a-f.:[\]]{3,60}\s+to\s+[0-9a-f.:[\]]{3,60}'
    r'|\S+\[\d{1,5}\]\s+to\s+\S+\[\d{1,5}\]'
    r'|\bclient=\S+,?\s+local='
    r'|\bIP\s+\S+\s+is\s+in\b'
    r'|\bmartian\s+source\s+\S+\s+from\s+\S+'
    r'|\bthreat_object_type["\']?\s*[=:]'
    r'|"(?:source|destination)"\s*:\s*\{'
)

# Narrow unread_hint: explicit firewall/IPS/flow envelopes only
OWN = (
    r'\bsession\s+(?:created|closed|denied)\b'
    r'|\bmartian\s+source\s+\S+\s+from\s+\S+'
    r'|\bthreat_object_type["\']?\s*[=:]'
    r'|\bconn_state["\']?\s*[=:]'
    r'|\bsrc(?:_?ip|_addr)?=[^\s]+[\s\S]{0,120}\bdst(?:_?ip|_addr)?='
)

_ALLOW_ACTIONS = frozenset({"allow", "allowed", "accept", "accepted", "permit", "pass", "connect"})
_DENY_ACTIONS = frozenset({"deny", "denied", "drop", "dropped", "reject", "rejected", "block", "blocked"})
_ALERT_ACTIONS = frozenset({
    "alert", "intrusion", "ips", "ids", "threat", "quarantine", "sinkhole",
    "reset", "reset-both", "reset-client", "reset-server", "teardown",
})
_BLOCKING_ALERT_ACTIONS = _DENY_ACTIONS | frozenset({
    "quarantine", "sinkhole", "reset", "reset-both", "reset-client", "reset-server", "teardown",
})
_REACHED_STATES = frozenset({"SF", "S1", "S2", "S3", "RSTO", "RSTR"})
_SCAN_STATES = frozenset({"S0", "SH", "RSTOS0", "REJ"})
_VALID_CONN_STATES = _REACHED_STATES | _SCAN_STATES | frozenset({"SHR", "RSTRH", "OTH"})
_VALID_PROTOS = frozenset({"tcp", "udp", "icmp", "icmpv6", "esp", "ah", "gre", "6", "17", "1"})
_VALID_THREAT_TYPES = frozenset({"domain", "ip", "url", "file", "hash"})
_THREAT_RULE_RE = re.compile(
    r"(?i)(?:^|[\s._/-])(?:ips|ids|threat|malware|c2|botnet|exploit|intrusion|sinkhole|"
    r"blocklist|blacklist|geoip|tor|spyware|vulnerability|martian)(?:$|[\s._/-])"
)

_INTERNAL_V4 = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
)
_INTERNAL_V6 = (
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)

RISK_ALERT_MIN = 50.0
RISK_ALERT_HIGH = 80.0
SCAN_MIN = 10
SCAN_HIGH = 25
SCAN_GAP = 3600.0
DENY_BURST_MIN = 10
DENY_BURST_HIGH = 50
DENY_BURST_EXT_HIGH = 20
DENY_BURST_GAP = 3600.0
DNS_JOIN_WINDOW = 3600.0
DIRECT_FLOW_GAP = 3600.0
DIRECT_HIGH_BYTES = 1_000_000


def _is_internal_ip(ip_s: str) -> bool:
    """Explicit internal/reserved check (keeps RFC 5737/3849 doc IPs external for invented fixtures)."""
    if not ip_s:
        return True
    try:
        addr = ipaddress.ip_address(ip_s)
    except ValueError:
        return True
    nets = _INTERNAL_V4 if addr.version == 4 else _INTERNAL_V6
    return any(addr in n for n in nets)


def _valid_port(v: str) -> str:
    n = int_or_none(v, nonneg=True)
    return str(n) if n is not None and 0 <= n <= 65535 else ""


def _fmt_bytes(n: int) -> str:
    if n >= 1_000_000:
        return f"{n / 1_000_000:.1f} MB"
    if n >= 1_000:
        return f"{n / 1_000:.1f} KB"
    return f"{n} B"


def _proto_slot(proto: str) -> tuple[str, str]:
    p = proto.strip()
    return ("text", p) if p.lower() in _VALID_PROTOS else ("protocol", p)


def _action_slot(act: str) -> tuple[str, str]:
    a = act.strip()
    return ("text", a) if a.lower() in (_ALLOW_ACTIONS | _DENY_ACTIONS | _ALERT_ACTIONS) else ("action", a)


def _state_slot(cs: str) -> tuple[str, str]:
    s = cs.strip()
    return ("text", s) if s.upper() in _VALID_CONN_STATES else ("conn_state", s)


def _port_slot(port: str) -> tuple[str, str]:
    vp = _valid_port(port)
    return ("text", vp) if vp else ("port", port.strip())


def _emit_threat_alert(sink: GraphSink, b: dict, refs: list[tuple[str, str]]) -> None:
    """Emit one threat alert (counted once per unique event: #223, no logging sensor in hosts: #225)."""
    act = b["action"].lower()
    cs = b["conn_state"].upper()
    risk = float_or_none(b["risk_score"])
    is_martian = b["rule"].strip().lower() == "martian"

    if act in _BLOCKING_ALERT_ACTIONS or is_martian:
        outcome = "failure"
    elif act in _ALLOW_ACTIONS or cs in _REACHED_STATES:
        outcome = "success"
    else:
        outcome = "unknown"

    sev = "high" if (outcome == "success" or (risk is not None and risk >= RISK_ALERT_HIGH and outcome != "failure")) else "medium"
    src_ip, dst_ip, dom = b["src_ip"], b["dest_ip"], b["domain"]
    if is_martian:
        tparts = [("text", "Martian spoofed source "), ("ip", src_ip)]
        if dst_ip:
            tparts += [("text", " to "), ("ip", dst_ip)]
    elif b["threat_object_type"] and dom:
        tparts = [("text", "Threat alert for "), ("ip", src_ip), ("text", " targeting "), ("domain", dom)]
    else:
        verb = (
            " triggered allowed IPS/threat alert" if outcome == "success"
            else " triggered blocked IPS/threat alert" if outcome == "failure"
            else " triggered IPS/threat alert"
        )
        tparts = [("ip", src_ip), ("text", verb)]
        if dst_ip:
            tparts += [("text", " to "), ("ip", dst_ip)]
    title = "".join(t for _, t in tparts)

    p_st, p_val = _proto_slot(b["protocol"])
    a_st, a_val = _action_slot(b["action"])
    pt_st, pt_val = _port_slot(b["dest_port"])
    tt = b["threat_object_type"].strip()
    tt_st = "text" if tt.lower() in _VALID_THREAT_TYPES else "threat_type"
    req_n = int_or_none(b["request_count"], nonneg=True)

    detail, dparts = detail_parts([
        ("rule", "rule ", b["rule"]),
        (a_st, "action ", a_val),
        (p_st, "protocol ", p_val),
        (pt_st, "port ", pt_val),
        ("service", "service ", b["service"]),
        (tt_st, "threat type ", tt),
        ("domain", "domain ", dom),
        ("text", "risk score ", f"{risk:g}" if risk is not None else ""),
        ("text", "requests ", str(req_n) if req_n is not None else ""),
        ("account", "user ", b["user"]),
    ])
    addrs = [x for x in dict.fromkeys((src_ip, dst_ip)) if x]
    values = {}
    if dom:
        values["domain"] = [dom]
    if b["rule"]:
        values["rule"] = [b["rule"]]
    sink.add_finding({
        "rule": "firewall.threat_alert", "severity": sev, "outcome": outcome,
        "title": title, "title_parts": tparts,
        "t0": b["t"], "t1": b["t"], "count": 1,
        "accounts": [b["user"]] if b["user"] else [],
        "addresses": addrs, "hosts": [], "idx": b["idx"], "st": b["st"],
        "criterion": "firewall/IPS threat action, high-risk threat object, martian source, or threat policy rule",
        "detail": detail, "detail_parts": dparts, "values": values,
        "proof": proof("firewall/IPS threat alert records",
                       [{"idx": b["idx"], "st": b["st"], "t": b["t"], "refs": refs}], default_src="firewall"),
    })
    if outcome == "success" and src_ip and dst_ip:
        sink.add_rel("ip", src_ip, "ip", dst_ip, "connected-to", b["t"], "firewall.threat_alert")


class _ScanAgg:
    """Running aggregate for an open port-scan or host-sweep episode (zero resident bodies: #224)."""

    __slots__ = ("idx", "st", "src_ip", "grp_val", "horizontal", "count", "last_t",
                 "targets", "users", "first_rule", "first_state", "proof_agg")

    def __init__(self, idx: str, st: str, src_ip: str, grp_val: str, *, horizontal: bool):
        self.idx, self.st, self.src_ip, self.grp_val = idx, st, src_ip, grp_val
        self.horizontal = horizontal
        self.count = 0
        self.last_t = 0.0
        self.targets: set[str] = set()
        self.users: set[str] = set()
        self.first_rule = ""
        self.first_state = ""
        self.proof_agg = ProofAgg()

    def add(self, item: tuple) -> None:
        t, tgt_val, user, rule, cs, refs = item
        self.count += 1
        self.last_t = t
        if tgt_val:
            self.targets.add(tgt_val)
        if user:
            self.users.add(user)
        if not self.first_rule and rule:
            self.first_rule = rule
        if not self.first_state and cs:
            self.first_state = cs
        self.proof_agg.add(self.idx, self.st, t, refs, default_src="firewall")

    def emit(self, sink: GraphSink, db: sqlite3.Connection) -> None:
        if not self.count:
            return
        n_tgt = len(self.targets)
        if self.horizontal:
            dst_ips = sorted(self.targets)
            pt_st, pt_val = _port_slot(self.grp_val)
            tparts = [("ip", self.src_ip), ("text", f" swept {n_tgt} hosts on port "), (pt_st, pt_val)]
            addrs = [self.src_ip] + dst_ips
            criterion = f"probing at least {SCAN_MIN} distinct destination IPs on one port within {int(SCAN_GAP)} s"
            slots: list[tuple[str, str, str]] = [
                ("text", "distinct hosts ", str(n_tgt)),
                (pt_st, "port ", pt_val),
                ("text", "probes ", str(self.count)),
            ]
        else:
            ports = sorted(self.targets, key=lambda p: (int_or_none(p, nonneg=True) or 0, p))
            tparts = [("ip", self.src_ip), ("text", f" scanned {n_tgt} ports on "), ("ip", self.grp_val)]
            addrs = [x for x in dict.fromkeys((self.src_ip, self.grp_val)) if x]
            criterion = f"probing at least {SCAN_MIN} distinct destination ports on one host within {int(SCAN_GAP)} s"
            slots = [
                ("text", "distinct ports ", str(n_tgt)),
                ("text", "sample ports ", ", ".join(p for p in ports[:5] if _valid_port(p))),
                ("text", "probes ", str(self.count)),
            ]
            db.execute(
                "INSERT INTO vscan_win(idx, st, src_ip, dest_ip, t0, t1) VALUES (?,?,?,?,?,?)",
                (self.idx, self.st, self.src_ip, self.grp_val, self.proof_agg.t0, self.proof_agg.t1),
            )
        if self.first_rule:
            slots.append(("rule", "rule ", self.first_rule))
        if self.first_state:
            st_s, st_v = _state_slot(self.first_state)
            slots.append((st_s, "conn_state ", st_v))
        detail, dparts = detail_parts(slots)
        sink.add_finding({
            "rule": "firewall.port_scan", "severity": "high" if n_tgt >= SCAN_HIGH else "medium",
            "outcome": "failure", "title": "".join(t for _, t in tparts), "title_parts": tparts,
            "t0": self.proof_agg.t0, "t1": self.proof_agg.t1, "count": self.count,
            "accounts": sorted(self.users), "addresses": addrs, "hosts": [],
            "idx": self.idx, "st": self.st, "criterion": criterion,
            "detail": detail, "detail_parts": dparts,
            "proof": self.proof_agg.to_proof("port/host scan probe records"),
        })


class _DenyBurstAgg:
    """Running aggregate for an open policy-denial burst (zero resident bodies: #224)."""

    __slots__ = ("idx", "st", "src_ip", "dst_ip", "count", "last_t", "ports", "users", "first_rule", "proof_agg")

    def __init__(self, idx: str, st: str, src_ip: str, dst_ip: str):
        self.idx, self.st, self.src_ip, self.dst_ip = idx, st, src_ip, dst_ip
        self.count = 0
        self.last_t = 0.0
        self.ports: set[str] = set()
        self.users: set[str] = set()
        self.first_rule = ""
        self.proof_agg = ProofAgg()

    def add(self, item: tuple) -> None:
        t, port, user, rule, refs = item
        self.count += 1
        self.last_t = t
        if vp := _valid_port(port):
            self.ports.add(vp)
        if user:
            self.users.add(user)
        if not self.first_rule and rule:
            self.first_rule = rule
        self.proof_agg.add(self.idx, self.st, t, refs, default_src="firewall")

    def emit(self, sink: GraphSink, db: sqlite3.Connection) -> None:
        if not self.count:
            return
        if self.dst_ip:
            hit = db.execute(
                "SELECT 1 FROM vscan_win WHERE idx=? AND st=? AND src_ip=? AND dest_ip=? "
                "AND t1 >= ? AND t0 <= ? LIMIT 1",
                (self.idx, self.st, self.src_ip, self.dst_ip, self.proof_agg.t0, self.proof_agg.t1),
            ).fetchone()
            if hit:
                return
        ext = bool(self.dst_ip and not _is_internal_ip(self.dst_ip))
        sev = "high" if (self.count >= DENY_BURST_HIGH or (ext and self.count >= DENY_BURST_EXT_HIGH)) else "medium"
        ports = sorted(self.ports, key=int)
        users = sorted(self.users)
        tparts = [("text", "Blocked firewall traffic from "), ("ip", self.src_ip)]
        if self.dst_ip:
            tparts += [("text", " to "), ("ip", self.dst_ip)]
        tparts.append(("text", f" ({self.count}x)"))
        detail, dparts = detail_parts([
            ("text", "blocked attempts ", str(self.count)),
            ("text", "ports ", ", ".join(ports[:5]) if ports else ""),
            ("rule", "rule ", self.first_rule),
            ("account", "user ", users[0] if users else ""),
        ])
        addrs = [x for x in dict.fromkeys((self.src_ip, self.dst_ip)) if x]
        sink.add_finding({
            "rule": "firewall.deny_burst", "severity": sev, "outcome": "failure",
            "title": "".join(t for _, t in tparts), "title_parts": tparts,
            "t0": self.proof_agg.t0, "t1": self.proof_agg.t1, "count": self.count,
            "accounts": users, "addresses": addrs, "hosts": [],
            "idx": self.idx, "st": self.st,
            "criterion": f"at least {DENY_BURST_MIN} firewall policy denials within a {int(DENY_BURST_GAP)} s rolling window",
            "detail": detail, "detail_parts": dparts,
            "proof": self.proof_agg.to_proof("firewall policy denial records"),
        })


class _DirectFlowAgg:
    """Running aggregate for an open direct-IP flow episode (zero resident bodies: #224)."""

    __slots__ = ("idx", "st", "src_ip", "dst_ip", "count", "last_t", "total_bytes",
                 "reached", "ports", "users", "first_rule", "first_state", "proof_agg")

    def __init__(self, idx: str, st: str, src_ip: str, dst_ip: str):
        self.idx, self.st, self.src_ip, self.dst_ip = idx, st, src_ip, dst_ip
        self.count = 0
        self.last_t = 0.0
        self.total_bytes = 0
        self.reached = False
        self.ports: set[str] = set()
        self.users: set[str] = set()
        self.first_rule = ""
        self.first_state = ""
        self.proof_agg = ProofAgg()

    def add(self, t: float, reached: bool, nbytes: int, port: str, user: str,
            rule: str, cs: str, refs, sink: GraphSink) -> None:
        self.count += 1
        self.last_t = t
        self.total_bytes += nbytes
        if reached:
            self.reached = True
            sink.add_rel("ip", self.src_ip, "ip", self.dst_ip, "connected-to", t, "firewall.direct_ip_flow")
        if vp := _valid_port(port):
            self.ports.add(vp)
        if user:
            self.users.add(user)
        if not self.first_rule and rule:
            self.first_rule = rule
        if not self.first_state and cs:
            self.first_state = cs
        self.proof_agg.add(self.idx, self.st, t, refs, default_src="firewall")

    def emit(self, sink: GraphSink) -> None:
        if not self.count:
            return
        outcome = "success" if self.reached else "unknown"
        ports = sorted(self.ports, key=int)
        non_web = any(p not in ("80", "443") for p in ports)
        if outcome == "success":
            sev = "high" if (self.total_bytes >= DIRECT_HIGH_BYTES or (non_web and self.count >= 5)) else "medium"
        else:
            sev = "low"
        users = sorted(self.users)
        verb = " reached external IP " if outcome == "success" else " had policy-allowed flow to external IP "
        tparts = [("ip", self.src_ip), ("text", verb), ("ip", self.dst_ip), ("text", " without DNS")]
        if outcome == "unknown":
            tparts.append(("text", " (no reply seen)"))
        slots: list[tuple[str, str, str]] = [
            ("text", "flows ", str(self.count)),
            ("text", "ports ", ", ".join(ports[:5]) if ports else ""),
            ("text", "bytes ", _fmt_bytes(self.total_bytes) if self.total_bytes > 0 else ""),
            ("rule", "rule ", self.first_rule),
            ("account", "user ", users[0] if users else ""),
        ]
        if self.first_state:
            st_s, st_v = _state_slot(self.first_state)
            slots.append((st_s, "conn_state ", st_v))
        detail, dparts = detail_parts(slots)
        sink.add_finding({
            "rule": "firewall.direct_ip_flow", "severity": sev, "outcome": outcome,
            "title": "".join(t for _, t in tparts), "title_parts": tparts,
            "t0": self.proof_agg.t0, "t1": self.proof_agg.t1, "count": self.count,
            "accounts": users, "addresses": [self.src_ip, self.dst_ip], "hosts": [],
            "idx": self.idx, "st": self.st,
            "criterion": "outbound external IP flow without a matching DNS answer (DNS telemetry observed in case)",
            "detail": detail, "detail_parts": dparts,
            "proof": self.proof_agg.to_proof("direct-IP external flow records"),
        })


class FirewallAnalyzer(TypedScanMixin, Analyzer):
    name = "firewall"
    title = "Firewall, IPS & Non-DNS Flows"
    description = "Firewall/IPS threat alerts, denied-egress bursts, port/host scans, and direct-IP flows without DNS"
    listed = False
    consumes = {"network": None}
    keeps = ("fw_alert", "fw_deny_burst", "direct_ip_flow")
    reads_fields = {
        "network": (
            "time", "src_ip", "dest_ip", "src_port", "dest_port", "protocol", "action", "bytes",
            "rule", "user", "domain", "request_count", "threat_object_type", "risk_score",
            "direction", "service", "src_bytes", "dest_bytes", "src_payload_bytes",
            "dest_payload_bytes", "src_packets", "dest_packets", "duration_ns", "duration_seconds",
            "conn_state", "conn_history",
        ),
    }
    selection_version = 1
    prefilter = SHAPE
    unread_hint = OWN
    lacking = "without a timestamp or source IP for firewall/flow activity"

    @staticmethod
    def _route(f: dict) -> tuple[str | None, str]:
        src_ip = ip(f.get("src_ip"))
        if not src_ip:
            return None, ""
        has_threat_obj = bool(str(f.get("threat_object_type") or "").strip())
        if (f.get("dns_type") or f.get("dns_rcode")) and not has_threat_obj:
            return None, ""

        act = str(f.get("action") or "").strip().lower()
        cs = str(f.get("conn_state") or "").strip().upper()
        rule = str(f.get("rule") or "").strip()
        risk = float_or_none(f.get("risk_score"))
        dst_ip = ip(f.get("dest_ip"))

        if has_threat_obj:
            if (risk is not None and risk >= RISK_ALERT_MIN) or act in (_ALERT_ACTIONS | _DENY_ACTIONS):
                return "fw_alert", "threat_obj"
            return None, ""
        if act in _ALERT_ACTIONS or rule.lower() == "martian":
            return "fw_alert", "alert"
        if risk is not None and risk >= RISK_ALERT_MIN:
            return "fw_alert", "risk"
        if rule and _THREAT_RULE_RE.search(rule):
            return "fw_alert", "rule_threat"
        if act in _DENY_ACTIONS or cs in _SCAN_STATES:
            return "fw_deny_burst", "deny" if act in _DENY_ACTIONS else "scan_state"

        if (dst_ip and dst_ip != src_ip and not _is_internal_ip(dst_ip)
                and not str(f.get("domain") or "").strip()
                and _valid_port(str(f.get("dest_port") or "")) != "53"
                and str(f.get("direction") or "").strip().lower() != "inbound"):
            reached = (
                cs in _REACHED_STATES
                or (int_or_none(f.get("dest_bytes"), nonneg=True) or 0) > 0
                or (int_or_none(f.get("dest_payload_bytes"), nonneg=True) or 0) > 0
                or (int_or_none(f.get("dest_packets"), nonneg=True) or 0) > 0
            )
            if reached or act in _ALLOW_ACTIONS:
                return "direct_ip_flow", "reached" if reached else "allowed"
        return None, ""

    def wants(self, r):
        if not super().wants(r):
            return False
        return self._route(r["fields"])[0] is not None

    def compatible_in_store(self, con) -> bool:
        """Positive evidence check in mapper.db for scoped additive top-up."""
        have = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "kind_fam" not in have:
            return False
        for (fields_s,) in con.execute("SELECT fields FROM kind_fam WHERE fam='network'"):
            if not fields_s:
                continue
            try:
                f = json.loads(fields_s)
            except (TypeError, ValueError):
                continue
            if isinstance(f, dict) and self._route(f)[0] is not None:
                return True
        return False

    def observe(self, con, run, r):
        f = r["fields"]
        kind, sub = self._route(f)
        if kind is None:
            return False
        if r["t"] is None:
            return "lacking"

        src_ip, dst_ip = ip(f.get("src_ip")), ip(f.get("dest_ip"))
        user, dom, rule = mask(f.get("user")), mask(f.get("domain")), mask(f.get("rule"))
        keys = {
            "principal": (user or src_ip).lower() or None,
            "object": self.scoped(con, "ip", dst_ip) if dst_ip else (self.scoped(con, "domain", dom) if dom else None),
        }
        sb = int_or_none(f.get("src_bytes"), nonneg=True) or int_or_none(f.get("src_payload_bytes"), nonneg=True) or 0
        db_b = int_or_none(f.get("dest_bytes"), nonneg=True) or int_or_none(f.get("dest_payload_bytes"), nonneg=True) or 0
        tot_b = int_or_none(f.get("bytes"), nonneg=True) or (sb + db_b)
        body = {
            "t": r["t"], "idx": r["idx"], "st": r["st"], "host": mask(r.get("host")),
            "rec": _record(r), "sub": sub,
            "src_ip": src_ip, "dest_ip": dst_ip,
            "src_port": str(f.get("src_port") or "").strip(),
            "dest_port": str(f.get("dest_port") or "").strip(),
            "protocol": mask(f.get("protocol")), "action": mask(f.get("action")),
            "rule": rule, "user": user, "domain": dom, "service": mask(f.get("service")),
            "direction": str(f.get("direction") or "").strip(),
            "conn_state": str(f.get("conn_state") or "").strip(),
            "conn_history": str(f.get("conn_history") or "").strip(),
            "threat_object_type": mask(f.get("threat_object_type")),
            "risk_score": str(f.get("risk_score") or "").strip(),
            "request_count": str(f.get("request_count") or "").strip(),
            "bytes": tot_b, "src_bytes": sb, "dest_bytes": db_b,
            "dest_packets": int_or_none(f.get("dest_packets"), nonneg=True) or 0,
        }
        self.keep(con, run, r, kind, body, keys)
        return True

    def _load_dns_answers(self, db: sqlite3.Connection, entities_dir) -> bool:
        """Stream Module 2 (`dns`) answer intervals into temp SQLite table `dns_ans` (zero duplication)."""
        mp = Path(entities_dir) / "mapper.db"
        if not mp.is_file():
            return False
        mcon = sqlite3.connect(str(mp))
        count = 0
        try:
            have = {r[0] for r in mcon.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if "an_obs" not in have:
                return False
            for (body_s,) in mcon.execute("SELECT body FROM an_obs WHERE analyzer='dns' AND kind='dns_answer'"):
                try:
                    b = json.loads(body_s)
                except (TypeError, ValueError):
                    continue
                t0 = b.get("answered")
                if t0 is None:
                    continue
                for ans in b.get("answers") or ():
                    if not ans:
                        continue
                    ip_s = ip(ans[0])
                    if not ip_s:
                        continue
                    ttl = ans[1] if len(ans) > 1 and isinstance(ans[1], (int, float)) else 60.0
                    span = min(max(float(ttl), 0.0), DNS_JOIN_WINDOW)
                    db.execute("INSERT INTO dns_ans(ip, t0, t1) VALUES (?,?,?)", (ip_s, float(t0), float(t0) + span))
                    count += 1
        finally:
            mcon.close()
        return count > 0

    def _build_db(self, db: sqlite3.Connection, entities_dir) -> bool:
        """Spool deduplicated observations into an indexed temp SQLite DB; return whether DNS telemetry exists."""
        db.executescript(
            "CREATE TABLE grp(k TEXT PRIMARY KEY, kind TEXT, sub TEXT, idx TEXT, st TEXT, "
            "src_ip TEXT, dest_ip TEXT, dest_port TEXT, user TEXT, rule TEXT, conn_state TEXT, "
            "bytes INTEGER, t REAL, rec TEXT, seq INTEGER, body TEXT);"
            + DEDUP_TABLES_SQL +
            "CREATE TABLE dns_ans(ip TEXT, t0 REAL, t1 REAL);"
            "CREATE TABLE vscan_win(idx TEXT, st TEXT, src_ip TEXT, dest_ip TEXT, t0 REAL, t1 REAL);"
            "CREATE INDEX idx_alert ON grp(kind, idx, st, t, seq);"
            "CREATE INDEX idx_vscan ON grp(kind, idx, st, src_ip, dest_ip, t, seq);"
            "CREATE INDEX idx_hscan ON grp(kind, idx, st, src_ip, dest_port, t, seq);"
            "CREATE INDEX idx_dns ON dns_ans(ip, t0, t1);"
            "CREATE INDEX idx_vsw ON vscan_win(idx, st, src_ip, dest_ip, t0, t1);"
        )
        seq = 0
        for o in self.observations(entities_dir):
            seq += 1
            okind, b = o["kind"], o["body"]
            k = f"{okind}\x1f{b['idx']}\x1f{b['st']}\x1f{b['host']}\x1f{b['rec']}\x1f{b['t']}"
            db.execute(
                "INSERT OR IGNORE INTO grp(k, kind, sub, idx, st, src_ip, dest_ip, dest_port, user, rule, "
                "conn_state, bytes, t, rec, seq, body) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (k, okind, b["sub"], b["idx"], b["st"], b["src_ip"], b["dest_ip"], b["dest_port"],
                 b["user"], b["rule"], b["conn_state"], b["bytes"], b["t"], b["rec"], seq,
                 json.dumps(b, sort_keys=True) if okind == "fw_alert" else ""),
            )
            record_obs_refs(db, k, o["eid"], o["ref"])
        return self._load_dns_answers(db, entities_dir)

    def _pass_alerts(self, db: sqlite3.Connection, sink: GraphSink) -> None:
        """Stream IPS/threat/martian alerts in chronological order (counted once per unique event: #223)."""
        for k, body_s in db.execute("SELECT k, body FROM grp WHERE kind='fw_alert' ORDER BY idx, st, t, seq"):
            refs, _ = refs_and_n(db, k, count_once=True)
            _emit_threat_alert(sink, json.loads(body_s), refs)

    def _pass_scans(self, db: sqlite3.Connection, sink: GraphSink, *, horizontal: bool) -> None:
        """O(N)-amortized rolling 3600s vertical/horizontal scan using ProofAgg only (#223, #224)."""
        if not sink.want_findings:
            return
        q = (
            "SELECT k, idx, st, src_ip, dest_port, dest_ip, user, rule, conn_state, t FROM grp "
            "WHERE kind='fw_deny_burst' AND dest_ip != '' AND dest_port != '' "
            "ORDER BY idx, st, src_ip, dest_port, t, seq"
            if horizontal else
            "SELECT k, idx, st, src_ip, dest_ip, dest_port, user, rule, conn_state, t FROM grp "
            "WHERE kind='fw_deny_burst' AND dest_ip != '' AND dest_port != '' "
            "ORDER BY idx, st, src_ip, dest_ip, t, seq"
        )
        cur_key = None
        win: deque[tuple[float, str]] = deque()
        tgt_counts: dict[str, int] = {}
        unpromoted: deque[tuple] = deque()
        active: _ScanAgg | None = None

        def _flush():
            nonlocal active
            if active is not None:
                active.emit(sink, db)
                active = None
            win.clear()
            tgt_counts.clear()
            unpromoted.clear()

        for k, idx, st, src_ip, grp_val, tgt_val, user, rule, cs, t in db.execute(q):
            gkey = (idx, st, src_ip, grp_val)
            if gkey != cur_key:
                _flush()
                cur_key = gkey
            refs, _ = refs_and_n(db, k, count_once=True)
            item = (t, tgt_val, user, rule, cs, refs)
            if active is not None and (t - active.last_t) > SCAN_GAP:
                active.emit(sink, db)
                active = None
            while win and (t - win[0][0]) > SCAN_GAP:
                _, old_t = win.popleft()
                tgt_counts[old_t] -= 1
                if tgt_counts[old_t] <= 0:
                    del tgt_counts[old_t]
            while unpromoted and (t - unpromoted[0][0]) > SCAN_GAP:
                unpromoted.popleft()
            win.append((t, tgt_val))
            tgt_counts[tgt_val] = tgt_counts.get(tgt_val, 0) + 1
            unpromoted.append(item)
            if len(tgt_counts) >= SCAN_MIN:
                if active is None:
                    active = _ScanAgg(idx, st, src_ip, grp_val, horizontal=horizontal)
                while unpromoted:
                    active.add(unpromoted.popleft())
        _flush()

    def _pass_deny_bursts(self, db: sqlite3.Connection, sink: GraphSink) -> None:
        """O(N)-amortized rolling 3600s policy-denial burst using ProofAgg only (#223, #224)."""
        if not sink.want_findings:
            return
        cur_key = None
        win: deque[float] = deque()
        unpromoted: deque[tuple] = deque()
        active: _DenyBurstAgg | None = None

        def _flush():
            nonlocal active
            if active is not None:
                active.emit(sink, db)
                active = None
            win.clear()
            unpromoted.clear()

        for k, idx, st, src_ip, dst_ip, port, user, rule, t in db.execute(
            "SELECT k, idx, st, src_ip, dest_ip, dest_port, user, rule, t FROM grp "
            "WHERE kind='fw_deny_burst' AND sub='deny' ORDER BY idx, st, src_ip, dest_ip, t, seq"
        ):
            gkey = (idx, st, src_ip, dst_ip)
            if gkey != cur_key:
                _flush()
                cur_key = gkey
            refs, _ = refs_and_n(db, k, count_once=True)
            item = (t, port, user, rule, refs)
            if active is not None and (t - active.last_t) > DENY_BURST_GAP:
                active.emit(sink, db)
                active = None
            while win and (t - win[0]) > DENY_BURST_GAP:
                win.popleft()
            while unpromoted and (t - unpromoted[0][0]) > DENY_BURST_GAP:
                unpromoted.popleft()
            win.append(t)
            unpromoted.append(item)
            if len(win) >= DENY_BURST_MIN:
                if active is None:
                    active = _DenyBurstAgg(idx, st, src_ip, dst_ip)
                while unpromoted:
                    active.add(unpromoted.popleft())
        _flush()

    def _pass_direct_ip(self, db: sqlite3.Connection, sink: GraphSink, *, has_dns_obs: bool) -> None:
        """Stream outbound external direct-IP flows using ProofAgg only (#223, #224)."""
        if not has_dns_obs:
            return
        cur_key = None
        active: _DirectFlowAgg | None = None

        def _flush():
            nonlocal active
            if active is not None:
                active.emit(sink)
                active = None

        for k, sub, idx, st, src_ip, dst_ip, port, user, rule, cs, nbytes, t in db.execute(
            "SELECT k, sub, idx, st, src_ip, dest_ip, dest_port, user, rule, conn_state, bytes, t FROM grp "
            "WHERE kind='direct_ip_flow' ORDER BY idx, st, src_ip, dest_ip, t, seq"
        ):
            dns_hit = db.execute(
                "SELECT 1 FROM dns_ans WHERE ip = ? AND t0 <= ? AND (t1 + ?) >= ? LIMIT 1",
                (dst_ip, t, DNS_JOIN_WINDOW, t),
            ).fetchone()
            if dns_hit:
                continue
            gkey = (idx, st, src_ip, dst_ip)
            if gkey != cur_key or (active is not None and (t - active.last_t) > DIRECT_FLOW_GAP):
                _flush()
                cur_key = gkey
                active = _DirectFlowAgg(idx, st, src_ip, dst_ip)
            refs, _ = refs_and_n(db, k, count_once=True)
            active.add(t, sub == "reached", nbytes, port, user, rule, cs, refs, sink)
        _flush()

    def _scan(self, entities_dir, *, want_findings: bool, want_facts: bool):
        def _run(db: sqlite3.Connection, sink: GraphSink):
            has_dns_obs = self._build_db(db, entities_dir)
            self._pass_alerts(db, sink)
            self._pass_scans(db, sink, horizontal=False)
            self._pass_scans(db, sink, horizontal=True)
            self._pass_deny_bursts(db, sink)
            self._pass_direct_ip(db, sink, has_dns_obs=has_dns_obs)
        return scan_temp_db("sv-firewall-", _run, want_findings=want_findings, want_facts=want_facts)


ANALYZER = FirewallAnalyzer()
