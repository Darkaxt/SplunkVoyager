"""Firewall/IPS finding emitters and running rolling-episode aggregates."""
from __future__ import annotations

import sqlite3

from voyager.analyzers.firewall.common import (
    _ALLOW_ACTIONS,
    _VALID_THREAT_TYPES,
    DENY_BURST_EXT_HIGH,
    DENY_BURST_GAP,
    DENY_BURST_HIGH,
    DENY_BURST_MIN,
    DIRECT_HIGH_BYTES,
    RISK_ALERT_HIGH,
    SCAN_GAP,
    SCAN_HIGH,
    SCAN_MIN,
    _action_slot,
    _canonical_port,
    _flow_reachability,
    _fmt_bytes,
    _is_internal_ip,
    _port_slot,
    _proto_slot,
    _state_slot,
)
from voyager.analyzers.typed_common import (
    GraphSink,
    ProofAgg,
    detail_parts,
    float_or_none,
    int_or_none,
    proof,
)


def _emit_threat_alert(sink: GraphSink, b: dict, refs: list[tuple[str, str]]) -> None:
    """Emit one threat alert with unified reachability (#223, #225, #228)."""
    act = b["action"].lower()
    risk = float_or_none(b["risk_score"])
    is_martian = b["rule"].strip().lower() == "martian"
    reach = _flow_reachability(b)

    if reach in ("blocked", "refused"):
        outcome = "failure"
        sev = "medium"
    elif reach == "reached":
        outcome = "success"
        sev = "high"
    else:
        outcome = "unknown"
        # Policy-only allow traffic without reply evidence stays unknown/low; high-risk non-allow threat alerts stay high
        if act in _ALLOW_ACTIONS:
            sev = "low"
        elif risk is not None and risk >= RISK_ALERT_HIGH:
            sev = "high"
        else:
            sev = "medium"

    src_ip, dst_ip, dom = b["src_ip"], b["dest_ip"], b["domain"]
    cs = b["conn_state"].strip()
    if is_martian:
        tparts = [("text", "Martian spoofed source "), ("ip", src_ip)]
        if dst_ip:
            tparts += [("text", " to "), ("ip", dst_ip)]
    elif b["threat_object_type"] and dom:
        tparts = [("text", "Threat alert for "), ("ip", src_ip), ("text", " targeting "), ("domain", dom)]
    else:
        if reach == "reached":
            verb = " triggered confirmed IPS/threat alert"
        elif reach == "blocked":
            verb = " triggered blocked IPS/threat alert"
        elif reach == "refused":
            verb = " triggered refused IPS/threat alert" if cs.upper() == "REJ" else " triggered unestablished IPS/threat alert"
        elif act in _ALLOW_ACTIONS:
            verb = " triggered policy-allowed IPS/threat alert (no reply seen)"
        else:
            verb = " triggered IPS/threat alert"
        tparts = [("ip", src_ip), ("text", verb)]
        if dst_ip:
            tparts += [("text", " to "), ("ip", dst_ip)]
    title = "".join(t for _, t in tparts)

    p_st, p_val = _proto_slot(b["protocol"])
    a_st, a_val = _action_slot(b["action"])
    pt_st, pt_val = _port_slot(b["dest_port"])
    cs_st, cs_val = _state_slot(cs) if cs else ("text", "")
    tt = b["threat_object_type"].strip()
    tt_st = "text" if tt.lower() in _VALID_THREAT_TYPES else "threat_type"
    req_n = int_or_none(b["request_count"], nonneg=True)

    detail, dparts = detail_parts([
        ("rule", "rule ", b["rule"]),
        (a_st, "action ", a_val),
        (cs_st, "conn_state ", cs_val),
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
    """Running aggregate for an open port-scan or host-sweep episode (zero resident bodies: #224, #233)."""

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

    def add(self, t: float, tgt_val: str, user: str, rule: str, cs: str, refs) -> None:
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
            ports = sorted(self.targets, key=int)
            tparts = [("ip", self.src_ip), ("text", f" scanned {n_tgt} ports on "), ("ip", self.grp_val)]
            addrs = [x for x in dict.fromkeys((self.src_ip, self.grp_val)) if x]
            criterion = f"probing at least {SCAN_MIN} distinct destination ports on one host within {int(SCAN_GAP)} s"
            slots = [
                ("text", "distinct ports ", str(n_tgt)),
                ("text", "sample ports ", ", ".join(ports[:5])),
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
    """Running aggregate for an open residual policy-denial burst (zero resident bodies: #224, #234)."""

    __slots__ = ("idx", "st", "src_ip", "dst_ip", "count", "last_t", "ports", "users", "first_rule", "proof_agg")

    def __init__(self, idx: str, st: str, src_ip: str, dst_ip: str):
        self.idx, self.st, self.src_ip, self.dst_ip = idx, st, src_ip, dst_ip
        self.count = 0
        self.last_t = 0.0
        self.ports: set[str] = set()
        self.users: set[str] = set()
        self.first_rule = ""
        self.proof_agg = ProofAgg()

    def add(self, t: float, port: str, user: str, rule: str, refs) -> None:
        self.count += 1
        self.last_t = t
        if vp := _canonical_port(port):
            self.ports.add(vp)
        if user:
            self.users.add(user)
        if not self.first_rule and rule:
            self.first_rule = rule
        self.proof_agg.add(self.idx, self.st, t, refs, default_src="firewall")

    def emit(self, sink: GraphSink) -> None:
        if not self.count:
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
    """Running aggregate for an open outcome-separated direct-IP flow episode (#224, #235, #240)."""

    __slots__ = ("idx", "st", "src_ip", "dst_ip", "reached", "count", "last_t", "total_bytes",
                 "ports", "users", "first_rule", "first_state", "proof_agg")

    def __init__(self, idx: str, st: str, src_ip: str, dst_ip: str, *, reached: bool):
        self.idx, self.st, self.src_ip, self.dst_ip = idx, st, src_ip, dst_ip
        self.reached = reached
        self.count = 0
        self.last_t = 0.0
        self.total_bytes = 0
        self.ports: set[str] = set()
        self.users: set[str] = set()
        self.first_rule = ""
        self.first_state = ""
        self.proof_agg = ProofAgg()

    def add(self, t: float, nbytes: int | None, port: str, user: str,
            rule: str, cs: str, refs, sink: GraphSink) -> None:
        self.count += 1
        self.last_t = t
        if nbytes is not None and nbytes > 0:
            self.total_bytes += nbytes
        if self.reached:
            sink.add_rel("ip", self.src_ip, "ip", self.dst_ip, "connected-to", t, "firewall.direct_ip_flow")
        if vp := _canonical_port(port):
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
