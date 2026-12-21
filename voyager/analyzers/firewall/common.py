"""Shared Firewall/IPS constants, reachability, port/direction helpers, and DNS ownership lookup."""
from __future__ import annotations

import ipaddress
import re
import sqlite3
from bisect import bisect_left

from voyager.analyzers import dns as dns_mod
from voyager.analyzers.typed_common import (
    SQLITE_INT_MAX,
    float_or_none,
    int_or_none,
    ip,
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
_OUTBOUND_DIRECTIONS = frozenset({"outbound", "egress", "outgoing", "out", "originating"})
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
DNS_JOIN_WINDOW = dns_mod.JOIN_WINDOW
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


def _canonical_port(v) -> str:
    """Strict ASCII decimal port in 0..65535 without leading zeros; bounds digits before int() (#233, #245)."""
    s = str(v or "").strip()
    if not s or not s.isascii() or not s.isdecimal():
        return ""
    stripped = s.lstrip("0") or "0"
    if len(stripped) > 5:
        return ""
    return stripped if int(stripped) <= 65535 else ""


def _safe_counter(v) -> int | None:
    """Validate non-negative counter within signed 64-bit SQLite INTEGER range (#240)."""
    return int_or_none(v, nonneg=True, max_val=SQLITE_INT_MAX)


def _is_outbound_flow(direction: str, src_ip: str, dst_ip: str) -> bool:
    """Honor explicit direction semantics before address-based outbound inference (#232)."""
    if not src_ip or not dst_ip or dst_ip == src_ip or _is_internal_ip(dst_ip):
        return False
    d = (direction or "").strip().lower()
    if d:
        return d in _OUTBOUND_DIRECTIONS
    return _is_internal_ip(src_ip)


def _flow_reachability(f: dict) -> str:
    """Single unified reachability decision for both threat alerts and direct-IP flows (#228).

    Returns 'blocked', 'refused', 'reached', or 'unknown'. Blocking and failed-handshake states
    always preclude success; confirmed success requires an established conn_state or positive
    response bytes/packets (policy allow alone stays 'unknown').
    """
    act = str(f.get("action") or "").strip().lower()
    cs = str(f.get("conn_state") or "").strip().upper()
    rule = str(f.get("rule") or "").strip().lower()
    if act in _BLOCKING_ALERT_ACTIONS or rule == "martian":
        return "blocked"
    if cs in _SCAN_STATES:
        return "refused"
    db_b = _safe_counter(f.get("dest_bytes")) or 0
    dp_b = _safe_counter(f.get("dest_payload_bytes")) or 0
    dp_p = _safe_counter(f.get("dest_packets")) or 0
    if cs in _REACHED_STATES or db_b > 0 or dp_b > 0 or dp_p > 0:
        return "reached"
    return "unknown"


def _classify(f: dict) -> dict | None:
    """Evaluate alert, policy-denial, failed-handshake, and direct-IP predicates independently (#228, #230, #232, #233)."""
    src_ip = ip(f.get("src_ip"))
    if not src_ip:
        return None
    has_threat_obj = bool(str(f.get("threat_object_type") or "").strip())
    if (f.get("dns_type") or f.get("dns_rcode")) and not has_threat_obj:
        return None

    act = str(f.get("action") or "").strip().lower()
    cs = str(f.get("conn_state") or "").strip().upper()
    rule = str(f.get("rule") or "").strip()
    risk = float_or_none(f.get("risk_score"))
    dst_ip = ip(f.get("dest_ip"))

    is_policy_deny = act in _DENY_ACTIONS
    is_scan_state = cs in _SCAN_STATES
    is_alert = bool(
        act in _ALERT_ACTIONS
        or rule.lower() == "martian"
        or (risk is not None and risk >= RISK_ALERT_MIN)
        or (rule and _THREAT_RULE_RE.search(rule))
        or (has_threat_obj and is_policy_deny)
    )

    is_direct_ip = False
    reach = _flow_reachability(f)
    if (not is_alert and not is_policy_deny and not is_scan_state
            and _is_outbound_flow(str(f.get("direction") or ""), src_ip, dst_ip)
            and not str(f.get("domain") or "").strip()
            and _canonical_port(f.get("dest_port")) != "53"):
        if reach == "reached" or act in _ALLOW_ACTIONS:
            is_direct_ip = True

    if not (is_alert or is_policy_deny or is_scan_state or is_direct_ip):
        return None
    kind = "fw_alert" if is_alert else ("fw_deny_burst" if (is_policy_deny or is_scan_state) else "direct_ip_flow")
    sub = "reached" if (is_direct_ip and reach == "reached") else ("allowed" if is_direct_ip else kind)
    return {
        "kind": kind, "sub": sub,
        "is_alert": is_alert, "is_deny": is_policy_deny, "is_scan": is_scan_state,
        "is_direct_ip": is_direct_ip, "reach": reach,
    }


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
    vp = _canonical_port(port)
    return ("text", vp) if vp else ("port", port.strip())


class DnsAnswerLookup:
    """Per-destination O(N + M log N) DNS ownership index sharing Module 2 `dns` exact semantics (#231, #238)."""

    __slots__ = ("_client_times", "_client_ends", "_live_starts", "_live")

    def __init__(self, db: sqlite3.Connection, dst_ip: str, min_t: float, max_t: float):
        self._client_times: dict[str, list[float]] = {}
        self._client_ends: dict[str, list[float]] = {}
        live: list[list[float]] = []
        lo_bound = min_t - 2.0 * DNS_JOIN_WINDOW
        for client, t0, t1 in db.execute(
            "SELECT client, t0, t1 FROM dns_ans WHERE ip = ? AND t0 >= ? AND t0 <= ? ORDER BY t0, t1",
            (dst_ip, lo_bound, max_t),
        ):
            ct = self._client_times.setdefault(client, [])
            ce = self._client_ends.setdefault(client, [])
            ct.append(t0)
            ce.append(t1 if not ce or t1 > ce[-1] else ce[-1])
            if t1 > t0:
                # Merge strictly overlapping open intervals only; keep adjacent [a,b],[b,c] separate so t==b is excluded.
                if not live or t0 >= live[-1][1]:
                    live.append([t0, t1])
                elif t1 > live[-1][1]:
                    live[-1][1] = t1
        self._live = [(a, b) for a, b in live]
        self._live_starts = [a for a, _ in self._live]

    def owns(self, client: str, t: float) -> bool:
        """True iff Module 2 `dns` owns a flow `(client, dst_ip, t)` (same-client strict expiry or other-client live)."""
        times = self._client_times.get(client)
        if times and dns_mod.same_client_has_answer(times, self._client_ends[client], t):
            return True
        i = bisect_left(self._live_starts, t) - 1
        return i >= 0 and self._live[i][0] < t < self._live[i][1]
