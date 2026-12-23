"""Network: firewall, flow, DNS and connection logs (key=value, CEF, JSON and text)."""
from __future__ import annotations

import re
from ipaddress import ip_address

from voyager.families.base import SKIP, Family, clean, norm
from voyager.families.base import cached_token as token

_IP = ("<ipv4>", "<ipv6>")
# Bound endpoint candidates before validating them. A colon on a bare IPv6
# address is not a port separator; IPv6 with a port needs brackets.
_EP = r"[0-9A-Fa-f:.\[\]]{1,60}"
_LOCAL = re.compile(rf"\bclient=({_EP}),?\s+local=({_EP})(?=[\s,;]|$)", re.I)
_PORTS = re.compile(rf"\bsrc\s+({_EP})\s+sport\s+(\d{{1,5}})\s+dst\s+({_EP})\s+dport\s+(\d{{1,5}})\b", re.I)
_FROM = re.compile(rf"\bfrom\s+({_EP})\s+to\s+({_EP})(?=[\s,;)]|$)", re.I)
_TO = re.compile(rf"\b({_EP})\s+to\s+({_EP})(?=[\s,;)]|$)", re.I)
_ACL = re.compile(rf"\bIP\s+({_EP})\s+is\s+in(?:\s+\S+){{1,8}}?\s+is\s+(allowed|denied)\b", re.I)
_MARTIAN = re.compile(rf"\bmartian source ({_EP}) from ({_EP})(?:, on dev (\S+))?", re.I)
_BYTES = re.compile(r"\((\d+) bytes?\)", re.I)
# Firewall session records: "session created|closed <reason>:|denied src/port->dst/port ..." (original flow first).
_SESSION = re.compile(rf"\bsession (created|closed|denied)\b[^\n>]{{0,80}}?\s({_EP})/(\d{{1,5}})->({_EP})/(\d{{1,5}})\b")
_SESSION_ACTION = {"created": "allow", "closed": "allow", "denied": "deny"}
_ACTIONS = {
    "allow": "allow", "allowed": "allow", "accept": "accept", "accepted": "accept",
    "deny": "deny", "denied": "deny", "reject": "reject", "rejected": "reject",
    "drop": "drop", "dropped": "drop", "blocked": "deny", "block": "deny",
}
_ACTION = re.compile(r"\b(?:" + "|".join(_ACTIONS) + r")\b", re.I)


def _endpoint(value):
    if value.startswith("["):
        ip, sep, suffix = value[1:].partition("]")
        if not sep or (suffix and not suffix.startswith(":")):
            return "", ""
        port = suffix[1:]
    elif "[" in value and value.endswith("]"):
        ip, port = value[:-1].split("[", 1)
    elif value.count(":") == 1 and "." in value:
        ip, port = value.rsplit(":", 1)
    else:
        ip, port = value, ""
    if token(ip) not in _IP or (port and (not port.isascii() or not port.isdecimal() or len(port) > 5
                                          or int(port) > 65535)):
        return "", ""
    return ip, port


# BIND named channel format (https://bind9.readthedocs.io/en/latest/reference.html).
_BIND_TIME = r"\d{2}-[A-Za-z]{3}-\d{4}[ \t]+\d{2}:\d{2}:\d{2}\.\d{3}"
_BIND_PREFIX = r"^(?:\S{1,255}[ \t]{2,})?"
_BIND_LEVEL = r"info|notice|warning|error|critical|debug(?: [0-9]+)?"
_BIND_CHANNEL = r"[a-z][a-z0-9_-]*(?:[ \t]+[a-z][a-z0-9_-]*)?"
_BIND = re.compile(rf"{_BIND_PREFIX}(?P<time>{_BIND_TIME})[ \t]+"
                   rf"(?P<channel>{_BIND_CHANNEL}):[ \t]+(?P<level>{_BIND_LEVEL}):[ \t]+", re.I)
_BIND_CLIENT = re.compile(r"^client (?:@0x[0-9a-f]+ )?([0-9a-f:.]+)#(\d{1,5})(?=[ ):])"
                          r"(?: \(([^()\r\n]+)\))?: (?:view [^:\r\n]+: )?", re.I)
_BIND_ZONE = re.compile(r"^(?:zone ([^/\s:]+)/[A-Z]+|transfer of '([^/'\s]+)/[^']+')")
_BIND_QUOTED_NAME = re.compile(r"'([^/'\s]+)(?:/[^']*)?'")
_BIND_QUERY = re.compile(r"^query: (\S+) (?:IN|CH|HS) ([A-Z][A-Z0-9]*)\b|"
                         r"\b(?:for|resolving) ([^/\s:]+)/(?:"
                         r"(?:IN|CH|HS)/([A-Z][A-Z0-9]*)|([A-Z][A-Z0-9]*)/(?:IN|CH|HS))\b|"
                         r"\bresolving ([^/\s:]+)(?: (?:IN|CH|HS)(?: ([A-Z][A-Z0-9]*))?)?(?=\s|$)")
_BIND_RESPONSE = re.compile(r"^(?:[A-Z][A-Z0-9]*|[A-Za-z]+ error) response to\b")
_BIND_RCODE = re.compile(r"\b(?:NOERROR|FORMERR|SERVFAIL|NXDOMAIN|NOTIMP|REFUSED|YXDOMAIN|"
                         r"YXRRSET|NXRRSET|NOTAUTH|NOTZONE|BADVERS|BADCOOKIE)\b")
_BIND_OUTCOME = re.compile(r"\b(denied|success|failed|unreachable|timed out|connection reset|connection refused)\b", re.I)


def _bind_record(raw):
    raw = raw.lstrip()
    m = _BIND.match(raw)
    if not m:
        return None
    message = raw[m.end():].partition("\n")[0].rstrip("\r")
    f = {"protocol": "dns", "time": m["time"], "level": m["level"].split()[0].upper()}
    body = message
    if client := _BIND_CLIENT.match(message):
        if token(client[1]) not in _IP or int(client[2]) > 65535:
            return None
        f.update(src_ip=client[1], src_port=client[2])
        body = message[client.end():]
        if client[3]:
            f["domain"] = client[3]
    if zone := _BIND_ZONE.match(body):
        f.update(action="transfer" if zone[2] else "zone", domain=zone[1] or zone[2])
    elif body.startswith("query") and (client or body.startswith(("query failed", "query error"))):
        f["action"] = "query"
    elif _BIND_RESPONSE.match(body) or (client and " response to " in body):
        f["action"] = "response"
    elif " resolving " in body:
        f["action"] = "resolve"
    elif client and ("notify" in body or "transfer" in body):
        f["action"] = "notify" if "notify" in body else "transfer"
        if name := _BIND_QUOTED_NAME.search(body):
            f["domain"] = name[1]
    elif client:
        f["action"] = "request"
    else:
        return None
    if f["action"] in ("query", "response", "resolve"):
        if query := _BIND_QUERY.search(body):
            f["domain"] = query[1] or query[3] or query[6]
            if kind := query[2] or query[4] or query[5] or query[7]:
                f["dns_type"] = kind
        if code := _BIND_RCODE.search(body):
            f["dns_rcode"] = code[0]
    if outcome := _BIND_OUTCOME.search(body):
        f["outcome"] = outcome[0].lower()
    return f


class Network(Family):
    name = "network"
    signature = (
        '(?i)\\bsrc=\\S+\\s+(?:\\S+\\s+){0,3}dst=\\S+',
        '(?i)[\\"\']?\\b(?:src|source)[_-]?(?:ip|addr|address)?[\\"\']?\\s*[=:]\\s*[\\"\']?[0-9a-f]*[.:][0-9a-f.:\\[\\]]{2,}',
        '\\S+\\[\\d{1,5}\\] to \\S+\\[\\d{1,5}\\]',
        '(?i)\\bsession (?:created|closed|denied)\\b',
        '(?i)\\bfrom\\s+[0-9a-f.:\\[\\]]{3,60}\\s+to\\s+[0-9a-f.:\\[\\]]{3,60}',
        '(?i)\\bsrc\\s+\\S+\\s+sport\\s+\\d+',
        '(?i)\\bclient=\\S+,?\\s+local=',
        '(?i)\\bIP\\s+\\S+\\s+is\\s+in\\b',
        '(?i)\\bmartian source \\S+ from \\S+',
        rf'(?i){_BIND_PREFIX}{_BIND_TIME}[ \t]+{_BIND_CHANNEL}:[ \t]+(?:{_BIND_LEVEL}):[ \t]+',
    )
    version = 6
    fields = ("src_ip", "dest_ip", "src_port", "dest_port", "protocol", "action", "bytes", "rule", "user",
              "dns_type", "domain", "request_count", "threat_object_type", "risk_score", "time", "dns_rcode",
              "direction", "service", "src_bytes", "dest_bytes", "src_payload_bytes", "dest_payload_bytes",
              "src_packets", "dest_packets", "duration_ns", "duration_seconds", "conn_state", "conn_history",
              "level", "outcome")
    identity_fields = ("src_ip", "dest_ip", "user")
    text_labels = frozenset({"connection endpoints", "address policy", "DNS query", "session flow", "BIND channel"})
    aliases = {
        "src_ip": ["src_ip", "src", "source_ip", "srcip", "src_addr", "saddr", "source.ip", "id.orig_h",
                   "source-address"],
        "dest_ip": ["dest_ip", "dst", "dst_ip", "dest", "destination_ip", "dstip", "dst_addr", "daddr",
                    "destination.ip", "id.resp_h", "destination-address"],
        "src_port": ["src_port", "spt", "sport", "srcport", "source.port", "id.orig_p", "source-port"],
        "dest_port": ["dest_port", "dst_port", "dpt", "dport", "dstport", "destination.port", "id.resp_p",
                      "destination-port", "svc"],
        "protocol": ["proto", "protocol", "transport", "network.transport", "protocol-id"],
        "action": ["action", "act", "disposition", "event.action", "deviceAction"],
        "bytes": ["bytes", "bytes_total", "network.bytes"],
        "rule": ["rule", "rule_name", "policy", "rulename", "policy_name", "polid", "rnm"],
        "user": ["user", "suser", "srcuser", "src_user", "username"],
        "dns_type": ["qt", "dns.question.type", "qtype_name"],
        "domain": ["domain", "dns.question.name", "destination_domain_name"],
        "zeek_query": ["query"],
        "time": ["time", "timestamp", "@timestamp", "ts"],
        "dns_rcode": ["dns.response_code", "rcode_name"],
        "direction": ["network.direction"],
        "service": ["network.protocol", "service"],
        "src_bytes": ["source.bytes", "orig_ip_bytes"],
        "dest_bytes": ["destination.bytes", "resp_ip_bytes"],
        "src_payload_bytes": ["orig_bytes"],
        "dest_payload_bytes": ["resp_bytes"],
        "src_packets": ["source.packets", "orig_pkts"],
        "dest_packets": ["destination.packets", "resp_pkts"],
        "duration_ns": ["event.duration"],
        "duration_seconds": ["duration"],
        "conn_state": ["conn_state"],
        "conn_history": ["history"],
        "request_count": ["request_count"],
        "threat_object_type": ["threat_object_type"],
        "risk_score": ["risk_score"],
    }

    _NATIVE_KEYS = frozenset({"query", "ts", "qtype_name", "rcode_name", "service", "orig_ip_bytes",
                              "resp_ip_bytes", "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts",
                              "duration", "conn_state", "history"})

    _FLAT_KEYS = _NATIVE_KEYS | {"time", "timestamp"}
    _ZEEK_ENDPOINTS = {"src_ip": "id_orig_h", "dest_ip": "id_resp_h"}
    _EPOCH = re.compile(r"[0-9]{1,14}(?:\.[0-9]{1,15})?")

    def map_key(self, key):
        # Match flat aliases with the same normalization as Family, not by raw spelling.
        if "." in key or "[" in key:
            normalized = norm(key)
            if normalized in self._FLAT_KEYS:
                return None
            if norm(key.rsplit(".", 1)[-1]) in self._FLAT_KEYS:
                return self._map.get(normalized)  # Keep explicit paths such as event.duration, not suffix fallback.
        return super().map_key(key)

    def _native_endpoints_agree(self, mapped, pairs):
        selected = {}
        native_roles = set()
        for i, field, key in mapped:
            if field not in self._ZEEK_ENDPOINTS:
                continue
            value = clean(pairs[i][1])
            if value.lower() in SKIP:
                continue
            try:
                address = ip_address(value)
            except ValueError:
                return False
            # The first nonempty value per role is the one Family.parse will select.
            if selected.setdefault(field, address) != address:
                return False
            if "[" not in key and norm(key) == self._ZEEK_ENDPOINTS[field]:
                native_roles.add(field)
        return native_roles == self._ZEEK_ENDPOINTS.keys()

    def _plan(self, pairs, fmt):
        mapped, unmapped = super()._plan(pairs, fmt)
        native = [(entry, norm(entry[2])) for entry in mapped if norm(entry[2]) in self._NATIVE_KEYS]
        if not native:
            return mapped, unmapped
        explicit = [entry for entry in mapped if norm(entry[2]) not in self._NATIVE_KEYS]
        if self._native_endpoints_agree(mapped, pairs):
            explicit.extend(entry for entry, key in native
                            if key != "ts" or self._EPOCH.fullmatch(clean(pairs[entry[0]][1])))
        return tuple(explicit), unmapped

    def parse(self, raw, fmt, pairs):
        if (fmt in ("text", "syslog", "kv") and (": " in raw or ":\t" in raw)
                and (bind := _bind_record(raw))):
            return bind, dict.fromkeys(bind, "text: BIND channel"), ()
        f, src, unmapped = super().parse(raw, fmt, pairs)
        if "zeek_query" in f:
            query, key = f.pop("zeek_query"), src.pop("zeek_query")
            if "dns_type" in f and "domain" not in f:
                f["domain"], src["domain"] = query, key
        if "dns_type" in f and "protocol" not in f:
            f["protocol"], src["protocol"] = "dns", "text: DNS query"
        return f, src, unmapped

    def text_fields(self, raw, fmt):
        if fmt not in ("kv", "syslog", "text"):
            return
        if "session " in raw and "->" in raw and (m := _SESSION.search(raw)):
            src, _ = _endpoint(m[2])
            dst, _ = _endpoint(m[4])
            if src and dst:
                for canon, value in (("src_ip", src), ("src_port", m[3]), ("dest_ip", dst), ("dest_port", m[5]),
                                     ("action", _SESSION_ACTION[m[1]])):
                    yield "session flow", canon, value
                return
        lower = raw.lower()
        if "client=" in lower and "local=" in lower:
            m = _LOCAL.search(raw)
        elif " sport " in lower and " dport " in lower:
            m = _PORTS.search(raw)
        elif " to " in lower:
            m = _FROM.search(raw) or _TO.search(raw)
        else:
            m = None
        if m:
            a, b = (m[1], m[3]) if m.re is _PORTS else m.groups()
            src, sport = _endpoint(a)
            dst, dport = _endpoint(b)
            if src and dst:
                if m.re is _PORTS:
                    sport, dport = m[2], m[4]
                action = _ACTION.search(raw, 0, m.start()) or _ACTION.search(raw, m.end())
                size = _BYTES.search(raw, m.end())
                for canon, value in (("src_ip", src), ("dest_ip", dst), ("src_port", sport), ("dest_port", dport),
                                     ("action", _ACTIONS[action[0].lower()] if action else "connect"),
                                     ("bytes", size[1] if size else "")):
                    yield "connection endpoints", canon, value
                return
        if "martian source " in lower and (m := _MARTIAN.search(raw)):
            dst, _ = _endpoint(m[1])
            src, _ = _endpoint(m[2])
            if src and dst:
                yield "connection endpoints", "src_ip", src
                yield "connection endpoints", "dest_ip", dst
                yield "connection endpoints", "action", "drop"
                yield "connection endpoints", "rule", "martian"
                return
        if " is in " in lower and (m := _ACL.search(raw)) and token(m[1]) in _IP:
            yield "address policy", "src_ip", m[1]
            yield "address policy", "action", _ACTIONS[m[2].lower()]
            yield "address policy", "rule", "address policy"

    def recognised(self, f):
        if f.get("protocol") == "dns" and f.get("level") and f.get("action"):
            return True
        if token(f.get("src_ip", "")) not in _IP:
            return False
        if token(f.get("dest_ip", "")) in _IP:
            return any(k in f for k in ("dest_port", "action", "protocol", "service"))
        return (f.get("rule") == "address policy" and f.get("action") in ("allow", "deny")) or (
            f.get("threat_object_type") == "domain" and all(k in f for k in ("domain", "request_count", "risk_score")))

    def facts(self, f):
        if token(f.get("src_ip", "")) in _IP and token(f.get("dest_ip", "")) in _IP:
            return [("ip", f["src_ip"], "connected-to", "ip", f["dest_ip"])]
        return []
