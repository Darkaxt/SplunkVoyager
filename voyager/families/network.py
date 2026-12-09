"""Network: firewall, flow and connection logs (key=value, CEF extensions, JSON)."""
from __future__ import annotations

from voyager.families.base import Family
from voyager.sources.shape import token

_IP = ("<ipv4>", "<ipv6>")


class Network(Family):
    name = "network"
    version = 1
    fields = ("src_ip", "dest_ip", "src_port", "dest_port", "protocol", "action", "bytes", "rule", "user")
    aliases = {
        "src_ip": ["src_ip", "src", "source_ip", "srcip", "src_addr", "saddr", "source.ip", "id.orig_h"],
        "dest_ip": ["dest_ip", "dst", "dst_ip", "dest", "destination_ip", "dstip", "dst_addr", "daddr",
                    "destination.ip", "id.resp_h"],
        "src_port": ["src_port", "spt", "sport", "srcport", "source.port", "id.orig_p"],
        "dest_port": ["dest_port", "dst_port", "dpt", "dport", "dstport", "destination.port", "id.resp_p"],
        "protocol": ["proto", "protocol", "transport", "network.transport"],
        "action": ["action", "act", "disposition", "event.action"],
        "bytes": ["bytes", "bytes_total", "network.bytes"],
        "rule": ["rule", "rule_name", "policy", "rulename", "policy_name"],
        "user": ["user", "suser", "srcuser", "src_user"],
    }

    def recognised(self, f):
        return (token(f.get("src_ip", "")) in _IP and token(f.get("dest_ip", "")) in _IP
                and any(k in f for k in ("dest_port", "action", "protocol")))

    def facts(self, f):
        if token(f.get("src_ip", "")) in _IP and token(f.get("dest_ip", "")) in _IP:
            return [("ip", f["src_ip"], "connected-to", "ip", f["dest_ip"])]
        return []
