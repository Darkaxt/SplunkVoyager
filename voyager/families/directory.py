"""Directory server access logs: conn/op operations, binds and searches (V5). Stage 10.2: to be implemented."""
from __future__ import annotations

from voyager.families.base import Family


class Directory(Family):
    name = "directory"
    version = 1
    fields = ("time", "conn", "op", "operation", "dn", "base", "scope", "filter", "attrs", "result", "entries", "elapsed", "client_ip", "server_ip")
    aliases: dict = {}
    envelope_fields = {"time": "time"}

    def recognised(self, f):
        return False
