"""Linux and Unix host logs: sshd, PAM, sudo and su, logind, sssd, auditd records, host agents (V4). Stage 10.2: to be implemented."""
from __future__ import annotations

from voyager.families.base import Family


class Unix(Family):
    name = "unix"
    version = 1
    fields = ("time", "host", "program", "pid", "user", "src_ip", "src_port", "action", "command", "process", "audit_type", "uid")
    aliases: dict = {}
    envelope_fields = {"time": "time", "host": "host", "program": "program", "pid": "pid"}

    def recognised(self, f):
        return False
