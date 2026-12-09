"""Application logs: timestamp, level, thread or component, message, in text, JSON or XML (V6). Stage 10.2: to be implemented."""
from __future__ import annotations

from voyager.families.base import Family


class App(Family):
    name = "app"
    version = 1
    fields = ("time", "level", "thread", "component", "message", "user", "client_ip", "url", "session", "error")
    aliases: dict = {}
    envelope_fields = {"time": "time"}

    def recognised(self, f):
        return False
