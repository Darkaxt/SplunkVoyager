"""Mail transport logs (V10): a mail server's message tracking rows, the documented 30-column CSV (date-time,
client-ip, client-hostname, server-ip, server-hostname, source-context, connector-id, source, event-id,
internal-message-id, message-id, network-message-id, recipient-address, recipient-status, total-bytes,
recipient-count, related-recipient-address, reference, message-subject, sender-address, return-path, message-info,
directionality, tenant-id, original-client-ip, original-server-ip, custom-data, transport-traffic-type, log-id,
schema-version), read by column; and the same fields as keys (key=value, JSON).

A quoted value with a line break (a subject) splits a row into two events. The head is read from the front up to
the break; the tail always ends with the last eleven columns (sender-address ... schema-version) and is read from
the end. Its start is whatever the break left, so the row is never read from a tail's front."""
from __future__ import annotations

import csv
import re

from voyager.families.base import Family
from voyager.families.base import cached_token as token

COLUMNS = ("time", "client_ip", "client_host", "server_ip", "server_host", "source_context", "connector", "source",
           "event", "internal_id", "message_id", "network_message_id", "recipient", "recipient_status", "bytes",
           "recipient_count", "related_recipient", "reference", "subject", "sender", "return_path", "message_info",
           "direction", "tenant", "original_client_ip", "original_server_ip", "custom_data", "traffic_type",
           "log_id", "schema_version")
TAIL = 11                                            # sender-address ... schema-version
EVENTS = frozenset(
    "RECEIVE SEND DELIVER FAIL DSN DEFER EXPAND REDIRECT RESOLVE SUBMIT SUBMITDEFER SUBMITDROP POISONMESSAGE BADMAIL "
    "DROP TRANSFER HAREDIRECT HARECEIVE HADISCARD HAREDIRECTFAIL AGENTINFO PROCESS NOTIFYMAPI DUPLICATEDELIVER "
    "DUPLICATEEXPAND DUPLICATEREDIRECT INITMESSAGECREATED MODERATIONEXPIRE MODERATORAPPROVE MODERATORREJECT "
    "MODERATORSALLNDR SAFETYNETRESUBMIT RECIPIENTSUBMIT THROTTLE".split())
_ISO = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d")
_ROW_TAIL = re.compile(r",[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12},\d+(?:\.\d+){3}\s*$")
_MAIL = ("<email>",)
_IP = ("<ipv4>", "<ipv6>")
TRACKING = "message tracking"
TRACKING_TAIL = "message tracking tail"
_GENERIC = frozenset({"client-ip", "server-ip", "source", "reference"})   # other families' key names too


def _row(s: str) -> list:
    try:
        return next(csv.reader([s]), [])
    except csv.Error:
        return []


class Mail(Family):
    name = "mail"
    signature = (
        r",(?:" + "|".join(sorted(EVENTS)) + r"),",
        r"(?i)[\"']?\b(?:event[-_]id|sender[-_]address|recipient[-_]address|message[-_]id|network[-_]message[-_]id)[\"']?\s*[=:]",
        r",(?:Incoming|Originating|Outgoing|Undefined),",
    )
    version = 1
    fields = COLUMNS
    aliases = {c: [n] for c, n in zip(COLUMNS, (
        "date-time", "client-ip", "client-hostname", "server-ip", "server-hostname", "source-context", "connector-id",
        "source", "event-id", "internal-message-id", "message-id", "network-message-id", "recipient-address",
        "recipient-status", "total-bytes", "recipient-count", "related-recipient-address", "reference",
        "message-subject", "sender-address", "return-path", "message-info", "directionality", "tenant-id",
        "original-client-ip", "original-server-ip", "custom-data", "transport-traffic-type", "log-id",
        "schema-version")) if n not in _GENERIC}
    text_labels = frozenset({TRACKING, TRACKING_TAIL})
    envelope_fields: dict = {}               # a tail's start can look like a syslog header: it is subject text

    def text_fields(self, raw, fmt):
        s = raw.split("\n", 1)[0]
        if s.count(",") < 9:                         # a head reaches the event ID, a tail has eleven columns
            return
        head = _ISO.match(s) is not None
        tail = _ROW_TAIL.search(s[-80:]) is not None
        if not head and not tail:
            return
        row = _row(s)
        if head and len(row) > 8 and row[8].strip().upper() in EVENTS:
            n = len(COLUMNS) if tail and len(row) == len(COLUMNS) else min(len(row), len(COLUMNS) - TAIL)
            for canon, v in zip(COLUMNS[:n], row[:n]):
                yield TRACKING, canon, v
            if n == len(COLUMNS):
                return
        if tail and len(row) >= TAIL:
            for canon, v in zip(COLUMNS[-TAIL:], row[-TAIL:]):
                yield TRACKING_TAIL, canon, v

    def recognised(self, f):
        if not any(token(f.get(k, "")) in _MAIL for k in ("sender", "recipient", "return_path")) \
                and "message_id" not in f:
            return False
        return f.get("event", "").upper() in EVENTS or "schema_version" in f

    def event_type(self, f):
        ev = f.get("event", "").upper()
        return ev if ev in EVENTS else None

    def facts(self, f):
        out = []
        sender = f.get("sender", "")
        if token(sender) not in _MAIL:
            return out
        for r in f.get("recipient", "").split(";"):
            r = r.strip()
            if token(r) in _MAIL:
                out.append(("email", sender, "sent-mail-to", "email", r))
        ip = f.get("original_client_ip") or f.get("client_ip", "")
        if token(ip) in _IP:
            out.append(("ip", ip, "sent-mail-as", "email", sender))
        return out
