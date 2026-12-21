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
        r'"sm"\s*:\s*\{[^}]*"(?:qid|msgid|mailer|dsn)"',
    )
    version = 3
    fields = COLUMNS
    identity_fields = ("sender", "recipient", "client_ip", "client_host", "server_ip", "server_host")
    aliases = {
        **{c: [n] for c, n in zip(COLUMNS, (
            "date-time", "client-ip", "client-hostname", "server-ip", "server-hostname", "source-context", "connector-id",
            "source", "event-id", "internal-message-id", "message-id", "network-message-id", "recipient-address",
            "recipient-status", "total-bytes", "recipient-count", "related-recipient-address", "reference",
            "message-subject", "sender-address", "return-path", "message-info", "directionality", "tenant-id",
            "original-client-ip", "original-server-ip", "custom-data", "transport-traffic-type", "log-id",
            "schema-version")) if n not in _GENERIC},
        "time": ["date-time", "ts", "sm.messageTs"],
        "message_id": ["message-id", "sm.msgid", "sm.qid", "sm.guid"],
        "internal_id": ["internal-message-id", "sm.qid"],
        "sender": ["sender-address", "sm.from"],
        "recipient": ["recipient-address", "sm.to[]", "sm.to"],
        "recipient_status": ["recipient-status", "sm.stat", "sm.dsn"],
        "bytes": ["total-bytes", "sm.sizeBytes"],
        "recipient_count": ["recipient-count", "sm.nrcpts"],
        "connector": ["connector-id", "sm.mailer", "sm.daemon"],
    }
    text_labels = frozenset({TRACKING, TRACKING_TAIL})
    envelope_fields: dict = {}               # a tail's start can look like a syslog header: it is subject text

    def parse(self, raw, fmt, pairs):
        from voyager.families.base import unwrap
        f, src, unmapped = super().parse(raw, fmt, pairs)
        if "event" not in f and (src.get("message_id", "").startswith("sm.") or src.get("internal_id") == "sm.qid"):
            # Structured JSON SMTP/MTA (Sendmail-style sm.*) record: infer event from DSN and stat (#220).
            pdict = {k: str(v) for k, v in unwrap(raw, fmt, pairs)[2]}
            dsn = pdict.get("sm.dsn", "").strip()
            stat_low = pdict.get("sm.stat", "").strip().lower()
            if any(k in pdict for k in ("sm.to[]", "sm.to", "sm.stat", "sm.dsn")):
                if dsn.startswith("5.") or stat_low.startswith(
                    ("user unknown", "rejected", "denied", "host unknown", "service unavailable",
                     "data format error", "cannot", "550", "551", "552", "553", "554")
                ):
                    ev = "FAIL"
                elif dsn.startswith("4.") or stat_low.startswith(("deferred", "queued", "421", "450", "451", "452")):
                    ev = "DEFER"
                elif dsn.startswith("2.") or stat_low.startswith("sent"):
                    ev = "DELIVER"
                else:
                    ev = "PROCESS"
                f["event"], src["event"] = ev, "sm.dsn" if dsn else "sm.stat"
            elif any(k in pdict for k in ("sm.from", "sm.msgid", "sm.nrcpts", "sm.sizeBytes")):
                f["event"], src["event"] = "RECEIVE", "sm.from" if "sm.from" in pdict else "sm.qid"
        return f, src, unmapped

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
