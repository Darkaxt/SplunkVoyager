"""Application logging headers, structured records, and message context (V6)."""
from __future__ import annotations

import re
from ipaddress import ip_address

from voyager.families.base import SKIP, Family, clean

_LEVEL = "TRACE|DEBUG|INFO|INFORMATION|NOTICE|WARN|WARNING|ERROR|SEVERE|FATAL|CRITICAL|VERBOSE"
_SHORT = {"VRB": "VERBOSE", "DBG": "DEBUG", "INF": "INFO", "WRN": "WARNING", "ERR": "ERROR", "FTL": "FATAL",
          "INFORMATION": "INFO"}
_LEVELS = frozenset(_LEVEL.split("|")) | _SHORT.keys()
_BRACKET_LEVEL = rf"\[[ \t]*(?P<level>{_LEVEL}|VRB|DBG|INF|WRN|ERR|FTL)[ \t]*\]"
_TIME = r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z| ?[+-]\d{2}:?\d{2})?"
_TIMESTAMP = re.compile(rf"^(?P<time>{_TIME})[ \t]+")
_COMPONENT = r"[\w.$+/-]{1,160}"
_PYTHON = re.compile(rf"^(?P<level>{_LEVEL}):(?P<component>{_COMPONENT}):[ \t]*")
_PYTHON_TIMED = re.compile(rf"^-[ \t]+(?P<component>{_COMPONENT})[ \t]+-[ \t]+(?P<level>{_LEVEL})[ \t]+-[ \t]+")
_COMPONENT_FIRST = re.compile(rf"^:?[ \t]*(?P<component>{_COMPONENT}):[ \t]+{_BRACKET_LEVEL}[ \t]*:?[ \t]*")
_BRACKET_ONLY = re.compile(rf"^{_BRACKET_LEVEL}[ \t]+")
_LEVEL_FIRST = re.compile(rf"^(?P<level>{_LEVEL})[ \t]+")
_CONTEXT = re.compile(r"^\[(?P<thread>[^\[\]\r\n]{0,200})\][ \t]+")
_QUEUE = re.compile(r"^\[\[(?P<thread>[^\]\r\n]{1,300})\]\][ \t]+")
_BRACES = re.compile(r"^\{(?P<thread>[^}\r\n]{1,200})\}[ \t]+")
_LOGGER = re.compile(rf"^(?P<component>{_COMPONENT})(?:[ \t]+-[ \t]+|:[ \t]+)")
_QUEUE_LOGGER = re.compile(rf"^(?P<component>{_COMPONENT})[ \t]+")
_DETAIL = re.compile(
    r"(?<!\w)(?:(?P<user>user(?:name)?|uid)|(?P<client_ip>client[_-]?ip|ip)|(?P<session>session(?:[_-]?id)?))"
    r"[ \t]*[=:][ \t]*(?:\"([^\"\r\n]+)\"|'([^'\r\n]+)'|([^\s,;<>\[\]\"']+))", re.I
)
_USER_UID = re.compile(r'\buser[ \t]+uid[ \t]+"([^"\r\n]+)"', re.I)
_URL = re.compile(r"https?://[^\s<>\"'\]\)]+", re.I)
_ERROR = re.compile(r"(?<![\w.])([\w.]{0,160}(?:Exception|Error))(?=[:\s(]|$)")


def _header(line):
    """Consume only level slots, never an arbitrary severity word in the message."""
    out = {}
    stamp = _TIMESTAMP.match(line)
    if stamp:
        out.update(stamp.groupdict())
        line = line[stamp.end():]
    for reader in (_PYTHON, _BRACKET_ONLY, _LEVEL_FIRST, _PYTHON_TIMED, _COMPONENT_FIRST):
        m = reader.match(line)
        if m:
            out.update(m.groupdict())
            rest = line[m.end():]
            break
    else:
        # Java diagnostic context can precede the level, ending in a double-bracketed thread.
        prefix = line
        context = []
        for _ in range(5):
            if _BRACKET_ONLY.match(prefix):
                break
            m = _CONTEXT.match(prefix)
            if not m:
                break
            context.append(m["thread"])
            prefix = prefix[m.end():]
        queue = _QUEUE.match(prefix)
        if queue:
            prefix = prefix[queue.end():]
        if not (queue or context) or not (m := _LEVEL_FIRST.match(prefix) or _BRACKET_ONLY.match(prefix)):
            return {}
        out.update(m.groupdict())
        out["thread"] = next((v for v in context if v and "@" not in v), queue["thread"] if queue else "")
        if user := next((v for v in context if "@" in v), ""):
            out["user"] = user
        rest = prefix[m.end():]
        if queue and (logger := _LOGGER.match(rest) or _QUEUE_LOGGER.match(rest)):
            out["component"] = logger["component"]
            rest = rest[logger.end():]
    if "thread" not in out:
        m = _CONTEXT.match(rest) or _BRACES.match(rest)
        if m:
            v = m["thread"].strip()
            if _TIMESTAMP.fullmatch(v + " "):
                out.setdefault("time", v)
                rest = rest[m.end():]
                m = _CONTEXT.match(rest)
            if m:
                out["thread"] = m["thread"]
                rest = rest[m.end():]
    if "component" not in out and (logger := _LOGGER.match(rest)):
        out["component"] = logger["component"]
        rest = rest[logger.end():]
    if stamp and "\t" in line and "thread" not in out:
        ident, sep, body = rest.partition("\t")
        if sep and ident.isdecimal():
            out["thread"] = ident
            rest = body
            for value in body.split("\t")[1:]:
                if "." not in value and ":" not in value:
                    continue
                try:
                    ip_address(value)
                except ValueError:
                    continue
                out["client_ip"] = value
                break
    out["message"] = rest
    return out


class App(Family):
    name = "app"
    version = 1
    fields = ("time", "level", "thread", "component", "message", "user", "client_ip", "url", "session", "error")
    aliases = {
        "time": ("time", "timestamp", "@timestamp", "@t", "msg@time", "event@timestamp"),
        "level": ("level", "levelname", "severity", "log.level", "@l", "msg@level", "event@level"),
        "thread": ("thread", "thread_id", "threadid", "thread_name", "threadname", "msg@pid", "event@thread"),
        "component": ("logger", "logger_name", "component", "sourcecontext", "log.logger", "event@logger"),
        "message": ("message", "msg", "@m", "renderedmessage", "msg.txt"),
        "user": ("user", "username", "user_name", "user.name"),
        "client_ip": ("ip", "client_ip", "clientip", "client.ip", "remote_addr", "remote_address"),
        "url": ("url", "url.original", "request_uri"),
        "session": ("session", "session_id", "sessionid", "session.id"),
        "error": ("exception", "exception.type", "error", "error.type", "@x"),
    }
    text_labels = frozenset({"log header", "message context", "exception class"})

    def text_fields(self, raw, fmt):
        if fmt in ("text", "syslog", "kv", "csv"):
            for k, v in _header(raw.lstrip().partition("\n")[0].rstrip("\r")).items():
                yield "log header", k, v

    def parse(self, raw, fmt, pairs):
        f, src, unmapped = super().parse(raw, fmt, pairs)
        level = f.get("level", "").upper()
        if level not in _LEVELS:
            f.pop("level", None)
            src.pop("level", None)
            return f, src, unmapped
        f["level"] = _SHORT.get(level, level)
        message = f.get("message", "")
        for m in _DETAIL.finditer(message):
            canon = "user" if m["user"] else "client_ip" if m["client_ip"] else "session"
            v = clean(m[4] or m[5] or m[6])
            if canon not in f and v.lower() not in SKIP:
                f[canon], src[canon] = v, "text: message context"
        if "user" not in f and '"' in message and (m := _USER_UID.search(message)):
            if (v := clean(m[1])).lower() not in SKIP:
                f["user"], src["user"] = v, "text: message context"
        if "url" not in f and (m := _URL.search(message)):
            f["url"], src["url"] = m[0].rstrip(".,;"), "text: message context"
        # Structured exceptions may contain a full stack; text stacks are outside the header message.
        if err := f.get("error"):
            m = _ERROR.search(err)
            if m:
                f["error"] = m[1]
        elif m := _ERROR.search(message) or ("\n" in raw and _ERROR.search(raw, raw.index("\n") + 1)):
            f["error"], src["error"] = m[1], "text: exception class"
        return f, src, unmapped

    def recognised(self, f):
        return f.get("level", "").upper() in _LEVELS and any(f.get(k) for k in ("component", "thread", "message"))
