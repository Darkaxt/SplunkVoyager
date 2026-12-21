"""V1: syslog envelopes. A relay or a syslog daemon wraps the event a family reads (an access log line, a Windows
key=value record, a firewall line) in a header: RFC 5424 (`<pri>1 time host app procid msgid [sd] msg`), RFC 3164
(`<pri>Mmm dd hh:mm:ss host prog[pid]: msg`, or an ISO time), and relays put their own time and address before it.
A container runtime's JSON record (`log`, `stream`, `time`) wraps its event the same way.
`envelope(raw)` gives the payload and the innermost header, so every family reads the payload as if it were bare."""
from __future__ import annotations

import json
import re
from functools import lru_cache

_PRI = re.compile(r"^<\d{1,3}>")
_TS = r"(?:[A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d(?:\.\d+)?|\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)"
# A relay's time (or only its date) and its name and/or address before 5424, or only its address.
_RELAY = re.compile(rf"^(?:(?:{_TS}|[A-Z][a-z]{{2}} +\d{{1,2}})(?: \S+){{1,2}}|\d{{1,3}}(?:\.\d{{1,3}}){{3}}"
                    rf"|[0-9a-fA-F]*:[0-9a-fA-F:.]+) (?=1 \d{{4}}-)")
_5424 = re.compile(r"^1 (\S+) (\S+) (\S+) (\S+) (\S+) ")
# 5424/3164 without colon/version: a syslog time, host, app and one to three header tokens, then the message's own time.
_BARE = re.compile(rf"^({_TS}) (\S+) (\S+)((?: \S+){{1,3}}) (?=\d{{4}}-\d\d-\d\d[T ]\d\d:)")
_3164 = re.compile(rf"^({_TS}) (\S+) ([^\s:\[\]]+)(?:\[(\d+)\])?: ?(.*)$", re.S)
_LEVELS = frozenset("trace debug info notice warn warning error err severe fatal critical crit alert emerg".split())
# A 3164 time, host, prog[pid]LEVEL (no colon/space between pid bracket and level): keep level in payload.
_3164_LEVEL = re.compile(rf"^({_TS}) (\S+) ([^\s:\[\]]+)\[(\d+)\]((?i:{'|'.join(_LEVELS)}))[ \t]+(.*)$", re.S)
# A 3164 time and host, then the writer's own `level prog[pid]:` (the payload keeps the level).
_LEVEL_HOST = re.compile(rf"^({_TS}) (\S+) (?=(?i:{'|'.join(_LEVELS)}) [\w.-]{{1,80}}\[\d{{1,10}}\]:? )")
_CODE = re.compile(r"^[A-Z][a-z]\(\d{1,3}\)$")    # a level code with its priority (`In(166)`), not a host
MAX_DEPTH = 3


def _sd_end(s: str, i: int) -> int:
    """The index after RFC 5424 structured data starting at s[i] (`-` or `[...]` elements, quoted values may hold
    `]` and escapes), or -1 when it is not structured data."""
    if s.startswith("-", i):
        return i + 1
    if not s.startswith("[", i):
        return -1
    while i < len(s) and s[i] == "[":
        i += 1
        quoted = False
        while i < len(s):
            c = s[i]
            if quoted and c == "\\":
                i += 2
                continue
            if c == '"':
                quoted = not quoted
            elif c == "]" and not quoted:
                break
            i += 1
        if i >= len(s):
            return -1
        i += 1
    return i


def _nil(v: str):
    return None if v == "-" else v


_STREAM = re.compile(r'"stream"\s*:\s*"std(?:out|err)"')
_CONTAINER_CUES = ('"container_name"', '"container_image"', '"kubernetes"', '"pod_name"', '"container"')
_OUTER_STRUCT_KEYS = frozenset({
    "level", "level_name", "levelname", "lvl", "log_level", "loglevel", "severity", "severitytext",
    "severity_text", "severitynumber", "severity_number", "error_severity", "@l", "action",
    "eventname", "operation", "class_uid",
})
_INNER_LOG_HEAD = re.compile(
    r"^(?:\{|<\d{1,3}>|\d{4}[-/.]\d{2}[-/.]\d{2}[T _-]\d{2}:\d{2}:\d{2}|"
    r"\d{2}[-/.]\d{2}[-/.]\d{4}[T _-]\d{2}:\d{2}:\d{2}|"
    r"[A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2}|"
    r"\[[ \t]*(?:TRACE|DEBUG|INFO|INFORMATION|NOTICE|WARN|WARNING|ERROR|SEVERE|FATAL|CRITICAL|VERBOSE|VRB|DBG|INF|WRN|ERR|FTL)[ \t]*\]|"
    r"(?:TRACE|DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|FATAL|CRITICAL):[\w.$+/-]{1,80}:|"
    r"(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{3,39}) \S+ \S+ \[\d{2}/[A-Z][a-z]{2}/\d{4}:)"
)


def _text(v):
    return v if isinstance(v, str) and v else None


def _container(s: str):
    """A container runtime's JSON record (`log` or collector-wrapped `message` with explicit container metadata such
    as `stream`, `kubernetes`, `container`, `container_name`, `container_image`, `pod_name`). Unwraps `message`
    only when the outer object is not itself a structured log/audit record and `message` starts like a raw log."""
    has_log = '"log"' in s
    has_msg = '"message"' in s
    if not (has_log or has_msg):
        return None
    if not (_STREAM.search(s) or any(cue in s for cue in _CONTAINER_CUES)):
        return None
    try:
        ev = json.loads(s)
    except ValueError:
        return None
    if not isinstance(ev, dict):
        return None
    meta = ev.get("kubernetes") if isinstance(ev.get("kubernetes"), dict) else {}
    if not meta and isinstance(ev.get("container"), dict):
        meta = ev["container"]
    if not meta:
        for v in ev.values():
            if isinstance(v, dict) and any(k in v for k in ("container_name", "container_image", "pod_name", "host")):
                meta = v
                break
    has_container_meta = bool(meta or ev.get("container_name") or ev.get("container_image") or ev.get("pod_name")
                              or (isinstance(ev.get("stream"), str) and ev["stream"] in ("stdout", "stderr")))
    if not has_container_meta:
        return None
    payload = None
    if isinstance(ev.get("log"), str) and ev["log"].strip():
        payload = ev["log"]
    elif isinstance(ev.get("message"), str) and ev["message"].strip():
        lower_keys = {k.lower() for k in ev}
        if lower_keys & _OUTER_STRUCT_KEYS:
            return None
        if isinstance(ev.get("log"), dict) and any(k in ev["log"] for k in ("level", "severity", "logger")):
            return None
        if isinstance(ev.get("event"), dict) and any(k in ev["event"] for k in ("action", "outcome", "category")):
            return None
        cand = ev["message"].lstrip()
        if not _INNER_LOG_HEAD.match(cand):
            return None
        payload = ev["message"]
    if payload is None:
        return None
    prog = (_text(meta.get("container_name")) or _text(meta.get("name"))
            or _text(ev.get("container_name")))
    return payload.rstrip("\r\n"), {"time": _text(ev.get("time")) or _text(ev.get("@timestamp")),
                                     "host": _text(meta.get("host")) or _text(ev.get("host")),
                                     "program": prog,
                                     "pid": None}


def _once(s: str):
    if s.startswith("{"):
        return _container(s)
    s = _PRI.sub("", s, count=1)
    r = _RELAY.match(s)
    if r:
        s = s[r.end():]
    m = _5424.match(s)
    if m:
        end = _sd_end(s, m.end())
        if end >= 0:
            msg = s[end:]
            msg = msg[1:] if msg.startswith(" ") else msg
            msg = msg[1:] if msg.startswith("\ufeff") else msg
            t, host, app, pid, _msgid = m.groups()
            return msg, {"time": _nil(t), "host": _nil(host), "program": _nil(app), "pid": _nil(pid)}
    m = _3164_LEVEL.match(s)
    if m and m.group(2).lower() not in _LEVELS and m.group(3).lower() not in _LEVELS and not _CODE.match(m.group(2)):
        t, host, prog, pid, lvl, msg = m.groups()
        return f"{lvl} {msg}", {"time": t, "host": host, "program": prog, "pid": pid}
    m = _3164.match(s)
    if m and m.group(2).lower() not in _LEVELS and m.group(3).lower() not in _LEVELS and not _CODE.match(m.group(2)):
        t, host, prog, pid, msg = m.groups()
        return msg, {"time": t, "host": host, "program": prog, "pid": pid}
    m = _LEVEL_HOST.match(s)
    if m:
        return s[m.end():], {"time": m.group(1), "host": m.group(2), "program": None, "pid": None}
    m = _BARE.match(s)
    if m and m.group(2).lower() not in _LEVELS and m.group(3).lower() not in _LEVELS:
        t, host, app, rest = m.groups()
        pid = rest.split(None, 1)[0]
        return s[m.end():], {"time": t, "host": host, "program": app, "pid": pid if pid.isdecimal() else None}
    return None


@lru_cache(maxsize=16)                   # every family parses the same event in turn: unwrap it once
def envelope(raw: str):
    """(payload, header) of a syslog-wrapped event, the header being the innermost one ({time, host, program,
    pid}, values None when absent); (raw, None) when the event has no envelope. The header is shared: read only."""
    head, s = None, raw
    for _ in range(MAX_DEPTH):
        got = _once(s)
        if got is None:
            break
        s, h = got
        head = {k: v for k, v in h.items()} if head is None else {k: (h[k] or head[k]) for k in h}
    return (s, head) if head is not None else (raw, None)
