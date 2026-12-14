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
# 5424 without its version: an ISO time, host, app and one to three more header tokens, then the message's own time.
_BARE = re.compile(r"^(\d{4}-\d\d-\d\dT\S+) (\S+) (\S+)((?: \S+){1,3}) (?=\d{4}-\d\d-\d\d[T ]\d\d:)")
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


def _text(v):
    return v if isinstance(v, str) and v else None


def _container(s: str):
    """A container runtime's JSON record (`log`, `stream` or orchestrator container metadata such as `kubernetes` /
    `container_name` / `container_image`): its `log` string is the event."""
    if '"log"' not in s:
        return None
    if not (_STREAM.search(s) or '"container_name"' in s or '"container_image"' in s or '"kubernetes"' in s):
        return None
    try:
        ev = json.loads(s)
    except ValueError:
        return None
    log = ev.get("log") if isinstance(ev, dict) else None
    if not isinstance(log, str) or not log.strip():
        return None
    meta = ev.get("kubernetes") if isinstance(ev.get("kubernetes"), dict) else {}
    if not meta:
        for v in ev.values():
            if isinstance(v, dict) and any(k in v for k in ("container_name", "container_image", "host")):
                meta = v
                break
    return log.rstrip("\r\n"), {"time": _text(ev.get("time")),
                                 "host": _text(meta.get("host")) or _text(ev.get("host")),
                                 "program": _text(meta.get("container_name")) or _text(ev.get("container_name")),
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
