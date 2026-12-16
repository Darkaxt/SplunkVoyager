"""Bounded compound Linux audit observations; see docs/modules/linux.md for upstream adaptation.

This prep helper is not wired into the analyzer or the scalar family reader.
"""
import re
from collections import OrderedDict
from dataclasses import dataclass, field
from ipaddress import ip_address

from voyager.analyzers.anomalies.encoded import MAX_TEXT
from voyager.families.base import decoded_records
from voyager.families.envelope import envelope
from voyager.families.unix import _KV

_HEADER = re.compile(r"^(?:node=(\S{1,255}) )?type=([A-Z][A-Z0-9_]{0,31}) +"
                     r"msg=audit\(([0-9]{1,14}(?:\.[0-9]{1,9})?):([0-9]{1,10})\):[ \t]*")
_TYPES = {"SYSCALL", "EXECVE", "CWD", "PATH", "PROCTITLE", "SOCKADDR", "EOE"}
_HEX = re.compile(r"(?:[0-9A-F]{2})+")  # unquoted uppercase hex is the kernel wire form
_NUMBER = re.compile(r"-?[0-9]{1,19}")
_SYSCALLS = {
    "c000003e": {42: "connect", 59: "execve", 105: "setuid", 113: "setreuid", 117: "setresuid",
                 257: "openat", 322: "execveat"},
    "c00000b7": {56: "openat", 145: "setreuid", 146: "setuid", 147: "setresuid", 203: "connect",
                 221: "execve", 281: "execveat"},
}
_MAX_GROUP_CHARS = 32_768
_MAX_PARTS = 64


@dataclass
class AuditGroup:
    key: tuple[str, str | None, str, int]  # trusted stream, native node, audit clock, serial
    deadline: float
    records: dict[tuple[str, str], str] = field(default_factory=dict, repr=False)  # part -> evidence ID
    chars: int = 0
    reason: str = "pending"
    truncated: bool = False


class AuditAssembler:
    """One stream of ordered arrivals; caller supplies a nondecreasing monotonic clock."""

    def __init__(self, *, timeout=2.0, max_pending=256):
        if timeout <= 0 or not 1 <= max_pending <= 256:
            raise ValueError("Invalid audit reassembly bounds")
        self.timeout = timeout
        self.max_pending = max_pending
        self._pending: OrderedDict[tuple, AuditGroup] = OrderedDict()

    def expire(self, *, now):
        ready = []
        while self._pending:
            key = next(iter(self._pending))
            if self._pending[key].deadline > now:
                break
            ready.append(self._close(key, "timeout"))
        return ready

    def finish(self):
        return [self._close(key, "end") for key in tuple(self._pending)]

    def _close(self, key, reason):
        group = self._pending.pop(key)
        group.reason = reason
        return group

    def add(self, raw, *, source, evidence, now):
        """Consume one physical record; return completed or explicitly incomplete groups."""
        ready = self.expire(now=now)
        if not source:
            return ready
        wire_oversize = len(raw) > MAX_TEXT
        payload, _ = envelope(raw[:MAX_TEXT] if wire_oversize else raw)
        match = _HEADER.match(payload)
        if match is None and not wire_oversize:
            for view in decoded_records(raw):
                payload, _ = envelope(view)
                match = _HEADER.match(payload)
                if match is not None:
                    break
        if match is None or "\n" in payload or "\r" in payload:
            return ready
        host, kind, when, serial = match.groups()
        seq = int(serial)
        if kind not in _TYPES or seq > 0xFFFFFFFF:
            return ready
        key = (source, host, when, seq)
        if kind == "EOE" and not wire_oversize and len(payload) - match.end() <= _MAX_GROUP_CHARS:
            if key in self._pending:
                ready.append(self._close(key, "eoe"))
            return ready
        if key not in self._pending:
            if len(self._pending) == self.max_pending:
                ready.append(self._close(next(iter(self._pending)), "capacity"))
            self._pending[key] = AuditGroup(key, now + self.timeout)
        group = self._pending[key]
        if wire_oversize or len(payload) - match.end() > _MAX_GROUP_CHARS:
            group.truncated = True
            return ready
        content = payload[match.end():]
        part = (kind, content)
        if part not in group.records:
            if group.chars + len(content) > _MAX_GROUP_CHARS or len(group.records) >= _MAX_PARTS:
                group.truncated = True
            elif not group.truncated:
                group.records[part] = evidence
                group.chars += len(content)
        return ready


def _pairs(content):
    values = {}
    for match in _KV.finditer(content):
        key, double, single, bare = match.groups()
        pair = (double if double is not None else single if single is not None else bare, bare is not None)
        if values.setdefault(key, pair) != pair:
            values[key] = None
    clean = {key: pair for key, pair in values.items() if pair is not None}
    return clean, len(clean) != len(values)


def _value(pairs, key):
    value, _ = pairs.get(key, (None, False))
    return None if value in (None, "", "(null)", "(none)", "?") else value


def _number(value):
    return int(value) if value and _NUMBER.fullmatch(value) else None


def _id(pairs, key):
    value = _number(_value(pairs, key))
    return value if value is not None and 0 <= value < 0xFFFFFFFF else None


def _decoded(pairs, key):
    value = _value(pairs, key)
    if value and pairs[key][1] and _HEX.fullmatch(value):
        return bytes.fromhex(value).decode("utf-8", "replace")
    return value


def _argv(execve, title):
    count = _id(execve, "argc")
    if count is not None and 0 < count <= 256:
        args = [_decoded(execve, f"a{i}") if execve.get(f"a{i}") != ("", False) else "" for i in range(count)]
        if all(arg is not None for arg in args):
            return args
    if text := _decoded(title, "proctitle"):
        return text.rstrip("\0").split("\0")
    return ()


def _address(pairs):
    value = _value(pairs, "saddr")
    if not value or len(value) not in (32, 56) or not re.fullmatch(r"[0-9A-Fa-f]+", value):
        return None
    packed = bytes.fromhex(value)
    if packed[:2] in (b"\x02\x00", b"\x00\x02") and len(packed) == 16:
        address = packed[4:8]
    elif packed[:2] in (b"\x0a\x00", b"\x00\x0a") and len(packed) == 28:
        address = packed[8:24]
    else:
        return None
    return str(ip_address(address)), int.from_bytes(packed[2:4], "big")


def coalesce(group, *, mask_command=None, mask_argv=None):
    """Project one audit group. Command is omitted unless a caller provides its display masker."""
    parts = {}
    paths = {}
    incomplete = group.truncated or group.reason != "eoe"
    for kind, content in group.records:
        pairs, conflict = _pairs(content)
        incomplete |= conflict
        if kind == "PATH":
            slot = _id(pairs, "item")
            if slot is None:
                incomplete = True
                continue
            candidate = None if conflict else pairs
            if paths.setdefault(slot, candidate) != candidate:
                paths[slot] = None
                incomplete = True
        elif kind not in parts:
            parts[kind] = pairs
        elif parts[kind] != pairs:
            # Conflicting singleton records cannot supply a trusted field.
            parts[kind] = None
            incomplete = True
    syscall = parts.get("SYSCALL") or {}
    count = _id(syscall, "items")
    ordered_paths = []
    for slot, pairs in sorted(paths.items()):
        if count is not None and slot >= count:
            incomplete = True
        elif pairs and (name := _decoded(pairs, "name")):
            ordered_paths.append((name, _value(pairs, "nametype")))
    if count is not None and len(ordered_paths) < count:
        incomplete = True
    action = _value(syscall, "syscall")
    if action and action.isascii() and action.isdecimal():
        action = _SYSCALLS.get(_value(syscall, "arch"), {}).get(_number(action))
    command = None
    if syscall and (mask_argv is not None or mask_command is not None):
        args = _argv(parts.get("EXECVE") or {}, parts.get("PROCTITLE") or {})
        if args:
            if mask_argv is not None:
                command = mask_argv(args)
            else:
                command = mask_command(" ".join(arg.replace("\0", " ") for arg in args))
    return {
        "key": group.key, "reason": group.reason, "truncated": group.truncated, "incomplete": incomplete,
        "actor": {"login_user": _value(syscall, "AUID"), "auid": _id(syscall, "auid"),
                  "uid": _id(syscall, "uid"), "euid": _id(syscall, "euid")},
        "process": {"pid": _id(syscall, "pid"), "ppid": _id(syscall, "ppid"), "exe": _decoded(syscall, "exe"),
                    "cwd": _decoded(parts.get("CWD") or {}, "cwd") if syscall else None},
        "command": command, "session": {"id": _id(syscall, "ses"), "tty": _value(syscall, "tty")},
        "action": action, "outcome": {"yes": "success", "no": "failure"}.get(_value(syscall, "success")),
        "exit": _number(_value(syscall, "exit")), "paths": tuple(ordered_paths) if syscall else (),
        "destination": _address(parts.get("SOCKADDR") or {}) if action == "connect" else None,
        "evidence": tuple(group.records.values()),
    }
