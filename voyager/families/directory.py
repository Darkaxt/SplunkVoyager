"""LDAP access logs and keyed Active Directory search diagnostics (V5)."""
from __future__ import annotations

import json
import re
from socket import AF_INET, AF_INET6, inet_pton

from voyager.families.base import Family, unwrap

_ACCESS = re.compile(r"^(?:\[([^\]\r\n]+)\][ \t]+)?conn=[0-9]+[ \t]+(.*)")
_OP = re.compile(r"^op=[0-9]+[ \t]+([A-Z]+)(?!\S)")
_OPS = frozenset({"BIND", "SRCH", "MOD", "ADD", "DEL", "MODRDN", "CMP", "EXT", "UNBIND", "ABANDON", "RESULT"})
_OPERATIONS = _OPS | {"connection"}
_OP_ALIASES = {"SEARCH": "SRCH", "SEARCH RESULT": "RESULT", "ACCEPT": "connection", "CONNECTION": "connection"}
_BRACKET_KV = re.compile(r'(?:^|\s)(Data\[[^\[\]\r\n]+\])=("[^"\r\n]*"|\S*)')
_ATTRS = re.compile(r"^op=[0-9]+[ \t]+SRCH[ \t]+attr=([^=\r\n]+)$")
_CONN_PREFIX = re.compile(r"^(?:(?:fd|slot)=[0-9]+[ \t]+){0,2}")
_ENDPOINTS = re.compile(r"^(?:connection|ACCEPT)[ \t]+from[ \t]+(?:IP=)?([^\s()]+)"
                        r"[ \t]+(?:to[ \t]+(?:IP=)?|\(IP=)([^\s()]+)")
_EMPTY_DN = re.compile(r'(?i)(?:^|\s)(?:dn|bind_?dn|user_?dn)=(?:""|\'\')')
_TLS_PORT = re.compile(r"(?::|\]:)636$")
_V4_PORT = re.compile(r"^([0-9.]+):[0-9]+$")
_BRACKET_PORT = re.compile(r"^\[([^\]]+)\](?::[0-9]+)?$")
# A directory change monitor's multi-line object records: one key=value per line, the whole line the value.
_RECORD_LINE = re.compile(r"(?m)^[ \t]*([A-Za-z][\w-]{0,60})=(.*)$")   # values stripped after the match
_RECORD_KEYS = {"distinguishedname": "dn", "samaccountname": "account", "objectsid": "sid",
                "objectcategory": "object_class", "dcname": "server"}
_CHANGE_KEYS = frozenset({"admoneventtype", "changetype"})


def _address(endpoint):
    m = _BRACKET_PORT.fullmatch(endpoint) if endpoint.startswith("[") else _V4_PORT.fullmatch(endpoint)
    host = m.group(1) if m else endpoint
    try:
        inet_pton(AF_INET6 if ":" in host else AF_INET, host)
    except (OSError, ValueError):
        return ""
    return host


class Directory(Family):
    name = "directory"
    signature = (
        '\\bconn=\\d+\\s+(?:op=\\d+|fd=\\d+|slot=\\d+|ACCEPT\\b|connection\\b)',
        '\\bEventCode=1644\\b|Data\\[StartingNode\\]|<EventID>1644<|[\\"\'][Ee]vent_?[Ii][Dd][\\"\']\\s*:\\s*1644\\b',
        '(?i)\\b(?:admonEventType|distinguishedName|objectSid)=',
        '[\\"\']userPrincipalName[\\"\']\\s*:',
    )
    version = 3
    fields = ("time", "conn", "op", "operation", "dn", "base", "scope", "filter", "attrs", "result", "entries",
              "elapsed", "client_ip", "server_ip", "account", "sid", "object_class", "server",
              "method", "transport", "conn_state", "anonymous")
    identity_fields = ("client_ip", "server_ip", "dn", "account", "server")
    identity_field_event_types = {
        "client_ip": frozenset({"BIND", "SRCH", "MOD", "ADD", "DEL", "MODRDN", "CMP", "EXT", "UNBIND", "ABANDON",
                                "RESULT", "connection"}),
        "server_ip": frozenset({"connection"}),
        "account": frozenset({"object record", "object add", "object modify", "object delete",
                              "object created", "object modified", "object deleted"}),
    }
    aliases = {
        "time": ["time", "timestamp", "@timestamp", "systemtime", "TimeCreated@SystemTime"],
        "conn": ["conn", "connectionid", "connection_id"],
        "op": ["op", "operationid", "operation_id"],
        "operation": ["operation", "ldap.operation"],
        "dn": ["dn", "binddn", "bind_dn", "userdn", "user_dn"],
        "base": ["base", "basedn", "base_dn", "startingnode", "starting_node"],
        "scope": ["scope", "searchscope", "search_scope"],
        "filter": ["filter", "searchfilter", "search_filter"],
        "attrs": ["attrs", "attr", "attributes", "attributeselection", "attribute_selection"],
        "result": ["result", "err", "resultcode", "result_code"],
        "entries": ["entries", "nentries", "returnedentries", "returned_entries"],
        "elapsed": ["elapsed", "etime", "searchtimems", "search_time_ms", "searchtimeinmilliseconds",
                    "search_time_in_milliseconds"],
        "client_ip": ["client_ip", "clientip", "client", "clientaddress", "client_address"],
        "server_ip": ["server_ip", "serverip", "serveraddress", "server_address"],
        "method": ["method", "mech", "auth_method", "authmethod", "bind_method", "sasl_mech"],
        "transport": ["transport", "tls", "ssl", "security"],
        "_event_id": ["eventid", "eventcode", "event_id", "event.code", "winlog.event_id"],
    }
    text_labels = frozenset({"LDAP access", "LDAP connection", "AD search event", "object record"})
    envelope_fields = {"time": "time"}

    def __init__(self):
        super().__init__()
        self._exact = {alias.lower(): canonical for canonical, aliases in self.aliases.items() for alias in aliases}

    def map_key(self, key):
        lower = key.lower()
        if hit := self._exact.get(lower):
            return hit
        if lower.endswith("]"):
            if hit := self._exact.get(lower.rsplit("[", 1)[-1][:-1]):
                return hit
        elif "." in lower:
            if hit := self._exact.get(lower.rsplit(".", 1)[-1]):
                return hit
        elif lower.isascii() and lower.isalnum():
            return None
        return super().map_key(key)

    def text_fields(self, raw, fmt):
        if fmt == "json" and '"userPrincipalName"' in raw:
            yield from _json_user_record(raw)
            return
        if fmt == "kv" and "\n" in raw and "bjectCategory=" in raw:
            yield from _object_record(raw)
            return
        if fmt not in ("kv", "text", "syslog") or not raw.startswith(("conn=", "[")):
            return
        access = _ACCESS.match(raw)
        if not access:
            return
        when, tail = access.groups()
        if when:
            yield "LDAP access", "time", when
        op = _OP.match(tail)
        if op:
            verb = op[1]
            if tail[op.end():].lstrip().startswith("RESULT ") and verb in ("SEARCH", "BIND", "EXT"):
                verb = "RESULT"
            elif verb == "SEARCH":
                verb = "SRCH"
            if verb in _OPS:
                yield "LDAP access", "operation", verb
                if verb == "BIND" and _EMPTY_DN.search(tail[op.end():]):
                    yield "LDAP access", "anonymous", "true"
            return
        prefix = _CONN_PREFIX.match(tail)
        rest = tail[prefix.end():]
        endpoints = _ENDPOINTS.match(rest)
        if endpoints or (prefix.end() and (rest == "closed" or rest.startswith(("closed ", "TLS ", "TLS1.")))):
            yield "LDAP connection", "operation", "connection"
        if endpoints:
            yield "LDAP connection", "conn_state", "open"
            yield "LDAP connection", "client_ip", _address(endpoints[1])
            yield "LDAP connection", "server_ip", _address(endpoints[2])
            if _TLS_PORT.search(endpoints[2]):
                yield "LDAP connection", "transport", "tls"
        elif prefix.end():
            if rest == "closed" or rest.startswith("closed "):
                yield "LDAP connection", "conn_state", "closed"
            elif rest.startswith(("TLS ", "TLS1.")):
                yield "LDAP connection", "transport", "tls"

    def extra_pairs(self, raw, fmt):
        return _BRACKET_KV.findall(raw) if fmt == "kv" and "Data[" in raw else ()

    def parse(self, raw, fmt, pairs):
        f, src, unmapped = super().parse(raw, fmt, pairs)
        marker = src.pop("_event_id", None)
        event_id = f.pop("_event_id", None)
        if event_id == "1644" and any(k in f for k in ("base", "filter", "entries")):
            # AD reports the client endpoint, not always a separate connection ID.
            if "conn" not in f and f.get("client_ip"):
                f["conn"], src["conn"] = f["client_ip"], src["client_ip"]
            f["operation"], src["operation"] = "SRCH", marker
        if f.get("operation") == "SRCH" and src.get("attrs", "").lower() == "attr":
            # A bare attr= list may contain spaces; shared KV reads only its first word.
            payload, _, _, _ = unwrap(raw, fmt, pairs)
            access = _ACCESS.match(payload)
            if access and (attrs := _ATTRS.match(access[2])) and not attrs[1].startswith('"'):
                f["attrs"], src["attrs"] = attrs[1].rstrip(), "text: LDAP access"
        if (op := f.get("operation")) and op not in _OPERATIONS and src["operation"] != "text: object record":
            op = op.upper()
            f["operation"] = _OP_ALIASES.get(op, op)
        for k in ("client_ip", "server_ip"):
            if k in f and not src[k].startswith("text: "):
                addr = _address(f[k])
                if addr:
                    f[k] = addr
                else:
                    del f[k], src[k]
        return f, src, unmapped

    def recognised(self, f):
        op = f.get("operation")
        if op and op.startswith("object "):
            return bool(f.get("object_class") and (f.get("dn") or f.get("account")))
        return bool(f.get("conn") and (op in _OPERATIONS or
                    (not op and f["conn"].isascii() and f["conn"].isdecimal() and f.get("result", "").isdecimal())))

    def event_type(self, f):
        op = f.get("operation", "RESULT")
        return op if op in _OPERATIONS or op.startswith("object ") else None

    def facts(self, f):
        dn = f.get("dn")
        if dn and f.get("operation") == "BIND" and f.get("client_ip"):
            return [("ip", f["client_ip"], "bound-as", "account", dn)]
        if dn and f.get("operation") == "SRCH" and f.get("base"):
            return [("account", dn, "searched", "object", f["base"])]
        return []


def _object_record(raw):
    """(label, canonical, value) of a multi-line directory object record: its change type, DN, account name, SID,
    the category's first name (`CN=Person,CN=Schema,...` -> `Person`) and the reporting server."""
    seen, change = set(), ""
    for k, v in _RECORD_LINE.findall(raw):
        v = v.rstrip(" \t\r")
        lower = k.lower()
        if lower in _CHANGE_KEYS and not change:
            change = v
        elif (canon := _RECORD_KEYS.get(lower)) and canon not in seen and v:
            seen.add(canon)
            if canon == "object_class":
                v = v.split(",", 1)[0].partition("=")[2] or v
            yield "object record", canon, v
    if "object_class" in seen:
        yield "object record", "operation", "object " + (change.lower() or "record")


def _json_user_record(raw):
    """JSON directory user-profile object record (e.g. Graph/Entra user snapshot with userPrincipalName)."""
    try:
        ev = json.loads(raw)
    except ValueError:
        return
    if not isinstance(ev, dict):
        return
    upn = ev.get("userPrincipalName")
    if not isinstance(upn, str) or not upn.strip():
        return
    dn = ev.get("displayName") if isinstance(ev.get("displayName"), str) else ""
    uid = ev.get("id") if isinstance(ev.get("id"), str) else ""
    if not (dn.strip() or uid.strip()):
        return
    yield "object record", "operation", "object record"
    yield "object record", "object_class", "user"
    yield "object record", "account", upn.strip()
    if dn.strip():
        yield "object record", "dn", dn.strip()
    if uid.strip():
        yield "object record", "sid", uid.strip()
