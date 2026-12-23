"""Structured application audit readers and log-level normalization extracted from voyager/families/app.py."""
from __future__ import annotations

import json
import re
from functools import lru_cache
from ipaddress import ip_address

from voyager.families.base import SKIP, clean

_LEVEL = "TRACE|DEBUG|INFO|INFORMATION|NOTICE|WARN|WARNING|ERROR|SEVERE|FATAL|CRITICAL|VERBOSE"
_SHORT = {"VRB": "VERBOSE", "DBG": "DEBUG", "INF": "INFO", "WRN": "WARNING", "ERR": "ERROR", "FTL": "FATAL",
          "INFORMATION": "INFO", "FINE": "DEBUG", "FINER": "TRACE", "FINEST": "TRACE", "CONFIG": "INFO"}
_LEVELS = frozenset(_LEVEL.split("|")) | _SHORT.keys()
# RFC 5424 numeric syslog/security-event severity (0 Emergency .. 7 Debug)
_SYSLOG_SEVERITY = {"0": "FATAL", "1": "CRITICAL", "2": "CRITICAL", "3": "ERROR",
                    "4": "WARNING", "5": "NOTICE", "6": "INFO", "7": "DEBUG"}
# Structured-key severity names outside free-text _LEVEL (RFC 5424 / PSR-3 / Monolog)
_STRUCT_LEVELS = {"ALERT": "CRITICAL", "EMERGENCY": "FATAL", "EMERG": "FATAL", "CRIT": "CRITICAL"}
# PostgreSQL jsonlog error_severity values outside standard log levels
_PG_LEVELS = {"LOG": "INFO", "PANIC": "FATAL", "DEBUG1": "DEBUG", "DEBUG2": "DEBUG",
              "DEBUG3": "DEBUG", "DEBUG4": "DEBUG", "DEBUG5": "DEBUG"}
# Pino / Bunyan numeric levels (10..60), gated by explicit message + logger metadata cues
_PINO_LEVELS = {"10": "TRACE", "20": "DEBUG", "30": "INFO", "40": "WARNING", "50": "ERROR", "60": "FATAL"}
_PINO_META_KEYS = frozenset({"pid", "hostname", "name", "v", "time"})
# OpenTelemetry LogRecord severityNumber (1..24) and sub-level text (e.g. ERROR2), gated by OTel structural cues
_OTEL_SEVERITY = {
    **{str(i): "TRACE" for i in range(1, 5)},
    **{str(i): "DEBUG" for i in range(5, 9)},
    **{str(i): "INFO" for i in range(9, 13)},
    **{str(i): "WARNING" for i in range(13, 17)},
    **{str(i): "ERROR" for i in range(17, 21)},
    **{str(i): "FATAL" for i in range(21, 25)},
}
_OTEL_META_KEYS = frozenset({
    "traceid", "trace_id", "spanid", "span_id", "resource", "instrumentationscope",
    "instrumentation_scope", "severitytext", "severity_text", "timeunixnano", "observedtimeunixnano",
})
_OTEL_SUBLEVEL = re.compile(r"^(TRACE|DEBUG|INFO|WARN|ERROR|FATAL)[1-4]$")

_DATE = r"(?:\d{4}[-/.]\d{2}[-/.]\d{2}|\d{2}[-/.]\d{2}[-/.]\d{4}|\d{2}-[A-Za-z]{3}-\d{4}|\d{4}-[A-Za-z]{3}-\d{2})"
_CLOCK = r"\d{2}:\d{2}:\d{2}(?:[.,:]\d{1,9})?(?:Z|[A-Z]{2,5}(?:[+-]\d{2}(?::?\d{2})?)?| ?[+-]\d{2}(?::?\d{2})?)?(?:,\d{1,9})?"
_TIME = rf"{_DATE}(?:[T _-]|;[ \t]+){_CLOCK}"

_USER_UID = re.compile(r'\b(?:user[ \t]+)?uid[ \t]+"([^"\r\n]+)"', re.I)
_FAILED = re.compile(r"fail|denied|invalid|reject|locked|error", re.I)
_OP_PAIR = re.compile(r'\b(OPERATION_TYPE|OPERATION_USER|OPERATION_TIMESTAMP|TABLE_ALIAS|TABLE_NAME|RECORD_KEY)="([^"]*)"')
_ACTION_AUDIT_RE = re.compile(
    rf'^(?P<time>{_TIME})[ \t]+(?:\[[^\]\r\n]{{0,120}}\][ \t]+){{0,2}}'
    r'\[(?P<tag>[^\]\r\n]{0,120})\][ \t]+(?P<label>action)[ \t]+"'
)
_ACTION_END = re.compile(r'",[ \t]*(?=(?:[\w-]+[ \t]+)?uid[ \t]+"|user[ \t]+(?:name|domain)[ \t]+"|IP[ \t]*=)', re.I)
_IP_KV = re.compile(r"(?<!\w)IP[ \t]*=[ \t]*([0-9a-fA-F:.]{3,45})(?![0-9a-fA-F:.])")
_CAUSE_ERR = re.compile(r'\bcause[ \t]*=[ \t]*"([^"\r\n]+)"', re.I)
_SEMI_AUDIT_RE = re.compile(
    rf"^(?P<time>{_TIME})[ \t]+"
    r"(?:(?P<client_ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{3,39})[ \t]+)?"
    r"(?:(?P<url>/\S+)[ \t]+)?"
    r"(?P<user>[^\s;\[\]]{1,80})[ \t]+"
    r"(?P<component>[^;\r\n]{1,80});(?P<action>[^;\r\n]{1,80});(?P<message>.*)$"
)
_CHANGE_PAIR = re.compile(r'(?<![\w.])(tablename|fieldname|user)="([^"]*)"')
_UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", re.I)
_WIN_PATH = re.compile(r"(?:[A-Za-z]:\\|\\\\[^\\\s]+\\)")
_EVENT_KEY = re.compile(r"(?:event|operation|action)(?:_?type|_?name)?$", re.I)
_EVENT_WORD = re.compile(r"[A-Za-z][\w.-]{0,80}")
_ACCOUNT_KEY = re.compile(r"sid|user|account", re.I)

_OUTCOME_WORDS = {
    "success": "success", "succeeded": "success", "ok": "success", "allow": "success", "allowed": "success",
    "true": "success",
    "failure": "failure", "failed": "failure", "fail": "failure", "denied": "failure", "deny": "failure",
    "error": "failure", "false": "failure",
    "partial": "partial", "partiallysucceeded": "partial", "partialsuccess": "partial",
    "unknown": "unknown", "other": "unknown",
}

_ECS_AUDIT_CATEGORIES = frozenset({
    "authentication", "configuration", "database", "file", "host", "iam",
    "package", "process", "registry", "session", "web", "api",
})
_ECS_AUDIT_PATHS = (
    ("time", ("@timestamp", "timestamp", "time", "event.created", "event.start")),
    ("component", ("service.name", "service.type", "observer.name", "observer.product", "event.module")),
    ("user", ("user.name", "actor.user.name", "actor.name", "user.email", "user.id", "client.user.name")),
    ("target_account", ("user.target.name", "target.user.name", "target.name")),
    ("role", ("role.name", "group.name")),
    ("object", ("resource.name", "resource.id", "file.path", "url.path", "object.name", "object.id")),
    ("url", ("url.original", "url.full", "url.path")),
    ("request_id", ("http.request.id", "event.id", "transaction.id")),
    ("session", ("session.id", "user.session.id")),
    ("error", ("error.message", "error.type", "error.code")),
    ("message", ("message", "event.reason")),
)
_ECS_AUDIT_IP_PATHS = ("source.ip", "client.ip", "client.address", "source_ip", "client_ip")


def _obj(v) -> dict:
    return v if isinstance(v, dict) else {}


def _str_val(v):
    if isinstance(v, str) and (s := v.strip()) and s.lower() not in SKIP:
        return s
    return None


def _valid_ip(v):
    if isinstance(v, str) and (s := v.strip()):
        try:
            return str(ip_address(s))
        except ValueError:
            return None
    return None


def _bool_val(v):
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        low = v.strip().lower()
        if low == "true":
            return True
        if low == "false":
            return False
    return None


def _norm_outcome(v):
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return "success" if v == 1 else "failure" if v == 2 else "unknown" if v in (0, 99) else None
    if isinstance(v, str):
        return _OUTCOME_WORDS.get(v.strip().lower().replace("_", "").replace("-", "").replace(" ", ""))
    return None


def _resolve_outcome(err, *values) -> str:
    if err:
        return "failure"
    seen = {o for v in values if (o := _norm_outcome(v)) is not None}
    if not seen:
        return "unknown"
    if "failure" in seen:
        return "failure"
    if "partial" in seen:
        return "partial"
    if len(seen) > 1:
        return "unknown"
    return next(iter(seen))


def _keep_audit(pairs):
    out = {}
    for k, v in pairs:
        if isinstance(v, bool):
            out[k] = v
        elif isinstance(v, str) and (s := v.strip()) and s.lower() not in SKIP:
            out[k] = s
    return out


def norm_level(raw_val: str, key: str, src: dict, has_envelope: bool, raw_keys: frozenset = frozenset()) -> str:
    """Normalize structured and text log levels (standard, OTel, RFC 5424, PostgreSQL, Pino/Bunyan)."""
    val = raw_val.upper()
    k_low = key.lower()
    if val in _LEVELS:
        return _SHORT.get(val, val)
    if k_low in ("severitytext", "severity_text") and (m := _OTEL_SUBLEVEL.fullmatch(val)):
        return "WARNING" if m[1] == "WARN" else m[1]
    if not key.startswith("text: ") and val in _STRUCT_LEVELS:
        return _STRUCT_LEVELS[val]
    if val in _PG_LEVELS and key == "error_severity":
        return _PG_LEVELS[val]
    if val in _SYSLOG_SEVERITY and key == "severity" and "message" in src:
        component = src.get("component", "").lower()
        if has_envelope or component in {"logger", "log.logger", "logger_name", "loggername", "component",
                                         "engine", "content.rulename"}:
            return _SYSLOG_SEVERITY[val]
    if (k_low == "level" and val in _PINO_LEVELS and "message" in src
            and bool(raw_keys & _PINO_META_KEYS) and not ({"level_name", "levelname"} & raw_keys)):
        return _PINO_LEVELS[val]
    if (k_low in ("severitynumber", "severity_number") and val in _OTEL_SEVERITY
            and "message" in src and bool(raw_keys & _OTEL_META_KEYS)):
        return _OTEL_SEVERITY[val]
    return ""


@lru_cache(maxsize=8)
def _op_audit(raw):
    """Generic key="value" table-operation audit record (OPERATION_TYPE, OPERATION_USER, TABLE_ALIAS/TABLE_NAME)."""
    cols = {}
    for k, v in _OP_PAIR.findall(raw):
        cols.setdefault(k, v.strip())
    action, user = cols.get("OPERATION_TYPE", ""), cols.get("OPERATION_USER", "")
    if not (action and user):
        return ()
    tbl = cols.get("TABLE_ALIAS") or cols.get("TABLE_NAME") or ""
    rkey = cols.get("RECORD_KEY") or ""
    obj = f"{tbl}:{rkey}" if (tbl and rkey) else (tbl or rkey)
    return tuple(("audit record", k, v) for k, v in (
        ("time", cols.get("OPERATION_TIMESTAMP", "")), ("action", action), ("user", user), ("object", obj)) if v)


def _semi_audit(line):
    """Timestamped semicolon-delimited application audit row: `<time> [ip] [/path] <user> <component>;<action>;<msg>`."""
    m = _SEMI_AUDIT_RE.match(line)
    if not m:
        return ()
    g = m.groupdict()
    ip = g.get("client_ip") or ""
    if ip:
        try:
            ip_address(ip)
        except ValueError:
            return ()
    user = (g.get("user") or "").strip()
    if not user or user.lower() in SKIP or user.upper() in _LEVELS:
        return ()
    return tuple(("audit record", k, v) for k, v in (
        ("time", g["time"]), ("client_ip", ip), ("url", g.get("url") or ""), ("user", user),
        ("component", (g.get("component") or "").strip()), ("action", (g.get("action") or "").strip()),
        ("message", (g.get("message") or "").strip())) if v)


@lru_cache(maxsize=8)
def _action_audit(raw):
    """Timestamped bracket-tagged action audit row, possibly with quotes or newlines in the action."""
    m = _ACTION_AUDIT_RE.match(raw)
    if not m:
        return ()
    end = _ACTION_END.search(raw, m.end())
    if end is None:
        return ()
    rest = raw[end.end():].partition("\n")[0].rstrip("\r")
    ip = ""
    if ipm := _IP_KV.search(rest):
        try:
            ip = str(ip_address(ipm[1]))
        except ValueError:
            ip = ""
    user = ""
    if um := _USER_UID.search(rest):
        u = clean(um[1])
        if u.lower() not in SKIP:
            user = u
    if not (ip or user):
        return ()
    action = " ".join(raw[m.end():end.start()].split())
    if not action:
        return ()
    level = m["tag"].upper()
    err = ""
    if cm := _CAUSE_ERR.search(rest):
        err = cm[1].strip()
    elif _FAILED.search(action):
        err = action
    message = raw[m.start("label"):].partition("\n")[0].rstrip("\r") if level in _LEVELS else rest.lstrip(", \t")
    return tuple(("audit record", k, v) for k, v in (
        ("time", m["time"]), ("action", action), ("user", user), ("client_ip", ip),
        ("level", level if level in _LEVELS else ""),
        ("error", err), ("message", message)) if v)


@lru_cache(maxsize=8)
def _record_change(raw):
    """A record-change audit as key="value" columns: the table and field changed, and who changed them. The old and
    new values are not read (they can hold anything)."""
    cols = {}
    for k, v in _CHANGE_PAIR.findall(raw):
        cols.setdefault(k, v.strip())
    table, field, user = cols.get("tablename"), cols.get("fieldname"), cols.get("user")
    if not (table and field and user):
        return ()
    return (("audit record", "action", f"changed {table}.{field}"), ("audit record", "user", user))


def _json_record_change(raw):
    """Recognise a change audit envelope, not the contents of the record or patch."""
    if not raw.lstrip().startswith("{") or not all(f'"{k}"' in raw for k in ("object_id", "request_id", "change")):
        return {}
    try:
        ev = json.loads(raw)
    except (ValueError, RecursionError):
        return {}
    if not isinstance(ev, dict) or not all(isinstance(ev.get(k), dict) and ev[k] for k in ("record", "change")):
        return {}
    for key in ("object_id", "request_id"):
        if not isinstance(ev.get(key), str) or not _UUID.fullmatch(ev[key]):
            return {}
    ts, user, message = ev.get("_time"), ev.get("user"), ev.get("message")
    if not isinstance(ts, (int, float)) or isinstance(ts, bool) or not 0 < ts < float("inf"):
        return {}
    if not isinstance(user, str) or not isinstance(message, str):
        return {}
    user, message = user.strip(), message.strip()
    if user.lower() in SKIP or message.lower() in SKIP:
        return {}
    return {"action": "record change", "time": str(ts), "user": user, "message": message, "object": ev["object_id"]}


def _nested_get(ev: dict, path: str):
    cur = ev
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


@lru_cache(maxsize=8)
def _ecs_app_audit(raw: str):
    """Declarative ECS / structured application audit JSON reader (requires explicit event.action, timestamp,
    actor or source IP, and an explicit audit cue via event.outcome or security event.category; excludes ticket
    snapshots, bare metrics, and event.original wrappers)."""
    try:
        ev = json.loads(raw)
    except (ValueError, RecursionError):
        return ()
    if not isinstance(ev, dict):
        return ()
    ev_obj = ev.get("event")
    if not isinstance(ev_obj, dict) or "original" in ev_obj:
        return ()
    action = _str_val(ev_obj.get("action"))
    if not action or not _EVENT_WORD.fullmatch(action):
        return ()
    raw_cats = ev_obj.get("category")
    cats = (
        {c.strip().lower() for c in raw_cats if isinstance(c, str) and c.strip()}
        if isinstance(raw_cats, list)
        else ({raw_cats.strip().lower()} if isinstance(raw_cats, str) and raw_cats.strip() else set())
    )
    has_outcome = _norm_outcome(ev_obj.get("outcome")) is not None
    if not (has_outcome or (cats & _ECS_AUDIT_CATEGORIES)):
        return ()
    got = {"action": action}
    for canon, paths in _ECS_AUDIT_PATHS:
        for path in paths:
            v = _str_val(_nested_get(ev, path))
            if v is not None:
                got[canon] = v
                break
    for ip_path in _ECS_AUDIT_IP_PATHS:
        if ip := _valid_ip(_nested_get(ev, ip_path)):
            got["client_ip"] = ip
            break
    if not (got.get("time") and (got.get("user") or got.get("client_ip"))):
        return ()
    got["outcome"] = _resolve_outcome(got.get("error"), ev_obj.get("outcome"))
    return tuple(("audit record", k, v) for k, v in got.items() if v)


@lru_cache(maxsize=8)
def _file_audit(raw):
    """A file server's access audit as one flat JSON record, whatever its key names: the event word (a key ending in
    event, operation or action), the first Windows path (drive or share) as the object, the address under a client
    key, and the user under a SID, user or account key. Read only with the event, the path and a client address."""
    try:
        ev = json.loads(raw)
    except ValueError:
        return ()
    if not isinstance(ev, dict):
        return ()
    got = {}
    for k, v in ev.items():
        if not isinstance(v, str) or v.strip().lower() in SKIP:
            continue
        if "object" not in got and _WIN_PATH.match(v):
            got["object"] = v
        elif "action" not in got and _EVENT_KEY.search(k) and _EVENT_WORD.fullmatch(v):
            got["action"] = v
        elif "client_ip" not in got and "client" in k.lower():
            try:
                ip_address(v)
            except ValueError:
                continue
            got["client_ip"] = v
        elif "user" not in got and _ACCOUNT_KEY.search(k):
            got["user"] = v
    if not ("action" in got and "object" in got and "client_ip" in got):
        return ()
    return tuple(("audit record", k, v) for k, v in got.items())
