"""Application logging headers, structured records, and message context (V6)."""
from __future__ import annotations

import json
import re
from collections import defaultdict
from functools import lru_cache
from ipaddress import ip_address

from voyager.families.base import SKIP, Family, clean, decoded_records, unwrap
from voyager.families.envelope import envelope
from voyager.sources.shape import detect_format, fields as shape_fields

_LEVEL = "TRACE|DEBUG|INFO|INFORMATION|NOTICE|WARN|WARNING|ERROR|SEVERE|FATAL|CRITICAL|VERBOSE"
_SHORT = {"VRB": "VERBOSE", "DBG": "DEBUG", "INF": "INFO", "WRN": "WARNING", "ERR": "ERROR", "FTL": "FATAL",
          "INFORMATION": "INFO", "FINE": "DEBUG", "FINER": "TRACE", "FINEST": "TRACE", "CONFIG": "INFO"}
_JUL = "FINE|FINER|FINEST|CONFIG"
_LEVELS = frozenset(_LEVEL.split("|")) | _SHORT.keys()
# OCSF severity_id as a log level (1 Informational ... 6 Fatal; 0 Unknown and 99 Other are none)
_OCSF_SEVERITY = {"1": "INFO", "2": "NOTICE", "3": "WARNING", "4": "ERROR", "5": "CRITICAL", "6": "FATAL"}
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
_BRACKET_LEVEL = rf"\[[ \t]*(?P<level>{_LEVEL}|VRB|DBG|INF|WRN|ERR|FTL)[ \t]*\]"
_DATE = r"(?:\d{4}[-/.]\d{2}[-/.]\d{2}|\d{2}[-/.]\d{2}[-/.]\d{4}|\d{2}-[A-Za-z]{3}-\d{4}|\d{4}-[A-Za-z]{3}-\d{2})"
_CLOCK = r"\d{2}:\d{2}:\d{2}(?:[.,:]\d{1,9})?(?:Z|[A-Z]{2,5}(?:[+-]\d{2}(?::?\d{2})?)?| ?[+-]\d{2}(?::?\d{2})?)?(?:,\d{1,9})?"
_TIME = rf"{_DATE}(?:[T _-]|;[ \t]+){_CLOCK}"
_TIMESTAMP = re.compile(rf"^(?P<time>{_TIME})[ \t]+")
_STAMP_BRACKET = re.compile(rf"^<?\[[ \t]*(?P<time>{_TIME})[ \t]*\][ \t]+")
_COMPONENT = r"[\w.$+/-]{1,160}"
_PYTHON = re.compile(rf"^(?P<level>{_LEVEL}):(?P<component>{_COMPONENT}):[ \t]*")
_PYTHON_TIMED = re.compile(rf"^-[ \t]+(?P<component>{_COMPONENT})[ \t]+-[ \t]+(?P<level>{_LEVEL})[ \t]+-[ \t]+")
_COMPONENT_FIRST = re.compile(rf"^:?[ \t]*(?P<component>{_COMPONENT}):[ \t]+{_BRACKET_LEVEL}[ \t]*:?[ \t]*")
_LEVEL_COLON_ID = re.compile(rf"^(?P<level>(?i:{_LEVEL}))[ \t]*:[ \t]*(?P<thread>\d{{1,10}})[ \t]*:[ \t]+")
_BRACKET_ONLY = re.compile(rf"^{_BRACKET_LEVEL}(?:[ \t]+|(?=\[))")
_LEVEL_FIRST = re.compile(rf"^(?P<level>{_LEVEL})[ \t]+")
# Lowercase/mixed-case levels strictly after a timestamp: prose-ambiguous words (info/notice/warning/error)
# require a structural cue (`[`, capitalized token, or dotted logger) so "2026-12-09 10:00:00 error opening file" stays unread.
_LOWER_LEVEL = re.compile(r"^(?P<level>(?i:trace|debug|warn|fatal|critical|severe|verbose))[ \t]+")
_LOWER_LEVEL_STRUCT = re.compile(r"^(?P<level>(?i:info|information|notice|warning|error))[ \t]+(?=\[|[A-Z]|[A-Za-z_$][\w$]*\.)")
# Java java.util.logging (JUL/JULI) uppercase levels after a timestamp, followed by [thread] or dotted logger.
_JUL_FIRST = re.compile(rf"^(?P<level>{_JUL})[ \t]+(?=\[|[A-Za-z_$][\w$]*\.)")
# After a time only: | LEVEL | thread | logger | [context |] message; level prog[pid]; thread LEVEL (a thread
# name holds a digit or punctuation, so a plain word before a level stays message text).
_PIPES = re.compile(rf"^\|[ \t]*(?P<level>{_LEVEL})[ \t]*\|[ \t]*(?P<thread>[^|\r\n]{{0,200}}?)[ \t]*\|"
                    rf"[ \t]*(?P<component>[^|\s]{{1,160}})[ \t]*\|(?:[^|\r\n]{{0,200}}\|)?[ \t]*")
# level prog[pid]: the level a word, or a two-letter code with its syslog priority (`Wa(164)`).
_CODES = {"Db": "DEBUG", "In": "INFO", "No": "NOTICE", "Wa": "WARNING", "Er": "ERROR", "Cr": "CRITICAL",
          "Al": "CRITICAL", "Em": "CRITICAL"}
_PROC_LEVEL = re.compile(rf"^(?P<level>(?i:{_LEVEL})|(?:{'|'.join(_CODES)})\(\d{{1,3}}\))[ \t]+"
                         rf"(?P<component>[\w.-]{{1,80}})\[(?P<thread>\d{{1,10}})\]:?[ \t]+")
_THREAD_LEVEL = re.compile(rf"^(?P<thread>(?=[\w.$@/-]*[\d_.@/-])[\w.$@/-]{{1,160}})[ \t]+(?P<level>(?i:{_LEVEL}))[ \t]+")
# Timestamped appliance/syslog header with sequence id + numeric message code before uppercase level.
_ID_CODE_LEVEL = re.compile(rf"^(?P<thread>\d{{1,16}})[ \t]+\d{{1,8}}[ \t]+(?P<level>{_LEVEL})[ \t]+")
_DOTTED = re.compile(r"^(?P<component>[A-Za-z_$][\w$]*(?:\.[\w$]+)+)[ \t]+")
_BRACKET_COMP = re.compile(r"^\[[ \t]*(?P<component>[^\[\]\r\n]{1,160}?)[ \t]*\](?:[ \t]+|(?=\[)|$)")
_BRACE_COMP = re.compile(r"^\{[ \t]*(?P<component>[^}\r\n]{1,160}?)[ \t]*\}(?:[ \t]+-[ \t]+|[ \t]+|$)")
_TAG_PREFIX = re.compile(r"^[A-Z][A-Za-z0-9_.-]{1,30}:[ \t]+(?=\[)")
_HOST_BEFORE_BRACKET = re.compile(r"^(?P<component>[\w.$@/-]{1,80})[ \t]+(?=\[)")
_HOST_BEFORE_TIME = re.compile(rf"^(?P<component>[\w.$@/-]{{1,80}})[ \t]+(?P<time>{_TIME})[ \t]+")
# [time] app - pid [thread] .... LEVEL --- message; and a letter, then [time #pid] [tags] LEVEL -- progname: message.
_BRACKET_TIME = re.compile(rf"^\[(?P<time>{_TIME})\][ \t]+(?P<component>[\w.-]{{1,80}})[ \t]+-[ \t]+\d{{1,10}}[ \t]+"
                           rf"\[(?P<thread>[^\]\r\n]{{1,200}})\][ \t]+\.{{2,4}}[ \t]+(?P<level>{_LEVEL})[ \t]+---[ \t]+")
_LETTER = re.compile(rf"^[DIWEFAU], \[(?P<time>{_TIME})[ \t]+#(?P<thread>\d{{1,10}})\][ \t]+(?:\[[^\]\r\n]{{0,80}}\][ \t]+)?"
                     rf"(?P<level>{_LEVEL})[ \t]+--[ \t]+(?P<component>[^:\r\n]{{0,80}}):[ \t]*")
_STATUS_PIPE = re.compile(rf"^(?P<time>\d{{2}}:\d{{2}}:\d{{2}}[.,]\d{{1,9}})[ \t]+\|-(?P<level>{_LEVEL})[ \t]+in[ \t]+"
                          rf"(?P<component>[\w.$+/-]{{1,160}}(?:\[[^\]\r\n]{{0,80}}\])?)[ \t]+(?:-[ \t]+)?")
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_READERS = (_PYTHON, _BRACKET_ONLY, _LEVEL_FIRST, _LEVEL_COLON_ID, _PYTHON_TIMED, _COMPONENT_FIRST, _PROC_LEVEL,
            _BRACKET_TIME, _LETTER, _STATUS_PIPE)
_STAMPED = _READERS + (_LOWER_LEVEL, _LOWER_LEVEL_STRUCT, _JUL_FIRST, _PIPES, _ID_CODE_LEVEL, _THREAD_LEVEL)
_CONTEXT = re.compile(r"^\[(?P<thread>[^\[\]\r\n]{0,200})\](?:[ \t]+|(?=\[))")
_QUEUE = re.compile(r"^\[\[(?P<thread>[^\]\r\n]{1,300})\]\][ \t]+")
# An application server's [[STATE] thread name]: the thread is the name after its state.
_STATE_QUEUE = re.compile(r"^\[\[[A-Z][\w-]{0,30}\][ \t]*(?P<thread>[^\[\]\r\n]{1,300})\][ \t]+")
# An application server's angle-bracket log: [####]<time> <Level> <subsystem> [<host> <server> <thread> <<user>>] ... <message>.
_ANGLE = re.compile(
    r"^(?:####)?<(?P<time>[A-Z][a-z]{2} \d{1,2}, \d{4} [^<>\r\n]{4,40})> <(?P<level>[A-Z][a-z]{3,9})> "
    r"<(?P<component>[^<>\r\n]{1,80})> "
    r"(?:<[^<>\r\n]{0,120}> <[^<>\r\n]{0,120}> <(?P<thread>[^<>\r\n]{0,300})> <<(?P<user>[^<>\r\n]{0,120})>> )?"
)
_ANGLE_LEVELS = {"Alert": "CRITICAL", "Emergency": "CRITICAL"}
_BRACES = re.compile(r"^\{(?P<thread>[^}\r\n]{1,200})\}[ \t]+")
_LOGGER = re.compile(rf"^(?P<component>{_COMPONENT})(?:[ \t]+-[ \t]+|:[ \t]+)")
_QUEUE_LOGGER = re.compile(rf"^(?P<component>{_COMPONENT})(?:\[[^\[\]\s]{{0,80}}\])?[ \t]+")
_DETAIL = re.compile(
    r"(?<!\w)(?:(?P<user>user(?:name)?|uid|principal)|(?P<client_ip>client[_-]?ip|ip|remote_?address)|(?P<session>session(?:[_-]?id)?))"
    r"[ \t]*[=:][ \t]*(?:\"([^\"\r\n]+)\"|'([^'\r\n]+)'|([^\s,;<>\[\]\"']+))", re.I
)
_USER_UID = re.compile(r'\b(?:user[ \t]+)?uid[ \t]+"([^"\r\n]+)"', re.I)
_IP_ADDR_PHRASE = re.compile(r'\bIP[ \t]+address(?:[ \t]*=[ \t]*|[ \t]+)["\']?([0-9a-fA-F:.]{3,45})["\']?', re.I)
_URL = re.compile(r"https?://[^\s<>\"'\]\)]+", re.I)
# A tracing service's tab-separated rows: time, process (id), thread, area, category, event id, level, message,
# correlation id; its levels are named words, read by position only.
_TRACE_PROCESS = re.compile(r"\S.* \(0x[0-9A-Fa-f]+\)$")
_TRACE_LEVELS = {"critical": "CRITICAL", "unexpected": "ERROR", "monitorable": "WARNING", "high": "NOTICE",
                 "medium": "INFO", "verbose": "VERBOSE", "verboseex": "VERBOSE"}
# Multi-line audit records: a time line, then NAME:[length] 'value' lines; the length skips multi-line values.
_RECORD_TIME = re.compile(r"^[A-Z][a-z]{2} [A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d \d{4}(?: [+-]\d\d:\d\d)?$")
_RECORD_FIELD = re.compile(r"(?m)^([A-Z][A-Z $#_]{0,40}?)\s*:\[(\d{1,6})\] '")
_RECORD_HOST = re.compile(r"\(HOST=([^)\s]{1,255})\)", re.I)
# The same audit records as key="value" columns (an audit trail exported by a forwarder).
_TRAIL_PAIR = re.compile(r'\b([A-Z][A-Z_]{1,40})="([^"]*)"')
_ERROR = re.compile(r"(?<![\w.])([\w.]{0,160}(?:Exception|Error))(?=[:\s(]|$)")
_KV_START = re.compile(r"^\w[\w.-]*=")
# A timestamped forwarder supplies a host and program/category; a bare word followed by ':' is not a header.
_COLON_LEVEL = re.compile(rf"^(?:(?P<category>{_COMPONENT}(?:[ \t]+{_COMPONENT})?):[ \t]+)?"
                          rf"(?P<level>(?i:{_LEVEL})):[ \t]+(?P<message>\S.*)$")
_COLON_PREFIX = re.compile(rf"^(?P<time>{_TIME})[ \t]+[\w.-]{{1,255}}[ \t]+"
                           rf"(?P<program>{_COMPONENT})(?:\[\d{{1,10}}\])?:[ \t]+")


def _forwarded_header(raw):
    first = raw.lstrip().partition("\n")[0].rstrip("\r")
    if ": " not in first and ":\t" not in first:
        return None
    message, header = envelope(first)
    if header and all(header.get(k) for k in ("time", "host", "program")):
        time, program, pid = header["time"], header["program"], header.get("pid")
    elif prefix := _COLON_PREFIX.match(first):
        time, program, pid = prefix["time"], prefix["program"], None
        message = first[prefix.end():]
    else:
        return None
    if not (m := _COLON_LEVEL.match(message)):
        return None
    out = {"time": time, "level": m["level"], "component": m["category"] or program, "message": m["message"]}
    if pid:
        out["thread"] = pid
    return out


def _header(line):
    """Consume only level slots, never an arbitrary severity word in the message."""
    out = {}
    lead_host = ""
    stamp = _TIMESTAMP.match(line)
    if stamp:
        out.update(stamp.groupdict())
        line = line[stamp.end():]
    elif (hstamp := _HOST_BEFORE_TIME.match(line)) and hstamp["component"].upper() not in _LEVELS:
        lead_host = hstamp["component"]
        out["time"] = hstamp["time"]
        stamp = hstamp
        line = line[hstamp.end():]
    for reader in _STAMPED if stamp else _READERS:
        m = reader.match(line)
        if m:
            out.update(m.groupdict())
            rest = line[m.end():]
            if reader is _PROC_LEVEL and "(" in out["level"]:
                out["level"] = _CODES[out["level"][:2]]
            elif reader is _THREAD_LEVEL and (logger := _DOTTED.match(rest)):
                out["component"] = logger["component"]
                rest = rest[logger.end():]
            break
    else:
        # Bracketed or angle-bracketed timestamps (`<[time] [tid] [LEVEL] [component]`) after _BRACKET_TIME fails.
        if not stamp and (bstamp := _STAMP_BRACKET.match(line)):
            out.update(bstamp.groupdict())
            stamp = bstamp
            line = line[bstamp.end():]
            for reader in _STAMPED:
                m = reader.match(line)
                if m:
                    out.update(m.groupdict())
                    rest = line[m.end():]
                    if reader is _PROC_LEVEL and "(" in out["level"]:
                        out["level"] = _CODES[out["level"][:2]]
                    elif reader is _THREAD_LEVEL and (logger := _DOTTED.match(rest)):
                        out["component"] = logger["component"]
                        rest = rest[logger.end():]
                    break
            else:
                m = None
        else:
            m = None
        if m is None:
            # Java diagnostic context can precede the level, ending in a double-bracketed thread.
            prefix = line
            lead_comp = ""
            if stamp and not prefix.startswith("[") and (hm := _HOST_BEFORE_BRACKET.match(prefix)):
                lead_comp = hm["component"]
                prefix = prefix[hm.end():]
            elif not stamp and (tm := _TAG_PREFIX.match(prefix)):
                prefix = prefix[tm.end():]
            context = []
            for _ in range(5):
                if _BRACKET_ONLY.match(prefix):
                    break
                mc = _CONTEXT.match(prefix)
                if not mc:
                    break
                cv = mc["thread"].strip()
                if cv and "time" not in out and _TIMESTAMP.fullmatch(cv + " "):
                    out["time"] = cv
                else:
                    context.append(mc["thread"])
                prefix = prefix[mc.end():]
            state_queue = _STATE_QUEUE.match(prefix)
            queue = _QUEUE.match(prefix) or state_queue
            if queue:
                prefix = prefix[queue.end():]
            m = (_LEVEL_FIRST.match(prefix) or _BRACKET_ONLY.match(prefix) or _JUL_FIRST.match(prefix)) if (queue or context or lead_comp) else None
            if m:
                out.update(m.groupdict())
                rest = prefix[m.end():]
            elif stamp and state_queue and "queue:" in state_queue["thread"].lower() and prefix.strip():
                # Timestamped application-server thread-pool queue header (`[[ACTIVE] ... queue: '...'] msg`) with no level column.
                out["level"] = "INFO"
                rest = prefix
            else:
                return {}
            out["thread"] = next((v.strip() for v in context if v.strip() and "@" not in v), queue["thread"] if queue else "")
            if user := next((v.strip() for v in context if "@" in v), ""):
                out["user"] = user
            if lead_comp:
                out["component"] = lead_comp
            if queue and "component" not in out and (logger := _LOGGER.match(rest) or _QUEUE_LOGGER.match(rest)):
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
    if "component" not in out:
        if logger := _LOGGER.match(rest) or _DOTTED.match(rest):
            out["component"] = logger["component"]
            rest = rest[logger.end():]
        elif ((bcomp := _BRACKET_COMP.match(rest) or _BRACE_COMP.match(rest))
              and (comp := bcomp["component"].strip())
              and (rest[bcomp.end():].strip() or " " not in comp)):
            out["component"] = comp
            rest = rest[bcomp.end():]
        elif lead_host:
            out["component"] = lead_host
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
    signature = (
        '(?i)(?:\\[\\s*(?:TRACE|DEBUG|INFO|INFORMATION|NOTICE|WARN|WARNING|ERROR|SEVERE|FATAL|CRITICAL|VERBOSE)\\s*\\]|\\|\\s*(?:TRACE|DEBUG|INFO|INFORMATION|NOTICE|WARN|WARNING|ERROR|SEVERE|FATAL|CRITICAL|VERBOSE)\\s*\\||<(?:TRACE|DEBUG|INFO|INFORMATION|NOTICE|WARN|WARNING|ERROR|SEVERE|FATAL|CRITICAL|VERBOSE)>)',
        '(?i)(?:(?:^|\\n)\\s*|\\d{2}:\\d{2}:\\d{2}[^\\r\\n"\']{0,60}[\\s|\\[<,:])(?:TRACE|DEBUG|INFO|INFORMATION|NOTICE|WARN|WARNING|ERROR|SEVERE|FATAL|CRITICAL|VERBOSE)(?:[\\s|\\]>:,]|$)',
        '(?i)\\b(?:lvl|level(?:_?name)?|log_?level|severity(?:_?text)?|log\\.(?:level|severity))\\s*[=:]\\s*["\']?(?:TRACE|DEBUG|INFO|INFORMATION|NOTICE|WARN|WARNING|ERROR|SEVERE|FATAL|CRITICAL|VERBOSE)(?:[1-4])?\\b',
        '\\[(?:VRB|DBG|INF|WRN|ERR|FTL)\\]',
        '\\b(?:FINE|FINER|FINEST|CONFIG)\\b\\s+\\[',
        '\\b(?:Db|In|No|Wa|Er|Cr|Al|Em)\\(\\d+\\)',
        '(?i)[\\"\'](?:lvl|level(?:_?name)?|log_?level|@l|severity(?:_?text|_?number)?|error_severity|log\\.(?:level|severity))[\\"\']\\s*:',
        '\\"event\\"\\s*:\\s*\\{[^}]*\\"action\\"\\s*:\\s*\\"[A-Za-z][\\w.-]*\\"',
        '[\\"\']class_uid[\\"\']\\s*:\\s*\\d.*[\\"\']operation[\\"\']\\s*:|[\\"\']operation[\\"\']\\s*:.*[\\"\']class_uid[\\"\']\\s*:\\s*\\d',
        '[\\"\']eventName[\\"\']\\s*:.*[\\"\']eventSource[\\"\']\\s*:|[\\"\']eventSource[\\"\']\\s*:.*[\\"\']eventName[\\"\']\\s*:',
        '[\\"\']CreationTime[\\"\']\\s*:.*[\\"\']Operation[\\"\']\\s*:|[\\"\']Operation[\\"\']\\s*:.*[\\"\']CreationTime[\\"\']\\s*:',
        '\\bACTION\\s*:\\s*\\[\\d+\\]|\\bACTION_NAME=|\\bOPERATION_TYPE=\\"',
        '\\[\\[(?:ACTIVE|STANDBY|STUCK|HOGGING)\\]\\s+[^\\]]*queue:',
        '\\]\\s+action\\s+\\"[^\\"]+\\".*\\bIP=',
        '[\\"\']type[\\"\']\\s*:\\s*[\\"\'](?:request|response)[\\"\']',
        '\\t(?:Medium|High|Unexpected|Monitorable|Verbose|VerboseEx|Critical)\\s*\\t',
        '\\btablename=\\"[^\\"]+\\".*\\bfieldname=\\"|\\bfieldname=\\"[^\\"]+\\".*\\btablename=\\"',
        # a file access or sign-in audit: an event word and a peer address, either order
        '(?i)\\w*(?:event|operation|action|category)(?:_?type|_?name)?\\"\\s*:\\s*\\"[A-Za-z][\\w.-]*\\".*\\"\\w*(?:client|remote|source|src)\\w*\\"\\s*:\\s*\\"[0-9a-f:]',
        '(?i)\\"\\w*(?:client|remote|source|src)\\w*\\"\\s*:\\s*\\"[0-9a-f:].*\\w*(?:event|operation|action|category)(?:_?type|_?name)?\\"\\s*:\\s*\\"[A-Za-z]',
    )
    version = 25                # Explicit ECS/OTel/logfmt aliases, Pino/OTel numeric levels, container message envelopes, ECS app audit JSON
    explicit_json_paths = True
    fields = ("time", "level", "thread", "component", "message", "user", "client_ip", "url", "session", "error",
              "action", "object", "outcome", "event", "external_session", "audit_phase", "request_id", "auth_method",
              "lease_id", "accessor", "role", "target_account", "store_path", "audit_time",
              "actor_kind", "invoking_service", "mfa", "resource_type", "resource_id", "region", "account", "tenant",
              "user_agent", "grantee", "old_role", "new_role", "granted_permission")
    identity_fields = ("user", "client_ip")
    aliases = {
        "time": ("time", "timestamp", "@timestamp", "@t", "msg@time", "event@timestamp", "ts", "timestamp_iso",
                 "datetime", "timeUnixNano", "observedTimeUnixNano"),
        "level": ("level", "level_name", "levelname", "lvl", "log_level", "logLevel", "severity", "severityText",
                  "severity_text", "severityNumber", "severity_number", "error_severity", "log.level",
                  "log.severity", "@l", "msg@level", "event@level"),
        "thread": ("thread", "thread_id", "threadid", "thread_name", "threadname", "msg@pid", "event@thread", "pid"),
        "component": ("logger", "logger_name", "loggername", "component", "sourcecontext", "log.logger",
                      "event@logger", "service.name", "resource.service.name", "service", "app", "app_name",
                      "application", "caller", "module", "subsystem", "caller_id", "meta.caller_id",
                      "content.ruleName", "ruleName", "engine", "dbname", "application_name", "channel", "name"),
        "message": ("message", "msg", "@m", "renderedmessage", "formattedmessage", "msg.txt", "log.message",
                    "body", "text", "summary", "operation_name", "query_string", "content.output", "description",
                    "event"),
        "user": ("user", "username", "user_name", "user.name", "user.email", "actor.user.name", "actor.name",
                 "principal", "user_id", "userid", "useridentifier", "mdc.useridentifier",
                 "content.fields.user.name", "content.fields.ka.user.name",
                 "content.fields.user.loginname", "context.user", "meta.user"),
        "client_ip": ("ip", "client_ip", "clientip", "client.ip", "remote_addr", "remoteaddr", "remote_address",
                      "client.address", "source.ip", "source_ip", "src_ip", "peer.ip",
                      "remote_ip", "remote_host", "RemoteIpAddress", "env.RemoteAddr", "meta.remote_ip"),
        "url": ("url", "url.original", "request_uri", "context.request_uri"),
        "session": ("session", "session_id", "sessionid", "session.id"),
        # the identity provider's own session reference (the same pipeline's authenticationContext.externalSessionId):
        # its own field, so a generic session key beside it never stands for it, whatever the key order
        "external_session": ("authenticationContext.externalSessionId",),
        "error": ("exception", "exception.type", "error", "error.type", "error.message", "err", "err.message", "@x"),
        "object": ("content.fields.proc.cmdline", "content.fields.fd.name", "content.fields.ka.target.name"),
        # the record's own result word (elastic/integrations 3b8ed43, identity-provider system pipeline: outcome.result)
        "outcome": ("outcome.result",),
        # the record's own structured event type (the same pipeline's eventType), whatever other key names an action
        "event": ("eventType",),
    }
    text_labels = frozenset({"log header", "message context", "exception class", "trace row", "audit record"})

    def text_fields(self, raw, fmt):
        if fmt == "json":
            yield from _json_audit(raw)
            return
        if fmt == "xml" or raw.startswith("####<"):
            if m := _ANGLE.match(raw):
                level = m["level"]
                for k, v in (("time", m["time"]), ("level", _ANGLE_LEVELS.get(level, level)),
                             ("component", m["component"]), ("thread", m["thread"] or ""), ("user", m["user"] or ""),
                             ("message", raw[m.end():].partition("\n")[0])):
                    if v:
                        yield "log header", k, v
            return
        if fmt in ("text", "syslog", "kv", "csv"):
            if fmt == "kv" and 'ACTION_NAME="' in raw and (trail := _audit_trail(raw)):
                yield from trail
                return
            if fmt == "kv" and 'OPERATION_TYPE="' in raw and (op := _op_audit(raw)):
                yield from op
                return
            if fmt == "kv" and 'tablename="' in raw and 'fieldname="' in raw and (change := _record_change(raw)):
                yield from change
                return
            first = raw.lstrip().partition("\n")[0].rstrip("\r")
            if ":[" in raw and "\n" in raw and (record := _record(raw)):
                yield from record
                return
            if first.count("\t") >= 7 and (trace := _trace(first)):
                yield from trace
                return
            if "\x1b[" in first:
                first = _ANSI.sub("", first)
            hdr = _header(first)
            if hdr:
                for k, v in hdr.items():
                    yield "log header", k, v
                return
            if first.count(";") >= 2 and (semi := _semi_audit(first)):
                yield from semi
                return
            if 'action "' in first and (act := _action_audit(first)):
                yield from act

    def _norm_level(self, raw_val: str, key: str, src: dict, has_envelope: bool, raw_keys: frozenset = frozenset()) -> str:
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

    def parse(self, raw, fmt, pairs, *, decode=True):
        payload, pfmt, ppairs, envelope_head = unwrap(raw, fmt, pairs)
        if pfmt == "json" and (audit := _json_record_change(payload)):
            return audit, dict.fromkeys(audit, "text: audit record"), ()
        if pfmt == "json" and (cloud := _cloud_saas_audit(payload)):
            return dict(cloud), dict.fromkeys(cloud, "text: audit record"), ()
        f, src, unmapped = super().parse(raw, fmt, pairs)
        if src.get("action") == "text: audit record":      # an audit record has no level; its action says what
            f.pop("level", None)
            src.pop("level", None)
            payload, pfmt, _, _ = unwrap(raw, fmt, pairs)
            # The record's own reading, never a key inside its request or response data or a "/" user column.
            own = (_json_audit(payload) if pfmt == "json"
                   else (_audit_trail(payload) or _op_audit(payload) or _action_audit(payload.lstrip().partition("\n")[0].rstrip("\r"))) if pfmt == "kv"
                   else ())
            for _, k, v in own:
                f[k], src[k] = v, "text: audit record"
            for k in ("user", "client_ip") if pfmt == "json" else ():   # who and from where: the record's reading
                if src.get(k) not in (None, "text: audit record"):
                    f.pop(k)
                    src.pop(k)
            return f, src, unmapped
        if '"class_uid"' in raw and '"severity_id"' in raw:
            # a finding in the OCSF schema: its severity id as the level, its class as the component and its
            # title as the message when it has none (shapes report 2026-12-11: read by no family)
            d = dict(unwrap(raw, fmt, pairs)[2])
            if sev := _OCSF_SEVERITY.get(str(d.get("severity_id"))):
                f["level"], src["level"] = sev, "severity_id"
                for canon, key in (("component", "class_name"), ("message", "finding_info.title")):
                    if not f.get(canon) and d.get(key):
                        f[canon], src[canon] = str(d[key]), key
        header = _forwarded_header(raw)
        if header is None and decode:
            for decoded in decoded_records(raw):
                if audit := _json_record_change(decoded):
                    return audit, dict.fromkeys(audit, "text: audit record"), ()
                if (header := _forwarded_header(decoded)) is not None:
                    raw = decoded
                    break
                if _KV_START.match(decoded.lstrip()) and detect_format(decoded) == "kv":
                    parsed = self.parse(decoded, "kv", shape_fields(decoded, "kv"), decode=False)
                    if self.recognised(parsed[0]):
                        return parsed
        if header is not None:
            # The payload is a message, not a second set of header columns.
            f, src, unmapped = header, dict.fromkeys(header, "text: log header"), ()
        elif "level" not in f:
            return f, src, unmapped
        lsrc = src.get("level", "")
        has_envelope = bool(envelope_head and envelope_head.get("program"))
        raw_keys = frozenset(k.lower().split(".", 1)[0] for k, _ in ppairs) if ppairs else frozenset()
        level = self._norm_level(f["level"], lsrc, src, has_envelope, raw_keys)
        if not level or ("." in lsrc and not lsrc.startswith("text: ")):
            if ppairs:
                best = None
                for i, canon, k in self._plan(ppairs, pfmt)[0]:
                    if canon != "level":
                        continue
                    v = clean(ppairs[i][1])
                    if v.lower() in SKIP:
                        continue
                    cand = self._norm_level(v, k, src, has_envelope, raw_keys)
                    if not cand:
                        continue
                    if "." not in k:
                        best = (cand, k)
                        break
                    if best is None:
                        best = (cand, k)
                if best is not None and (not level or "." not in best[1]):
                    level, src["level"] = best
        if not level:
            f.pop("level", None)
            src.pop("level", None)
            return f, src, unmapped
        f["level"] = level
        for ck in ("user", "client_ip", "session"):
            if ck in f and f[ck].endswith((",", ";")):
                f[ck] = f[ck].rstrip(",;")
        message = f.get("message", "")
        for m in _DETAIL.finditer(message):
            canon = "user" if m["user"] else "client_ip" if m["client_ip"] else "session"
            v = clean(m[4] or m[5] or m[6])
            if canon not in f and v.lower() not in SKIP:
                f[canon], src[canon] = v, "text: message context"
        if "user" not in f and '"' in message and (m := _USER_UID.search(message)):
            if (v := clean(m[1])).lower() not in SKIP:
                f["user"], src["user"] = v, "text: message context"
        if "client_ip" not in f and "address" in message.lower() and (m := _IP_ADDR_PHRASE.search(message)):
            try:
                f["client_ip"], src["client_ip"] = str(ip_address(m[1])), "text: message context"
            except ValueError:
                pass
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
        if f.get("action"):                                 # only audit records give an action
            return bool(f.get("user") or f.get("client_ip"))
        return f.get("level", "").upper() in _LEVELS and any(f.get(k) for k in ("component", "thread", "message"))

    def event_type(self, f):
        return f.get("action") or f.get("level")

    def facts(self, f):
        out = str(f.get("outcome") or "").lower()
        if out and out not in ("success", "succeeded", "ok", "allow", "allowed"):
            return []
        action = f.get("action")
        if not (action and f.get("user") and f.get("client_ip") and not f.get("error")):
            return []
        # Cloud and SaaS audit records emit logged-on-as only for operations with logon semantics (A2 #101).
        if "outcome" in f and not f.get("audit_phase") and not _is_logon_action(action):
            return []
        return [("ip", f["client_ip"], "logged-on-as", "account", f["user"])]


def _trace(line):
    cols = [c.strip() for c in line.split("\t")]
    if len(cols) < 8 or not _TRACE_PROCESS.match(cols[1]):
        return None
    level = _TRACE_LEVELS.get(cols[6].lower())
    if level is None:
        return None
    return [("trace row", k, v) for k, v in (("time", cols[0]), ("thread", cols[2]), ("component", cols[3]),
                                             ("level", level), ("message", cols[7])) if v]


def _record(raw):
    when, _, rest = raw.lstrip().partition("\n")
    if not _RECORD_TIME.match(when.strip()):
        return None
    out, pos = {}, 0
    while (m := _RECORD_FIELD.search(rest, pos)) is not None:
        end = m.end() + int(m[2])
        if end >= len(rest) or rest[end:end + 1] != "'":
            nxt = _RECORD_FIELD.search(rest, m.end())
            close = rest.rfind("'", m.end(), nxt.start() if nxt else len(rest))
            if close != -1:
                end = close
        out.setdefault(m[1].strip(), rest[m.end():end])
        pos = end
    action = out.get("ACTION", "").strip()
    if not action:
        return None
    db_user, client = out.get("DATABASE USER", "").strip(), out.get("CLIENT USER", "").strip()
    priv = out.get("PRIVILEGE", "").strip()
    user = client if db_user in ("", "/") else db_user
    if not user and db_user == "/":
        user = priv if (priv and priv.upper() != "NONE") else "/"
    host = _RECORD_HOST.search(out.get("CLIENT ADDRESS", ""))
    status = out.get("STATUS", "").strip()
    return [("audit record", k, v) for k, v in (
        ("time", when.strip()), ("action", action), ("user", user),
        ("client_ip", host[1] if host else ""), ("session", out.get("SESSIONID", "").strip()),
        ("error", f"status {status}" if status not in ("", "0") else ""))
        if v]


@lru_cache(maxsize=8)
def _audit_trail(raw):
    cols = {}
    for k, v in _TRAIL_PAIR.findall(raw):
        cols.setdefault(k, v.strip())
    action, db_user, os_user = cols.get("ACTION_NAME", ""), cols.get("USERNAME", ""), cols.get("OS_USERNAME", "")
    user = os_user if db_user in ("", "/") else db_user
    if not action or not user:
        return ()
    host = _RECORD_HOST.search(cols.get("COMMENT_TEXT", ""))
    code = cols.get("RETURNCODE", "")
    return tuple(("audit record", k, v) for k, v in (
        ("time", cols.get("PRECISE_TIMESTAMP", "")), ("action", action), ("user", user),
        ("client_ip", host[1] if host else ""), ("session", cols.get("SESSIONID", "")),
        ("error", f"status {code}" if code not in ("", "0") else "")) if v)


_OP_PAIR = re.compile(r'\b(OPERATION_TYPE|OPERATION_USER|OPERATION_TIMESTAMP|TABLE_ALIAS|TABLE_NAME|RECORD_KEY)="([^"]*)"')
_ACTION_AUDIT_RE = re.compile(
    rf"^(?P<time>{_TIME})[ \t]+(?:\[[^\]\r\n]{{0,120}}\][ \t]+){{1,3}}action[ \t]+\"(?P<action>[^\"\r\n]{{1,200}})\""
)
_IP_KV = re.compile(r"(?<!\w)IP[ \t]*=[ \t]*([0-9a-fA-F:.]{3,45})\b")
_CAUSE_ERR = re.compile(r'\bcause[ \t]*=[ \t]*"([^"\r\n]+)"', re.I)
_SEMI_AUDIT_RE = re.compile(
    rf"^(?P<time>{_TIME})[ \t]+"
    r"(?:(?P<client_ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{3,39})[ \t]+)?"
    r"(?:(?P<url>/\S+)[ \t]+)?"
    r"(?P<user>[^\s;\[\]]{1,80})[ \t]+"
    r"(?P<component>[^;\r\n]{1,80});(?P<action>[^;\r\n]{1,80});(?P<message>.*)$"
)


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
def _action_audit(line):
    """Timestamped bracket-tagged action audit row: `<time> [ctx] [TAG] action "<action>", ..., user uid "<u", IP=<ip>`."""
    m = _ACTION_AUDIT_RE.match(line)
    if not m:
        return ()
    rest = line[m.end():]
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
    action = m["action"].strip()
    err = ""
    if cm := _CAUSE_ERR.search(rest):
        err = cm[1].strip()
    elif _FAILED.search(action):
        err = action
    return tuple(("audit record", k, v) for k, v in (
        ("time", m["time"]), ("action", action), ("user", user), ("client_ip", ip),
        ("error", err), ("message", rest.lstrip(", \t"))) if v)


_CHANGE_PAIR = re.compile(r'(?<![\w.])(tablename|fieldname|user)="([^"]*)"')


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


_UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", re.I)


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


def _json_audit(raw):
    if ('"request"' in raw and '"type"' in raw or '"original"' in raw) and (got := _api_audit(raw)):
        return got
    if cloud := _cloud_saas_audit(raw):
        return tuple(("audit record", k, v) for k, v in cloud.items())
    if "\\\\" in raw and (got := _file_audit(raw)):         # a JSON-escaped backslash: maybe a Windows path
        return got
    if '"event"' in raw and '"action"' in raw and (got := _ecs_app_audit(raw)):
        return got
    if _ADDR_HINT.search(raw):
        return _sign_in(raw)
    return ()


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


_WIN_PATH = re.compile(r"(?:[A-Za-z]:\\|\\\\[^\\\s]+\\)")
_EVENT_KEY = re.compile(r"(?:event|operation|action)(?:_?type|_?name)?$", re.I)
_EVENT_WORD = re.compile(r"[A-Za-z][\w.-]{0,80}")
_ACCOUNT_KEY = re.compile(r"sid|user|account", re.I)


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


_ADDR_HINT = re.compile(r'(?i)"\w*(?:remote|client|source|src)\w*"\s*:\s*"[0-9a-f:.]{3,}"')
_SIGN_IN_EVENT = re.compile(r"(?:event|operation|action|category)(?:_?type|_?name)?$", re.I)
_PEER_KEY = re.compile(r"remote|client|source|src", re.I)
_USER_KEYS = (re.compile(r"user(?!_?agent)", re.I), re.compile(r"e-?mail", re.I),
              re.compile(r"(?:login|account)(?:_?name)?$", re.I), re.compile(r"^uid$", re.I))   # not a login request id
_DESCRIPTION_KEY = re.compile(r"description|message$|details?$|reason$", re.I)   # not a message id
_FAILED = re.compile(r"fail|denied|invalid|reject|locked|error", re.I)
_GRANT = re.compile(r"(?:^|[._-])(?:grant|assign)(?:ed|ment)?(?:$|[._-])", re.I)
_ROLE_KEYS = ("role", "role_name", "group", "group_name")
_GRANTEE_KEYS = ("target_account", "target_user", "grantee", "member")


@lru_cache(maxsize=8)
def _sign_in(raw):
    """A sign-in or account service's audit as one flat JSON record, whatever its key names: the event word (a key
    ending in event, operation, action or category), the peer address (an address under a remote, client or source
    key, so not a proxy's), the user (a user key that is not a user agent, else an e-mail, else a login or account
    name, else a uid), the description and the URL. Read only with the event, the address and the user or a
    description (an attempt before anyone typed a name is still a sign-in record). A failure word in the event or the description is the error, so a failed attempt is not taken as a log-on."""
    try:
        ev = json.loads(raw)
    except ValueError:
        return ()
    if not isinstance(ev, dict):
        return ()
    got, users = {}, defaultdict(list)
    # an authoritative eventType decides the action: a generic action-like key never overrides it, whatever its place
    if isinstance(et := ev.get("eventType"), str) and _EVENT_WORD.fullmatch(et.strip()):
        got["action"] = et.strip()
    for k, v in ev.items():
        if not isinstance(v, str) or not v.strip() or v.strip().lower() in SKIP:
            continue
        if "action" not in got and _SIGN_IN_EVENT.search(k) and _EVENT_WORD.fullmatch(v):
            got["action"] = v
        elif "client_ip" not in got and _PEER_KEY.search(k):
            try:
                ip_address(v)
            except ValueError:
                continue
            got["client_ip"] = v
        elif "message" not in got and _DESCRIPTION_KEY.search(k):
            got["message"] = v
        elif "url" not in got and k.lower().endswith("url"):
            got["url"] = v
        else:
            for rank, rx in enumerate(_USER_KEYS):
                if rx.search(k):
                    users[rank].append((k, v))
                    break
    # a grant's actor is never its grantee: the grantee's own keys do not name who granted
    grant = "action" in got and bool(_GRANT.search(got["action"]))
    mine = {k.lower() for k in _GRANTEE_KEYS} if grant else set()
    for rank in sorted(users):
        if (v := next((v for k, v in users[rank] if k.lower() not in mine), None)) is not None:
            got["user"] = v
            break
    # a role or group grant names the role and the account it went to under its own keys (ocsf-schema 8f2d17b
    # events/iam/role_management.json, Assign Roles; group_management.json, Add User): read only for a grant event
    if grant:
        for canon, keys in (("role", _ROLE_KEYS), ("target_account", _GRANTEE_KEYS)):
            if (v := next((ev[k].strip() for k in keys if isinstance(ev.get(k), str) and ev[k].strip()
                           and ev[k].strip().lower() not in SKIP), None)) is not None:
                got[canon] = v
    # a grant is read by its role and grantee even with no actor logged (its actor is then unknown)
    if not ("action" in got and "client_ip" in got
            and ("user" in got or "message" in got or grant and "role" in got and "target_account" in got)):
        return ()
    for k in ("action", "message"):
        if k in got and _FAILED.search(got[k]):
            got["error"] = got[k]
            break
    return tuple(("audit record", k, v) for k, v in got.items())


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


_OUTCOME_WORDS = {
    "success": "success", "succeeded": "success", "ok": "success", "allow": "success", "allowed": "success",
    "true": "success",
    "failure": "failure", "failed": "failure", "fail": "failure", "denied": "failure", "deny": "failure",
    "error": "failure", "false": "failure",
    "partial": "partial", "partiallysucceeded": "partial", "partialsuccess": "partial",
    "unknown": "unknown", "other": "unknown",
}
# Short positive authentication operation semantics (#101): explicit sign-in/logon/authenticate operations only,
# never embedded substrings inside read/list operations such as ListUserLoginEvents.
_LOGON_OP_EXACT = re.compile(
    r"^(?:(?:console|user|account|admin|sso|federated|interactive|portal|app|web|session|mfa)?)"
    r"(?:log(?:in|on|gedin)|sign(?:in|on)|authenticate|authentication)$",
    re.I,
)


def _is_logon_action(action: str | None) -> bool:
    compact = re.sub(r"[^a-z0-9]+", "", (action or "").strip().lower())
    return bool(compact) and bool(_LOGON_OP_EXACT.fullmatch(compact))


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


_OCSF_CLOUD_CLASSES = frozenset({6003, 3001, 3004, 3005, 3006})


def _cloud_api_obj(ev: dict) -> dict:
    """API activity records of a cloud control plane's audit trail in the OCSF schema: operation, service, actor,
    session/MFA, request ID, resource, region/account/tenant, validated source IP, user agent, error and outcome."""
    if ev.get("class_uid") not in _OCSF_CLOUD_CLASSES:
        return {}
    api = _obj(ev.get("api"))
    op = _str_val(api.get("operation"))
    if not op:
        return {}
    actor = _obj(ev.get("actor"))
    user = _obj(actor.get("user"))
    sess = _obj(actor.get("session"))
    resp = _obj(api.get("response"))
    resp_data = _obj(resp.get("data"))
    cloud = _obj(ev.get("cloud"))
    res_list = ev.get("resources")
    res0 = _obj(res_list[0]) if isinstance(res_list, list) and res_list else {}
    err = _str_val(resp.get("error"))
    outcome = _resolve_outcome(err, ev.get("status_id"), ev.get("status"), resp_data.get("result"), resp_data.get("status"))
    return _keep_audit((
        ("action", op),
        ("component", _obj(api.get("service")).get("name")),
        ("user", _str_val(user.get("name")) or _str_val(user.get("uid"))),
        ("actor_kind", user.get("type")),
        ("invoking_service", actor.get("invoked_by")),
        ("session", sess.get("uid")),
        ("mfa", _bool_val(sess.get("is_mfa"))),
        ("client_ip", _valid_ip(_obj(ev.get("src_endpoint")).get("ip"))),
        ("user_agent", _obj(ev.get("http_request")).get("user_agent")),
        ("request_id", _obj(api.get("request")).get("uid")),
        ("error", err),
        ("outcome", outcome),
        ("time", ev.get("time_dt")),
        ("region", _str_val(cloud.get("region")) or _str_val(ev.get("region"))),
        ("account", _str_val(_obj(cloud.get("account")).get("uid")) or _str_val(_obj(cloud.get("account")).get("name"))),
        ("tenant", _str_val(_obj(cloud.get("org")).get("uid")) or _str_val(_obj(cloud.get("org")).get("name"))),
        ("resource_type", res0.get("type")),
        ("resource_id", _str_val(res0.get("uid")) or _str_val(res0.get("name"))),
    ))


def _native_cloud_obj(ev: dict) -> dict:
    """Native control-plane JSON audit record (eventName + eventSource + eventTime/userIdentity)."""
    op = _str_val(ev.get("eventName"))
    svc = _str_val(ev.get("eventSource"))
    if not (op and svc and ("eventTime" in ev or isinstance(ev.get("userIdentity"), dict))):
        return {}
    uid = _obj(ev.get("userIdentity"))
    sctx = _obj(uid.get("sessionContext"))
    issuer = _obj(sctx.get("sessionIssuer"))
    attrs = _obj(sctx.get("attributes"))
    resp = _obj(ev.get("responseElements"))
    reqp = _obj(ev.get("requestParameters"))
    res_list = ev.get("resources")
    res0 = (_obj(res_list[0]) if isinstance(res_list, list) and res_list
            else _obj(reqp.get("resource")) or _obj(resp.get("resource")))
    err = _str_val(ev.get("errorCode")) or _str_val(ev.get("errorMessage"))
    outcome = _resolve_outcome(err, resp.get("result"), resp.get("status"), resp.get("outcome"), resp.get(op))
    user = (_str_val(uid.get("userName"))
            or _str_val(sctx.get("sourceIdentity"))
            or _str_val(issuer.get("userName"))
            or _str_val(uid.get("principalId")))
    return _keep_audit((
        ("action", op),
        ("component", svc),
        ("time", ev.get("eventTime")),
        ("user", user),
        ("actor_kind", uid.get("type")),
        ("invoking_service", uid.get("invokedBy")),
        ("mfa", _bool_val(attrs.get("mfaAuthenticated"))),
        ("client_ip", _valid_ip(ev.get("sourceIPAddress"))),
        ("user_agent", ev.get("userAgent")),
        ("request_id", _str_val(ev.get("requestID")) or _str_val(ev.get("eventID"))),
        ("region", ev.get("region")),
        ("account", _str_val(ev.get("recipientAccountId")) or _str_val(uid.get("accountId"))),
        ("error", err),
        ("outcome", outcome),
        ("resource_type", res0.get("type")),
        ("resource_id", _str_val(res0.get("id")) or _str_val(res0.get("uid")) or _str_val(res0.get("ARN")) or _str_val(res0.get("name"))),
    ))


def _saas_audit_obj(ev: dict) -> dict:
    """SaaS admin/activity JSON audit record (CreationTime + Operation + Workload/OrganizationId)."""
    when = _str_val(ev.get("CreationTime"))
    op = _str_val(ev.get("Operation"))
    workload = _str_val(ev.get("Workload"))
    tenant = _str_val(ev.get("OrganizationId"))
    if not (when and op and (workload or tenant)):
        return {}
    user = _str_val(ev.get("UserId"))
    if not user and isinstance(ev.get("Actor"), list):
        user = next((u for a in ev["Actor"] if isinstance(a, dict) and (u := _str_val(a.get("ID")))), None)
    ip = (_valid_ip(ev.get("SourceAddress"))
          or _valid_ip(ev.get("ClientIP"))
          or _valid_ip(ev.get("ClientIPAddress")))
    grantee = _str_val(ev.get("TargetUserOrGroupName"))
    if not grantee and isinstance(ev.get("Target"), list):
        grantee = next((t for item in ev["Target"] if isinstance(item, dict) and (t := _str_val(item.get("ID")))), None)
    old_role = new_role = granted_perm = None
    if isinstance(ev.get("ModifiedProperties"), list):
        for prop in ev["ModifiedProperties"]:
            if not isinstance(prop, dict):
                continue
            pname = (_str_val(prop.get("Name")) or "").lower()
            if pname == "role" or pname.endswith(".role"):
                old_role = old_role or _str_val(prop.get("OldValue"))
                new_role = new_role or _str_val(prop.get("NewValue"))
            elif "permission" in pname or "scope" in pname or "consent" in pname:
                granted_perm = granted_perm or _str_val(prop.get("NewValue"))
    return _keep_audit((
        ("action", op),
        ("time", when),
        ("component", workload),
        ("user", user),
        ("client_ip", ip),
        ("resource_id", ev.get("ObjectId")),
        ("tenant", tenant),
        ("request_id", ev.get("Id")),
        ("outcome", _resolve_outcome(None, ev.get("ResultStatus"))),
        ("grantee", grantee),
        ("old_role", old_role),
        ("new_role", new_role),
        ("granted_permission", granted_perm),
    ))


@lru_cache(maxsize=8)
def _cloud_saas_audit(raw: str) -> dict:
    """Read normalized OCSF API activity, native control-plane audit, Records batch (first child alone, never wrapper
    or sibling fields), or SaaS admin audit JSON."""
    has_batch = '"Records"' in raw
    has_ocsf = '"class_uid"' in raw and '"operation"' in raw
    has_native = '"eventName"' in raw and '"eventSource"' in raw
    has_saas = '"CreationTime"' in raw and '"Operation"' in raw
    if not (has_batch or has_ocsf or has_native or has_saas):
        return {}
    try:
        ev = json.loads(raw)
    except (ValueError, RecursionError):
        return {}
    if not isinstance(ev, dict):
        return {}
    if has_batch and isinstance(ev.get("Records"), list):
        first = {}
        for child in ev["Records"]:
            if isinstance(child, dict):
                got = _cloud_api_obj(child) or _native_cloud_obj(child) or _saas_audit_obj(child)
                if got:
                    if got.get("user") or got.get("client_ip"):
                        return got
                    first = first or got
        return first
    if has_ocsf and (got := _cloud_api_obj(ev)):
        return got
    if has_native and (got := _native_cloud_obj(ev)):
        return got
    if has_saas and (got := _saas_audit_obj(ev)):
        return got
    return {}


def _audit_shape(ev):
    req = ev.get("request")
    return (ev.get("type") in ("request", "response") and isinstance(req, dict) and isinstance(req.get("operation"), str)
            and bool(req["operation"]))


@lru_cache(maxsize=8)
def _api_audit(raw):
    """Request and response records of an API audit device (elastic/integrations 3b8ed43, the secrets-store audit
    pipeline: request.id as the event id, request.operation as the action, remote_address as the source, an error as
    a failure): type as the phase, auth.display_name, request.id, operation, path and remote_address, error. The
    outcome is a failure with an error and a success for a response without one; a request alone has none (it says
    nothing of how it ended). The sign-in method is the mount type of a login request (a path under auth/), never of
    another mount. The lease id and the token's accessor are references (an accessor is not the token): the module
    keeps them masked. A record collected whole into a wrapper's event.original is read from that text alone: the
    wrapper's own keys never stand for it, even when they look like an audit record, and a wrapper whose inner text
    is not one is not read at all. The store's request path is given apart from the URL (a request URI is the
    transport's, not the secret's path)."""
    try:
        ev = json.loads(raw)
    except ValueError:
        return ()
    if not isinstance(ev, dict):
        return ()
    wrapped = "original" in _obj(ev.get("event"))
    if wrapped:
        inner = ev["event"]["original"]
        try:
            ev = json.loads(inner) if isinstance(inner, str) and inner.lstrip().startswith("{") else None
        except (ValueError, RecursionError):
            return ()
    if not isinstance(ev, dict) or not _audit_shape(ev):
        return ()
    req, auth, resp = ev["request"], _obj(ev.get("auth")), _obj(ev.get("response"))
    error, phase, path = ev.get("error"), ev["type"], req.get("path")
    failed = isinstance(error, str) and bool(error.strip())
    login = isinstance(path, str) and path.startswith("auth/")
    return tuple(("audit record", k, v) for k, v in (
        ("action", req.get("operation")), ("user", auth.get("display_name")), ("client_ip", req.get("remote_address")),
        ("url", req.get("request_uri") or path), ("store_path", path), ("error", error), ("audit_phase", phase),
        ("request_id", req.get("id")),
        ("outcome", "failure" if failed else "success" if phase == "response" else None),
        ("auth_method", req.get("mount_type") if login else None),
        ("lease_id", _obj(resp.get("secret")).get("lease_id") or _obj(req.get("data")).get("lease_id")),
        ("accessor", auth.get("accessor") or _obj(resp.get("auth")).get("accessor")),
        ("time", ev.get("time") if wrapped else None),
        # the audit record's own time apart (inside a wrapper, the inner record's), so a wrapper's own time key,
        # which a keyed field reads first, never stands for it
        ("audit_time", ev.get("time"))) if isinstance(v, str) and v)
