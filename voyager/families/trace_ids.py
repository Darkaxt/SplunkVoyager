"""Read-only tracing identifier normalization; not wired into the family dispatcher.

Upstream propagation rules and adaptations are listed in docs/modules/tracing.md.
"""
import json
import re

from voyager.analyzers.anomalies.encoded import MAX_TEXT
from voyager.families.base import decoded_records
from voyager.families.envelope import envelope

_TRACEPARENT = re.compile(r"[ \t]*([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})(?:(-.*)|[ \t]*)")
_STATE_KEY = r"[a-z][_0-9a-z\-*/]{0,255}|[a-z0-9][_0-9a-z\-*/]{0,240}@[a-z][_0-9a-z\-*/]{0,13}"
_STATE_VALUE = r"[\x20-\x2b\x2d-\x3c\x3e-\x7e]{0,255}[\x21-\x2b\x2d-\x3c\x3e-\x7e]"
_STATE_MEMBER = re.compile(rf"({_STATE_KEY})={_STATE_VALUE}")
_HEX = re.compile(r"[0-9a-fA-F]+")
_OPAQUE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}")
_PROPAGATION = {"traceparent", "tracestate", "b3", "x-b3-traceid", "x-b3-spanid", "x-b3-parentspanid",
                "x-b3-sampled", "x-b3-flags"}
_ALIAS = {
    "trace_id": "trace_id", "trace.id": "trace_id", "span_id": "span_id", "span.id": "span_id",
    "parent_span_id": "parent_span_id", "parent.id": "parent_span_id", "span.parent_id": "parent_span_id",
    "transaction_id": "transaction_id", "transaction.id": "transaction_id",
    "request_id": "request_id", "x-request-id": "request_id", "http.request.id": "request_id",
    "correlation_id": "correlation_id", "x-correlation-id": "correlation_id",
    "session_id": "session_id", "session.id": "session_id",
    **{key: key for key in _PROPAGATION},
}
_HEADER_CONTAINERS = (("headers",), ("request", "headers"), ("http", "request", "headers"))
_HEADER_KEYS = _PROPAGATION | {"x-request-id", "x-correlation-id"}
_ACCESS = re.compile(r'^[^\n\r]*?\[[^\]\n\r]+\] "[A-Z]+ [^"\n\r]+ HTTP/\d(?:\.\d+)?" [1-5]\d\d (?:\d+|-)(?=\s|$)')
_TOKEN = re.compile(r'(?<!\S)(?:([A-Za-z][A-Za-z0-9_.-]*)=)?("[^"\r\n]*"|\'[^\'\r\n]*\'|[^\s"\']+)')


def _hex(value, *widths):
    if isinstance(value, str) and len(value) in widths and _HEX.fullmatch(value) and int(value, 16):
        return value.lower().zfill(max(widths))
    return None


def _traceparent(header):
    match = _TRACEPARENT.fullmatch(header) if header and len(header) <= 512 else None
    if not match:
        return None
    version, trace, span, flags, extension = match.groups()
    if version == "ff" or (version == "00" and extension) or int(trace, 16) == 0 or int(span, 16) == 0:
        return None
    return trace, span, int(flags, 16), None


def _tracestate_keys(state):
    if not state or len(state) > 8192:
        return ()
    keys = {}
    for member in state.split(","):
        member = member.strip(" \t")
        if not member:
            continue
        match = _STATE_MEMBER.fullmatch(member)
        if not match or match[1] in keys or len(keys) >= 32:
            return ()
        keys[match[1]] = None
    return tuple(keys)


def _b3(values):
    parent = None
    if "b3" in values:  # single header takes precedence, including sampling-only or invalid input
        parts = values["b3"].split("-", 4)
        if not 2 <= len(parts) <= 4:
            return None
        trace, span = parts[:2]
        sampled = parts[2] if len(parts) > 2 else "1"  # deferred, as upstream maps it
        if len(parts) == 4 and not (parent := _hex(parts[3], 16)):
            return None
        flags = None
    else:
        trace = values.get("x-b3-traceid")
        span = values.get("x-b3-spanid")
        sampled = values.get("x-b3-sampled", "0")
        flags = values.get("x-b3-flags")
        if "x-b3-parentspanid" in values and not (parent := _hex(values["x-b3-parentspanid"], 16)):
            return None
    trace, span = _hex(trace, 16, 32), _hex(span, 16)
    if trace and span:
        return trace, span, int(sampled in {"1", "True", "true", "d"} or flags == "1"), parent
    return None


def _json_object(pairs):
    result = {}
    for key, value in pairs:
        key = key.lower()
        if key in result:
            raise ValueError("Ambiguous JSON field")
        result[key] = value
    return result


def _json_pairs(payload):
    try:
        record = json.loads(payload, object_pairs_hook=_json_object)
    except (ValueError, RecursionError):
        return
    if not isinstance(record, dict):
        return
    for key in _ALIAS:
        if key in record:
            yield key, record[key]
        if "." in key:
            entry = record
            for part in key.split("."):
                entry = entry.get(part) if isinstance(entry, dict) else None
            if entry is not None:
                yield key, entry
    for path in _HEADER_CONTAINERS:
        entry = record
        for part in path:
            entry = entry.get(part) if isinstance(entry, dict) else None
        if isinstance(entry, dict):
            yield from ((key, value) for key, value in entry.items() if key in _HEADER_KEYS)


def _record_pairs(payload, access_request_id_column):
    if payload.startswith("{"):
        yield from _json_pairs(payload)
        return
    if "\n" in payload or "\r" in payload:
        return
    if access := _ACCESS.match(payload):
        tail = payload[access.end():]
        if access_request_id_column and tail.startswith("\t") and _OPAQUE.fullmatch(tail[1:]):
            yield "request_id", tail[1:]
        payload = tail
    for match in _TOKEN.finditer(payload):
        key, value = match.groups()
        if key and (key := key.lower()) in _ALIAS:
            if value.startswith(("'", '"')):
                value = value[1:-1]
            yield key, value


def _ids(pairs, mask_session):
    values, conflicts = {}, set()
    for key, value in pairs:
        canon = _ALIAS[key]
        if not isinstance(value, str) or len(value) > 8192:
            conflicts.add(canon)
            continue
        if canon in ("trace_id", "span_id", "parent_span_id", "transaction_id"):
            value = value.lower()
        if values.setdefault(canon, value) != value:
            conflicts.add(canon)
    result = {}
    for key in ("request_id", "correlation_id", "session_id"):
        if key not in conflicts and _OPAQUE.fullmatch(value := values.get(key, "")):
            if key != "session_id":
                result[key] = value
            elif mask_session is not None and (ref := mask_session(value)) and ref != value:
                result["session_ref"] = ref
    if conflicts.intersection((_PROPAGATION - {"tracestate"}) | {"trace_id"}):
        return result
    local_trace = _hex(values.get("trace_id"), 32)
    w3c = _traceparent(values.get("traceparent"))
    b3 = _b3(values)
    seen = {value for value in (local_trace, w3c and w3c[0], b3 and b3[0]) if value is not None}
    if len(seen) != 1:
        return result
    result["trace_id"] = seen.pop()
    if local_trace:
        for key in ("span_id", "parent_span_id", "transaction_id"):
            if key not in conflicts and (value := _hex(values.get(key), 16)):
                result[key] = value
    remote = w3c or b3
    if w3c and b3 and w3c[1] != b3[1]:
        remote = None
    if remote and result.get("parent_span_id") not in (None, remote[1]):
        del result["parent_span_id"]
        remote = None
    if remote:
        _, result["remote_span_id"], result["trace_flags"], remote_parent = remote
        if remote_parent:
            result["remote_parent_span_id"] = remote_parent
        if w3c and "tracestate" not in conflicts and (keys := _tracestate_keys(values.get("tracestate"))):
            result["tracestate_keys"] = keys
    return result


def read_trace_ids(raw, *, access_request_id_column=False, mask_session=None):
    """Use explicit event fields only; return one normalized view without retaining its raw session ID."""
    if len(raw) > MAX_TEXT:
        return {}
    for view in (raw, *decoded_records(raw)):
        payload, _ = envelope(view)
        if (result := _ids(_record_pairs(payload.strip(), access_request_id_column), mask_session)):
            return result
    return {}
