"""HTTP engine helpers referenced by name from voyager/families/defs/http.json."""
from __future__ import annotations

import re
from urllib.parse import urlencode

from voyager.families.base import cached_token as token
from voyager.families.base import unwrap

_METHOD = r"GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|PROPFIND|TRACE|PROPPATCH|MKCOL|COPY|MOVE|LOCK|UNLOCK"
_METHODS = frozenset(_METHOD.split("|"))
_REQ = re.compile(rf"\b({_METHOD}) (\S+) HTTP/\d(?:\.\d+)?")
_STATUS = re.compile(r"[1-5][0-9]{2}")
_IP = ("<ipv4>", "<ipv6>")
_CLF_TIME = re.compile(r"\[(\d{1,2}/[A-Za-z]{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\]")
_CLF_TAIL = re.compile(
    rf' (?:([^\s"\[]+\[[^\s\]]+\]) \d+(?:\.\d+)? )?'
    rf'"({_METHOD}) (\S+) HTTP/\d(?:\.\d+)?" ([1-5]\d\d) (\d+|-)(?=\s|$)'
)
_QUOTED = r'"([^"\\]*(?:\\.[^"\\]*)*)"'
_CLF_EXTRAS = re.compile(r" (?:(\d+) )?" + _QUOTED + r"(?: " + _QUOTED + r")?")


def _request(label, method, uri):
    path, _, query = uri.partition("?")
    yield label, "method", method
    yield label, "uri", path
    if query:
        yield label, "query", query


def _combined(raw):
    for stamp in _CLF_TIME.finditer(raw):
        match = _CLF_TAIL.match(raw, stamp.end())
        if not match:
            continue
        label = "combined log"
        vhost, method, uri, status, size = match.groups()
        yield from _request("request line", method, uri)
        yield label, "time", stamp[1]
        yield label, "status", status
        yield label, "bytes_out", size
        # Look back from the timestamp, not from the start: relay prefixes and
        # forwarded chains can be arbitrarily long. Check a fixed number of tokens.
        prefix = raw[:stamp.start()].rsplit(None, 4)[-4:]
        for i in range(len(prefix) - 3, max(-1, len(prefix) - 5), -1):
            client = prefix[i].rsplit(";", 1)[-1].rstrip(",")
            if token(client) in _IP:
                yield label, "client_ip", client
                yield label, "user", prefix[i + 2]
                break
        if vhost:
            yield label, "host", vhost.split("[", 1)[1][:-1]
        extra = _CLF_EXTRAS.match(raw, match.end())
        if extra:
            elapsed, first, second = extra.groups()
            if second is not None:
                yield label, "referrer", first
                yield label, "user_agent", second
            elif elapsed is not None:
                yield label, "user_agent", first
        return


def _pipe(cols):
    """Readings of a pipe-separated access row: a method column followed by a path column, the first address column
    as the client, and the status the column before the method (else the first status-like column after the path).
    None when the row has no such method, path and address."""
    for i, col in enumerate(cols[:-1]):
        if col in _METHODS and cols[i + 1].startswith("/"):
            break
    else:
        return None
    client = next((c for c in cols if token(c) in _IP), None)
    if client is None:
        return None
    status = cols[i - 1] if i and _STATUS.fullmatch(cols[i - 1]) else next(
        (c for c in cols[i + 2:] if _STATUS.fullmatch(c)), ""
    )
    return [*_request("pipe access", col, cols[i + 1]), ("pipe access", "client_ip", client),
            ("pipe access", "status", status)]


def http_combined_reader(raw: str, fmt: str):
    s = raw.strip()
    if "HTTP/" not in s:
        return
    yield from _combined(s)


def http_pipe_access_reader(raw: str, fmt: str):
    s = raw.strip()
    if s.count("|") >= 5 and (got := _pipe(s.split("|"))):
        yield from got


def http_tabular_access_reader(raw: str, fmt: str):
    s = raw.strip()
    if "\t" not in s:
        return
    cols = s.split("\t", 11)
    if len(cols) > 10 and cols[8] in _METHODS and _STATUS.fullmatch(cols[5]) and token(cols[3]) in _IP:
        yield from _request("tabular access", cols[8], cols[9])
        for canon, v in (("time", f"{cols[0]} {cols[1]}"), ("client_ip", cols[3]), ("status", cols[5]),
                         ("bytes_out", cols[6])):
            yield "tabular access", canon, v


def http_response_status_post_parse(raw: str, fmt: str, pairs, f: dict, src: dict) -> None:
    if "status" not in f:
        payload = unwrap(raw, fmt, pairs)
        for k, v in payload[2]:
            if k.lower() == "response" and _STATUS.fullmatch(str(v).strip()):
                f["status"], src["status"] = str(v).strip(), k
                break


def http_json_request_params_post_parse(raw: str, fmt: str, pairs, f: dict, src: dict) -> None:
    if ("uri" not in f or ("query" not in f and '"params"' in raw)) and (payload := unwrap(raw, fmt, pairs))[1] == "json":
        kv = []                     # an application's request parameters, [{"key": k, "value": v}]
        for k, v in payload[2]:
            if k == "request" and "uri" not in f and isinstance(v, str) and (r := _REQ.fullmatch(v)):
                for label, canon, value in _request("request line", *r.groups()):
                    if canon not in f:
                        f[canon], src[canon] = value, f"text: {label}"
            elif k == "params[].key":
                kv.append([str(v), ""])
            elif k == "params[].value" and kv:
                kv[-1][1] = str(v)
        if kv and "query" not in f:
            f["query"], src["query"] = urlencode([tuple(x) for x in kv]), "params"
