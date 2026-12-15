"""HTTP: web server, proxy and WAF logs (structured, combined, W3C and native proxy)."""
from __future__ import annotations

import re
from urllib.parse import urlencode

from voyager.families.base import Family, unwrap
from voyager.families.base import cached_token as token

_METHOD = r"GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|PROPFIND|TRACE|PROPPATCH|MKCOL|COPY|MOVE|LOCK|UNLOCK"
_METHODS = frozenset(_METHOD.split("|"))
_REQ = re.compile(rf'\b({_METHOD}) (\S+) HTTP/\d(?:\.\d+)?')
_STATUS = re.compile(r"[1-5][0-9]{2}")
_IP = ("<ipv4>", "<ipv6>")
_CLF_TIME = re.compile(r"\[(\d{1,2}/[A-Za-z]{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\]")
_CLF_TAIL = re.compile(rf' (?:([^\s"\[]+\[[^\s\]]+\]) \d+(?:\.\d+)? )?'
                       rf'"({_METHOD}) (\S+) HTTP/\d(?:\.\d+)?" ([1-5]\d\d) (\d+|-)(?=\s|$)')
_QUOTED = r'"([^"\\]*(?:\\.[^"\\]*)*)"'
_CLF_EXTRAS = re.compile(r' (?:(\d+) )?' + _QUOTED + r'(?: ' + _QUOTED + r')?')
# Standard W3C fields followed by optional byte counters and other extensions.
_IIS = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (\S+) ([A-Z]+) (\S+) (\S+) (\d+) (\S+) (\S+) (\S+) (\S+) "
                  r"(\d{3}) \d+ \d+ \d+(?: (\d+) (\d+))?(?: |$)")
_SQUID = re.compile(rf"^(\d{{9,}}(?:\.\d+)?)\s+\d+\s+(\S+)\s+([A-Z][A-Z_0-9]*)/([1-5]\d\d)\s+"
                    rf"(\d+)\s+({_METHOD})\s+(\S+)(?:\s+(\S+))?")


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
        (c for c in cols[i + 2:] if _STATUS.fullmatch(c)), "")
    return [*_request("pipe access", col, cols[i + 1]), ("pipe access", "client_ip", client),
            ("pipe access", "status", status)]


class Http(Family):
    name = "http"
    signature = (
        '\\b(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|PROPFIND|TRACE) \\S+ HTTP/\\d',
        '^\\d{4}-\\d\\d-\\d\\d \\d\\d:\\d\\d:\\d\\d \\S+ (?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|PROPFIND|TRACE) /',
        '\\|(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|PROPFIND|TRACE)\\|/',
        '\\t(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|PROPFIND|TRACE)\\t/',
        '\\s[A-Z][A-Z_]+/[1-5]\\d\\d\\s+\\d+\\s+(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|PROPFIND|TRACE)\\s',
        '(?i)[\\"\']?\\b(?:cs[_-])?(?:http_|request_|request)?method[\\"\']?\\s*[=:]\\s*[\\"\']?(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|PROPFIND|TRACE)\\b',
    )
    version = 5                 # 4: pipe-delimited access lines with commas; 5: ignore log.file.path for uri, response_status/time_dt aliases
    _NOT_HTTP_KEYS = frozenset({"log.file.path", "file.path"})
    fields = ("time", "client_ip", "user", "method", "host", "uri", "query", "status", "bytes_in", "bytes_out",
              "user_agent", "referrer", "action")
    identity_fields = ("client_ip", "user", "host")
    text_labels = frozenset({"IIS fields", "request line", "combined log", "squid native", "tabular access",
                             "pipe access"})
    aliases = {
        "time": ["time", "timestamp", "@timestamp", "datetime", "date_time", "time_local", "time_dt", "rt"],
        "client_ip": ["c_ip", "clientip", "client_ip", "remote_addr", "remote_ip", "source_ip", "source.ip",
                      "client.ip", "cip", "remoteAddress", "src_ip"],
        "user": ["user", "cs_username", "username", "remote_user", "user_name", "user.name"],
        "method": ["method", "http_method", "cs_method", "request_method", "http.request.method", "requestMethod"],
        "host": ["r_host", "cs_host", "http_host", "server_name", "host", "url.domain", "dest_host", "hostname", "hh"],
        "uri": ["uri", "url", "cs_uri_stem", "uri_path", "request_uri", "url.original", "url.path", "requestUri",
                "r_path", "path"],
        "query": ["uri_query", "cs_uri_query", "query", "query_string", "url.query"],
        "status": ["status", "sc_status", "http_status", "status_code", "response_code", "response_status",
                   "responseStatus", "http.response.status_code"],
        "bytes_in": ["cs_bytes", "bytes_in", "cs_b", "request_size", "http.request.bytes"],
        "bytes_out": ["sc_bytes", "bytes_out", "bytes_sent", "body_bytes_sent", "sc_b", "response_size",
                      "http.response.bytes", "bytes"],
        "user_agent": ["ua", "user_agent", "useragent", "http_user_agent", "cs_user_agent", "user_agent.original"],
        "referrer": ["referrer", "referer", "http_referer", "http_referrer", "cs_referer"],
        "action": ["action", "s_action", "disposition"],
    }

    def map_key(self, key: str):
        if key.lower() in self._NOT_HTTP_KEYS:
            return None
        return super().map_key(key)

    def parse(self, raw, fmt, pairs):
        f, src, unmapped = super().parse(raw, fmt, pairs)
        if "status" not in f:
            payload = unwrap(raw, fmt, pairs)
            for k, v in payload[2]:
                if k.lower() == "response" and _STATUS.fullmatch(str(v).strip()):
                    f["status"], src["status"] = str(v).strip(), k
                    break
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
        return f, src, unmapped

    def text_fields(self, raw, fmt):
        if fmt not in ("text", "syslog", "kv", "csv"):
            return
        s = raw.strip()
        if fmt == "csv":
            if s.count("|") >= 5 and (got := _pipe(s.split("|"))):
                yield from got
            return
        m = _IIS.match(s)
        if m and m[3] in _METHODS:
            when, _sip, method, stem, query, _port, user, cip, ua, ref, status, sent, received = m.groups()
            for canon, v in (("time", when), ("method", method), ("uri", stem), ("query", query), ("user", user),
                             ("client_ip", cip), ("user_agent", ua), ("referrer", ref), ("status", status),
                             ("bytes_out", sent or ""), ("bytes_in", received or "")):
                yield "IIS fields", canon, v
            return
        if "\t" in s:
            cols = s.split("\t", 11)
            if len(cols) > 10 and cols[8] in _METHODS and _STATUS.fullmatch(cols[5]) and token(cols[3]) in _IP:
                yield from _request("tabular access", cols[8], cols[9])
                for canon, v in (("time", f"{cols[0]} {cols[1]}"), ("client_ip", cols[3]), ("status", cols[5]),
                                 ("bytes_out", cols[6])):
                    yield "tabular access", canon, v
                return
        if m := _SQUID.match(s):
            when, client, action, status, size, method, uri, user = m.groups()
            if token(client) in _IP:
                yield from _request("squid native", method, uri)
                for canon, v in (("time", when), ("client_ip", client), ("action", action), ("status", status),
                                 ("bytes_out", size), ("user", user or "")):
                    yield "squid native", canon, v
                return
        if s.count("|") >= 5 and (got := _pipe(s.split("|"))):
            yield from got
            return
        if "HTTP/" in s:
            combined = _combined(s)
            if first := next(combined, None):
                yield first
                yield from combined
            elif r := _REQ.search(s):
                yield from _request("request line", *r.groups())

    def recognised(self, f):
        return "uri" in f and (f.get("method") in _METHODS or bool(_STATUS.fullmatch(f.get("status", ""))))

    def facts(self, f):
        out = []
        ip, host, user = f.get("client_ip"), f.get("host"), f.get("user")
        if ip and host:
            out.append(("ip", ip, "requested", "domain", host.lower()))
        if ip and user:
            out.append(("account", user, "used-from", "ip", ip))
        return out
