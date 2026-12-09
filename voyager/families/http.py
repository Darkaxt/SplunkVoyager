"""HTTP: web server, proxy and WAF logs (key=value or JSON with many key names, combined log, IIS W3C)."""
from __future__ import annotations

import re

from voyager.families.base import Family

_REQ = re.compile(r'\b(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|PROPFIND|TRACE) (\S+) HTTP/\d(?:\.\d)?')
_COMBINED = re.compile(r'^(\S+) \S+ (\S+) \[([^\]]+)\] "[A-Z]+ \S+ HTTP/[\d.]+" (\d{3}) (\d+|-)(?: "([^"]*)" "([^"]*)")?')
# IIS W3C default fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent)
# cs(Referer) sc-status sc-substatus sc-win32-status time-taken
_IIS = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (\S+) ([A-Z]+) (\S+) (\S+) (\d+) (\S+) (\S+) (\S+) (\S+) "
                  r"(\d{3}) \d+ \d+ \d+$")


def _split_uri(uri: str):
    path, _, query = uri.partition("?")
    return path, query


class Http(Family):
    name = "http"
    version = 1
    fields = ("time", "client_ip", "user", "method", "host", "uri", "query", "status", "bytes_in", "bytes_out",
              "user_agent", "referrer", "action")
    text_labels = frozenset({"IIS fields", "request line", "combined log"})
    aliases = {
        "time": ["time", "timestamp", "@timestamp", "datetime", "date_time", "time_local"],
        "client_ip": ["c_ip", "clientip", "client_ip", "remote_addr", "remote_ip", "source_ip", "source.ip",
                      "client.ip", "cip"],
        "user": ["user", "cs_username", "username", "remote_user", "user_name", "user.name"],
        "method": ["method", "http_method", "cs_method", "request_method", "http.request.method"],
        "host": ["r_host", "cs_host", "http_host", "server_name", "host", "url.domain", "dest_host", "hostname"],
        "uri": ["uri", "url", "cs_uri_stem", "uri_path", "request_uri", "url.original", "url.path"],
        "query": ["uri_query", "cs_uri_query", "query", "query_string", "url.query"],
        "status": ["status", "sc_status", "http_status", "status_code", "response_code",
                   "http.response.status_code"],
        "bytes_in": ["cs_bytes", "bytes_in", "cs_b", "request_size", "http.request.bytes"],
        "bytes_out": ["sc_bytes", "bytes_out", "bytes_sent", "body_bytes_sent", "sc_b", "response_size",
                      "http.response.bytes"],
        "user_agent": ["ua", "user_agent", "useragent", "http_user_agent", "cs_user_agent", "user_agent.original"],
        "referrer": ["referrer", "referer", "http_referer", "http_referrer", "cs_referer"],
        "action": ["action", "s_action", "disposition"],
    }

    def text_fields(self, raw, fmt):
        if fmt not in ("text", "syslog", "kv"):
            return
        s = raw.strip()
        m = _IIS.match(s)
        if m:
            when, _sip, method, stem, query, _port, user, cip, ua, ref, status = m.groups()
            for canon, v in (("time", when), ("method", method), ("uri", stem), ("query", query), ("user", user),
                             ("client_ip", cip), ("user_agent", ua), ("referrer", ref), ("status", status)):
                yield "IIS fields", canon, v
            return
        r = _REQ.search(s)
        if r:
            path, query = _split_uri(r.group(2))
            yield "request line", "method", r.group(1)
            yield "request line", "uri", path
            if query:
                yield "request line", "query", query
        m = _COMBINED.match(s)
        if m:
            cip, user, when, status, size, ref, ua = m.groups()
            for canon, v in (("time", when), ("client_ip", cip), ("user", user), ("status", status), ("bytes_out", size),
                             ("referrer", ref or ""), ("user_agent", ua or "")):
                yield "combined log", canon, v

    def recognised(self, f):
        return "uri" in f and ("method" in f or "status" in f)

    def facts(self, f):
        out = []
        ip, host, user = f.get("client_ip"), f.get("host"), f.get("user")
        if ip and host:
            out.append(("ip", ip, "requested", "domain", host.lower()))
        if ip and user:
            out.append(("account", user, "used-from", "ip", ip))
        return out
