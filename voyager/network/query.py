"""The SPL of a network run (the request aggregation over a base search) and the row fields it yields."""
import re
from datetime import datetime, timezone

from voyager import common


FIELDS = ("site", "uri_path", "uri_query", "src", "status", "action")
# Request and response sizes, first field present wins. Names vary by source: IIS/W3C use cs_bytes (client to
# server, the request) and sc_bytes (server to client, the response); some feeds use cs_B/sc_B or bytes_out/bytes_in.
SIZE_FIELDS = {"req_bytes": "cs_bytes,cs_B,bytes_out", "resp_bytes": "sc_bytes,sc_B,bytes_in"}
SIZE_SUMS = ("req_bytes", "req_n", "resp_bytes", "resp_n")
FIELD_RE = re.compile(r"^[A-Za-z_][\w.:\-{}]*$")


def _size_eval(name, spec):
    names = [n.strip() for n in str(spec or "").split(",") if n.strip()]
    for n in names:
        if not FIELD_RE.match(n):
            raise ValueError(f"field name for {name} is not a plain Splunk field name: {n!r}")
    if not names:
        return None
    if len(names) == 1:
        return f"{name}=tonumber('{names[0]}')"
    return f"{name}=coalesce(" + ", ".join(f"tonumber('{n}')" for n in names) + ")"


def build_query(base, extract="", fields=None):
    """SPL that yields one row per request group, in the shape Payload Analyzer reads.

    fields maps Payload Analyzer's names (site, uri_path, uri_query, src, status, action) to the field names in
    your data; leave a name as is when the data already uses it. Nothing is assumed to be parsed: put rex/eval
    lines in `extract` to derive the fields first. req_bytes / resp_bytes take a comma-separated list of size
    fields (first present wins; empty = the defaults, "-" = no sizes); missing size fields only leave the sizes out.
    """
    sizes = {k: str((fields or {}).get(k) or "").strip() or v for k, v in SIZE_FIELDS.items()}
    sizes = {k: "" if v == "-" else v for k, v in sizes.items()}
    base = (base or "").strip()
    if not base:
        raise ValueError("base search is empty")
    lines = [base]
    if extract and extract.strip():
        ex = extract.strip()
        lines.append(ex if ex.startswith("|") else "| " + ex)
    fields = {k: (v or k).strip() for k, v in (fields or {}).items() if k in FIELDS}
    evals = []
    for k in FIELDS:
        src = fields.get(k, k)
        if not FIELD_RE.match(src):
            raise ValueError(f"field name for {k} is not a plain Splunk field name: {src!r}")
        if src != k:
            evals.append(f"{k}='{src}'")
    size_evals = [e for e in (_size_eval(k, v) for k, v in sizes.items()) if e]
    evals += size_evals
    if evals:
        lines.append("| eval " + ", ".join(evals))
    agg = ("| stats count min(_time) as et max(_time) as lt values(src) as src values(status) as status "
           "values(action) as action")
    if any(e.startswith("req_bytes=") for e in size_evals):
        agg += " sum(req_bytes) as req_bytes count(req_bytes) as req_n"
    if any(e.startswith("resp_bytes=") for e in size_evals):
        agg += " sum(resp_bytes) as resp_bytes count(resp_bytes) as resp_n max(resp_bytes) as resp_max"
    lines += [
        '| fillnull value="" uri_query',
        "| where isnotnull(site) AND isnotnull(uri_path)",
        agg + " by site uri_path uri_query",
    ]
    return "\n".join(lines)


def _list(v):
    if v is None or v == "":
        return []
    return [str(x) for x in v] if isinstance(v, list) else [str(v)]


def _num(v):
    if v in (None, ""):
        return None
    try:
        return float(v[0] if isinstance(v, list) else v)
    except (TypeError, ValueError, IndexError):
        return None


def _epoch(v):
    return common.to_epoch(v)


def _utc(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if t is not None else None
