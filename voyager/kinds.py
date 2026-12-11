"""Z2 (owner, 2026-12-11): kinds of events. A kind is an event's message with its values replaced (addresses, times,
numbers, query values, other mail addresses, long hex) and the key entity kept in its place as <key>, so the events
of the key entities group into what they say and the kind shows where the key entity sits in them. Credentials are
redacted before (pivot_graph.redact): a kind never holds one. Generic: no wording of a particular source."""
import re

from voyager import pivot_graph as pg

KEY = "<key>"
_TIME = re.compile(r"\d{1,2}/[A-Za-z]{3}/\d{4}[:\s]\d{2}:\d{2}:\d{2}(?:\s?[+-]\d{4})?"
                   r"|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
                   r"|\b[A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2}\b")
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b")
_QUERY = re.compile(r"([?&][\w.\[\]-]+=)([^&\s\"'#]*)")
_HEX = re.compile(r"\b(?=[0-9a-fA-F-]*\d)[0-9a-fA-F]{8,}(?:-[0-9a-fA-F]{4,})*\b")
_NUM = re.compile(r"\d+")
# a Windows event id says what the event is (4624 a logon, 4625 a failed one): it stays in the kind (spec R2)
_EID = re.compile(r"(?i)(\b(?:eventcode|eventid|event_id|event\.code)[\"']?\s*[=:>]\s*[\"']?)(\d{1,5})\b")


def compile_keys(keys):
    """The key entities and their encodings (pivot_graph.variants), longest first, as one pattern."""
    terms = {v.lower() for k in keys if k for _, v in pg.variants(str(k))}
    if not terms:
        return None
    return re.compile("|".join(re.escape(t) for t in sorted(terms, key=len, reverse=True)), re.I)


def template(raw, keys, pat=None):
    """The kind of the event raw for the key entities keys (or their compiled pattern pat)."""
    if pat is None and keys:
        pat = compile_keys(keys)
    s = pg.redact(raw.replace("\r", " ").replace("\n", " "))
    if pat is not None:
        s = pat.sub(KEY, s)
    s = _TIME.sub("<time>", s)
    s = _EMAIL.sub(lambda m: m.group(0) if KEY in m.group(0) else "<email>", s)
    s = _IP.sub("<ip>", s)
    s = _QUERY.sub(lambda m: m.group(0) if m.group(2) == KEY else m.group(1) + "<v>", s)
    s = _HEX.sub("<hex>", s)
    out, last = [], 0
    for m in _EID.finditer(s):
        out += [_NUM.sub("<n>", s[last:m.end(1)]), m.group(2)]
        last = m.end()
    return "".join(out) + _NUM.sub("<n>", s[last:])
