"""Z2 (owner, 2026-12-11): kinds of events. A kind is an event's message with its values replaced (addresses, times,
numbers, query values, other mail addresses, long hex) and the key entity kept in its place as <key>, so the events
of the key entities group into what they say and the kind shows where the key entity sits in them. Credentials are
redacted before (pivot_graph.redact): a kind never holds one. Generic: no wording of a particular source.

`same` says whether two kinds are the same event: a record with an event id is what its id says, whatever else it
carries, and which fields name the key entity; any other is its message."""
import functools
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
# so do the codes that say how it went and how the logon was made
_KEPT = re.compile(r"(?i)(\b(?:eventcode|eventid|event_id|event\.code|(?:sub)?status|logon[ _]?type|(?:failure|result)code)"
                   r"[\"']?\s*[=:>]\s*[\"']?)(0x[0-9a-f]{1,8}|\d{1,5})\b")


# a long unbroken value, as it is written or with its numbers already replaced (a kind kept by an earlier version)
_RUN = re.compile(r"(?:[A-Za-z0-9+/_-]|<n>){20,}={0,2}")
_CLASS = re.compile(r"[a-z]+|[A-Z]+|(?:\d|<n>)+")


def _opaque(s):
    """A hash, ticket or other random value as <id>: it is new at every event, so left in its place it makes each
    event a kind of its own. Such a value keeps changing between small letters, capitals and digits; words do not."""
    def sub(m):
        x = m.group(0)
        return "<id>" if len(_CLASS.findall(x)) * 5 >= 2 * len(x.replace("<n>", "0").rstrip("=")) else x
    return _RUN.sub(sub, s)


def opaque(sig):
    """A stored kind as it is shown: an earlier version kept its random values."""
    return _opaque(sig)


_NAMED = re.compile(r"""(?<![\w.:-])([\w.:-]{1,80})["']?\s*[=:>]\s*["'\[]*[^"'<>\s,;&=]{0,200}+""" + KEY)


# what tells two events of one id apart: how it went, what it did, the programs it names and the codes it gives
_OUTCOME = re.compile(r"(?i)\baudit[ _]?(success|failure)\b")
_SAYS = re.compile(r"""(?i)(?<![\w])((?:sub_?)?status|result|outcome|action|operation|logon[ _]?type|(?:failure|result)_?code)"""
                   r"""["']?\s*[=:>]\s*["']?((?:<n>|[\w-]){1,40})""")
_PROGRAM = re.compile(r"(?i)(?<![\w>-])((?:<(?:id|n)>|[\w-]){1,60}\.(?:exe|dll|msi|ps1|bat|cmd|vbs|hta|py|sh|jar))\b")
_URL = re.compile(r"\b\w{2,12}://(?:<\w+>|[^\s\"'<>])+")
_TEMP = re.compile(r"(?i)([\\/](?:te?mp|temporary[ ]?files)[\\/])((?:<(?:n|id|hex)>|[\w.-]){1,120})(?=\.\w{1,5}\b)")
_TMP_HEX = re.compile(r"(?i)~?tmp(?:<(?:n|hex)>|[a-f])+")
_TOKEN = re.compile(r"(?:<n>|[A-Za-z]){4,}")


def _steady(text):
    """A program or a command without what is new at every run: a name that keeps changing between letters and numbers,
    and all of a file name in a temporary folder that has such a part. A plain name stays, wherever it runs from."""
    def made_up(word):
        return "<n>" in word and len(_CLASS.findall(word)) >= 4

    def in_temp(m):
        parts = re.split(r"[._-]", m.group(2))
        return m.group(1) + ("<id>" if any(made_up(p) or _TMP_HEX.fullmatch(p) for p in parts) else m.group(2))
    return _TOKEN.sub(lambda m: "<id>" if made_up(m.group(0)) else m.group(0), _TEMP.sub(in_temp, text))


_TOLD = r"(?:<(?:n|id|hex|ip|v|time|email|key)>|[^<{}]){{0,400}}"
_COMMAND = re.compile(r"""(?i)(?<![\w])(?:process)?(?:command[ _]?line|script[ _]?block[ _]?text)["']?\s*[=:>]\s*"""
                      rf"""(?:'({_TOLD.format("'")})|"({_TOLD.format('"')})|({_TOLD.format('')}))""")


@functools.lru_cache(maxsize=20_000)
def same(sig):
    """What makes two kinds the same event: its id, who writes it, what it says it did and how it went, the programs it
    names, the command it ran and the fields that name the key entity; without an id, its message."""
    sig = _opaque(sig)
    m = _EID.search(sig)
    if m is None:
        return sig
    writer = sig[:m.start()] if m.start() <= 300 else ""
    said = ({w.lower() for w in _OUTCOME.findall(sig)} | {f"{k}={v}".lower() for k, v in _SAYS.findall(sig)}
            | {p.lower() for p in _PROGRAM.findall(_steady(_URL.sub("<url>", sig)))}
            | {" ".join(_steady("".join(c)).split()).lower() for c in _COMMAND.findall(sig)})
    return f"{writer}{m.group(0)} {' '.join(sorted(said))} {' '.join(sorted(set(_NAMED.findall(sig))))}"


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
    s = _opaque(_HEX.sub("<hex>", s))
    out, last = [], 0
    for m in _KEPT.finditer(s):
        out += [_NUM.sub("<n>", s[last:m.end(1)]), m.group(2)]
        last = m.end()
    return "".join(out) + _NUM.sub("<n>", s[last:])
