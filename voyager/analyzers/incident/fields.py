"""One raw-span model for encoded sensitive fields in evidence and credential extraction."""
import re
from typing import NamedTuple

from voyager.analyzers.anomalies import encoded

_ENTITY = r"&(?:#[xX][0-9a-fA-F]{1,6}|#\d{1,7}|[a-zA-Z][a-zA-Z0-9]{1,31});"
_KEY = rf"(?:[a-z0-9_-]|%[0-9a-f]{{2}}|{_ENTITY})+?"
_SEP = r"(?:[=:]|%(?:25){0,2}(?:3d|3a)|&(?:equals|colon|#0*(?:61|58)|#x0*3[da]);)"
_HEAD = re.compile(rf"(?<![\w%])(?P<key>{_KEY})(?P<quote>[\"']?)\s*(?P<sep>{_SEP})\s*", re.I)
_VALUE = re.compile(rf"(?:{_ENTITY}|[^\s\"'&;,<>])+", re.I)
_QUERY_VALUE = re.compile(rf"(?:{_ENTITY}|[^\s\"'&<>])+", re.I)


def encoded_fields_possible(text):
    return "%" in text or "&" in text or "base64" in text.lower()


class Field(NamedTuple):
    start: int
    end: int
    key: str
    separator: str
    value: str | None
    encoded_value: bool
    key_quote: str
    value_quote: str


def sensitive_fields(text, secret_rule, *, query=False):
    """Recognize on the final key; retain raw boundaries even when the value is opaque."""
    if len(text) > encoded.MAX_TEXT or not any(marker in text for marker in ("=", ":", "%", "&")):
        return
    end = 0
    for m in _HEAD.finditer(text):
        if m.start() < end:
            continue
        key = encoded.final_text(m["key"])
        sep = encoded.final_text(m["sep"])
        if not key or not sep or not secret_rule.fullmatch(key + sep + "value"):
            continue
        at = m.end()
        quote = text[at:at + 1]
        if quote in ('"', "'"):
            close = text.find(quote, at + 1)
            if close < 0:
                continue
            raw = text[at + 1:close]
            end = close + 1
        else:
            quote = ""
            literal_end = encoded.literal_end(text, at)
            in_query = query or text.rfind("?", 0, m.start()) > text.rfind(" ", 0, m.start())
            value = (_QUERY_VALUE if in_query else _VALUE).match(text, literal_end)
            end = value.end() if value else literal_end
            if end == at:
                continue
            raw = text[at:end]
        final = encoded.final_text(raw, unwrap=True)
        changed = (key, sep, final) != (m["key"], m["sep"], raw)
        yield Field(m.start(), end, key, sep, final, changed, m["quote"], quote)


def protect(text, secret_rule):
    """Mask complete encoded field spans before running legacy display processing."""
    if not encoded_fields_possible(text):
        return text
    out, end = [], 0
    for field in sensitive_fields(text, secret_rule):
        if field.encoded_value:
            out.extend((text[end:field.start], field.key + field.key_quote + field.separator,
                        field.value_quote + "****" + field.value_quote))
            end = field.end
    return "".join((*out, text[end:])) if out else text
