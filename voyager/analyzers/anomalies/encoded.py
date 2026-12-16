"""Bounded, literal decoding for defensive log matching. Never execute a decoded value."""
import base64
import binascii
import html
import re
from urllib.parse import unquote, unquote_plus

MATCH_VERSION = 1  # Digest rule fingerprint includes changes to decoding semantics.
MAX_TEXT = 65_536
_DEPTH = 3
_MAX_VIEWS = 12
_PCT = re.compile(r"%[0-9a-f]{2}", re.I)
_HTML = re.compile(r"&(?:#[xX][0-9a-fA-F]{1,6}|#\d{1,7}|[a-zA-Z][a-zA-Z0-9]{1,31});")
_BLOB = r"([A-Za-z0-9+/_-]+={0,2})(?![A-Za-z0-9+/_=-])"
_BASE64_MARKER = r"\b(?:base64\s*[:=]\s*|data:[^\s;,]*(?:;[^\s;,]+)*;base64,)"
_BASE64_PREFIX = re.compile(_BASE64_MARKER, re.I)
_BASE64 = re.compile(_BASE64_MARKER + _BLOB, re.I)
_PS_BLOB = re.compile(r"(?i)\bfrombase64string\s*\(\s*[\"']" + _BLOB + r"|(?<!\S)-(?:e|ec|en|enc|encodedcommand)\s+[\"']?" + _BLOB)
_PS_ASSIGN = re.compile(r"\$\w+\s*=\s*[\"']" + _BLOB)
_PS_HINT = re.compile(r"(?i)\bfrombase64string\s*\(|(?<!\w)-encodedcommand\b|\b(?:powershell|pwsh)(?:\.exe)?\b.*?\s-(?:e|ec|en|enc)\s")
_QUERY_SEP = re.compile(r"&(?!" + _HTML.pattern[1:] + r")")


class DecodeLimit(ValueError):
    """Some recognized encoded content could not be inspected within the budget."""


def query_parts(query):
    return _QUERY_SEP.split(query) if query else ()


def _might_decode(text, records_only):
    if records_only:
        return record_wrapper(text)
    if "%" in text and _PCT.search(text):
        return True
    return extra_hint(text)


def record_wrapper(text):
    start = text.lstrip()
    return start.startswith(("%", "&")) or (start[:1] in ("B", "b", "D", "d")
                                              and start[:12].lower().startswith(("base64", "data:")))


def extra_hint(text):
    if "&" in text and _HTML.search(text):
        return True
    low = text.lower()
    return "base64" in low or ("-" in text and ("encodedcommand" in low or "powershell" in low or "pwsh" in low)
                               and bool(_PS_HINT.search(text)))


def base64_bytes(blob, limit=MAX_TEXT):
    if len(blob) > (limit * 4 // 3 + 8):
        return None
    try:
        data = base64.b64decode(blob + "=" * (-len(blob) % 4), altchars=b"-_", validate=True)
    except (ValueError, binascii.Error):
        return None
    return data if len(data) <= limit else None


def url_text(raw):
    """The original one-level display normalization; additional views are for matching."""
    if len(raw) > MAX_TEXT or "%" not in raw or not _PCT.search(raw):
        return raw
    try:
        return unquote_plus(raw)
    except UnicodeError:
        return raw


def _text_bytes(data, preferred, *, require_letter=True):
    if not data:
        return ""
    for encoding in (preferred, "utf-8" if preferred == "utf-16le" else "utf-16le"):
        try:
            text = data.decode(encoding)
        except UnicodeError:
            continue
        if ("\x00" not in text and (not require_letter or any(c.isalpha() for c in text))
                and all(c.isprintable() or c in "\r\n\t" for c in text)):
            return text
    return ""


def _syntax(text):
    if "%" in text:
        yield url_text(text)
    if "&" in text:
        yield _HTML.sub(lambda m: html.unescape(m.group()), text)


def final_text(text, *, unwrap=False):
    """One final field value, or None when an explicit encoding cannot be fully read."""
    if len(text) > MAX_TEXT:
        return None
    for depth in range(_DEPTH + 1):
        wrapped = unwrap and _BASE64_PREFIX.match(text)
        m = _BASE64.fullmatch(text) if wrapped else None
        if m:
            decoded = _text_bytes(base64_bytes(m[1]), "utf-8", require_letter=False)
            if not decoded:
                return None
        elif _PCT.search(text):
            decoded = (unquote_plus if depth == 0 and not wrapped else unquote)(text)
        elif "&" in text:
            decoded = _HTML.sub(lambda m: html.unescape(m[0]), text)
        else:
            decoded = text
        if decoded == text:
            return None if wrapped else text
        text = decoded
    return None


def literal_end(text, start):
    m = _BASE64.match(text, start)
    return m.end() if m else start


def query_key(key):
    return final_text(key) or key


def _blobs(text):
    low = text.lower()
    if "base64" in low:
        for m in _BASE64.finditer(text):
            yield m, m.group(1), "utf-8"
    if "frombase64string" in low or "-encodedcommand" in low or (("powershell" in low or "pwsh" in low) and "-" in text):
        for m in _PS_BLOB.finditer(text):
            if m.group(1) or "powershell" in low or "pwsh" in low or m[0].lower().startswith("-encodedcommand"):
                yield m, m.group(1) or m.group(2), "utf-8" if m.group(1) else "utf-16le"


def _candidates(text, records_only, strict):
    if not records_only or text.lstrip().startswith(("%", "&")):
        yield from _syntax(text)
    blobs = _blobs(text)
    if strict:
        blobs = list(blobs)
        starts = {m.start() for m, _, _ in blobs}
        if any(m.start() not in starts for rx in (_BASE64_PREFIX, _PS_HINT) for m in rx.finditer(text)
               if rx is _BASE64_PREFIX or m[0].lower().startswith(("frombase64string", "-encodedcommand"))):
            raise DecodeLimit
    for attempts, (m, blob, enc) in enumerate(blobs):
        if attempts >= _MAX_VIEWS:
            if strict:
                raise DecodeLimit
            break
        if records_only and (m.re is not _BASE64 or text[:m.start()].strip() or text[m.end():].strip()):
            continue
        decoded = _text_bytes(base64_bytes(blob), enc, require_letter=not strict)
        if strict and not decoded:
            raise DecodeLimit
        yield decoded
    if not records_only and "frombase64string" in text.lower():
        # Reuse the PowerShell reader for literal assignments and its supported nested stream
        # encodings. Never interpret binary summaries as another kind of telemetry.
        try:
            from voyager.analyzers.anomalies import powershell
        except (ImportError, OSError):
            if strict:
                raise DecodeLimit from None
            return
        items = powershell.decode_payloads(text, view_limit=_MAX_VIEWS)
        if strict and (len(items) == _MAX_VIEWS or not items):
            raise DecodeLimit
        for item in items:
            if item["encoding"] not in ("pe_b64", "shellcode_b64", "shellcode_bytes"):
                yield item["decoded"]
            elif strict:
                raise DecodeLimit


def views(raw, *, records_only=False, strict=False):
    """Plain, then distinct decoded views, at most three layers and twelve total views.

    Structured readers only unwrap potential whole records. Publication uses strict
    mode to distinguish exhausted inspection from an inspected clean line.
    """
    yield raw
    if len(raw) > MAX_TEXT:
        if strict and oversized_encoded(raw):
            raise DecodeLimit
        return
    if not _might_decode(raw, records_only):
        return
    queue = [(raw, 0)]
    seen = {raw}
    for text, depth in queue:
        if depth == _DEPTH:
            if strict:
                raise DecodeLimit
            continue
        for candidate in _candidates(text, records_only, strict):
            if candidate and candidate not in seen:
                if len(candidate) > MAX_TEXT or len(seen) == _MAX_VIEWS:
                    if strict:
                        raise DecodeLimit
                    if len(seen) == _MAX_VIEWS:
                        return
                    continue
                seen.add(candidate)
                yield candidate
                if _might_decode(candidate, records_only):
                    queue.append((candidate, depth + 1))


def oversized_encoded(text):
    """A display/publication guard for encoded text we won't decode at this size."""
    if len(text) <= MAX_TEXT:
        return False
    low = text.lower()
    return bool(_PCT.search(text) or _HTML.search(text) or "base64" in low or "-encodedcommand" in low
                or (("powershell" in low or "pwsh" in low) and "-" in text))


def redact_blobs(text):
    """Opaque encoded arguments may contain credentials; retain them only in stored raw evidence."""
    if len(text) > MAX_TEXT:
        return "[oversized encoded text omitted]" if oversized_encoded(text) else text
    spans = [m.span(1 if m.group(1) else 2) for m, _, _ in _blobs(text)]
    if "frombase64string" in text.lower():
        spans.extend(m.span(1) for m in _PS_ASSIGN.finditer(text))
    spans.sort()
    if not spans:
        return text
    out, end = [], 0
    for a, b in spans:
        if a >= end:
            out.extend((text[end:a], "[encoded text]"))
            end = b
    return "".join((*out, text[end:]))
