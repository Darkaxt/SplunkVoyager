"""Bounded, literal decoding for defensive log matching. Never execute a decoded value."""
import base64
import binascii
import html
import re
from urllib.parse import unquote_plus

MATCH_VERSION = 1  # Digest rule fingerprint includes changes to decoding semantics.
MAX_TEXT = 65_536
_DEPTH = 3
_MAX_VIEWS = 12
_PCT = re.compile(r"%[0-9a-f]{2}", re.I)
_HTML = re.compile(r"&(?:#[xX][0-9a-fA-F]{1,6}|#\d{1,7}|[a-zA-Z][a-zA-Z0-9]{1,31});")
_BLOB = r"([A-Za-z0-9+/_-]{8,}={0,2})(?=$|[\s\"'<>;&,)])"
_BASE64 = re.compile(r"(?i)\b(?:base64\s*[:=]\s*|data:text/[\w.+-]+;base64,)" + _BLOB)
_PS_BLOB = re.compile(r"(?i)\bfrombase64string\s*\(\s*[\"']" + _BLOB + r"|(?<!\S)-(?:e|ec|en|enc|encodedcommand)\s+[\"']?" + _BLOB)
_PS_ASSIGN = re.compile(r"\$\w+\s*=\s*[\"']" + _BLOB)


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


def _text_bytes(data, preferred):
    if not data:
        return ""
    for encoding in (preferred, "utf-8" if preferred == "utf-16le" else "utf-16le"):
        try:
            text = data.decode(encoding)
        except UnicodeError:
            continue
        if ("\x00" not in text and any(c.isalpha() for c in text)
                and all(c.isprintable() or c in "\r\n\t" for c in text)):
            return text
    return ""


def _syntax(text):
    if "%" in text:
        yield url_text(text)
    if "&" in text:
        yield _HTML.sub(lambda m: html.unescape(m.group()), text)


def _blobs(text):
    low = text.lower()
    if "base64" in low:
        for m in _BASE64.finditer(text):
            yield m, m.group(1), "utf-8"
    if "frombase64string" in low or (("powershell" in low or "pwsh" in low) and "-" in text):
        for m in _PS_BLOB.finditer(text):
            if m.group(1) or "powershell" in low or "pwsh" in low:
                yield m, m.group(1) or m.group(2), "utf-8" if m.group(1) else "utf-16le"


def _candidates(text, records_only):
    if not records_only or text.lstrip().startswith(("%", "&")):
        yield from _syntax(text)
    for attempts, (m, blob, enc) in enumerate(_blobs(text)):
        if attempts >= _MAX_VIEWS:
            break
        if records_only and (m.re is not _BASE64 or text[:m.start()].strip() or text[m.end():].strip()):
            continue
        yield _text_bytes(base64_bytes(blob), enc)
    if not records_only and "frombase64string" in text.lower():
        # Reuse the PowerShell reader for literal assignments and its supported nested stream
        # encodings. Never interpret binary summaries as another kind of telemetry.
        try:
            from voyager.analyzers.anomalies import powershell
        except (ImportError, OSError):
            return
        for item in powershell.decode_payloads(text, view_limit=_MAX_VIEWS):
            if item["encoding"] not in ("pe_b64", "shellcode_b64", "shellcode_bytes"):
                yield item["decoded"]


def views(raw, *, records_only=False):
    """Plain, then distinct decoded views, at most three layers and twelve total views.

    Embedded text is useful to match content patterns but not to invent structured
    event metadata. Record consumers only consider whole-record Base64 wrappers
    and never treat a PowerShell command's arguments as a separate log record.
    """
    yield raw
    if len(raw) > MAX_TEXT:
        return
    if "%" not in raw and "&" not in raw and "base64" not in raw.lower() and "-" not in raw:
        return
    queue = [(raw, 0)]
    seen = {raw}
    for text, depth in queue:
        if depth == _DEPTH:
            continue
        for candidate in _candidates(text, records_only):
            if candidate and len(candidate) <= MAX_TEXT and candidate not in seen:
                seen.add(candidate)
                yield candidate
                if len(seen) == _MAX_VIEWS:
                    return
                queue.append((candidate, depth + 1))


def oversized_encoded(text):
    """A display/publication guard for encoded text we won't decode at this size."""
    if len(text) <= MAX_TEXT:
        return False
    low = text.lower()
    return bool(_PCT.search(text) or _HTML.search(text) or "base64" in low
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
