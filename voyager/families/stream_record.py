"""Local whole-record transport decoding. Never give a parser an unvalidated prefix.

The exporter already supplied one str. Work in slices, not another copy of that
wire plus its bytes and decoded text. Publication still has its own strict guard.
"""
import base64
import codecs
import html
import re
from urllib.parse import unquote_to_bytes

from voyager.analyzers.anomalies import encoded

_BLOCK = 16384
_BAD_ESCAPE = re.compile(r'%(?![0-9a-fA-F]{2})')
_NOT_URL = re.compile(r'[^a-zA-Z0-9._~%_-]')
_CONTROL = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f]')


def _base64(raw, start):
    if start == len(raw):
        raise ValueError
    for pos in range(start, len(raw), _BLOCK):
        block = raw[pos:pos + _BLOCK]
        if pos + _BLOCK < len(raw):
            if '=' in block:
                raise ValueError
        else:
            block += '=' * (-len(block) % 4)
        yield base64.b64decode(block, altchars=b'-_', validate=True)


def _url(raw):
    start = 0
    while start < len(raw):
        end = min(start + _BLOCK, len(raw))
        if end < len(raw):
            marker = raw.rfind('%', end - 2, end)
            if marker >= 0:
                end = marker
        block = raw[start:end]
        if _BAD_ESCAPE.search(block):
            raise ValueError
        yield unquote_to_bytes(block)
        start = end


def _entities(raw):
    start = 0
    while start < len(raw):
        end = min(start + _BLOCK, len(raw))
        if end < len(raw):
            marker = raw.rfind('&', end - 34, end)
            if marker >= 0 and ';' not in raw[marker:end]:
                end = marker
        yield encoded._HTML.sub(lambda m: html.unescape(m[0]), raw[start:end])
        start = end


def _text(blocks, codec):
    decoder = codecs.getincrementaldecoder(codec)()
    for block in blocks:
        text = decoder.decode(block)
        if _CONTROL.search(text):
            raise ValueError
        yield text
    yield decoder.decode(b'', final=True)


class _Unclear(Exception):
    """The transport decoded, but it does not yield one unambiguous record."""


def _wanted(key):
    from voyager.families import FAMILIES
    return key.lower() == 'subjectprocessid' or any(f.alias(key) for f in FAMILIES)


def _flat(parts, longest):
    """Read an entire value only for a named field. Carry quotes across transport blocks."""
    from io import StringIO
    picked = {}
    key, quote, state, escaped = '', '', 'key', False
    buf = StringIO()
    for part in parts:
        for c in part:
            if quote:
                if c == quote and not escaped:
                    quote = ''
                escaped = c == '\\' and not escaped
            elif c.isspace():
                if state == 'value':
                    token = buf.getvalue()
                    previous = picked.setdefault(key.lower(), token)
                    if previous != token:
                        raise _Unclear
                if state != 'key' or buf.tell():
                    buf = StringIO()
                state = 'key'
                continue
            elif state == 'key':
                if c == '=':
                    key = buf.getvalue()
                    state = 'start' if _wanted(key) else 'skip-start'
                elif not (c.isalnum() or c in '_.-') or buf.tell() > longest:
                    state = 'skip-key'
            elif state == 'skip-key' and c == '=':
                state = 'skip-start'
            elif state in ('start', 'skip-start'):
                if c in ('"', "'"):
                    quote = c
                state = 'value' if state == 'start' else 'skip'
            if state in ('key', 'start', 'value'):
                buf.write(c)
    if quote:
        raise _Unclear
    return ' '.join(picked.values())


def _xml(parts):
    """Keep the native event structure, never flatten system attributes into caller IDs."""
    from xml.parsers import expat
    from xml.sax.saxutils import escape, quoteattr
    parser = expat.ParserCreate(namespace_separator='}')
    stack, rows = [], []

    def start(name, attrs):
        tag = name.split('}')[-1]
        stack.append((tag, attrs, []))

    def text(value):
        if stack:
            tag, attrs, body = stack[-1]
            if _wanted(attrs.get('Name', tag)):
                body.append(value)

    def end(name):
        tag, attrs, body = stack.pop()
        if body or tag == 'Provider':
            attr = ' Name=' + quoteattr(attrs['Name']) if 'Name' in attrs else ''
            rows.append((tuple(s[0] for s in stack), f'<{tag}{attr}>{escape("".join(body))}</{tag}>'))

    def reject(*args):
        raise _Unclear

    parser.StartElementHandler, parser.EndElementHandler = start, end
    parser.CharacterDataHandler = text
    parser.StartDoctypeDeclHandler = reject
    try:
        for part in parts:
            parser.Parse(part, False)
        parser.Parse('', True)
    except expat.ExpatError:
        raise _Unclear from None
    system = ''.join(v for path, v in rows if path == ('Event', 'System'))
    data = ''.join(v for path, v in rows if path == ('Event', 'EventData'))
    return f'<Event><System>{system}</System><EventData>{data}</EventData></Event>'


def _json(parts):
    """Consume JSON strings incrementally, dropping unselected scalar text, never parsing keys inside it."""
    import json
    from io import StringIO
    it = (c for part in parts for c in part if c)
    buf = StringIO()
    previous, key = '', ''
    for c in it:
        if c.isspace():
            continue
        if c != '"':
            buf.write(c)
            previous = c
            continue
        keep = previous != ':' or _wanted(key)
        name = [] if previous in ('{', ',') else None
        buf.write('"')
        escaped = False
        for ch in it:
            if not escaped and ch == '"':
                break
            if keep:
                buf.write(ch)
            if name is not None:
                name.append(ch)
            escaped = not escaped and ch == '\\'
        else:
            raise _Unclear
        buf.write('"')
        if name is not None:
            key = json.loads('"' + ''.join(name) + '"')
        previous = '"'
    result = buf.getvalue()
    try:
        json.loads(result)
    except ValueError:
        raise _Unclear from None
    return result


def _project(parts):
    """Pass small payloads intact, including padded ones. Project large records by field, not by prefix."""
    from itertools import chain
    prefix = ''
    for part in parts:
        if not prefix:
            part = part.lstrip()
        if not part:
            continue
        if len(prefix) + len(part) <= _BLOCK:
            prefix += part
            continue
        if not part.strip() and prefix.startswith(('{', '[', '<')) and prefix.rstrip().endswith(('}', ']', '>')):
            for block in parts:
                if block.strip():
                    parts = chain((block,), parts)
                    break
            else:
                return prefix.strip()
        stream = chain((prefix, part), parts)
        head = prefix or part
        if re.match(r'[\w.-]+=', head):
            from voyager.families import FAMILIES
            longest = max(len(k) for f in FAMILIES for names in f.aliases.values() for k in names)
            return _flat(chain(stream, (' ',)), longest)
        if head.startswith('<'):
            return _xml(stream)
        if head.startswith(('{', '[')):
            return _json(stream)
        for _ in stream:
            pass
        raise _Unclear
    return prefix.strip()


def record(raw):
    """(decoded view or None, unread reason or None). An incidental percent escape is not a wrapper."""
    marker = encoded._BASE64_PREFIX.match(raw)
    try:
        if marker:
            start = marker.end()
            sample = raw[start:start + 256]
            head = base64.b64decode(sample + '=' * (-len(sample) % 4), altchars=b'-_', validate=True)
            codec = 'utf-16le' if head[1:2] == b'\0' else 'utf-8'
            parts = _text(_base64(raw, start), codec)
        elif raw.startswith('&') and encoded._HTML.match(raw):
            parts = _entities(raw)
        elif '%' in raw and not _NOT_URL.search(raw):
            parts = _text(_url(raw), 'utf-8')
        else:
            return None, None
        return _project(parts) or None, None
    except _Unclear:
        return None, 'not_read'
    except ValueError:
        return None, 'invalid_encoding'
